/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

/*
 * URL and form encoding: percent-encoding and -decoding, query strings and form-encoded bodies
 */

#include "const.h"
#include "http/http.h"

#include <apr_strings.h>

/* context structure for encoding parameters */
typedef struct oidc_http_encode_t {
	request_rec *r;
	/* the encoded "key=value" fragments, joined once with "&" by the callers below;
	 * accumulating them into a growing string per parameter instead made the work quadratic in the number of
	 * parameters, which a request-controlled parameter count can turn into an OOM (OSS-Fuzz 551746349) */
	apr_array_header_t *elems;
} oidc_http_encode_t;

/*
 * URL-encode a string: percent-encode every byte outside of the RFC 3986 unreserved set,
 * matching curl_easy_escape which was used here before (but required a throwaway CURL handle
 * per call since handles must not be shared between threads)
 */
char *oidc_http_url_encode(const request_rec *r, const char *str) {
	static const char hex[] = "0123456789ABCDEF";
	char *rv = NULL;
	char *p = NULL;
	size_t len = 0;

	if (str == NULL)
		return "";

	len = _oidc_strlen(str);

	/* worst case each input byte expands to a 3-byte %XX sequence */
	rv = apr_palloc(r->pool, len * 3 + 1);
	p = rv;
	for (size_t i = 0; i < len; i++) {
		const unsigned char c = (unsigned char)str[i];
		if (((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) || ((c >= '0') && (c <= '9')) ||
		    (c == '-') || (c == '.') || (c == '_') || (c == '~')) {
			*p++ = (char)c;
		} else {
			*p++ = '%';
			*p++ = hex[c >> 4];
			*p++ = hex[c & 0x0f];
		}
	}
	*p = '\0';

	return rv;
}

static int oidc_http_url_decode_hex_digit(const char c) {
	if ((c >= '0') && (c <= '9'))
		return c - '0';
	if ((c >= 'A') && (c <= 'F'))
		return c - 'A' + 10;
	if ((c >= 'a') && (c <= 'f'))
		return c - 'a' + 10;
	return -1;
}

/*
 * URL-decode a string: form-decode "+" to space and percent-decode %XX sequences, copying
 * malformed/truncated %-sequences through literally, matching the curl_easy_unescape based
 * implementation that was used here before
 */
char *oidc_http_url_decode(const request_rec *r, const char *str) {
	char *rv = NULL;
	char *p = NULL;
	size_t i = 0;
	size_t len = 0;

	if (str == NULL)
		return "";

	len = _oidc_strlen(str);

	rv = apr_palloc(r->pool, len + 1);
	p = rv;
	while (i < len) {
		const char c = str[i];
		if (c == '+') {
			*p++ = ' ';
			i++;
		} else if (c == '%') {
			/* str[i + 1] is within bounds (at worst the NUL terminator); str[i + 2] is only
			 * read when str[i + 1] is a hex digit and thus not the terminator */
			const int hi = oidc_http_url_decode_hex_digit(str[i + 1]);
			const int lo = (hi >= 0) ? oidc_http_url_decode_hex_digit(str[i + 2]) : -1;
			if (lo >= 0) {
				*p++ = (char)((hi << 4) | lo);
				i += 3;
			} else {
				*p++ = c;
				i++;
			}
		} else {
			*p++ = c;
			i++;
		}
	}
	*p = '\0';

	return rv;
}

/*
 * add a url-form-encoded name/value pair
 */
static int oidc_http_add_form_url_encoded_param(void *rec, const char *key, const char *value) {
	oidc_http_encode_t *ctx = (oidc_http_encode_t *)rec;
	APR_ARRAY_PUSH(ctx->elems, const char *) =
	    apr_psprintf(ctx->r->pool, "%s=%s", oidc_http_url_encode(ctx->r, key), oidc_http_url_encode(ctx->r, value));
	return 1;
}

/*
 * add a name/value pair to a form-encoded string used only for debug logging, redacting
 * the value when the parameter name is a known secret/token
 */
static int oidc_http_add_form_encoded_param_for_log(void *rec, const char *key, const char *value) {
	oidc_http_encode_t *ctx = (oidc_http_encode_t *)rec;
	const char *safe_value = value ? value : "";
	const char *v = oidc_http_log_param_is_sensitive(key) ? "***" : safe_value;
	APR_ARRAY_PUSH(ctx->elems, const char *) = apr_psprintf(ctx->r->pool, "%s=%s", key, v);
	return 1;
}

/*
 * run one of the per-parameter encoders above over a table and join the collected "key=value"
 * fragments into a single "&"-separated string in one allocation; returns NULL when there are none
 */
static char *oidc_http_encode_params(request_rec *r, const apr_table_t *params,
				     int (*encoder)(void *, const char *, const char *)) {
	oidc_http_encode_t ctx = {r, apr_array_make(r->pool, apr_table_elts(params)->nelts, sizeof(const char *))};
	apr_table_do(encoder, &ctx, params, NULL);
	return (ctx.elems->nelts > 0) ? apr_array_pstrcat(r->pool, ctx.elems, OIDC_CHAR_AMP) : NULL;
}

/*
 * construct a URL with query parameters
 */
char *oidc_http_url_query_encoded(request_rec *r, const char *url, const apr_table_t *params) {
	char *result = NULL;
	if (url == NULL) {
		oidc_error(r, "URL is NULL");
		return NULL;
	}
	if ((params != NULL) && (apr_table_elts(params)->nelts > 0)) {
		const char *encoded_params = oidc_http_encode_params(r, params, oidc_http_add_form_url_encoded_param);
		const char *sep = NULL;
		if (encoded_params)
			sep = strchr(url, OIDC_CHAR_QUERY) != NULL ? OIDC_STR_AMP : OIDC_STR_QUERY;
		result = apr_psprintf(r->pool, "%s%s%s", url, sep ? sep : "", encoded_params ? encoded_params : "");

		const char *log_params = oidc_http_encode_params(r, params, oidc_http_add_form_encoded_param_for_log);
		oidc_debug(r, "url=%s%s%s", url, sep ? sep : "", log_params ? log_params : "");
	} else {
		result = apr_pstrdup(r->pool, url);
		oidc_debug(r, "url=%s", result);
	}
	return result;
}

/*
 * construct form-encoded POST data
 */
char *oidc_http_url_form_encoded(request_rec *r, const apr_table_t *params) {
	char *data = NULL;
	if ((params != NULL) && (apr_table_elts(params)->nelts > 0)) {
		data = oidc_http_encode_params(r, params, oidc_http_add_form_url_encoded_param);

		const char *log_params = oidc_http_encode_params(r, params, oidc_http_add_form_encoded_param_for_log);
		oidc_debug(r, "data=%s", log_params ? log_params : "(null)");
	} else {
		oidc_debug(r, "data=(null)");
	}
	return data;
}
