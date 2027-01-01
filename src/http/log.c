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
 * keeping secrets out of the log: sensitive parameters, request and response bodies, and values
 */

#include "cfg/oauth.h"
#include "const.h"
#include "http/http.h"
#include "http/internal.h"
#include "names.h"

#include <apr_strings.h>

/*
 * names of protocol parameters that carry secrets or tokens and must be redacted
 * before a request URL/body is written to the debug log; the single source of truth
 * for both the per-parameter check and the body redaction below
 */
static const char *const _oidc_http_sensitive_params[] = {
    OIDC_PROTO_CLIENT_SECRET, OIDC_PROTO_CLIENT_ASSERTION, OIDC_PROTO_CODE, OIDC_PROTO_CODE_VERIFIER,
    OIDC_PROTO_REFRESH_TOKEN, OIDC_PROTO_ACCESS_TOKEN,
    /* outbound: the token of a revocation request and, by default, of an
     * introspection request */
    OIDC_PROTO_TOKEN,
    /* inbound, on the redirect URI: the access token that a DPoP proof is
     * asked for */
    OIDC_REDIRECT_URI_REQUEST_DPOP,
    /* inbound: the front-channel authorization response and the
     * back-channel logout request carry these */
    OIDC_PROTO_ID_TOKEN, OIDC_PROTO_LOGOUT_TOKEN,
    /* outbound, in the URL of the logout request to the OP */
    OIDC_PROTO_ID_TOKEN_HINT,
    /* inbound, on the redirect URI: an access token and a session
     * identifier respectively */
    OIDC_REDIRECT_URI_REQUEST_REMOVE_AT_CACHE, OIDC_REDIRECT_URI_REQUEST_REVOKE_SESSION, NULL};

/*
 * the name of the parameter that an access token is sent to the introspection endpoint in, which is as sensitive
 * under the name that OIDCOAuthIntrospectionTokenParamName gives it as under its default one
 */
static const char *oidc_http_log_token_param_name(const request_rec *r) {
	const oidc_cfg_t *cfg = NULL;
	if (r == NULL)
		return NULL;
	cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	return (cfg != NULL) ? oidc_cfg_oauth_introspection_token_param_name_get(cfg) : NULL;
}

/*
 * TRUE when the name_len-byte parameter name is one of _oidc_http_sensitive_params or the configured name of the
 * introspected token
 */
static apr_byte_t oidc_http_param_name_is_sensitive(const char *token_param, const char *name, size_t name_len) {
	for (int i = 0; _oidc_http_sensitive_params[i] != NULL; i++)
		if ((_oidc_strlen(_oidc_http_sensitive_params[i]) == name_len) &&
		    (_oidc_strncmp(name, _oidc_http_sensitive_params[i], name_len) == 0))
			return TRUE;
	return (token_param != NULL) && (_oidc_strlen(token_param) == name_len) &&
	       (_oidc_strncmp(name, token_param, name_len) == 0);
}

apr_byte_t oidc_http_log_param_is_sensitive(const request_rec *r, const char *key) {
	return (key != NULL) &&
	       oidc_http_param_name_is_sensitive(oidc_http_log_token_param_name(r), key, _oidc_strlen(key));
}

/*
 * best-effort redaction of the well-known sensitive parameters listed in
 * _oidc_http_sensitive_params inside a URL-form-encoded request body, for debug-log
 * purposes; JSON request bodies do not carry these parameters in this codebase and
 * are therefore left untouched
 */
const char *oidc_http_log_redact_body(const request_rec *r, const char *data) {
	size_t n_params = 1;

	if (data == NULL)
		return NULL;
	/* OIDCDebugMaskSecrets Off, or no request pool to build the redacted copy in */
	if ((r == NULL) || (oidc_http_log_mask_secrets(r) == FALSE))
		return data;
	apr_pool_t *pool = r->pool;
	const char *token_param = oidc_http_log_token_param_name(r);

	/*
	 * one pass over the "&"-separated parameters into a single buffer: rewriting the whole
	 * string with an apr_psprintf() per redacted value made the work quadratic in the number
	 * of sensitive parameters, which a request-sized body turned into an OOM (OSS-Fuzz
	 * 554483423); a redacted value only ever grows to the 3 bytes of "***", so the result fits
	 * in the input length plus 3 bytes per parameter
	 */
	for (const char *c = data; *c != '\0'; c++)
		if (*c == '&')
			n_params++;
	char *result = apr_palloc(pool, _oidc_strlen(data) + (3 * n_params) + 1);
	char *out = result;
	const char *param = data;

	for (;;) {
		const char *param_end = strchr(param, '&');
		const size_t param_len = (param_end != NULL) ? (size_t)(param_end - param) : _oidc_strlen(param);
		const char *eq = memchr(param, '=', param_len);
		/* only a "<name>=" at the parameter boundary is redacted, so that e.g. "xcode=" is not taken for
		 * "code=" */
		const apr_byte_t redact =
		    ((eq != NULL) &&
		     (oidc_http_param_name_is_sensitive(token_param, param, (size_t)(eq - param)) == TRUE))
			? TRUE
			: FALSE;
		/* everything up to and including the "<name>=" is kept */
		const size_t keep = (redact == TRUE) ? (size_t)(eq - param) + 1 : param_len;

		_oidc_memcpy(out, param, keep);
		out += keep;
		if (redact == TRUE) {
			_oidc_memcpy(out, "***", 3);
			out += 3;
		}
		if (param_end == NULL)
			break;
		*out = '&';
		out++;
		param = param_end + 1;
	}
	*out = '\0';

	return result;
}

/*
 * a URL as it is written to the log: with the values of the query parameters that carry a secret or a token masked,
 * e.g. the access token in the URL of an introspection request that is sent with GET
 */
const char *oidc_http_log_redact_url(const request_rec *r, const char *url) {
	const char *query = (url != NULL) ? strchr(url, '?') : NULL;
	if ((query == NULL) || (r == NULL))
		return url;
	return apr_pstrcat(r->pool, apr_pstrmemdup(r->pool, url, (apr_size_t)(query - url) + 1),
			   oidc_http_log_redact_body(r, query + 1), NULL);
}

/* Sensitive response members differ from the request parameters redacted above. */
static const char *const _oidc_http_sensitive_json_members[] = {OIDC_PROTO_ACCESS_TOKEN,     OIDC_PROTO_REFRESH_TOKEN,
								OIDC_PROTO_ID_TOKEN,	     OIDC_PROTO_CLIENT_SECRET,
								"registration_access_token", NULL};

/*
 * Redact quoted JSON members without parsing, so malformed or non-JSON responses remain
 * loggable and otherwise unchanged. This scanner assumes a sensitive value has no escaped quote:
 * the next quote terminates the value.
 * The input is copied through into a single buffer with each value replaced as it is found:
 * rewriting the whole string with an apr_psprintf() per member made the work quadratic in the
 * number of sensitive members, which a response-sized body turned into an OOM (OSS-Fuzz
 * 554483423). A match consumes at least the member name, the colon and the opening quote and
 * adds at most the 3 bytes of "***", which bounds the size of the result.
 */
static const char *oidc_http_redact_json_member(apr_pool_t *pool, const char *data, const char *needle) {
	const apr_size_t needle_len = _oidc_strlen(needle);
	const apr_size_t data_len = _oidc_strlen(data);
	char *result = apr_palloc(pool, data_len + (3 * ((data_len / (needle_len + 2)) + 1)) + 1);
	char *out = result;
	/* the input up to here has been copied to the output */
	const char *copied = data;
	/* the scan cursor */
	const char *pos = data;
	size_t len = 0;

	for (;;) {
		const char *match = _oidc_strstr(pos, needle);
		if (match == NULL)
			break;
		/* step over the member name and expect ": " then a quoted value; anything
		 * else (a non-string value, a member name appearing inside a value) is
		 * skipped rather than guessed at */
		const char *p = match + needle_len;
		while ((*p == ' ') || (*p == '\t'))
			p++;
		if (*p != ':') {
			pos = match + needle_len;
			continue;
		}
		p++;
		while ((*p == ' ') || (*p == '\t'))
			p++;
		if (*p != '"') {
			pos = match + needle_len;
			continue;
		}
		p++;
		/* copy everything up to and including the opening quote, then the mask */
		len = (size_t)(p - copied);
		_oidc_memcpy(out, copied, len);
		out += len;
		_oidc_memcpy(out, "***", 3);
		out += 3;
		/* If the closing quote is missing, mask to the end rather than leak a partial token; the
		 * closing quote itself is copied with the next chunk and the scan resumes after the mask. */
		const char *value_end = strchr(p, '"');
		copied = (value_end != NULL) ? value_end : p + _oidc_strlen(p);
		pos = copied;
	}

	len = _oidc_strlen(copied);
	_oidc_memcpy(out, copied, len);
	out += len;
	*out = '\0';

	return result;
}

const char *oidc_http_log_redact_json(const request_rec *r, const char *data) {
	const char *result = NULL;

	if (data == NULL)
		return NULL;
	/* OIDCDebugMaskSecrets Off, or no request pool to build the redacted copy in */
	if ((r == NULL) || (oidc_http_log_mask_secrets(r) == FALSE))
		return data;
	apr_pool_t *pool = r->pool;

	result = data;
	for (int i = 0; _oidc_http_sensitive_json_members[i] != NULL; i++)
		result = oidc_http_redact_json_member(
		    pool, result, apr_pstrcat(pool, "\"", _oidc_http_sensitive_json_members[i], "\"", NULL));

	return result;
}

#define OIDC_UTIL_MASK_VALUE_PREFIX_LEN 4

/*
 * redact a secret/token value for logging purposes, keeping a short prefix and the
 * length so log lines can still be correlated across requests without exposing the
 * value itself
 */
/*
 * whether secrets are masked in the log for this request's server; OIDCDebugMaskSecrets is
 * RSRC_CONF, so this is a per-virtual-host answer and cannot be relaxed from a directory or
 * location section
 */
apr_byte_t oidc_http_log_mask_secrets(const request_rec *r) {
	const oidc_cfg_t *cfg = NULL;
	if (r == NULL)
		return TRUE;
	cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	if (cfg == NULL)
		return TRUE;
	return (oidc_cfg_debug_mask_secrets_get(cfg) != 0) ? TRUE : FALSE;
}

const char *oidc_http_log_mask_value(const request_rec *r, const char *value) {
	apr_size_t len = 0;
	if (value == NULL)
		return "(null)";
	/* OIDCDebugMaskSecrets Off: hand back the value itself, which is the whole point of it */
	if (oidc_http_log_mask_secrets(r) == FALSE)
		return value;
	len = _oidc_strlen(value);
	if (len <= OIDC_UTIL_MASK_VALUE_PREFIX_LEN)
		return "***";
	return apr_psprintf(r->pool, "%.*s...(%" APR_SIZE_T_FMT " chars)", OIDC_UTIL_MASK_VALUE_PREFIX_LEN, value, len);
}
