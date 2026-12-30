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
 * cookies: reading and writing them with their attributes, and splitting large values into chunks
 */

#include "cfg/dir.h"
#include "const.h"
#include "http/http.h"
#include "names.h"
#include "util/url.h"

#include <apr_strings.h>

/*
 * get the current path from the request in a normalized way
 */
static char *oidc_http_cookie_request_path(request_rec *r) {
	size_t i;
	const char *p;
	p = r->parsed_uri.path;
	if ((p == NULL) || (p[0] == '\0'))
		return apr_pstrdup(r->pool, "/");
	for (i = _oidc_strlen(p) - 1; i > 0; i--)
		if (p[i] == '/')
			break;
	return apr_pstrndup(r->pool, p, i + 1);
}

/*
 * get the cookie path setting and check that it matches the request path; cook it up if it is not set
 */
static const char *oidc_http_cookie_path_get(request_rec *r) {
	const char *rv = NULL;
	char *request_path = oidc_http_cookie_request_path(r);
	const char *cookie_path = oidc_cfg_dir_cookie_path_get(r);
	if (cookie_path != NULL) {
		if (_oidc_strncmp(cookie_path, request_path, _oidc_strlen(cookie_path)) == 0)
			rv = cookie_path;
		else {
			oidc_warn(r,
				  "" OIDCCookiePath
				  " (%s) is not a substring of request path, using request path (%s) for cookie",
				  cookie_path, request_path);
			rv = request_path;
		}
	} else {
		rv = request_path;
	}
	return rv;
}

#define OIDC_HTTP_COOKIE_FLAG_DOMAIN "Domain"

#define OIDC_HTTP_COOKIE_FLAG_PATH "Path"

#define OIDC_HTTP_COOKIE_FLAG_EXPIRES "Expires"

#define OIDC_HTTP_COOKIE_FLAG_SECURE "Secure"

#define OIDC_HTTP_COOKIE_FLAG_HTTP_ONLY "HttpOnly"

#define OIDC_HTTP_COOKIE_MAX_SIZE 4093

#define OIDC_SET_COOKIE_APPEND_ENV_VAR "OIDC_SET_COOKIE_APPEND"

/*
 * obtain the value configured in the OIDC_SET_COOKIE_APPEND environment variable
 * which is to be added to the HTTP Set-Cookie response header
 */
static const char *oidc_http_cookie_append_value_get(request_rec *r) {
	const char *env_var_value = NULL;

	if (r->subprocess_env != NULL)
		env_var_value = apr_table_get(r->subprocess_env, OIDC_SET_COOKIE_APPEND_ENV_VAR);

	if (env_var_value == NULL) {
		oidc_debug(r, "no cookie append environment variable %s found", OIDC_SET_COOKIE_APPEND_ENV_VAR);
		return NULL;
	}

	oidc_debug(r, "cookie append environment variable %s=%s found", OIDC_SET_COOKIE_APPEND_ENV_VAR, env_var_value);

	return env_var_value;
}

/*
 * set a cookie in the HTTP response headers
 */
void oidc_http_cookie_set(request_rec *r, const char *cookie_name, const char *cookie_value, apr_time_t expires,
			  const char *ext) {

	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	char *header_string = NULL;
	char *expires_string = NULL;
	const char *append_string = NULL;

	/* see if we need to clear the cookie */
	if (_oidc_strcmp(cookie_value, "") == 0)
		expires = 0;

	/* construct the expire value */
	if (expires != OIDC_HTTP_COOKIE_NO_EXPIRES) {
		expires_string = (char *)apr_pcalloc(r->pool, APR_RFC822_DATE_LEN);
		if (apr_rfc822_date(expires_string, expires) != APR_SUCCESS) {
			oidc_error(r, "could not set cookie expiry date");
		}
	}

	/* construct the cookie value */
	header_string = apr_psprintf(r->pool, "%s=%s", cookie_name, cookie_value);

	header_string =
	    apr_psprintf(r->pool, "%s; %s=%s", header_string, OIDC_HTTP_COOKIE_FLAG_PATH, oidc_http_cookie_path_get(r));

	if (expires_string != NULL)
		header_string =
		    apr_psprintf(r->pool, "%s; %s=%s", header_string, OIDC_HTTP_COOKIE_FLAG_EXPIRES, expires_string);

	if (oidc_cfg_cookie_domain_get(cfg) != NULL)
		header_string = apr_psprintf(r->pool, "%s; %s=%s", header_string, OIDC_HTTP_COOKIE_FLAG_DOMAIN,
					     oidc_cfg_cookie_domain_get(cfg));

	if (oidc_util_url_cur_is_secure(r, cfg))
		header_string = apr_psprintf(r->pool, "%s; %s", header_string, OIDC_HTTP_COOKIE_FLAG_SECURE);

	if (oidc_cfg_cookie_http_only_get(cfg) != FALSE)
		header_string = apr_psprintf(r->pool, "%s; %s", header_string, OIDC_HTTP_COOKIE_FLAG_HTTP_ONLY);

	append_string = oidc_http_cookie_append_value_get(r);
	if (append_string != NULL)
		header_string = apr_psprintf(r->pool, "%s; %s", header_string, append_string);
	else if (ext != NULL)
		header_string = apr_psprintf(r->pool, "%s; %s", header_string, ext);

	/* sanity check on overall cookie value size */
	if (_oidc_strlen(header_string) > OIDC_HTTP_COOKIE_MAX_SIZE) {
		oidc_warn(r,
			  "the length of the cookie value (%d) is greater than %d(!) bytes, this may not work "
			  "with all browsers/server combinations: consider switching to a server side caching!",
			  (int)_oidc_strlen(header_string), OIDC_HTTP_COOKIE_MAX_SIZE);
	}

	/* use r->err_headers_out so we always print our headers (even on 302 redirect) - headers_out only
	 * prints on 2xx responses */
	oidc_http_hdr_err_out_add(r, OIDC_HTTP_HDR_SET_COOKIE, header_string);
}

/*
 * get a cookie from the HTTP request
 */
char *oidc_http_cookie_get(request_rec *r, const char *cookie_name) {
	const char *cookie = NULL;
	char *tokenizer_ctx = NULL;
	char *rv = NULL;

	/* get the Cookie value */
	char *cookies = apr_pstrdup(r->pool, oidc_http_hdr_in_cookie_get(r));

	if (cookies != NULL) {

		/* tokenize on ; to find the cookie we want */
		cookie = apr_strtok(cookies, ";", &tokenizer_ctx);

		while (cookie != NULL) {

			while (*cookie == ' ')
				cookie++;

			/* see if we've found the cookie that we're looking for */
			if ((_oidc_strncmp(cookie, cookie_name, _oidc_strlen(cookie_name)) == 0) &&
			    (cookie[_oidc_strlen(cookie_name)] == '=')) {

				/* skip to the meat of the parameter (the value after the '=') */
				cookie += (_oidc_strlen(cookie_name) + 1);
				rv = apr_pstrdup(r->pool, cookie);

				break;
			}

			/* go to the next cookie */
			cookie = apr_strtok(NULL, ";", &tokenizer_ctx);
		}
	}

	/* log what we've found */
	/* in client-cookie session mode the value is the whole session credential */
	oidc_debug(r, "returning \"%s\" = %s", cookie_name,
		   rv ? apr_psprintf(r->pool, "\"%s\"", oidc_http_log_mask_value(r, rv)) : "<null>");

	return rv;
}

#define OIDC_HTTP_COOKIE_CHUNKS_SEPARATOR "_"

#define OIDC_HTTP_COOKIE_CHUNKS_POSTFIX "chunks"

/* the largest number of chunks a chunked cookie may be split over; the counter cookie holds it as
 * a decimal number, so this bounds both what is written and what is accepted on the way back in */
#define OIDC_HTTP_COOKIE_CHUNKS_MAX 99

/* what oidc_http_cookie_chunked_count_get returns for a counter cookie that holds a value that is not written here */
#define OIDC_HTTP_COOKIE_CHUNKS_INVALID -1

/*
 * get the name of the cookie that contains the number of chunks
 */
static char *oidc_http_cookie_chunk_count_name(request_rec *r, const char *cookie_name) {
	return apr_psprintf(r->pool, "%s%s%s", cookie_name, OIDC_HTTP_COOKIE_CHUNKS_SEPARATOR,
			    OIDC_HTTP_COOKIE_CHUNKS_POSTFIX);
}

/*
 * get the number of cookie chunks set by the browser: 0 when the cookie is not chunked, i.e. when there is no
 * counter cookie or it has no value, and OIDC_HTTP_COOKIE_CHUNKS_INVALID when its value is anything but a number
 * from 0 to OIDC_HTTP_COOKIE_CHUNKS_MAX; the counter is sent by the client and the callers loop over what is
 * returned here, so it is checked here, for all of them
 */
static int oidc_http_cookie_chunked_count_get(request_rec *r, const char *cookie_name) {
	const char *chunk_count_str = oidc_http_cookie_get(r, oidc_http_cookie_chunk_count_name(r, cookie_name));
	int chunk_count = 0;
	/* a counter without a value is what is sent to unset one: a client that returns it holds no chunks */
	if ((chunk_count_str == NULL) || (*chunk_count_str == '\0'))
		return 0;
	if (_oidc_str_to_int_checked(chunk_count_str, &chunk_count) == FALSE) {
		/* not a number, or one that does not fit in an int; the value is the client's and is not logged */
		oidc_warn(r, "chunk count for cookie \"%s\" is not a valid number", cookie_name);
		return OIDC_HTTP_COOKIE_CHUNKS_INVALID;
	}
	if ((chunk_count < 0) || (chunk_count > OIDC_HTTP_COOKIE_CHUNKS_MAX)) {
		oidc_warn(r, "chunk count for cookie \"%s\" out of bounds: %d", cookie_name, chunk_count);
		return OIDC_HTTP_COOKIE_CHUNKS_INVALID;
	}
	return chunk_count;
}

/*
 * get the name of a chunk
 */
static char *oidc_http_cookie_chunk_name(request_rec *r, const char *cookie_name, int i) {
	return apr_psprintf(r->pool, "%s%s%d", cookie_name, OIDC_HTTP_COOKIE_CHUNKS_SEPARATOR, i);
}

/*
 * get a cookie value that is split over a number of chunked cookies
 */
char *oidc_http_cookie_chunked_get(request_rec *r, const char *cookie_name, int chunk_size) {
	char *cookie_value = NULL;
	char *chunk_value = NULL;
	int chunk_count = 0;
	if (chunk_size == 0)
		return oidc_http_cookie_get(r, cookie_name);
	chunk_count = oidc_http_cookie_chunked_count_get(r, cookie_name);
	if (chunk_count == 0)
		return oidc_http_cookie_get(r, cookie_name);
	if (chunk_count == OIDC_HTTP_COOKIE_CHUNKS_INVALID)
		return NULL;
	for (int i = 0; i < chunk_count; i++) {
		chunk_value = oidc_http_cookie_get(r, oidc_http_cookie_chunk_name(r, cookie_name, i));
		if (chunk_value == NULL) {
			/* refuse a partial assembly: a truncated value would fail session decode (or worse)
			 * and leave the browser stuck resubmitting the broken cookie set */
			oidc_warn(r, "could not find chunk %d; aborting", i);
			return NULL;
		}
		cookie_value = apr_psprintf(r->pool, "%s%s", cookie_value ? cookie_value : "", chunk_value);
	}
	return cookie_value;
}

/*
 * unset all chunked cookies, including the counter cookie, if the browser sent them; the cookie by the name itself,
 * which holds a value that fits in one cookie, is left alone
 */
void oidc_http_cookie_chunked_clear(request_rec *r, const char *cookie_name, const char *ext) {
	const int chunk_count = oidc_http_cookie_chunked_count_get(r, cookie_name);
	if (chunk_count == 0)
		return;
	/* a counter that is not a number, or one that is out of bounds, was not written here, so it does not tell
	 * which chunks the browser holds: none of them is unset then, only the counter itself, so that it is not
	 * sent again */
	if (chunk_count != OIDC_HTTP_COOKIE_CHUNKS_INVALID) {
		for (int i = 0; i < chunk_count; i++)
			oidc_http_cookie_set(r, oidc_http_cookie_chunk_name(r, cookie_name, i), "", 0, ext);
	}
	oidc_http_cookie_set(r, oidc_http_cookie_chunk_count_name(r, cookie_name), "", 0, ext);
}

/*
 * set a cookie value that is split over a number of chunked cookies
 */
apr_byte_t oidc_http_cookie_chunked_set(request_rec *r, const char *cookie_name, const char *cookie_value,
					apr_time_t expires, int chunk_size, const char *ext) {
	int cookie_length = (int)_oidc_strlen(cookie_value);
	const char *chunk_value = NULL;

	/* see if we need to chunk at all */
	if ((chunk_size == 0) || ((cookie_length > 0) && (cookie_length < chunk_size))) {
		oidc_http_cookie_set(r, cookie_name, cookie_value, expires, ext);
		oidc_http_cookie_chunked_clear(r, cookie_name, ext);
		return TRUE;
	}

	/* see if we need to clear a possibly chunked cookie */
	if (cookie_length == 0) {
		oidc_http_cookie_set(r, cookie_name, "", expires, ext);
		oidc_http_cookie_chunked_clear(r, cookie_name, ext);
		return TRUE;
	}

	/* Use ceil division without advertising a trailing empty chunk for exact multiples. */
	int chunk_count = (cookie_length + chunk_size - 1) / chunk_size;

	/* refuse to write what oidc_http_cookie_chunked_get would refuse to read back: writing it
	 * anyway leaves the browser holding a value that is dropped on the next request, which for a
	 * client-side session means authenticating over and over rather than a visible failure */
	if (chunk_count > OIDC_HTTP_COOKIE_CHUNKS_MAX) {
		oidc_error(r,
			   "cookie \"%s\" would have to be split over %d chunks, which is more than the maximum of "
			   "%d; increase " OIDCSessionCookieChunkSize " (currently %d) or store the session in a "
			   "server-side cache with " OIDCSessionType " \"server-cache\"",
			   cookie_name, chunk_count, OIDC_HTTP_COOKIE_CHUNKS_MAX, chunk_size);
		return FALSE;
	}

	const char *ptr = cookie_value;
	for (int i = 0; i < chunk_count; i++) {
		chunk_value = apr_pstrndup(r->pool, ptr, chunk_size);
		ptr += chunk_size;
		oidc_http_cookie_set(r, oidc_http_cookie_chunk_name(r, cookie_name, i), chunk_value, expires, ext);
	}
	oidc_http_cookie_set(r, oidc_http_cookie_chunk_count_name(r, cookie_name),
			     apr_psprintf(r->pool, "%d", chunk_count), expires, ext);
	oidc_http_cookie_set(r, cookie_name, "", expires, ext);

	/* the chunks that the browser holds beyond these, of a value that was longer: they are not read any more,
	 * and it would go on sending them with every request; none for a counter that was not written here */
	const int held = oidc_http_cookie_chunked_count_get(r, cookie_name);
	for (int i = chunk_count; i < held; i++)
		oidc_http_cookie_set(r, oidc_http_cookie_chunk_name(r, cookie_name, i), "", 0, ext);

	return TRUE;
}
