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
 * the headers of the incoming request and of the response: getting, setting, sanitizing and logging them
 */

#include "cfg/cfg.h"
#include "const.h"
#include "http/http.h"
#include "names.h"
#include "util/request_state.h"
#include "util/util.h"

#include <apr_strings.h>

/* the headers whose value is written to the debug log as it is: they carry no credential and no token */
static const char *const _oidc_http_hdr_log_plain[] = {OIDC_HTTP_HDR_ACCEPT,
						       OIDC_HTTP_HDR_CACHE_CONTROL,
						       OIDC_HTTP_HDR_CONTENT_LENGTH,
						       OIDC_HTTP_HDR_CONTENT_TYPE,
						       OIDC_HTTP_HDR_DPOP_NONCE,
						       OIDC_HTTP_HDR_EXPIRES,
						       OIDC_HTTP_HDR_FORWARDED,
						       OIDC_HTTP_HDR_HOST,
						       OIDC_HTTP_HDR_P3P,
						       OIDC_HTTP_HDR_PRAGMA,
						       OIDC_HTTP_HDR_SEC_FETCH_DEST,
						       OIDC_HTTP_HDR_SEC_FETCH_MODE,
						       OIDC_HTTP_HDR_TRACE_PARENT,
						       OIDC_HTTP_HDR_TRACE_STATE,
						       OIDC_HTTP_HDR_USER_AGENT,
						       OIDC_HTTP_HDR_WWW_AUTHENTICATE,
						       OIDC_HTTP_HDR_X_FORWARDED_FOR,
						       OIDC_HTTP_HDR_X_FORWARDED_HOST,
						       OIDC_HTTP_HDR_X_FORWARDED_PORT,
						       OIDC_HTTP_HDR_X_FORWARDED_PROTO,
						       OIDC_HTTP_HDR_X_FRAME_OPTIONS,
						       OIDC_HTTP_HDR_X_REQUESTED_WITH,
						       NULL};

/* what this module passes to the application under its own prefix that is not a token, or data from one */
static const char *const _oidc_http_hdr_log_plain_info[] = {OIDC_APP_INFO_SCOPE, OIDC_APP_INFO_ACCESS_TOKEN_TYPE,
							    OIDC_APP_INFO_ACCESS_TOKEN_EXP, NULL};

static apr_byte_t oidc_http_hdr_name_in(const char *name, const char *const *names) {
	for (; *names != NULL; names++)
		if (_oidc_strcasecmp(name, *names) == 0)
			return TRUE;
	return FALSE;
}

/*
 * The value of a request or response header as it is written to the debug log. The helpers below log every
 * header that they read or set, which includes the Cookie and Set-Cookie headers with the session cookie, the
 * Authorization header, and the tokens that are passed to the application: values that OIDCDebugMaskSecrets
 * promises to keep out of the log. So unless that is Off, a value is only logged as it is for a header that is
 * known not to carry a credential or a token, for a claim, and, with the parameters that do carry one masked,
 * for a redirect; any other value is masked.
 */
const char *oidc_http_hdr_value_for_log(const request_rec *r, const char *name, const char *value) {
	const oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	const char *claim_prefix = oidc_cfg_claim_prefix_get(c);
	const size_t prefix_len = _oidc_strlen(OIDC_DEFAULT_HEADER_PREFIX);

	if ((name == NULL) || (value == NULL) || (oidc_http_log_mask_secrets(r) == FALSE))
		return value;

	if (oidc_http_hdr_name_in(name, _oidc_http_hdr_log_plain))
		return value;

	/* the tokens and what is derived from them are passed under the fixed prefix, which may be the claim
	 * prefix as well; the length check is implied by the comparison, but states for gcc's analyzer, which
	 * cannot see into oidc_util_strnenvcmp, that name + prefix_len is within name */
	if ((_oidc_strlen(name) >= prefix_len) &&
	    (oidc_util_strnenvcmp(name, OIDC_DEFAULT_HEADER_PREFIX, (int)prefix_len) == 0)) {
		if (oidc_http_hdr_name_in(name + prefix_len, _oidc_http_hdr_log_plain_info))
			return value;
		if (_oidc_strstr(name + prefix_len, "token") || _oidc_strstr(name + prefix_len, "jwt") ||
		    _oidc_strstr(name + prefix_len, "userinfo"))
			return oidc_http_log_mask_value(r, value);
	}

	/* claims are logged as they were; without a prefix there is no telling them from any other header */
	if ((_oidc_strlen(claim_prefix) > 0) &&
	    (oidc_util_strnenvcmp(name, claim_prefix, (int)_oidc_strlen(claim_prefix)) == 0))
		return value;

	/* a redirect is logged with the values of the parameters that carry a token or a code masked */
	if (_oidc_strcasecmp(name, OIDC_HTTP_HDR_LOCATION) == 0) {
		const char *query = strchr(value, OIDC_CHAR_QUERY);
		if (query == NULL)
			return value;
		return apr_pstrcat(r->pool, apr_pstrmemdup(r->pool, value, (apr_size_t)(query - value) + 1),
				   oidc_http_log_redact_body(r, query + 1), NULL);
	}

	return oidc_http_log_mask_value(r, value);
}

/*
 * obtain a HTTP request header value
 */
const char *oidc_http_hdr_in_get(const request_rec *r, const char *name) {
	const char *value = apr_table_get(r->headers_in, name);
	if (value)
		oidc_debug(r, "%s=%s", name, oidc_http_hdr_value_for_log(r, name, value));
	return value;
}

/*
 * obtain the left-most element of a multi-valued HTTP header value
 */
static const char *oidc_http_hdr_in_get_left_most_only(const request_rec *r, const char *name, const char *separator) {
	char *last = NULL;
	const char *value = oidc_http_hdr_in_get(r, name);
	if (value)
		return apr_strtok(apr_pstrdup(r->pool, value), separator, &last);
	return NULL;
}

/*
 * check if a multi-valued HTTP request header contains a specified value
 */
static apr_byte_t oidc_http_hdr_in_contains(const request_rec *r, const char *name, const char *separator,
					    const char postfix_separator, const char *needle) {
	char *ctx = NULL;
	const char *elem = NULL;
	const char *value = oidc_http_hdr_in_get(r, name);
	apr_byte_t rc = FALSE;
	if (value) {
		elem = apr_strtok(apr_pstrdup(r->pool, value), separator, &ctx);
		while (elem != NULL) {
			while (*elem == OIDC_CHAR_SPACE)
				elem++;
			if ((_oidc_strncmp(elem, needle, _oidc_strlen(needle)) == 0) &&
			    ((elem[_oidc_strlen(needle)] == '\0') ||
			     (elem[_oidc_strlen(needle)] == postfix_separator))) {
				rc = TRUE;
				break;
			}
			elem = apr_strtok(NULL, separator, &ctx);
		}
	}
	return rc;
}

/*
 * copy a header value with CR/LF replaced, to prevent header injection
 */
static char *oidc_http_hdr_value_sanitize(const request_rec *r, const char *value) {
	char *s_value = apr_pstrdup(r->pool, value);
	char *p = NULL;
	while ((p = strpbrk(s_value, "\r\n")))
		*p = OIDC_CHAR_SPACE;
	return s_value;
}

/*
 * set a HTTP response header; table could be headers_out or err_headers_out
 */
static void oidc_http_hdr_table_set(const request_rec *r, apr_table_t *table, const char *name, const char *value) {

	if (value != NULL) {

		const char *s_value = oidc_http_hdr_value_sanitize(r, value);

		oidc_debug(r, "%s: %s", name, oidc_http_hdr_value_for_log(r, name, s_value));
		apr_table_set(table, name, s_value);

	} else {

		oidc_debug(r, "unset %s", name);
		apr_table_unset(table, name);
	}
}

/*
 * append a (sanitized) header to a table without the scan for an existing entry that apr_table_set()
 * does, for callers that collect many headers and merge them into the request's table at once with
 * apr_table_overlap(); the name and the value must live as long as the table
 */
void oidc_http_hdr_table_add(const request_rec *r, apr_table_t *table, const char *name, const char *value) {
	const char *s_value = oidc_http_hdr_value_sanitize(r, value);
	oidc_debug(r, "%s: %s", name, oidc_http_hdr_value_for_log(r, name, s_value));
	apr_table_addn(table, name, s_value);
}

/*
 * set a (regular) HTTP response header
 */
static void oidc_http_hdr_out_set(const request_rec *r, const char *name, const char *value) {
	oidc_http_hdr_table_set(r, r->headers_out, name, value);
}

/*
 * obtain a HTTP response header value
 */
static const char *oidc_http_hdr_out_get(const request_rec *r, const char *name) {
	return apr_table_get(r->headers_out, name);
}

/*
 * set a HTTP response header on all responses, included errors and redirects
 */
void oidc_http_hdr_err_out_add(const request_rec *r, const char *name, const char *value) {
	oidc_debug(r, "%s: %s", name, oidc_http_hdr_value_for_log(r, name, value));
	apr_table_add(r->err_headers_out, name, value);
}

/*
 * mark a response that may carry tokens or other sensitive material as non-cacheable,
 * on all responses including errors and redirects
 */
void oidc_http_hdr_no_cache_set(const request_rec *r) {
	oidc_http_hdr_err_out_add(r, OIDC_HTTP_HDR_CACHE_CONTROL, "no-cache, no-store");
	oidc_http_hdr_err_out_add(r, OIDC_HTTP_HDR_PRAGMA, "no-cache");
}

/*
 * set an HTTP request header
 */
void oidc_http_hdr_in_set(const request_rec *r, const char *name, const char *value) {
	oidc_http_hdr_table_set(r, r->headers_in, name, value);
}

/*
 * obtain a HTTP request cookie value
 */
const char *oidc_http_hdr_in_cookie_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_COOKIE);
}

/*
 * set a HTTP request cookie value
 */
void oidc_http_hdr_in_cookie_set(const request_rec *r, const char *value) {
	oidc_http_hdr_in_set(r, OIDC_HTTP_HDR_COOKIE, value);
}

/*
 * obtain the User-Agent header value from the HTTP request
 */
const char *oidc_http_hdr_in_user_agent_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_USER_AGENT);
}

/*
 * obtain the X-Forwarded-For header value from the HTTP request
 */
const char *oidc_http_hdr_in_x_forwarded_for_get(const request_rec *r) {
	return oidc_http_hdr_in_get_left_most_only(r, OIDC_HTTP_HDR_X_FORWARDED_FOR, OIDC_STR_COMMA OIDC_STR_SPACE);
}

/*
 * obtain the Content-Type header value from the HTTP request
 */
const char *oidc_http_hdr_in_content_type_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_CONTENT_TYPE);
}

/*
 * obtain the Content-Length header value from the HTTP request
 */
const char *oidc_http_hdr_in_content_length_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_CONTENT_LENGTH);
}

/*
 * obtain the X-Requested-With header value from the HTTP request
 */
const char *oidc_http_hdr_in_x_requested_with_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_X_REQUESTED_WITH);
}

/*
 * obtain the Sec-Fetch-Mode header value from the HTTP request
 */
const char *oidc_http_hdr_in_sec_fetch_mode_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_SEC_FETCH_MODE);
}

/*
 * obtain the Sec-Fetch-Dest header value from the HTTP request
 */
const char *oidc_http_hdr_in_sec_fetch_dest_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_SEC_FETCH_DEST);
}

/*
 * obtain the Accept header value from the HTTP request
 */
const char *oidc_http_hdr_in_accept_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_ACCEPT);
}

/*
 * check if a specified value exists in the HTTP Accept request header
 */
apr_byte_t oidc_http_hdr_in_accept_contains(const request_rec *r, const char *needle) {
	return oidc_http_hdr_in_contains(r, OIDC_HTTP_HDR_ACCEPT, OIDC_STR_COMMA, OIDC_CHAR_SEMI_COLON, needle);
}

/*
 * obtain the Authorization header value from the HTTP request
 */
const char *oidc_http_hdr_in_authorization_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_AUTHORIZATION);
}

/*
 * obtain the X-Forwarded-Proto header value from the HTTP request
 */
const char *oidc_http_hdr_in_x_forwarded_proto_get(const request_rec *r) {
	return oidc_http_hdr_in_get_left_most_only(r, OIDC_HTTP_HDR_X_FORWARDED_PROTO, OIDC_STR_COMMA OIDC_STR_SPACE);
}

/*
 * obtain the X-Forwarded-Port header value from the HTTP request
 */
const char *oidc_http_hdr_in_x_forwarded_port_get(const request_rec *r) {
	return oidc_http_hdr_in_get_left_most_only(r, OIDC_HTTP_HDR_X_FORWARDED_PORT, OIDC_STR_COMMA OIDC_STR_SPACE);
}

/*
 * obtain the X-Forwarded-Host header value from the HTTP request
 */
const char *oidc_http_hdr_in_x_forwarded_host_get(const request_rec *r) {
	return oidc_http_hdr_in_get_left_most_only(r, OIDC_HTTP_HDR_X_FORWARDED_HOST, OIDC_STR_COMMA OIDC_STR_SPACE);
}

/*
 * obtain the Forwarded header value from the HTTP request
 */
const char *oidc_http_hdr_in_forwarded_get(const request_rec *r) {
	return oidc_http_hdr_in_get_left_most_only(r, OIDC_HTTP_HDR_FORWARDED, OIDC_STR_COMMA);
}

/*
 * obtain the Host header value from the HTTP request
 */
const char *oidc_http_hdr_in_host_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_HOST);
}

/*
 * obtain the traceparent header value from the HTTP request
 */
const char *oidc_http_hdr_in_traceparent_get(const request_rec *r) {
	return oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_TRACE_PARENT);
}

/*
 * set the Location header value in the HTTP response
 */
void oidc_http_hdr_out_location_set(const request_rec *r, const char *value) {
	oidc_http_hdr_out_set(r, OIDC_HTTP_HDR_LOCATION, value);
}

/*
 * obtain the Location header value from the HTTP response
 */
const char *oidc_http_hdr_out_location_get(const request_rec *r) {
	return oidc_http_hdr_out_get(r, OIDC_HTTP_HDR_LOCATION);
}

/*
 * obtain a specified value from the Forwarded header in the HTTP request
 */
const char *oidc_http_hdr_forwarded_get(const request_rec *r, const char *elem) {
	const char *value = NULL;
	char *ptr = NULL;
	const char *item = apr_psprintf(r->pool, "%s=", elem);
	value = oidc_http_hdr_in_forwarded_get(r);
	value = oidc_util_strcasestr(value, item);
	if (value) {
		value += _oidc_strlen(item);
		ptr = _oidc_strstr(value, ";");
		if (ptr)
			*ptr = '\0';
		ptr = _oidc_strstr(value, " ");
		if (ptr)
			*ptr = '\0';
	}
	return value ? apr_pstrdup(r->pool, value) : NULL;
}

/*
 * normalize a string for use as an HTTP Header Name.  Any invalid
 * characters (per http://tools.ietf.org/html/rfc2616#section-4.2 and
 * http://tools.ietf.org/html/rfc2616#section-2.2) are replaced with
 * a dash ('-') character.
 */
char *oidc_http_hdr_normalize_name(const request_rec *r, const char *str) {
	/* token = 1*<any CHAR except CTLs or separators>
	 * CTL = <any US-ASCII control character
	 *          (octets 0 - 31) and DEL (127)>
	 * separators = "(" | ")" | "<" | ">" | "@"
	 *              | "," | ";" | ":" | "\" | <">
	 *              | "/" | "[" | "]" | "?" | "="
	 *              | "{" | "}" | SP | HT */
	const char *separators = "()<>@,;:\\\"/[]?={} \t";

	char *ns = apr_pstrdup(r->pool, str);
	const size_t len = _oidc_strlen(ns);
	for (size_t i = 0; i < len; i++) {
		if (ns[i] < 32 || ns[i] == 127)
			ns[i] = '-';
		else if (strchr(separators, ns[i]) != NULL)
			ns[i] = '-';
	}
	return ns;
}

#define OIDC_TP_TRACE_ID_LEN 16

#define OIDC_TP_PARENT_ID_LEN 8

#define OIDC_TRACE_ID_LOG_VAR "OIDC_TRACE_ID"

/*
The following version-format definition is used for version 00.
version-format   = trace-id "-" parent-id "-" trace-flags
trace-id         = 32HEXDIGLC  ; 16 bytes array identifier. All zeroes forbidden
parent-id        = 16HEXDIGLC  ; 8 bytes array identifier. All zeroes forbidden
trace-flags      = 2HEXDIGLC   ; 8 bit flags. Currently, only one bit is used.
 */
void oidc_http_hdr_set_trace_parent(request_rec *r, const oidc_cfg_t *c, const char *span) {
	unsigned char trace_id[OIDC_TP_TRACE_ID_LEN];
	unsigned char parent_id[OIDC_TP_PARENT_ID_LEN];
	unsigned char trace_flags = 0;
	char *s_parent_id = "";
	char *s_trace_id = "";
	const char *v = NULL;
	int i = 0;
	const char *hostname = "localhost";
	const uint64_t P1 = 7;
	const uint64_t P2 = 31;
	uint64_t hash = P1;

	if (oidc_cfg_trace_parent_get(c) != OIDC_TRACE_PARENT_GENERATE)
		return;

	if (r->server->server_hostname)
		hostname = r->server->server_hostname;

	v = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_TRACE_ID);

	if (span == NULL) {
		_oidc_memset(parent_id, 0, OIDC_TP_PARENT_ID_LEN);
		_oidc_memcpy(parent_id, hostname,
			     _oidc_strlen(hostname) < OIDC_TP_PARENT_ID_LEN ? _oidc_strlen(hostname)
									    : OIDC_TP_PARENT_ID_LEN);
	} else {
		if (v == NULL)
			oidc_warn(r, "parameter \"span\" is set, but no \"trace-id\" [%s] found in the request state",
				  OIDC_REQUEST_STATE_TRACE_ID);
		else
			oidc_debug(r, "changing \"parent-id\" of current traceparent");
		for (const char *p = span; *p != 0; p++)
			hash = hash * P2 + *p;
		_oidc_memcpy(parent_id, &hash, OIDC_TP_PARENT_ID_LEN);
	}
	for (i = 0; i < OIDC_TP_PARENT_ID_LEN; i++)
		s_parent_id = apr_psprintf(r->pool, "%s%02x", s_parent_id, parent_id[i]);

	if (v == NULL) {
		if (oidc_util_rand_bytes(trace_id, OIDC_TP_TRACE_ID_LEN) != TRUE) {
			oidc_warn(r, "oidc_util_rand_bytes failed: no \"%s\" header will be set",
				  OIDC_HTTP_HDR_TRACE_PARENT);
			return;
		}
		for (i = 0; i < OIDC_TP_TRACE_ID_LEN; i++)
			s_trace_id = apr_psprintf(r->pool, "%s%02x", s_trace_id, trace_id[i]);
		oidc_util_request_state_set(r, OIDC_REQUEST_STATE_TRACE_ID, s_trace_id);
	} else {
		s_trace_id = apr_pstrdup(r->pool, v);
	}

	/* export the generated trace-id into the request notes and environment so log lines can be
	 * correlated per request with ErrorLogFormat %{OIDC_TRACE_ID}n and LogFormat %{OIDC_TRACE_ID}e */
	if (r->notes != NULL)
		apr_table_set(r->notes, OIDC_TRACE_ID_LOG_VAR, s_trace_id);
	if (r->subprocess_env != NULL)
		apr_table_set(r->subprocess_env, OIDC_TRACE_ID_LOG_VAR, s_trace_id);

	/* the generated trace is always recorded by this module (the trace-id is exported into the
	 * request notes/environment for log correlation above), so the W3C "sampled" flag is set
	 * unconditionally; before 2.4.20.4 it was set only when metrics collection was enabled */
	trace_flags = trace_flags | 0x01;

	oidc_http_hdr_in_set(r, OIDC_HTTP_HDR_TRACE_PARENT,
			     apr_psprintf(r->pool, "00-%s-%s-%02x", s_trace_id, s_parent_id, trace_flags));
}
