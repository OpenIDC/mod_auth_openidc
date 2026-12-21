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
 * what the module passes on to the application with the request: the claims, the tokens and the
 * remote user, and what it removes from the request first: headers it sets itself, which could otherwise
 * be spoofed, and its own cookies
 */

#include "handle/handle.h"
#include "http/http.h"
#include "names.h"
#include "util/appinfo.h"
#include "util/request_state.h"
#include "util/util.h"

/*
 * is the header name equivalent to one of the names that need scrubbing; the names are compared
 * as environment variable names, i.e. case-insensitive and with '-' and '_' (and any other
 * non-alphanumeric character) equal, because that is how the application may see them: an
 * exact lookup only matches the configured spelling, which leaves "x-remote-user" (HTTP/2
 * lowercases every header name) or "X_Remote_User" for "X-Remote-User" in place
 */
static int oidc_scrub_header_matches(const char *k, const apr_array_header_t *scrub) {
	for (int i = 0; (k != NULL) && (scrub != NULL) && (i < scrub->nelts); i++)
		if (oidc_util_strnenvcmp(k, APR_ARRAY_IDX(scrub, i, const char *), -1) == 0)
			return 1;
	return 0;
}

/*
 * clean any suspicious headers in the HTTP request sent by the user agent
 */
static void oidc_scrub_request_headers(request_rec *r, const char *claim_prefix, const apr_array_header_t *scrub) {

	const int prefix_len = claim_prefix ? (int)_oidc_strlen(claim_prefix) : 0;

	/* get an array representation of the incoming HTTP headers */
	const apr_array_header_t *const h = apr_table_elts(r->headers_in);

	/* table to keep the non-suspicious headers */
	apr_table_t *clean_headers = apr_table_make(r->pool, h->nelts);

	/* loop over the incoming HTTP headers */
	const apr_table_entry_t *const e = (const apr_table_entry_t *)h->elts;
	for (int i = 0; i < h->nelts; i++) {
		const char *const k = e[i].key;

		/* is this header's name equivalent to a header that needs scrubbing? */
		const int header_matches = oidc_scrub_header_matches(k, scrub);

		/*
		 * would this header be interpreted as a mod_auth_openidc attribute? Note
		 * that prefix_len will be zero if no attr_prefix is defined,
		 * so this will always be false. Also note that we do not
		 * scrub headers if the prefix is empty because every header
		 * would match.
		 */
		const int prefix_matches =
		    (k != NULL) && prefix_len && (oidc_util_strnenvcmp(k, claim_prefix, prefix_len) == 0);

		/*
		 * add to the clean_headers if non-suspicious, skip and report otherwise; the value is never
		 * logged, since it may be a claim or a token: in a sub-request or an internal redirect into a
		 * location with another configuration the headers are those that this module set for the
		 * request that it came from, which is why it is reported as suspicious only in an initial request
		 */
		if (!prefix_matches && !header_matches) {
			apr_table_addn(clean_headers, k, e[i].val);
		} else if (ap_is_initial_req(r)) {
			oidc_warn(r, "scrubbed suspicious request header (%s)", k);
		} else {
			oidc_debug(r, "scrubbed request header (%s) of a sub-request or internal redirect", k);
		}
	}

	/* overwrite the incoming headers with the cleaned result */
	r->headers_in = clean_headers;
}

/*
 * scrub all mod_auth_openidc related headers
 */
void oidc_pass_scrub_headers(request_rec *r) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	const char *prefix = oidc_cfg_claim_prefix_get(cfg);
	apr_array_header_t *hdrs = apr_array_make(r->pool, 4, sizeof(const char *));

	if (_oidc_strcmp(prefix, "") == 0) {
		apr_hash_t *white_listed_claims = oidc_cfg_white_listed_claims_get(cfg);
		if ((white_listed_claims != NULL) && (apr_hash_count(white_listed_claims) > 0)) {
			for (apr_hash_index_t *hi = apr_hash_first(r->pool, white_listed_claims); hi != NULL;
			     hi = apr_hash_next(hi)) {
				const void *name = NULL;
				apr_hash_this(hi, &name, NULL, NULL);
				APR_ARRAY_PUSH(hdrs, const char *) = (const char *)name;
			}
		} else {
			oidc_warn(r, "both " OIDCClaimPrefix " and " OIDCWhiteListedClaims
				     " are empty: this renders an insecure setup!");
		}
	}

	const char *authn_hdr = oidc_cfg_dir_authn_header_get(r);
	if (authn_hdr != NULL)
		APR_ARRAY_PUSH(hdrs, const char *) = authn_hdr;

	/* a name configured in OIDCPassUserInfoAs is passed as-is, i.e. without any prefix */
	const apr_array_header_t *pass_userinfo_as = oidc_cfg_dir_pass_userinfo_as_get(r);
	for (int i = 0; (pass_userinfo_as != NULL) && (i < pass_userinfo_as->nelts); i++) {
		const oidc_pass_user_info_as_t *p =
		    APR_ARRAY_IDX(pass_userinfo_as, i, const oidc_pass_user_info_as_t *);
		if ((p != NULL) && (p->name != NULL))
			APR_ARRAY_PUSH(hdrs, const char *) = p->name;
	}

	/*
	 * scrub all headers starting with OIDC_ first
	 */
	oidc_scrub_request_headers(r, OIDC_DEFAULT_HEADER_PREFIX, hdrs);

	/*
	 * then see if the claim headers need to be removed on top of that
	 * (i.e. the prefix does not start with the default OIDC_)
	 */
	if (_oidc_strstr(prefix, OIDC_DEFAULT_HEADER_PREFIX) != prefix) {
		oidc_scrub_request_headers(r, prefix, NULL);
	}
}

/*
 * return the configured cookie name that matches the leading "<name>=" portion of "cookie", or NULL when none matches
 */
static const char *oidc_strip_cookies_match(const char *cookie, const apr_array_header_t *strip) {
	for (int i = 0; i < strip->nelts; i++) {
		const char *name = APR_ARRAY_IDX(strip, i, const char *);
		size_t name_len = _oidc_strlen(name);
		if ((_oidc_strncmp(cookie, name, name_len) == 0) && (cookie[name_len] == OIDC_CHAR_EQUAL))
			return name;
	}
	return NULL;
}

/*
 * keep a cookie for the application/backend, unless it is one of the cookies to strip
 */
static void oidc_strip_cookies_keep(const request_rec *r, const char *cookie, const apr_array_header_t *strip,
				    apr_array_header_t *kept) {
	const char *matched = oidc_strip_cookies_match(cookie, strip);
	if (matched != NULL) {
		oidc_debug(r, "stripping: %s", matched);
		return;
	}
	if (kept->nelts > 0)
		APR_ARRAY_PUSH(kept, const char *) = OIDC_STR_SEMI_COLON OIDC_STR_SPACE;
	APR_ARRAY_PUSH(kept, const char *) = cookie;
}

/*
 * strip the session cookie from the headers sent to the application/backend
 */
void oidc_pass_strip_cookies(request_rec *r) {

	const apr_array_header_t *strip = oidc_cfg_dir_strip_cookies_get(r);
	char *cookies = apr_pstrdup(r->pool, oidc_http_hdr_in_cookie_get(r));

	if ((cookies == NULL) || (strip == NULL))
		return;

	oidc_debug(r, "looking for the following cookies to strip from cookie header: %s",
		   apr_array_pstrcat(r->pool, strip, OIDC_CHAR_COMMA));

	/* the cookies that are kept, joined once at the end: appending each one to the result so far copies all of
	 * it again for every cookie, i.e. takes memory quadratic in their number, gigabytes for a few header lines */
	apr_array_header_t *kept = apr_array_make(r->pool, 8, sizeof(const char *));
	char *ctx = NULL;
	const char *cookie = apr_strtok(cookies, OIDC_STR_SEMI_COLON, &ctx);
	while (cookie != NULL) {

		while (*cookie == OIDC_CHAR_SPACE)
			cookie++;

		/* an all-whitespace token would otherwise survive as an empty cookie segment in the result */
		if (*cookie != '\0')
			oidc_strip_cookies_keep(r, cookie, strip, kept);

		cookie = apr_strtok(NULL, OIDC_STR_SEMI_COLON, &ctx);
	}

	oidc_http_hdr_in_cookie_set(r, (kept->nelts > 0) ? apr_array_pstrcat(r->pool, kept, 0) : NULL);
}

/*
 * set the claims from a JSON object (c.q. id_token or user_info response) stored
 * in the session in to HTTP headers passed on to the application
 */
apr_byte_t oidc_pass_app_claims(request_rec *r, const oidc_cfg_t *cfg, oidc_json_t *claims) {

	oidc_appinfo_pass_in_t pass_in = oidc_cfg_dir_pass_info_in_get(r);

	// optimize performance when `OIDCPassClaimsAs none` is set
	if (pass_in == OIDC_APPINFO_PASS_NONE)
		return TRUE;

	/* set the resolved claims a HTTP headers for the application */
	if (claims != NULL)
		oidc_util_appinfo_set_all(r, claims, oidc_cfg_claim_prefix_get(cfg), oidc_cfg_claim_delimiter_get(cfg),
					  pass_in, oidc_cfg_dir_pass_info_encoding_get(r));

	return TRUE;
}

/*
 * copy the claims and id_token from the session to the request state
 */
void oidc_pass_tokens_to_request_state(request_rec *r, const oidc_session_t *session) {

	const oidc_json_t *id_token = oidc_session_get_idtoken_claims(r, session);
	const oidc_json_t *claims = oidc_session_get_userinfo_claims(r, session);
	const char *scope = oidc_session_get_scope(r, session);

	if (id_token != NULL)
		oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);

	if (claims != NULL)
		oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_CLAIMS, claims);

	if (scope != NULL)
		oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_SCOPE, scope);
}

/*
 * pass refresh_token, access_token and access_token_expires as headers/environment variables to the application
 */
void oidc_pass_session_tokens(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t extend_session,
			      apr_byte_t *needs_save) {

	oidc_appinfo_pass_in_t pass_in = oidc_cfg_dir_pass_info_in_get(r);
	oidc_appinfo_encoding_t encoding = oidc_cfg_dir_pass_info_encoding_get(r);

	/* set the refresh_token in the app headers/variables, if enabled for this location/directory */
	const char *refresh_token = oidc_session_get_refresh_token(r, session);
	if ((oidc_cfg_dir_pass_refresh_token_get(r) != 0) && (refresh_token != NULL)) {
		/* pass it to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_REFRESH_TOKEN, refresh_token, OIDC_DEFAULT_HEADER_PREFIX,
				      pass_in, encoding);
	}

	/* set the access_token in the app headers/variables */
	const char *access_token = oidc_session_get_access_token(r, session);
	if ((oidc_cfg_dir_pass_access_token_get(r) != 0) && access_token != NULL) {
		/* pass it to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_ACCESS_TOKEN, access_token, OIDC_DEFAULT_HEADER_PREFIX, pass_in,
				      encoding);
	}

	/* set the access_token type in the app headers/variables */
	const char *access_token_type = oidc_session_get_access_token_type(r, session);
	if ((oidc_cfg_dir_pass_access_token_get(r) != 0) && access_token_type != NULL) {
		/* pass it to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_ACCESS_TOKEN_TYPE, access_token_type, OIDC_DEFAULT_HEADER_PREFIX,
				      pass_in, encoding);
	}

	/* set the expiry timestamp in the app headers/variables */
	const char *access_token_expires = oidc_session_get_access_token_expires2str(r, session);
	if ((oidc_cfg_dir_pass_access_token_get(r) != 0) && access_token_expires != NULL) {
		/* pass it to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_ACCESS_TOKEN_EXP, access_token_expires,
				      OIDC_DEFAULT_HEADER_PREFIX, pass_in, encoding);
	}

	/* set the scope in the app headers/variables alongside of the access token, if enabled */
	const char *scope = oidc_session_get_scope(r, session);
	if ((oidc_cfg_dir_pass_access_token_get(r) != 0) && scope != NULL) {
		/* pass it to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_SCOPE, scope, OIDC_DEFAULT_HEADER_PREFIX, pass_in, encoding);
	}

	if (extend_session) {
		/*
		 * Limit inactivity updates to once per 10% of the timeout, capped at 60 seconds. This
		 * reduces writes but may expire a session by up to that interval earlier than expected.
		 */
		apr_time_t interval = apr_time_from_sec(oidc_cfg_session_inactivity_timeout_get(cfg));
		apr_time_t now = apr_time_now();
		apr_time_t slack = interval / 10;
		if (slack > apr_time_from_sec(60))
			slack = apr_time_from_sec(60);
		if (session->expiry - now < interval - slack) {
			session->expiry = now + interval;
			*needs_save = TRUE;
		}
	}

	// if this is a newly created session, we'll write it again to update the samesite setting on the session cookie
	if (oidc_session_get_session_new(r, session)) {
		*needs_save = TRUE;
		oidc_session_set_session_new(r, session, 0);
	}

	/* log message about session expiry */
	oidc_session_log_expires(r, "session inactivity timeout", session->expiry);
}

/*
 * get the r->user for this request based on the configuration for OIDC/OAuth
 */
apr_byte_t oidc_pass_remote_user(request_rec *r, const char *claim_name, const char *reg_exp, const char *replace,
				 const oidc_json_t *json, char **request_user) {

	/* get the claim value from the JSON object */
	const oidc_json_t *username = oidc_json_object_get(json, claim_name);
	if ((username == NULL) || (!oidc_json_is_string(username))) {
		oidc_warn(r, "JSON object did not contain a \"%s\" string", claim_name);
		return FALSE;
	}

	*request_user = apr_pstrdup(r->pool, oidc_json_string_value(username));

	if (reg_exp != NULL) {

		char *error_str = NULL;

		if (replace == NULL) {

			if (oidc_util_regexp_first_match(r->pool, *request_user, reg_exp, request_user, &error_str) ==
			    FALSE) {
				oidc_error(r, "oidc_util_regexp_first_match failed: %s", error_str);
				*request_user = NULL;
				return FALSE;
			}

		} else if (oidc_util_regexp_substitute(r->pool, *request_user, reg_exp, replace, request_user,
						       &error_str) == FALSE) {

			oidc_error(r, "oidc_util_regexp_substitute failed: %s", error_str);
			*request_user = NULL;
			return FALSE;
		}
	}

	return TRUE;
}
