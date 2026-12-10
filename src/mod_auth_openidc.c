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

/***************************************************************************
 * Copyright (C) 2017-2026 ZmartZone Holding BV
 * Copyright (C) 2013-2017 Ping Identity Corporation
 * All rights reserved.
 *
 * DISCLAIMER OF WARRANTIES:
 *
 * THE SOFTWARE PROVIDED HEREUNDER IS PROVIDED ON AN "AS IS" BASIS, WITHOUT
 * ANY WARRANTIES OR REPRESENTATIONS EXPRESS, IMPLIED OR STATUTORY; INCLUDING,
 * WITHOUT LIMITATION, WARRANTIES OF QUALITY, PERFORMANCE, NONINFRINGEMENT,
 * MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.  NOR ARE THERE ANY
 * WARRANTIES CREATED BY A COURSE OR DEALING, COURSE OF PERFORMANCE OR TRADE
 * USAGE.  FURTHERMORE, THERE ARE NO WARRANTIES THAT THE SOFTWARE WILL MEET
 * YOUR NEEDS OR BE FREE FROM ERRORS, OR THAT THE OPERATION OF THE SOFTWARE
 * WILL BE UNINTERRUPTED.  IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * Initially based on mod_auth_cas.c:
 * https://github.com/Jasig/mod_auth_cas
 *
 * Other code copied/borrowed/adapted:
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

#include "mod_auth_openidc.h"
#include "cfg/cache.h"
#include "cfg/check.h"
#include "cfg/dir.h"
#include "cfg/oauth.h"
#include "handle/handle.h"
#include "metadata.h"
#include "metrics.h"
#include "oauth.h"
#include "proto/proto.h"
#include "util/request_state.h"
#include "util/util.h"
#include "util/util_cfg.h"

#define OPENSSL_THREAD_DEFINES
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslconf.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#if (OPENSSL_VERSION_NUMBER < 0x01000000)
#define OPENSSL_NO_THREADID
#endif

#include <apr_portable.h>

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

		/* add to the clean_headers if non-suspicious, skip and report otherwise */
		if (!prefix_matches && !header_matches) {
			apr_table_addn(clean_headers, k, e[i].val);
		} else {
			oidc_warn(r, "scrubbed suspicious request header (%s: %.32s)", k, e[i].val);
		}
	}

	/* overwrite the incoming headers with the cleaned result */
	r->headers_in = clean_headers;
}

/*
 * scrub all mod_auth_openidc related headers
 */
void oidc_scrub_headers(request_rec *r) {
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
void oidc_strip_cookies(request_rec *r) {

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
 * check if s_json is valid provider metadata
 */
static apr_byte_t oidc_provider_validate_metadata_str(request_rec *r, oidc_cfg_t *c, const char *s_json,
						      oidc_json_t **j_provider, apr_byte_t decode_only) {

	if (oidc_json_decode_object(r, s_json, j_provider) == FALSE)
		return FALSE;

	if (decode_only == TRUE)
		return TRUE;

	/* check to see if it is valid metadata */
	if (oidc_metadata_provider_is_valid(r, c, *j_provider, NULL) == FALSE) {
		oidc_warn(r, "cache corruption detected: invalid metadata from url: %s",
			  oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(c)));
		oidc_json_decref(*j_provider);
		*j_provider = NULL;
		return FALSE;
	}

	return TRUE;
}

/*
 * return the static provider configuration, i.e. from a metadata URL or configuration primitives
 */
apr_byte_t oidc_provider_static_config(request_rec *r, oidc_cfg_t *c, oidc_provider_t **provider) {

	oidc_json_t *j_provider = NULL;
	char *s_json = NULL;

	/* see if we should configure a static provider based on external (cached) metadata */
	if ((oidc_cfg_metadata_dir_get(c) != NULL) ||
	    (oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(c)) == NULL)) {
		*provider = oidc_cfg_provider_get(c);
		return TRUE;
	}

	oidc_cache_get_provider(r, oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(c)), &s_json);

	if (s_json != NULL)
		oidc_provider_validate_metadata_str(r, c, s_json, &j_provider, TRUE);

	if (j_provider == NULL) {

		if (oidc_metadata_provider_retrieve(r, c, NULL,
						    oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(c)),
						    &j_provider, &s_json) == FALSE) {
			oidc_error(r, "could not retrieve metadata from url: %s",
				   oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(c)));
			return FALSE;
		}
		oidc_json_decref(j_provider);

		if (oidc_provider_validate_metadata_str(r, c, s_json, &j_provider, FALSE) == FALSE)
			return FALSE;

		oidc_cache_set_provider(
		    r, oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(c)), s_json,
		    apr_time_now() + apr_time_from_sec(oidc_cfg_provider_metadata_refresh_interval_get(c) <= 0
							   ? OIDC_CACHE_PROVIDER_METADATA_EXPIRY_DEFAULT
							   : oidc_cfg_provider_metadata_refresh_interval_get(c)));
	}

	*provider = oidc_cfg_provider_copy(r->pool, oidc_cfg_provider_get(c));

	if (oidc_metadata_provider_parse(r, c, j_provider, *provider) == FALSE) {
		oidc_error(r, "could not parse metadata from url: %s",
			   oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(c)));
		oidc_json_decref(j_provider);
		return FALSE;
	}

	oidc_json_decref(j_provider);

	return TRUE;
}

/*
 * return the oidc_provider_t struct for the specified issuer
 */
oidc_provider_t *oidc_get_provider_for_issuer(request_rec *r, oidc_cfg_t *c, const char *issuer,
					      apr_byte_t allow_discovery) {

	/* by default we'll assume that we're dealing with a single statically configured OP */
	oidc_provider_t *provider = NULL;
	if (oidc_provider_static_config(r, c, &provider) == FALSE)
		return NULL;

	/* if a metadata directory was configured, try and get the provider settings from there; there
	 * are none for a missing issuer, whose metadata file name cannot be derived */
	if ((oidc_cfg_metadata_dir_get(c) != NULL) &&
	    ((issuer == NULL) || (oidc_metadata_get(r, c, issuer, &provider, allow_discovery) == FALSE) ||
	     (provider == NULL))) {
		/* don't know nothing about this OP/issuer */
		oidc_error(r, "no provider metadata found for issuer \"%s\"", issuer);
		return NULL;
	}

	return provider;
}

/*
 * return the HTTP method being called: only for POST data persistence purposes
 */
const char *oidc_original_request_method(request_rec *r, oidc_cfg_t *cfg, apr_byte_t handle_discovery_response) {
	const char *method = OIDC_METHOD_GET;

	char *m = NULL;
	if ((handle_discovery_response == TRUE) && (oidc_util_url_matches_redirect_uri(r, cfg)) &&
	    (oidc_is_discovery_response(r, cfg))) {
		/* the method parameter is client-supplied: map it onto one of the known methods instead of
		 * storing an arbitrary value in the state */
		oidc_util_url_parameter_get(r, OIDC_DISC_RM_PARAM, &m);
		if (_oidc_strcmp(m, OIDC_METHOD_FORM_POST) == 0) {
			/*
			 * only the Discovery page that preserved the POST data sends "form_post": on a 3rd-party
			 * initiated SSO request it would make the browser POST to the target_link_uri after
			 * login, with the new session and from our own origin, turning a cross-site link into a
			 * same-origin POST that SameSite cookies and Origin checks no longer stop
			 */
			if (oidc_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY_CSRF) != NULL)
				method = OIDC_METHOD_FORM_POST;
			else
				oidc_warn(
				    r, "ignoring \"%s=%s\" on a Discovery response that did not pass CSRF validation",
				    OIDC_DISC_RM_PARAM, m);
		} else if ((m != NULL) && (_oidc_strcmp(m, OIDC_METHOD_GET) != 0))
			oidc_warn(r, "ignoring unknown \"%s\" parameter value: %s", OIDC_DISC_RM_PARAM, m);
	} else {

		/*
		 * if POST preserve is not enabled for this location, there's no point in preserving
		 * the method either which would result in POSTing empty data on return;
		 * so we revert to legacy behavior
		 */
		if (oidc_cfg_dir_preserve_post_get(r) == 0)
			return OIDC_METHOD_GET;

		const char *content_type = oidc_http_hdr_in_content_type_get(r);
		if ((r->method_number == M_POST) && (content_type != NULL) &&
		    (_oidc_strcmp(content_type, OIDC_HTTP_CONTENT_TYPE_FORM_ENCODED) == 0))
			method = OIDC_METHOD_FORM_POST;
	}

	oidc_debug(r, "return: %s", method);

	return method;
}

/*
 * set the claims from a JSON object (c.q. id_token or user_info response) stored
 * in the session in to HTTP headers passed on to the application
 */
apr_byte_t oidc_set_app_claims(request_rec *r, const oidc_cfg_t *cfg, oidc_json_t *claims) {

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
 * log message about max session duration
 */
void oidc_log_session_expires(request_rec *r, const char *msg, apr_time_t session_expires) {
	char buf[APR_RFC822_DATE_LEN + 1];
	apr_rfc822_date(buf, session_expires);
	oidc_debug(r, "%s: %s (in %" APR_TIME_T_FMT " secs from now)", msg, buf,
		   apr_time_sec(session_expires - apr_time_now()));
}

/*
 * see if this is a request that is capable of completing an authentication round trip to the Provider
 */
apr_byte_t oidc_is_auth_capable_request(const request_rec *r) {

	if ((oidc_http_hdr_in_x_requested_with_get(r) != NULL) &&
	    (_oidc_strnatcasecmp(oidc_http_hdr_in_x_requested_with_get(r), OIDC_HTTP_HDR_VAL_XML_HTTP_REQUEST) == 0))
		return FALSE;

	if ((oidc_http_hdr_in_sec_fetch_mode_get(r) != NULL) &&
	    (_oidc_strnatcasecmp(oidc_http_hdr_in_sec_fetch_mode_get(r), OIDC_HTTP_HDR_VAL_NAVIGATE) != 0))
		return FALSE;

	if ((oidc_http_hdr_in_sec_fetch_dest_get(r) != NULL) &&
	    (_oidc_strnatcasecmp(oidc_http_hdr_in_sec_fetch_dest_get(r), OIDC_HTTP_HDR_VAL_DOCUMENT) != 0))
		return FALSE;

	if ((oidc_http_hdr_in_accept_contains(r, OIDC_HTTP_CONTENT_TYPE_TEXT_HTML) == FALSE) &&
	    (oidc_http_hdr_in_accept_contains(r, OIDC_HTTP_CONTENT_TYPE_APP_XHTML_XML) == FALSE) &&
	    (oidc_http_hdr_in_accept_contains(r, OIDC_HTTP_CONTENT_TYPE_ANY) == FALSE))
		return FALSE;

	return TRUE;
}

/*
 * find out which action we need to take when encountering an unauthenticated request
 */
static int oidc_handle_unauthenticated_user(request_rec *r, oidc_cfg_t *c) {

	/* see if we've configured OIDCUnAuthAction for this path */
	switch (oidc_cfg_dir_unauth_action_get(r)) {
	case OIDC_UNAUTH_RETURN410:
		return HTTP_GONE;
	case OIDC_UNAUTH_RETURN407:
		return HTTP_PROXY_AUTHENTICATION_REQUIRED;
	case OIDC_UNAUTH_RETURN401:
		return HTTP_UNAUTHORIZED;
	case OIDC_UNAUTH_PASS:
		r->user = "";

		/*
		 * we're not going to pass information about an authenticated user to the application,
		 * but we do need to scrub the headers that mod_auth_openidc would set for security reasons
		 */
		oidc_scrub_headers(r);

		return OK;

	case OIDC_UNAUTH_AUTHENTICATE:

		/*
		 * exception handling: if this looks like a XMLHttpRequest call we
		 * won't redirect the user and thus avoid creating a state cookie
		 * for a non-browser (= Javascript) call that will never return from the OP
		 */
		if ((oidc_cfg_dir_unauth_expr_is_set(r) == FALSE) && (oidc_is_auth_capable_request(r) == FALSE))
			return HTTP_UNAUTHORIZED;
	}

	/*
	 * else: no session (regardless of whether it is main or sub-request),
	 * and we need to authenticate the user
	 */
	return oidc_request_authenticate_user(r, c, NULL, oidc_util_url_cur(r, oidc_cfg_x_forwarded_headers_get(c)),
					      NULL, NULL, NULL, oidc_cfg_dir_path_auth_request_params_get(r),
					      oidc_cfg_dir_path_scope_get(r));
}

/*
 * check if maximum session duration was exceeded
 */
static apr_byte_t oidc_check_max_session_duration(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, int *rc) {

	/* get the session expiry from the session data */
	apr_time_t session_expires = oidc_session_get_session_expires(r, session);

	/* check the expire timestamp against the current time */
	if (apr_time_now() > session_expires) {
		oidc_warn(r, "maximum session duration exceeded for user: %s", session->remote_user);
		oidc_session_kill(r, session);
		*rc = oidc_handle_unauthenticated_user(r, cfg);
		return FALSE;
	}

	/* log message about max session duration */
	oidc_log_session_expires(r, "session max lifetime", session_expires);

	*rc = OK;

	return TRUE;
}

/* Reject session cookies issued for another host sharing the cache or encryption key. */
apr_byte_t oidc_check_cookie_domain(request_rec *r, const oidc_cfg_t *cfg, const oidc_session_t *session) {
	const char *c_cookie_domain = oidc_cfg_cookie_domain_get(cfg)
					  ? oidc_cfg_cookie_domain_get(cfg)
					  : oidc_util_url_cur_host(r, oidc_cfg_x_forwarded_headers_get(cfg));
	const char *s_cookie_domain = oidc_session_get_cookie_domain(r, session);
	if ((s_cookie_domain == NULL) || (_oidc_strcasecmp(c_cookie_domain, s_cookie_domain) != 0)) {
		oidc_warn(r,
			  "aborting: detected attempt to play cookie against a different domain/host than issued for! "
			  "(issued=%s, current=%s)",
			  s_cookie_domain, c_cookie_domain);
		return FALSE;
	}

	return TRUE;
}

/*
 * get a handle to the provider configuration via the "issuer" stored in the session
 */
apr_byte_t oidc_get_provider_from_session(request_rec *r, oidc_cfg_t *c, const oidc_session_t *session,
					  oidc_provider_t **provider) {

	oidc_debug(r, "enter");

	/* get the issuer value from the session state */
	const char *issuer = oidc_session_get_issuer(r, session);
	if (issuer == NULL) {
		oidc_warn(r, "empty or invalid session: no issuer found");
		return FALSE;
	}

	/* get the provider info associated with the issuer value */
	oidc_provider_t *p = oidc_get_provider_for_issuer(r, c, issuer, FALSE);
	if (p == NULL) {
		oidc_error(r, "session corrupted: no provider found for issuer: %s", issuer);
		return FALSE;
	}

	*provider = p;

	return TRUE;
}

/*
 * copy the claims and id_token from the session to the request state
 */
static void oidc_copy_tokens_to_request_state(request_rec *r, const oidc_session_t *session) {

	const oidc_json_t *id_token = oidc_session_get_idtoken_claims(r, session);
	const oidc_json_t *claims = oidc_session_get_userinfo_claims(r, session);
	const char *scope = oidc_session_get_scope(r, session);

	if (id_token != NULL)
		oidc_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);

	if (claims != NULL)
		oidc_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_CLAIMS, claims);

	if (scope != NULL)
		oidc_request_state_set(r, OIDC_REQUEST_STATE_KEY_SCOPE, scope);
}

/*
 * pass refresh_token, access_token and access_token_expires as headers/environment variables to the application
 */
void oidc_session_pass_tokens(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t extend_session,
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
	oidc_log_session_expires(r, "session inactivity timeout", session->expiry);
}

/*
 * The "iss" claim tells the application which provider vouches for the other claims, so it must be the issuer that
 * the id_token was validated for. The name of a header or environment variable is case-insensitive and the claims
 * are passed in the order in which they come, so that an "iss" claim in the userinfo response, or a claim such as
 * "ISS" in either set, would replace it. If an issuer claim was passed, pass the validated one again.
 */
static void oidc_issuer_claim_pass(request_rec *r, const oidc_cfg_t *cfg, const oidc_session_t *session,
				   oidc_appinfo_pass_in_t pass_in, oidc_appinfo_encoding_t encoding) {
	const char *prefix = oidc_cfg_claim_prefix_get(cfg);
	const char *name = apr_pstrcat(r->pool, prefix, OIDC_CLAIM_ISS, NULL);
	int passed = OIDC_APPINFO_PASS_NONE;
	char *issuer = NULL;

	if ((pass_in & OIDC_APPINFO_PASS_HEADERS) && (apr_table_get(r->headers_in, name) != NULL))
		passed |= OIDC_APPINFO_PASS_HEADERS;
	if ((pass_in & OIDC_APPINFO_PASS_ENVVARS) && (apr_table_get(r->subprocess_env, name) != NULL))
		passed |= OIDC_APPINFO_PASS_ENVVARS;
	if (passed == OIDC_APPINFO_PASS_NONE)
		return;

	/* as it is in the id_token, or else the issuer of the provider that the session was created with */
	oidc_json_object_get_string(r->pool, oidc_session_get_idtoken_claims(r, session), OIDC_CLAIM_ISS, &issuer,
				    oidc_session_get_issuer(r, session));
	if (issuer != NULL)
		oidc_util_appinfo_set(r, OIDC_CLAIM_ISS, issuer, prefix, (oidc_appinfo_pass_in_t)passed, encoding);
}

static void oidc_idtoken_pass_as(request_rec *r, const oidc_cfg_t *cfg, const oidc_session_t *session,
				 oidc_appinfo_pass_in_t pass_in, oidc_appinfo_encoding_t encoding) {

	if (oidc_cfg_dir_pass_idtoken_as_get(r) & OIDC_PASS_IDTOKEN_OFF)
		return;

	if (oidc_cfg_dir_pass_idtoken_as_get(r) & OIDC_PASS_IDTOKEN_AS_CLAIMS) {
		/* set the id_token in the app headers */
		oidc_set_app_claims(r, cfg, oidc_session_get_idtoken_claims(r, session));
	}

	if (oidc_cfg_dir_pass_idtoken_as_get(r) & OIDC_PASS_IDTOKEN_AS_PAYLOAD) {
		/* pass the id_token JSON object to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_ID_TOKEN_PAYLOAD,
				      oidc_json_encode(r->pool, oidc_session_get_idtoken_claims(r, session),
						       OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT),
				      OIDC_DEFAULT_HEADER_PREFIX, pass_in, encoding);
	}

	if (oidc_cfg_dir_pass_idtoken_as_get(r) & OIDC_PASS_IDTOKEN_AS_SERIALIZED) {
		/* pass the compact serialized JWT to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_ID_TOKEN, oidc_session_get_idtoken(r, session),
				      OIDC_DEFAULT_HEADER_PREFIX, pass_in, encoding);
	}
}

/*
 * handle the case where we have identified an existing authentication session for a user
 */
/*
 * apply the configured action after a failed access-token or userinfo refresh in an existing
 * session: single logout, forced re-authentication, or a 502 towards the application
 */
static int oidc_handle_session_refresh_error(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session,
					     oidc_on_error_action_t action) {
	if (action == OIDC_ON_ERROR_LOGOUT)
		return oidc_logout_request(r, cfg, session,
					   oidc_util_url_abs(r, cfg, oidc_cfg_default_slo_url_get(cfg)), FALSE);
	if (action == OIDC_ON_ERROR_AUTH) {
		oidc_session_kill(r, session);
		return oidc_handle_unauthenticated_user(r, cfg);
	}
	return HTTP_BAD_GATEWAY;
}

static int oidc_handle_existing_session(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session,
					apr_byte_t extend_session, apr_byte_t *needs_save) {

	apr_byte_t rv = FALSE;
	int rc = OK;

	oidc_debug(r, "enter");

	/* set the user in the main request for further (incl. sub-request) processing */
	r->user = apr_pstrdup(r->pool, session->remote_user);
	oidc_debug(r, "set remote_user to \"%s\" in existing session \"%s\"", r->user,
		   oidc_session_id_fingerprint(r, session->uuid));

	/* get the header name in which the remote user name needs to be passed */
	const char *authn_header = oidc_cfg_dir_authn_header_get(r);

	oidc_appinfo_pass_in_t pass_in = oidc_cfg_dir_pass_info_in_get(r);
	oidc_appinfo_encoding_t encoding = oidc_cfg_dir_pass_info_encoding_get(r);

	/* verify current cookie domain against issued cookie domain */
	if (oidc_check_cookie_domain(r, cfg, session) == FALSE) {
		*needs_save = FALSE;
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_ERROR_COOKIE_DOMAIN);
		return HTTP_UNAUTHORIZED;
	}

	/*
	 * we're going to pass the information that we have to the application,
	 * but first we need to scrub the headers that we're going to use for security reasons
	 * NB: need it before oidc_check_max_session_duration since OIDCUnAuthAction pass may be set
	 */
	oidc_scrub_headers(r);

	/* check if the maximum session duration was exceeded */
	if (oidc_check_max_session_duration(r, cfg, session, &rc) == FALSE) {
		*needs_save = FALSE;
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_ERROR_EXPIRED);
		// NB: rc was set (e.g. to a 302 auth redirect) by the call to oidc_check_max_session_duration
		return rc;
	}

	if (extend_session) {

		/* if needed, refresh the access token */
		rv = oidc_refresh_access_token_when_due(r, cfg, session,
							oidc_cfg_dir_refresh_access_token_before_expiry_get(r),
							oidc_cfg_dir_refresh_access_token_interval_get(r), needs_save);
		if (rv == FALSE) {
			*needs_save = FALSE;
			oidc_debug(r, "dir_action_on_error_refresh: %d", oidc_cfg_dir_action_on_error_refresh_get(r));
			OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_ERROR_REFRESH_ACCESS_TOKEN);
			return oidc_handle_session_refresh_error(r, cfg, session,
								 oidc_cfg_dir_action_on_error_refresh_get(r));
		}

		/* if needed, refresh claims from the user info endpoint */
		rv = oidc_userinfo_refresh_claims(r, cfg, session, needs_save);
		if (rv == FALSE) {
			*needs_save = FALSE;
			oidc_debug(r, "action_on_userinfo_error: %d", oidc_cfg_action_on_userinfo_error_get(cfg));
			OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_ERROR_REFRESH_USERINFO);
			return oidc_handle_session_refresh_error(r, cfg, session,
								 oidc_cfg_action_on_userinfo_error_get(cfg));
		}
	}

	/* set the user authentication HTTP header if set and required */
	if ((r->user != NULL) && (authn_header != NULL))
		oidc_http_hdr_in_set(r, authn_header, r->user);

	/* copy id_token and claims from session to request state and obtain their values */
	oidc_copy_tokens_to_request_state(r, session);

	/* pass the at, rt and at expiry to the application, possibly update the session expiry */
	oidc_session_pass_tokens(r, cfg, session, extend_session, needs_save);

	/* pass ID token and claims */
	oidc_idtoken_pass_as(r, cfg, session, pass_in, encoding);
	/* pass userinfo claims */
	oidc_userinfo_pass_as(r, cfg, session, pass_in, encoding);
	/* neither set of claims decides which issuer the application is told about */
	oidc_issuer_claim_pass(r, cfg, session, pass_in, encoding);

	/* return "user authenticated" status */
	return OK;
}

/*
 * get the r->user for this request based on the configuration for OIDC/OAuth
 */
apr_byte_t oidc_get_remote_user(request_rec *r, const char *claim_name, const char *reg_exp, const char *replace,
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

#define OIDC_MAX_URL_LENGTH (8192 * 2)

/*
 * fill the err_str/err_desc out-params, log the error and return FALSE
 */
static apr_byte_t oidc_validate_redirect_url_fail(request_rec *r, char **err_str, char **err_desc, const char *str,
						  const char *desc) {
	*err_str = apr_pstrdup(r->pool, str);
	*err_desc = apr_pstrdup(r->pool, desc);
	oidc_error(r, "%s: %s", *err_str, *err_desc);
	return FALSE;
}

/*
 * verify the URL matches one of the OIDCRedirectURLsAllowed regexes
 */
static apr_byte_t oidc_validate_redirect_url_allowed(request_rec *r, apr_hash_t *allowed, const char *url,
						     char **err_str, char **err_desc) {
	const char *c_host = NULL;
	for (apr_hash_index_t *hi = apr_hash_first(NULL, allowed); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&c_host, NULL, NULL);
		if (oidc_util_regexp_first_match(r->pool, url, c_host, NULL, err_str) == TRUE)
			return TRUE;
	}
	return oidc_validate_redirect_url_fail(
	    r, err_str, err_desc, "URL not allowed",
	    apr_psprintf(r->pool, "value does not match the list of allowed redirect URLs: %s", url));
}

/*
 * verify the URL hostname matches the hostname of the current request
 */
static apr_byte_t oidc_validate_redirect_url_host(request_rec *r, const oidc_cfg_t *c, apr_uri_t *uri, char **err_str,
						  char **err_desc) {
	const char *c_host = oidc_util_url_cur_host(r, oidc_cfg_x_forwarded_headers_get(c));
	/* IPv6 literals need to be wrapped in brackets to compare with the current hostname */
	const char *url_ipv6_aware =
	    strchr(uri->hostname, ':') ? apr_pstrcat(r->pool, "[", uri->hostname, "]", NULL) : uri->hostname;
	if (_oidc_strcasecmp(c_host, url_ipv6_aware) == 0)
		return TRUE;
	return oidc_validate_redirect_url_fail(
	    r, err_str, err_desc, "Invalid Request",
	    apr_psprintf(r->pool, "URL value \"%s\" does not match the hostname of the current request \"%s\"",
			 apr_uri_unparse(r->pool, uri, 0), c_host));
}

/*
 * for hostname-less URLs, require the URL to be a safe relative path; NB: "/\" needs no check of its
 * own: the caller has already replaced every backslash with a forward slash, and apr_uri_parse reads
 * the resulting two forward slashes as the start of a network-path reference that carries a hostname,
 * so such a URL is subject to the host checks instead and never arrives here
 */
static apr_byte_t oidc_validate_redirect_url_relative(request_rec *r, const char *url, char **err_str,
						      char **err_desc) {
	if (_oidc_strstr(url, "/") != url)
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "Malformed URL",
		    apr_psprintf(
			r->pool,
			"No hostname was parsed and it does not seem to be relative, i.e starting with '/': %s", url));
	if (_oidc_strstr(url, "//") == url)
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "Malformed URL",
		    apr_psprintf(r->pool, "No hostname was parsed and starting with '//': %s", url));
	return TRUE;
}

/*
 * reject the URL when it contains characters used for HTTP header splitting or other smuggling tricks
 */
/*
 * substrings that must not occur in a URL that is redirected to: URL-smuggling and scheme-injection
 * vectors such as (percent-encoded) tab/slash/backslash separators, embedded scheme prefixes, and
 * CJK look-alike separator characters; each entry states whether it is matched case-insensitively
 */
static const struct {
	const char *needle;
	apr_byte_t case_insensitive;
} _oidc_redirect_url_illegal_substrings[] = {
    {"/%09", FALSE},  {"/%2f", TRUE},	 {"/\t", FALSE},	 {"/%68", FALSE},
    {"/http:", TRUE}, {"/https:", TRUE}, {"/javascript:", TRUE}, {"%01javascript:", TRUE},
    {"/〱", FALSE},   {"/〵", FALSE},	 {"/ゝ", FALSE},	 {"/ー", FALSE},
    {"/ｰ", FALSE},    {"/<", FALSE},	 {"/%5c", FALSE},	 {"/\\", FALSE},
    {NULL, FALSE},
};

static apr_byte_t oidc_validate_redirect_url_chars(request_rec *r, const char *url, char **err_str, char **err_desc) {
	if ((_oidc_strstr(url, "\n") != NULL) || (_oidc_strstr(url, "\r") != NULL))
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "Invalid URL",
		    apr_psprintf(r->pool, "URL value \"%s\" contains illegal \"\n\" or \"\r\" character(s)", url));

	for (int i = 0; _oidc_redirect_url_illegal_substrings[i].needle != NULL; i++) {
		const char *needle = _oidc_redirect_url_illegal_substrings[i].needle;
		const char *found = _oidc_redirect_url_illegal_substrings[i].case_insensitive
					? oidc_util_strcasestr(url, needle)
					: _oidc_strstr(url, needle);
		if (found != NULL)
			return oidc_validate_redirect_url_fail(
			    r, err_str, err_desc, "Invalid URL",
			    apr_psprintf(r->pool, "URL value \"%s\" contains illegal character(s)", url));
	}

	return TRUE;
}

/*
 * avoid cross site request forgery on the redirect_to_url
 */
apr_byte_t oidc_validate_redirect_url(request_rec *r, const oidc_cfg_t *c, const char *redirect_to_url,
				      oidc_redirect_url_scope_t scope, char **err_str, char **err_desc) {
	apr_uri_t uri;
	if (redirect_to_url == NULL)
		return oidc_validate_redirect_url_fail(r, err_str, err_desc, "Invalid URL", "URL value is NULL");
	if (_oidc_strlen(redirect_to_url) > OIDC_MAX_URL_LENGTH)
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "URL too long",
		    apr_psprintf(r->pool, "URL value exceeds the maximum length of %d bytes", OIDC_MAX_URL_LENGTH));
	char *url = apr_pstrdup(r->pool, redirect_to_url);

	// replace potentially harmful backslashes with forward slashes
	for (size_t i = 0; i < _oidc_strlen(url); i++)
		if (url[i] == '\\')
			url[i] = '/';

	if (apr_uri_parse(r->pool, url, &uri) != APR_SUCCESS)
		return oidc_validate_redirect_url_fail(r, err_str, err_desc, "Malformed URL",
						       apr_psprintf(r->pool, "not a valid URL value: %s", url));

	/* only http(s) URLs may be redirected to: a "javascript:" or "data:" URL that passes the host check would
	 * execute script when it ends up in a Javascript sink such as the POST-restore form action */
	if ((uri.scheme != NULL) && (_oidc_strnatcasecmp(uri.scheme, "https") != 0) &&
	    (_oidc_strnatcasecmp(uri.scheme, "http") != 0))
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "Invalid URL",
		    apr_psprintf(r->pool, "URL value \"%s\" has a scheme other than \"http\" or \"https\"", url));

	if (oidc_cfg_redirect_urls_allowed_get(c) != NULL) {
		if (oidc_validate_redirect_url_allowed(r, oidc_cfg_redirect_urls_allowed_get(c), url, err_str,
						       err_desc) == FALSE)
			return FALSE;
	} else if ((uri.hostname != NULL) && (scope == OIDC_REDIRECT_URL_SAME_HOST) &&
		   (oidc_validate_redirect_url_host(r, c, &uri, err_str, err_desc) == FALSE)) {
		return FALSE;
	}

	if ((uri.hostname == NULL) && (oidc_validate_redirect_url_relative(r, url, err_str, err_desc) == FALSE))
		return FALSE;

	/* validate the URL to prevent HTTP header splitting */
	return oidc_validate_redirect_url_chars(r, url, err_str, err_desc);
}

/*
 * return the Javascript code used to handle an Implicit grant type
 * i.e. that posts the data returned by the OP in the URL fragment to the OIDCRedirectURI
 */
static int oidc_javascript_implicit(request_rec *r, oidc_cfg_t *c) {

	oidc_debug(r, "enter");

	const char *java_script =
	    "    <script type=\"text/javascript\">\n"
	    "      function postOnLoad() {\n"
	    "        encoded = location.hash.substring(1).split('&');\n"
	    "        for (i = 0; i < encoded.length; i++) {\n"
	    "          encoded[i] = encoded[i].replace(/\\+/g, ' ');\n"
	    "          var n = encoded[i].indexOf('=');\n"
	    "          var input = document.createElement('input');\n"
	    "          input.type = 'hidden';\n"
	    "          input.name = decodeURIComponent(encoded[i].substring(0, n));\n"
	    "          input.value = decodeURIComponent(encoded[i].substring(n+1));\n"
	    "          document.forms[0].appendChild(input);\n"
	    "        }\n"
	    "        document.forms[0].action = window.location.href.substr(0, window.location.href.indexOf('#'));\n"
	    "        HTMLFormElement.prototype.submit.call(document.forms[0]);\n"
	    "      }\n"
	    "    </script>\n";

	const char *html_body = "    <p>Submitting...</p>\n"
				"    <form method=\"post\" action=\"\">\n"
				"      <p>\n"
				"        <input type=\"hidden\" name=\"" OIDC_PROTO_RESPONSE_MODE
				"\" value=\"" OIDC_PROTO_RESPONSE_MODE_FRAGMENT "\">\n"
				"      </p>\n"
				"    </form>\n";

	/* prepare HTML/Javascript page to be sent in the content handler */
	return oidc_util_html_content_prep(r, OIDC_REQUEST_STATE_KEY_HTML, "Submitting...", java_script, "postOnLoad()",
					   html_body);
}

/*
 * handle an authorization response from the OP using the Basic Client profile or a Hybrid flow
 */
static int oidc_redirect_uri_handle_response_redirect(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	return oidc_response_authorization_redirect(r, c, session);
}

/*
 * handle an authorization response using the fragment(+POST) response_mode with the Implicit Client profile
 */
static apr_byte_t oidc_redirect_uri_match_response_post(request_rec *r, oidc_cfg_t *c) {
	return oidc_proto_response_is_post(r, c);
}

/*
 * handle a response from the OP discovery page
 */
static int oidc_redirect_uri_handle_discovery_response(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	return oidc_discovery_response(r, c);
}

/*
 * pass the request on to the content handler; avoid:
 * "No authentication done but request not allowed without authentication"
 * by setting r->user
 */
static int oidc_redirect_uri_handle_in_content_handler(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	/* no authentication happened, so any OIDC_* headers on this request are the
	 * client's own and must not be passed on */
	oidc_scrub_headers(r);
	r->user = "";
	return OK;
}

/*
 * handle a request object by reference request
 */
static int oidc_redirect_uri_handle_request_uri(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	return oidc_request_uri(r, c);
}

/*
 * handle a request to invalidate the access token cache
 */
static int oidc_redirect_uri_handle_remove_at_cache(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	return oidc_revoke_at_cache_remove(r, c);
}

/*
 * handle a request to revoke a user session
 */
static int oidc_redirect_uri_handle_revoke_session(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	return oidc_revoke_session(r, c);
}

/*
 * release the session that was retained for the content handler when that did not get to free it
 */
static apr_status_t oidc_session_retained_cleanup(void *data) {
	oidc_session_t *session = (oidc_session_t *)data;
	if (session->state != NULL) {
		oidc_json_decref(session->state);
		session->state = NULL;
	}
	return APR_SUCCESS;
}

/*
 * handle a request to the info hook
 */
static int oidc_redirect_uri_handle_info(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	apr_byte_t needs_save = FALSE;
	char *s_extend_session = NULL;
	int rc = OK;

	oidc_util_url_parameter_get(r, OIDC_INFO_PARAM_EXTEND_SESSION, &s_extend_session);

	// need to establish user/claims for authorization purposes
	rc = oidc_handle_existing_session(
	    r, c, session, (s_extend_session == NULL) || (_oidc_strcmp(s_extend_session, "false") != 0), &needs_save);

	// retain this session across the authentication and content handler phases
	// by storing it in the request state; the content handler frees it, but it does not run when
	// the request is refused here or by an authorization check, so release it with the request
	apr_pool_userdata_set(session, OIDC_USERDATA_SESSION, oidc_session_retained_cleanup, r->pool);

	// record whether the session was modified and needs to be saved in the cache
	if (needs_save)
		oidc_request_state_set(r, OIDC_REQUEST_STATE_KEY_SAVE, "");

	return rc;
}

/*
 * match a "bare" request to the redirect URI, indicating implicit flow using the fragment response_mode
 */
static apr_byte_t oidc_redirect_uri_match_bare(request_rec *r, oidc_cfg_t *c) {
	return (r->args == NULL) || (_oidc_strcmp(r->args, "") == 0);
}

static int oidc_redirect_uri_handle_implicit(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	return oidc_javascript_implicit(r, c);
}

/* dispatch-table entry for one redirect_uri sub-feature */
typedef struct oidc_redirect_uri_dispatch_t {
	/* matches the request to this sub-feature; when NULL the request matches on the query parameter below */
	apr_byte_t (*match)(request_rec *r, oidc_cfg_t *c);
	/* query parameter that selects this sub-feature when match is NULL */
	const char *parameter;
	/* require an authenticated session, returning HTTP_UNAUTHORIZED (before counting) when there is none */
	apr_byte_t requires_auth;
	/* handles the matched request */
	int (*handle)(request_rec *r, oidc_cfg_t *c, oidc_session_t *session);
	/* metrics counter identifying this sub-feature */
	oidc_metrics_counter_type_t metric;
	/* add the authentication-response timing metric after handling */
	apr_byte_t timing;
} oidc_redirect_uri_dispatch_t;

/*
 * Ordered redirect_uri dispatch. Logout precedes POST authorization responses so back-channel
 * logout reaches its handler. The info hook precedes the requests that are left to the content
 * handler without a session (JWKs, DPoP), as it does there: a request that names one of those next
 * to "info" would otherwise get the session info without the session having been checked here.
 */
// clang-format off
static const oidc_redirect_uri_dispatch_t _oidc_redirect_uri_dispatch[] = {
    {oidc_proto_response_is_redirect, NULL, FALSE, oidc_redirect_uri_handle_response_redirect, OM_REDIRECT_URI_AUTHN_RESPONSE_REDIRECT, TRUE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_LOGOUT, FALSE, oidc_logout, OM_REDIRECT_URI_REQUEST_LOGOUT, FALSE},
    {oidc_redirect_uri_match_response_post, NULL, FALSE, oidc_response_authorization_post, OM_REDIRECT_URI_AUTHN_RESPONSE_POST, TRUE},
    {oidc_is_discovery_response, NULL, FALSE, oidc_redirect_uri_handle_discovery_response, OM_REDIRECT_URI_DISCOVERY_RESPONSE, FALSE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_INFO, TRUE, oidc_redirect_uri_handle_info, OM_REDIRECT_URI_REQUEST_INFO, FALSE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_JWKS, FALSE, oidc_redirect_uri_handle_in_content_handler, OM_REDIRECT_URI_REQUEST_JWKS, FALSE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_SESSION, FALSE, oidc_session_management, OM_REDIRECT_URI_REQUEST_SESSION, FALSE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_REFRESH, FALSE, oidc_refresh_token_request, OM_REDIRECT_URI_REQUEST_REFRESH, FALSE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_REQUEST_URI, FALSE, oidc_redirect_uri_handle_request_uri, OM_REDIRECT_URI_REQUEST_REQUEST_URI, FALSE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_REMOVE_AT_CACHE, FALSE, oidc_redirect_uri_handle_remove_at_cache, OM_REDIRECT_URI_REQUEST_REMOVE_AT_CACHE, FALSE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_REVOKE_SESSION, FALSE, oidc_redirect_uri_handle_revoke_session, OM_REDIRECT_URI_REQUEST_REVOKE_SESSION, FALSE},
    {NULL, OIDC_REDIRECT_URI_REQUEST_DPOP, FALSE, oidc_redirect_uri_handle_in_content_handler, OM_REDIRECT_URI_REQUEST_DPOP, FALSE},
    {oidc_redirect_uri_match_bare, NULL, FALSE, oidc_redirect_uri_handle_implicit, OM_REDIRECT_URI_AUTHN_RESPONSE_IMPLICIT, FALSE},
};
// clang-format on

/*
 * handle all requests to the redirect_uri
 */
int oidc_handle_redirect_uri_request(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {

	const oidc_redirect_uri_dispatch_t *entry = NULL;
	int rc = OK;

	OIDC_METRICS_TIMING_START(r, c);

	for (int i = 0; i < (int)(sizeof(_oidc_redirect_uri_dispatch) / sizeof(oidc_redirect_uri_dispatch_t)); i++) {

		entry = &_oidc_redirect_uri_dispatch[i];

		if (entry->match ? (entry->match(r, c) == FALSE)
				 : (oidc_util_url_has_parameter(r, entry->parameter) == FALSE))
			continue;

		if ((entry->requires_auth) && (session->remote_user == NULL))
			return HTTP_UNAUTHORIZED;

		OIDC_METRICS_COUNTER_INC(r, c, entry->metric);

		rc = entry->handle(r, c, session);

		if (entry->timing) {
			OIDC_METRICS_TIMING_ADD(r, c, OM_AUTHN_RESPONSE);
		}

		return rc;
	}

	/* this is not an authorization response or logout request */

	/* check for "error" response */
	if (oidc_util_url_has_parameter(r, OIDC_PROTO_ERROR)) {

		OIDC_METRICS_COUNTER_INC(r, c, OM_REDIRECT_URI_ERROR_PROVIDER);

		rc = oidc_response_authorization_redirect(r, c, session);

		return rc;
	}

	OIDC_METRICS_COUNTER_INC(r, c, OM_REDIRECT_URI_ERROR_INVALID);

	oidc_error(
	    r, "The OpenID Connect callback URL received an invalid request: %s; returning HTTP_INTERNAL_SERVER_ERROR",
	    r->args);

	/* something went wrong */
	return oidc_util_html_send_error(
	    r, "Invalid Request", apr_psprintf(r->pool, "The OpenID Connect callback URL received an invalid request"),
	    HTTP_INTERNAL_SERVER_ERROR);
}

/*
 * handle a request to the redirect URI: dispatch, optionally retain the session and free, then return rc
 */
static int oidc_check_userid_openidc_redirect_uri(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	int rc = oidc_handle_redirect_uri_request(r, c, session);

	/* see if the session needs to be retained for the content handler phase */
	oidc_session_t *retain = NULL;
	apr_pool_userdata_get((void **)&retain, OIDC_USERDATA_SESSION, r->pool);
	if (retain == NULL)
		oidc_session_free(r, session);

	return rc;
}

/*
 * handle an existing authenticated session: validate, persist if updated, free and strip cookies
 */
static int oidc_check_userid_openidc_existing_session(request_rec *r, oidc_cfg_t *c, oidc_session_t *session) {
	apr_byte_t needs_save = FALSE;
	int rc = oidc_handle_existing_session(r, c, session, TRUE, &needs_save);
	if ((rc == OK) && needs_save && (oidc_session_save(r, session, OIDC_SESSION_SAVE_UPDATE) == FALSE)) {
		oidc_warn(r, "error saving session");
		rc = HTTP_INTERNAL_SERVER_ERROR;
	}

	oidc_session_free(r, session);
	oidc_strip_cookies(r);

	return rc;
}

/*
 * main routine: handle OpenID Connect authentication
 */
static int oidc_check_userid_openidc(request_rec *r, oidc_cfg_t *c) {

	OIDC_METRICS_TIMING_START(r, c);

	if (oidc_util_url_redirect_uri(r, c) == NULL) {
		oidc_error(r, "configuration error: the authentication type is set to \"" OIDC_AUTH_TYPE_OPENID_CONNECT
			      "\" but " OIDCRedirectURI " has not been set");
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	/*
	 * NB: do not recycle r->user from r->main/r->prev on sub-requests or internal redirects:
	 * Apache core already does that when the per-directory configuration is identical and only
	 * runs this hook when it differs, in which case this location's authentication must be applied
	 */

	/* load the session from the request state; this will be a new "empty" session if no state exists */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* see if the initial request is to the redirect URI; this handles potential logout too */
	if (oidc_util_url_matches_redirect_uri(r, c) == TRUE)
		return oidc_check_userid_openidc_redirect_uri(r, c, session);

	/* initial request to non-redirect URI with an existing session */
	if (session->remote_user != NULL) {
		int rc = oidc_check_userid_openidc_existing_session(r, c, session);
		if (rc == OK) {
			OIDC_METRICS_TIMING_ADD(r, c, OM_SESSION_VALID);
		} else {
			OIDC_METRICS_COUNTER_INC(r, c, OM_SESSION_ERROR_GENERAL);
		}
		return rc;
	}

	oidc_session_free(r, session);

	/* no session and not an authorization or discovery response: default flow for unauthenticated users */
	return oidc_handle_unauthenticated_user(r, c);
}

/*
 * main routine: handle "mixed" OIDC/OAuth authentication
 */
static int oidc_check_mixed_userid_oauth(request_rec *r, oidc_cfg_t *c) {

	/* get the bearer access token from the Authorization header */
	const char *access_token = NULL;
	if (oidc_oauth_get_bearer_token(r, &access_token) == TRUE) {

		r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_OAUTH20);
		return oidc_oauth_check_userid(r, c, access_token);
	}

	if (r->method_number == M_OPTIONS) {
		/* see the identical case in oidc_oauth_check_userid(): a CORS preflight is let
		 * through unauthenticated, so its OIDC_* headers are the client's own */
		oidc_scrub_headers(r);
		r->user = "";
		return OK;
	}

	/* no bearer token found: then treat this as a regular OIDC browser request */
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);
	return oidc_check_userid_openidc(r, c);
}

int oidc_fixups(request_rec *r) {
	oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	if (oidc_enabled(r, c) == TRUE) {
		OIDC_METRICS_TIMING_REQUEST_ADD(r, c, OM_MOD_AUTH_OPENIDC);
		return OK;
	}
	return DECLINED;
}

/*
 * generic Apache authentication hook for this module: dispatches to OpenID Connect or OAuth 2.0 specific routines
 */
int oidc_check_user_id(request_rec *r) {

	oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	int rv = DECLINED;

	OIDC_METRICS_TIMING_REQUEST_START(r, c);

	/* log some stuff about the incoming HTTP request */
	oidc_debug(r, "incoming request: \"%s?%s\", ap_is_initial_req(r)=%d", r->parsed_uri.path,
		   oidc_http_redact_body_for_log(r, r->args), ap_is_initial_req(r));

	if (oidc_enabled(r, c) == FALSE) {
		OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHTYPE_DECLINED);
		return DECLINED;
	}

	oidc_util_set_trace_parent(r, c, NULL);

	OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHTYPE_MOD_AUTH_OPENIDC);

	/* see if we've configured OpenID Connect user authentication for this request */
	if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_CONNECT) == 0) {

		OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHTYPE_OPENID_CONNECT);
		r->ap_auth_type = apr_pstrdup(r->pool, ap_auth_type(r));
		rv = oidc_check_userid_openidc(r, c);

		/* see if we've configured OAuth 2.0 access control for this request */
	} else if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_OAUTH20) == 0) {

		OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHTYPE_OAUTH20);
		r->ap_auth_type = apr_pstrdup(r->pool, ap_auth_type(r));
		rv = oidc_oauth_check_userid(r, c, NULL);

		/* see if we've configured "mixed mode" for this request */
	} else if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_BOTH) == 0) {

		OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHTYPE_AUTH_OPENIDC);
		rv = oidc_check_mixed_userid_oauth(r, c);
	}

	return rv;
}

/*
 * check of mod_auth_openidc needs to handle this request
 */
apr_byte_t oidc_enabled(request_rec *r, oidc_cfg_t *c) {

	if (ap_auth_type(r) == NULL)
		return FALSE;

	if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_CONNECT) == 0)
		return TRUE;

	if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_OAUTH20) == 0)
		return TRUE;

	if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_BOTH) == 0)
		return TRUE;

	return FALSE;
}

/*
 * SSL initialization magic copied from mod_auth_cas
 */
#if ((OPENSSL_VERSION_NUMBER < 0x10100000) && defined(OPENSSL_THREADS) && APR_HAS_THREADS)

static apr_thread_mutex_t **ssl_locks;
static int ssl_num_locks;

static void oidc_ssl_locking_callback(int mode, int type, const char *file, int line) {
	if (type < ssl_num_locks) {
		if (mode & CRYPTO_LOCK)
			apr_thread_mutex_lock(ssl_locks[type]);
		else
			apr_thread_mutex_unlock(ssl_locks[type]);
	}
}

#ifdef OPENSSL_NO_THREADID
static unsigned long oidc_ssl_id_callback(void) {
	return (unsigned long)apr_os_thread_current();
}
#else
static void oidc_ssl_id_callback(CRYPTO_THREADID *id) {
	CRYPTO_THREADID_set_numeric(id, (unsigned long)apr_os_thread_current());
}
#endif /* OPENSSL_NO_THREADID */

#endif /* defined(OPENSSL_THREADS) && APR_HAS_THREADS */

/*
 * cleanup resources allocated in a process
 */
static apr_status_t oidc_process_cleanup(void *data) {

	server_rec *sp = (server_rec *)data;
	while (sp != NULL) {
		oidc_cfg_t *cfg = (oidc_cfg_t *)ap_get_module_config(sp->module_config, &auth_openidc_module);
		oidc_cfg_process_cleanup(cfg, sp);
		sp = sp->next;
	}

#if ((OPENSSL_VERSION_NUMBER < 0x10100000) && defined(OPENSSL_THREADS) && APR_HAS_THREADS)
	if (CRYPTO_get_locking_callback() == oidc_ssl_locking_callback)
		CRYPTO_set_locking_callback(NULL);
#ifdef OPENSSL_NO_THREADID
	if (CRYPTO_get_id_callback() == oidc_ssl_id_callback)
		CRYPTO_set_id_callback(NULL);
#else
	if (CRYPTO_THREADID_get_callback() == oidc_ssl_id_callback)
		CRYPTO_THREADID_set_callback(NULL);
#endif /* OPENSSL_NO_THREADID */

#endif /* (OPENSSL_VERSION_NUMBER < 0x10100000) && defined (OPENSSL_THREADS) && APR_HAS_THREADS */

	EVP_cleanup();
	oidc_http_cleanup();

	ap_log_error(APLOG_MARK, APLOG_INFO, 0, (server_rec *)data, "%s - shutdown", NAMEVERSION);

	return APR_SUCCESS;
}

/*
 * handler that is called (twice) after the configuration phase; check if everything is OK
 */
static int oidc_post_config(apr_pool_t *pool, apr_pool_t *p1, apr_pool_t *p2, server_rec *s) {
	const char *userdata_key = "oidc_post_config";
	void *data = NULL;

	/* Since the post_config hook is invoked twice (once
	 * for 'sanity checking' of the config and once for
	 * the actual server launch, we have to use a hack
	 * to not run twice
	 */
	apr_pool_userdata_get(&data, userdata_key, s->process->pool);
	if (data == NULL) {
		apr_pool_userdata_set((const void *)1, userdata_key, apr_pool_cleanup_null, s->process->pool);
		return OK;
	}

#ifdef USE_MEMCACHE
#define _OIDC_USE_MEMCACHE "yes"
#else
#define _OIDC_USE_MEMCACHE "no"
#endif

#ifdef USE_LIBHIREDIS
#define _OIDC_USE_REDIS "yes"
#else
#define _OIDC_USE_REDIS "no"
#endif

#ifdef USE_LIBJQ
#define _OIDC_USE_JQ "yes"
#else
#define _OIDC_USE_JQ "no"
#endif

	ap_log_error(APLOG_MARK, APLOG_INFO, 0, s,
		     "%s - init - cjose %s, %s, EC=%s, GCM=%s, Memcache=%s, Redis=%s, JQ=%s", NAMEVERSION,
		     oidc_jose_version(), oidc_util_openssl_version(s->process->pool),
		     OIDC_JOSE_EC_SUPPORT ? "yes" : "no", OIDC_JOSE_GCM_SUPPORT ? "yes" : "no", _OIDC_USE_MEMCACHE,
		     _OIDC_USE_REDIS, _OIDC_USE_JQ);

	if (oidc_util_key_fips_enabled() == TRUE)
		ap_log_error(APLOG_MARK, APLOG_INFO, 0, s,
			     "%s - OpenSSL operates in FIPS mode: an " OIDCCryptoPassphrase
			     " of fewer than %d characters is refused",
			     NAMEVERSION, OIDC_UTIL_KEY_FIPS_PASSPHRASE_LEN_MIN);

	oidc_http_init();

#if ((OPENSSL_VERSION_NUMBER < 0x10100000) && defined(OPENSSL_THREADS) && APR_HAS_THREADS)
	ssl_num_locks = CRYPTO_num_locks();
	ssl_locks = apr_pcalloc(s->process->pool, ssl_num_locks * sizeof(*ssl_locks));

	int i;
	for (i = 0; i < ssl_num_locks; i++)
		apr_thread_mutex_create(&(ssl_locks[i]), APR_THREAD_MUTEX_DEFAULT, s->process->pool);

#ifdef OPENSSL_NO_THREADID
	if (CRYPTO_get_locking_callback() == NULL && CRYPTO_get_id_callback() == NULL) {
		CRYPTO_set_locking_callback(oidc_ssl_locking_callback);
		CRYPTO_set_id_callback(oidc_ssl_id_callback);
	}
#else
	if (CRYPTO_get_locking_callback() == NULL && CRYPTO_THREADID_get_callback() == NULL) {
		CRYPTO_set_locking_callback(oidc_ssl_locking_callback);
		CRYPTO_THREADID_set_callback(oidc_ssl_id_callback);
	}
#endif /* OPENSSL_NO_THREADID */

#endif /* (OPENSSL_VERSION_NUMBER < 0x10100000) && defined (OPENSSL_THREADS) && APR_HAS_THREADS */

	apr_pool_cleanup_register(pool, s, oidc_process_cleanup, apr_pool_cleanup_null);

	/* must come after the oidc_process_cleanup registration: pool cleanups run last-in-first-out
	 * and the pooled easy handles have to be cleaned up before that cleanup's
	 * curl_global_cleanup() tears down libcurl underneath them */
	oidc_http_curl_pool_init(pool);

	if (oidc_cfg_dir_post_config(s) != OK)
		return HTTP_INTERNAL_SERVER_ERROR;

	server_rec *sp = s;
	while (sp != NULL) {
		oidc_cfg_t *cfg = (oidc_cfg_t *)ap_get_module_config(sp->module_config, &auth_openidc_module);
		if (oidc_cfg_post_config(pool, cfg, sp) != OK)
			return HTTP_INTERNAL_SERVER_ERROR;
		sp = sp->next;
	}

	return oidc_cfg_check_vhosts(pool, s);
}

static const authz_provider oidc_authz_claim_provider = {
    &oidc_authz_24_checker_claim,
    &oidc_authz_24_parse_config,
};
#ifdef USE_LIBJQ
static const authz_provider oidc_authz_claims_expr_provider = {
    &oidc_authz_24_checker_claims_expr,
    NULL,
};
#endif

/*
 * initialize cache context in child process if required
 */
static void oidc_child_init(apr_pool_t *p, server_rec *s) {
	server_rec *sp = s;
	/* drop any curl handles inherited over fork(): their connections share descriptors and
	 * TLS state with the parent process */
	oidc_http_curl_pool_child_init();
#if (OPENSSL_VERSION_NUMBER < 0x10101000L)
	/* OpenSSL 1.1.1 and later reseed their random number generator after a fork by themselves; before that the
	 * processes that inherited one state differ only in what is mixed into each output, the process id above
	 * all, and a later child can be given the process id of an earlier one */
	if (RAND_poll() != 1)
		oidc_swarn(s, "RAND_poll failed: the random number generator of this process was not reseeded");
#endif
	while (sp != NULL) {
		const oidc_cfg_t *cfg = (oidc_cfg_t *)ap_get_module_config(sp->module_config, &auth_openidc_module);
		oidc_cfg_child_init(p, cfg, sp);
		sp = sp->next;
	}
}

static const char oidcFilterName[] = "oidc_filter_in_filter";

/*
 * add filter for inserting POST data
 */
static void oidc_filter_in_insert_filter(request_rec *r) {

	oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	if (oidc_enabled(r, c) == FALSE)
		return;

	if (ap_is_initial_req(r) == 0)
		return;

	apr_table_t *userdata_post_params = NULL;
	apr_pool_userdata_get((void **)&userdata_post_params, OIDC_USERDATA_POST_PARAMS_KEY, r->pool);
	if (userdata_post_params == NULL)
		return;

	ap_add_input_filter(oidcFilterName, NULL, r, r->connection);
}

typedef struct oidc_filter_in_context {
	apr_bucket_brigade *pbbTmp;
	apr_size_t nbytes;
} oidc_filter_in_context;

/*
 * append a bucket with the captured POST parameters as form-encoded data to the brigade and
 * update the Content-Length request header accordingly; no-op if there are no captured parameters
 */
static void oidc_filter_in_filter_append_post_params(ap_filter_t *f, apr_bucket_brigade *brigade,
						     oidc_filter_in_context *ctx) {

	apr_table_t *userdata_post_params = NULL;
	apr_pool_userdata_get((void **)&userdata_post_params, OIDC_USERDATA_POST_PARAMS_KEY, f->r->pool);
	if (userdata_post_params == NULL)
		return;

	const char *buf = apr_psprintf(f->r->pool, "%s%s", ctx->nbytes > 0 ? "&" : "",
				       oidc_http_form_encoded_data(f->r, userdata_post_params));
	apr_bucket *b_out = apr_bucket_heap_create(buf, _oidc_strlen(buf), 0, f->r->connection->bucket_alloc);

	APR_BRIGADE_INSERT_TAIL(brigade, b_out);

	ctx->nbytes += _oidc_strlen(buf);

	if (oidc_http_hdr_in_content_length_get(f->r) != NULL)
		oidc_http_hdr_in_set(f->r, OIDC_HTTP_HDR_CONTENT_LENGTH,
				     apr_psprintf(f->r->pool, "%ld", (long)ctx->nbytes));

	apr_pool_userdata_set(NULL, OIDC_USERDATA_POST_PARAMS_KEY, NULL, f->r->pool);
}

/*
 * execute filter for inserting POST data
 */
static apr_status_t oidc_filter_in_filter(ap_filter_t *f, apr_bucket_brigade *brigade, ap_input_mode_t mode,
					  apr_read_type_e block, apr_off_t nbytes) {
	oidc_filter_in_context *ctx = NULL;
	apr_bucket *b_in = NULL;
	apr_status_t rc = APR_SUCCESS;

	if (!(ctx = f->ctx)) {
		ctx = apr_palloc(f->r->pool, sizeof *ctx);
		f->ctx = ctx;
		ctx->pbbTmp = apr_brigade_create(f->r->pool, f->r->connection->bucket_alloc);
		ctx->nbytes = 0;
	}

	if (APR_BRIGADE_EMPTY(ctx->pbbTmp)) {
		rc = ap_get_brigade(f->next, ctx->pbbTmp, mode, block, nbytes);

		if (mode == AP_MODE_EATCRLF || rc != APR_SUCCESS)
			return rc;
	}

	while (!APR_BRIGADE_EMPTY(ctx->pbbTmp)) {

		b_in = APR_BRIGADE_FIRST(ctx->pbbTmp);
		APR_BUCKET_REMOVE(b_in);

		if (APR_BUCKET_IS_EOS(b_in)) {
			oidc_filter_in_filter_append_post_params(f, brigade, ctx);
			APR_BRIGADE_INSERT_TAIL(brigade, b_in);
			break;
		}

		APR_BRIGADE_INSERT_TAIL(brigade, b_in);
		ctx->nbytes += b_in->length;
	}

	return rc;
}

/*
 * register our authentication and authorization functions
 */
static void oidc_register_hooks(apr_pool_t *pool) {
	oidc_pre_config_init();
	ap_hook_post_config(oidc_post_config, NULL, NULL, APR_HOOK_LAST);
	ap_hook_child_init(oidc_child_init, NULL, NULL, APR_HOOK_MIDDLE);
	ap_hook_fixups(oidc_fixups, NULL, NULL, APR_HOOK_MIDDLE);
	/*
	 * the content handler must run before any other: authentication and authorization let requests through
	 * with r->user set to "" when the response is produced here instead (Discovery page, POST authentication
	 * request, POST preservation, step-up authentication), so a handler running before this one, such as
	 * mod_cache's with CacheQuickHandler Off or a mod_lua LuaMapHandler, would serve the protected content to
	 * an unauthenticated or unauthorized user; the successor constraints take precedence over the order
	 */
	static const char *const contentSucc[] = {"mod_proxy.c", "mod_cache.c", "mod_lua.c", NULL};
	ap_hook_handler(oidc_content_handler, NULL, contentSucc, APR_HOOK_REALLY_FIRST);
	ap_hook_insert_filter(oidc_filter_in_insert_filter, NULL, NULL, APR_HOOK_MIDDLE);
	ap_register_input_filter(oidcFilterName, oidc_filter_in_filter, NULL, AP_FTYPE_RESOURCE);
	ap_hook_check_authn(oidc_check_user_id, NULL, NULL, APR_HOOK_MIDDLE, AP_AUTH_INTERNAL_PER_CONF);
	ap_register_auth_provider(pool, AUTHZ_PROVIDER_GROUP, OIDC_REQUIRE_CLAIM_NAME, "0", &oidc_authz_claim_provider,
				  AP_AUTH_INTERNAL_PER_CONF);
#ifdef USE_LIBJQ
	ap_register_auth_provider(pool, AUTHZ_PROVIDER_GROUP, OIDC_REQUIRE_CLAIMS_EXPR_NAME, "0",
				  &oidc_authz_claims_expr_provider, AP_AUTH_INTERNAL_PER_CONF);
#endif
}

// clang-format off
module AP_MODULE_DECLARE_DATA auth_openidc_module = {
    STANDARD20_MODULE_STUFF,
	oidc_cfg_dir_config_create,
	oidc_cfg_dir_config_merge,
	oidc_cfg_server_create,
	oidc_cfg_server_merge,
	oidc_cfg_cmds,
	oidc_register_hooks
};
// clang-format on
