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
 * Copyright (C) 2017-2027 ZmartZone Holding BV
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
 * The OAuth 2.0 resource server: the access token of a request, validated by introspection
 * (oauth_introspect.c) or as a JWT (oauth_jwt.c) and cached (oauth_cache.c), and the user that it stands for
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "cfg/oauth.h"
#include "cache/cache.h"
#include "cfg/dir.h"
#include "handle/handle.h"
#include "handle/oauth.h"
#include "http/http.h"
#include "metadata/metadata.h"
#include "metrics/metrics.h"
#include "proto/proto.h"
#include "session/session.h"
#include "util/appinfo.h"
#include "util/request_state.h"
#include "util/url.h"
#include "util/util.h"

#include <apr_lib.h>

/*
 * retrieve the OAuth 2.0 metadata discovery document from the specified URL
 */
apr_byte_t oidc_oauth_metadata_provider_retrieve(request_rec *r, const oidc_cfg_t *cfg, const char *url,
						 oidc_json_t **j_metadata, char **response) {

	/* get provider metadata from the specified URL with the specified parameters */
	oidc_http_options_t opts = oidc_http_options_short(r, cfg, oidc_cfg_oauth_ssl_validate_server_get(cfg));
	if (oidc_http_get(r, url, NULL, &opts, response) == FALSE)
		return FALSE;

	/* decode and see if it is not an error response somehow */
	if (oidc_json_decode_and_check_error(r, *response, j_metadata) == FALSE) {
		oidc_error(r, "JSON parsing of retrieved Discovery document failed");
		return FALSE;
	}

	return TRUE;
}

/*
 * Return the shared configuration or a request-scoped copy containing metadata endpoints.
 * Request-pool strings must never be stored in the shared server configuration.
 */
oidc_cfg_t *oidc_oauth_provider_config(request_rec *r, oidc_cfg_t *cfg) {

	oidc_json_t *j_provider = NULL;
	char *s_json = NULL;
	oidc_cfg_t *rc = NULL;
	const char *metadata_url = oidc_cfg_oauth_metadata_url_get(cfg);

	/* see if we should configure a static provider based on external (cached) metadata */
	if (metadata_url == NULL)
		return cfg;

	/* the key says how the server of that URL is validated, as for the metadata of an OpenID Connect provider */
	const char *key = oidc_http_cache_key(r->pool, cfg, metadata_url, oidc_cfg_oauth_ssl_validate_server_get(cfg));

	oidc_cache_get_oauth_provider(r, key, &s_json);

	if (s_json == NULL) {

		if (oidc_oauth_metadata_provider_retrieve(r, cfg, metadata_url, &j_provider, &s_json) == FALSE) {
			oidc_error(r, "could not retrieve metadata from url: %s", metadata_url);
			return cfg;
		}

		int refresh_interval = oidc_cfg_provider_metadata_refresh_interval_get(cfg);
		oidc_cache_set_oauth_provider(r, key, s_json,
					      apr_time_now() +
						  apr_time_from_sec(refresh_interval <= 0
									? OIDC_CACHE_PROVIDER_METADATA_EXPIRY_DEFAULT
									: refresh_interval));

	} else {
		oidc_json_decode_object(r, s_json, &j_provider);
	}

	/* parse into a private per-request view; on failure fall back to the (unmutated) shared config */
	rc = oidc_cfg_request_view(r->pool, cfg);
	if (oidc_metadata_oauth_provider_parse(r, rc, j_provider) == FALSE) {
		oidc_error(r, "could not parse metadata from url: %s", metadata_url);
		rc = cfg;
	}

	if (j_provider)
		oidc_json_decref(j_provider);

	return rc;
}

/*
 * extract the password portion of a base64-encoded Basic auth value (treated as token)
 */
static const char *oidc_oauth_token_from_basic(request_rec *r, const char *auth_line) {
	char *decoded_line = NULL;
	int decoded_len = 0;

	if (oidc_util_base64_decode(r->pool, auth_line, &decoded_line, &decoded_len) != NULL)
		return NULL;
	decoded_line[decoded_len] = '\0';
	if (strchr(decoded_line, ':') == NULL)
		return NULL;

	/* Strip the username and colon and take just the password */
	ap_getword_nulls(r->pool, (const char **)&decoded_line, ':');
	return decoded_line;
}

/*
 * extract the bearer token from the Authorization header (Bearer or Basic scheme)
 */
static const char *oidc_oauth_token_from_auth_header(request_rec *r, oidc_oauth_accept_token_in_t accept_token_in) {
	const char *auth_line = oidc_http_hdr_in_authorization_get(r);
	const char *token = NULL;
	const char *scheme = NULL;

	if (auth_line == NULL)
		return NULL;

	oidc_debug(r, "authorization header found");
	scheme = ap_getword(r->pool, &auth_line, ' ');

	if ((_oidc_strnatcasecmp(scheme, OIDC_PROTO_BEARER) == 0) &&
	    (accept_token_in & OIDC_OAUTH_ACCEPT_TOKEN_IN_HEADER)) {
		while (apr_isspace(*auth_line))
			auth_line++;
		return apr_pstrdup(r->pool, auth_line);
	}

	if ((_oidc_strnatcasecmp(scheme, OIDC_PROTO_BASIC) == 0) &&
	    (accept_token_in & OIDC_OAUTH_ACCEPT_TOKEN_IN_BASIC)) {
		token = oidc_oauth_token_from_basic(r, auth_line);
		if (token != NULL)
			return token;
	}

	/* a header of one word has no scheme: that word is the credential then, and it is not logged as it is */
	oidc_warn(r, "client used unsupported authentication scheme: %s",
		  (*auth_line != '\0') ? scheme : oidc_http_log_mask_value(r, scheme));
	return NULL;
}

/* RFC 6750 permits the access token in exactly one location, so reject a repeated one */
static const char *const OIDC_OAUTH_NO_REPEAT[] = {OIDC_PROTO_ACCESS_TOKEN, NULL};

/*
 * extract the bearer token from a POST body parameter
 */
static const char *oidc_oauth_token_from_post(request_rec *r) {
	apr_table_t *params = apr_table_make(r->pool, 8);
	if (oidc_http_read_post_params_reject_dup(r, params, TRUE, OIDC_PROTO_ACCESS_TOKEN, OIDC_OAUTH_NO_REPEAT) ==
	    FALSE)
		return NULL;
	return apr_table_get(params, OIDC_PROTO_ACCESS_TOKEN);
}

/*
 * extract the bearer token from a query string parameter
 */
static const char *oidc_oauth_token_from_query(request_rec *r) {
	apr_table_t *params = apr_table_make(r->pool, 8);
	if (oidc_http_read_form_encoded_params_reject_dup(r, params, r->args, OIDC_OAUTH_NO_REPEAT) == FALSE)
		return NULL;
	return apr_table_get(params, OIDC_PROTO_ACCESS_TOKEN);
}

/*
 * extract the bearer token from a cookie
 */
static const char *oidc_oauth_token_from_cookie(request_rec *r, const char *cookie_name) {
	const char *auth_line = oidc_http_cookie_get(r, cookie_name);
	if (auth_line == NULL) {
		oidc_warn(r, "no cookie found with name: %s", cookie_name);
		return NULL;
	}
	return apr_pstrdup(r->pool, auth_line);
}

/*
 * a token is printable text; a parameter of the query or of a form and the password of a Basic header are decoded
 * before they get here, so they can hold anything, a line break included
 */
static apr_byte_t oidc_oauth_token_is_text(const char *token) {
	for (const char *p = token; *p != '\0'; p++) {
		if (apr_iscntrl(*p))
			return FALSE;
	}
	return TRUE;
}

/*
 * get the authorization header that should contain a bearer token
 */
apr_byte_t oidc_oauth_get_bearer_token(request_rec *r, const char **access_token) {

	/* get the directory specific setting on how the token can be passed in */
	oidc_oauth_accept_token_in_t accept_token_in = oidc_cfg_dir_oauth_accept_token_in_get(r);
	const char *cookie_name =
	    oidc_cfg_dir_accept_token_in_option_get(r, OIDC_OAUTH_ACCEPT_TOKEN_IN_OPTION_COOKIE_NAME);

	oidc_debug(r, "accept_token_in=%d", accept_token_in);

	*access_token = NULL;

	if (accept_token_in & (OIDC_OAUTH_ACCEPT_TOKEN_IN_HEADER | OIDC_OAUTH_ACCEPT_TOKEN_IN_BASIC))
		*access_token = oidc_oauth_token_from_auth_header(r, accept_token_in);

	if ((*access_token == NULL) && (r->method_number == M_POST) &&
	    (accept_token_in & OIDC_OAUTH_ACCEPT_TOKEN_IN_POST))
		*access_token = oidc_oauth_token_from_post(r);

	if ((*access_token == NULL) && (accept_token_in & OIDC_OAUTH_ACCEPT_TOKEN_IN_QUERY))
		*access_token = oidc_oauth_token_from_query(r);

	if ((*access_token == NULL) && (accept_token_in & OIDC_OAUTH_ACCEPT_TOKEN_IN_COOKIE))
		*access_token = oidc_oauth_token_from_cookie(r, cookie_name);

	if (*access_token == NULL) {
		oidc_debug(r, "no bearer token found in the allowed methods: %s",
			   oidc_cfg_dir_accept_oauth_token_in2str(r->pool, accept_token_in));
		return FALSE;
	}

	if (oidc_oauth_token_is_text(*access_token) == FALSE) {
		oidc_warn(r, "the bearer token has a control character in it: it is not used");
		*access_token = NULL;
		return FALSE;
	}

	oidc_debug(r, "bearer token: %s", oidc_http_log_mask_value(r, *access_token));
	return TRUE;
}

/*
 * set the unique user identifier that will be propagated in the Apache r->user and REMOTE_USER variables
 */
static apr_byte_t oidc_oauth_set_request_user(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *token) {
	const oidc_remote_user_claim_t *claim = oidc_cfg_oauth_remote_user_claim_get(cfg);
	const char *claim_name = oidc_cfg_oauth_remote_user_claim_name_get(cfg);
	char *remote_user = NULL;

	if (oidc_pass_remote_user(r, claim_name, claim->reg_exp, claim->replace, token, &remote_user) == FALSE) {
		oidc_error(
		    r,
		    "" OIDCOAuthRemoteUserClaim
		    " is set to \"%s\", but could not set the remote user based the available claims for the user",
		    claim_name);
		OIDC_METRICS_ERROR_REASON(r, "remote_user");
		return FALSE;
	}

	r->user = apr_pstrdup(r->pool, remote_user);
	oidc_debug(r, "set user to \"%s\" based on claim: \"%s\"%s", r->user, claim_name,
		   claim->reg_exp ? apr_psprintf(r->pool, " and expression: \"%s\" and replace string: \"%s\"",
						 claim->reg_exp, claim->replace)
				  : "");
	return TRUE;
}

/*
 * handle "special" requests directed at the Redirect URI (JWKS, remove-access-token-cache);
 * returns the status to send back, or DECLINED if not a special request
 */
static int oidc_oauth_check_userid_redirect_uri(request_rec *r, oidc_cfg_t *cfg) {
	if (oidc_util_url_has_parameter(r, OIDC_REDIRECT_URI_REQUEST_JWKS)) {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_REDIRECT_URI_REQUEST_JWKS);
		/*
		 * Will be handled in the content handler; avoid:
		 * No authentication done but request not allowed without authentication
		 * by setting r->user. No authentication happened, so any OIDC_* headers
		 * on this request came from the client and must not survive it.
		 */
		oidc_pass_scrub_headers(r);
		r->user = "";
		return OK;
	}
	if (oidc_util_url_has_parameter(r, OIDC_REDIRECT_URI_REQUEST_REMOVE_AT_CACHE))
		return oidc_revoke_at_cache_remove(r, cfg);
	return DECLINED;
}

/*
 * validate the access token via the configured introspection endpoint or as a local JWT
 */
static apr_byte_t oidc_oauth_validate_token(request_rec *r, oidc_cfg_t *cfg, const char *access_token,
					    oidc_json_t **claims, char **s_token) {
	if (oidc_cfg_oauth_introspection_endpoint_url_get(cfg) != NULL)
		return oidc_oauth_introspect_access_token(r, cfg, access_token, claims, s_token);
	return oidc_oauth_jwt_validate_access_token(r, cfg, access_token, claims, s_token);
}

/* where a claim of an access token is from, in the log line of one that is filtered out */
#define OIDC_OAUTH_CLAIMS_SOURCE "access_token"

/*
 * the claims of the access token that OIDCBlackListedClaims and OIDCWhiteListedClaims let through to the
 * application, as a new object, or NULL when neither is configured and all of them go. The lists are what the
 * headers of a request are scrubbed by when OIDCClaimPrefix is empty, so a claim that is not on them would be
 * passed under a name that a client can send a header of its own for.
 */
static oidc_json_t *oidc_oauth_claims_to_pass(request_rec *r, const oidc_cfg_t *cfg, oidc_json_t *claims) {
	oidc_json_t *dst = NULL;

	if ((oidc_cfg_black_listed_claims_get(cfg) == NULL) && (oidc_cfg_white_listed_claims_get(cfg) == NULL))
		return NULL;

	dst = oidc_json_object();
	for (void *iter = oidc_json_object_iter(claims); iter != NULL;
	     iter = oidc_json_object_iter_next(claims, iter)) {
		const char *name = oidc_json_object_iter_key(iter);
		if (oidc_session_claim_is_allowed(r, cfg, OIDC_OAUTH_CLAIMS_SOURCE, name) == TRUE)
			oidc_json_object_set(dst, name, oidc_json_object_iter_value(iter));
	}
	return dst;
}

/*
 * propagate claims and access_token into the application HTTP headers
 */
static void oidc_oauth_pass_info_to_app(request_rec *r, const oidc_cfg_t *cfg, oidc_json_t *claims,
					const char *access_token) {
	const char *authn_header = oidc_cfg_dir_authn_header_get(r);
	oidc_appinfo_pass_in_t pass_in = oidc_cfg_dir_pass_info_in_get(r);
	oidc_appinfo_encoding_t encoding = oidc_cfg_dir_pass_info_encoding_get(r);
	oidc_json_t *filtered = oidc_oauth_claims_to_pass(r, cfg, claims);

	if ((r->user != NULL) && (authn_header != NULL))
		oidc_http_hdr_in_set(r, authn_header, r->user);

	oidc_util_appinfo_set_all(r, filtered != NULL ? filtered : claims, oidc_cfg_claim_prefix_get(cfg),
				  oidc_cfg_claim_delimiter_get(cfg), pass_in, encoding);
	if (filtered != NULL)
		oidc_json_decref(filtered);

	if (access_token != NULL)
		oidc_util_appinfo_set(r, OIDC_APP_INFO_ACCESS_TOKEN, access_token, OIDC_DEFAULT_HEADER_PREFIX, pass_in,
				      encoding);
}

/* the value that a rejected access token is counted with when no check recorded why it was rejected */
#define OIDC_OAUTH_ERROR_REASON_OTHER "other"

/*
 * reject an access token: count it, with the check that it failed, and return the 401 for it
 *
 * NB: the caller returns this from the authentication hook, which ends the request, so the authorization
 *     hook never runs for it: that is where a request that does not meet a Require is counted in this same
 *     counter (oidc_authz_24_unauthorized_user), without a value, which is why a rejected token always has one
 */
static int oidc_oauth_return_invalid_token(request_rec *r, const oidc_cfg_t *cfg, const char *error_description) {
	const char *reason = oidc_metrics_error_reason_consume(r);
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_AUTHZ_ERROR_OAUTH20,
				       reason != NULL ? reason : OIDC_OAUTH_ERROR_REASON_OTHER);
	return oidc_proto_return_www_authenticate(r, OIDC_PROTO_ERR_INVALID_TOKEN, error_description);
}

/*
 * main routine: handle OAuth 2.0 authentication/authorization
 */
int oidc_oauth_check_userid(request_rec *r, oidc_cfg_t *cfg, const char *access_token) {
	oidc_json_t *claims = NULL;
	char *s_token = NULL;
	int rv = DECLINED;

	/*
	 * NB: do not recycle r->user from r->main/r->prev on sub-requests or internal redirects:
	 * Apache core already does that when the per-directory configuration is identical and only
	 * runs this hook when it differs, in which case the bearer token must be validated here
	 */
	if (ap_is_initial_req(r) && (oidc_util_url_matches_redirect_uri(r, cfg) == TRUE))
		rv = oidc_oauth_check_userid_redirect_uri(r, cfg);
	if (rv != DECLINED)
		return rv;

	/* we don't have a session yet */

	/* obtain/refresh metadata from OAuth metadata document URL if configured; from here on use the
	 * returned per-request view so metadata-derived endpoints never mutate the shared server config */
	cfg = oidc_oauth_provider_config(r, cfg);

	/* get the bearer access token from the Authorization header */
	if ((access_token == NULL) && (oidc_oauth_get_bearer_token(r, &access_token) == FALSE)) {
		if (r->method_number == M_OPTIONS) {
			/* a CORS preflight is let through unauthenticated, so the OIDC_* headers
			 * it carries are the client's own and must be scrubbed like on any other
			 * path that returns OK without authenticating */
			oidc_pass_scrub_headers(r);
			r->user = "";
			return OK;
		}
		return oidc_proto_return_www_authenticate(r, OIDC_PROTO_ERR_INVALID_REQUEST,
							  "No bearer token found in the request");
	}

	oidc_http_hdr_set_trace_parent(r, cfg, access_token);

	/* validate the obtained access token against the OAuth AS validation endpoint */
	if (oidc_oauth_validate_token(r, cfg, access_token, &claims, &s_token) == FALSE)
		return oidc_oauth_return_invalid_token(r, cfg,
						       oidc_cfg_oauth_introspection_endpoint_url_get(cfg) != NULL
							   ? "Reference token could not be introspected"
							   : "JWT token could not be validated");

	/* check that we've got something back */
	if (claims == NULL) {
		oidc_error(r, "could not resolve claims (token == NULL)");
		return oidc_oauth_return_invalid_token(r, cfg, "No claims could be parsed from the token");
	}

	/* store the parsed token (cq. the claims from the response) in the request state so it can be accessed by the
	 * authz routines */
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_CLAIMS, claims);

	/* set the request user */
	if (oidc_oauth_set_request_user(r, cfg, claims) == FALSE) {
		oidc_json_decref(claims);
		oidc_error(r, "remote user could not be set, aborting with HTTP_UNAUTHORIZED");
		return oidc_oauth_return_invalid_token(r, cfg, "Could not set remote user");
	}

	/*
	 * we're going to pass the information that we have to the application,
	 * but first we need to scrub the headers that we're going to use for security reasons
	 */
	oidc_pass_scrub_headers(r);

	oidc_oauth_pass_info_to_app(r, cfg, claims, access_token);

	/* free JSON resources */
	oidc_json_decref(claims);

	/* strip any cookies that we need to */
	oidc_pass_strip_cookies(r);

	return OK;
}
