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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "cache/cache.h"
#include "cfg/dir.h"
#include "handle/handle.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "proto/proto.h"
#include "util/html.h"
#include "util/key.h"
#include "util/url.h"

#define OIDC_DONT_REVOKE_TOKENS_BEFORE_LOGOUT_ENVVAR "OIDC_DONT_REVOKE_TOKENS_BEFORE_LOGOUT"

#define OIDC_TOKEN_REVOCATION_AUD_ENV_VAR "OIDC_TOKEN_REVOCATION_AUD"

/*
 * revoke a single token of the indicated type at the RFC 7009 revocation endpoint,
 * doing nothing when the session does not hold such a token
 */
static void oidc_logout_revoke_one_token(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					 apr_table_t *params, const char *basic_auth, const char *bearer_auth,
					 const char *token_type_hint, const char *token) {
	char *response = NULL;

	if (token == NULL)
		return;

	apr_table_setn(params, OIDC_PROTO_TOKEN_TYPE_HINT, token_type_hint);
	apr_table_setn(params, OIDC_PROTO_TOKEN, token);

	oidc_http_options_t opts = oidc_http_options_long(r, cfg, oidc_cfg_provider_ssl_validate_server_get(provider));
	oidc_http_options_client_cert(&opts, provider);
	opts.basic_auth = basic_auth;
	opts.access_token = bearer_auth;
	if (oidc_http_post_form(r, oidc_cfg_provider_revocation_endpoint_url_get(provider), params, &opts, &response) ==
	    FALSE) {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_REVOCATION_ERROR);
		oidc_warn(r, "revoking %s failed", token_type_hint);
	}

	apr_table_unset(params, OIDC_PROTO_TOKEN_TYPE_HINT);
	apr_table_unset(params, OIDC_PROTO_TOKEN);
}

/*
 * revoke refresh token and access token stored in the session if the
 * OP has an RFC 7009 compliant token revocation endpoint
 */
static void oidc_logout_revoke_tokens(request_rec *r, oidc_cfg_t *cfg, const oidc_session_t *session) {

	char *basic_auth = NULL;
	char *bearer_auth = NULL;
	apr_table_t *params = NULL;
	oidc_provider_t *provider = NULL;

	oidc_debug(r, "enter");

	if (oidc_provider_from_session(r, cfg, session, &provider) == FALSE)
		return;

	if (apr_table_get(r->subprocess_env, OIDC_DONT_REVOKE_TOKENS_BEFORE_LOGOUT_ENVVAR) != NULL)
		return;

	const char *revocation_url = oidc_cfg_provider_revocation_endpoint_url_get(provider);
	oidc_debug(r, "revocation_endpoint=%s", revocation_url ? revocation_url : "(null)");

	if ((revocation_url == NULL) || (_oidc_strcmp(revocation_url, "") == 0))
		return;

	params = apr_table_make(r->pool, 4);

	// add the token endpoint authentication credentials to the revocation endpoint call...
	oidc_proto_endpoint_auth_t auth = oidc_proto_endpoint_auth_provider(
	    cfg, provider,
	    oidc_proto_profile_revocation_endpoint_auth_aud(
		provider, apr_table_get(r->subprocess_env, OIDC_TOKEN_REVOCATION_AUD_ENV_VAR)));
	if (oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic_auth, &bearer_auth) == FALSE)
		return;

	oidc_logout_revoke_one_token(r, cfg, provider, params, basic_auth, bearer_auth, OIDC_PROTO_REFRESH_TOKEN,
				     oidc_session_get_refresh_token(r, session));
	oidc_logout_revoke_one_token(r, cfg, provider, params, basic_auth, bearer_auth, OIDC_PROTO_ACCESS_TOKEN,
				     oidc_session_get_access_token(r, session));

	oidc_debug(r, "leave");
}

/*
 * find the session uuid in the sid index or, for a back-channel logout token without a sid, in the sub index, and
 * the cache section of the index entry; FALSE when the cache could not be asked, which is not the same as no session
 */
static apr_byte_t oidc_logout_session_uuid(request_rec *r, const char *key, apr_byte_t by_sub, char **uuid,
					   const char **section) {
	*section = OIDC_CACHE_SECTION_SID;
	if (by_sub == FALSE)
		return oidc_cache_get_sid(r, key, uuid);
	if (oidc_cache_get_sub(r, key, uuid) == FALSE)
		return FALSE;
	if (*uuid != NULL) {
		*section = OIDC_CACHE_SECTION_SUB;
		return TRUE;
	}
	/* sessions created by an earlier version kept their sub index entry in the sid section */
	return oidc_cache_get_sid(r, key, uuid);
}

/*
 * clear the session named by sid or, when sid is NULL (a back-channel logout token without one), by sub; FALSE
 * when that could not be done, so that the session may still be there: the cache could not be asked for it or it
 * could not be removed from the cache
 */
static apr_byte_t oidc_logout_cleanup_by_sid(request_rec *r, const char *sid, const char *sub, oidc_cfg_t *cfg,
					     const oidc_provider_t *provider, apr_byte_t revoke_tokens) {

	char *uuid = NULL;
	const char *section = NULL;
	oidc_session_t session;
	apr_byte_t loaded = FALSE;

	/* zeroed because the cache load below reports a missing session entry as success without
	 * touching the struct: a sid/sub index entry can outlive the session it points to (superseded
	 * login, eviction) and what follows must then see a NULL state, not indeterminate stack memory */
	_oidc_memset(&session, 0, sizeof(oidc_session_t));

	/* A sub-based logout may span hosts that share both the cache and OIDCCryptoPassphrase. */

	const char *key = oidc_response_make_sid_iss_unique(r, sid ? sid : sub, oidc_cfg_provider_issuer_get(provider));
	oidc_debug(r, "enter (%s=%s)", sid ? "sid" : "sub", key);

	r->user = "";

	if (oidc_logout_session_uuid(r, key, sid == NULL, &uuid, &section) == FALSE) {
		oidc_error(r, "the cache could not be asked for the session of the %s in the logout token / parameter",
			   sid ? "sid" : "sub");
		return FALSE;
	}
	if (uuid == NULL) {
		// this may happen when we are the caller
		oidc_warn(
		    r,
		    "could not (or no longer) find a session based on sid/sub provided in logout token / parameter: %s",
		    key);
		return TRUE;
	}

	// load the session so we can (optionally) revoke its tokens and clean up all of its cache index entries; it is
	// not extracted: that ends a session that has expired the way its browser would, with a cookie in a response
	// that goes to the provider here, and what is needed of it is read from its contents
	if (oidc_cfg_session_type_get(cfg) != OIDC_SESSION_TYPE_CLIENT_COOKIE)
		loaded = (oidc_session_load_cache_by_uuid(r, cfg, uuid, &session) == TRUE) && (session.state != NULL);

	// revoke tokens if we can get a handle on those
	if ((loaded == TRUE) && (revoke_tokens == TRUE))
		oidc_logout_revoke_tokens(r, cfg, &session);

	// the session and its own sid/sub index entries go the way a logout does, and so does the index entry that
	// located it, which may be a legacy one in the sid section: each only when it still points to this session,
	// since the sub index is shared by the sessions of the user and a login may have taken an entry over while the
	// tokens were being revoked; the id comes from the index, so there was such a session also when it could not
	// be loaded, and it leaves the marker of its removal; a session that could not be removed keeps the index
	// entry that located it, so that it is found again when the logout is tried again
	session.uuid = uuid;
	if (oidc_session_kill_cached(r, &session, TRUE) == FALSE) {
		oidc_error(r, "session %s could not be removed from the cache: it is there until it expires",
			   oidc_session_id_fingerprint(r, uuid));
		return FALSE;
	}
	oidc_session_cache_index_remove(r, section, key, uuid);

	return TRUE;
}

static const apr_uint32_t oidc_logout_transparent_pixel[17] = {
    0x474e5089, 0x0a1a0a0d, 0x0d000000, 0x52444849, 0x01000000, 0x01000000, 0x00000408, 0x0c1cb500, 0x00000002,
    0x4144490b, 0x639c7854, 0x0000cffa, 0x02010702, 0x71311c9a, 0x00000000, 0x444e4549, 0x826042ae};

static apr_byte_t oidc_logout_is_front_channel(const char *logout_param_value) {
	return ((logout_param_value != NULL) &&
		((_oidc_strcmp(logout_param_value, OIDC_GET_STYLE_LOGOUT_PARAM_VALUE) == 0) ||
		 (_oidc_strcmp(logout_param_value, OIDC_IMG_STYLE_LOGOUT_PARAM_VALUE) == 0)));
}

static apr_byte_t oidc_logout_is_back_channel(const char *logout_param_value) {
	return ((logout_param_value != NULL) &&
		(_oidc_strcmp(logout_param_value, OIDC_BACKCHANNEL_STYLE_LOGOUT_PARAM_VALUE) == 0));
}

/* Resolve the front-channel provider from sid/iss; preserve sid even when resolution fails. */
static oidc_provider_t *oidc_logout_request_front_channel_provider(request_rec *r, oidc_cfg_t *cfg, char **sid) {

	char *iss = NULL;
	oidc_provider_t *provider = NULL;

	if (oidc_util_url_parameter_get(r, OIDC_REDIRECT_URI_REQUEST_SID, sid) == FALSE)
		return NULL;

	if (oidc_util_url_parameter_get(r, OIDC_REDIRECT_URI_REQUEST_ISS, &iss) == TRUE)
		return oidc_provider_for_issuer(r, cfg, iss, FALSE);

	/*
	 * Microsoft Entra ID / Azure AD seems to be such a non spec compliant provider.
	 * In this case try our luck with the static config if possible.
	 */
	oidc_debug(r, "OP did not provide an iss as parameter");
	if (oidc_provider_static_config(r, cfg, &provider) == FALSE)
		return NULL;
	return provider;
}

/*
 * Clear local state for front-channel logout, but never revoke tokens: the unsigned request and
 * third-party iframe provide no proof that the caller owns the named session.
 */
static int oidc_logout_request_front_channel(request_rec *r, oidc_cfg_t *cfg, const char *url,
					     apr_byte_t no_session_provided) {

	if (no_session_provided) {
		char *sid = NULL;
		const oidc_provider_t *provider = oidc_logout_request_front_channel_provider(r, cfg, &sid);
		/* a failure is logged there: the answer goes to a frame in the browser, which makes nothing of it */
		if (provider != NULL)
			(void)oidc_logout_cleanup_by_sid(r, sid, NULL, cfg, provider, FALSE);
		else if (sid != NULL)
			oidc_info(r, "No provider for front channel logout found");
	}

	/* set recommended cache control headers */
	oidc_http_hdr_no_cache_set(r);
	oidc_http_hdr_err_out_add(r, OIDC_HTTP_HDR_P3P, "CAO PSA OUR");
	oidc_http_hdr_err_out_add(r, OIDC_HTTP_HDR_EXPIRES, "0");
	oidc_http_hdr_err_out_add(r, OIDC_HTTP_HDR_X_FRAME_OPTIONS, oidc_cfg_logout_x_frame_options_get(cfg));

	/* see if this is PF-PA style logout in which case we return a transparent pixel */
	const char *accept = oidc_http_hdr_in_accept_get(r);
	if ((_oidc_strcmp(url, OIDC_IMG_STYLE_LOGOUT_PARAM_VALUE) == 0) ||
	    (accept && _oidc_strstr(accept, OIDC_HTTP_CONTENT_TYPE_IMAGE_PNG))) {
		return oidc_http_content_prep(r, (const char *)&oidc_logout_transparent_pixel,
					      sizeof(oidc_logout_transparent_pixel), OIDC_HTTP_CONTENT_TYPE_IMAGE_PNG);
	}

	/* standard HTTP based logout: should be called in an iframe from the OP */
	return oidc_util_html_content_prep(r, OIDC_REQUEST_STATE_KEY_HTML, "Logged Out", NULL, NULL,
					   "<p>Logged Out</p>");
}

/*
 * handle a local logout
 */
int oidc_logout_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, const char *url,
			apr_byte_t revoke_tokens) {

	apr_byte_t no_session_provided = TRUE;

	oidc_debug(r, "enter (url=%s)", url);

	/*
	 * if there's no remote_user then there's no (stored) session to kill; note that revoking the
	 * tokens is tied to having one, i.e. to the caller having proven that the session is theirs
	 */
	if (session->remote_user != NULL) {
		no_session_provided = FALSE;
		if (revoke_tokens)
			oidc_logout_revoke_tokens(r, cfg, session);
	}

	/*
	 * remove session state (cq. cache entry and cookie)
	 * always clear the session cookie because the cookie may be not sent (but still in the browser)
	 * due to SameSite policies
	 */
	oidc_session_kill(r, session);

	/* see if this is the OP calling us */
	if (oidc_logout_is_front_channel(url))
		return oidc_logout_request_front_channel(r, cfg, url, no_session_provided);

	oidc_http_hdr_no_cache_set(r);

	/* see if we don't need to go somewhere special after killing the session locally */
	if (url == NULL)
		return oidc_util_html_content_prep(r, OIDC_REQUEST_STATE_KEY_HTML, "Logged Out", NULL, NULL,
						   "<p>Logged Out</p>");

	/* send the user to the specified where-to-go-after-logout URL */
	oidc_http_hdr_out_location_set(r, url);

	return HTTP_MOVED_TEMPORARILY;
}

/*
 * handle a backchannel logout
 */
#define OIDC_EVENTS_BLOGOUT_KEY "http://schemas.openid.net/event/backchannel-logout"

/* a back-channel logout request must not repeat the logout token */
static const char *const OIDC_LOGOUT_NO_REPEAT[] = {OIDC_PROTO_LOGOUT_TOKEN, NULL};

static int oidc_logout_backchannel_read_token(request_rec *r, const char **logout_token) {
	apr_table_t *params = apr_table_make(r->pool, 8);
	if (oidc_http_read_post_params_reject_dup(r, params, FALSE, NULL, OIDC_LOGOUT_NO_REPEAT) == FALSE) {
		oidc_error(r, "could not read POST-ed parameters to the logout endpoint");
		return HTTP_BAD_REQUEST;
	}
	*logout_token = apr_table_get(params, OIDC_PROTO_LOGOUT_TOKEN);
	if (*logout_token == NULL) {
		oidc_error(r, "backchannel logout endpoint was called but could not find a parameter named \"%s\"",
			   OIDC_PROTO_LOGOUT_TOKEN);
		return HTTP_BAD_REQUEST;
	}
	return OK;
}

static int oidc_logout_backchannel_parse_jwt(request_rec *r, oidc_cfg_t *cfg, const char *logout_token,
					     oidc_jwt_t **jwt) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	char *alg = NULL;

	/*
	 * The issuer is unknown before decryption. Size the client-secret-derived key from the JOSE
	 * header and try it alongside the RP private keys.
	 */
	oidc_jose_jwt_header_peek(r, logout_token, &alg, NULL, NULL);
	oidc_util_key_symmetric_create(r, oidc_cfg_provider_client_secret_get(oidc_cfg_provider_get(cfg)),
				       oidc_jose_alg2keysize(alg), OIDC_JOSE_ALG_SHA256, TRUE, &jwk);

	if (oidc_jose_jwt_parse(r->pool, logout_token, jwt,
				oidc_util_key_symmetric_merge(r->pool, oidc_cfg_private_keys_get(cfg), jwk), FALSE,
				&err) == FALSE) {
		oidc_error(r, "oidc_jose_jwt_parse failed: %s", oidc_jose_e2s(r->pool, err));
		oidc_jose_jwk_destroy(jwk);
		return HTTP_BAD_REQUEST;
	}

	oidc_jose_jwk_destroy(jwk);

	if (((*jwt)->header.alg == NULL) || (_oidc_strcmp((*jwt)->header.alg, "none") == 0)) {
		oidc_error(r, "logout token is not signed");
		return HTTP_BAD_REQUEST;
	}
	return OK;
}

static int oidc_logout_backchannel_get_provider(request_rec *r, oidc_cfg_t *cfg, oidc_jwt_t *jwt,
						oidc_provider_t **provider) {
	/* the token has only been parsed at this point, not verified: anyone can send one without an issuer */
	if (jwt->payload.iss == NULL) {
		oidc_error(r, "logout token does not contain an \"%s\" claim", OIDC_CLAIM_ISS);
		return HTTP_BAD_REQUEST;
	}
	*provider = oidc_provider_for_issuer(r, cfg, jwt->payload.iss, FALSE);
	if (*provider == NULL) {
		oidc_error(r, "no provider found for issuer: %s", jwt->payload.iss);
		return HTTP_BAD_REQUEST;
	}
	if ((oidc_cfg_provider_id_token_signed_response_alg_get(*provider) != NULL) &&
	    (_oidc_strcmp(oidc_cfg_provider_id_token_signed_response_alg_get(*provider), jwt->header.alg) != 0)) {
		oidc_error(r, "logout token is signed using wrong algorithm: %s != %s", jwt->header.alg,
			   oidc_cfg_provider_id_token_signed_response_alg_get(*provider));
		return HTTP_BAD_REQUEST;
	}
	return OK;
}

static int oidc_logout_backchannel_verify_jwt(request_rec *r, const oidc_cfg_t *cfg, oidc_jwt_t *jwt,
					      const oidc_provider_t *provider, const oidc_jwk_t *jwk) {
	if (oidc_proto_jwt_verify(
		r, cfg, jwt, oidc_cfg_provider_jwks_uri_get(provider),
		oidc_cfg_provider_ssl_validate_server_get(provider),
		oidc_util_key_symmetric_merge(r->pool, oidc_cfg_provider_verify_public_keys_get(provider), jwk),
		oidc_cfg_provider_id_token_signed_response_alg_get(provider)) == FALSE) {
		oidc_error(r, "id_token signature could not be validated, aborting");
		return HTTP_BAD_REQUEST;
	}
	/* Back-Channel Logout 2.4 requires iat to bound replay; exp remains optional. */
	const oidc_proto_jwt_validation_t validation = {
	    .issuer = oidc_cfg_provider_validate_issuer_get(provider) ? oidc_cfg_provider_issuer_get(provider) : NULL,
	    .require_exp = FALSE,
	    .require_iat = TRUE,
	    .iat_slack = oidc_cfg_provider_idtoken_iat_slack_get(provider),
	};
	if (oidc_proto_jwt_validate(r, jwt, &validation) == FALSE)
		return HTTP_BAD_REQUEST;
	/* verify the "aud" and "azp" values */
	if (oidc_proto_idtoken_validate_aud_and_azp(r, provider, &jwt->payload) == FALSE)
		return HTTP_BAD_REQUEST;
	return OK;
}

static int oidc_logout_backchannel_check_jti_replay(request_rec *r, const oidc_provider_t *provider,
						    const oidc_jwt_t *jwt) {
	char *jti = NULL;
	char *replay = NULL;
	apr_time_t jti_cache_duration;

	oidc_json_object_get_string(r->pool, jwt->payload.value.json, OIDC_CLAIM_JTI, &jti, NULL);

	/* Back-Channel Logout 2.4 requires jti for replay detection. */
	if (jti == NULL) {
		oidc_error(r, "logout token does not contain the required \"%s\" claim", OIDC_CLAIM_JTI);
		return HTTP_BAD_REQUEST;
	}

	if (oidc_cache_get_jti(r, jti, &replay) == FALSE)
		oidc_warn(r,
			  "cache lookup for logout-token \"%s\" replay detection failed; a backend error is "
			  "treated as \"not seen\", so replay protection is not enforced for this request",
			  OIDC_CLAIM_JTI);
	if (replay != NULL) {
		oidc_error(r,
			   "the \"%s\" value (%s) passed in logout token was found in the cache already; "
			   "possible replay attack!?",
			   OIDC_CLAIM_JTI, jti);
		return HTTP_BAD_REQUEST;
	}

	/* jti cache duration is the configured replay prevention window for token issuance plus 10 seconds for safety
	 */
	jti_cache_duration = apr_time_from_sec(oidc_cfg_provider_idtoken_iat_slack_get(provider) * 2 + 10);
	/* store it in the cache for the calculated duration */
	if (oidc_cache_set_jti(r, jti, jti, apr_time_now() + jti_cache_duration) == FALSE)
		oidc_warn(r,
			  "failed to store logout-token \"%s\" in the cache; a subsequent replay of this logout "
			  "token may go undetected",
			  OIDC_CLAIM_JTI);
	return OK;
}

static int oidc_logout_backchannel_validate_claims(request_rec *r, const oidc_provider_t *provider,
						   const oidc_jwt_t *jwt, char **sid) {
	char *nonce = NULL;
	const oidc_json_t *events = NULL;
	const oidc_json_t *blogout = NULL;
	int rc = OK;

	events = oidc_json_object_get(jwt->payload.value.json, OIDC_CLAIM_EVENTS);
	if (events == NULL) {
		oidc_error(r, "\"%s\" claim could not be found in logout token", OIDC_CLAIM_EVENTS);
		return HTTP_BAD_REQUEST;
	}
	blogout = oidc_json_object_get(events, OIDC_EVENTS_BLOGOUT_KEY);
	if (!oidc_json_is_object(blogout)) {
		oidc_error(r, "\"%s\" object could not be found in \"%s\" claim", OIDC_EVENTS_BLOGOUT_KEY,
			   OIDC_CLAIM_EVENTS);
		return HTTP_BAD_REQUEST;
	}

	oidc_json_object_get_string(r->pool, jwt->payload.value.json, OIDC_CLAIM_NONCE, &nonce, NULL);
	if (nonce != NULL) {
		oidc_error(r, "rejecting logout request/token since it contains a \"%s\" claim", OIDC_CLAIM_NONCE);
		return HTTP_BAD_REQUEST;
	}

	rc = oidc_logout_backchannel_check_jti_replay(r, provider, jwt);
	if (rc != OK)
		return rc;

	/*
	 * A token without a sid resolves the session through the sub index, which exists when back-channel
	 * logout is enabled or the ID token carried no sid; not when a sid was stored without back-channel support.
	 */
	oidc_json_object_get_string(r->pool, jwt->payload.value.json, OIDC_CLAIM_SID, sid, NULL);
	if ((*sid == NULL) && (jwt->payload.sub == NULL)) {
		oidc_error(r, "no \"sub\" and no \"sid\" claim found in logout token");
		return HTTP_BAD_REQUEST;
	}
	return OK;
}

static int oidc_logout_backchannel(request_rec *r, oidc_cfg_t *cfg) {
	int rc = HTTP_BAD_REQUEST;
	const char *logout_token = NULL;
	oidc_jwt_t *jwt = NULL;
	oidc_jwk_t *jwk = NULL;
	oidc_provider_t *provider = NULL;
	char *sid = NULL;

	oidc_debug(r, "enter");

	rc = oidc_logout_backchannel_read_token(r, &logout_token);
	if (rc != OK)
		goto out;

	rc = oidc_logout_backchannel_parse_jwt(r, cfg, logout_token, &jwt);
	if (rc != OK)
		goto out;

	rc = oidc_logout_backchannel_get_provider(r, cfg, jwt, &provider);
	if (rc != OK)
		goto out;

	if (oidc_util_key_symmetric_create(r, oidc_cfg_provider_client_secret_get(provider), 0, NULL, TRUE, &jwk) ==
	    FALSE) {
		rc = HTTP_BAD_REQUEST;
		goto out;
	}

	rc = oidc_logout_backchannel_verify_jwt(r, cfg, jwt, provider, jwk);
	if (rc != OK)
		goto out;

	rc = oidc_logout_backchannel_validate_claims(r, provider, jwt, &sid);
	if (rc != OK)
		goto out;

	// a backchannel logout comes from the provider, so no need to revoke the tokens; a logout that failed is
	// answered with 400 (Back-Channel Logout 1.0, 2.8), so that the provider knows the session may still be there
	if (oidc_logout_cleanup_by_sid(r, sid, jwt->payload.sub, cfg, provider, FALSE) == FALSE)
		rc = HTTP_BAD_REQUEST;

out:

	if (rc == OK) {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_LOGOUT_BACKCHANNEL);
	} else {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_LOGOUT_BACKCHANNEL_ERROR);
	}

	if (jwk != NULL)
		oidc_jose_jwk_destroy(jwk);
	if (jwt != NULL)
		oidc_jose_jwt_destroy(jwt);

	oidc_http_hdr_no_cache_set(r);

	return rc;
}

#define OIDC_REFRESH_TOKENS_BEFORE_LOGOUT_ENVVAR "OIDC_REFRESH_TOKENS_BEFORE_LOGOUT"

/*
 * append a query string suffix to url, picking '?' or '&' based on whether
 * url already contains a query string
 */
static char *oidc_logout_url_append(request_rec *r, const char *url, const char *suffix) {
	const char *sep = (strchr(url, '?') != NULL) ? "&" : "?";
	return apr_pstrcat(r->pool, url, sep, suffix, NULL);
}

/*
 * apply the default and validate the post-logout redirect URL; on failure
 * sets *rv to the HTTP status the caller should return
 */
static apr_byte_t oidc_logout_validate_url(request_rec *r, const oidc_cfg_t *cfg, char **url, int *rv) {

	char *error_str = NULL;
	char *error_description = NULL;

	if ((*url == NULL) || (_oidc_strcmp(*url, "") == 0)) {
		*url = apr_pstrdup(r->pool, oidc_util_url_abs(r, cfg, oidc_cfg_default_slo_url_get(cfg)));
		return TRUE;
	}

	/* do input validation on the logout parameter value */
	if (oidc_redirect_url_validate(r, cfg, *url, OIDC_REDIRECT_URL_SAME_HOST, &error_str, &error_description) ==
	    FALSE) {
		*rv = oidc_util_html_send_error(r, error_str, error_description, HTTP_BAD_REQUEST);
		return FALSE;
	}
	return TRUE;
}

/*
 * build the OP end_session_endpoint URL, populating id_token_hint
 * (optionally refreshed), post_logout_redirect_uri and any configured
 * extra logout request parameters
 */
static char *oidc_logout_build_op_request(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
					  const oidc_provider_t *provider, const char *post_logout_url) {

	char *id_token_hint = NULL;
	char *s_logout_request = NULL;

	if (apr_table_get(r->subprocess_env, OIDC_REFRESH_TOKENS_BEFORE_LOGOUT_ENVVAR) != NULL) {
		if (oidc_refresh_token_grant(r, cfg, session, provider, NULL, NULL, &id_token_hint) == FALSE)
			oidc_warn(r, "id_token_hint could not be refreshed before logout");
	} else {
		id_token_hint = apr_pstrdup(r->pool, oidc_session_get_idtoken(r, session));
	}

	s_logout_request = apr_pstrdup(r->pool, oidc_cfg_provider_end_session_endpoint_get(provider));
	if (id_token_hint != NULL)
		s_logout_request = oidc_logout_url_append(
		    r, s_logout_request,
		    apr_psprintf(r->pool, OIDC_PROTO_ID_TOKEN_HINT "=%s", oidc_http_url_encode(r, id_token_hint)));

	if (post_logout_url != NULL)
		s_logout_request = oidc_logout_url_append(
		    r, s_logout_request,
		    apr_psprintf(r->pool, "post_logout_redirect_uri=%s", oidc_http_url_encode(r, post_logout_url)));

	if (oidc_cfg_provider_logout_request_params_get(provider) != NULL)
		s_logout_request =
		    oidc_logout_url_append(r, s_logout_request, oidc_cfg_provider_logout_request_params_get(provider));

	return s_logout_request;
}

/*
 * perform (single) logout
 */
int oidc_logout(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session) {

	/* pickup the command or URL where the user wants to go after logout */
	char *url = NULL;
	oidc_provider_t *provider = NULL;
	int rv = OK;

	oidc_util_url_parameter_get(r, OIDC_REDIRECT_URI_REQUEST_LOGOUT, &url);

	oidc_debug(r, "enter (url=%s)", url);

	if (oidc_logout_is_front_channel(url))
		return oidc_logout_request(r, cfg, session, url, TRUE);
	if (oidc_logout_is_back_channel(url))
		return oidc_logout_backchannel(r, cfg);

	if (oidc_logout_validate_url(r, cfg, &url, &rv) == FALSE)
		return rv;

	if (oidc_provider_from_session(r, cfg, session, &provider) == FALSE)
		oidc_warn(r, "oidc_provider_from_session failed");

	if ((provider != NULL) && (oidc_cfg_provider_end_session_endpoint_get(provider) != NULL))
		url = oidc_logout_build_op_request(r, cfg, session, provider, url);

	return oidc_logout_request(r, cfg, session, url, TRUE);
}
