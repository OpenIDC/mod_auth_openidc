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
 * A request that comes with a session: how long the session may last, the refresh of its tokens and claims,
 * and what is passed on to the application
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "cfg/dir.h"
#include "handle/handle.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "util/appinfo.h"
#include "util/url.h"
#include "util/util.h"

/*
 * check if maximum session duration was exceeded
 */
static apr_byte_t oidc_check_max_session_duration(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, int *rc) {

	apr_time_t session_expires = oidc_session_get_session_expires(r, session);

	if (apr_time_now() > session_expires) {
		oidc_warn(r, "maximum session duration exceeded for user: %s", session->remote_user);
		oidc_session_kill(r, session);
		*rc = oidc_handle_unauthenticated_user(r, cfg);
		return FALSE;
	}

	oidc_session_log_expires(r, "session max lifetime", session_expires);

	*rc = OK;

	return TRUE;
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

	oidc_pass_idtoken_as_t pass_as = oidc_cfg_dir_pass_idtoken_as_get(r);
	if (pass_as & OIDC_PASS_IDTOKEN_OFF)
		return;

	if (pass_as & OIDC_PASS_IDTOKEN_AS_CLAIMS) {
		/* set the id_token in the app headers */
		oidc_pass_app_claims(r, cfg, oidc_session_get_idtoken_claims(r, session));
	}

	if (pass_as & OIDC_PASS_IDTOKEN_AS_PAYLOAD) {
		/* pass the id_token JSON object to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_ID_TOKEN_PAYLOAD,
				      oidc_json_encode(r->pool, oidc_session_get_idtoken_claims(r, session),
						       OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT),
				      OIDC_DEFAULT_HEADER_PREFIX, pass_in, encoding);
	}

	if (pass_as & OIDC_PASS_IDTOKEN_AS_SERIALIZED) {
		/* pass the compact serialized JWT to the app in a header or environment variable */
		oidc_util_appinfo_set(r, OIDC_APP_INFO_ID_TOKEN, oidc_session_get_idtoken(r, session),
				      OIDC_DEFAULT_HEADER_PREFIX, pass_in, encoding);
	}
}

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

/*
 * handle the case where we have identified an existing authentication session for a user
 */
int oidc_handle_existing_session(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t extend_session,
				 apr_byte_t *needs_save) {

	apr_byte_t rv = FALSE;
	int rc = OK;

	oidc_debug(r, "enter");

	/* set the user in the main request for further (incl. sub-request) processing */
	r->user = apr_pstrdup(r->pool, session->remote_user);
	oidc_debug(r, "set remote_user to \"%s\" in existing session \"%s\"", r->user,
		   oidc_session_id_fingerprint(r, session->uuid));

	const char *authn_header = oidc_cfg_dir_authn_header_get(r);

	oidc_appinfo_pass_in_t pass_in = oidc_cfg_dir_pass_info_in_get(r);
	oidc_appinfo_encoding_t encoding = oidc_cfg_dir_pass_info_encoding_get(r);

	/* verify current cookie domain against issued cookie domain */
	if (oidc_session_check_cookie_domain(r, cfg, session) == FALSE) {
		*needs_save = FALSE;
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_ERROR_COOKIE_DOMAIN);
		return HTTP_UNAUTHORIZED;
	}

	/*
	 * we're going to pass the information that we have to the application,
	 * but first we need to scrub the headers that we're going to use for security reasons
	 * NB: need it before oidc_check_max_session_duration since OIDCUnAuthAction pass may be set
	 */
	oidc_pass_scrub_headers(r);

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
			oidc_on_error_action_t action = oidc_cfg_dir_action_on_error_refresh_get(r);
			*needs_save = FALSE;
			oidc_debug(r, "dir_action_on_error_refresh: %d", action);
			OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_ERROR_REFRESH_ACCESS_TOKEN);
			return oidc_handle_session_refresh_error(r, cfg, session, action);
		}

		/* if needed, refresh claims from the user info endpoint */
		rv = oidc_userinfo_refresh_claims(r, cfg, session, needs_save);
		if (rv == FALSE) {
			oidc_on_error_action_t action = oidc_cfg_action_on_userinfo_error_get(cfg);
			*needs_save = FALSE;
			oidc_debug(r, "action_on_userinfo_error: %d", action);
			OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_ERROR_REFRESH_USERINFO);
			return oidc_handle_session_refresh_error(r, cfg, session, action);
		}
	}

	if ((r->user != NULL) && (authn_header != NULL))
		oidc_http_hdr_in_set(r, authn_header, r->user);

	/* copy id_token and claims from session to request state and obtain their values */
	oidc_pass_tokens_to_request_state(r, session);

	/* pass the at, rt and at expiry to the application, possibly update the session expiry */
	oidc_pass_session_tokens(r, cfg, session, extend_session, needs_save);

	oidc_idtoken_pass_as(r, cfg, session, pass_in, encoding);
	oidc_userinfo_pass_as(r, cfg, session, pass_in, encoding);
	/* neither set of claims decides which issuer the application is told about */
	oidc_issuer_claim_pass(r, cfg, session, pass_in, encoding);

	return OK;
}
