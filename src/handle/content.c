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
#include "cfg/cache.h"
#include "handle/handle.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "util/html.h"
#include "util/request_state.h"
#include "util/url.h"

/*
 * see if this request was authenticated with a session: by the authentication hook, or by the request that
 * it is an internal redirect or a sub-request of, which it inherits the user and the authentication type from
 */
static apr_byte_t oidc_content_session_authenticated(const request_rec *r) {
	return (r->user != NULL) && (r->user[0] != '\0') && (r->ap_auth_type != NULL) &&
	       (_oidc_strnatcasecmp(r->ap_auth_type, OIDC_AUTH_TYPE_OPENID_CONNECT) == 0);
}

/*
 * get the session that a request for session info is served with, or NULL when there is none
 */
static oidc_session_t *oidc_content_info_session_get(request_rec *r) {
	oidc_session_t *session = NULL;

	/* see if a session was retained in the request state */
	apr_pool_userdata_get((void **)&session, OIDC_USERDATA_SESSION, r->pool);
	if (session != NULL)
		return session;

	/*
	 * No session was retained, so the authentication hook did not handle this as a request for session info
	 * and did not check a session for it. Apache does not run that hook for an internal redirect or a
	 * sub-request when the same configuration applies to it: such a request for session info is served when
	 * the request that it comes from was authenticated with the session. In any other case the session cookie
	 * is not looked at: the request was let through without authentication, as a CORS preflight or a request
	 * for the JWKs is, or it was authenticated with an access token, and the session that the cookie refers to
	 * was not checked: not for the host that it was created for, not for its maximum duration and not
	 * against the Require directives that apply.
	 */
	if (oidc_content_session_authenticated(r) == FALSE) {
		oidc_warn(r, "no session was authenticated for this request");
		return NULL;
	}

	/* load the session that the request was authenticated with from the cache */
	oidc_session_load(r, &session);
	if ((session->remote_user == NULL) || (_oidc_strcmp(session->remote_user, r->user) != 0)) {
		oidc_warn(r, "the session is not the one that this request was authenticated with");
		oidc_session_free(r, session);
		return NULL;
	}

	return session;
}

/*
 * handle a request for session info on the redirect URI
 */
static int oidc_content_handle_info_request(request_rec *r, oidc_cfg_t *cfg) {
	int rc = OK;
	/* track if the session needs to be updated/saved into the cache */
	apr_byte_t needs_save = FALSE;
	oidc_session_t *session = oidc_content_info_session_get(r);

	if (session == NULL)
		return HTTP_UNAUTHORIZED;

	/*
	 * see if the request state indicates that the (retained)
	 * session was modified and needs to be updated in the cache
	 */
	needs_save = (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_SAVE) != NULL);

	/* handle request for session info */
	rc = oidc_info_request(r, cfg, session, needs_save);

	/* free resources allocated for the session */
	oidc_session_free(r, session);

	return rc;
}

/*
 * handle content generating requests to the redirect URI
 */
static int oidc_content_handle_redirect_uri_request(request_rec *r, oidc_cfg_t *cfg) {
	/* requests to the redirect URI are handled and finished here */
	int rc = OK;

	/* NB: check HTTP/HTML request before info (and others) so Logout HTML is processed if there's no
	 * session (anymore) */
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP) != NULL) {

		/* HTTP response has been generated and stored in the request state */
		rc = oidc_http_content_send(r);

	} else if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTML) != NULL) {

		/* HTML body has been generated and stored in the request state */
		rc = oidc_util_html_content_send(r);

	} else if (oidc_util_url_has_parameter(r, OIDC_REDIRECT_URI_REQUEST_INFO)) {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_CONTENT_REQUEST_INFO);

		/* handle request for session info */
		rc = oidc_content_handle_info_request(r, cfg);

	} else if (oidc_util_url_has_parameter(r, OIDC_REDIRECT_URI_REQUEST_DPOP)) {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_CONTENT_REQUEST_DPOP);

		/* handle request to create a DPoP proof */
		rc = oidc_dpop_request(r, cfg);

	} else if (oidc_util_url_has_parameter(r, OIDC_REDIRECT_URI_REQUEST_JWKS)) {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_CONTENT_REQUEST_JWKS);

		/* handle JWKs request */
		rc = oidc_jwks_request(r, cfg);

	} else {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_CONTENT_REQUEST_UNKNOWN);
	}

	return rc;
}

#define OIDC_CONTENT_STATUS_PING_KEY "status-ping"

/*
 * the readiness probe, format=status on the OIDCMetricsPublish path without a counter selector: verify that the
 * configured cache backend completes a write/read round-trip and report how provider metadata is configured; returns a
 * 503 with an "ERROR" body when the cache backend is not usable
 */
int oidc_content_readiness(request_rec *r) {
	oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	char *value = NULL;
	const char *msg = NULL;
	const char *s_provider = NULL;
	apr_byte_t ok = FALSE;

	/* write/read round-trip through the configured cache backend */
	if ((oidc_cache_set(r, OIDC_CACHE_SECTION_HEALTH, OIDC_CONTENT_STATUS_PING_KEY, "OK",
			    apr_time_now() + apr_time_from_sec(60)) == TRUE) &&
	    (oidc_cache_get(r, OIDC_CACHE_SECTION_HEALTH, OIDC_CONTENT_STATUS_PING_KEY, &value) == TRUE) &&
	    (value != NULL) && (_oidc_strcmp(value, "OK") == 0))
		ok = TRUE;

	if (oidc_cfg_metadata_dir_get(cfg) != NULL)
		s_provider = "metadata_dir";
	else if (oidc_cfg_provider_issuer_get(oidc_cfg_provider_get(cfg)) != NULL)
		s_provider = "static";
	else
		s_provider = "none";

	msg = apr_psprintf(r->pool, "%s\ncache: %s: %s\nprovider: metadata: %s\n", ok ? "OK" : "ERROR",
			   oidc_cfg_cache_impl_get(cfg)->name, ok ? "ok" : "fail", s_provider);

	return oidc_http_send(r, msg, _oidc_strlen(msg), "text/plain", ok ? OK : HTTP_SERVICE_UNAVAILABLE);
}

/*
 * whether a request on the OIDCMetricsPublish path is the readiness probe
 */
static apr_byte_t oidc_content_is_readiness_request(request_rec *r) {
	char *s_format = NULL;
	char *s_counter = NULL;
	oidc_util_url_parameter_get(r, OIDC_METRICS_FORMAT_PARAM, &s_format);
	oidc_util_url_parameter_get(r, OIDC_METRICS_COUNTER_PARAM, &s_counter);
	return ((_oidc_strcmp(s_format, OIDC_METRICS_FORMAT_STATUS) == 0) && (s_counter == NULL)) ? TRUE : FALSE;
}

/*
 * handle content generating requests
 */
int oidc_content_handler(request_rec *r) {
	oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	int rc = DECLINED;

	if ((r->parsed_uri.path != NULL) && (oidc_cfg_metrics_path_get(cfg) != NULL) &&
	    (_oidc_strcmp(r->parsed_uri.path, oidc_cfg_metrics_path_get(cfg)) == 0)) {
		/* the readiness probe works without OIDCMetricsData: it uses no metrics */
		if (oidc_content_is_readiness_request(r) == TRUE)
			return oidc_content_readiness(r);
		return oidc_metrics_handle_request(r);
	}

	if (oidc_content_enabled(r) == FALSE) {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_CONTENT_REQUEST_DECLINED);
		return DECLINED;
	}

	if (oidc_util_url_matches_redirect_uri(r, cfg) == TRUE) {

		rc = oidc_content_handle_redirect_uri_request(r, cfg);

	} else if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY) != NULL) {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_CONTENT_REQUEST_DISCOVERY);

		/* discovery may result in a 200 HTML page or a redirect to an external URL */
		rc = oidc_discovery_request(r, cfg);

	} else if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_AUTHN_POST) != NULL) {

		/* sending POST authentication request */
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_CONTENT_REQUEST_AUTHN_POST);

		/* HTML body has been generated and stored in the request state */
		rc = oidc_util_html_content_send(r);

	} else if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_AUTHN_PRESERVE) != NULL) {

		/* sending POST preserve request */
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_CONTENT_REQUEST_POST_PRESERVE);

		/* Javascript for HTML head has been generated and stored in the request state */
		rc = oidc_util_html_content_send(r);

	} else if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP) != NULL) {

		/* HTTP response has been generated and stored in the request state */
		rc = oidc_http_content_send(r);

	} else if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTML) != NULL) {

		/* HTML body has been generated and stored in the request state */
		rc = oidc_util_html_content_send(r);

	} /* else: an authenticated request for which content is produced downstream */

	return rc;
}

/*
 * check of mod_auth_openidc needs to handle this request
 */
apr_byte_t oidc_content_enabled(request_rec *r) {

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
