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
 * A request to the redirect URI: what it is for, and the handler that it goes to
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "handle/handle.h"
#include "metrics/metrics.h"
#include "proto/proto.h"
#include "util/html.h"
#include "util/request_state.h"
#include "util/url.h"
#include "util/util.h"

/*
 * return the Javascript code used to handle an Implicit grant type
 * i.e. that posts the data returned by the OP in the URL fragment to the OIDCRedirectURI
 */
static int oidc_javascript_implicit(request_rec *r, oidc_cfg_t *cfg) {

	static const char implicit_js[] =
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

	static const char implicit_html_body[] = "    <p>Submitting...</p>\n"
						 "    <form method=\"post\" action=\"\">\n"
						 "      <p>\n"
						 "        <input type=\"hidden\" name=\"" OIDC_PROTO_RESPONSE_MODE
						 "\" value=\"" OIDC_PROTO_RESPONSE_MODE_FRAGMENT "\">\n"
						 "      </p>\n"
						 "    </form>\n";

	oidc_debug(r, "enter");

	/* prepare HTML/Javascript page to be sent in the content handler */
	return oidc_util_html_content_prep(r, OIDC_REQUEST_STATE_KEY_HTML, "Submitting...", implicit_js, "postOnLoad()",
					   implicit_html_body);
}

/*
 * pass the request on to the content handler; avoid:
 * "No authentication done but request not allowed without authentication"
 * by setting r->user
 */
static int oidc_redirect_uri_handle_in_content_handler(request_rec *r, oidc_cfg_t *cfg) {
	/* no authentication happened, so any OIDC_* headers on this request are the
	 * client's own and must not be passed on */
	oidc_pass_scrub_headers(r);
	r->user = "";
	return OK;
}

/*
 * handle a request to revoke a user session
 */
static int oidc_redirect_uri_handle_revoke_session(request_rec *r, oidc_cfg_t *cfg) {
	return oidc_revoke_session(r, cfg);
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
static int oidc_redirect_uri_handle_info(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session) {
	apr_byte_t needs_save = FALSE;
	char *s_extend_session = NULL;
	int rc = OK;

	oidc_util_url_parameter_get(r, OIDC_INFO_PARAM_EXTEND_SESSION, &s_extend_session);

	// need to establish user/claims for authorization purposes
	rc = oidc_handle_existing_session(
	    r, cfg, session, (s_extend_session == NULL) || (_oidc_strcmp(s_extend_session, "false") != 0), &needs_save);

	// retain this session across the authentication and content handler phases
	// by storing it in the request state; the content handler frees it, but it does not run when
	// the request is refused here or by an authorization check, so release it with the request
	apr_pool_userdata_set(session, OIDC_USERDATA_SESSION, oidc_session_retained_cleanup, r->pool);

	// record whether the session was modified and needs to be saved in the cache
	if (needs_save)
		oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_SAVE, "");

	return rc;
}

/*
 * match a "bare" request to the redirect URI, indicating implicit flow using the fragment response_mode
 */
static apr_byte_t oidc_redirect_uri_match_bare(const request_rec *r) {
	return (r->args == NULL) || (_oidc_strcmp(r->args, "") == 0);
}

/* dispatch-table entry for one redirect_uri sub-feature */
typedef struct oidc_redirect_uri_dispatch_t {
	/* matches the request to this sub-feature; when NULL the request matches on the query parameter below */
	apr_byte_t (*match)(const request_rec *r);
	/* query parameter that selects this sub-feature when match is NULL */
	const char *parameter;
	/* require an authenticated session, returning HTTP_UNAUTHORIZED (before counting) when there is none */
	apr_byte_t requires_auth;
	/* handles the matched request (set either handle for session-aware handlers or handle_no_session) */
	int (*handle)(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);
	int (*handle_no_session)(request_rec *r, oidc_cfg_t *cfg);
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
static const oidc_redirect_uri_dispatch_t _oidc_redirect_uri_dispatch[] = {
    {.match = oidc_proto_response_is_redirect,
     .handle = oidc_response_authorization_redirect,
     .metric = OM_REDIRECT_URI_AUTHN_RESPONSE_REDIRECT,
     .timing = TRUE},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_LOGOUT, .handle = oidc_logout, .metric = OM_REDIRECT_URI_REQUEST_LOGOUT},
    {.match = oidc_proto_response_is_post,
     .handle = oidc_response_authorization_post,
     .metric = OM_REDIRECT_URI_AUTHN_RESPONSE_POST,
     .timing = TRUE},
    {.match = oidc_discovery_is_response,
     .handle_no_session = oidc_discovery_response,
     .metric = OM_REDIRECT_URI_DISCOVERY_RESPONSE},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_INFO,
     .requires_auth = TRUE,
     .handle = oidc_redirect_uri_handle_info,
     .metric = OM_REDIRECT_URI_REQUEST_INFO},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_JWKS,
     .handle_no_session = oidc_redirect_uri_handle_in_content_handler,
     .metric = OM_REDIRECT_URI_REQUEST_JWKS},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_SESSION,
     .handle = oidc_check_session_request,
     .metric = OM_REDIRECT_URI_REQUEST_SESSION},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_REFRESH,
     .handle = oidc_refresh_token_request,
     .metric = OM_REDIRECT_URI_REQUEST_REFRESH},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_REQUEST_URI,
     .handle_no_session = oidc_request_uri,
     .metric = OM_REDIRECT_URI_REQUEST_REQUEST_URI},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_REMOVE_AT_CACHE,
     .handle_no_session = oidc_revoke_at_cache_remove,
     .metric = OM_REDIRECT_URI_REQUEST_REMOVE_AT_CACHE},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_REVOKE_SESSION,
     .handle_no_session = oidc_redirect_uri_handle_revoke_session,
     .metric = OM_REDIRECT_URI_REQUEST_REVOKE_SESSION},
    {.parameter = OIDC_REDIRECT_URI_REQUEST_DPOP,
     .handle_no_session = oidc_redirect_uri_handle_in_content_handler,
     .metric = OM_REDIRECT_URI_REQUEST_DPOP},
    {.match = oidc_redirect_uri_match_bare,
     .handle_no_session = oidc_javascript_implicit,
     .metric = OM_REDIRECT_URI_AUTHN_RESPONSE_IMPLICIT},
};

/*
 * handle all requests to the redirect_uri
 */
int oidc_redirect_uri_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session) {

	const oidc_redirect_uri_dispatch_t *entry = NULL;
	int rc = OK;

	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);

	for (int i = 0; i < (int)(sizeof(_oidc_redirect_uri_dispatch) / sizeof(oidc_redirect_uri_dispatch_t)); i++) {

		entry = &_oidc_redirect_uri_dispatch[i];

		if (entry->match ? (entry->match(r) == FALSE)
				 : (oidc_util_url_has_parameter(r, entry->parameter) == FALSE))
			continue;

		if ((entry->requires_auth) && (session->remote_user == NULL))
			return HTTP_UNAUTHORIZED;

		OIDC_METRICS_COUNTER_INC(r, cfg, entry->metric);

		rc = entry->handle ? entry->handle(r, cfg, session) : entry->handle_no_session(r, cfg);

		if (entry->timing) {
			oidc_metrics_timing_stop(r, cfg, OM_AUTHN_RESPONSE, timing_start);
		}

		return rc;
	}

	/* this is not an authorization response or logout request */

	/* check for "error" response */
	if (oidc_util_url_has_parameter(r, OIDC_PROTO_ERROR)) {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_REDIRECT_URI_ERROR_PROVIDER);

		rc = oidc_response_authorization_redirect(r, cfg, session);

		return rc;
	}

	OIDC_METRICS_COUNTER_INC(r, cfg, OM_REDIRECT_URI_ERROR_INVALID);

	oidc_error(
	    r, "The OpenID Connect callback URL received an invalid request: %s; returning HTTP_INTERNAL_SERVER_ERROR",
	    r->args);

	/* something went wrong */
	return oidc_util_html_send_error(
	    r, "Invalid Request", apr_psprintf(r->pool, "The OpenID Connect callback URL received an invalid request"),
	    HTTP_INTERNAL_SERVER_ERROR);
}
