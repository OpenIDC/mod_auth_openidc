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
 * The authorization providers for "Require claim" and "Require claims_expr": the claims of the user against the
 * words of the line (authz_spec.c tells them apart, authz_match.c matches one), and what to do when none matches
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "cfg/dir.h"
#include "handle/handle.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "util/html.h"
#include "util/request_state.h"
#include "util/url.h"

/* nothing matched, as an outcome that is kept apart from a denial */
#define OIDC_AUTHZ_NO_MATCH AUTHZ_NEUTRAL

#define OIDC_AUTHZ_ERROR "OIDC_AUTHZ_ERROR"

static void oidc_authz_error_add(request_rec *r, const char *msg) {
	const char *envvar = NULL;
	if (r->subprocess_env != NULL) {
		envvar = apr_table_get(r->subprocess_env, OIDC_AUTHZ_ERROR);
		oidc_debug(r, "adding %s to environment variable %s=%s", msg, OIDC_AUTHZ_ERROR, envvar);
		apr_table_set(r->subprocess_env, OIDC_AUTHZ_ERROR,
			      apr_psprintf(r->pool, "%s%s%s", envvar ? envvar : "", envvar ? "," : "", msg ? msg : ""));
	}
}

/*
 * get the claims and id_token from request state
 */
static void oidc_authz_get_claims_idtoken_scope(request_rec *r, oidc_json_t **claims, oidc_json_t **id_token,
						const char **scope) {
	*claims = oidc_util_request_state_json_get(r, OIDC_REQUEST_STATE_KEY_CLAIMS);
	*id_token = oidc_util_request_state_json_get(r, OIDC_REQUEST_STATE_KEY_IDTOKEN);
	*scope = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_SCOPE);
}

/*
 * merge the claims from the userinfo endpoint, the claims from the id_token, and the scope returned
 * from the userinfo endpoint into a single set of claims that can be used to authorize on
 */
static oidc_json_t *oidc_authz_merge_claims(request_rec *r) {
	oidc_json_t *result = oidc_json_object();
	oidc_json_t *claims = NULL;
	oidc_json_t *id_token = NULL;
	const char *scope = NULL;

	/* get the set of claims from the request state as they have been set in the authentication part earlier */
	oidc_authz_get_claims_idtoken_scope(r, &claims, &id_token, &scope);

	/* if scope was returned from the token endpoint, include it in the set of authorization claims */
	if (scope)
		oidc_json_object_set_new(result, OIDC_CLAIM_SCOPE, oidc_json_string(scope));

	/* merge userinfo claims into the authorization claims (take precedence over scope) */
	if (claims)
		oidc_json_merge(r, claims, result);

	/* merge id_token claims (e.g. "iss") into the authorization claims (take precedence over userinfo claims and
	 * scope) */
	if (id_token)
		oidc_json_merge(r, id_token, result);

	return result;
}

/*
 * check if this request should be passed to the content handler without applying authorization
 */
static apr_byte_t oidc_authz_skip_to_content_handler(request_rec *r) {
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY) != NULL)
		return TRUE;
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_AUTHN_POST) != NULL)
		return TRUE;
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_AUTHN_PRESERVE) != NULL)
		return TRUE;
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP) != NULL)
		return TRUE;
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTML) != NULL)
		return TRUE;
	return FALSE;
}

/*
 * see if the claims match a specification
 */
static apr_byte_t oidc_authz_24_match_word(request_rec *r, oidc_json_t *claims, const char *require_args, const char *w,
					   oidc_authz_match_claim_fn_type match_claim_fn) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	oidc_debug(r, "evaluating claim/expr specification: %s", w);

	/* see if we can match any of out input claims against this Require'd value */
	if (match_claim_fn(r, w, claims) == FALSE)
		return FALSE;

	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_AUTHZ_MATCH_REQUIRE_CLAIM, require_args);

	oidc_debug(r, "require claim/expr '%s' matched", w);

	return TRUE;
}

/*
 * match the claims against the specifications that were parsed from a "Require claim" line
 */
static authz_status oidc_authz_24_match_specs(request_rec *r, oidc_json_t *claims, const char *require_args,
					      const apr_array_header_t *specs,
					      oidc_authz_match_claim_fn_type match_claim_fn, int *count) {
	const char **words = apr_pcalloc(r->pool, (specs->nelts + 1) * sizeof(const char *));

	/* evaluate all of them first: a line with an expression that cannot be evaluated matches nothing */
	for (int i = 0; i < specs->nelts; i++) {
		words[i] = oidc_authz_spec_evaluate(r, &APR_ARRAY_IDX(specs, i, oidc_authz_spec_t), require_args);
		if (words[i] == NULL)
			return AUTHZ_DENIED;
	}

	for (int i = 0; i < specs->nelts; i++) {
		if (words[i][0] != '\0') {
			(*count)++;
			if (oidc_authz_24_match_word(r, claims, require_args, words[i], match_claim_fn) == TRUE)
				return AUTHZ_GRANTED;
		} else if (APR_ARRAY_IDX(specs, i, oidc_authz_spec_t).quote != '\0') {
			/* an empty word ends the list that ap_getword_conf yields, so one in quotes does that
			 * here; one without quotes would not have been a word */
			break;
		}
	}

	return OIDC_AUTHZ_NO_MATCH;
}

/*
 * match the claims against the words of a Require line that was not parsed beforehand
 */
static authz_status oidc_authz_24_match_words(request_rec *r, oidc_json_t *claims, const char *require_args,
					      oidc_authz_match_claim_fn_type match_claim_fn, int *count) {
	const char *t = require_args ? require_args : "";
	const char *w = ap_getword_conf(r->pool, &t);

	while ((w != NULL) && (w[0] != '\0')) {
		(*count)++;
		if (oidc_authz_24_match_word(r, claims, require_args, w, match_claim_fn) == TRUE)
			return AUTHZ_GRANTED;
		w = ap_getword_conf(r->pool, &t);
	}

	return OIDC_AUTHZ_NO_MATCH;
}

/*
 * Apache >=2.4 authorization routine: match the claims from the authenticated user against the Require primitive
 */
authz_status oidc_authz_24_worker(request_rec *r, oidc_json_t *claims, const char *require_args,
				  const void *parsed_require_args, oidc_authz_match_claim_fn_type match_claim_fn) {

	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	int count_oauth_claims = 0;
	authz_status rc = OIDC_AUTHZ_NO_MATCH;

	/* needed for anonymous authentication */
	if (r->user == NULL)
		return AUTHZ_DENIED_NO_USER;

	/* if no claims, impossible to satisfy */
	if (!claims)
		return AUTHZ_DENIED;

	/* loop over the Required specifications */
	if (parsed_require_args != NULL)
		rc = oidc_authz_24_match_specs(r, claims, require_args, parsed_require_args, match_claim_fn,
					       &count_oauth_claims);
	else
		rc = oidc_authz_24_match_words(r, claims, require_args, match_claim_fn, &count_oauth_claims);
	if (rc != OIDC_AUTHZ_NO_MATCH)
		return rc;

	/* if there wasn't anything after the Require claims directive... */
	if (count_oauth_claims == 0) {
		oidc_warn(r, "'require claim/expr' missing specification(s) in configuration, denying");
	}

	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_AUTHZ_ERROR_REQUIRE_CLAIM, require_args);

	oidc_debug(r, "could not match require claim expression '%s'", require_args);
	oidc_authz_error_add(r, require_args);

	return AUTHZ_DENIED;
}

#define OIDC_OAUTH_BEARER_SCOPE_ERROR "OIDC_OAUTH_BEARER_SCOPE_ERROR"
#define OIDC_OAUTH_BEARER_SCOPE_ERROR_VALUE                                                                            \
	"Bearer error=\"insufficient_scope\", error_description=\"Different scope(s) or other claims required\""

/*
 * whether the request was authenticated with an access token: always with the AuthType that is for those, and
 * with the one that takes both when the request presented a token, which its authentication has left in the
 * request as the type that was used
 */
static apr_byte_t oidc_authz_request_is_oauth20(request_rec *r) {
	if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_OAUTH20) == 0)
		return TRUE;
	return (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_BOTH) == 0) && (r->ap_auth_type != NULL) &&
	       (_oidc_strnatcasecmp(r->ap_auth_type, OIDC_AUTH_TYPE_OPENID_OAUTH20) == 0);
}

/*
 * find out which action we need to take when encountering an unauthorized request
 */
static authz_status oidc_authz_24_unauthorized_user(request_rec *r) {

	const char *html_head = NULL;

	oidc_debug(r, "enter");

	oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	if (oidc_authz_request_is_oauth20(r) == TRUE) {
		/* counted without a value: the access token of this request was accepted; one that is rejected
		 * never gets here and is counted, with the check that it failed, in oidc_oauth_check_userid */
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHZ_ERROR_OAUTH20);
		oidc_debug(r, "setting environment variable %s to \"%s\" for usage in mod_headers",
			   OIDC_OAUTH_BEARER_SCOPE_ERROR, OIDC_OAUTH_BEARER_SCOPE_ERROR_VALUE);
		apr_table_set(r->subprocess_env, OIDC_OAUTH_BEARER_SCOPE_ERROR, OIDC_OAUTH_BEARER_SCOPE_ERROR_VALUE);
		return AUTHZ_DENIED;
	}

	/* see if we've configured OIDCUnAutzAction for this path */
	switch (oidc_cfg_dir_unauthz_action_get(r)) {
	case OIDC_UNAUTHZ_RETURN403:
	case OIDC_UNAUTHZ_RETURN401:
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHZ_ACTION_401);
		oidc_util_html_send_error(r, "Authorization Error", oidc_cfg_dir_unauthz_arg_get(r), HTTP_UNAUTHORIZED);
		return AUTHZ_DENIED;
	case OIDC_UNAUTHZ_RETURN302:
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHZ_ACTION_302);
		html_head = apr_psprintf(r->pool, "<meta http-equiv=\"refresh\" content=\"0; url=%s\">",
					 oidc_util_html_escape(r->pool, oidc_cfg_dir_unauthz_arg_get(r)));
		oidc_util_html_send(r, "Authorization Error Redirect", html_head, NULL, NULL, HTTP_UNAUTHORIZED);
		r->header_only = 1;
		return AUTHZ_DENIED;
	case OIDC_UNAUTHZ_AUTHENTICATE:
		/* Do not redirect requests that cannot complete authentication; OIDCUnAuthAction may identify them. */
		if (oidc_cfg_dir_unauth_expr_is_set(r) == TRUE) {
			if (oidc_cfg_dir_unauth_action_get(r) != OIDC_UNAUTH_AUTHENTICATE) {
				OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHZ_ACTION_401);
				return AUTHZ_DENIED;
			}
		} else if (oidc_request_is_auth_capable(r) == FALSE) {
			OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHZ_ACTION_401);
			return AUTHZ_DENIED;
		}

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHZ_ACTION_AUTH);

		break;
	}

	const oidc_request_authn_t authn = {
	    .original_url = oidc_util_url_cur(r, oidc_cfg_x_forwarded_headers_get(cfg)),
	    .auth_request_params = oidc_cfg_dir_path_auth_request_params_get(r),
	    .path_scope = oidc_cfg_dir_path_scope_get(r),
	};
	oidc_request_authenticate_user(r, cfg, &authn);

	const char *location = oidc_http_hdr_out_location_get(r);

	if ((oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY) != NULL) && (location == NULL))
		return AUTHZ_GRANTED;

	if (location != NULL) {
		oidc_debug(r, "send HTML refresh with authorization redirect: %s", location);
		oidc_http_hdr_out_location_set(r, NULL);
		html_head = apr_psprintf(r->pool, "<meta http-equiv=\"refresh\" content=\"0; url=%s\">",
					 oidc_util_html_escape(r->pool, location));
		oidc_util_html_send(r, "Stepup Authentication", html_head, NULL, NULL, HTTP_UNAUTHORIZED);
		r->header_only = 1;
	}

	return AUTHZ_DENIED;
}

/*
 * generic Apache >=2.4 authorization hook for this module
 * handles both OpenID Connect or OAuth 2.0 in the same way, based on the claims stored in the session
 */
static authz_status oidc_authz_24_checker(request_rec *r, const char *require_args, const void *parsed_require_args,
					  oidc_authz_match_claim_fn_type match_claim_fn) {

	oidc_debug(r, "enter: (r->user=%s) require_args=\"%s\"", r->user, require_args);

	/* check for anonymous access and PASS mode */
	if ((r->user != NULL) && (_oidc_strlen(r->user) == 0)) {
		if (oidc_cfg_dir_unauth_action_get(r) == OIDC_UNAUTH_PASS)
			return AUTHZ_GRANTED;
		if (oidc_authz_skip_to_content_handler(r) == TRUE)
			return AUTHZ_GRANTED;
		if (r->method_number == M_OPTIONS)
			return AUTHZ_GRANTED;
	}

	/* Rebuild merged claims for each authorization phase or subrequest; request state may have changed. */
	oidc_json_t *claims = oidc_authz_merge_claims(r);

	/* dispatch to the >=2.4 specific authz routine */
	authz_status rc = oidc_authz_24_worker(r, claims, require_args, parsed_require_args, match_claim_fn);

	/* cleanup */
	if (claims)
		oidc_json_decref(claims);

	if ((rc == AUTHZ_DENIED) && ap_auth_type(r))
		rc = oidc_authz_24_unauthorized_user(r);

	return rc;
}

authz_status oidc_authz_24_checker_claim(request_rec *r, const char *require_args, const void *parsed_require_args) {
	return oidc_authz_24_checker(r, require_args, parsed_require_args, oidc_authz_match_claim);
}

#ifdef USE_LIBJQ
authz_status oidc_authz_24_checker_claims_expr(request_rec *r, const char *require_args,
					       const void *parsed_require_args) {
	return oidc_authz_24_checker(r, require_args, parsed_require_args, oidc_authz_match_claims_expr);
}
#endif
