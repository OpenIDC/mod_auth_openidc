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
 * An access token validated by the introspection endpoint of the authorization server
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "cfg/oauth.h"
#include "handle/oauth.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "proto/proto.h"
#include "util/util.h"

/*
 * validate an access token against the validation endpoint of the Authorization server and gets a response back
 */
static apr_byte_t oidc_oauth_validate_access_token(request_rec *r, const oidc_cfg_t *cfg, const char *token,
						   char **response) {

	oidc_debug(r, "enter");

	char *basic_auth = NULL;
	char *bearer_auth = NULL;

	/* assemble parameters to call the token endpoint for validation */
	apr_table_t *params = apr_table_make(r->pool, 4);

	/* add any configured extra static parameters to the introspection endpoint */
	oidc_util_table_add_query_encoded_params(r->pool, params,
						 oidc_cfg_oauth_introspection_endpoint_params_get(cfg));

	/* add the access_token itself */
	apr_table_addn(params, oidc_cfg_oauth_introspection_token_param_name_get(cfg), token);

	const char *bearer_token_cfg = oidc_cfg_oauth_introspection_client_auth_bearer_token_get(cfg);
	const char *bearer_access_token_auth =
	    ((bearer_token_cfg != NULL) && (_oidc_strcmp(bearer_token_cfg, "") == 0)) ? token : bearer_token_cfg;

	/* a JWT client assertion is addressed to the configured issuer identifier of the AS (RFC 10070), or else
	 * to the introspection endpoint URL as before */
	oidc_proto_endpoint_auth_aud_t aud = {
	    .value = oidc_cfg_oauth_introspection_endpoint_auth_aud_get(cfg),
	    .is_issuer = TRUE,
	};
	if (aud.value == NULL) {
		aud.value = oidc_cfg_oauth_introspection_endpoint_url_get(cfg);
		aud.is_issuer = FALSE;
	}

	/* add the token endpoint authentication credentials */
	oidc_proto_endpoint_auth_t auth = {
	    .method = oidc_cfg_oauth_introspection_endpoint_auth_get(cfg),
	    .alg = oidc_cfg_oauth_introspection_endpoint_auth_alg_get(cfg),
	    .client_id = oidc_cfg_oauth_client_id_get(cfg),
	    .client_secret = oidc_cfg_oauth_client_secret_get(cfg),
	    .audience = aud,
	    .bearer_access_token = bearer_access_token_auth,
	};
	if (oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic_auth, &bearer_auth) == FALSE)
		return FALSE;

	oidc_http_options_t opts = oidc_http_options_long(r, cfg, oidc_cfg_oauth_ssl_validate_server_get(cfg));
	opts.ssl_cert = oidc_cfg_oauth_introspection_endpoint_tls_client_cert_get(cfg);
	opts.ssl_key = oidc_cfg_oauth_introspection_endpoint_tls_client_key_get(cfg);
	opts.ssl_key_pwd = oidc_cfg_oauth_introspection_endpoint_tls_client_key_pwd_get(cfg);
	opts.basic_auth = basic_auth;
	opts.access_token = bearer_auth;
	const char *url = oidc_cfg_oauth_introspection_endpoint_url_get(cfg);
	if (oidc_cfg_oauth_introspection_endpoint_method_get(cfg) == OIDC_INTROSPECTION_METHOD_GET)
		return oidc_http_get(r, url, params, &opts, response);
	return oidc_http_post_form(r, url, params, &opts, response);
}

/*
 * check the value of the "active" claim in an introspection response
 */
static apr_byte_t oidc_oauth_introspection_active_is_valid(request_rec *r, const oidc_json_t *active) {
	if (oidc_json_is_boolean(active)) {
		if (oidc_json_is_true(active))
			return TRUE;
		oidc_debug(r, "\"%s\" boolean object with value \"false\" found in response JSON object",
			   OIDC_PROTO_ACTIVE);
		return FALSE;
	}
	if (oidc_json_is_string(active)) {
		if (_oidc_strnatcasecmp(oidc_json_string_value(active), "true") == 0)
			return TRUE;
		oidc_debug(r,
			   "\"%s\" string object with value that is not equal to \"true\" found in response JSON "
			   "object: %s",
			   OIDC_PROTO_ACTIVE, oidc_json_string_value(active));
		return FALSE;
	}
	oidc_debug(r, "no \"%s\" boolean or string object found in response JSON object", OIDC_PROTO_ACTIVE);
	return FALSE;
}

/*
 * validate the introspection response (active claim + expiry) and cache it on success
 */
static apr_byte_t oidc_oauth_introspection_validate_and_cache(request_rec *r, const oidc_cfg_t *cfg,
							      const char *access_token, oidc_json_t *result) {
	const oidc_json_t *active = oidc_json_object_get(result, OIDC_PROTO_ACTIVE);
	apr_time_t cache_until = apr_time_now() + apr_time_from_sec(OIDC_OAUTH_CACHE_DEFAULT_EXPIRY_SECONDS);

	if (active != NULL) {
		if (oidc_oauth_introspection_active_is_valid(r, active) == FALSE) {
			OIDC_METRICS_ERROR_REASON(r, "inactive");
			return FALSE;
		}
		if (oidc_oauth_cache_expiry(r, result, OIDC_CLAIM_EXP, OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_ABSOLUTE,
					    OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_OPTIONAL, &cache_until) == FALSE) {
			OIDC_METRICS_ERROR_REASON(r, "exp");
			return FALSE;
		}
	} else {
		const char *expiry_claim_name = oidc_cfg_oauth_introspection_token_expiry_claim_name_get(cfg);
		/* the "active" member is REQUIRED by RFC 7662; warn when it is absent since validity is then
		 * derived solely from the (possibly optional) configured expiry claim */
		oidc_warn(r,
			  "introspection response did not contain the RFC 7662 \"%s\" member; token validity is "
			  "determined solely from the \"%s\" expiry claim",
			  OIDC_PROTO_ACTIVE, expiry_claim_name);
		if (oidc_oauth_cache_expiry(
			r, result, expiry_claim_name, oidc_cfg_oauth_introspection_token_expiry_claim_format_get(cfg),
			oidc_cfg_oauth_introspection_token_expiry_claim_required_get(cfg), &cache_until) == FALSE) {
			OIDC_METRICS_ERROR_REASON(r, "exp");
			return FALSE;
		}
	}

	/* set it in the cache so subsequent request don't need to validate the access_token and get the claims anymore
	 */
	oidc_oauth_cache_set(r, cfg, cache_until, access_token, result);
	return TRUE;
}

/*
 * fetch and validate an introspection result for the given access_token from the AS
 */
static apr_byte_t oidc_oauth_introspect(request_rec *r, const oidc_cfg_t *cfg, const char *access_token,
					oidc_json_t **result) {
	char *s_json = NULL;

	/* not cached, go out and validate the access_token against the Authorization server and get the JSON
	 * claims back */
	if (oidc_oauth_validate_access_token(r, cfg, access_token, &s_json) == FALSE) {
		oidc_error(r, "could not get a validation response from the Authorization server");
		OIDC_METRICS_ERROR_REASON(r, "introspection");
		return FALSE;
	}

	/* decode and see if it is not an error response somehow */
	if (oidc_json_decode_and_check_error(r, s_json, result) == FALSE) {
		OIDC_METRICS_ERROR_REASON(r, "introspection");
		return FALSE;
	}

	if (oidc_oauth_introspection_validate_and_cache(r, cfg, access_token, *result) == FALSE) {
		oidc_json_decref(*result);
		*result = NULL;
		return FALSE;
	}

	return TRUE;
}

/*
 * shape the introspection result into the form returned to the caller: a PingFederate-style
 * nested access_token (enriched with client_id/scope) or the spec-compliant result as-is
 */
static void oidc_oauth_shape_introspection_token(oidc_json_t *result, oidc_json_t **token) {
	oidc_json_t *tkn = oidc_json_object_get(result, OIDC_PROTO_ACCESS_TOKEN);
	if ((tkn != NULL) && (oidc_json_is_object(tkn))) {
		/*
		 * assume PingFederate validation: copy over those claims from the access_token
		 * that are relevant for authorization purposes
		 */
		oidc_json_object_set(tkn, OIDC_PROTO_CLIENT_ID, oidc_json_object_get(result, OIDC_PROTO_CLIENT_ID));
		oidc_json_object_set(tkn, OIDC_PROTO_SCOPE, oidc_json_object_get(result, OIDC_PROTO_SCOPE));
		/* return only the pimped access_token results */
		*token = oidc_json_copy(tkn);
		oidc_json_decref(result);
	} else {
		/* assume spec compliant introspection */
		*token = result;
	}
}

/*
 * resolve and validate an access_token against the configured Authorization Server
 */
apr_byte_t oidc_oauth_introspect_access_token(request_rec *r, const oidc_cfg_t *cfg, const char *access_token,
					      oidc_json_t **token, char **response) {
	oidc_json_t *result = NULL;

	/* see if we've got the claims for this access_token cached already */
	oidc_oauth_cache_get(r, cfg, access_token, &result);

	if ((result == NULL) && (oidc_oauth_introspect(r, cfg, access_token, &result) == FALSE))
		return FALSE;

	/* return the access_token JSON object */
	oidc_oauth_shape_introspection_token(result, token);

	/* stringify the response */
	*response = oidc_json_encode(r->pool, *token, OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT);

	return TRUE;
}
