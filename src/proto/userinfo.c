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

#include "cfg/dir.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "names.h"
#include "proto/proto.h"
#include "util/key.h"

/*
 * parse a JWT response from the userinfo endpoint: at this point the response is not a JSON object
 * if the response is an encrypted and/or signed JWT, decrypt/verify it before validating it
 */
static apr_byte_t oidc_proto_userinfo_response_jwt_parse(request_rec *r, const oidc_cfg_t *cfg,
							 const oidc_provider_t *provider,
							 oidc_proto_userinfo_response_t *userinfo) {
	apr_byte_t rv = FALSE;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	oidc_jwt_t *jwt = NULL;
	char *alg = NULL;
	char *payload = NULL;
	const char *response = userinfo->s_claims;
	char *s_jwt_hdr = oidc_jose_jwt_header_peek(r, response, &alg, NULL, NULL);

	if (s_jwt_hdr == NULL) {
		oidc_error(r, "no JSON/JWT could be parsed from the userinfo endpoint response");
		goto end;
	}

	oidc_debug(r,
		   "enter: JWT header=%s, userinfo_signed_response_alg=%s, userinfo_encrypted_response_alg=%s, "
		   "userinfo_encrypted_response_enc=%s",
		   s_jwt_hdr, oidc_cfg_provider_userinfo_signed_response_alg_get(provider),
		   oidc_cfg_provider_userinfo_encrypted_response_alg_get(provider),
		   oidc_cfg_provider_userinfo_encrypted_response_enc_get(provider));

	if (oidc_util_key_symmetric_create(r, oidc_cfg_provider_client_secret_get(provider), oidc_jose_alg2keysize(alg),
					   OIDC_JOSE_ALG_SHA256, TRUE, &jwk) == FALSE)
		goto end;

	if (oidc_cfg_provider_userinfo_encrypted_response_alg_get(provider) != NULL) {
		if (oidc_jose_jwe_decrypt(r->pool, response,
					  oidc_util_key_symmetric_merge(r->pool, oidc_cfg_private_keys_get(cfg), jwk),
					  &payload, NULL, &err, TRUE) == FALSE) {
			oidc_error(r, "oidc_jose_jwe_decrypt failed: %s", oidc_jose_e2s(r->pool, err));
			goto end;
		}
		oidc_debug(r, "successfully decrypted JWE returned from userinfo endpoint: %s", payload);
		response = payload;
	}

	if (oidc_cfg_provider_userinfo_signed_response_alg_get(provider) == NULL) {
		oidc_error(r, "no signed userinfo response algorithm configured to verify the JWT returned from the "
			      "userinfo endpoint");
		goto end;
	}

	if (oidc_jose_jwt_parse(r->pool, response, &jwt,
				oidc_util_key_symmetric_merge(r->pool, oidc_cfg_private_keys_get(cfg), jwk), FALSE,
				&err) == FALSE) {
		oidc_error(r, "oidc_jose_jwt_parse failed: %s", oidc_jose_e2s(r->pool, err));
		goto end;
	}
	oidc_debug(r, "successfully parsed JWT with header=%s, and payload=%s", jwt->header.value.str,
		   jwt->payload.value.str);

	// discard the encryption key and load the signing key
	oidc_jose_jwk_destroy(jwk);
	jwk = NULL;

	if (oidc_util_key_symmetric_create(r, oidc_cfg_provider_client_secret_get(provider), 0, NULL, TRUE, &jwk) ==
	    FALSE)
		goto end;

	if (oidc_proto_jwt_verify(r, cfg, jwt, oidc_cfg_provider_jwks_uri_get(provider),
				  oidc_cfg_provider_ssl_validate_server_get(provider),
				  oidc_util_key_symmetric_merge(r->pool, NULL, jwk),
				  oidc_cfg_provider_userinfo_signed_response_alg_get(provider)) == FALSE) {

		oidc_error(r, "JWT signature could not be validated, aborting");
		goto end;
	}
	oidc_debug(r, "successfully verified signed JWT returned from userinfo endpoint: %s", jwt->payload.value.str);

	userinfo->jwt = apr_pstrdup(r->pool, response);
	userinfo->claims = oidc_json_copy(jwt->payload.value.json);
	userinfo->s_claims = apr_pstrdup(r->pool, jwt->payload.value.str);

	rv = TRUE;

end:

	if (jwt)
		oidc_jose_jwt_destroy(jwt);
	if (jwk)
		oidc_jose_jwk_destroy(jwk);

	return rv;
}

#define OIDC_COMPOSITE_CLAIM_NAMES "_claim_names"

/*
 * aggregated and distributed claims (OpenID Connect Core 1.0 section 5.6.2) are not resolved:
 * warn when a userinfo response carries them, since the claims they reference are passed on unresolved
 */
static void oidc_proto_userinfo_composite_claims_warn(request_rec *r, const oidc_json_t *claims) {
	if (oidc_json_object_get(claims, OIDC_COMPOSITE_CLAIM_NAMES) != NULL)
		oidc_warn(r,
			  "the userinfo response contains \"%s\": aggregated and distributed claims are not supported "
			  "and are passed on unresolved",
			  OIDC_COMPOSITE_CLAIM_NAMES);
}

/* The initial call and its one possible nonce retry share these. All are borrowed or live in r->pool. */
typedef struct {
	const char *method; /* the HTTP method that presents the access token, for the DPoP proof */
	const char *access_token;
	char *dpop;		   /* NULL unless the access token is a DPoP one */
	apr_hash_t *response_hdrs; /* NULL unless the access token is a DPoP one */
} oidc_userinfo_request_t;

/*
 * send the request to the userinfo endpoint: the answer is in userinfo->s_claims, its status in userinfo->response_code
 */
static apr_byte_t oidc_proto_userinfo_endpoint_call(request_rec *r, const oidc_cfg_t *cfg,
						    const oidc_provider_t *provider,
						    const oidc_userinfo_request_t *request,
						    oidc_proto_userinfo_response_t *userinfo) {

	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);

	/* a request that gets no answer has no status: not the one of the request before it either, which for the
	 * request that is repeated with a DPoP nonce is the 401 that asked for the nonce. With that left in place the
	 * caller would take a request that failed on the way for an access token that the provider refused */
	userinfo->response_code = 0;

	oidc_http_options_t opts = oidc_http_options_long(r, cfg, oidc_cfg_provider_ssl_validate_server_get(provider));
	oidc_http_options_client_cert(&opts, provider);
	opts.dpop = request->dpop;
	opts.response_code = &userinfo->response_code;
	opts.response_hdrs = request->response_hdrs;
	const char *url = oidc_cfg_provider_userinfo_endpoint_url_get(provider);
	apr_byte_t ok;
	switch (oidc_cfg_provider_userinfo_token_method_get(provider)) {
	case OIDC_USER_INFO_TOKEN_METHOD_HEADER:
		opts.access_token = request->access_token;
		ok = oidc_http_get(r, url, NULL, &opts, &userinfo->s_claims);
		break;
	case OIDC_USER_INFO_TOKEN_METHOD_POST: {
		apr_table_t *params = apr_table_make(r->pool, 1);
		apr_table_setn(params, OIDC_PROTO_ACCESS_TOKEN, request->access_token);
		ok = oidc_http_post_form(r, url, params, &opts, &userinfo->s_claims);
		break;
	}
	default:
		oidc_error(r, "unsupported userinfo token presentation method: %d",
			   oidc_cfg_provider_userinfo_token_method_get(provider));
		return FALSE;
	}
	if (ok == FALSE) {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_USERINFO_ERROR);
		return FALSE;
	}

	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_USERINFO, timing_start);

	return TRUE;
}

/*
 * set up the DPoP request header and response header tracking for the initial userinfo endpoint call
 */
static apr_byte_t oidc_proto_userinfo_request_dpop_init(request_rec *r, const oidc_cfg_t *cfg,
							const oidc_provider_t *provider,
							oidc_userinfo_request_t *request) {
	request->response_hdrs = oidc_proto_dpop_response_hdrs(r->pool);
	return oidc_proto_dpop_create(r, cfg, oidc_cfg_provider_userinfo_endpoint_url_get(provider), request->method,
				      request->access_token, NULL, &request->dpop);
}

/*
 * call the userinfo endpoint and decode the response as either a JSON object or a JWT
 */
static apr_byte_t oidc_proto_userinfo_response_resolve(request_rec *r, const oidc_cfg_t *cfg,
						       const oidc_provider_t *provider,
						       const oidc_userinfo_request_t *request,
						       oidc_proto_userinfo_response_t *userinfo) {
	if (oidc_proto_userinfo_endpoint_call(r, cfg, provider, request, userinfo) == FALSE)
		return FALSE;

	if (oidc_json_decode_object_err(r, userinfo->s_claims, &userinfo->claims, FALSE) == TRUE)
		return TRUE;

	// must be a JWT
	return oidc_proto_userinfo_response_jwt_parse(r, cfg, provider, userinfo);
}

/*
 * validate that the userinfo response contains a "sub" claim and that it matches the id_token "sub"
 */
static apr_byte_t oidc_proto_userinfo_request_validate_sub(request_rec *r, const char *id_token_sub,
							   const oidc_json_t *userinfo_claims) {
	char *user_info_sub = NULL;
	oidc_jose_get_string(r->pool, userinfo_claims, OIDC_CLAIM_SUB, FALSE, &user_info_sub, NULL);

	oidc_debug(r, "id_token_sub=%s, user_info_sub=%s", id_token_sub, user_info_sub);

	if ((user_info_sub == NULL) && (apr_table_get(r->subprocess_env, "OIDC_NO_USERINFO_SUB") == NULL)) {
		oidc_error(r,
			   "mandatory claim (\"%s\") was not returned from userinfo endpoint "
			   "(https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse)",
			   OIDC_CLAIM_SUB);
		return FALSE;
	}

	if ((id_token_sub != NULL) && (user_info_sub != NULL) && (_oidc_strcmp(id_token_sub, user_info_sub) != 0)) {
		oidc_error(r,
			   "\"%s\" claim (\"%s\") returned from userinfo endpoint does not match the one in "
			   "the id_token (\"%s\")",
			   OIDC_CLAIM_SUB, user_info_sub, id_token_sub);
		return FALSE;
	}

	return TRUE;
}

/*
 * get claims from the OP UserInfo endpoint using the provided access_token
 */
apr_byte_t oidc_proto_userinfo_request(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
				       const char *id_token_sub, const char *access_token,
				       const char *access_token_type, oidc_proto_userinfo_response_t *userinfo) {
	apr_byte_t rv = FALSE;
	const apr_byte_t by_post =
	    (oidc_cfg_provider_userinfo_token_method_get(provider) == OIDC_USER_INFO_TOKEN_METHOD_POST);
	oidc_userinfo_request_t request = {
	    .method = by_post ? "POST" : "GET",
	    .access_token = access_token,
	};

	/* a result that was used for a request before, as for the one that is repeated after a refresh of the access
	 * token, must not keep the status of that request when nothing is sent here: every request that is sent
	 * clears it by itself */
	userinfo->response_code = 0;

	oidc_debug(r, "enter, endpoint=%s, access_token=%s, token_type=%s",
		   oidc_cfg_provider_userinfo_endpoint_url_get(provider), oidc_http_log_mask_value(r, access_token),
		   access_token_type);

	if ((_oidc_strnatcasecmp(access_token_type, OIDC_PROTO_DPOP) == 0) &&
	    (oidc_proto_userinfo_request_dpop_init(r, cfg, provider, &request) == FALSE))
		goto end;

	if (oidc_proto_userinfo_response_resolve(r, cfg, provider, &request, userinfo) == FALSE)
		goto end;

	/* for plain JSON responses, check for an error and, with DPoP, possibly retry with a fresh nonce */
	if ((userinfo->jwt == NULL) && (oidc_json_check_error(r, userinfo->claims) == TRUE)) {

		if ((request.response_hdrs == NULL) ||
		    (oidc_proto_dpop_use_nonce(r, cfg, userinfo->claims, request.response_hdrs,
					       oidc_cfg_provider_userinfo_endpoint_url_get(provider), request.method,
					       request.access_token, &request.dpop) == FALSE))
			// a regular error response
			goto end;

		oidc_json_decref(userinfo->claims);
		userinfo->claims = NULL;

		if (oidc_proto_userinfo_response_resolve(r, cfg, provider, &request, userinfo) == FALSE)
			goto end;

		if (oidc_json_check_error(r, userinfo->claims) == TRUE)
			goto end;
	}

	oidc_proto_userinfo_composite_claims_warn(r, userinfo->claims);

	if (oidc_proto_userinfo_request_validate_sub(r, id_token_sub, userinfo->claims) == FALSE)
		goto end;

	rv = TRUE;

end:

	/* a request that failed leaves nothing but the status of the answer */
	if (rv == FALSE) {
		if (userinfo->claims != NULL)
			oidc_json_decref(userinfo->claims);
		userinfo->claims = NULL;
		userinfo->s_claims = NULL;
		userinfo->jwt = NULL;
	}

	return rv;
}
