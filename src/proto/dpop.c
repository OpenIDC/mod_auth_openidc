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

#include "metrics/metrics.h"
#include "names.h"
#include "proto/proto.h"
#include "util/key.h"

#define OIDC_PROTO_DPOP_JWT_TYP "dpop+jwt"

apr_hash_t *oidc_proto_dpop_response_hdrs(apr_pool_t *pool) {
	apr_hash_t *response_hdrs = apr_hash_make(pool);
	apr_hash_set(response_hdrs, OIDC_HTTP_HDR_AUTHORIZATION, APR_HASH_KEY_STRING, "");
	apr_hash_set(response_hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING, "");
	apr_hash_set(response_hdrs, OIDC_HTTP_HDR_CONTENT_TYPE, APR_HASH_KEY_STRING, "");
	return response_hdrs;
}

apr_byte_t oidc_proto_dpop_use_nonce(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *j_result,
				     apr_hash_t *response_hdrs, const char *url, const char *method,
				     const char *access_token, char **dpop) {
	apr_byte_t rv = FALSE;
	const char *dpop_nonce = NULL;

	const oidc_json_t *j_error = oidc_json_object_get(j_result, OIDC_PROTO_ERROR);
	if ((j_error == NULL) || (!oidc_json_is_string(j_error)) ||
	    (_oidc_strcmp(oidc_json_string_value(j_error), OIDC_PROTO_DPOP_USE_NONCE) != 0))
		goto end;

	/* try again with a DPoP nonce provided by the server */
	dpop_nonce = (char *)apr_hash_get(response_hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING);
	if (dpop_nonce == NULL) {
		oidc_error(r, "error is \"%s\" but no \"%s\" header found", OIDC_PROTO_DPOP_USE_NONCE,
			   OIDC_HTTP_HDR_DPOP_NONCE);
		goto end;
	}

	rv = oidc_proto_dpop_create(r, cfg, url, method, access_token, dpop_nonce, dpop);

	if (rv == TRUE)
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_DPOP_RETRY);

end:

	oidc_debug(r, "leave: %d, dpop=%s", rv, *dpop ? "true" : "false");

	return rv;
}

/* DPoP proofs are signed with PS256 rather than RS256 when the signing key is an RSA key */
#define OIDC_PROTO_DPOP_USE_PSA_FOR_RSA TRUE

/*
 * returns the JWS algorithm that the DPoP proofs are signed with, NULL when no usable signing key is configured
 */
const char *oidc_proto_dpop_signing_alg(const oidc_cfg_t *cfg) {
	return oidc_proto_jwt_alg_for_key(
	    oidc_util_key_list_first(oidc_cfg_private_keys_get(cfg), -1, OIDC_JOSE_JWK_SIG_STR),
	    OIDC_PROTO_DPOP_USE_PSA_FOR_RSA);
}

/*
 * the URL of a request as the "htu" claim of the proof for it: without query and fragment (RFC 9449, section 4.2),
 * which is what a server compares it with
 */
static const char *oidc_proto_dpop_htu(apr_pool_t *pool, const char *url) {
	return (url != NULL) ? apr_pstrmemdup(pool, url, strcspn(url, "?#")) : NULL;
}

/*
 * generate a DPoP proof for the specified URL/method/access_token
 */
apr_byte_t oidc_proto_dpop_create(request_rec *r, const oidc_cfg_t *cfg, const char *url, const char *method,
				  const char *access_token, const char *nonce, char **dpop) {
	apr_byte_t rv = FALSE;
	oidc_jwt_t *jwt = NULL;
	oidc_jwk_t *jwk = NULL;
	oidc_jose_error_t err;
	char *s_jwk = NULL;
	char *ath = NULL;
	const char *jti = NULL;

	oidc_debug(r, "enter");

	/* the identifier by which a server refuses a proof that it has seen before */
	jti = oidc_proto_jti_gen(r);
	if (jti == NULL)
		goto end;

	if (oidc_proto_jwt_create_from_first_pkey(r, cfg, &jwk, &jwt, OIDC_PROTO_DPOP_USE_PSA_FOR_RSA) == FALSE)
		goto end;

	oidc_json_object_set_new(jwt->header.value.json, OIDC_CLAIM_TYP, oidc_json_string(OIDC_PROTO_DPOP_JWT_TYP));
	if (oidc_jose_jwk_to_public_json(r->pool, jwk, &s_jwk, &err) == FALSE) {
		oidc_error(r, "oidc_jose_jwk_to_public_json failed: %s", oidc_jose_e2s(r->pool, err));
		goto end;
	}
	if (oidc_jose_jwt_hdr_set_json(jwt, OIDC_CLAIM_JWK, s_jwk, &err) == FALSE) {
		oidc_error(r, "oidc_jose_jwt_hdr_set_json failed: %s", oidc_jose_e2s(r->pool, err));
		goto end;
	}

	oidc_json_object_set_new(jwt->payload.value.json, OIDC_CLAIM_JTI, oidc_json_string(jti));
	oidc_json_object_set_new(jwt->payload.value.json, OIDC_CLAIM_HTM, oidc_json_string(method));
	oidc_json_object_set_new(jwt->payload.value.json, OIDC_CLAIM_HTU,
				 oidc_json_string(oidc_proto_dpop_htu(r->pool, url)));
	oidc_json_object_set_new(jwt->payload.value.json, OIDC_CLAIM_IAT,
				 oidc_json_integer(apr_time_sec(apr_time_now())));

	if (access_token != NULL) {
		if (oidc_jose_hash_and_base64url_encode(r->pool, OIDC_JOSE_ALG_SHA256, access_token,
							(int)_oidc_strlen(access_token), &ath, &err) == FALSE) {
			oidc_error(r, "oidc_jose_hash_and_base64url_encode failed: %s", oidc_jose_e2s(r->pool, err));
			goto end;
		}
		oidc_json_object_set_new(jwt->payload.value.json, OIDC_CLAIM_ATH, oidc_json_string(ath));
	}

	if (nonce != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, OIDC_CLAIM_NONCE, oidc_json_string(nonce));

	if (oidc_proto_jwt_sign_and_serialize(r, jwk, jwt, dpop) == FALSE)
		goto end;

	rv = TRUE;

end:

	if (jwt)
		oidc_jose_jwt_destroy(jwt);

	return rv;
}
