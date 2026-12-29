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
 * An access token that is a JWT, validated here with the keys of the authorization server
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "cfg/oauth.h"
#include "handle/oauth.h"
#include "jose/jose.h"
#include "metrics/metrics.h"
#include "proto/proto.h"
#include "util/key.h"
#include "util/util.h"

/*
 * validate the "aud" claim of a locally validated JWT access token against the configured
 * audience value(s): this resource server must be among the intended recipients of the token,
 * but - unlike an id_token - other audiences may legitimately be present as well
 */
static apr_byte_t oidc_oauth_validate_jwt_aud(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *claims) {
	const apr_array_header_t *arr = oidc_cfg_oauth_verify_aud_values_get(cfg);
	const oidc_json_t *aud = NULL;

	/* no audience configured: nothing to match against */
	if ((arr == NULL) || (arr->nelts == 0))
		return TRUE;

	aud = oidc_json_object_get(claims, OIDC_CLAIM_AUD);
	if (aud == NULL) {
		oidc_error(r,
			   "JWT access token does not contain an \"%s\" claim, so it cannot be matched against the "
			   "configured " OIDCOAuthVerifyAudience " value(s)",
			   OIDC_CLAIM_AUD);
		return FALSE;
	}

	if (oidc_json_is_string(aud)) {
		for (int i = 0; i < arr->nelts; i++)
			if (_oidc_strcmp(oidc_json_string_value(aud), APR_ARRAY_IDX(arr, i, const char *)) == 0)
				return TRUE;
	} else if (oidc_json_is_array(aud)) {
		/* "aud" may be a single string or an array of strings (RFC 7519 section 4.1.3) */
		for (int i = 0; i < arr->nelts; i++)
			if (oidc_json_array_has_value(r, aud, APR_ARRAY_IDX(arr, i, const char *)) == TRUE)
				return TRUE;
	} else {
		oidc_error(r, "\"%s\" claim in the JWT access token is neither a string nor an array", OIDC_CLAIM_AUD);
		return FALSE;
	}

	oidc_error(r,
		   "none of the configured " OIDCOAuthVerifyAudience " values matches the \"%s\" claim in the JWT "
		   "access token",
		   OIDC_CLAIM_AUD);
	return FALSE;
}

/*
 * validate the "iss" claim of a locally validated JWT access token against the configured issuer
 */
static apr_byte_t oidc_oauth_validate_jwt_iss(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *claims) {
	const char *iss = oidc_cfg_oauth_verify_issuer_get(cfg);
	char *s_iss = NULL;

	/* no issuer configured: nothing to match against */
	if (iss == NULL)
		return TRUE;

	if (oidc_json_object_get_string(r->pool, claims, OIDC_CLAIM_ISS, &s_iss, NULL) == FALSE)
		return FALSE;

	if (s_iss == NULL) {
		oidc_error(r,
			   "JWT access token does not contain an \"%s\" claim, so it cannot be matched against the "
			   "configured " OIDCOAuthVerifyIssuer " value (%s)",
			   OIDC_CLAIM_ISS, iss);
		return FALSE;
	}

	if (oidc_util_issuer_match(iss, s_iss) == FALSE) {
		oidc_error(r,
			   "configured " OIDCOAuthVerifyIssuer " (%s) does not match the \"%s\" claim (%s) in the "
			   "JWT access token",
			   iss, OIDC_CLAIM_ISS, s_iss);
		return FALSE;
	}

	return TRUE;
}

/*
 * Validate RFC 9068 resource-server claims even on cache hits, which may be shared by vhosts
 * with different audience or issuer settings.
 */
static apr_byte_t oidc_oauth_validate_jwt_claims(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *claims) {
	if (oidc_oauth_validate_jwt_iss(r, cfg, claims) == FALSE) {
		OIDC_METRICS_ERROR_REASON(r, "iss");
		return FALSE;
	}
	if (oidc_oauth_validate_jwt_aud(r, cfg, claims) == FALSE) {
		OIDC_METRICS_ERROR_REASON(r, "aud");
		return FALSE;
	}
	return TRUE;
}

static oidc_jwt_t *oidc_oauth_jwt_parse(request_rec *r, oidc_cfg_t *cfg, const char *access_token) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	apr_hash_t *decrypt_keys = NULL;

	apr_hash_t *decrypt_shared_keys = oidc_cfg_oauth_decrypt_shared_keys_get(cfg);
	if (decrypt_shared_keys != NULL) {
		/* symmetric decryption keys configured with OIDCOAuthDecryptSharedKeys */
		decrypt_keys = oidc_util_key_sets_merge(r->pool, decrypt_shared_keys, oidc_cfg_private_keys_get(cfg));
	} else {
		/* fall back to a symmetric key derived from the client secret configured for the
		 * OpenID Connect provider, alongside the OIDCPrivateKeyFiles key material */
		if (oidc_util_key_symmetric_create(r, oidc_cfg_provider_client_secret_get(oidc_cfg_provider_get(cfg)),
						   0, NULL, TRUE, &jwk) == FALSE)
			return NULL;
		decrypt_keys = oidc_util_key_symmetric_merge(r->pool, oidc_cfg_private_keys_get(cfg), jwk);
	}

	oidc_jwt_t *jwt = NULL;
	if (oidc_jose_jwt_parse(r->pool, access_token, &jwt, decrypt_keys, FALSE, &err) == FALSE) {
		oidc_error(r, "could not parse JWT from access_token: %s", oidc_jose_e2s(r->pool, err));
		OIDC_METRICS_ERROR_REASON(r, "parse");
		oidc_jose_jwk_destroy(jwk);
		return NULL;
	}

	oidc_jose_jwk_destroy(jwk);
	oidc_debug(r, "successfully parsed JWT with header: %s", jwt->header.value.str);
	return jwt;
}

static apr_byte_t oidc_oauth_jwt_verify_signature(request_rec *r, oidc_cfg_t *cfg, oidc_jwt_t *jwt) {
	const apr_array_header_t *verify_public_keys = oidc_cfg_oauth_verify_public_keys_get(cfg);
	apr_hash_t *verify_shared_keys = oidc_cfg_oauth_verify_shared_keys_get(cfg);
	const char *verify_jwks_uri = oidc_cfg_oauth_verify_jwks_uri_get(cfg);

	oidc_debug(
	    r, "verify JWT against %d statically configured public keys and %d shared keys, with JWKs URI set to %s",
	    verify_public_keys ? verify_public_keys->nelts : 0,
	    verify_shared_keys ? apr_hash_count(verify_shared_keys) : 0, verify_jwks_uri);

	/* the JWKs cache refresh interval is shared with the OIDC provider one (OIDCJWKSRefreshInterval),
	 * as documented in auth_openidc.conf */
	oidc_jwks_uri_t jwks_uri = {
	    .uri = verify_jwks_uri,
	    .refresh_interval = oidc_cfg_provider_jwks_uri_refresh_interval_get(oidc_cfg_provider_get(cfg)),
	};
	if (oidc_proto_jwt_verify(r, cfg, jwt, &jwks_uri, oidc_cfg_oauth_ssl_validate_server_get(cfg),
				  oidc_util_key_sets_merge(r->pool, verify_shared_keys, verify_public_keys),
				  NULL) == FALSE) {
		oidc_error(r, "JWT access token signature could not be validated, aborting");
		OIDC_METRICS_ERROR_REASON(r, "signature");
		return FALSE;
	}

	oidc_debug(r, "successfully verified JWT access token: %s", jwt->payload.value.str);
	return TRUE;
}

static void oidc_oauth_jwt_cache_claims(request_rec *r, const oidc_cfg_t *cfg, const char *access_token,
					oidc_json_t *claims) {
	/* cache the validated claims bounded by the token's expiry so subsequent requests carrying the same
	 * bearer token skip re-verification; "exp" is mandatory and was verified above, so it always bounds
	 * the entry here and the default below is not reached */
	apr_time_t cache_until = apr_time_now() + apr_time_from_sec(OIDC_OAUTH_CACHE_DEFAULT_EXPIRY_SECONDS);
	if (oidc_oauth_cache_expiry(r, claims, OIDC_CLAIM_EXP, OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_ABSOLUTE,
				    OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_OPTIONAL, &cache_until) == TRUE)
		oidc_oauth_cache_set(r, cfg, cache_until, access_token, claims);
}

/*
 * validate a JWT access token (locally)
 *
 * NB: reuses the following settings from the OIDC (RP) configuration section, as documented
 *     in auth_openidc.conf:
 *     - the JWKs cache refresh interval (OIDCJWKSRefreshInterval)
 *     - decryption key material (OIDCPrivateKeyFiles)
 *
 * OIDCOAuthRemoteUserClaim client_id
 * # 32x 61 hex
 * OIDCOAuthVerifySharedKeys aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
 */
apr_byte_t oidc_oauth_jwt_validate_access_token(request_rec *r, oidc_cfg_t *cfg, const char *access_token,
						oidc_json_t **token, char **response) {

	oidc_debug(r, "enter: JWT access_token header=%s",
		   oidc_jose_jwt_header_peek(r, access_token, NULL, NULL, NULL));

	oidc_json_t *cached = NULL;

	/* Reuse cached validation until token expiry or the configured introspection interval. */
	oidc_oauth_cache_get(r, cfg, access_token, &cached);
	if (cached != NULL) {
		if (oidc_oauth_validate_jwt_claims(r, cfg, cached) == FALSE) {
			oidc_json_decref(cached);
			return FALSE;
		}
		*token = cached;
		*response = oidc_json_encode(r->pool, cached, OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT);
		return TRUE;
	}

	oidc_jwt_t *jwt = oidc_oauth_jwt_parse(r, cfg, access_token);
	if (jwt == NULL)
		return FALSE;

	/*
	 * RFC 9068 requires exp. Validate iss and aud after signature verification, including on
	 * cache hits; iat is not enforced for access tokens.
	 */
	const oidc_proto_jwt_validation_t validation = {
	    .issuer = NULL,
	    .require_exp = TRUE,
	    .require_iat = FALSE,
	    .iat_slack = OIDC_IAT_SLACK_DISABLED,
	};
	apr_byte_t valid = FALSE;
	if (oidc_proto_jwt_validate(r, jwt, &validation) == FALSE)
		goto end;
	if (oidc_oauth_jwt_verify_signature(r, cfg, jwt) == FALSE)
		goto end;
	if (oidc_oauth_validate_jwt_claims(r, cfg, jwt->payload.value.json) == FALSE)
		goto end;

	oidc_oauth_jwt_cache_claims(r, cfg, access_token, jwt->payload.value.json);
	*token = oidc_json_copy(jwt->payload.value.json);
	*response = jwt->payload.value.str;
	valid = TRUE;

end:
	oidc_jose_jwt_destroy(jwt);
	return valid;
}
