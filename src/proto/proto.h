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

#ifndef _MOD_AUTH_OPENIDC_PROTO_H_
#define _MOD_AUTH_OPENIDC_PROTO_H_

#include "cfg/parse.h"
#include "cfg/provider.h"
#include "jose/jose.h"
#include "names.h"

/*
 * keys in the OIDCRequestObject JSON configuration value; parsed in proto/request.c and
 * advertised during dynamic client registration in metadata/client.c
 */
#define OIDC_REQUEST_OBJECT_COPY_FROM_REQUEST "copy_from_request"
#define OIDC_REQUEST_OBJECT_COPY_AND_REMOVE_FROM_REQUEST "copy_and_remove_from_request"
#define OIDC_REQUEST_OBJECT_TTL "ttl"
#define OIDC_REQUEST_OBJECT_STATIC "static"
#define OIDC_REQUEST_OBJECT_URL "url"
#define OIDC_REQUEST_OBJECT_TYPE "request_object_type"
#define OIDC_REQUEST_OBJECT_CRYPTO "crypto"
#define OIDC_REQUEST_OBJECT_CRYPTO_SIGN_ALG "sign_alg"
#define OIDC_REQUEST_OBJECT_CRYPTO_CRYPT_ALG "crypt_alg"
#define OIDC_REQUEST_OBJECT_CRYPTO_CRYPT_ENC "crypt_enc"

typedef oidc_json_t oidc_proto_state_t;

/* a PKCE method: its name and the functions that implement it */
typedef apr_byte_t (*oidc_proto_pkce_state)(request_rec *r, char **state);
typedef apr_byte_t (*oidc_proto_pkce_challenge)(request_rec *r, const char *state, char **code_challenge);
typedef apr_byte_t (*oidc_proto_pkce_verifier)(request_rec *r, const char *state, char **code_verifier);

typedef struct oidc_proto_pkce_t {
	const char *method;
	oidc_proto_pkce_state state;
	oidc_proto_pkce_verifier verifier;
	oidc_proto_pkce_challenge challenge;
} oidc_proto_pkce_t;

/*
 * the audience of a client_secret_jwt/private_key_jwt client assertion
 */
typedef struct oidc_proto_endpoint_auth_aud_t {
	/* the "aud" claim value */
	const char *value;
	/* RFC 10070: whether value is the authorization server's issuer identifier, the only audience the updated
	 * RFC 7523 allows for client authentication; only then is the assertion explicitly typed, since that "typ"
	 * signals that the client follows the tightened audience requirements */
	apr_byte_t is_issuer;
} oidc_proto_endpoint_auth_aud_t;

/*
 * how the token endpoint authentication method is selected from the methods advertised by a Provider when none
 * is configured
 */
typedef struct oidc_proto_endpoint_auth_policy_t {
	/* whether the RFC 8705 mutual-TLS methods are candidates */
	apr_byte_t allow_mtls;
	/* restricts the candidates to the methods the profile permits; NULL permits every method */
	oidc_valid_function_t permitted;
	/* the candidate to select when the Provider advertises it, before falling back to the first candidate the
	 * Provider advertises; may be NULL */
	const char *preference;
} oidc_proto_endpoint_auth_policy_t;

// profile.c
oidc_auth_request_method_t oidc_proto_profile_auth_request_method_get(const oidc_provider_t *provider);
oidc_proto_endpoint_auth_aud_t oidc_proto_profile_token_endpoint_auth_aud(const oidc_provider_t *provider);
oidc_proto_endpoint_auth_aud_t oidc_proto_profile_revocation_endpoint_auth_aud(const oidc_provider_t *provider,
									       const char *val);
const apr_array_header_t *oidc_proto_profile_id_token_aud_values_get(apr_pool_t *pool, const oidc_provider_t *provider);
const oidc_proto_pkce_t *oidc_proto_profile_pkce_get(const oidc_provider_t *provider);
oidc_dpop_mode_t oidc_proto_profile_dpop_mode_get(const oidc_provider_t *provider);
oidc_cert_bound_tokens_t oidc_proto_profile_cert_bound_tokens_get(const oidc_provider_t *provider);
int oidc_proto_profile_response_require_iss_get(const oidc_provider_t *provider);
const char *oidc_proto_profile_request_uri_scope_get(const oidc_provider_t *provider);
oidc_proto_endpoint_auth_policy_t oidc_proto_profile_token_endpoint_auth_policy(const oidc_cfg_t *cfg,
										const oidc_provider_t *provider,
										apr_byte_t b_secret, apr_byte_t b_cert);
const char *oidc_proto_profile_token_endpoint_auth_get(const oidc_cfg_t *cfg, const oidc_provider_t *provider);
apr_byte_t oidc_proto_profile_token_endpoint_auth_permitted(apr_pool_t *pool, const oidc_provider_t *provider,
							    const char *method);
const char *oidc_proto_profile_token_endpoint_auth_alg_get(const oidc_cfg_t *cfg, const oidc_provider_t *provider);
apr_byte_t oidc_proto_profile_jws_alg_permitted(apr_pool_t *pool, const oidc_provider_t *provider, const char *alg);

// endpoint_auth.c
oidc_jwk_t *oidc_proto_endpoint_auth_pick_signing_key(const oidc_cfg_t *cfg, const apr_array_header_t *client_keys,
						      const char **x5t);
/* Borrowed client credentials and the audience for this endpoint's assertion. */
typedef struct oidc_proto_endpoint_auth_t {
	const char *method;
	const char *alg;
	const char *client_id;
	const char *client_secret;
	const apr_array_header_t *client_keys;
	oidc_proto_endpoint_auth_aud_t audience;
	const char *bearer_access_token;
} oidc_proto_endpoint_auth_t;

oidc_proto_endpoint_auth_t oidc_proto_endpoint_auth_provider(const oidc_cfg_t *cfg, const oidc_provider_t *provider,
							     oidc_proto_endpoint_auth_aud_t audience);
apr_byte_t oidc_proto_endpoint_auth(request_rec *r, const oidc_cfg_t *cfg, const oidc_proto_endpoint_auth_t *auth,
				    apr_table_t *params, char **basic_auth_str, char **bearer_auth_str);

// discovery.c
apr_byte_t oidc_proto_discovery_account_based(request_rec *r, oidc_cfg_t *cfg, const char *acct, char **issuer);
apr_byte_t oidc_proto_discovery_url_based(request_rec *r, oidc_cfg_t *cfg, const char *url, char **issuer);

// dpop.c
const char *oidc_proto_dpop_signing_alg(const oidc_cfg_t *cfg);
apr_byte_t oidc_proto_dpop_create(request_rec *r, const oidc_cfg_t *cfg, const char *url, const char *method,
				  const char *access_token, const char *nonce, char **dpop);
apr_byte_t oidc_proto_dpop_use_nonce(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *j_result,
				     apr_hash_t *response_hdrs, const char *url, const char *method,
				     const char *access_token, char **dpop);

// idtoken.c
apr_byte_t oidc_proto_idtoken_parse(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
				    const char *id_token, const char *nonce, oidc_jwt_t **jwt, apr_byte_t is_code_flow);
apr_byte_t oidc_proto_idtoken_validate_aud_and_azp(request_rec *r, const oidc_provider_t *provider,
						   const oidc_jwt_payload_t *id_token_payload);
// non-static for test.c
apr_byte_t oidc_proto_idtoken_validate_access_token(request_rec *r, const oidc_jwt_t *jwt, const char *response_type,
						    const char *access_token);
apr_byte_t oidc_proto_idtoken_validate_code(request_rec *r, const oidc_jwt_t *jwt, const char *response_type,
					    const char *code);
apr_byte_t oidc_proto_idtoken_validate_nonce(request_rec *r, const oidc_provider_t *provider, const char *nonce,
					     const oidc_jwt_t *jwt);

// jwks.c
apr_byte_t oidc_proto_jwks_uri_keys(request_rec *r, const oidc_cfg_t *cfg, oidc_jwt_t *jwt,
				    const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server, apr_hash_t *keys,
				    apr_byte_t *force_refresh);

// jwt.c
apr_byte_t oidc_proto_jwt_verify(request_rec *r, const oidc_cfg_t *cfg, oidc_jwt_t *jwt,
				 const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server, apr_hash_t *symmetric_keys,
				 const char *alg);
apr_byte_t oidc_proto_jwt_validate(request_rec *r, oidc_jwt_t *jwt, const char *iss, apr_byte_t exp_is_mandatory,
				   apr_byte_t iat_is_mandatory, int iat_slack);
const char *oidc_proto_jwt_alg_for_key(const oidc_jwk_t *jwk, apr_byte_t use_psa_for_rsa);
apr_byte_t oidc_proto_jwt_create_from_first_pkey(request_rec *r, const oidc_cfg_t *cfg, oidc_jwk_t **jwk,
						 oidc_jwt_t **jwt, apr_byte_t use_psa_for_rsa);
apr_byte_t oidc_proto_jwt_sign_and_serialize(request_rec *r, const oidc_jwk_t *jwk, oidc_jwt_t *jwt, char **cser);

// pkce.c
/* code verifier length */
#define OIDC_PROTO_CODE_VERIFIER_LENGTH 32

extern oidc_proto_pkce_t oidc_pkce_plain;
extern oidc_proto_pkce_t oidc_pkce_s256;
extern oidc_proto_pkce_t oidc_pkce_none;
/* the PKCE method of a name as configured; S256 for NULL */
const oidc_proto_pkce_t *oidc_proto_pkce_get(const char *method);

// proto.c
apr_byte_t oidc_proto_nonce_gen(request_rec *r, char **nonce);
char *oidc_proto_jti_gen(request_rec *r);
int oidc_proto_return_www_authenticate(request_rec *r, const char *error, const char *error_description);

// request.c
/* proto/request_object.c: add a JAR "request"/"request_uri" parameter to the authorization request */
apr_byte_t oidc_proto_request_object_param_add(request_rec *r, const oidc_cfg_t *cfg,
					       const struct oidc_provider_t *provider, const char *redirect_uri,
					       apr_table_t *params);

/* Borrowed inputs for the authorization endpoint, alongside the protocol state saved for the callback. */
typedef struct oidc_proto_auth_request_t {
	const char *redirect_uri;
	const char *state;
	const char *login_hint;
	const char *id_token_hint;
	const char *code_challenge;
	const char *auth_request_params;
	const char *path_scope;
} oidc_proto_auth_request_t;

apr_byte_t oidc_proto_request_auth_params_set(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					      const oidc_proto_auth_request_t *request,
					      const oidc_proto_state_t *proto_state, apr_table_t *params);
/* send the assembled parameters to the Pushed Authorization Request endpoint and redirect (RFC 9126) */
int oidc_proto_request_auth_push(request_rec *r, const oidc_cfg_t *cfg, const struct oidc_provider_t *provider,
				 apr_table_t *params);

// response.c
apr_byte_t oidc_proto_response_is_post(const request_rec *r);
apr_byte_t oidc_proto_response_is_redirect(const request_rec *r);

/*
 * An authorization response and the request that it answers, as the handler of a response type gets them. The
 * handler takes out of params what the response type does not allow in the front channel and adds what the token
 * endpoint returns. The validated ID token is returned in jwt, to be released with oidc_jose_jwt_destroy.
 */
typedef struct oidc_proto_response_t {
	const oidc_provider_t *provider;       /* the provider that the request went to */
	const oidc_proto_state_t *proto_state; /* what was kept of that request */
	apr_table_t *params;		       /* the parameters of the response */
	const char *response_mode;	       /* how they arrived: query, fragment or form_post */
} oidc_proto_response_t;

apr_byte_t oidc_proto_response_code_idtoken_token(request_rec *r, const oidc_cfg_t *cfg,
						  const oidc_proto_response_t *response, oidc_jwt_t **jwt);
apr_byte_t oidc_proto_response_code_idtoken(request_rec *r, const oidc_cfg_t *cfg,
					    const oidc_proto_response_t *response, oidc_jwt_t **jwt);
apr_byte_t oidc_proto_response_code_token(request_rec *r, const oidc_cfg_t *cfg, const oidc_proto_response_t *response,
					  oidc_jwt_t **jwt);
apr_byte_t oidc_proto_response_code(request_rec *r, const oidc_cfg_t *cfg, const oidc_proto_response_t *response,
				    oidc_jwt_t **jwt);
apr_byte_t oidc_proto_response_idtoken_token(request_rec *r, const oidc_cfg_t *cfg,
					     const oidc_proto_response_t *response, oidc_jwt_t **jwt);
apr_byte_t oidc_proto_response_idtoken(request_rec *r, const oidc_cfg_t *cfg, const oidc_proto_response_t *response,
				       oidc_jwt_t **jwt);

// state.c
/* new and from_cookie return owned state. Release it with oidc_proto_state_destroy. */
oidc_proto_state_t *oidc_proto_state_new(void);
void oidc_proto_state_destroy(oidc_proto_state_t *proto_state);
oidc_proto_state_t *oidc_proto_state_from_cookie(request_rec *r, const oidc_cfg_t *cfg, const char *cookieValue);
/* Serialized strings belong to r->pool. */
char *oidc_proto_state_to_cookie(request_rec *r, const oidc_cfg_t *cfg, const oidc_proto_state_t *proto_state);
char *oidc_proto_state_to_string(request_rec *r, const oidc_proto_state_t *proto_state);
/* String getters borrow from the state until the field is replaced or the state is destroyed. */
const char *oidc_proto_state_get_issuer(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_nonce(const oidc_proto_state_t *proto_state);
apr_time_t oidc_proto_state_get_timestamp(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_state(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_original_url(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_prompt(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_response_type(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_response_mode(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_original_method(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_pkce_state(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_auth_request_params(const oidc_proto_state_t *proto_state);
const char *oidc_proto_state_get_path_scope(const oidc_proto_state_t *proto_state);

void oidc_proto_state_set_state(oidc_proto_state_t *proto_state, const char *state);
void oidc_proto_state_set_issuer(oidc_proto_state_t *proto_state, const char *issuer);
void oidc_proto_state_set_original_url(oidc_proto_state_t *proto_state, const char *original_url);
void oidc_proto_state_set_original_method(oidc_proto_state_t *proto_state, const char *original_method);
void oidc_proto_state_set_response_mode(oidc_proto_state_t *proto_state, const char *response_mode);
void oidc_proto_state_set_response_type(oidc_proto_state_t *proto_state, const char *response_type);
void oidc_proto_state_set_nonce(oidc_proto_state_t *proto_state, const char *nonce);
void oidc_proto_state_set_prompt(oidc_proto_state_t *proto_state, const char *prompt);
void oidc_proto_state_set_timestamp_now(oidc_proto_state_t *proto_state);
void oidc_proto_state_set_pkce_state(oidc_proto_state_t *proto_state, const char *pkce_state);
void oidc_proto_state_set_auth_request_params(oidc_proto_state_t *proto_state, const char *auth_request_params);
void oidc_proto_state_set_path_scope(oidc_proto_state_t *proto_state, const char *path_scope);

// token.c
/* Token strings belong to r->pool. A missing expires_in is represented by -1. */
typedef struct oidc_proto_token_response_t {
	char *id_token;
	char *access_token;
	char *token_type;
	int expires_in;
	char *refresh_token;
	char *scope;
} oidc_proto_token_response_t;

apr_byte_t oidc_proto_token_endpoint_request(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					     apr_table_t *params, oidc_proto_token_response_t *tokens);
apr_byte_t oidc_proto_token_refresh_request(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					    const char *rtoken, oidc_proto_token_response_t *tokens);

// userinfo.c
/*
 * What the userinfo endpoint returned. Start with an empty one. The strings belong to r->pool and the caller
 * releases the claims with oidc_json_decref. After a request that failed only response_code says anything.
 */
typedef struct oidc_proto_userinfo_response_t {
	oidc_json_t *claims; /* the claims */
	char *s_claims;	     /* the JSON text that they were parsed from: the response, or the payload of the JWT */
	char *jwt;	     /* the signed JWT when the response was one (decrypted first), NULL for plain JSON */
	long response_code;  /* the HTTP status of the last answer, 0 when there was none */
} oidc_proto_userinfo_response_t;

apr_byte_t oidc_proto_userinfo_request(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
				       const char *id_token_sub, const char *access_token,
				       const char *access_token_type, oidc_proto_userinfo_response_t *userinfo);

#endif /* _MOD_AUTH_OPENIDC_PROTO_H_ */
