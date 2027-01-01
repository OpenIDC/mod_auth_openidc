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
/*
 * What the profile of a provider (OIDCProfile) makes of a setting: the value as configured, or what the profile
 * prescribes in its place.
 */
/* how the authorization request is sent: by a redirect, a form post or a pushed authorization request */
oidc_auth_request_method_t oidc_proto_profile_auth_request_method_get(const oidc_provider_t *provider);
/* the "aud" claim of the JWT that authenticates the client (private_key_jwt, client_secret_jwt) to the token and the
 * pushed authorization request endpoint, and to the revocation endpoint; for the latter val is a value given with
 * the request, which goes first where the profile lets it */
oidc_proto_endpoint_auth_aud_t oidc_proto_profile_token_endpoint_auth_aud(const oidc_provider_t *provider);
oidc_proto_endpoint_auth_aud_t oidc_proto_profile_revocation_endpoint_auth_aud(const oidc_provider_t *provider,
									       const char *val);
/* the configured values that an ID token may have as its "aud"; when none are configured that is NULL, or with FAPI
 * 2.0 a list of the client id, made in pool */
const apr_array_header_t *oidc_proto_profile_id_token_aud_values_get(apr_pool_t *pool, const oidc_provider_t *provider);
/* the PKCE method (never NULL: &oidc_pkce_none for none), the DPoP mode, and whether to ask for access tokens that
 * are bound to a TLS client certificate that does not (also) authenticate the client (RFC 8705) */
const oidc_proto_pkce_t *oidc_proto_profile_pkce_get(const oidc_provider_t *provider);
oidc_dpop_mode_t oidc_proto_profile_dpop_mode_get(const oidc_provider_t *provider);
oidc_cert_bound_tokens_t oidc_proto_profile_cert_bound_tokens_get(const oidc_provider_t *provider);
/* whether the provider has to return an "iss" parameter with its authorization response */
int oidc_proto_profile_response_require_iss_get(const oidc_provider_t *provider);
/* the "scope" parameter to send next to a "request_uri", NULL to leave it out */
const char *oidc_proto_profile_request_uri_scope_get(const oidc_provider_t *provider);
/* how to choose among the authentication methods that a provider advertises, given whether there is a client
 * secret and a TLS client certificate; a NULL provider (the resource server role) takes the OpenID Connect rules */
oidc_proto_endpoint_auth_policy_t oidc_proto_profile_token_endpoint_auth_policy(const oidc_cfg_t *cfg,
										const oidc_provider_t *provider,
										apr_byte_t b_secret, apr_byte_t b_cert);
/* the method that authenticates the client to the token, pushed authorization request and revocation endpoints;
 * NULL: client_secret_basic with a client secret, a public client without one */
const char *oidc_proto_profile_token_endpoint_auth_get(const oidc_cfg_t *cfg, const oidc_provider_t *provider);
/* whether the profile permits that method; a NULL method only when the profile restricts none */
apr_byte_t oidc_proto_profile_token_endpoint_auth_permitted(apr_pool_t *pool, const oidc_provider_t *provider,
							    const char *method);
/* the algorithm that signs a private_key_jwt assertion; NULL: the one that goes with the signing key */
const char *oidc_proto_profile_token_endpoint_auth_alg_get(const oidc_cfg_t *cfg, const oidc_provider_t *provider);
/* whether the profile permits that algorithm for a JWT that the client signs; NULL only when it restricts none */
apr_byte_t oidc_proto_profile_jws_alg_permitted(apr_pool_t *pool, const oidc_provider_t *provider, const char *alg);

// endpoint_auth.c
/* the private key that signs a private_key_jwt assertion: the first signing key of client_keys when there are any,
 * otherwise of the module's own keys; NULL when there is none. The key stays with the configuration. x5t is set
 * to the certificate thumbprint that goes with the key, or to NULL */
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

/* the credentials of the client at a provider and the method that its profile says to use them with */
oidc_proto_endpoint_auth_t oidc_proto_endpoint_auth_provider(const oidc_cfg_t *cfg, const oidc_provider_t *provider,
							     oidc_proto_endpoint_auth_aud_t audience);
/*
 * Authenticate the client to an endpoint as auth says: by parameters added to params, or by the value for an
 * Authorization header in basic_auth_str or bearer_auth_str (r->pool); what is not used is left as it was. TRUE
 * also when there is nothing to authenticate with: without a client id nothing is added, and a public client adds
 * its client_id only. FALSE when what the method needs could not be made. It can be called again for a retry: what
 * it adds replaces what it added before.
 */
apr_byte_t oidc_proto_endpoint_auth(request_rec *r, const oidc_cfg_t *cfg, const oidc_proto_endpoint_auth_t *auth,
				    apr_table_t *params, char **basic_auth_str, char **bearer_auth_str);

// discovery.c
/* OpenID Connect Issuer Discovery (WebFinger) for an account ("user@example.com") and for a URL that identifies a
 * user: TRUE with the issuer in *issuer (r->pool); FALSE when none was found, which is logged. The metadata of
 * that issuer is not fetched here */
apr_byte_t oidc_proto_discovery_account_based(request_rec *r, oidc_cfg_t *cfg, const char *acct, char **issuer);
apr_byte_t oidc_proto_discovery_url_based(request_rec *r, oidc_cfg_t *cfg, const char *url, char **issuer);

// dpop.c
/* the algorithm that DPoP proofs are signed with, NULL when no usable signing key is configured */
const char *oidc_proto_dpop_signing_alg(const oidc_cfg_t *cfg);
/* make a DPoP proof (RFC 9449) for a request with method to url, signed with the first private signing key of
 * the module: TRUE with the proof in *dpop (r->pool). access_token and nonce may be NULL: the proof then has no
 * "ath" or "nonce". FALSE, logged, without a key or when signing fails */
apr_byte_t oidc_proto_dpop_create(request_rec *r, const oidc_cfg_t *cfg, const char *url, const char *method,
				  const char *access_token, const char *nonce, char **dpop);
/* a hash in pool that names the response headers to collect for a request that carries a DPoP proof, to hand
 * to the HTTP client as the response_hdrs of its options and to oidc_proto_dpop_use_nonce afterwards */
apr_hash_t *oidc_proto_dpop_response_hdrs(apr_pool_t *pool);
/* when the JSON error response j_result says "use_dpop_nonce": make a new proof in *dpop with the nonce of the
 * DPoP-Nonce header in response_hdrs, for the caller to repeat its request with. FALSE when the response is
 * another one (not logged), or has no such header or no proof could be made (logged) */
apr_byte_t oidc_proto_dpop_use_nonce(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *j_result,
				     apr_hash_t *response_hdrs, const char *url, const char *method,
				     const char *access_token, char **dpop);

// idtoken.c
/*
 * Parse a serialized ID token, decrypt it when needed, verify its signature and validate its claims against the
 * provider and the nonce of the request. TRUE with the token in *jwt, which the caller releases with
 * oidc_jose_jwt_destroy; after FALSE, which is logged, there is none to release. is_code_flow: the token came from
 * the token endpoint, so that one without a signature ("alg":"none") is accepted, unless another algorithm is
 * configured for the client.
 */
apr_byte_t oidc_proto_idtoken_parse(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
				    const char *id_token, const char *nonce, oidc_jwt_t **jwt, apr_byte_t is_code_flow);
/* whether the "aud" and "azp" claims of an ID token are the ones to expect for this client; FALSE is logged */
apr_byte_t oidc_proto_idtoken_validate_aud_and_azp(request_rec *r, const oidc_provider_t *provider,
						   const oidc_jwt_payload_t *id_token_payload);
/* whether an access token, an authorization code and a nonce are the ones that the ID token was issued with: its
 * at_hash, c_hash and nonce claims. The first two are TRUE without the claim when response_type does not require
 * it. The last also refuses a nonce that it has seen before, and keeps this one in the cache to that end. FALSE is
 * logged. Also called by the tests */
apr_byte_t oidc_proto_idtoken_validate_access_token(request_rec *r, const oidc_jwt_t *jwt, const char *response_type,
						    const char *access_token);
apr_byte_t oidc_proto_idtoken_validate_code(request_rec *r, const oidc_jwt_t *jwt, const char *response_type,
					    const char *code);
apr_byte_t oidc_proto_idtoken_validate_nonce(request_rec *r, const oidc_provider_t *provider, const char *nonce,
					     const oidc_jwt_t *jwt);

// jwks.c
/* add to keys (a hash of oidc_jwk_t by kid, which the caller releases with oidc_jose_jwk_list_destroy_hash) the keys
 * of the provider's JWKS that can verify jwt: the one that its "kid" names, or all of them. The cached set is
 * used first; when it has no such key the set is fetched anew, once, and *force_refresh is set to say so. FALSE,
 * logged, when no JWKS could be had; TRUE with an empty hash when it has no key for this JWT */
apr_byte_t oidc_proto_jwks_uri_keys(request_rec *r, const oidc_cfg_t *cfg, oidc_jwt_t *jwt,
				    const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server, apr_hash_t *keys,
				    apr_byte_t *force_refresh);

// jwt.c
/* verify the signature of jwt with static_keys (configured, or derived from the client secret) and, for an
 * asymmetric algorithm, with the keys of jwks_uri, which are fetched anew once when the JWT has no "kid" and no
 * cached key verifies it. alg is the algorithm that the JWT must have; with NULL any but "none" is taken. FALSE
 * is logged. The keys in static_keys stay the caller's */
apr_byte_t oidc_proto_jwt_verify(request_rec *r, const oidc_cfg_t *cfg, oidc_jwt_t *jwt,
				 const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server, apr_hash_t *static_keys,
				 const char *alg);

#define OIDC_IAT_SLACK_DISABLED (-1)
typedef struct oidc_proto_jwt_validation_t {
	const char *issuer; /* NULL skips issuer matching */
	apr_byte_t require_exp;
	apr_byte_t require_iat;
	/* Seconds on either side of now. 0 enforces the strictest window rather than disabling it;
	 * pass OIDC_IAT_SLACK_DISABLED (or any negative value) to disable the time window. */
	int iat_slack;
} oidc_proto_jwt_validation_t;

/* Check the issuer and timestamps against policy. Optional timestamps are still checked when present.
 * FALSE on failure, with the reason logged and recorded for the error counter. */
apr_byte_t oidc_proto_jwt_validate(request_rec *r, const oidc_jwt_t *jwt, const oidc_proto_jwt_validation_t *policy);
/* the algorithm to sign with a key: ES256, ES384 or ES512 for an EC key by its curve, RS256 for an RSA key or PS256
 * when use_psa_for_rsa is set; NULL for no key or one of another kind */
const char *oidc_proto_jwt_alg_for_key(const oidc_jwk_t *jwk, apr_byte_t use_psa_for_rsa);
/* start a JWT that the first private signing key of the module is to sign: TRUE with that key in *jwk, which stays
 * with the configuration, and in *jwt a new JWT with "kid" and "alg" set. The caller releases *jwt with
 * oidc_jose_jwt_destroy, also after FALSE when it is not NULL. FALSE, logged, without a usable key */
apr_byte_t oidc_proto_jwt_create_from_first_pkey(request_rec *r, const oidc_cfg_t *cfg, oidc_jwk_t **jwk,
						 oidc_jwt_t **jwt, apr_byte_t use_psa_for_rsa);
/* sign jwt with jwk and put its compact serialization in *cser (r->pool); FALSE is logged */
apr_byte_t oidc_proto_jwt_sign_and_serialize(request_rec *r, const oidc_jwk_t *jwk, oidc_jwt_t *jwt, char **cser);

// pkce.c
/* code verifier length */
#define OIDC_PROTO_CODE_VERIFIER_LENGTH 32

extern const oidc_proto_pkce_t oidc_pkce_plain;
extern const oidc_proto_pkce_t oidc_pkce_s256;
extern const oidc_proto_pkce_t oidc_pkce_none;
/* the PKCE method of a name as configured; S256 for NULL */
const oidc_proto_pkce_t *oidc_proto_pkce_get(const char *method);

// proto.c
/* a random value for the "nonce" of a request and for the "jti" of a JWT, in r->pool; FALSE and NULL, logged, when
 * no random bytes could be had */
apr_byte_t oidc_proto_nonce_gen(request_rec *r, char **nonce);
char *oidc_proto_jti_gen(request_rec *r);
/* set the WWW-Authenticate header of an error response as RFC 6750 section 3 has it, with error and
 * error_description when they are not NULL, and return HTTP_UNAUTHORIZED for the caller to return */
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

/* put the parameters of an authentication request in params; the values are not copied, so they have to live as
 * long as the table. FALSE when the request must not be sent: the configured request object could not be added */
apr_byte_t oidc_proto_request_auth_params_set(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					      const oidc_proto_auth_request_t *request,
					      const oidc_proto_state_t *proto_state, apr_table_t *params);
/* send the assembled parameters to the Pushed Authorization Request endpoint and redirect (RFC 9126) */
int oidc_proto_request_auth_push(request_rec *r, const oidc_cfg_t *cfg, const struct oidc_provider_t *provider,
				 apr_table_t *params);

// response.c
/* whether a request to the redirect URI can be an authorization response: any POST, and a GET that has a "code" or
 * an "id_token" parameter */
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

/*
 * The handlers, one for each response type. TRUE: the response is valid for that type, *jwt is the ID token and
 * response->params has the tokens, those of the token endpoint included when there was a code. FALSE is logged;
 * *jwt can then still hold an ID token that was parsed before the response was refused, for the caller to release.
 */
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
oidc_proto_state_t *oidc_proto_state_from_cookie(request_rec *r, const oidc_cfg_t *cfg, const char *cookie_value);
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

/* the setters copy the value */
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
/* the expires_in of a token response that has none */
#define OIDC_PROTO_EXPIRES_IN_UNSET (-1)
/* Token strings belong to r->pool. A missing expires_in is OIDC_PROTO_EXPIRES_IN_UNSET. */
typedef struct oidc_proto_token_response_t {
	char *id_token;
	char *access_token;
	char *token_type;
	int expires_in;
	char *refresh_token;
	char *scope;
} oidc_proto_token_response_t;

/* send params, to which the authentication of the client is added, to the token endpoint, with a DPoP proof unless
 * DPoP is off for the provider, and once more with a nonce when the provider asks for one. TRUE with what the
 * response has in tokens, an access token of a type that is not accepted left out; FALSE, logged, when there was
 * no answer, it was an error or not JSON, or DPoP is required and the access token is not of that type */
apr_byte_t oidc_proto_token_endpoint_request(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					     apr_table_t *params, oidc_proto_token_response_t *tokens);
/* the same for a refresh token; FALSE, logged, also for a response without an access token */
apr_byte_t oidc_proto_token_refresh_request(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					    const char *rtoken, oidc_proto_token_response_t *tokens);

// userinfo.c
/*
 * What the userinfo endpoint returned. Start with an empty one, or with the one of a request that failed. The
 * strings belong to r->pool and the caller releases the claims with oidc_json_decref. After a request that failed
 * only response_code says anything, and it is the status of that request.
 */
typedef struct oidc_proto_userinfo_response_t {
	oidc_json_t *claims; /* the claims */
	char *s_claims;	     /* the JSON text that they were parsed from: the response, or the payload of the JWT */
	char *jwt;	     /* the signed JWT when the response was one (decrypted first), NULL for plain JSON */
	long response_code;  /* the HTTP status of the last answer, 0 when there was none */
} oidc_proto_userinfo_response_t;

/* get the claims of the user from the userinfo endpoint with an access token: TRUE with userinfo filled as said
 * above. The claims must have a "sub" (unless OIDC_NO_USERINFO_SUB is set in the environment of the request),
 * which must be id_token_sub when that is not NULL. FALSE is logged */
apr_byte_t oidc_proto_userinfo_request(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
				       const char *id_token_sub, const char *access_token,
				       const char *access_token_type, oidc_proto_userinfo_response_t *userinfo);

#endif /* _MOD_AUTH_OPENIDC_PROTO_H_ */
