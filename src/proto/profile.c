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

#include "proto/proto.h"

/*
 * per-profile overrides of provider settings: each callback returns the effective value of a
 * setting under its profile; the plain OIDC 1.0 entries pass the provider configuration
 * through, the FAPI 2.0 entries enforce the FAPI 2.0 Security Profile requirements; adding a
 * profile means adding one ops instance here rather than a branch in every getter
 */
typedef struct oidc_proto_profile_ops_t {
	const char *(*token_endpoint_auth_aud)(const oidc_provider_t *provider);
	const char *(*revocation_endpoint_auth_aud)(const oidc_provider_t *provider, const char *val);
	oidc_auth_request_method_t (*auth_request_method)(const oidc_provider_t *provider);
	const apr_array_header_t *(*id_token_aud_values)(apr_pool_t *pool, const oidc_provider_t *provider);
	const oidc_proto_pkce_t *(*pkce)(const oidc_provider_t *provider);
	oidc_dpop_mode_t (*dpop_mode)(const oidc_provider_t *provider);
	oidc_cert_bound_tokens_t (*cert_bound_tokens)(const oidc_provider_t *provider);
	int (*response_require_iss)(const oidc_provider_t *provider);
	const char *(*request_uri_scope)(const oidc_provider_t *provider);
	oidc_proto_endpoint_auth_policy_t (*token_endpoint_auth_policy)(apr_byte_t b_secret, apr_byte_t b_cert,
									apr_byte_t b_key);
	const char *(*token_endpoint_auth)(const oidc_cfg_t *cfg, const oidc_provider_t *provider);
	const char *(*token_endpoint_auth_alg)(const oidc_cfg_t *cfg, const oidc_provider_t *provider);
	/* the JWS algorithms the profile permits for the JWTs the client creates; NULL permits every algorithm */
	oidc_valid_function_t jws_alg_permitted;
} oidc_proto_profile_ops_t;

/*
 * plain OpenID Connect 1.0: the configured provider settings apply as-is
 */

static const char *oidc_profile_oidc10_token_endpoint_auth_aud(const oidc_provider_t *provider) {
	if (oidc_cfg_provider_token_endpoint_auth_aud_get(provider) == OIDC_ENDPOINT_AUTH_AUD_ISSUER)
		return oidc_cfg_provider_issuer_get(provider);
	// "legacy" and "token" both use the token endpoint URL for the token and PAR endpoints
	return oidc_cfg_provider_token_endpoint_url_get(provider);
}

static const char *oidc_profile_oidc10_revocation_endpoint_auth_aud(const oidc_provider_t *provider, const char *val) {
	// a per-request value set in the environment takes precedence over the configured one
	if (val != NULL)
		return (_oidc_strcmp(val, "token") == 0) ? oidc_cfg_provider_token_endpoint_url_get(provider) : val;
	switch (oidc_cfg_provider_token_endpoint_auth_aud_get(provider)) {
	case OIDC_ENDPOINT_AUTH_AUD_ISSUER:
		return oidc_cfg_provider_issuer_get(provider);
	case OIDC_ENDPOINT_AUTH_AUD_TOKEN:
		return oidc_cfg_provider_token_endpoint_url_get(provider);
	case OIDC_ENDPOINT_AUTH_AUD_LEGACY:
	default:
		return oidc_cfg_provider_revocation_endpoint_url_get(provider);
	}
}

static oidc_auth_request_method_t oidc_profile_oidc10_auth_request_method(const oidc_provider_t *provider) {
	return oidc_cfg_provider_auth_request_method_get(provider);
}

static const apr_array_header_t *oidc_profile_oidc10_id_token_aud_values(apr_pool_t *pool,
									 const oidc_provider_t *provider) {
	return oidc_cfg_provider_id_token_aud_values_get(provider);
}

static const oidc_proto_pkce_t *oidc_profile_oidc10_pkce(const oidc_provider_t *provider) {
	return oidc_proto_pkce_get(oidc_cfg_provider_pkce_get(provider));
}

static oidc_dpop_mode_t oidc_profile_oidc10_dpop_mode(const oidc_provider_t *provider) {
	return oidc_cfg_provider_dpop_mode_get(provider);
}

static oidc_cert_bound_tokens_t oidc_profile_oidc10_cert_bound_tokens(const oidc_provider_t *provider) {
	return oidc_cfg_provider_cert_bound_tokens_get(provider);
}

static int oidc_profile_oidc10_response_require_iss(const oidc_provider_t *provider) {
	return oidc_cfg_provider_response_require_iss_get(provider);
}

static const char *oidc_profile_oidc10_request_uri_scope(const oidc_provider_t *provider) {
	// OpenID Connect Core 1.0 incorporating errata set 2 section 6.2: even if a scope parameter is present in
	// the referenced Request Object, a scope parameter MUST always be passed using the OAuth 2.0 request
	// syntax containing the openid scope value
	return OIDC_PROTO_SCOPE_OPENID;
}

static oidc_proto_endpoint_auth_policy_t
oidc_profile_oidc10_token_endpoint_auth_policy(apr_byte_t b_secret, apr_byte_t b_cert, apr_byte_t b_key) {
	// RFC 8705 mutual-TLS client authentication is selected only when a certificate is configured without a
	// client secret: with a secret, the certificate may be there for (section 3) token binding only
	oidc_proto_endpoint_auth_policy_t policy = {FALSE, NULL, OIDC_ENDPOINT_AUTH_CLIENT_SECRET_BASIC};
	if ((b_secret == FALSE) && (b_cert == TRUE)) {
		policy.allow_mtls = TRUE;
		policy.preference = OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH;
	}
	return policy;
}

static const char *oidc_profile_oidc10_token_endpoint_auth(const oidc_cfg_t *cfg, const oidc_provider_t *provider) {
	// NULL makes oidc_proto_endpoint_auth use client_secret_basic when a client secret is configured,
	// or no client authentication at all (a public client) when it is not
	return oidc_cfg_provider_token_endpoint_auth_get(provider);
}

static const char *oidc_profile_oidc10_token_endpoint_auth_alg(const oidc_cfg_t *cfg, const oidc_provider_t *provider) {
	// NULL makes oidc_proto_endpoint_auth derive the algorithm from the signing key, i.e. RS256 for an
	// RSA key (see oidc_jose_jwk_default_jws_alg)
	return oidc_cfg_provider_token_endpoint_auth_alg_get(provider);
}

static const oidc_proto_profile_ops_t _oidc_profile_oidc10_ops = {
    oidc_profile_oidc10_token_endpoint_auth_aud,
    oidc_profile_oidc10_revocation_endpoint_auth_aud,
    oidc_profile_oidc10_auth_request_method,
    oidc_profile_oidc10_id_token_aud_values,
    oidc_profile_oidc10_pkce,
    oidc_profile_oidc10_dpop_mode,
    oidc_profile_oidc10_cert_bound_tokens,
    oidc_profile_oidc10_response_require_iss,
    oidc_profile_oidc10_request_uri_scope,
    oidc_profile_oidc10_token_endpoint_auth_policy,
    oidc_profile_oidc10_token_endpoint_auth,
    oidc_profile_oidc10_token_endpoint_auth_alg,
    NULL,
};

/*
 * FAPI 2.0 Security Profile: harden the settings the profile mandates
 */

static const char *oidc_profile_fapi20_token_endpoint_auth_aud(const oidc_provider_t *provider) {
	return oidc_cfg_provider_issuer_get(provider);
}

static const char *oidc_profile_fapi20_revocation_endpoint_auth_aud(const oidc_provider_t *provider, const char *val) {
	return oidc_cfg_provider_issuer_get(provider);
}

static oidc_auth_request_method_t oidc_profile_fapi20_auth_request_method(const oidc_provider_t *provider) {
	return OIDC_AUTH_REQUEST_METHOD_PAR;
}

static const apr_array_header_t *oidc_profile_fapi20_id_token_aud_values(apr_pool_t *pool,
									 const oidc_provider_t *provider) {
	// NB: the acceptable "aud" values may be overridden; when they are, the client_id is assumed (but not
	//     enforced, even for FAPI20) to be among them
	const apr_array_header_t *values = oidc_cfg_provider_id_token_aud_values_get(provider);
	if (values == NULL) {
		apr_array_header_t *list = NULL;
		oidc_cfg_string_list_add(pool, &list, oidc_cfg_provider_client_id_get(provider));
		return list;
	}
	return values;
}

static const oidc_proto_pkce_t *oidc_profile_fapi20_pkce(const oidc_provider_t *provider) {
	return &oidc_pkce_s256;
}

static oidc_dpop_mode_t oidc_profile_fapi20_dpop_mode(const oidc_provider_t *provider) {
	// FAPI 2.0 Security Profile section 5.3.2.1: access tokens shall be sender-constrained using
	// *either* RFC 8705 mutual-TLS certificate binding *or* RFC 9449 DPoP. Mandating DPoP regardless
	// breaks the mutual-TLS variant of the profile against an OP that does not support DPoP at all,
	// so stand down when the access tokens are certificate-bound (as resolved into the provider
	// struct by oidc_metadata_provider_parse) and the OP does not advertise DPoP support; the
	// configured mode then applies, so DPoP can still be asked for explicitly
	oidc_cert_bound_tokens_t mode = oidc_cfg_provider_cert_bound_tokens_get(provider);

	// still "auto" means oidc_metadata_provider_parse never ran for this provider, i.e. an OP whose
	// endpoints are all configured by hand, with no provider metadata to resolve it against. Take the
	// same decision the profile hands that function in oidc_profile_fapi20_cert_bound_tokens: under
	// FAPI 2.0 a configured TLS client certificate is there for RFC 8705 binding
	if (mode == OIDC_CERT_BOUND_TOKENS_AUTO) {
		if (oidc_cfg_provider_token_endpoint_tls_client_cert_get(provider) != NULL)
			mode = OIDC_CERT_BOUND_TOKENS_ON;
		else
			mode = OIDC_CERT_BOUND_TOKENS_OFF;
	}

	if ((mode == OIDC_CERT_BOUND_TOKENS_ON) && (oidc_cfg_provider_dpop_supported_get(provider) == FALSE))
		return oidc_cfg_provider_dpop_mode_get(provider);
	return OIDC_DPOP_MODE_REQUIRED;
}

static oidc_cert_bound_tokens_t oidc_profile_fapi20_cert_bound_tokens(const oidc_provider_t *provider) {
	// FAPI 2.0 Security Profile section 5.3.2.1: access tokens are sender-constrained through either
	// mutual-TLS or DPoP, so a TLS client certificate configured against a FAPI 2.0 OP is there for
	// RFC 8705 binding; use the mutual-TLS endpoints without requiring the OP to advertise support
	return OIDC_CERT_BOUND_TOKENS_ON;
}

static int oidc_profile_fapi20_response_require_iss(const oidc_provider_t *provider) {
	return 1;
}

static const char *oidc_profile_fapi20_request_uri_scope(const oidc_provider_t *provider) {
	// FAPI 2.0 Security Profile section 5.3.3.2: the client shall only send the client_id and request_uri
	// request parameters to the authorization endpoint, all other parameters (scope included) are sent in
	// the pushed authorization request
	return NULL;
}

/*
 * FAPI 2.0 Security Profile section 5.3.3.1 item 2: the client authenticates with RFC 8705 mutual-TLS or with
 * private_key_jwt, i.e. never with a client secret and never as a public client
 */
static const char *oidc_profile_fapi20_valid_token_endpoint_auth(apr_pool_t *pool, const char *arg) {
	static const char *const options[] = {OIDC_ENDPOINT_AUTH_PRIVATE_KEY_JWT, OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH,
					      OIDC_ENDPOINT_AUTH_SELF_SIGNED_TLS_CLIENT_AUTH, NULL};
	return oidc_cfg_parse_is_valid_option(pool, arg, options);
}

/*
 * the FAPI 2.0 client authentication method that the configured credentials can perform: a certificate
 * configured without a client secret keeps meaning mutual-TLS, as it does for OIDC10, so that it is only the
 * selections that FAPI 2.0 does not permit that change; otherwise a signing key means private_key_jwt and a
 * certificate next to a (useless under FAPI 2.0) client secret still means mutual-TLS
 */
static const char *oidc_profile_fapi20_token_endpoint_auth_preference(apr_byte_t b_secret, apr_byte_t b_cert,
								      apr_byte_t b_key) {
	if ((b_cert == TRUE) && (b_secret == FALSE))
		return OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH;
	if (b_key == TRUE)
		return OIDC_ENDPOINT_AUTH_PRIVATE_KEY_JWT;
	if (b_cert == TRUE)
		return OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH;
	return NULL;
}

static oidc_proto_endpoint_auth_policy_t
oidc_profile_fapi20_token_endpoint_auth_policy(apr_byte_t b_secret, apr_byte_t b_cert, apr_byte_t b_key) {
	// a client secret cannot be used for authentication here, so it does not stop a configured certificate from
	// making the mutual-TLS methods candidates
	oidc_proto_endpoint_auth_policy_t policy = {
	    b_cert, oidc_profile_fapi20_valid_token_endpoint_auth,
	    oidc_profile_fapi20_token_endpoint_auth_preference(b_secret, b_cert, b_key)};
	return policy;
}

static const char *oidc_profile_fapi20_token_endpoint_auth(const oidc_cfg_t *cfg, const oidc_provider_t *provider) {
	// a configured (or, from Provider metadata, selected) method applies as-is: unlike the other settings it
	// cannot be overridden, since it depends on credentials and on a client registration at the Provider
	const char *auth = oidc_cfg_provider_token_endpoint_auth_get(provider);
	if (auth != NULL)
		return auth;
	// none is set when the Provider's endpoints are all configured by hand, i.e. when there is no
	// "token_endpoint_auth_methods_supported" to select from; decide on the configured credentials alone
	return oidc_profile_fapi20_token_endpoint_auth_preference(
	    oidc_cfg_provider_client_secret_get(provider) != NULL,
	    oidc_cfg_provider_token_endpoint_tls_client_cert_get(provider) != NULL,
	    oidc_cfg_private_keys_get(cfg) != NULL);
}

/*
 * FAPI 2.0 Security Profile section 5.4.1 item 1.2: JWTs are created and processed with PS256, ES256 or EdDSA
 * (the Ed25519 variant) only
 */
static const char *oidc_profile_fapi20_valid_jws_alg(apr_pool_t *pool, const char *arg) {
	static const char *const options[] = {OIDC_JOSE_HDR_ALG_PS256, OIDC_JOSE_HDR_ALG_ES256, OIDC_JOSE_HDR_ALG_EDDSA,
					      NULL};
	return oidc_cfg_parse_is_valid_option(pool, arg, options);
}

static const char *oidc_profile_fapi20_token_endpoint_auth_alg(const oidc_cfg_t *cfg, const oidc_provider_t *provider) {
	// a configured algorithm applies as-is, as a configured method does (see
	// oidc_profile_fapi20_token_endpoint_auth); a startup warning reports one that FAPI 2.0 does not permit
	const char *alg = oidc_cfg_provider_token_endpoint_auth_alg_get(provider);
	if (alg != NULL)
		return alg;
	// section 5.4.1 item 1.2 rules out the RS256 that is the default for an RSA key, so use PS256 as the DPoP
	// proofs do; an Elliptic Curve key keeps the algorithm for its curve, which is ES256 on P-256, the only curve
	// that a permitted algorithm can be used with
	const char *x5t = NULL;
	return oidc_proto_jwt_alg_for_key(
	    oidc_proto_endpoint_auth_pick_signing_key(cfg, oidc_cfg_provider_client_keys_get(provider), &x5t), TRUE);
}

static const oidc_proto_profile_ops_t _oidc_profile_fapi20_ops = {
    oidc_profile_fapi20_token_endpoint_auth_aud,
    oidc_profile_fapi20_revocation_endpoint_auth_aud,
    oidc_profile_fapi20_auth_request_method,
    oidc_profile_fapi20_id_token_aud_values,
    oidc_profile_fapi20_pkce,
    oidc_profile_fapi20_dpop_mode,
    oidc_profile_fapi20_cert_bound_tokens,
    oidc_profile_fapi20_response_require_iss,
    oidc_profile_fapi20_request_uri_scope,
    oidc_profile_fapi20_token_endpoint_auth_policy,
    oidc_profile_fapi20_token_endpoint_auth,
    oidc_profile_fapi20_token_endpoint_auth_alg,
    oidc_profile_fapi20_valid_jws_alg,
};

/*
 * return the ops for the provider's configured profile
 */
static const oidc_proto_profile_ops_t *oidc_proto_profile_ops(const oidc_provider_t *provider) {
	switch (oidc_cfg_provider_profile_get(provider)) {
	case OIDC_PROFILE_FAPI20:
		return &_oidc_profile_fapi20_ops;
	case OIDC_PROFILE_OIDC10:
	default:
		return &_oidc_profile_oidc10_ops;
	}
}

/*
 * wrap a client assertion "aud" value, recording whether it is the provider's issuer identifier (RFC 10070)
 */
static oidc_proto_endpoint_auth_aud_t oidc_proto_profile_endpoint_auth_aud(const oidc_provider_t *provider,
									   const char *value) {
	const char *issuer = oidc_cfg_provider_issuer_get(provider);
	oidc_proto_endpoint_auth_aud_t aud = {value, FALSE};
	aud.is_issuer = (value != NULL) && (issuer != NULL) && (_oidc_strcmp(value, issuer) == 0);
	return aud;
}

/*
 * returns the "aud" claim to insert into the JWT used for client authentication towards the token and
 * pushed authorization request endpoints using private_key_jwt/client_secret_jwt
 */
oidc_proto_endpoint_auth_aud_t oidc_proto_profile_token_endpoint_auth_aud(const oidc_provider_t *provider) {
	return oidc_proto_profile_endpoint_auth_aud(
	    provider, oidc_proto_profile_ops(provider)->token_endpoint_auth_aud(provider));
}

/*
 * returns the "aud" claim to insert into the JWT used for client
 * authentication towards the revocation endpoint using private_key_jwt/client_secret_jwt
 */
oidc_proto_endpoint_auth_aud_t oidc_proto_profile_revocation_endpoint_auth_aud(const oidc_provider_t *provider,
									       const char *val) {
	return oidc_proto_profile_endpoint_auth_aud(
	    provider, oidc_proto_profile_ops(provider)->revocation_endpoint_auth_aud(provider, val));
}

/*
 * returns the method to be used when sending the authorization request to the Provider
 */
oidc_auth_request_method_t oidc_proto_profile_auth_request_method_get(const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->auth_request_method(provider);
}

/*
 * returns the acceptable "aud" values in the ID token
 */
const apr_array_header_t *oidc_proto_profile_id_token_aud_values_get(apr_pool_t *pool,
								     const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->id_token_aud_values(pool, provider);
}

/*
 * returns the PKCE mode
 */
const oidc_proto_pkce_t *oidc_proto_profile_pkce_get(const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->pkce(provider);
}

/*
 * returns the DPoP mode
 */
oidc_dpop_mode_t oidc_proto_profile_dpop_mode_get(const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->dpop_mode(provider);
}

/*
 * returns whether to obtain RFC 8705 certificate-bound access tokens with a configured TLS client
 * certificate that is not (also) used for mutual-TLS client authentication
 */
oidc_cert_bound_tokens_t oidc_proto_profile_cert_bound_tokens_get(const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->cert_bound_tokens(provider);
}

/*
 * returns whether the Provider is required to pass back an "iss" parameter
 * together with the authorization response sent to the Redirect URI
 */
int oidc_proto_profile_response_require_iss_get(const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->response_require_iss(provider);
}

/*
 * returns the value of the "scope" parameter to add to an authorization request that
 * references its parameters through a "request_uri", or NULL when it must be omitted
 */
const char *oidc_proto_profile_request_uri_scope_get(const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->request_uri_scope(provider);
}

/*
 * returns how to select the token endpoint authentication method from the methods advertised by the Provider,
 * given whether a client secret and a TLS client certificate are configured for it; a NULL provider (the OAuth 2.0
 * Resource Server role) applies the plain OpenID Connect 1.0 selection
 */
oidc_proto_endpoint_auth_policy_t oidc_proto_profile_token_endpoint_auth_policy(const oidc_cfg_t *cfg,
										const oidc_provider_t *provider,
										apr_byte_t b_secret,
										apr_byte_t b_cert) {
	const oidc_proto_profile_ops_t *ops =
	    (provider != NULL) ? oidc_proto_profile_ops(provider) : &_oidc_profile_oidc10_ops;
	return ops->token_endpoint_auth_policy(b_secret, b_cert, oidc_cfg_private_keys_get(cfg) != NULL);
}

/*
 * returns the token endpoint authentication method to use towards the token, pushed authorization request and
 * revocation endpoints; NULL means client_secret_basic with a client secret and a public client without one
 */
const char *oidc_proto_profile_token_endpoint_auth_get(const oidc_cfg_t *cfg, const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->token_endpoint_auth(cfg, provider);
}

/*
 * returns whether the profile permits a token endpoint authentication method; NULL stands for the default
 * of oidc_proto_endpoint_auth (client_secret_basic, or a public client)
 */
apr_byte_t oidc_proto_profile_token_endpoint_auth_permitted(apr_pool_t *pool, const oidc_provider_t *provider,
							    const char *method) {
	oidc_valid_function_t permitted =
	    oidc_proto_profile_ops(provider)->token_endpoint_auth_policy(FALSE, FALSE, FALSE).permitted;
	if (permitted == NULL)
		return TRUE;
	return ((method != NULL) && (permitted(pool, method) == NULL)) ? TRUE : FALSE;
}

/*
 * returns the JWS algorithm to sign the private_key_jwt client assertion with towards the token, pushed
 * authorization request and revocation endpoints; NULL derives it from the signing key
 */
const char *oidc_proto_profile_token_endpoint_auth_alg_get(const oidc_cfg_t *cfg, const oidc_provider_t *provider) {
	return oidc_proto_profile_ops(provider)->token_endpoint_auth_alg(cfg, provider);
}

/*
 * returns whether the profile permits a JWS algorithm for a JWT that the client creates
 */
apr_byte_t oidc_proto_profile_jws_alg_permitted(apr_pool_t *pool, const oidc_provider_t *provider, const char *alg) {
	oidc_valid_function_t permitted = oidc_proto_profile_ops(provider)->jws_alg_permitted;
	if (permitted == NULL)
		return TRUE;
	return ((alg != NULL) && (permitted(pool, alg) == NULL)) ? TRUE : FALSE;
}
