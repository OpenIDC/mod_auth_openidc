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
 *
 **************************************************************************/

/* proto/profile.c: what the OIDCProfile of a provider changes */

#include "test_proto.h"

START_TEST(test_proto_profile_helpers) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(pool);

	/* default profile: token_endpoint_auth_aud returns token endpoint */
	oidc_cfg_provider_token_endpoint_url_set(pool, provider, "https://idp.example.com/token");
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_aud(provider).value, "https://idp.example.com/token");

	/* revocation: when val=="token" should return token endpoint */
	oidc_cfg_provider_revocation_endpoint_url_set(pool, provider, "https://idp.example.com/rev");
	ck_assert_str_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, "token").value,
			 "https://idp.example.com/token");

	/* the post-PAR redirect carries scope=openid */
	ck_assert_str_eq(oidc_proto_profile_request_uri_scope_get(provider), OIDC_PROTO_SCOPE_OPENID);

	/* certificate-bound access tokens are inferred from a certificate as configured, i.e. "auto" */
	ck_assert_int_eq(oidc_proto_profile_cert_bound_tokens_get(provider), OIDC_CERT_BOUND_TOKENS_AUTO);

	/* if profile is FAPI20 behavior changes */
	/* set profile to FAPI20 */
	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);
	/* token endpoint aud should now be issuer */
	oidc_cfg_provider_issuer_set(pool, provider, "https://idp.example.com");
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_aud(provider).value, "https://idp.example.com");
	/* pkce should be forced to S256 */
	ck_assert_ptr_eq(oidc_proto_profile_pkce_get(provider), &oidc_pkce_s256);
	/* DPoP should be required */
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);
	/* a configured TLS client certificate is taken to be there for RFC 8705 token binding */
	ck_assert_int_eq(oidc_proto_profile_cert_bound_tokens_get(provider), OIDC_CERT_BOUND_TOKENS_ON);
	/* response require iss should be true */
	ck_assert_int_eq(oidc_proto_profile_response_require_iss_get(provider), 1);
	/* the post-PAR redirect must carry client_id and request_uri only */
	ck_assert_ptr_null(oidc_proto_profile_request_uri_scope_get(provider));

	/* FAPI 2.0 permits certificate binding instead of DPoP for sender-constrained tokens. */
	oidc_cfg_provider_cert_bound_tokens_int_set(provider, OIDC_CERT_BOUND_TOKENS_ON);
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_OFF);
	ck_assert_ptr_null(oidc_cfg_provider_dpop_mode_set(pool, provider, "required"));
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);
	oidc_cfg_provider_dpop_mode_int_set(provider, OIDC_DPOP_MODE_OFF);

	/* ... but an OP that does advertise DPoP support is taken to sender-constrain with it, even
	 * when it also binds to the certificate: no silent downgrade of an OP that can do both */
	oidc_cfg_provider_dpop_supported_int_set(provider, TRUE);
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);

	/* without certificate binding DPoP remains mandatory, whatever is configured */
	oidc_cfg_provider_dpop_supported_int_set(provider, FALSE);
	oidc_cfg_provider_cert_bound_tokens_int_set(provider, OIDC_CERT_BOUND_TOKENS_OFF);
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);

	/* a fully statically configured OP never goes through oidc_metadata_provider_parse, so
	 * cert_bound_tokens is still "auto" here: a configured certificate then decides it, the same way
	 * oidc_profile_fapi20_cert_bound_tokens would have */
	oidc_cfg_provider_cert_bound_tokens_int_set(provider, OIDC_CERT_BOUND_TOKENS_AUTO);
	/* ... with no certificate configured, DPoP stays mandatory */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_get(provider));
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);
	/* ... and with one, it is not */
	const char *dir = oidc_test_srcdir();
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(
	    pool, provider, apr_psprintf(pool, "%s/certificate.pem", dir)));
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_OFF);
	/* ... unless the OP advertises DPoP support after all */
	oidc_cfg_provider_dpop_supported_int_set(provider, TRUE);
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);
}
END_TEST

START_TEST(test_proto_profile_auth_request_method) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(pool);

	/* default profile: the configured method is returned */
	ck_assert_int_eq(oidc_proto_profile_auth_request_method_get(provider), OIDC_AUTH_REQUEST_METHOD_GET);

	/* FAPI20 forces PAR regardless of configuration */
	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);
	ck_assert_int_eq(oidc_proto_profile_auth_request_method_get(provider), OIDC_AUTH_REQUEST_METHOD_PAR);
}
END_TEST

START_TEST(test_proto_profile_id_token_aud_values) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(pool);

	/* default profile, no explicit configuration: returns NULL */
	ck_assert_ptr_null(oidc_proto_profile_id_token_aud_values_get(pool, provider));

	/* FAPI20 with no explicit list: returns a list seeded with the client_id */
	oidc_cfg_provider_client_id_set(pool, provider, "my-client");
	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);
	const apr_array_header_t *arr = oidc_proto_profile_id_token_aud_values_get(pool, provider);
	ck_assert_ptr_nonnull(arr);
	ck_assert_int_eq(arr->nelts, 1);
	ck_assert_str_eq(APR_ARRAY_IDX(arr, 0, const char *), "my-client");

	/* an explicitly configured list takes precedence */
	oidc_cfg_provider_id_token_aud_values_set(pool, provider, "extra-aud");
	arr = oidc_proto_profile_id_token_aud_values_get(pool, provider);
	ck_assert_ptr_nonnull(arr);
	ck_assert_int_eq(arr->nelts, 1);
	ck_assert_str_eq(APR_ARRAY_IDX(arr, 0, const char *), "extra-aud");
}
END_TEST

START_TEST(test_proto_profile_revocation_aud_variants) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(pool);

	oidc_cfg_provider_token_endpoint_url_set(pool, provider, "https://idp.example.com/token");
	oidc_cfg_provider_revocation_endpoint_url_set(pool, provider, "https://idp.example.com/rev");

	/* default: revocation endpoint */
	ck_assert_str_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, NULL).value,
			 "https://idp.example.com/rev");

	/* explicit URL takes precedence */
	ck_assert_str_eq(
	    oidc_proto_profile_revocation_endpoint_auth_aud(provider, "https://override.example.com").value,
	    "https://override.example.com");

	/* "token" sentinel resolves to the token endpoint */
	ck_assert_str_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, "token").value,
			 "https://idp.example.com/token");

	/* none of these is the issuer identifier, so none of them types the assertion */
	oidc_cfg_provider_issuer_set(pool, provider, "https://idp.example.com");
	ck_assert_int_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, NULL).is_issuer, FALSE);
	ck_assert_int_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, "token").is_issuer, FALSE);
	/* ...but a literal value that happens to be the issuer identifier does */
	ck_assert_int_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, "https://idp.example.com").is_issuer,
			 TRUE);

	/* FAPI20: issuer wins regardless of val */
	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);
	ck_assert_str_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, NULL).value,
			 "https://idp.example.com");
	ck_assert_str_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, "token").value,
			 "https://idp.example.com");
	ck_assert_int_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, "token").is_issuer, TRUE);
}
END_TEST

/* OIDCProviderTokenEndpointAuthAud: the "aud" of client assertions sent to the token/PAR and revocation endpoints */
START_TEST(test_proto_profile_endpoint_auth_aud_setting) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(pool);
	oidc_proto_endpoint_auth_aud_t aud;

	oidc_cfg_provider_issuer_set(pool, provider, "https://idp.example.com");
	oidc_cfg_provider_token_endpoint_url_set(pool, provider, "https://idp.example.com/token");
	oidc_cfg_provider_revocation_endpoint_url_set(pool, provider, "https://idp.example.com/rev");

	/* the default is "legacy": token endpoint URL, revocation endpoint URL when revoking; never typed */
	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(provider), OIDC_ENDPOINT_AUTH_AUD_LEGACY);
	aud = oidc_proto_profile_token_endpoint_auth_aud(provider);
	ck_assert_str_eq(aud.value, "https://idp.example.com/token");
	ck_assert_int_eq(aud.is_issuer, FALSE);
	aud = oidc_proto_profile_revocation_endpoint_auth_aud(provider, NULL);
	ck_assert_str_eq(aud.value, "https://idp.example.com/rev");
	ck_assert_int_eq(aud.is_issuer, FALSE);

	/* "token": the token endpoint URL everywhere */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_aud_set(pool, provider, "token"));
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_aud(provider).value, "https://idp.example.com/token");
	aud = oidc_proto_profile_revocation_endpoint_auth_aud(provider, NULL);
	ck_assert_str_eq(aud.value, "https://idp.example.com/token");
	ck_assert_int_eq(aud.is_issuer, FALSE);

	/* "issuer" (RFC 10070): the issuer identifier everywhere, and typed */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_aud_set(pool, provider, "issuer"));
	aud = oidc_proto_profile_token_endpoint_auth_aud(provider);
	ck_assert_str_eq(aud.value, "https://idp.example.com");
	ck_assert_int_eq(aud.is_issuer, TRUE);
	aud = oidc_proto_profile_revocation_endpoint_auth_aud(provider, NULL);
	ck_assert_str_eq(aud.value, "https://idp.example.com");
	ck_assert_int_eq(aud.is_issuer, TRUE);

	/* the per-request environment variable still takes precedence when revoking */
	aud = oidc_proto_profile_revocation_endpoint_auth_aud(provider, "token");
	ck_assert_str_eq(aud.value, "https://idp.example.com/token");
	ck_assert_int_eq(aud.is_issuer, FALSE);

	/* "legacy" can be selected explicitly, e.g. to override a global "issuer" for one provider */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_aud_set(pool, provider, "legacy"));
	ck_assert_str_eq(oidc_proto_profile_revocation_endpoint_auth_aud(provider, NULL).value,
			 "https://idp.example.com/rev");

	/* an unknown value is rejected and leaves the default in place */
	ck_assert_ptr_nonnull(oidc_cfg_provider_token_endpoint_auth_aud_set(pool, provider, "endpoint"));
	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(provider), OIDC_ENDPOINT_AUTH_AUD_LEGACY);

	/* FAPI20 always uses the issuer identifier, whatever is configured */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_aud_set(pool, provider, "token"));
	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);
	aud = oidc_proto_profile_token_endpoint_auth_aud(provider);
	ck_assert_str_eq(aud.value, "https://idp.example.com");
	ck_assert_int_eq(aud.is_issuer, TRUE);

	/* without an issuer there is nothing to type */
	oidc_provider_t *no_iss = oidc_cfg_provider_create(pool);
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_aud_set(pool, no_iss, "issuer"));
	aud = oidc_proto_profile_token_endpoint_auth_aud(no_iss);
	ck_assert_ptr_null(aud.value);
	ck_assert_int_eq(aud.is_issuer, FALSE);
}
END_TEST

/* OIDCProfile and the token endpoint authentication method */
START_TEST(test_proto_profile_token_endpoint_auth) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *cert = apr_psprintf(pool, "%s/certificate.pem", oidc_test_srcdir());
	oidc_provider_t *provider = oidc_cfg_provider_create(pool);
	oidc_proto_endpoint_auth_policy_t policy;

	/* OIDC10: an unset method stays unset, i.e. client_secret_basic with a secret, a public client without */
	ck_assert_ptr_null(oidc_proto_profile_token_endpoint_auth_get(cfg, provider));
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, NULL), TRUE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "client_secret_basic"), TRUE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "none"), TRUE);

	/* OIDC10 selection from metadata: client_secret_basic preferred, mutual-TLS only for a certificate without a
	 * client secret, since next to a secret the certificate may be there for token binding only */
	policy = oidc_proto_profile_token_endpoint_auth_policy(cfg, provider, TRUE, TRUE);
	ck_assert_int_eq(policy.allow_mtls, FALSE);
	ck_assert_ptr_null(policy.permitted);
	ck_assert_str_eq(policy.preference, "client_secret_basic");
	policy = oidc_proto_profile_token_endpoint_auth_policy(cfg, provider, FALSE, TRUE);
	ck_assert_int_eq(policy.allow_mtls, TRUE);
	ck_assert_str_eq(policy.preference, "tls_client_auth");
	/* the OAuth 2.0 Resource Server role has no provider and selects the same way */
	policy = oidc_proto_profile_token_endpoint_auth_policy(cfg, NULL, FALSE, TRUE);
	ck_assert_int_eq(policy.allow_mtls, TRUE);
	ck_assert_ptr_null(policy.permitted);
	ck_assert_str_eq(policy.preference, "tls_client_auth");

	/* FAPI20 permits private_key_jwt and mutual-TLS only: no client secret, no public client */
	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, NULL), FALSE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "none"), FALSE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "client_secret_basic"),
			 FALSE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "client_secret_post"), FALSE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "client_secret_jwt"), FALSE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "bearer_access_token"),
			 FALSE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "private_key_jwt"), TRUE);
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "tls_client_auth"), TRUE);
	ck_assert_int_eq(
	    oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, "self_signed_tls_client_auth"), TRUE);

	/* FAPI20 selection from metadata: a certificate makes mutual-TLS a candidate even next to a (useless) secret */
	policy = oidc_proto_profile_token_endpoint_auth_policy(cfg, provider, TRUE, TRUE);
	ck_assert_int_eq(policy.allow_mtls, TRUE);
	ck_assert_ptr_nonnull(policy.permitted);
	ck_assert_str_eq(policy.preference, "private_key_jwt");
	policy = oidc_proto_profile_token_endpoint_auth_policy(cfg, provider, FALSE, TRUE);
	ck_assert_str_eq(policy.preference, "tls_client_auth");

	/* without any credentials there is nothing to fall back to */
	cfg->private_keys = NULL;
	ck_assert_ptr_null(oidc_proto_profile_token_endpoint_auth_get(cfg, provider));
	policy = oidc_proto_profile_token_endpoint_auth_policy(cfg, provider, FALSE, FALSE);
	ck_assert_ptr_null(policy.preference);
	/* ... and a client secret alone does not help */
	oidc_cfg_provider_client_secret_set(pool, provider, "secret");
	ck_assert_ptr_null(oidc_proto_profile_token_endpoint_auth_get(cfg, provider));
	/* a certificate next to the secret means mutual-TLS */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(pool, provider, cert));
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_get(cfg, provider), "tls_client_auth");
	/* ... unless a signing key is configured: the certificate then binds the tokens, as next to a secret
	 * under OIDC10 */
	cfg->private_keys = apr_array_make(pool, 1, sizeof(oidc_jwk_t *));
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_get(cfg, provider), "private_key_jwt");

	/* a signing key alone means private_key_jwt */
	oidc_provider_t *key_only = oidc_cfg_provider_create(pool);
	oidc_cfg_provider_profile_int_set(key_only, OIDC_PROFILE_FAPI20);
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_get(cfg, key_only), "private_key_jwt");

	/* a certificate without a client secret keeps meaning mutual-TLS, signing key or not */
	oidc_provider_t *cert_only = oidc_cfg_provider_create(pool);
	oidc_cfg_provider_profile_int_set(cert_only, OIDC_PROFILE_FAPI20);
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(pool, cert_only, cert));
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_get(cfg, cert_only), "tls_client_auth");

	/* a configured method is used as-is, even one FAPI 2.0 does not permit */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(pool, cfg, key_only, "client_secret_post"));
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_get(cfg, key_only), "client_secret_post");
	ck_assert_int_eq(oidc_proto_profile_token_endpoint_auth_permitted(pool, key_only, "client_secret_post"), FALSE);
}
END_TEST

/*
 * FAPI 2.0 Security Profile section 5.4.1 item 1.2 permits PS256, ES256 and EdDSA only: under FAPI20 an RSA
 * private_key_jwt key signs with PS256 instead of the RS256 it defaults to, and a configured algorithm still wins
 */
START_TEST(test_proto_profile_token_endpoint_auth_alg) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = r->pool;
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(pool);
	const char *dir = oidc_test_srcdir();
	oidc_jose_error_t err;

	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *rv = oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(pool, "rsa-1#%s/private.pem", dir));
	ck_assert_msg(rv == NULL, "could not load private key: %s", rv);

	/* OIDC10 leaves the algorithm to the key and permits any */
	ck_assert_ptr_null(oidc_proto_profile_token_endpoint_auth_alg_get(cfg, provider));
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "RS256"), TRUE);

	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_alg_get(cfg, provider), "PS256");
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "PS256"), TRUE);
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "ES256"), TRUE);
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "EdDSA"), TRUE);
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "RS256"), FALSE);
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "PS384"), FALSE);
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "ES384"), FALSE);
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "HS256"), FALSE);
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, NULL), FALSE);

	/* the assertion is signed with PS256 and verifies with the key */
	apr_table_t *params = apr_table_make(pool, 2);
	char *basic = NULL;
	char *bearer = NULL;
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_PRIVATE_KEY_JWT,
	    .alg = oidc_proto_profile_token_endpoint_auth_alg_get(cfg, provider),
	    .client_id = "myclient",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	const char *assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(pool, assertion, 0, "alg"), "PS256");
	oidc_jwt_t *jwt = NULL;
	ck_assert_msg(oidc_jose_jwt_parse(pool, assertion, &jwt, NULL, FALSE, &err) == TRUE,
		      "oidc_jose_jwt_parse failed: %s", oidc_jose_e2s(pool, err));
	oidc_jwk_t *rsa = APR_ARRAY_IDX(oidc_cfg_private_keys_get(cfg), 0, oidc_jwk_t *);
	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, rsa->kid, APR_HASH_KEY_STRING, rsa);
	ck_assert_msg(oidc_jose_jwt_verify(pool, jwt, keys, &err) == TRUE, "oidc_jose_jwt_verify failed: %s",
		      oidc_jose_e2s(pool, err));
	oidc_jose_jwt_destroy(jwt);

	/* a configured algorithm is used as-is, even one FAPI 2.0 does not permit */
	oidc_provider_t *configured = oidc_cfg_provider_create(pool);
	oidc_cfg_provider_profile_int_set(configured, OIDC_PROFILE_FAPI20);
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(pool, cfg, configured, "private_key_jwt:RS256"));
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_alg_get(cfg, configured), "RS256");

	/* an Elliptic Curve key keeps the algorithm of its curve: ES512 for the P-521 test key, which no permitted
	 * algorithm can be used with */
	oidc_jwk_t *ec = NULL;
	ck_assert_msg(oidc_jose_jwk_parse_pem_private_key(pool, "ec-1", apr_psprintf(pool, "%s/ecpriv.key", dir), &ec,
							  &err) == TRUE,
		      "could not load EC key: %s", oidc_jose_e2s(pool, err));
	oidc_jose_jwk_list_destroy(cfg->private_keys);
	cfg->private_keys = apr_array_make(pool, 1, sizeof(oidc_jwk_t *));
	APR_ARRAY_PUSH(cfg->private_keys, oidc_jwk_t *) = ec;
	ck_assert_str_eq(oidc_proto_profile_token_endpoint_auth_alg_get(cfg, provider), "ES512");
	ck_assert_int_eq(oidc_proto_profile_jws_alg_permitted(pool, provider, "ES512"), FALSE);

	/* without a signing key there is nothing to derive the algorithm from */
	oidc_jose_jwk_list_destroy(cfg->private_keys);
	cfg->private_keys = NULL;
	ck_assert_ptr_null(oidc_proto_profile_token_endpoint_auth_alg_get(cfg, provider));
}
END_TEST

void oidc_test_proto_profile(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "profile", 0);
	tcase_add_test(tc, test_proto_profile_helpers);
	tcase_add_test(tc, test_proto_profile_auth_request_method);
	tcase_add_test(tc, test_proto_profile_id_token_aud_values);
	tcase_add_test(tc, test_proto_profile_revocation_aud_variants);
	tcase_add_test(tc, test_proto_profile_endpoint_auth_aud_setting);
	tcase_add_test(tc, test_proto_profile_token_endpoint_auth);
	tcase_add_test(tc, test_proto_profile_token_endpoint_auth_alg);
}
