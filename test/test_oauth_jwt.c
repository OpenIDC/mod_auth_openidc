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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

#include "test_oauth.h"

#include "cfg/cfg_int.h"

/*
 * Tests for the local-JWT access-token validation path (no introspection
 * endpoint configured), which is reached via oidc_oauth_validate_token.
 */

/* local JWT access-token validation succeeds against OIDCOAuthVerifySharedKeys
 * and sets REMOTE_USER from the default "sub" claim */
START_TEST(test_oauth_check_userid_jwt_valid_hs256) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, 300);

	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* run the check for a valid token and return the headers that the application gets */
static const apr_table_t *e2e_oauth_headers_for_app(request_rec *r, oidc_cfg_t *cfg, const char *access_token) {
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
	return r->headers_in;
}

/*
 * OIDCBlackListedClaims and OIDCWhiteListedClaims decide which claims of an access token are passed to the
 * application, as they do for the claims of a session: all of them were passed. With an empty OIDCClaimPrefix the
 * white list is also what the headers of the request are scrubbed by, so the application can rely on a header
 * with the name of a claim only when that claim is on the list.
 */
START_TEST(test_oauth_check_userid_claim_lists) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, 300);
	const apr_table_t *headers = NULL;

	/* no list: every claim */
	headers = e2e_oauth_headers_for_app(r, cfg, access_token);
	ck_assert_table_str(headers, "OIDC_CLAIM_sub", "alice");
	ck_assert_ptr_nonnull(apr_table_get(headers, "OIDC_CLAIM_iat"));
	ck_assert_ptr_nonnull(apr_table_get(headers, "OIDC_CLAIM_exp"));

	/* a black list: every claim but those */
	ck_assert_ptr_null(oidc_cmd_black_listed_claims_set(oidc_test_cmd_get(OIDCBlackListedClaims), NULL, "iat"));
	headers = e2e_oauth_headers_for_app(r, cfg, access_token);
	ck_assert_table_str(headers, "OIDC_CLAIM_sub", "alice");
	ck_assert_table_unset(headers, "OIDC_CLAIM_iat");
	ck_assert_ptr_nonnull(apr_table_get(headers, "OIDC_CLAIM_exp"));
	cfg->black_listed_claims = NULL;

	/* a white list: those claims and no other; the user is still set from a claim that is not on it */
	ck_assert_ptr_null(oidc_cmd_white_listed_claims_set(oidc_test_cmd_get(OIDCWhiteListedClaims), NULL, "exp"));
	headers = e2e_oauth_headers_for_app(r, cfg, access_token);
	ck_assert_table_unset(headers, "OIDC_CLAIM_sub");
	ck_assert_table_unset(headers, "OIDC_CLAIM_iat");
	ck_assert_ptr_nonnull(apr_table_get(headers, "OIDC_CLAIM_exp"));

	/* and every claim is there for a Require directive, on a list or not */
	const oidc_json_t *claims = oidc_util_request_state_json_get(r, OIDC_REQUEST_STATE_KEY_CLAIMS);
	ck_assert_ptr_nonnull(claims);
	ck_assert_ptr_nonnull(oidc_json_object_get(claims, "sub"));
	ck_assert_ptr_nonnull(oidc_json_object_get(claims, "iat"));

	cfg->white_listed_claims = NULL;
}
END_TEST

/* a locally validated JWT access token is cached keyed by the token: the first request
 * populates the cache and subsequent requests are served from it, skipping re-verification */
START_TEST(test_oauth_check_userid_jwt_validation_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *s_cache_entry = NULL;

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, 300);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");

	/* the first validation must have populated the access-token cache */
	oidc_cache_get_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), &s_cache_entry);
	ck_assert_ptr_nonnull(s_cache_entry);

	/* plant a synthetic cache entry for the same token; the next request must then be
	 * served from the cache (sub=bob) instead of re-verifying the JWT (sub=alice) */
	apr_time_t now = apr_time_sec(apr_time_now());
	const char *planted = apr_psprintf(
	    r->pool, "{\"r\":{\"sub\":\"bob\",\"exp\":%" APR_TIME_T_FMT "},\"t\":%" APR_TIME_T_FMT "}", now + 300, now);
	oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), planted,
				    apr_time_now() + apr_time_from_sec(300));
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "bob");

	/* remove the planted entry: a cache that outlives this test would serve it to a later test that signs the
	 * identical token (same claims and key, within the same second) */
	ck_assert_int_eq(oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), NULL, 0), TRUE);
}
END_TEST

/* an expired JWT access token must be rejected by the local validation path */
START_TEST(test_oauth_check_userid_jwt_expired) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, -3600);

	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

/* a JWT access token signed with a different key must fail signature validation */
START_TEST(test_oauth_check_userid_jwt_bad_signature) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	(void)e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, "fedcba9876543210fedcba9876543210", 300);

	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

/* build an HS256-signed JWT access token whose "exp" is a JSON real rather than a JSON integer:
 * a NumericDate is a JSON number and may hold a non-integer value (RFC 7519 section 2) */
static char *e2e_sign_jwt_access_token_real_exp(request_rec *r, const char *secret, int exp_offset_secs) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	oidc_json_t *payload = NULL;
	apr_time_t now = apr_time_sec(apr_time_now());

	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, FALSE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");

	/* the JSON parser only yields a real for a literal that carries a fraction, so parse one in */
	ck_assert_int_eq(
	    oidc_json_decode_object(r, apr_psprintf(r->pool, "{\"exp\":%" APR_TIME_T_FMT ".5}", now + exp_offset_secs),
				    &payload),
	    TRUE);
	oidc_json_t *exp = oidc_json_object_get(payload, OIDC_CLAIM_EXP);
	ck_assert_int_eq(oidc_json_is_real(exp), TRUE);

	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set(jwt->payload.value.json, OIDC_CLAIM_EXP, exp);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.iat = now;
	jwt->payload.exp = now + exp_offset_secs;
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);

	oidc_json_decref(payload);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* a validly signed JWT access token that the AS issued for a *different* resource server must
 * be rejected once this resource server's audience is configured (RFC 9068 section 4) */
START_TEST(test_oauth_check_userid_jwt_wrong_audience) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	char *access_token =
	    e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string("https://other-api.example.org"), NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);
}
END_TEST

/* the same token is accepted when its "aud" claim matches the configured audience */
START_TEST(test_oauth_check_userid_jwt_matching_audience) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	char *access_token =
	    e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string(OIDC_TEST_OAUTH_AUD), NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* "aud" may be an array of strings: this resource server must be among its values, and other
 * audiences may legitimately be present alongside it */
START_TEST(test_oauth_check_userid_jwt_audience_array) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	oidc_json_t *aud = oidc_json_array();
	oidc_json_array_append_new(aud, oidc_json_string("https://other-api.example.org"));
	oidc_json_array_append_new(aud, oidc_json_string(OIDC_TEST_OAUTH_AUD));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, aud, NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* with an audience configured, a token that carries no "aud" claim at all cannot satisfy it */
START_TEST(test_oauth_check_userid_jwt_no_audience_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, NULL, NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/* the audience is enforced on the cache-hit path as well: vhosts that verify with the same keys
 * share validation cache entries even when they bind to different audiences */
START_TEST(test_oauth_check_userid_jwt_audience_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	char *access_token =
	    e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string(OIDC_TEST_OAUTH_AUD), NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");

	/* plant claims for the same token as another vhost would have cached them: valid, but
	 * issued for a different resource server */
	apr_time_t now = apr_time_sec(apr_time_now());
	const char *planted =
	    apr_psprintf(r->pool,
			 "{\"r\":{\"sub\":\"bob\",\"aud\":\"https://other-api.example.org\",\"exp\":%" APR_TIME_T_FMT
			 "},\"t\":%" APR_TIME_T_FMT "}",
			 now + 300, now);
	oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), planted,
				    apr_time_now() + apr_time_from_sec(300));
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);

	/* remove the planted entry: a cache that outlives this test would serve it to a later test that signs the
	 * identical token (same claims and key, within the same second) */
	ck_assert_int_eq(oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), NULL, 0), TRUE);
}
END_TEST

static oidc_cfg_t *e2e_vhost_with_shared_key(request_rec *r, oidc_cfg_t *base, const char *secret) {
	server_rec *s = e2e_vhost_create(r);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_shared_keys_set(e2e_vhost_cmd(s, OIDCOAuthVerifySharedKeys), NULL, secret));
	return e2e_vhost_merge(r, base, s);
}

/* a JWT validated by one vhost must not be accepted from the cache by a vhost with another key */
START_TEST(test_oauth_check_userid_jwt_cached_other_verifier) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, 300);
	oidc_cfg_t *other = e2e_vhost_with_shared_key(r, cfg, "fedcba9876543210fedcba9876543210");

	/* cold: the other vhost rejects the token on its signature */
	ck_assert_int_eq(oidc_oauth_check_userid(r, other, access_token), HTTP_UNAUTHORIZED);

	/* the vhost that holds the signing key validates it and populates the cache */
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");

	/* warm: the other vhost must still verify the signature itself */
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, other, access_token), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);

	/* a vhost configured with the same key does share the cached result */
	oidc_cfg_t *same = e2e_vhost_with_shared_key(r, cfg, secret);
	ck_assert_str_eq(oidc_oauth_cache_key(r, same, access_token), oidc_oauth_cache_key(r, cfg, access_token));
	ck_assert_ptr_nonnull(oidc_oauth_cache_key(r, other, access_token));
	ck_assert_str_ne(oidc_oauth_cache_key(r, other, access_token), oidc_oauth_cache_key(r, cfg, access_token));
	ck_assert_int_eq(oidc_oauth_check_userid(r, same, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* a merged vhost config verifying with the keys of a JWKs URI (NULL: none) and the given OIDCOAuthSSLValidateServer */
static oidc_cfg_t *e2e_vhost_with_jwks_uri(request_rec *r, oidc_cfg_t *base, const char *jwks_uri,
					   const char *validate) {
	server_rec *s = e2e_vhost_create(r);
	if (jwks_uri != NULL)
		ck_assert_ptr_null(
		    oidc_cmd_oauth_verify_jwks_uri_set(e2e_vhost_cmd(s, OIDCOAuthVerifyJwksUri), NULL, jwks_uri));
	ck_assert_ptr_null(
	    oidc_cmd_oauth_ssl_validate_server_set(e2e_vhost_cmd(s, OIDCOAuthSSLValidateServer), NULL, validate));
	return e2e_vhost_merge(r, base, s);
}

/*
 * a JWT that one vhost verified with the keys of a JWKs URI whose server it does not validate is not accepted from
 * the cache by a vhost that validates that server: the key of the result says how the server was validated. With
 * keys from the configuration only there is no server, and the vhosts share the result whatever that setting is.
 */
START_TEST(test_oauth_cache_key_jwks_uri_validation) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *jwks_uri = "https://as.example.com/jwks";
	const char *access_token = "AT-JWKS-URI";

	(void)e2e_setup_jwt_validation(r, cfg);

	const char *unvalidated =
	    oidc_oauth_cache_key(r, e2e_vhost_with_jwks_uri(r, cfg, jwks_uri, "Off"), access_token);
	const char *validated = oidc_oauth_cache_key(r, e2e_vhost_with_jwks_uri(r, cfg, jwks_uri, "On"), access_token);
	ck_assert_ptr_nonnull(unvalidated);
	ck_assert_ptr_nonnull(validated);
	ck_assert_str_ne(unvalidated, validated);
	ck_assert_str_eq(validated,
			 oidc_oauth_cache_key(r, e2e_vhost_with_jwks_uri(r, cfg, jwks_uri, "On"), access_token));

	ck_assert_str_eq(oidc_oauth_cache_key(r, e2e_vhost_with_jwks_uri(r, cfg, NULL, "Off"), access_token),
			 oidc_oauth_cache_key(r, e2e_vhost_with_jwks_uri(r, cfg, NULL, "On"), access_token));
}
END_TEST

/* a merged vhost config verifying with the given "kid#file" public keys, in this order, plus an optional shared key */
static oidc_cfg_t *e2e_vhost_with_public_keys(request_rec *r, const char *const *keys, const char *secret) {
	server_rec *s = e2e_vhost_create(r);
	for (int i = 0; keys[i] != NULL; i++) {
		const char *hash = strchr(keys[i], '#');
		const char *arg =
		    apr_psprintf(r->pool, "%.*s#%s/%s", (int)(hash - keys[i]), keys[i], oidc_test_srcdir(), hash + 1);
		ck_assert_ptr_null(
		    oidc_cmd_oauth_verify_public_keys_set(e2e_vhost_cmd(s, OIDCOAuthVerifyCertFiles), NULL, arg));
	}
	if (secret != NULL)
		ck_assert_ptr_null(
		    oidc_cmd_oauth_verify_shared_keys_set(e2e_vhost_cmd(s, OIDCOAuthVerifySharedKeys), NULL, secret));
	/* merge onto an empty base so that the keys above are the only ones in play */
	return e2e_vhost_merge(r, oidc_cfg_server_create(r->pool, r->server), s);
}

static const char *e2e_cache_key_public_keys(request_rec *r, const char *const *keys, const char *secret,
					     const char *access_token) {
	const char *key = oidc_oauth_cache_key(r, e2e_vhost_with_public_keys(r, keys, secret), access_token);
	ck_assert_ptr_nonnull(key);
	return key;
}

/*
 * the cache key of a JWT validation result is bound to the configured RSA/EC public keys as well as
 * to the shared keys, and does not depend on the order in which they were configured
 */
START_TEST(test_oauth_cache_key_public_keys) {
	request_rec *r = oidc_test_request_get();
	const char *token = "the-access-token";
	static const char *const k1[] = {"k1#public.pem", NULL};
	static const char *const k2[] = {"k2#certificate.pem", NULL};
	static const char *const k1_k2[] = {"k1#public.pem", "k2#certificate.pem", NULL};
	static const char *const k2_k1[] = {"k2#certificate.pem", "k1#public.pem", NULL};
	static const char *const none[] = {NULL};

	const char *key_k1 = e2e_cache_key_public_keys(r, k1, NULL, token);
	const char *key_k2 = e2e_cache_key_public_keys(r, k2, NULL, token);
	const char *key_k1_k2 = e2e_cache_key_public_keys(r, k1_k2, NULL, token);

	/* deterministic for the same configuration, and still ends in the token itself */
	ck_assert_str_eq(e2e_cache_key_public_keys(r, k1, NULL, token), key_k1);
	ck_assert_ptr_nonnull(_oidc_strstr(key_k1, ".the-access-token"));

	/* another public key, or an additional one, yields another key */
	ck_assert_str_ne(key_k1, key_k2);
	ck_assert_str_ne(key_k1, key_k1_k2);
	ck_assert_str_ne(key_k2, key_k1_k2);

	/* the same set of public keys configured in another order yields the same key */
	ck_assert_str_eq(e2e_cache_key_public_keys(r, k2_k1, NULL, token), key_k1_k2);

	/* public and shared keys are bound together: adding a shared key changes it, and the shared key
	 * alone is not the same verifier as the shared key plus a public key */
	const char *secret = "0123456789abcdef0123456789abcdef";
	const char *key_k1_secret = e2e_cache_key_public_keys(r, k1, secret, token);
	ck_assert_str_ne(key_k1_secret, key_k1);
	ck_assert_str_ne(key_k1_secret, e2e_cache_key_public_keys(r, none, secret, token));
	ck_assert_str_eq(e2e_cache_key_public_keys(r, k1, secret, token), key_k1_secret);
}
END_TEST

/* a JWT access token issued by an issuer other than the configured one must be rejected */
START_TEST(test_oauth_check_userid_jwt_wrong_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_issuer_set(oidc_test_cmd_get(OIDCOAuthVerifyIssuer), NULL, OIDC_TEST_OAUTH_ISS));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, NULL, "https://evil-issuer.example.org");

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/* ... and accepted when the "iss" claim matches */
START_TEST(test_oauth_check_userid_jwt_matching_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_issuer_set(oidc_test_cmd_get(OIDCOAuthVerifyIssuer), NULL, OIDC_TEST_OAUTH_ISS));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, NULL, OIDC_TEST_OAUTH_ISS);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* with an issuer configured, a token that carries no "iss" claim cannot satisfy it */
START_TEST(test_oauth_check_userid_jwt_no_issuer_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_issuer_set(oidc_test_cmd_get(OIDCOAuthVerifyIssuer), NULL, OIDC_TEST_OAUTH_ISS));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, NULL, NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/* a JWT access token without an "exp" claim would never expire, so it must be rejected */
START_TEST(test_oauth_check_userid_jwt_no_exp) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 0, NULL, NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/* backwards compatibility: with neither an audience nor an issuer configured, neither claim is
 * verified and a token issued for another resource server is still accepted - which is exactly
 * what OIDCOAuthVerifyAudience exists to prevent */
START_TEST(test_oauth_check_userid_jwt_no_audience_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_claims(
	    r, secret, 300, oidc_json_string("https://other-api.example.org"), "https://evil-issuer.example.org");

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/*
 * RFC 7519 permits a real-valued exp. This test checks acceptance and cache presence; the
 * mandatory introspection test guards numeric parsing because the cache API does not expose TTL.
 */
START_TEST(test_oauth_check_userid_jwt_real_exp) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *s_cache_entry = NULL;

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_real_exp(r, secret, 300);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");

	oidc_cache_get_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), &s_cache_entry);
	ck_assert_ptr_nonnull(s_cache_entry);
}
END_TEST

/* Decrypt with OIDCOAuthDecryptSharedKeys and verify the inner token with OIDCOAuthVerifySharedKeys. */
START_TEST(test_oauth_check_userid_jwt_encrypted_decrypt_shared_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	char *access_token = NULL;

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	const char *enc_secret = "fedcba9876543210fedcba9876543210";
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthDecryptSharedKeys);
	ck_assert_ptr_null(oidc_cmd_oauth_decrypt_shared_keys_set(cmd, NULL, enc_secret));

	/* wrap the signed JWT in a dir/A256GCM JWE encrypted with the dedicated decryption key */
	char *signed_jwt = e2e_sign_jwt_access_token_hs256(r, secret, 300);
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, enc_secret, 0, NULL, FALSE, &jwk), TRUE);
	oidc_jwt_t *jwe = oidc_jose_jwt_new(r->pool, TRUE, FALSE);
	jwe->header.alg = apr_pstrdup(r->pool, OIDC_JOSE_HDR_ALG_DIR);
	jwe->header.enc = apr_pstrdup(r->pool, OIDC_JOSE_HDR_ENC_A256GCM);
	ck_assert_int_eq(
	    oidc_jose_jwe_encrypt(r->pool, jwe, jwk, signed_jwt, (int)_oidc_strlen(signed_jwt), &access_token, &err),
	    TRUE);
	ck_assert_ptr_nonnull(access_token);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwe);

	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");

	oidc_jose_jwk_list_destroy_hash(oidc_cfg_oauth_decrypt_shared_keys_get(cfg));
}
END_TEST

START_TEST(test_oauth_check_userid_jwt_no_keys_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	/* no introspection endpoint and no client_secret => oidc_util_key_symmetric_create
	 * cannot derive a verification key => the JWT validation path fails => 401 */
	int rc = oidc_oauth_check_userid(r, cfg, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.x");
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
	const char *hdr = apr_table_get(r->err_headers_out, "WWW-Authenticate");
	ck_assert_ptr_nonnull(hdr);
	ck_assert_msg(_oidc_strstr(hdr, "JWT token could not be validated") != NULL,
		      "the error description should reference JWT validation");
}
END_TEST

/* a JWT access token whose aud claim is neither a string nor an array is rejected */
START_TEST(test_oauth_check_userid_jwt_aud_wrong_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL, "expected-aud"));

	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, FALSE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + 300));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_integer(42));
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.iat = now;
	jwt->payload.exp = now + 300;
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *access_token = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

void oidc_test_oauth_jwt(Suite *s) {
	TCase *c = oidc_test_tcase(s, "jwt", 0);
	tcase_add_test(c, test_oauth_check_userid_jwt_no_keys_configured);
	tcase_add_test(c, test_oauth_check_userid_jwt_valid_hs256);
	tcase_add_test(c, test_oauth_check_userid_claim_lists);
	tcase_add_test(c, test_oauth_check_userid_jwt_validation_cached);
	tcase_add_test(c, test_oauth_check_userid_jwt_expired);
	tcase_add_test(c, test_oauth_check_userid_jwt_bad_signature);
	tcase_add_test(c, test_oauth_check_userid_jwt_encrypted_decrypt_shared_keys);
	tcase_add_test(c, test_oauth_check_userid_jwt_wrong_audience);
	tcase_add_test(c, test_oauth_check_userid_jwt_matching_audience);
	tcase_add_test(c, test_oauth_check_userid_jwt_audience_array);
	tcase_add_test(c, test_oauth_check_userid_jwt_no_audience_claim);
	tcase_add_test(c, test_oauth_check_userid_jwt_audience_cached);
	tcase_add_test(c, test_oauth_check_userid_jwt_cached_other_verifier);
	tcase_add_test(c, test_oauth_cache_key_jwks_uri_validation);
	tcase_add_test(c, test_oauth_cache_key_public_keys);
	tcase_add_test(c, test_oauth_check_userid_jwt_wrong_issuer);
	tcase_add_test(c, test_oauth_check_userid_jwt_matching_issuer);
	tcase_add_test(c, test_oauth_check_userid_jwt_no_issuer_claim);
	tcase_add_test(c, test_oauth_check_userid_jwt_no_exp);
	tcase_add_test(c, test_oauth_check_userid_jwt_no_audience_configured);
	tcase_add_test(c, test_oauth_check_userid_jwt_real_exp);
	tcase_add_test(c, test_oauth_check_userid_jwt_aud_wrong_type);
}
