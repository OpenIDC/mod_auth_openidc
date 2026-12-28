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

/* proto/idtoken.c: parsing and validating the ID token */

#include "test_proto.h"

START_TEST(test_proto_validate_access_token) {
	request_rec *r = oidc_test_request_get();

	// from http://openid.net/specs/openid-connect-core-1_0.html#id_token-tokenExample
	// A.3  Example using response_type=id_token token
	const char *s = "eyJraWQiOiIxZTlnZGs3IiwiYWxnIjoiUlMyNTYifQ.ewogIml"
			"zcyI6ICJodHRwOi8vc2VydmVyLmV4YW1wbGUuY29tIiwKICJzdWIiOiAiMjQ"
			"4Mjg5NzYxMDAxIiwKICJhdWQiOiAiczZCaGRSa3F0MyIsCiAibm9uY2UiOiA"
			"ibi0wUzZfV3pBMk1qIiwKICJleHAiOiAxMzExMjgxOTcwLAogImlhdCI6IDE"
			"zMTEyODA5NzAsCiAiYXRfaGFzaCI6ICI3N1FtVVB0alBmeld0RjJBbnBLOVJ"
			"RIgp9.F9gRev0Dt2tKcrBkHy72cmRqnLdzw9FLCCSebV7mWs7o_sv2O5s6zM"
			"ky2kmhHTVx9HmdvNnx9GaZ8XMYRFeYk8L5NZ7aYlA5W56nsG1iWOou_-gji0"
			"ibWIuuf4Owaho3YSoi7EvsTuLFz6tq-dLyz0dKABMDsiCmJ5wqkPUDTE3QTX"
			"jzbUmOzUDli-gCh5QPuZAq0cNW3pf_2n4zpvTYtbmj12cVcxGIMZby7TMWES"
			"RjQ9_o3jvhVNcCGcE0KAQXejhA1ocJhNEvQNqMFGlBb6_0RxxKjDZ-Oa329e"
			"GDidOvvp0h5hoES4a8IuGKS7NOcpp-aFwp0qVMDLI-Xnm-Pg";

	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;
	ck_assert_jwt_parses(r->pool, s, jwt, NULL, err);

	const char *access_token = "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y";
	ck_assert_int_eq(oidc_proto_idtoken_validate_access_token(r, jwt, "id_token token", access_token), TRUE);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_proto_validate_code) {
	request_rec *r = oidc_test_request_get();

	// from http://openid.net/specs/openid-connect-core-1_0.html#code-id_tokenExample
	// A.4 Example using response_type=code id_token
	const char *s = "eyJraWQiOiIxZTlnZGs3IiwiYWxnIjoiUlMyNTYifQ.ewogIml"
			"zcyI6ICJodHRwOi8vc2VydmVyLmV4YW1wbGUuY29tIiwKICJzdWIiOiAiMjQ"
			"4Mjg5NzYxMDAxIiwKICJhdWQiOiAiczZCaGRSa3F0MyIsCiAibm9uY2UiOiA"
			"ibi0wUzZfV3pBMk1qIiwKICJleHAiOiAxMzExMjgxOTcwLAogImlhdCI6IDE"
			"zMTEyODA5NzAsCiAiY19oYXNoIjogIkxEa3RLZG9RYWszUGswY25YeENsdEE"
			"iCn0.XW6uhdrkBgcGx6zVIrCiROpWURs-4goO1sKA4m9jhJIImiGg5muPUcN"
			"egx6sSv43c5DSn37sxCRrDZZm4ZPBKKgtYASMcE20SDgvYJdJS0cyuFw7Ijp"
			"_7WnIjcrl6B5cmoM6ylCvsLMwkoQAxVublMwH10oAxjzD6NEFsu9nipkszWh"
			"sPePf_rM4eMpkmCbTzume-fzZIi5VjdWGGEmzTg32h3jiex-r5WTHbj-u5HL"
			"7u_KP3rmbdYNzlzd1xWRYTUs4E8nOTgzAUwvwXkIQhOh5TPcSMBYy6X3E7-_"
			"gr9Ue6n4ND7hTFhtjYs3cjNKIA08qm5cpVYFMFMG6PkhzLQ";

	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;
	ck_assert_jwt_parses(r->pool, s, jwt, NULL, err);

	const char *code = "Qcb0Orv1zh30vL1MPRsbm-diHiMwcLyZvn1arpZv-Jxf_11jnpEX3Tgfvk";
	ck_assert_int_eq(oidc_proto_idtoken_validate_code(r, jwt, "code id_token", code), TRUE);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_proto_validate_nonce) {
	request_rec *r = oidc_test_request_get();

	oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	const char *nonce = "avSk7S69G4kEE8Km4bPiOjrfChHt6nO4Z397Lp_bQnc,";

	/*
	 * {
	 *   "typ": "JWT",
	 *   "alg": "RS256",
	 *   "x5t": "Z1NCjojeiHAib-Gm8vFE6ya6lPM"
	 * }
	 * {
	 *   "nonce": "avSk7S69G4kEE8Km4bPiOjrfChHt6nO4Z397Lp_bQnc,",
	 *   "iat": 1411580876,
	 *   "at_hash": "yTqsoONZbuWbN6TbgevuDQ",
	 *   "sub": "6343a29c-5399-44a7-9b35-4990f4377c96",
	 *   "amr": "password",
	 *   "auth_time": 1411577267,
	 *   "idp": "idsrv",
	 *   "name": "ksonaty",
	 *   "iss": "https://agsync.com",
	 *   "aud": "agsync_implicit",
	 *   "exp": 1411584475,
	 *   "nbf": 1411580875
	 * }
	 */
	char *s_jwt = apr_pstrdup(
	    r->pool,
	    "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6IloxTkNqb2plaUhBaWItR204dkZFNnlhNmxQTSJ9."
	    "eyJub25jZSI6ImF2U2s3UzY5RzRrRUU4S200YlBpT2pyZkNoSHQ2bk80WjM5N0xwX2JRbmMsIiwiaWF0IjoxNDExNTgwODc2LCJhdF9oYX"
	    "NoIjoieVRxc29PTlpidVdiTjZUYmdldnVEUSIsInN1YiI6IjYzNDNhMjljLTUzOTktNDRhNy05YjM1LTQ5OTBmNDM3N2M5NiIsImFtciI6"
	    "InBhc3N3b3JkIiwiYXV0aF90aW1lIjoxNDExNTc3MjY3LCJpZHAiOiJpZHNydiIsIm5hbWUiOiJrc29uYXR5IiwiaXNzIjoiaHR0cHM6Ly"
	    "9hZ3N5bmMuY29tIiwiYXVkIjoiYWdzeW5jX2ltcGxpY2l0IiwiZXhwIjoxNDExNTg0NDc1LCJuYmYiOjE0MTE1ODA4NzV9.lEG-"
	    "DgHHa0JuOEuOTBvCqyexjRVcKXBnJJm289o2HyTgclpH80DsOMED9RlXCFfuDY7nw9i2cxUmIMAV42AdTxkMPomK3chytcajvpAZJirlk6"
	    "53bo9GTDXJSKZr5fwyEu--qahsoT5t9qvoWyFdYkvmMHFw1-"
	    "mAHDGgVe23voc9jPuFFIhRRqIn4e8ikzN4VQeEV1UXJD02kYYFn2TRWURgiFyVeTr2r0MTn-auCEsFS_AfR1Bl_"
	    "kmpMfqwrsicf5MTBvfPJeuSMt3t3d3LOGBkg36_z21X-ZRN7wy1KTjagr7iQ_y5csIpmtqs_QM55TTB9dW1HIosJPhiuMEJEA");
	oidc_jwt_t *jwt = NULL;
	oidc_jose_error_t err;
	ck_assert_jwt_parses(r->pool, s_jwt, jwt, NULL, err);

	/* the token is fixed, so a cache that outlives a test run may still hold its nonce: remove it, the second
	 * validation below is the replay */
	oidc_cache_set_nonce(r, nonce, NULL, 0);

	ck_assert_int_eq(oidc_proto_idtoken_validate_nonce(r, oidc_cfg_provider_get(c), nonce, jwt), TRUE);
	ck_assert_int_eq(oidc_proto_idtoken_validate_nonce(r, oidc_cfg_provider_get(c), nonce, jwt), FALSE);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

static int e2e_replay_cache_failure_mode = 0;

static apr_byte_t e2e_replay_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	*value = NULL;
	return (e2e_replay_cache_failure_mode == 1) ? FALSE : TRUE;
}

static apr_byte_t e2e_replay_cache_set(request_rec *r, const char *section, const char *key, const char *value,
				       apr_time_t expiry) {
	return (e2e_replay_cache_failure_mode == 2) ? FALSE : TRUE;
}

static oidc_cache_t e2e_replay_cache = {"replay-failure",     1,   NULL, NULL, e2e_replay_cache_get,
					e2e_replay_cache_set, NULL};

/* nonce replay detection fails OPEN: a cache read or write error is logged but must not break a
 * login whose nonce is otherwise valid (the deliberate availability-over-strictness choice) */
START_TEST(test_proto_validate_nonce_cache_errors_fail_open) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_cache_t *old_impl = (oidc_cache_t *)c->cache.impl;
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);

	oidc_json_object_set_new(jwt->payload.value.json, OIDC_CLAIM_NONCE, oidc_json_string("cache-error-nonce"));
	c->cache.impl = &e2e_replay_cache;

	e2e_replay_cache_failure_mode = 1;
	ck_assert_int_eq(oidc_proto_idtoken_validate_nonce(r, oidc_cfg_provider_get(c), "cache-error-nonce", jwt),
			 TRUE);

	e2e_replay_cache_failure_mode = 2;
	ck_assert_int_eq(oidc_proto_idtoken_validate_nonce(r, oidc_cfg_provider_get(c), "cache-error-nonce", jwt),
			 TRUE);

	c->cache.impl = old_impl;
	e2e_replay_cache_failure_mode = 0;
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* an HS256 signed id_token for "alice" from the given issuer for the given audience, issued and expiring the given
 * number of seconds from now */
static char *proto_sign_idtoken_claims_hs256(request_rec *r, const char *secret, const char *iss, const char *aud,
					     int iat_offset, int exp_offset) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	const apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(iss));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string(aud));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now + iat_offset));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + exp_offset));
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* build an unsigned (alg=none) id_token for the fixture provider; there is no signing step,
 * oidc_jose_jwt_serialize emits the "<hdr>.<payload>." compact form for alg "none" itself */
static char *proto_unsigned_idtoken(request_rec *r, const char *sub, const char *nonce) {
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(pool, "none");
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("https://idp.example.com"));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string("client_id"));
	if (sub != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string(sub));
	if (nonce != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "nonce", oidc_json_string(nonce));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + 600));

	char *cser = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* an id_token that is encrypted with a key derived from the client secret is decrypted with a key of the size
 * that its "alg" asks for, also when debug logging is off: the "alg" was only read from the header as an argument
 * of a debug log call, which is not evaluated then, so that A128KW and A192KW only worked with LogLevel debug */
START_TEST(test_proto_idtoken_parse_symmetric_encryption_without_debug_logging) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "idtoken-a128kw-secret-long-enough-1";
	static const char *const algs[] = {"A128KW", "A192KW", "A256KW"};
	const int level = r->server->log.level;

	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
		oidc_jose_error_t err;
		oidc_jwk_t *jwk = NULL;
		oidc_jwt_t *jwt = NULL;
		char *cser = NULL;
		const char *id_token = proto_unsigned_idtoken(r, "alice", NULL);

		/* encrypted the way an OP does it: with the leftmost bits of the SHA-256 hash of the client secret */
		ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, oidc_jose_alg2keysize(algs[i]),
								OIDC_JOSE_ALG_SHA256, TRUE, &jwk),
				 TRUE);
		oidc_jwt_t *jwe = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
		jwe->header.alg = apr_pstrdup(r->pool, algs[i]);
		jwe->header.enc = apr_pstrdup(r->pool, "A256GCM");
		ck_assert_int_eq(
		    oidc_jose_jwe_encrypt(r->pool, jwe, jwk, id_token, (int)_oidc_strlen(id_token), &cser, &err), TRUE);
		oidc_jose_jwk_destroy(jwk);
		oidc_jose_jwt_destroy(jwe);

		r->server->log.level = APLOG_INFO;
		apr_byte_t rc = oidc_proto_idtoken_parse(r, c, provider, cser, NULL, &jwt, TRUE);
		r->server->log.level = level;

		ck_assert_msg(rc == TRUE, "%s encrypted id_token was not accepted without debug logging", algs[i]);
		ck_assert_str_eq(jwt->payload.sub, "alice");
		oidc_jose_jwt_destroy(jwt);
	}
}
END_TEST

START_TEST(test_proto_idtoken_parse_alg_none) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_jwt_t *jwt = NULL;
	char *s = NULL;

	oidc_cfg_provider_client_secret_set(r->pool, provider, "idtoken-none-secret-long-enough-1");

	/* an unsigned id_token received over the back-channel ('code' flow) is accepted when no signing
	 * algorithm has been pinned: OpenID Connect Core 1.0 section 3.1.3.7 item 6 lets the TLS server
	 * validation stand in for the signature check */
	s = proto_unsigned_idtoken(r, "alice", NULL);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, NULL, &jwt, TRUE), TRUE);
	ck_assert_ptr_nonnull(jwt);
	ck_assert_str_eq(jwt->payload.sub, "alice");
	oidc_jose_jwt_destroy(jwt);
	jwt = NULL;

	/* ... and equally when the operator (or the OP's client registration) has pinned "none", which
	 * states that this OP issues unsigned id_tokens rather than demanding a signature */
	ck_assert_ptr_null(oidc_cfg_provider_id_token_signed_response_alg_set(r->pool, provider, "none"));
	s = proto_unsigned_idtoken(r, "alice", NULL);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, NULL, &jwt, TRUE), TRUE);
	ck_assert_ptr_nonnull(jwt);
	ck_assert_str_eq(jwt->payload.sub, "alice");
	oidc_jose_jwt_destroy(jwt);
	jwt = NULL;

	/* a pinned algorithm other than "none" overrides the exception: the unsigned token is rejected */
	ck_assert_ptr_null(oidc_cfg_provider_id_token_signed_response_alg_set(r->pool, provider, "RS256"));
	s = proto_unsigned_idtoken(r, "alice", NULL);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, NULL, &jwt, TRUE), FALSE);
	ck_assert_ptr_null(jwt);

	/* the exception is back-channel only: an unsigned id_token delivered through the front channel
	 * (implicit/hybrid) is rejected even with "none" pinned */
	ck_assert_ptr_null(oidc_cfg_provider_id_token_signed_response_alg_set(r->pool, provider, "none"));
	s = proto_unsigned_idtoken(r, "alice", NULL);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, NULL, &jwt, FALSE), FALSE);
	ck_assert_ptr_null(jwt);
}
END_TEST

START_TEST(test_proto_idtoken_parse_error_paths) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_jwt_t *jwt = NULL;
	const char *secret = "idtoken-parse-secret-long-enough-1";

	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* garbage compact serialization fails the JWT parse */
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, "aaa.bbb.ccc", NULL, &jwt, TRUE), FALSE);
	ck_assert_ptr_null(jwt);

	/* a token signed with a different secret fails signature validation */
	char *s = proto_sign_idtoken_hs256(r, "alice", NULL, "not-the-configured-secret-xxxxxx");
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, NULL, &jwt, TRUE), FALSE);
	ck_assert_ptr_null(jwt);

	/* correctly signed but missing the required-by-spec "sub" claim */
	s = proto_sign_idtoken_hs256(r, NULL, NULL, secret);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, NULL, &jwt, TRUE), FALSE);
	ck_assert_ptr_null(jwt);

	/* the nonce in the token does not match the one from the browser state */
	s = proto_sign_idtoken_hs256(r, "alice", "other-nonce", secret);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, "expected-nonce", &jwt, TRUE), FALSE);
	ck_assert_ptr_null(jwt);

	/* no nonce claim at all while one is expected */
	s = proto_sign_idtoken_hs256(r, "alice", NULL, secret);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, "expected-nonce-2", &jwt, TRUE), FALSE);
	ck_assert_ptr_null(jwt);

	/* a fully valid token parses and validates */
	s = proto_sign_idtoken_hs256(r, "alice", "good-nonce", secret);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, "good-nonce", &jwt, TRUE), TRUE);
	ck_assert_ptr_nonnull(jwt);
	ck_assert_str_eq(jwt->payload.sub, "alice");
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* what an id_token says about itself is checked when it is parsed: who issued it, unless OIDCValidateIssuer is
 * Off, for whom, when, within OIDCIDTokenIatSlack (600 seconds by default), and until when it is valid */
START_TEST(test_proto_idtoken_parse_claims) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "idtoken-claims-secret-long-enough-1";
	const char *iss = "https://idp.example.com";
	oidc_jwt_t *jwt = NULL;
	static const struct {
		const char *iss;
		const char *aud;
		int iat;
		int exp;
		apr_byte_t valid;
		const char *what;
	} cases[] = {
	    {NULL, "client_id", 0, 600, TRUE, "valid"},
	    {NULL, "client_id", -300, 600, TRUE, "issued within the slack"},
	    {NULL, "client_id", -900, 600, FALSE, "issued before the slack"},
	    {NULL, "client_id", 900, 1200, FALSE, "issued after the slack"},
	    {NULL, "client_id", -300, -60, FALSE, "expired"},
	    {"https://other.example.com", "client_id", 0, 600, FALSE, "from another issuer"},
	    {NULL, "other_client_id", 0, 600, FALSE, "for another audience"},
	};

	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		const char *s = proto_sign_idtoken_claims_hs256(r, secret, cases[i].iss ? cases[i].iss : iss,
								cases[i].aud, cases[i].iat, cases[i].exp);
		ck_assert_msg(oidc_proto_idtoken_parse(r, c, provider, s, NULL, &jwt, TRUE) == cases[i].valid,
			      "an id_token %s", cases[i].what);
		oidc_jose_jwt_destroy(jwt);
		jwt = NULL;
	}

	/* the issuer is not checked with OIDCValidateIssuer Off */
	ck_assert_ptr_null(oidc_cfg_provider_validate_issuer_set(r->pool, provider, 0));
	const char *s = proto_sign_idtoken_claims_hs256(r, secret, "https://other.example.com", "client_id", 0, 600);
	ck_assert_int_eq(oidc_proto_idtoken_parse(r, c, provider, s, NULL, &jwt, TRUE), TRUE);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_proto_validate_hash_error_paths) {
	request_rec *r = oidc_test_request_get();
	oidc_jwt_t *jwt = NULL;

	/* an at_hash that does not match the access token hash must fail; "YWJjZA" decodes
	 * to 4 bytes which cannot equal the SHA-256 half-length of 16 */
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "RS256");
	oidc_json_object_set_new(jwt->payload.value.json, "at_hash", oidc_json_string("YWJjZA"));
	ck_assert_int_eq(oidc_proto_idtoken_validate_access_token(r, jwt, "id_token token", "an-access-token"), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* the left half of the SHA-256 hash of the access token passes; a value of that length that differs does
	 * not, nor does the whole hash, which starts with the right half */
	static const struct {
		const char *at_hash;
		apr_byte_t valid;
	} values[] = {{"YiHPD2T9DaX5B837XJXtow", TRUE},
		      {"AAAAAAAAAAAAAAAAAAAAAA", FALSE},
		      {"YiHPD2T9DaX5B837XJXtoA", FALSE},
		      {"YiHPD2T9DaX5B837XJXto32BKkT6ZcpVAT6si9f5KiY", FALSE}};
	for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
		jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
		jwt->header.alg = apr_pstrdup(r->pool, "RS256");
		oidc_json_object_set_new(jwt->payload.value.json, "at_hash", oidc_json_string(values[i].at_hash));
		ck_assert_msg(oidc_proto_idtoken_validate_access_token(r, jwt, "id_token token", "an-access-token") ==
				  values[i].valid,
			      "at_hash \"%s\"", values[i].at_hash);
		oidc_jose_jwt_destroy(jwt);
	}

	/* an at_hash that is not valid base64url must fail */
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "RS256");
	oidc_json_object_set_new(jwt->payload.value.json, "at_hash", oidc_json_string("!!!"));
	ck_assert_int_eq(oidc_proto_idtoken_validate_access_token(r, jwt, "id_token token", "an-access-token"), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* a hash-string failure surfaces when the JWT algorithm is unknown */
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "XX999");
	oidc_json_object_set_new(jwt->payload.value.json, "at_hash", oidc_json_string("YWJjZA"));
	ck_assert_int_eq(oidc_proto_idtoken_validate_access_token(r, jwt, "id_token token", "an-access-token"), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* a missing at_hash fails for flows that require it but passes for the code flow */
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "RS256");
	ck_assert_int_eq(oidc_proto_idtoken_validate_access_token(r, jwt, "id_token token", "an-access-token"), FALSE);
	ck_assert_int_eq(oidc_proto_idtoken_validate_access_token(r, jwt, "code", "an-access-token"), TRUE);

	/* a missing c_hash fails for flows that require it */
	ck_assert_int_eq(oidc_proto_idtoken_validate_code(r, jwt, "code id_token", "a-code"), FALSE);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/*
 * Helper for building a synthetic id_token payload with a given JSON body.
 * Returns a stack-init oidc_jwt_payload_t whose .value.json points to `claims`.
 * Caller owns `claims` (typically `oidc_json_decref` after the test).
 */
static oidc_jwt_payload_t make_payload(oidc_json_t *claims) {
	oidc_jwt_payload_t p = {0};
	p.value.json = claims;
	return p;
}

START_TEST(test_proto_idtoken_validate_aud_string_match) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_json_t *claims = json_pack("{s:s}", "aud", "client_id");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), TRUE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_string_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_json_t *claims = json_pack("{s:s}", "aud", "different_client");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), FALSE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_array_with_client_id) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	/* azp is present here so the multi-aud SHOULD warning doesn't fire as a hard error */
	oidc_json_t *claims = json_pack("{s:[s,s],s:s}", "aud", "other-rp", "client_id", "azp", "client_id");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), TRUE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_array_without_client_id) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_json_t *claims = json_pack("{s:[s,s]}", "aud", "other-rp", "yet-another");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), FALSE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_missing) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), FALSE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_wrong_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_json_t *claims = json_pack("{s:i}", "aud", 42);
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), FALSE);
	oidc_json_decref(claims);
}
END_TEST

/* configure an explicit OIDCProviderIDTokenAudValues list on the provider; the
 * special "@" value must resolve to the configured client_id */
static void set_provider_aud_values(request_rec *r, oidc_provider_t *provider, const char *v1, const char *v2) {
	apr_array_header_t *list = NULL;
	ck_assert_ptr_null(oidc_cfg_string_list_add(r->pool, &list, v1));
	if (v2 != NULL)
		ck_assert_ptr_null(oidc_cfg_string_list_add(r->pool, &list, v2));
	oidc_cfg_provider_id_token_aud_values_set_str_list(provider, list);
}

START_TEST(test_proto_idtoken_validate_aud_values_string_special_at) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	set_provider_aud_values(r, oidc_cfg_provider_get(c), "@", "https://api.example.com");
	/* a single-valued aud matching the client_id via the "@" special value */
	oidc_json_t *claims = json_pack("{s:s}", "aud", "client_id");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), TRUE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_values_string_no_match) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	set_provider_aud_values(r, oidc_cfg_provider_get(c), "@", "https://api.example.com");
	oidc_json_t *claims = json_pack("{s:s}", "aud", "https://untrusted.example.com");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), FALSE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_values_array_exhaustive_match) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	set_provider_aud_values(r, oidc_cfg_provider_get(c), "@", "https://api.example.com");
	/* every configured value present in the aud array and no extra values */
	oidc_json_t *claims =
	    json_pack("{s:[s,s],s:s}", "aud", "client_id", "https://api.example.com", "azp", "client_id");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), TRUE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_values_array_missing_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	set_provider_aud_values(r, oidc_cfg_provider_get(c), "@", "https://api.example.com");
	/* the configured https://api.example.com value is not present in the aud array */
	oidc_json_t *claims = json_pack("{s:[s],s:s}", "aud", "client_id", "azp", "client_id");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), FALSE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_aud_values_array_untrusted_extra) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	set_provider_aud_values(r, oidc_cfg_provider_get(c), "@", NULL);
	/* all configured values are present but the aud array carries an unknown extra value */
	oidc_json_t *claims =
	    json_pack("{s:[s,s],s:s}", "aud", "client_id", "https://evil.example.com", "azp", "client_id");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), FALSE);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_proto_idtoken_validate_azp_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	/* aud is valid (matches client_id), but azp claims a different party */
	oidc_json_t *claims = json_pack("{s:s,s:s}", "aud", "client_id", "azp", "evil-rp");
	oidc_jwt_payload_t p = make_payload(claims);
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, oidc_cfg_provider_get(c), &p), FALSE);
	oidc_json_decref(claims);
}
END_TEST

void oidc_test_proto_idtoken(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "idtoken", 0);
	tcase_add_test(tc, test_proto_validate_access_token);
	tcase_add_test(tc, test_proto_validate_code);
	tcase_add_test(tc, test_proto_validate_nonce);
	tcase_add_test(tc, test_proto_validate_nonce_cache_errors_fail_open);
	tcase_add_test(tc, test_proto_idtoken_parse_error_paths);
	tcase_add_test(tc, test_proto_idtoken_parse_claims);
	tcase_add_test(tc, test_proto_idtoken_parse_symmetric_encryption_without_debug_logging);
	tcase_add_test(tc, test_proto_idtoken_parse_alg_none);
	tcase_add_test(tc, test_proto_validate_hash_error_paths);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_string_match);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_string_mismatch);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_array_with_client_id);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_array_without_client_id);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_missing);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_wrong_type);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_values_string_special_at);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_values_string_no_match);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_values_array_exhaustive_match);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_values_array_missing_configured);
	tcase_add_test(tc, test_proto_idtoken_validate_aud_values_array_untrusted_extra);
	tcase_add_test(tc, test_proto_idtoken_validate_azp_mismatch);
}
