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

#include "test_cfg.h"

/* Direct coverage for shared cfg/parse.c helpers not reached through command setters. */

START_TEST(test_cfg_parse_is_valid_url) {
	apr_pool_t *pool = oidc_test_pool_get();

	/* https-only valid URL */
	ck_assert_ptr_null(oidc_cfg_parse_is_valid_url(pool, "https://idp.example.com/path", "https"));
	/* wrong scheme rejected */
	ck_assert_ptr_nonnull(oidc_cfg_parse_is_valid_url(pool, "http://idp.example.com/", "https"));
	/* unparseable / missing scheme */
	ck_assert_ptr_nonnull(oidc_cfg_parse_is_valid_url(pool, NULL, "https"));
	ck_assert_ptr_nonnull(oidc_cfg_parse_is_valid_url(pool, "no-scheme.example.com", "https"));
}
END_TEST

START_TEST(test_cfg_parse_action_on_error_refresh_as) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_on_error_action_t action = OIDC_ON_ERROR_502;

	ck_assert_ptr_null(oidc_cfg_parse_action_on_error_refresh_as(pool, "502_on_error", &action));
	ck_assert_int_eq(action, OIDC_ON_ERROR_502);

	ck_assert_ptr_null(oidc_cfg_parse_action_on_error_refresh_as(pool, "logout_on_error", &action));
	ck_assert_int_eq(action, OIDC_ON_ERROR_LOGOUT);

	ck_assert_ptr_null(oidc_cfg_parse_action_on_error_refresh_as(pool, "authenticate_on_error", &action));
	ck_assert_int_eq(action, OIDC_ON_ERROR_AUTH);

	ck_assert_ptr_nonnull(oidc_cfg_parse_action_on_error_refresh_as(pool, "shrug", &action));
}
END_TEST

START_TEST(test_cfg_parse_public_key_files) {
	apr_pool_t *pool = oidc_test_pool_get();
	apr_array_header_t *keys = NULL;
	const char *dir = oidc_test_srcdir();

	/* successful load of a real X.509/PEM via "<kid>#<filename>" */
	const char *arg = apr_psprintf(pool, "rsa-1#%s/public.pem", dir);
	ck_assert_ptr_null(oidc_cfg_parse_public_key_files(pool, arg, &keys));
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_eq(keys->nelts, 1);

	/* with a use-prefix; the parsed JWK should carry that use value */
	const char *arg2 = apr_psprintf(pool, "sig:rsa-2#%s/public.pem", dir);
	ck_assert_ptr_null(oidc_cfg_parse_public_key_files(pool, arg2, &keys));
	ck_assert_int_eq(keys->nelts, 2);

	/* file does not exist */
	ck_assert_ptr_nonnull(oidc_cfg_parse_public_key_files(pool, "rsa-x#/nonexistent.pem", &keys));

	oidc_jose_jwk_list_destroy(keys);
}
END_TEST

START_TEST(test_cfg_parse_key_files_alg) {
	apr_pool_t *pool = oidc_test_pool_get();
	const char *dir = oidc_test_srcdir();
	oidc_jose_error_t err;
	char *s_json = NULL;

	/* a single "<alg>@" publishes the key with a matching "alg" and keeps its explicit kid */
	apr_array_header_t *keys = NULL;
	const char *arg = apr_psprintf(pool, "enc:RSA-OAEP@rsa-1#%s/public.pem", dir);
	ck_assert_ptr_null(oidc_cfg_parse_public_key_files(pool, arg, &keys));
	ck_assert_int_eq(keys->nelts, 1);
	oidc_jwk_t *jwk = APR_ARRAY_IDX(keys, 0, oidc_jwk_t *);
	ck_assert_str_eq(jwk->use, OIDC_JOSE_JWK_ENC_STR);
	ck_assert_str_eq(jwk->alg, "RSA-OAEP");
	ck_assert_str_eq(jwk->kid, "rsa-1");
	/* the "alg" must be published in the JWK JSON so an OP can select the key */
	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwk, &s_json, &err), TRUE);
	ck_assert_ptr_nonnull(_oidc_strstr(s_json, "\"alg\":\"RSA-OAEP\""));
	oidc_jose_jwk_list_destroy(keys);

	/* a "+"-separated list duplicates the same key once per algorithm under distinct, alg-derived kids */
	keys = NULL;
	arg = apr_psprintf(pool, "enc:RSA-OAEP+RSA-OAEP-256@k#%s/public.pem", dir);
	ck_assert_ptr_null(oidc_cfg_parse_public_key_files(pool, arg, &keys));
	ck_assert_int_eq(keys->nelts, 2);
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->kid, "k-RSA-OAEP");
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->alg, "RSA-OAEP");
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 1, oidc_jwk_t *)->kid, "k-RSA-OAEP-256");
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 1, oidc_jwk_t *)->alg, "RSA-OAEP-256");
	oidc_jose_jwk_list_destroy(keys);

	/* the matching private keys fan out under the SAME kids so a JWE referencing them can be decrypted */
	apr_array_header_t *priv = NULL;
	arg = apr_psprintf(pool, "enc:RSA-OAEP+RSA-OAEP-256@k#%s/private.pem", dir);
	ck_assert_ptr_null(oidc_cfg_parse_private_key_files(pool, arg, &priv));
	ck_assert_int_eq(priv->nelts, 2);
	ck_assert_str_eq(APR_ARRAY_IDX(priv, 0, oidc_jwk_t *)->kid, "k-RSA-OAEP");
	ck_assert_str_eq(APR_ARRAY_IDX(priv, 1, oidc_jwk_t *)->kid, "k-RSA-OAEP-256");
	oidc_jose_jwk_list_destroy(priv);

	/* without an explicit kid the duplicates get the auto-derived base kid, suffixed per algorithm, and
	 * the public and private sides derive the same base kid from the (matching) key material */
	keys = NULL;
	priv = NULL;
	ck_assert_ptr_null(
	    oidc_cfg_parse_public_key_files(pool, apr_psprintf(pool, "enc:RSA-OAEP+RSA1_5@%s/public.pem", dir), &keys));
	ck_assert_ptr_null(oidc_cfg_parse_private_key_files(
	    pool, apr_psprintf(pool, "enc:RSA-OAEP+RSA1_5@%s/private.pem", dir), &priv));
	ck_assert_int_eq(keys->nelts, 2);
	ck_assert_int_eq(priv->nelts, 2);
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->kid, APR_ARRAY_IDX(priv, 0, oidc_jwk_t *)->kid);
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 1, oidc_jwk_t *)->kid, APR_ARRAY_IDX(priv, 1, oidc_jwk_t *)->kid);
	oidc_jose_jwk_list_destroy(keys);
	oidc_jose_jwk_list_destroy(priv);

	/* an algorithm incompatible with the key type is rejected at config time */
	keys = NULL;
	ck_assert_ptr_nonnull(
	    oidc_cfg_parse_public_key_files(pool, apr_psprintf(pool, "enc:ES256@%s/public.pem", dir), &keys));
	oidc_jose_jwk_list_destroy(keys);

	/* a kid that itself contains '@' is data, not an algorithm list: "key" names no algorithm,
	 * so the tuple must parse as it did before the "<alg>@" prefix syntax existed */
	keys = NULL;
	ck_assert_ptr_null(
	    oidc_cfg_parse_public_key_files(pool, apr_psprintf(pool, "key@example.org#%s/public.pem", dir), &keys));
	ck_assert_int_eq(keys->nelts, 1);
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->kid, "key@example.org");
	ck_assert_ptr_null(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->alg);
	oidc_jose_jwk_list_destroy(keys);

	/* a kid whose pre-'@' segment merely resembles an algorithm ("RSbank" passes oidc_jose_alg2kty's
	 * two-character match) must not be swallowed silently either */
	keys = NULL;
	ck_assert_ptr_null(
	    oidc_cfg_parse_public_key_files(pool, apr_psprintf(pool, "RSbank@2024#%s/public.pem", dir), &keys));
	ck_assert_int_eq(keys->nelts, 1);
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->kid, "RSbank@2024");
	ck_assert_ptr_null(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->alg);
	oidc_jose_jwk_list_destroy(keys);

	/* an AES Key Wrap algorithm that does not follow "ECDH-ES" is an algorithm of its own, for a symmetric
	 * key, which a key file does not hold */
	keys = NULL;
	ck_assert_ptr_nonnull(
	    oidc_cfg_parse_public_key_files(pool, apr_psprintf(pool, "enc:RSA-OAEP+A256KW@%s/public.pem", dir), &keys));
	oidc_jose_jwk_list_destroy(keys);
}
END_TEST

/*
 * the "+" in the name of an ECDH-ES algorithm with AES Key Wrap is part of that name and does not separate two
 * algorithms; those algorithms take cjose >= 0.8.0, which test_jose establishes from the version of cjose
 * by itself, so here it suffices to ask the module
 */
START_TEST(test_cfg_parse_key_files_alg_ecdh_es) {
	apr_pool_t *pool = oidc_test_pool_get();
	const char *dir = oidc_test_srcdir();
	oidc_jose_error_t err;
	char *s_json = NULL;
	apr_array_header_t *keys = NULL;
	const char *arg = apr_psprintf(pool, "enc:ECDH-ES+A256KW@ec-1#%s/ecpriv.key", dir);

	if (oidc_jose_alg2kty("ECDH-ES+A256KW") != OIDC_JOSE_JWK_KTY_EC) {
		/* refused when the configuration is read, and for what it is: the key is of the right type */
		const char *rv = oidc_cfg_parse_private_key_files(pool, arg, &keys);
		ck_assert_ptr_nonnull(rv);
		ck_assert_msg(_oidc_strstr(rv, "is not supported (cjose ") != NULL, "%s", rv);
		oidc_jose_jwk_list_destroy(keys);
		return;
	}

	/* a single algorithm: the key is published once, under its own kid */
	ck_assert_ptr_null(oidc_cfg_parse_private_key_files(pool, arg, &keys));
	ck_assert_int_eq(keys->nelts, 1);
	const oidc_jwk_t *jwk = APR_ARRAY_IDX(keys, 0, oidc_jwk_t *);
	ck_assert_str_eq(jwk->use, OIDC_JOSE_JWK_ENC_STR);
	ck_assert_str_eq(jwk->alg, "ECDH-ES+A256KW");
	ck_assert_str_eq(jwk->kid, "ec-1");
	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwk, &s_json, &err), TRUE);
	ck_assert_ptr_nonnull(_oidc_strstr(s_json, "\"alg\":\"ECDH-ES+A256KW\""));
	oidc_jose_jwk_list_destroy(keys);

	/* and so is the public key, which is what the provider gets to see */
	keys = NULL;
	arg = apr_psprintf(pool, "enc:ECDH-ES+A256KW@ec-1#%s/eccert.pem", dir);
	ck_assert_ptr_null(oidc_cfg_parse_public_key_files(pool, arg, &keys));
	ck_assert_int_eq(keys->nelts, 1);
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->kid, "ec-1");
	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, APR_ARRAY_IDX(keys, 0, oidc_jwk_t *), &s_json, &err), TRUE);
	ck_assert_ptr_nonnull(_oidc_strstr(s_json, "\"alg\":\"ECDH-ES+A256KW\""));
	ck_assert_ptr_nonnull(_oidc_strstr(s_json, "\"use\":\"enc\""));
	oidc_jose_jwk_list_destroy(keys);

	/* in a list, next to direct ECDH-ES and to another Key Wrap variant */
	keys = NULL;
	arg = apr_psprintf(pool, "enc:ECDH-ES+ECDH-ES+A128KW+ECDH-ES+A256KW@ec#%s/ecpriv.key", dir);
	ck_assert_ptr_null(oidc_cfg_parse_private_key_files(pool, arg, &keys));
	ck_assert_int_eq(keys->nelts, 3);
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->alg, "ECDH-ES");
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 0, oidc_jwk_t *)->kid, "ec-ECDH-ES");
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 1, oidc_jwk_t *)->alg, "ECDH-ES+A128KW");
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 1, oidc_jwk_t *)->kid, "ec-ECDH-ES+A128KW");
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 2, oidc_jwk_t *)->alg, "ECDH-ES+A256KW");
	ck_assert_str_eq(APR_ARRAY_IDX(keys, 2, oidc_jwk_t *)->kid, "ec-ECDH-ES+A256KW");
	oidc_jose_jwk_list_destroy(keys);

	/* it takes an EC key */
	keys = NULL;
	const char *rv =
	    oidc_cfg_parse_private_key_files(pool, apr_psprintf(pool, "enc:ECDH-ES+A256KW@%s/private.pem", dir), &keys);
	ck_assert_ptr_nonnull(rv);
	ck_assert_msg(_oidc_strstr(rv, "is not compatible with the key type") != NULL, "%s", rv);
	oidc_jose_jwk_list_destroy(keys);
}
END_TEST

START_TEST(test_cfg_parse_remote_user_claim) {
	oidc_remote_user_claim_t claim;
	claim.claim_name = NULL;
	claim.reg_exp = NULL;
	claim.replace = NULL;

	ck_assert_ptr_null(oidc_cfg_parse_remote_user_claim("sub", NULL, NULL, &claim));
	ck_assert_str_eq(claim.claim_name, "sub");
	ck_assert_ptr_null(claim.reg_exp);
	ck_assert_ptr_null(claim.replace);

	ck_assert_ptr_null(oidc_cfg_parse_remote_user_claim("preferred_username", "^([^@]+)@.*$", "\\1", &claim));
	ck_assert_str_eq(claim.claim_name, "preferred_username");
	ck_assert_str_eq(claim.reg_exp, "^([^@]+)@.*$");
	ck_assert_str_eq(claim.replace, "\\1");
}
END_TEST

START_TEST(test_cfg_parse_http_timeout) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_http_timeout_t t;
	t.request_timeout = 1;
	t.connect_timeout = 2;
	t.retries = 3;
	t.retry_interval = 4;

	/* the helper updates only the fields whose arg is non-NULL */
	ck_assert_ptr_null(oidc_cfg_parse_http_timeout(pool, "30", "10", "2:500", &t));
	ck_assert_int_eq(t.request_timeout, 30);
	ck_assert_int_eq(t.connect_timeout, 10);
	ck_assert_int_eq(t.retries, 2);
	ck_assert_int_eq(t.retry_interval, 500);

	/* a missing colon-suffix leaves retry_interval unchanged */
	t.retry_interval = 999;
	ck_assert_ptr_null(oidc_cfg_parse_http_timeout(pool, NULL, NULL, "7", &t));
	ck_assert_int_eq(t.retries, 7);
	ck_assert_int_eq(t.retry_interval, 999);

	/* non-numeric, trailing-junk and overflowing values must be rejected rather than silently
	 * accepted as 0 (an infinite curl timeout) or a wrapped-around value */
	t.request_timeout = 42;
	ck_assert_ptr_nonnull(oidc_cfg_parse_http_timeout(pool, "abc", NULL, NULL, &t));
	ck_assert_ptr_nonnull(oidc_cfg_parse_http_timeout(pool, "30x", NULL, NULL, &t));
	ck_assert_ptr_nonnull(oidc_cfg_parse_http_timeout(pool, "9999999999999", NULL, NULL, &t));
	ck_assert_int_eq(t.request_timeout, 42);

	/* a negative value is refused in every position and leaves the field as it was: -1 marks an unset timeout */
	t.connect_timeout = 2;
	t.retries = 3;
	t.retry_interval = 4;
	ck_assert_ptr_nonnull(oidc_cfg_parse_http_timeout(pool, "-1", "3", "5:100", &t));
	ck_assert_ptr_nonnull(oidc_cfg_parse_http_timeout(pool, NULL, "-1", NULL, &t));
	ck_assert_ptr_nonnull(oidc_cfg_parse_http_timeout(pool, NULL, NULL, "-1", &t));
	ck_assert_ptr_nonnull(oidc_cfg_parse_http_timeout(pool, NULL, NULL, "5:-1", &t));
	ck_assert_int_eq(t.request_timeout, 42);
	ck_assert_int_eq(t.connect_timeout, 2);
	ck_assert_int_eq(t.retries, 3);
	ck_assert_int_eq(t.retry_interval, 4);

	/* 0 is still accepted */
	ck_assert_ptr_null(oidc_cfg_parse_http_timeout(pool, "0", "0", "0:0", &t));
	ck_assert_int_eq(t.request_timeout, 0);
	ck_assert_int_eq(t.connect_timeout, 0);
	ck_assert_int_eq(t.retries, 0);
	ck_assert_int_eq(t.retry_interval, 0);
}
END_TEST

/* oidc_cfg_parse_int rejects trailing junk and overflow that sscanf("%d") accepted */
START_TEST(test_cfg_parse_int) {
	apr_pool_t *pool = oidc_test_pool_get();
	int v = -1;

	ck_assert_ptr_null(oidc_cfg_parse_int(pool, "300", &v));
	ck_assert_int_eq(v, 300);
	ck_assert_ptr_null(oidc_cfg_parse_int(pool, "-5", &v));
	ck_assert_int_eq(v, -5);

	ck_assert_ptr_nonnull(oidc_cfg_parse_int(pool, "", &v));
	ck_assert_ptr_nonnull(oidc_cfg_parse_int(pool, "abc", &v));
	ck_assert_ptr_nonnull(oidc_cfg_parse_int(pool, "300x", &v));
	ck_assert_ptr_nonnull(oidc_cfg_parse_int(pool, "4294967297", &v));

	/* the lenient wrapper shares the same strict core and now falls back to the default (not 0) */
	ck_assert_int_eq(_oidc_str_to_int("300", 7), 300);
	ck_assert_int_eq(_oidc_str_to_int("abc", 7), 7);
	ck_assert_int_eq(_oidc_str_to_int("300x", 7), 7);
	ck_assert_int_eq(_oidc_str_to_int("4294967297", 7), 7);
	ck_assert_int_eq(_oidc_str_to_int(NULL, 7), 7);
}
END_TEST

/* drive oidc_cfg_parse_key_record through every key-value encoding
 * (b64/b64url/hex/plain) including the malformed-input error branches */
START_TEST(test_cfg_parse_key_record_encodings) {
	request_rec *r = oidc_test_request_get();
	char *kid = NULL;
	char *key = NULL;
	int key_len = 0;
	char *use = NULL;

	/* base64: 16 bytes */
	ck_assert_ptr_null(oidc_cfg_parse_key_record(r->pool, "b64#k1#AAECAwQFBgcICQoLDA0ODw==", &kid, &key, &key_len,
						     &use, NULL, OIDC_KEY_RECORD_TRIPLET));
	ck_assert_str_eq(kid, "k1");
	ck_assert_int_eq(key_len, 16);

	/* base64url: 16 bytes, no padding */
	ck_assert_ptr_null(oidc_cfg_parse_key_record(r->pool, "b64url#k2#AAECAwQFBgcICQoLDA0ODw", &kid, &key, &key_len,
						     &use, NULL, OIDC_KEY_RECORD_TRIPLET));
	ck_assert_str_eq(kid, "k2");
	ck_assert_int_eq(key_len, 16);

	/* hex: 16 bytes */
	ck_assert_ptr_null(oidc_cfg_parse_key_record(r->pool, "hex#k3#000102030405060708090a0b0c0d0e0f", &kid, &key,
						     &key_len, &use, NULL, OIDC_KEY_RECORD_TRIPLET));
	ck_assert_int_eq(key_len, 16);
	ck_assert_int_eq((unsigned char)key[15], 0x0f);

	/* plain */
	ck_assert_ptr_null(oidc_cfg_parse_key_record(r->pool, "plain#k4#mysecret", &kid, &key, &key_len, &use, NULL,
						     OIDC_KEY_RECORD_TRIPLET));
	ck_assert_int_eq(key_len, 8);

	/* use prefix */
	ck_assert_ptr_null(oidc_cfg_parse_key_record(r->pool, "sig:plain#k5#mysecret", &kid, &key, &key_len, &use, NULL,
						     OIDC_KEY_RECORD_TRIPLET));
	ck_assert_ptr_nonnull(use);
	ck_assert_str_eq(use, "sig");

	/* error branches: invalid base64url, odd-length hex, non-hex input, unknown encoding */
	ck_assert_ptr_nonnull(oidc_cfg_parse_key_record(r->pool, "b64url#k#!!!!", &kid, &key, &key_len, &use, NULL,
							OIDC_KEY_RECORD_TRIPLET));
	ck_assert_ptr_nonnull(
	    oidc_cfg_parse_key_record(r->pool, "hex#k#abc", &kid, &key, &key_len, &use, NULL, OIDC_KEY_RECORD_TRIPLET));
	ck_assert_ptr_nonnull(oidc_cfg_parse_key_record(r->pool, "hex#k#zzzz", &kid, &key, &key_len, &use, NULL,
							OIDC_KEY_RECORD_TRIPLET));
	ck_assert_ptr_nonnull(oidc_cfg_parse_key_record(r->pool, "bogus#k#value", &kid, &key, &key_len, &use, NULL,
							OIDC_KEY_RECORD_TRIPLET));
}
END_TEST

void oidc_test_cfg_parse(Suite *s) {
	TCase *parse = oidc_test_tcase(s, "parse", 0);
	tcase_add_test(parse, test_cfg_parse_is_valid_url);
	tcase_add_test(parse, test_cfg_parse_action_on_error_refresh_as);
	tcase_add_test(parse, test_cfg_parse_public_key_files);
	tcase_add_test(parse, test_cfg_parse_key_files_alg);
	tcase_add_test(parse, test_cfg_parse_key_files_alg_ecdh_es);
	tcase_add_test(parse, test_cfg_parse_remote_user_claim);
	tcase_add_test(parse, test_cfg_parse_http_timeout);
	tcase_add_test(parse, test_cfg_parse_int);
	tcase_add_test(parse, test_cfg_parse_key_record_encodings);
}
