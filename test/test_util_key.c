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
 *
 **************************************************************************/

#include "test_util.h"

START_TEST(test_util_key) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = oidc_test_pool_get();
	apr_hash_t *hash = NULL;
	apr_hash_t *hash2 = NULL;
	apr_hash_t *hash3 = NULL;
	oidc_jwk_t *jwk = NULL;
	oidc_jwk_t *jwk2 = NULL;
	oidc_jwk_t *jwk3 = NULL;
	apr_array_header_t *arr = NULL;
	apr_array_header_t *arr2 = NULL;

	// TODO: TRUE really?
	ck_assert_msg(oidc_util_key_symmetric_create(r, NULL, 0, NULL, TRUE, &jwk) == TRUE, "result is not TRUE");
	ck_assert_ptr_null(jwk);

	ck_assert_msg(oidc_util_key_symmetric_create(r, "mysecret", 0, "SHA100", TRUE, &jwk) == FALSE,
		      "result is not FALSE");
	ck_assert_ptr_null(jwk);

	ck_assert_msg(oidc_util_key_symmetric_create(r, "mysecret", 0, "SHA256", FALSE, &jwk) == TRUE,
		      "result is not TRUE");
	ck_assert_ptr_nonnull(jwk);
	ck_assert_ptr_null(jwk->kid);
	oidc_jose_jwk_destroy(jwk);

	ck_assert_msg(oidc_util_key_symmetric_create(r, "mylongerthansixteensecret", 16, NULL, FALSE, &jwk) == TRUE,
		      "result is not TRUE");
	ck_assert_ptr_nonnull(jwk);
	ck_assert_ptr_null(jwk->kid);
	oidc_jose_jwk_destroy(jwk);

	ck_assert_msg(oidc_util_key_symmetric_create(r, "mysecret", 0, "SHA256", TRUE, &jwk) == TRUE,
		      "result is not TRUE");
	ck_assert_ptr_nonnull(jwk);
	ck_assert_str_eq(jwk->kid, "6x3Xmnf4H99f-Y4R2pdjCZFnF5EUHrms85pklY5NCSc");

	hash = oidc_util_key_symmetric_merge(pool, NULL, NULL);
	ck_assert_ptr_nonnull(hash);
	ck_assert_int_eq(apr_hash_count(hash), 0);

	arr = apr_array_make(pool, 2, sizeof(const oidc_jwk_t *));
	ck_assert_msg(oidc_util_key_symmetric_create(r, "mysecret2", 0, NULL, TRUE, &jwk2) == TRUE,
		      "result is not TRUE");
	ck_assert_ptr_nonnull(jwk2);
	ck_assert_str_eq(jwk2->kid, "dxRmRMF-k0GMCu8QRtFY7aO0GyONucZRyVUf1mTRUd4");
	APR_ARRAY_PUSH(arr, const oidc_jwk_t *) = jwk2;

	hash = oidc_util_key_symmetric_merge(pool, arr, NULL);
	ck_assert_ptr_nonnull(hash);
	ck_assert_int_eq(apr_hash_count(hash), 1);

	hash = oidc_util_key_symmetric_merge(pool, arr, jwk);
	ck_assert_int_eq(apr_hash_count(hash), 2);
	ck_assert_ptr_eq(apr_hash_get(hash, "6x3Xmnf4H99f-Y4R2pdjCZFnF5EUHrms85pklY5NCSc", APR_HASH_KEY_STRING), jwk);
	ck_assert_ptr_eq(apr_hash_get(hash, "dxRmRMF-k0GMCu8QRtFY7aO0GyONucZRyVUf1mTRUd4", APR_HASH_KEY_STRING), jwk2);

	arr2 = apr_array_make(pool, 2, sizeof(const oidc_jwk_t *));
	ck_assert_msg(oidc_util_key_symmetric_create(r, "mysecret3", 0, "SHA256", TRUE, &jwk3) == TRUE,
		      "result is not TRUE");
	ck_assert_ptr_nonnull(jwk3);
	ck_assert_str_eq(jwk3->kid, "z4Fru6dQBC2pdKuIXuGmjyQpPVmZ-Y4ma54MlKMRU3o");
	APR_ARRAY_PUSH(arr2, const oidc_jwk_t *) = jwk3;
	hash2 = oidc_util_key_sets_merge(pool, hash, arr2);
	ck_assert_ptr_nonnull(hash2);
	ck_assert_int_eq(apr_hash_count(hash2), 3);
	ck_assert_ptr_eq(apr_hash_get(hash2, "6x3Xmnf4H99f-Y4R2pdjCZFnF5EUHrms85pklY5NCSc", APR_HASH_KEY_STRING), jwk);
	ck_assert_ptr_eq(apr_hash_get(hash2, "dxRmRMF-k0GMCu8QRtFY7aO0GyONucZRyVUf1mTRUd4", APR_HASH_KEY_STRING), jwk2);
	ck_assert_ptr_eq(apr_hash_get(hash2, "z4Fru6dQBC2pdKuIXuGmjyQpPVmZ-Y4ma54MlKMRU3o", APR_HASH_KEY_STRING), jwk3);

	hash3 = oidc_util_key_sets_hash_merge(pool, NULL, NULL);
	ck_assert_ptr_nonnull(hash3);
	ck_assert_int_eq(apr_hash_count(hash3), 0);

	hash3 = NULL;
	hash3 = oidc_util_key_sets_hash_merge(pool, hash, NULL);
	ck_assert_ptr_nonnull(hash3);
	ck_assert_ptr_eq(hash3, hash);
	ck_assert_int_eq(apr_hash_count(hash3), 2);

	hash3 = NULL;
	hash3 = oidc_util_key_sets_hash_merge(pool, hash, hash2);
	ck_assert_ptr_nonnull(hash3);
	ck_assert_int_eq(apr_hash_count(hash3), 3);

	ck_assert_ptr_eq(oidc_util_key_list_first(arr2, -1, NULL), jwk3);
	ck_assert_ptr_eq(oidc_util_key_list_first(arr2, OIDC_JOSE_JWK_KTY_OCT, "sig"), jwk3);
	ck_assert_ptr_null(oidc_util_key_list_first(arr2, OIDC_JOSE_JWK_KTY_RSA, "enc"));

	oidc_jose_jwk_list_destroy_hash(hash3);
}
END_TEST

START_TEST(test_util_key_sets_hash_merge_precedence) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = oidc_test_pool_get();
	apr_hash_t *k1 = apr_hash_make(pool);
	apr_hash_t *k2 = apr_hash_make(pool);
	apr_hash_t *merged = NULL;
	oidc_jwk_t *jwk1 = NULL;
	oidc_jwk_t *jwk2 = NULL;

	ck_assert(oidc_util_key_symmetric_create(r, "secret-one", 0, "SHA256", TRUE, &jwk1) == TRUE);
	ck_assert(oidc_util_key_symmetric_create(r, "secret-two", 0, "SHA256", TRUE, &jwk2) == TRUE);
	ck_assert_ptr_nonnull(jwk1);
	ck_assert_ptr_nonnull(jwk2);

	/* register both keys under the *same* kid to force a collision between the two sets */
	apr_hash_set(k1, "shared-kid", APR_HASH_KEY_STRING, jwk1);
	apr_hash_set(k2, "shared-kid", APR_HASH_KEY_STRING, jwk2);

	/*
	 * on a "kid" collision the first argument wins; this is the precedence oidc_proto_jwt_verify relies on
	 * to let dynamically obtained JWKS keys (passed first) override statically configured keys with the
	 * same kid
	 */
	merged = oidc_util_key_sets_hash_merge(pool, k1, k2);
	ck_assert_int_eq(apr_hash_count(merged), 1);
	ck_assert_ptr_eq(apr_hash_get(merged, "shared-kid", APR_HASH_KEY_STRING), jwk1);

	merged = oidc_util_key_sets_hash_merge(pool, k2, k1);
	ck_assert_int_eq(apr_hash_count(merged), 1);
	ck_assert_ptr_eq(apr_hash_get(merged, "shared-kid", APR_HASH_KEY_STRING), jwk2);

	oidc_jose_jwk_destroy(jwk1);
	oidc_jose_jwk_destroy(jwk2);
}
END_TEST

/*
 * the key that is derived from a passphrase must not change: the sessions, state cookies and cache entries of a
 * running deployment are encrypted with it; the expected values come from another implementation of
 * PBKDF2-HMAC-SHA256 (hashlib.pbkdf2_hmac in Python), with the salt and the iteration count of util/key.c
 */
START_TEST(test_util_key_derive_passphrase_known_answer) {
	static const struct {
		const char *passphrase;
		const char *key;
	} kat[] = {
	    {"12345678901234567890123456789012", "02f9ba532fa2188aea61b33b00c889bdd1aa90b999621ef8253880ecc3a9d7ba"},
	    {"a passphrase of some length", "f281b851e02360bb766099a9a55ddf2c9747caa0c9847f639de1ce5ec8319ac6"},
	    /* shorter than what a FIPS provider may take: derived only when OpenSSL does not operate in FIPS mode */
	    {"short", "f5903b0ee7d762f7386b34844cccf2842835e4f0e015891a531dacd5d97edae2"},
	};
	unsigned char key[OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN];
	char hex[(2 * OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN) + 1];

	for (size_t i = 0; i < sizeof(kat) / sizeof(kat[0]); i++) {
		if (oidc_util_key_fips_check_passphrase(oidc_test_pool_get(), kat[i].passphrase) != NULL)
			continue;
		memset(key, 0, sizeof(key));
		ck_assert_int_eq(oidc_util_key_derive_passphrase_key(kat[i].passphrase, key, sizeof(key)), TRUE);
		for (size_t j = 0; j < sizeof(key); j++)
			snprintf(hex + (2 * j), 3, "%02x", key[j]);
		ck_assert_str_eq(hex, kat[i].key);
	}

	ck_assert_int_eq(oidc_util_key_derive_passphrase_key(NULL, key, sizeof(key)), FALSE);
	ck_assert_int_eq(oidc_util_key_derive_passphrase_key("", key, sizeof(key)), FALSE);
}
END_TEST

/* the FIPS mode of OpenSSL is followed, and in that mode only a passphrase is too short at fewer than 8 characters */
START_TEST(test_util_key_fips) {
	apr_pool_t *pool = oidc_test_pool_get();
	const apr_byte_t was = oidc_util_key_fips_enabled();

	if (was == FALSE)
		ck_assert_ptr_null(oidc_util_key_fips_check_passphrase(pool, "short"));

	const int prev = oidc_test_fips_set(1);
	if (prev < 0)
		return;

	ck_assert_int_eq(oidc_util_key_fips_enabled(), TRUE);

	const char *reason = oidc_util_key_fips_check_passphrase(pool, "1234567");
	ck_assert_ptr_nonnull(reason);
	ck_assert_str_eq(reason, "a passphrase of 7 characters is shorter than the 8 characters that deriving a key "
				 "takes when OpenSSL operates in FIPS mode");
	ck_assert_ptr_null(oidc_util_key_fips_check_passphrase(pool, "12345678"));
	/* one that is not set is not too short */
	ck_assert_ptr_null(oidc_util_key_fips_check_passphrase(pool, NULL));
	ck_assert_ptr_null(oidc_util_key_fips_check_passphrase(pool, ""));

	oidc_test_fips_set(prev);
	ck_assert_int_eq(oidc_util_key_fips_enabled(), was);
}
END_TEST

void oidc_test_util_key_derivation(TCase *c) {
	tcase_add_test(c, test_util_key_derive_passphrase_known_answer);
	tcase_add_test(c, test_util_key_fips);
}

void oidc_test_util_key(Suite *s) {
	TCase *c = oidc_test_tcase(s, "key", 0);
	tcase_add_test(c, test_util_key);
	tcase_add_test(c, test_util_key_sets_hash_merge_precedence);
}
