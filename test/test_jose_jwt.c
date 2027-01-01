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

#include "test_jose.h"

/*
 * oidc_jose_jwt_sign/oidc_jose_jwt_parse take a "compress" flag that deflates the payload before signing and
 * inflates it after verification; only the uncompressed form is used in the module itself, so the
 * round trip is exercised here
 */
START_TEST(test_jwt_sign_parse_compressed) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	unsigned char key[32];
	for (int i = 0; i < 32; i++)
		key[i] = (unsigned char)(i + 1);
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, "hskid", key, 32, TRUE, &err);
	ck_assert_ptr_nonnull(sym);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, 1, 1);
	/* a payload with enough repetition that deflating it is not a no-op */
	oidc_json_object_set_new(jwt->payload.value.json, "iss",
				 oidc_json_string("https://idp.example.com/very/long/issuer/identifier"));
	oidc_json_object_set_new(jwt->payload.value.json, "aud",
				 oidc_json_string("https://idp.example.com/very/long/issuer/identifier"));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);

	ck_assert_msg(oidc_jose_jwt_sign(pool, jwt, sym, TRUE, &err) == TRUE, "oidc_jose_jwt_sign(compress) failed: %s",
		      oidc_jose_e2s(pool, err));
	char *s_jwt = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(s_jwt);
	oidc_jose_jwt_destroy(jwt);

	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, sym->kid, APR_HASH_KEY_STRING, sym);

	/* parsing it back without asking for decompression yields an unusable payload; that takes a build with
	 * brotli or zlib: without either of them compression is a plain copy and there is nothing to refuse */
#if defined(USE_LIBBROTLI) || defined(USE_ZLIB)
	oidc_jwt_t *plain = NULL;
	ck_assert_int_eq(oidc_jose_jwt_parse(pool, s_jwt, &plain, keys, FALSE, &err), FALSE);
#endif

	/* ... and with it, the original claims come back */
	oidc_jwt_t *parsed = NULL;
	ck_assert_msg(oidc_jose_jwt_parse(pool, s_jwt, &parsed, keys, TRUE, &err) == TRUE,
		      "oidc_jose_jwt_parse(compress): %s", oidc_jose_e2s(pool, err));
	ck_assert_ptr_nonnull(parsed);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(parsed->payload.value.json, "iss")),
			 "https://idp.example.com/very/long/issuer/identifier");
	oidc_jose_jwt_destroy(parsed);

	oidc_jose_jwk_destroy(sym);
}
END_TEST

START_TEST(test_jwt_hdr_set_json_malformed) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, 1, 0);

	ck_assert_int_eq(oidc_jose_jwt_hdr_set_json(jwt, "x5c", "not-valid-json{{{", &err), FALSE);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_jwt_parse_payload_not_object) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;
	/* {"alg":"none"} . [1,2,3] . (empty sig) -- a structurally valid unsigned JWT (RFC 7519 draft-20
	 * ~6.1 shape) whose payload decodes to a JSON array rather than an object */
	char *s = apr_pstrdup(pool, "eyJhbGciOiJub25lIn0.WzEsMiwzXQ.");

	ck_assert_int_eq(oidc_jose_jwt_parse(pool, s, &jwt, NULL, FALSE, &err), FALSE);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_jwt_verify_kid_not_found) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	unsigned char key[32];
	for (int i = 0; i < 32; i++)
		key[i] = (unsigned char)(i + 1);
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, "real-kid", key, 32, TRUE, &err);
	ck_assert_ptr_nonnull(sym);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, 1, 1);
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("unit-test"));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);
	/* oidc_jose_jwt_verify's kid-lookup branch reads this struct field directly, not a re-parse of the
	 * signature, so it does not matter here whether signing itself also embeds a "kid" header */
	jwt->header.kid = apr_pstrdup(pool, "real-kid");
	ck_assert_msg(oidc_jose_jwt_sign(pool, jwt, sym, FALSE, &err) == TRUE, "oidc_jose_jwt_sign failed");

	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, "some-other-kid", APR_HASH_KEY_STRING, sym);

	ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), FALSE);

	oidc_jose_jwk_destroy(sym);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_jwt_verify_kty_mismatch) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	unsigned char key[32];
	for (int i = 0; i < 32; i++)
		key[i] = (unsigned char)(i + 1);
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, "k1", key, 32, TRUE, &err);
	ck_assert_ptr_nonnull(sym);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, 1, 1);
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("unit-test"));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);
	jwt->header.kid = apr_pstrdup(pool, "k1");
	ck_assert_msg(oidc_jose_jwt_sign(pool, jwt, sym, FALSE, &err) == TRUE, "oidc_jose_jwt_sign failed");

	/* A matching kid with the wrong kty must fail before key use. */
	oidc_jwk_t *wrong_type = apr_pcalloc(pool, sizeof(oidc_jwk_t));
	wrong_type->kty = CJOSE_JWK_KTY_RSA;

	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, "k1", APR_HASH_KEY_STRING, wrong_type);

	ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), FALSE);

	oidc_jose_jwk_destroy(sym);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/*
 * a JWT without a kid is verified with every key of the type that its algorithm takes, until one verifies
 * it: the right key is found wherever it is in the list, e.g. during a key rollover
 */
START_TEST(test_jwt_verify_tries_every_key_of_its_type) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	static const char *const names[] = {"a", "b", "c"};
	oidc_jwk_t *jwks[3];
	unsigned char key[32];
	for (int k = 0; k < 3; k++) {
		for (int i = 0; i < 32; i++)
			key[i] = (unsigned char)(i + 1 + (k * 32));
		jwks[k] = oidc_jose_jwk_create_symmetric_key(pool, names[k], key, 32, TRUE, &err);
		ck_assert_ptr_nonnull(jwks[k]);
	}

	for (int right = 0; right < 3; right++) {
		oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, 1, 1);
		oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("unit-test"));
		jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);
		ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwks[right], FALSE, &err), TRUE);

		apr_hash_t *keys = apr_hash_make(pool);
		for (int k = 0; k < 3; k++)
			apr_hash_set(keys, names[k], APR_HASH_KEY_STRING, jwks[k]);
		ck_assert_msg(oidc_jose_jwt_verify(pool, jwt, keys, &err) == TRUE, "signed with key \"%s\": %s",
			      names[right], oidc_jose_e2s(pool, err));

		/* and not with the other keys alone */
		apr_hash_set(keys, names[right], APR_HASH_KEY_STRING, NULL);
		ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), FALSE);

		oidc_jose_jwt_destroy(jwt);
	}

	for (int k = 0; k < 3; k++)
		oidc_jose_jwk_destroy(jwks[k]);
}
END_TEST

START_TEST(test_jwt_sign_verify_and_encrypt_decrypt) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	unsigned char key[32];
	for (int i = 0; i < 32; i++)
		key[i] = (unsigned char)(i + 1);
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, "hskid", key, 32, TRUE, &err);
	ck_assert_ptr_nonnull(sym);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, 1, 1);
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("unit-test"));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);

	ck_assert_msg(oidc_jose_jwt_sign(pool, jwt, sym, FALSE, &err) == TRUE, "oidc_jose_jwt_sign failed");
	ck_assert_ptr_nonnull(jwt->cjose_jws);

	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, sym->kid, APR_HASH_KEY_STRING, sym);
	ck_assert_msg(oidc_jose_jwt_verify(pool, jwt, keys, &err) == TRUE, "oidc_jose_jwt_verify failed");

	oidc_jose_jwk_destroy(sym);
	oidc_jose_jwt_destroy(jwt);

	oidc_jwt_t *none_jwt = oidc_jose_jwt_new(pool, 1, 1);
	oidc_json_object_set_new(none_jwt->payload.value.json, "hello", oidc_json_string("world"));
	none_jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_NONE);
	char *s = oidc_jose_jwt_serialize(pool, none_jwt, &err);
	ck_assert_ptr_nonnull(s);
	oidc_jose_jwt_destroy(none_jwt);

	char *dot = strchr(s, '.');
	ck_assert_ptr_nonnull(dot);
	int hdr_len = (int)(dot - s);
	char *hdr_b64 = apr_pstrndup(pool, s, hdr_len);
	unsigned char *decoded = NULL;
	size_t decoded_len = 0;
	cjose_err cjose_err_local;
	if (cjose_base64url_decode(hdr_b64, _oidc_strlen(hdr_b64), &decoded, &decoded_len, &cjose_err_local) == FALSE) {
		ck_abort_msg("cjose_base64url_decode failed: %s", cjose_err_local.message);
	}
	char *hdr_json = apr_pstrmemdup(pool, (const char *)decoded, decoded_len);
	cjose_get_dealloc()(decoded);
	json_error_t jerr;
	oidc_json_t *hdr_obj = json_loads(hdr_json, 0, &jerr);
	ck_assert_ptr_nonnull(hdr_obj);
	oidc_json_t *alg = oidc_json_object_get(hdr_obj, "alg");
	ck_assert_ptr_nonnull(alg);
	ck_assert_msg(oidc_json_is_string(alg) && _oidc_strcmp(oidc_json_string_value(alg), "none") == 0,
		      "alg is not 'none'");
	oidc_json_decref(hdr_obj);

	const char *dir = oidc_test_srcdir();
	char *pub_path = apr_psprintf(pool, "%s/public.pem", dir);
	char *priv_path = apr_psprintf(pool, "%s/private.pem", dir);

	oidc_jwk_t *pub = NULL;
	if (oidc_jose_jwk_pem_parse_public_key(pool, NULL, pub_path, &pub, &err) != TRUE) {
		char *e = oidc_jose_e2s(pool, err);
		ck_abort_msg("parse public pem failed: %s", e);
	}
	ck_assert_ptr_nonnull(pub);
	oidc_jwk_t *priv = NULL;
	if (oidc_jose_jwk_pem_parse_private_key(pool, NULL, priv_path, &priv, &err) != TRUE) {
		char *e = oidc_jose_e2s(pool, err);
		ck_abort_msg("parse private pem failed: %s", e);
	}
	ck_assert_ptr_nonnull(priv);

	oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, 1, 0);
	jwe->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_RSA_OAEP);
	jwe->header.enc = apr_pstrdup(pool, CJOSE_HDR_ENC_A128CBC_HS256);
	jwe->header.kid = apr_pstrdup(pool, pub->kid);

	char *serialized = NULL;
	const char *payload = "this is a secret";
	ck_assert_msg(oidc_jose_jwe_encrypt(pool, jwe, pub, payload, (int)_oidc_strlen(payload), &serialized, &err) ==
			  TRUE,
		      "oidc_jose_jwe_encrypt failed");
	ck_assert_ptr_nonnull(serialized);
	oidc_jose_jwk_destroy(pub);
	oidc_jose_jwt_destroy(jwe);

	apr_hash_t *dec_keys = apr_hash_make(pool);
	apr_hash_set(dec_keys, priv->kid, APR_HASH_KEY_STRING, priv);
	char *dec_plain = NULL;
	int dec_plain_len = 0;
	ck_assert_msg(oidc_jose_jwe_decrypt(pool, serialized, dec_keys, &dec_plain, &dec_plain_len, &err, TRUE) == TRUE,
		      "oidc_jose_jwe_decrypt failed");
	ck_assert_msg(dec_plain_len == (int)_oidc_strlen(payload), "decrypted length mismatch");
	ck_assert_msg(memcmp(dec_plain, payload, dec_plain_len) == 0, "decrypted plaintext mismatch");

	oidc_jose_jwk_list_destroy_hash(dec_keys);
}
END_TEST

START_TEST(test_alg2keysize_and_hdr_get_and_jwt_parse) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	ck_assert_msg(oidc_jose_alg2keysize(CJOSE_HDR_ALG_A128KW) == 16, "A128KW keysize wrong");
	ck_assert_msg(oidc_jose_alg2keysize(CJOSE_HDR_ALG_A256KW) == 32, "A256KW keysize wrong");
	ck_assert_msg(oidc_jose_alg2keysize(CJOSE_HDR_ALG_RS256) == 32, "RS256 keysize wrong");

	unsigned char key[32];
	for (int i = 0; i < 32; i++)
		key[i] = (unsigned char)(i + 2);
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, "parsekid", key, 32, TRUE, &err);
	ck_assert_ptr_nonnull(sym);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, 1, 1);
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("subject"));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);
	ck_assert_msg(oidc_jose_jwt_sign(pool, jwt, sym, FALSE, &err) == TRUE, "oidc_jose_jwt_sign failed");
	char *s = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(s);

	oidc_jose_jwt_destroy(jwt);

	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, sym->kid, APR_HASH_KEY_STRING, sym);
	oidc_jwt_t *parsed = NULL;
	ck_assert_jwt_parses(pool, s, parsed, keys, err);
	ck_assert_ptr_nonnull(parsed);

	oidc_jose_jwk_destroy(sym);

	const char *alg = oidc_jose_jwt_hdr_get(parsed, "alg");
	ck_assert_ptr_nonnull(alg);
	ck_assert_msg(_oidc_strcmp(alg, CJOSE_HDR_ALG_HS256) == 0, "parsed alg mismatch");
	oidc_jose_jwt_destroy(parsed);
}
END_TEST

void oidc_test_jose_jwt(TCase *core) {
	tcase_add_test(core, test_jwt_sign_parse_compressed);
	tcase_add_test(core, test_jwt_hdr_set_json_malformed);
	tcase_add_test(core, test_jwt_parse_payload_not_object);
	tcase_add_test(core, test_jwt_verify_kid_not_found);
	tcase_add_test(core, test_jwt_verify_kty_mismatch);
	tcase_add_test(core, test_jwt_sign_verify_and_encrypt_decrypt);
	tcase_add_test(core, test_jwt_verify_tries_every_key_of_its_type);
	tcase_add_test(core, test_alg2keysize_and_hdr_get_and_jwt_parse);
}
