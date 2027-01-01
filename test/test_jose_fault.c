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

#ifdef OIDC_TEST_FAULTS
/*
 * the failures of the libraries under the JOSE layer: OpenSSL, cjose, Jansson and zlib running out of memory, or a
 * provider that does not offer what is asked of it
 */

/* an operation that a test makes the calls of a library function fail in: whether it succeeded, having released
 * what it made; a success has to be a whole one, which the operation asserts itself */
typedef apr_byte_t (*test_jose_fault_op_t)(apr_pool_t *pool, oidc_jose_error_t *err);

/*
 * make the calls of "name" that "op" makes fail one at a time, a call a round, until a round in which there is none
 * left to fail; a round in which one failed fails with an error message, or succeeds when the code can do without
 * what that call gives (the x5t of a certificate, a private part that a public key does not have); that at least one
 * round fails shows that the function is called, and that its failure is not ignored everywhere
 */
/* which call of which function fails in this round, for the messages of the operations */
static const char *test_jose_fault_round = NULL;

static void test_jose_fault_sweep(apr_pool_t *pool, const char *name, test_jose_fault_op_t op) {
	unsigned int failed = 0;
	for (unsigned int skip = 0;; skip++) {
		oidc_jose_error_t err;
		_oidc_memset(&err, 0, sizeof(err));
		test_jose_fault_round = apr_psprintf(pool, "call %u of %s failing", skip + 1, name);
		oidc_test_fault_arm(name, skip, 1);
		apr_byte_t rc = op(pool, &err);
		unsigned int fired = oidc_test_fault_fired(name);
		oidc_test_fault_clear();
		if (fired == 0) {
			ck_assert_msg(rc == TRUE, "%s: failed while none of its %u calls did: %s", name, skip,
				      err.text);
			break;
		}
		if (rc == FALSE) {
			ck_assert_msg(err.text[0] != '\0', "%s: call %u failed it without a message", name, skip + 1);
			failed++;
		}
		ck_assert_msg(skip < 64, "%s: more calls than expected", name);
	}
	ck_assert_msg(failed > 0, "%s: no call of it failed the operation", name);
}

#define TEST_JOSE_FAULT_ISS "https://idp.example.com/very/long/issuer/identifier"

static const char *test_jose_fault_file = NULL;
static oidc_jwk_t *test_jose_fault_key = NULL;
static json_t *test_jose_fault_json = NULL;
static const char *test_jose_fault_jws = NULL;

static apr_byte_t test_jose_fault_op_hash(apr_pool_t *pool, oidc_jose_error_t *err) {
	unsigned char *out = NULL;
	unsigned int out_len = 0;
	if (oidc_jose_hash_bytes(pool, OIDC_JOSE_ALG_SHA256, (const unsigned char *)"abc", 3, &out, &out_len, err) ==
	    FALSE)
		return FALSE;
	ck_assert_uint_eq(out_len, 32);
	return TRUE;
}

static apr_byte_t test_jose_fault_op_hash_b64(apr_pool_t *pool, oidc_jose_error_t *err) {
	char *out = NULL;
	if (oidc_jose_hash_and_base64url_encode(pool, OIDC_JOSE_ALG_SHA256, "abc", 3, &out, err) == FALSE)
		return FALSE;
	ck_assert_str_eq(out, "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
	return TRUE;
}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
START_TEST(test_jose_fault_hash) {
	apr_pool_t *pool = oidc_test_pool_get();
	test_jose_fault_sweep(pool, "EVP_MD_CTX_new", test_jose_fault_op_hash);
	test_jose_fault_sweep(pool, "EVP_DigestInit_ex", test_jose_fault_op_hash);
	test_jose_fault_sweep(pool, "EVP_DigestUpdate", test_jose_fault_op_hash);
	test_jose_fault_sweep(pool, "EVP_DigestFinal", test_jose_fault_op_hash);
	test_jose_fault_sweep(pool, "EVP_DigestInit_ex", test_jose_fault_op_hash_b64);
	test_jose_fault_sweep(pool, "cjose_base64url_encode", test_jose_fault_op_hash_b64);

	/* the variant that logs its error */
	request_rec *r = oidc_test_request_get();
	char *out = NULL;
	oidc_test_fault_arm("EVP_DigestInit_ex", 0, 1);
	ck_assert_int_eq(oidc_jose_hash_string_and_base64url_encode(r, OIDC_JOSE_ALG_SHA256, "abc", &out), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("EVP_DigestInit_ex"), 1);
	oidc_test_fault_clear();
	ck_assert_int_eq(oidc_jose_hash_string_and_base64url_encode(r, OIDC_JOSE_ALG_SHA256, "abc", &out), TRUE);
}
END_TEST
#endif

#ifdef USE_ZLIB
#define TEST_JOSE_FAULT_TEXT "a value that compresses: a value that compresses: a value that compresses"

static apr_byte_t test_jose_fault_op_compress(apr_pool_t *pool, oidc_jose_error_t *err) {
	char *out = NULL;
	int out_len = 0;
	if (oidc_jose_compress(pool, TEST_JOSE_FAULT_TEXT, (int)_oidc_strlen(TEST_JOSE_FAULT_TEXT), &out, &out_len,
			       err) == FALSE)
		return FALSE;
	ck_assert_int_lt(out_len, (int)_oidc_strlen(TEST_JOSE_FAULT_TEXT));
	return TRUE;
}

START_TEST(test_jose_fault_compress) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	test_jose_fault_sweep(pool, "deflateInit2_", test_jose_fault_op_compress);
	test_jose_fault_sweep(pool, "deflate", test_jose_fault_op_compress);

	/* a value that cannot be inflated is taken as one that was not compressed, since what looks like a zlib
	 * header may be a coincidence; but not one for which there is no memory: that would return the compressed
	 * data as the value */
	char *cmp = NULL, *out = NULL;
	int cmp_len = 0, out_len = 0;
	const char *names[] = {"inflateInit_", "inflate"};
	ck_assert_int_eq(oidc_jose_compress(pool, TEST_JOSE_FAULT_TEXT, (int)_oidc_strlen(TEST_JOSE_FAULT_TEXT), &cmp,
					    &cmp_len, &err),
			 TRUE);
	for (int i = 0; i < 2; i++) {
		out = NULL;
		oidc_test_fault_arm(names[i], 0, 1);
		ck_assert_msg(oidc_jose_uncompress(pool, cmp, cmp_len, &out, &out_len, &err) == FALSE,
			      "%s had no memory, yet the value was returned", names[i]);
		ck_assert_uint_eq(oidc_test_fault_fired(names[i]), 1);
		oidc_test_fault_clear();
		ck_assert_ptr_null(out);
	}
	ck_assert_int_eq(oidc_jose_uncompress(pool, cmp, cmp_len, &out, &out_len, &err), TRUE);
	ck_assert_int_eq(out_len, (int)_oidc_strlen(TEST_JOSE_FAULT_TEXT));
	ck_assert_int_eq(memcmp(out, TEST_JOSE_FAULT_TEXT, out_len), 0);
}
END_TEST
#endif

/* a key from a PEM file, as OIDCPublicKeyFiles, OIDCPrivateKeyFiles and their friends read one */
static apr_byte_t test_jose_fault_op_pem(apr_pool_t *pool, oidc_jose_error_t *err, apr_byte_t is_private) {
	oidc_jwk_t *jwk = NULL;
	apr_byte_t rc = is_private ? oidc_jose_jwk_pem_parse_private_key(pool, NULL, test_jose_fault_file, &jwk, err)
				   : oidc_jose_jwk_pem_parse_public_key(pool, NULL, test_jose_fault_file, &jwk, err);
	if (rc == FALSE)
		return FALSE;
	ck_assert_msg(jwk->cjose_jwk != NULL, "no key with %s", test_jose_fault_round);
	ck_assert_msg(jwk->kid != NULL, "no kid with %s", test_jose_fault_round);
	oidc_jose_jwk_destroy(jwk);
	return TRUE;
}

static apr_byte_t test_jose_fault_op_pem_public(apr_pool_t *pool, oidc_jose_error_t *err) {
	return test_jose_fault_op_pem(pool, err, FALSE);
}

static apr_byte_t test_jose_fault_op_pem_private(apr_pool_t *pool, oidc_jose_error_t *err) {
	return test_jose_fault_op_pem(pool, err, TRUE);
}

static void test_jose_fault_pem(apr_pool_t *pool, const char *file, test_jose_fault_op_t op, const char *names[]) {
	test_jose_fault_file = apr_psprintf(pool, "%s/%s", oidc_test_srcdir(), file);
	for (int i = 0; names[i] != NULL; i++)
		test_jose_fault_sweep(pool, names[i], op);
}

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
START_TEST(test_jose_fault_pem_rsa) {
	apr_pool_t *pool = oidc_test_pool_get();
	const char *cert[] = {"BIO_new",
			      "PEM_write_bio_X509",
			      "X509_get_pubkey",
			      "i2d_X509",
			      "EVP_PKEY_get_bn_param",
			      "cjose_jwk_create_RSA_spec",
			      "EVP_DigestInit_ex",
			      "cjose_base64url_encode",
			      "cjose_jwk_set_kid",
			      NULL};
	test_jose_fault_pem(pool, "certificate.pem", test_jose_fault_op_pem_public, cert);
	const char *key[] = {"BIO_new", "EVP_PKEY_get_bn_param", "cjose_jwk_create_RSA_spec", "cjose_jwk_set_kid",
			     NULL};
	test_jose_fault_pem(pool, "public.pem", test_jose_fault_op_pem_public, key);
	test_jose_fault_pem(pool, "private.pem", test_jose_fault_op_pem_private, key);
}
END_TEST

#ifdef OIDC_JOSE_EC_SUPPORT
START_TEST(test_jose_fault_pem_ec) {
	apr_pool_t *pool = oidc_test_pool_get();
	const char *names[] = {"EVP_PKEY_get_bn_param", "EVP_PKEY_get_utf8_string_param", "cjose_jwk_create_EC_spec",
			       "cjose_jwk_set_kid", NULL};
	test_jose_fault_pem(pool, "eccert.pem", test_jose_fault_op_pem_public, names);
	test_jose_fault_pem(pool, "ecpriv.key", test_jose_fault_op_pem_private, names);
}
END_TEST
#endif

/* a JWK with a certificate chain in "x5c" and no "n" and "e" of its own, which cjose cannot import */
static apr_byte_t test_jose_fault_op_x5c(apr_pool_t *pool, oidc_jose_error_t *err) {
	oidc_jwk_t *jwk = oidc_jose_jwk_parse(pool, test_jose_fault_json, err);
	if (jwk == NULL)
		return FALSE;
	ck_assert_msg(jwk->cjose_jwk != NULL, "no key with %s", test_jose_fault_round);
	ck_assert_msg(_oidc_strcmp(jwk->kid, "1b94c") == 0, "kid %s with %s", jwk->kid, test_jose_fault_round);
	oidc_jose_jwk_destroy(jwk);
	return TRUE;
}

START_TEST(test_jose_fault_x5c) {
	apr_pool_t *pool = oidc_test_pool_get();
	json_error_t json_err;
	test_jose_fault_json =
	    json_loads(apr_psprintf(pool, "{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"1b94c\",\"x5c\":[\"%s\"]}",
				    _jose_test_x5c_cert),
		       0, &json_err);
	ck_assert_ptr_nonnull(test_jose_fault_json);
	const char *names[] = {"json_dumps", "BIO_new_mem_buf",	      "X509_get_pubkey",	   "BIO_new",
			       "i2d_X509",   "EVP_PKEY_get_bn_param", "cjose_jwk_create_RSA_spec", "cjose_jwk_set_kid",
			       NULL};
	for (int i = 0; names[i] != NULL; i++)
		test_jose_fault_sweep(pool, names[i], test_jose_fault_op_x5c);
	json_decref(test_jose_fault_json);
	test_jose_fault_json = NULL;
}
END_TEST
#endif

/* the JSON of a key, as the JWKS that the module publishes shows it */
static apr_byte_t test_jose_fault_op_jwk_json(apr_pool_t *pool, oidc_jose_error_t *err) {
	char *s_json = NULL;
	if (oidc_jose_jwk_to_json(pool, test_jose_fault_key, &s_json, err) == FALSE)
		return FALSE;
	ck_assert_ptr_nonnull(strstr(s_json, "\"kid\""));
	return TRUE;
}

/* a symmetric key with a kid that is its fingerprint, as one made of a client secret */
static apr_byte_t test_jose_fault_op_symmetric(apr_pool_t *pool, oidc_jose_error_t *err) {
	oidc_jwk_t *jwk =
	    oidc_jose_jwk_create_symmetric_key(pool, NULL, (const unsigned char *)"0123456789abcdef", 16, TRUE, err);
	if (jwk == NULL)
		return FALSE;
	ck_assert_ptr_nonnull(jwk->kid);
	oidc_jose_jwk_destroy(jwk);
	return TRUE;
}

/* a JWE with a direct key, as the module encrypts its cookies and cache values */
static apr_byte_t test_jose_fault_op_jwe(apr_pool_t *pool, oidc_jose_error_t *err) {
	char *serialized = NULL;
	oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, TRUE, FALSE);
	jwe->header.alg = apr_pstrdup(pool, OIDC_JOSE_HDR_ALG_DIR);
	jwe->header.enc = apr_pstrdup(pool, OIDC_JOSE_HDR_ENC_A256GCM);
	apr_byte_t rc = oidc_jose_jwe_encrypt(pool, jwe, test_jose_fault_key, "{}", 2, &serialized, err);
	oidc_jose_jwt_destroy(jwe);
	if (rc == FALSE)
		return FALSE;
	ck_assert_ptr_nonnull(serialized);
	return TRUE;
}

/* a compressed JWS, signed and serialized, and one with "alg" "none" */
static apr_byte_t test_jose_fault_op_jws(apr_pool_t *pool, oidc_jose_error_t *err) {
	apr_byte_t rc = FALSE;
	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(TEST_JOSE_FAULT_ISS));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);
	if ((oidc_jose_jwt_sign(pool, jwt, test_jose_fault_key, TRUE, err) == TRUE) &&
	    (oidc_jose_jwt_serialize(pool, jwt, err) != NULL))
		rc = TRUE;
	oidc_jose_jwt_destroy(jwt);
	if (rc == FALSE)
		return FALSE;

	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(TEST_JOSE_FAULT_ISS));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_NONE);
	const char *s = oidc_jose_jwt_serialize(pool, jwt, err);
	oidc_jose_jwt_destroy(jwt);
	return (s != NULL);
}

/* the parse of the compressed JWS that the operation above signs */
static apr_byte_t test_jose_fault_op_jws_parse(apr_pool_t *pool, oidc_jose_error_t *err) {
	oidc_jwt_t *jwt = NULL;
	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, test_jose_fault_key->kid, APR_HASH_KEY_STRING, test_jose_fault_key);
	if (oidc_jose_jwt_parse(pool, test_jose_fault_jws, &jwt, keys, TRUE, err) == FALSE)
		return FALSE;
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(jwt->payload.value.json, "iss")),
			 TEST_JOSE_FAULT_ISS);
	oidc_jose_jwt_destroy(jwt);
	return TRUE;
}

START_TEST(test_jose_fault_jwt) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	unsigned char key[32];
	for (int i = 0; i < 32; i++)
		key[i] = (unsigned char)(i + 1);
	test_jose_fault_key = oidc_jose_jwk_create_symmetric_key(pool, "hskid", key, 32, TRUE, &err);
	ck_assert_ptr_nonnull(test_jose_fault_key);

	test_jose_fault_sweep(pool, "json_loads", test_jose_fault_op_jwk_json);
	test_jose_fault_sweep(pool, "cjose_jwk_create_oct_spec", test_jose_fault_op_symmetric);
	test_jose_fault_sweep(pool, "cjose_jwk_set_kid", test_jose_fault_op_symmetric);
	test_jose_fault_sweep(pool, "cjose_base64url_encode", test_jose_fault_op_symmetric);
	test_jose_fault_sweep(pool, "cjose_jwe_encrypt", test_jose_fault_op_jwe);
	test_jose_fault_sweep(pool, "cjose_jwe_export", test_jose_fault_op_jwe);
	test_jose_fault_sweep(pool, "cjose_jws_export", test_jose_fault_op_jws);
	test_jose_fault_sweep(pool, "json_dumps", test_jose_fault_op_jws);
#ifdef USE_ZLIB
	test_jose_fault_sweep(pool, "deflateInit2_", test_jose_fault_op_jws);
#endif

	/* a JWS whose payload cannot be had */
	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(TEST_JOSE_FAULT_ISS));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);
	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, test_jose_fault_key, TRUE, &err), TRUE);
	test_jose_fault_jws = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(test_jose_fault_jws);
	oidc_jose_jwt_destroy(jwt);
	test_jose_fault_sweep(pool, "cjose_jws_get_plaintext", test_jose_fault_op_jws_parse);

	oidc_jose_jwk_destroy(test_jose_fault_key);
	test_jose_fault_key = NULL;
}
END_TEST

void oidc_test_jose_fault(Suite *s) {
	TCase *fault = oidc_test_tcase(s, "fault", 0);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	tcase_add_test(fault, test_jose_fault_hash);
	tcase_add_test(fault, test_jose_fault_pem_rsa);
#ifdef OIDC_JOSE_EC_SUPPORT
	tcase_add_test(fault, test_jose_fault_pem_ec);
#endif
	tcase_add_test(fault, test_jose_fault_x5c);
#endif
#ifdef USE_ZLIB
	tcase_add_test(fault, test_jose_fault_compress);
#endif
	tcase_add_test(fault, test_jose_fault_jwt);
}
#endif /* OIDC_TEST_FAULTS */
