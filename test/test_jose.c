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

#include "check_util.h"
#include "jose/jose.h"
#include "util.h"

#include <cjose/cjose.h> /* this JOSE-layer test exercises the cjose API directly (no longer pulled in via jose/jose.h) */
#include <jansson.h> /* this test builds JSON fixtures with the backend API directly (no longer pulled in via jose/jose.h) */
#include <openssl/bio.h> /* this test reads PEM fixtures through a BIO (cjose >= 0.8.0 no longer pulls it in) */

#ifdef OIDC_TEST_FAULTS
#include "fault.h"
#endif

/* shared helper: parse a JWK from a JSON string into the supplied outparam */
static void _jose_test_jwk_parse(apr_pool_t *pool, const char *s, oidc_jwk_t **jwk, oidc_jose_error_t *err) {
	json_error_t json_err;
	oidc_json_t *json = json_loads(s, 0, &json_err);
	ck_assert_msg(json != NULL, "JSON parse failed: %s", json_err.text);
	*jwk = oidc_jose_jwk_parse(pool, json, err);
	oidc_jose_error_t err_val = *err;
	ck_assert_msg(*jwk != NULL, "oidc_jose_jwk_parse failed: %s", oidc_jose_e2s(pool, err_val));
	oidc_json_decref(json);
}

// supported

START_TEST(test_jose_jws_supported_algorithms) {
	apr_array_header_t *arr = NULL;
	arr = oidc_jose_jws_supported_algorithms(oidc_test_pool_get());
	ck_assert_msg(arr != NULL, "list of supported signing algorithms is empty");
}
END_TEST

START_TEST(test_jose_jws_algorithm_is_supported) {
	apr_byte_t rv = FALSE;
	rv = oidc_jose_jws_algorithm_is_supported(oidc_test_pool_get(), "RS256");
	ck_assert_msg(rv == TRUE, "algorithm RS256 is not supported");
	rv = oidc_jose_jws_algorithm_is_supported(oidc_test_pool_get(), "NO256");
	ck_assert_msg(rv == FALSE, "algorithm NO256 should not be supported");
#ifdef OIDC_JOSE_EC_SUPPORT
	rv = oidc_jose_jws_algorithm_is_supported(oidc_test_pool_get(), "ES256");
	ck_assert_msg(rv == TRUE, "algorithm ES256 is not supported");
#endif
}
END_TEST

/*
 * deliberately not guarded by OIDC_JOSE_EC_SUPPORT: that macro tests OPENSSL_VERSION_NUMBER, which
 * reads as 0 in a translation unit that sees no OpenSSL header - as happened to this function, then in
 * jose/jws.c and now in jose/jose.c, when built against cjose >= 0.8.0, whose public headers no longer include
 * OpenSSL - and a guard here would then skip the very assertions that catch it
 */
START_TEST(test_jose_alg2kty) {
	ck_assert_int_eq(oidc_jose_alg2kty("RS256"), OIDC_JOSE_JWK_KTY_RSA);
	ck_assert_int_eq(oidc_jose_alg2kty("PS256"), OIDC_JOSE_JWK_KTY_RSA);
	ck_assert_int_eq(oidc_jose_alg2kty("ES256"), OIDC_JOSE_JWK_KTY_EC);
	ck_assert_int_eq(oidc_jose_alg2kty("ES384"), OIDC_JOSE_JWK_KTY_EC);
	ck_assert_int_eq(oidc_jose_alg2kty("ES512"), OIDC_JOSE_JWK_KTY_EC);
	ck_assert_int_eq(oidc_jose_alg2kty("HS256"), OIDC_JOSE_JWK_KTY_OCT);
	ck_assert_int_eq(oidc_jose_alg2kty("dir"), OIDC_JOSE_JWK_KTY_OCT);
	ck_assert_int_eq(oidc_jose_alg2kty("A256KW"), OIDC_JOSE_JWK_KTY_OCT);
	ck_assert_int_eq(oidc_jose_alg2kty("RSA-OAEP"), OIDC_JOSE_JWK_KTY_RSA);
	ck_assert_int_eq(oidc_jose_alg2kty("none"), -1);
}
END_TEST

/* the length of the key that an algorithm takes, for each one that has one */
START_TEST(test_jose_alg2keysize) {
	static const struct {
		const char *alg;
		unsigned int size;
	} sizes[] = {{"A128KW", 16}, {"A192KW", 24}, {"A256KW", 32}, {"RS256", 32}, {"PS256", 32},
		     {"HS256", 32},  {"RS384", 48},  {"PS384", 48},  {"HS384", 48}, {"RS512", 64},
		     {"PS512", 64},  {"HS512", 64},  {"ES256", 0},   {"none", 0},   {"dir", 0}};
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
		ck_assert_msg(oidc_jose_alg2keysize(sizes[i].alg) == sizes[i].size, "%s: %u, expected %u", sizes[i].alg,
			      oidc_jose_alg2keysize(sizes[i].alg), sizes[i].size);
	ck_assert_uint_eq(oidc_jose_alg2keysize(NULL), 0);
}
END_TEST

START_TEST(test_jose_jwe_supported_algorithms) {
	apr_array_header_t *arr = NULL;
	arr = oidc_jose_jwe_supported_algorithms(oidc_test_pool_get());
	ck_assert_msg(arr != NULL, "list of supported encryption algorithms is empty");
}
END_TEST

START_TEST(test_jose_jwe_algorithm_is_supported) {
	apr_byte_t rv = FALSE;
	rv = oidc_jose_jwe_algorithm_is_supported(oidc_test_pool_get(), "A128KW");
	ck_assert_msg(rv == TRUE, "algorithm A128KW is not supported");
}
END_TEST

START_TEST(test_jose_jwe_supported_encryptions) {
	apr_array_header_t *arr = NULL;
	arr = oidc_jose_jwe_supported_encryptions(oidc_test_pool_get());
	ck_assert_msg(arr != NULL, "list of supported encryption ciphers is empty");
}
END_TEST

START_TEST(test_jose_jwe_encryption_is_supported) {
	apr_byte_t rv = FALSE;
	rv = oidc_jose_jwe_encryption_is_supported(oidc_test_pool_get(), "A128CBC-HS256");
	ck_assert_msg(rv == TRUE, "cipher A128CBC-HS256 is not supported");
#if (OIDC_JOSE_GCM_SUPPORT)
	rv = oidc_jose_jwe_encryption_is_supported(oidc_test_pool_get(), "A256GCM");
	ck_assert_msg(rv == TRUE, "cipher A256GCM is not supported");
#endif
}
END_TEST

START_TEST(test_jose_hash_and_base64_and_length) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	char *hash = NULL;
	unsigned int hash_len = 0;

	ck_assert_msg(oidc_jose_hash_string(pool, CJOSE_HDR_ALG_RS256, "hello", &hash, &hash_len, &err) == TRUE,
		      "oidc_jose_hash_string failed");
	ck_assert_msg(hash != NULL, "hash is NULL");
	ck_assert_msg((int)hash_len == oidc_jose_hash_length(CJOSE_HDR_ALG_RS256), "hash length mismatch");

	char *b64 = NULL;
	ck_assert_msg(oidc_jose_hash_and_base64url_encode(pool, OIDC_JOSE_ALG_SHA256, "hello", 5, &b64, &err) == TRUE,
		      "oidc_jose_hash_and_base64url_encode failed");
	ck_assert_msg(b64 != NULL, "base64url output is NULL");
	ck_assert_str_eq(b64, "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ");

	/* each algorithm hashes with the SHA-2 of its own size, and one without a hash does not hash */
	static const struct {
		const char *alg;
		int len;
	} lengths[] = {{"RS256", 32}, {"PS256", 32}, {"HS256", 32}, {"ES256", 32}, {"RS384", 48},
		       {"PS384", 48}, {"HS384", 48}, {"ES384", 48}, {"RS512", 64}, {"PS512", 64},
		       {"HS512", 64}, {"ES512", 64}, {"none", 0},   {"dir", 0}};
	for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
		ck_assert_msg(oidc_jose_hash_length(lengths[i].alg) == lengths[i].len, "%s: %d, expected %d",
			      lengths[i].alg, oidc_jose_hash_length(lengths[i].alg), lengths[i].len);
		hash_len = 0;
		ck_assert_int_eq(oidc_jose_hash_string(pool, lengths[i].alg, "hello", &hash, &hash_len, &err),
				 lengths[i].len > 0 ? TRUE : FALSE);
		ck_assert_int_eq((int)hash_len, lengths[i].len);
	}

	/* a digest that OpenSSL does not know */
	unsigned char *bytes = NULL;
	hash_len = 0;
	ck_assert_int_eq(
	    oidc_jose_hash_bytes(pool, "no-such-digest", (const unsigned char *)"hello", 5, &bytes, &hash_len, &err),
	    FALSE);
}
END_TEST

START_TEST(test_jose_get_string_and_timestamps) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_json_t *j = oidc_json_object();
	oidc_json_object_set_new(j, "k1", oidc_json_string("v1"));
	oidc_json_object_set_new(j, "num", oidc_json_integer(123));
	oidc_json_object_set_new(j, "t1", json_real(4.5));
	char *s = NULL;
	oidc_jose_error_t err;

	ck_assert_msg(oidc_jose_get_string(pool, j, "k1", TRUE, &s, &err) == TRUE,
		      "get string failed for existing key");
	ck_assert_msg(_oidc_strcmp(s, "v1") == 0, "unexpected value");

	char *s2 = NULL;
	ck_assert_msg(oidc_jose_get_string(pool, j, "missing", TRUE, &s2, &err) == FALSE,
		      "get string should have failed for missing mandatory key");

	double ts = 0;
	ck_assert_msg(oidc_jose_get_timestamp(j, "t1", TRUE, &ts, &err) == TRUE,
		      "get timestamp failed for existing key");
	ck_assert_msg(ts == 4.5, "unexpected value");

	double ts2 = 0;
	ck_assert_msg(oidc_jose_get_timestamp(j, "tsmissing", TRUE, &ts2, &err) == FALSE,
		      "get timestamp should have failed for missing mandatory key");

	oidc_json_decref(j);
}
END_TEST

/* Decompression must recognize uncompressed payloads regardless of the local write setting. */
START_TEST(test_jose_uncompress_detects_uncompressed) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	char *out = NULL;
	int out_len = 0;

	/* the session payload as it is written when compression is off: plain JSON, passed through */
	const char *json = "{ \"r\": \"alice\", \"e\": 1234567890 }";
	int json_len = (int)_oidc_strlen(json);
	ck_assert_msg(oidc_jose_uncompress(pool, json, json_len, &out, &out_len, &err) == TRUE,
		      "an uncompressed payload must pass through, not be fed to the decompressor");
	ck_assert_int_eq(out_len, json_len);
	ck_assert_msg(memcmp(out, json, json_len) == 0, "uncompressed payload was altered");

	/* '{' is 0x7b: low nibble 11, so it can never be mistaken for a zlib header (which needs 8) */
	ck_assert_int_ne((unsigned char)json[0] & 0x0f, 8);

	/* and a genuinely compressed one is still recognised and inflated */
	const char *input = "the quick brown fox jumps over the lazy dog";
	int input_len = (int)_oidc_strlen(input);
	char *cmp = NULL;
	int cmp_len = 0;
	ck_assert_msg(oidc_jose_compress(pool, input, input_len, &cmp, &cmp_len, &err) == TRUE, "compress failed");
	out = NULL;
	out_len = 0;
	ck_assert_msg(oidc_jose_uncompress(pool, cmp, cmp_len, &out, &out_len, &err) == TRUE, "uncompress failed");
	ck_assert_int_eq(out_len, input_len);
	ck_assert_msg(memcmp(out, input, input_len) == 0, "round trip differs from the original");
}
END_TEST

/* Raw cache values that resemble a zlib header must pass through unchanged. */
START_TEST(test_jose_uncompress_zlib_lookalike_passes_through) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	/* "80..." as a raw stored value, e.g. a hex session identifier: 0x3830 has a low CMF
	 * nibble of 8 and is a multiple of 31, so it looks like a zlib header */
	const char *value = "80f1e2d3c4b5a697788990a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5";
	int value_len = (int)_oidc_strlen(value);
	char *out = NULL;
	int out_len = 0;

	ck_assert_msg(oidc_jose_uncompress(pool, value, value_len, &out, &out_len, &err) == TRUE,
		      "a raw value with a zlib-lookalike prefix must pass through: %s", oidc_jose_e2s(pool, err));
	ck_assert_int_eq(out_len, value_len);
	ck_assert_msg(memcmp(out, value, value_len) == 0, "the value was altered on the way through");
}
END_TEST

START_TEST(test_jose_compress_uncompress) {
	apr_pool_t *pool = oidc_test_pool_get();
	const char *input = "the quick brown fox jumps over the lazy dog";
	int input_len = (int)_oidc_strlen(input);
	char *out = NULL;
	int out_len = 0;
	oidc_jose_error_t err;
	ck_assert_msg(oidc_jose_compress(pool, input, input_len, &out, &out_len, &err) == TRUE, "compress failed");
	ck_assert_msg(out != NULL, "compress returned NULL output");

	char *un = NULL;
	int un_len = 0;
	ck_assert_msg(oidc_jose_uncompress(pool, out, out_len, &un, &un_len, &err) == TRUE, "uncompress failed");
	ck_assert_msg(un != NULL, "uncompress returned NULL output");
	ck_assert_msg(un_len == input_len, "uncompressed length mismatch");
	ck_assert_msg(memcmp(un, input, input_len) == 0, "uncompressed data differs from original");
}
END_TEST

/* regression: deflate's fixed header/trailer overhead exceeds input_len * 2 for inputs of a
 * few bytes, so compression of tiny values (e.g. cached jq results such as "null") failed
 * before the output buffer was sized with deflateBound() */
START_TEST(test_jose_compress_uncompress_tiny) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const char *inputs[] = {"", "x", "null", "true"};

	for (unsigned int i = 0; i < sizeof(inputs) / sizeof(inputs[0]); i++) {
		char *out = NULL;
		int out_len = 0;
		int input_len = (int)_oidc_strlen(inputs[i]);
		ck_assert_msg(oidc_jose_compress(pool, inputs[i], input_len, &out, &out_len, &err) == TRUE,
			      "compress failed for input \"%s\": %s", inputs[i], oidc_jose_e2s(pool, err));

		char *un = NULL;
		int un_len = 0;
		ck_assert_msg(oidc_jose_uncompress(pool, out, out_len, &un, &un_len, &err) == TRUE,
			      "uncompress failed for input \"%s\": %s", inputs[i], oidc_jose_e2s(pool, err));
		ck_assert_int_eq(un_len, input_len);
		ck_assert_msg(memcmp(un, inputs[i], input_len) == 0, "round-trip differs for input \"%s\"", inputs[i]);
	}
}
END_TEST

#ifdef USE_LIBBROTLI

/* Highly compressible payloads must not be limited by a fixed input/output ratio. */
START_TEST(test_jose_uncompress_brotli_high_ratio) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	char *out = NULL, *un = NULL;
	int out_len = 0, un_len = 0;
	/* highly compressible, comfortably past both the 4:1 ratio and the initial 8KB chunk */
	const int input_len = 100 * 1024;
	char *input = apr_palloc(pool, input_len);
	memset(input, 'A', input_len);

	ck_assert_msg(oidc_jose_compress(pool, input, input_len, &out, &out_len, &err) == TRUE, "compress failed: %s",
		      oidc_jose_e2s(pool, err));
	ck_assert_msg(out_len < input_len / 4, "input did not compress past 4:1: %d bytes", out_len);

	ck_assert_msg(oidc_jose_uncompress(pool, out, out_len, &un, &un_len, &err) == TRUE, "uncompress failed: %s",
		      oidc_jose_e2s(pool, err));
	ck_assert_int_eq(un_len, input_len);
	ck_assert_mem_eq(un, input, input_len);
}
END_TEST

#endif

#if defined(USE_ZLIB) && !defined(USE_LIBBROTLI)

/* Exercise zlib buffer growth and the decompression cap when Brotli is not selected. */
START_TEST(test_jose_uncompress_grows_beyond_one_chunk) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	char *out = NULL, *un = NULL;
	int out_len = 0, un_len = 0;
	/* comfortably more than the 8192-byte initial buffer, so the grow path runs several times */
	const int input_len = 100 * 1024;
	char *input = apr_palloc(pool, input_len);

	/* not a constant fill: that would deflate to almost nothing and say little about the
	 * inflate side, whereas this still compresses while producing a real amount of output */
	for (int i = 0; i < input_len; i++)
		input[i] = (char)('a' + (i % 26) + ((i / 26) % 3));

	ck_assert_msg(oidc_jose_compress(pool, input, input_len, &out, &out_len, &err) == TRUE, "compress failed: %s",
		      oidc_jose_e2s(pool, err));
	ck_assert_msg(oidc_jose_uncompress(pool, out, out_len, &un, &un_len, &err) == TRUE, "uncompress failed: %s",
		      oidc_jose_e2s(pool, err));
	ck_assert_int_eq(un_len, input_len);
	ck_assert_mem_eq(un, input, input_len);
}
END_TEST

START_TEST(test_jose_uncompress_refuses_beyond_the_cap) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	char *out = NULL, *un = NULL;
	int out_len = 0, un_len = 0;
	/* just past OIDC_CJOSE_UNCOMPRESS_MAX (10MB), so inflating it has to stop at the cap;
	 * a constant fill is the point here -- it deflates to a few KB, which is what makes
	 * this a decompression bomb rather than a large payload */
	const int input_len = 11 * 1024 * 1024;
	char *input = apr_pcalloc(pool, input_len);
	memset(input, 'A', input_len);

	ck_assert_msg(oidc_jose_compress(pool, input, input_len, &out, &out_len, &err) == TRUE, "compress failed: %s",
		      oidc_jose_e2s(pool, err));
	ck_assert_msg(out_len < input_len / 100, "the bomb did not compress: %d bytes", out_len);

	ck_assert_msg(oidc_jose_uncompress(pool, out, out_len, &un, &un_len, &err) == FALSE,
		      "a payload inflating past the cap must be refused, not inflated");
	ck_assert_ptr_nonnull(_oidc_strstr(oidc_jose_e2s(pool, err), "exceed"));
}
END_TEST

/* A truncated zlib stream may emit bytes before failing but must still use the passthrough path. */
START_TEST(test_jose_uncompress_truncated_stream_passes_through) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const char *input = "the quick brown fox jumps over the lazy dog";
	int input_len = (int)_oidc_strlen(input);
	char *out = NULL, *un = NULL;
	int out_len = 0, un_len = 0;

	ck_assert_msg(oidc_jose_compress(pool, input, input_len, &out, &out_len, &err) == TRUE, "compress failed: %s",
		      oidc_jose_e2s(pool, err));
	int cut_len = out_len / 2;
	ck_assert_int_gt(cut_len, 2); /* keep the zlib header so the heuristic still fires */

	ck_assert_msg(oidc_jose_uncompress(pool, out, cut_len, &un, &un_len, &err) == TRUE,
		      "a truncated stream must pass through, not fail the read: %s", oidc_jose_e2s(pool, err));
	ck_assert_int_eq(un_len, cut_len);
	ck_assert_mem_eq(un, out, cut_len);
}
END_TEST

#endif

START_TEST(test_jose_jwk_and_json_and_copy_lists) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const char *dir = oidc_test_srcdir();
	char *pub_path = apr_psprintf(pool, "%s/public.pem", dir);

	oidc_jwk_t *pub = NULL;
	if (oidc_jose_jwk_parse_pem_public_key(pool, NULL, pub_path, &pub, &err) != TRUE) {
		char *e = oidc_jose_e2s(pool, err);
		ck_abort_msg("oidc_jose_jwk_parse_pem_public_key failed: %s", e);
	}
	ck_assert_ptr_nonnull(pub);
	ck_assert_ptr_nonnull(pub->kid);

	char *s_json = NULL;
	ck_assert_msg(oidc_jose_jwk_to_json(pool, pub, &s_json, &err) == TRUE, "oidc_jose_jwk_to_json failed");
	ck_assert_ptr_nonnull(s_json);
	oidc_jose_jwk_destroy(pub);
	json_error_t je;
	oidc_json_t *j = json_loads(s_json, 0, &je);
	ck_assert_ptr_nonnull(j);
	oidc_json_t *kty = oidc_json_object_get(j, "kty");
	ck_assert_ptr_nonnull(kty);
	oidc_json_decref(j);

	unsigned char key[32];
	for (int i = 0; i < 32; i++)
		key[i] = (unsigned char)i;
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, "symkid", key, 32, TRUE, &err);
	ck_assert_ptr_nonnull(sym);
	ck_assert_ptr_nonnull(sym->kid);

	oidc_jwk_t *sym_copy = oidc_jose_jwk_copy(pool, sym);
	ck_assert_ptr_nonnull(sym_copy);
	ck_assert_ptr_nonnull(sym_copy->kid);
	oidc_jose_jwk_destroy(sym_copy);

	apr_array_header_t *arr = apr_array_make(pool, 1, sizeof(const oidc_jwk_t *));
	APR_ARRAY_PUSH(arr, const oidc_jwk_t *) = sym;
	apr_array_header_t *arr_copy = oidc_jose_jwk_list_copy(pool, arr);
	ck_assert_msg(arr_copy != NULL && arr_copy->nelts == 1, "oidc_jose_jwk_list_copy failed");
	oidc_jose_jwk_list_destroy(arr_copy);

	apr_hash_t *h = apr_hash_make(pool);
	apr_hash_set(h, sym->kid, APR_HASH_KEY_STRING, sym);
	oidc_jose_jwk_list_destroy_hash(h);
	ck_assert_int_eq(apr_hash_count(h), 0);

	oidc_jose_jwk_list_destroy(arr);
	ck_assert_int_eq(arr->nelts, 0);
}
END_TEST

START_TEST(test_jose_jwe_decrypt_plaintext) {
	apr_pool_t *pool = oidc_test_pool_get();
	char *plaintext = NULL;
	int plaintext_len = 0;
	oidc_jose_error_t err;
	ck_assert_msg(oidc_jose_jwe_decrypt(pool, "plain-text-data", NULL, &plaintext, &plaintext_len, &err, FALSE) ==
			  TRUE,
		      "oidc_jose_jwe_decrypt passthrough failed");
	ck_assert_ptr_nonnull(plaintext);
	ck_assert_msg(plaintext_len == (int)_oidc_strlen("plain-text-data"), "plaintext len mismatch");
	ck_assert_msg(_oidc_strcmp(plaintext, "plain-text-data") == 0, "plaintext content mismatch");
}
END_TEST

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

/*
 * a JWK that cjose cannot import is retried as an "x5c" certificate chain, which cjose does not
 * support natively; these are the shapes that retry rejects
 */
START_TEST(test_jwk_parse_x5c_malformed) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	static const char *const bad[] = {
	    /* nothing to fall back on */
	    "{\"kty\":\"RSA\"}",
	    /* "x5c" present but not an array */
	    "{\"kty\":\"RSA\",\"x5c\":\"not-an-array\"}",
	    /* an empty array has no first element */
	    "{\"kty\":\"RSA\",\"x5c\":[]}",
	    /* the first element is not a string */
	    "{\"kty\":\"RSA\",\"x5c\":[123]}",
	    /* a string, but not a certificate */
	    "{\"kty\":\"RSA\",\"x5c\":[\"bm90LWEtY2VydGlmaWNhdGU=\"]}",
	    NULL,
	};

	for (int i = 0; bad[i] != NULL; i++) {
		oidc_json_t *json = NULL;
		char *s_err = NULL;
		ck_assert_msg(oidc_json_parse(pool, bad[i], 0, &json, &s_err) == TRUE, "fixture %d is not valid JSON",
			      i);
		ck_assert_ptr_null(oidc_jose_jwk_parse(pool, json, &err));
		oidc_json_decref(json);
	}
}
END_TEST

/*
 * an "x5c" value of the size the HTTP layer lets a provider's JWKS carry must be rejected in linear
 * time and memory: PEM-wrapping it used to re-print the accumulated string per 75-character line,
 * making the pool memory consumed quadratic in its length (OSS-Fuzz 551146117: ~2.5 GB for 440 KB)
 */
START_TEST(test_jwk_parse_x5c_oversized) {
	apr_pool_t *pool = NULL;
	oidc_jose_error_t err;
	oidc_json_t *json = NULL;
	char *s_err = NULL;
	const size_t n = 2 * 1024 * 1024;

	apr_pool_create(&pool, oidc_test_pool_get());

	/* exactly the fuzzer's shape: a key whose only material is a (non-certificate) x5c string */
	char *s_json = apr_palloc(pool, n + 32);
	char *p = s_json;
	p += apr_snprintf(p, 32, "{\"kty\":\"RSA\",\"x5c\":[\"");
	_oidc_memset(p, 'A', n);
	p += n;
	apr_snprintf(p, 8, "\"]}");

	ck_assert_int_eq(oidc_json_parse(pool, s_json, 0, &json, &s_err), TRUE);
	ck_assert_ptr_null(oidc_jose_jwk_parse(pool, json, &err));
	oidc_json_decref(json);

	apr_pool_destroy(pool);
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
	if (oidc_jose_jwk_parse_pem_public_key(pool, NULL, pub_path, &pub, &err) != TRUE) {
		char *e = oidc_jose_e2s(pool, err);
		ck_abort_msg("parse public pem failed: %s", e);
	}
	ck_assert_ptr_nonnull(pub);
	oidc_jwk_t *priv = NULL;
	if (oidc_jose_jwk_parse_pem_private_key(pool, NULL, priv_path, &priv, &err) != TRUE) {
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

/* shared helper: encrypt "this is a secret" to *out_pub's kid (RSA-OAEP/A128CBC-HS256) and
 * hand back the matching pub/priv key pair so decrypt-path tests can craft a keys hash around it */
static char *_jose_test_build_jwe(apr_pool_t *pool, oidc_jwk_t **out_pub, oidc_jwk_t **out_priv) {
	oidc_jose_error_t err;
	const char *dir = oidc_test_srcdir();
	char *pub_path = apr_psprintf(pool, "%s/public.pem", dir);
	char *priv_path = apr_psprintf(pool, "%s/private.pem", dir);

	oidc_jwk_t *pub = NULL;
	ck_assert_msg(oidc_jose_jwk_parse_pem_public_key(pool, NULL, pub_path, &pub, &err) == TRUE,
		      "parse public pem failed");
	oidc_jwk_t *priv = NULL;
	ck_assert_msg(oidc_jose_jwk_parse_pem_private_key(pool, NULL, priv_path, &priv, &err) == TRUE,
		      "parse private pem failed");

	oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, 1, 0);
	jwe->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_RSA_OAEP);
	jwe->header.enc = apr_pstrdup(pool, CJOSE_HDR_ENC_A128CBC_HS256);
	jwe->header.kid = apr_pstrdup(pool, pub->kid);

	char *serialized = NULL;
	const char *payload = "this is a secret";
	ck_assert_msg(oidc_jose_jwe_encrypt(pool, jwe, pub, payload, (int)_oidc_strlen(payload), &serialized, &err) ==
			  TRUE,
		      "oidc_jose_jwe_encrypt failed");
	oidc_jose_jwt_destroy(jwe);
	oidc_jose_jwk_destroy(pub);

	*out_pub = NULL;
	*out_priv = priv;
	return serialized;
}

START_TEST(test_jwe_decrypt_kid_not_found) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *pub = NULL, *priv = NULL;
	char *serialized = _jose_test_build_jwe(pool, &pub, &priv);

	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, "some-other-kid", APR_HASH_KEY_STRING, priv);
	char *plaintext = NULL;
	int plaintext_len = 0;
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE), FALSE);

	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

START_TEST(test_jwe_decrypt_kty_mismatch) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *pub = NULL, *priv = NULL;
	char *serialized = _jose_test_build_jwe(pool, &pub, &priv);

	/* same kid, but a key type that cannot possibly match the JWE's "alg": RSA-OAEP */
	oidc_jwk_t *wrong_type = apr_pcalloc(pool, sizeof(oidc_jwk_t));
	wrong_type->kty = CJOSE_JWK_KTY_OCT;
	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, priv->kid, APR_HASH_KEY_STRING, wrong_type);
	char *plaintext = NULL;
	int plaintext_len = 0;
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE), FALSE);

	oidc_jose_jwk_destroy(priv);
}
END_TEST

/*
 * have cjose encrypt for an RSA key with the key management algorithm provided, as its sender would; returns
 * NULL when the cjose in use does not implement that algorithm
 */
static char *_jose_test_jwe_rsa_encrypt(apr_pool_t *pool, const oidc_jwk_t *jwk, const char *alg, int with_kid,
					const char *payload) {
	cjose_err cjose_err;
	cjose_header_t *hdr = cjose_header_new(&cjose_err);
	ck_assert_ptr_nonnull(hdr);
	ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &cjose_err));
	ck_assert(cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A256GCM, &cjose_err));
	if (with_kid)
		ck_assert(cjose_header_set(hdr, CJOSE_HDR_KID, jwk->kid, &cjose_err));
	cjose_jwe_t *jwe =
	    cjose_jwe_encrypt(jwk->cjose_jwk, hdr, (const uint8_t *)payload, _oidc_strlen(payload), &cjose_err);
	cjose_header_release(hdr);
	if (jwe == NULL)
		return NULL;
	char *serialized = cjose_jwe_export(jwe, &cjose_err);
	ck_assert_ptr_nonnull(serialized);
	char *rv = apr_pstrdup(pool, serialized);
	cjose_get_dealloc()(serialized);
	cjose_jwe_release(jwe);
	return rv;
}

/*
 * return a compact serialized JWE with its header replaced by the one provided
 */
static char *_jose_test_jwe_set_header(apr_pool_t *pool, const char *jwe, const char *hdr) {
	cjose_err cjose_err;
	char *b64 = NULL;
	size_t b64_len = 0;
	ck_assert(cjose_base64url_encode((const uint8_t *)hdr, _oidc_strlen(hdr), &b64, &b64_len, &cjose_err));
	char *rv = apr_pstrcat(pool, apr_pstrmemdup(pool, b64, b64_len), strchr(jwe, OIDC_CHAR_DOT), NULL);
	cjose_get_dealloc()(b64);
	return rv;
}

/*
 * a JWE is decrypted only when its key management algorithm is one that is decrypted here: RSA PKCS #1 v1.5
 * key encryption is refused, with and without a "kid", also when the cjose in use still implements it, whereas
 * the same key decrypts RSA-OAEP, and RSA-OAEP-256 when cjose implements that
 */
START_TEST(test_jwe_decrypt_refuses_rsa1_5) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *priv = NULL;
	const char *payload = "this is a secret";

	ck_assert_int_eq(oidc_jose_jwk_parse_pem_private_key(
			     pool, NULL, apr_psprintf(pool, "%s/%s", oidc_test_srcdir(), "private.pem"), &priv, &err),
			 TRUE);
	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, priv->kid, APR_HASH_KEY_STRING, priv);

	for (int with_kid = 0; with_kid < 2; with_kid++) {
		char *plaintext = NULL;
		int plaintext_len = 0;

		const char *oaep = _jose_test_jwe_rsa_encrypt(pool, priv, CJOSE_HDR_ALG_RSA_OAEP, with_kid, payload);
		ck_assert_ptr_nonnull(oaep);
		ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, oaep, keys, &plaintext, &plaintext_len, &err, TRUE), TRUE);
		ck_assert_str_eq(plaintext, payload);

		/* not announced, but a key can be published for it: cjose implements it as of 0.8.0 */
		const char *oaep256 =
		    _jose_test_jwe_rsa_encrypt(pool, priv, OIDC_JOSE_HDR_ALG_RSA_OAEP_256, with_kid, payload);
		if (oaep256 != NULL) {
			plaintext = NULL;
			ck_assert_int_eq(
			    oidc_jose_jwe_decrypt(pool, oaep256, keys, &plaintext, &plaintext_len, &err, TRUE), TRUE);
			ck_assert_str_eq(plaintext, payload);
		}

		/* one that cjose would decrypt when it still implements RSA1_5, or else a JWE that names it */
		const char *rsa1_5 = _jose_test_jwe_rsa_encrypt(pool, priv, "RSA1_5", with_kid, payload);
		if (rsa1_5 == NULL) {
			const char *kid = with_kid ? apr_psprintf(pool, ",\"kid\":\"%s\"", priv->kid) : "";
			rsa1_5 = _jose_test_jwe_set_header(
			    pool, oaep, apr_psprintf(pool, "{\"alg\":\"RSA1_5\",\"enc\":\"A256GCM\"%s}", kid));
		}
		plaintext = NULL;
		_oidc_memset(&err, 0, sizeof(err));
		ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, rsa1_5, keys, &plaintext, &plaintext_len, &err, TRUE),
				 FALSE);
		ck_assert_ptr_null(plaintext);
		ck_assert_msg(_oidc_strstr(err.text, "unsupported JWE \"alg\" value \"RSA1_5\"") == err.text, "%s",
			      err.text);

		/* nor when it is parsed as a JWT that may be encrypted */
		oidc_jwt_t *jwt = NULL;
		_oidc_memset(&err, 0, sizeof(err));
		ck_assert_int_eq(oidc_jose_jwt_parse(pool, rsa1_5, &jwt, keys, FALSE, &err), FALSE);
		ck_assert_ptr_null(jwt);
		ck_assert_msg(_oidc_strstr(err.text, "unsupported JWE \"alg\" value \"RSA1_5\"") == err.text, "%s",
			      err.text);
	}

	oidc_jose_jwk_destroy(priv);
}
END_TEST

START_TEST(test_jwe_decrypt_use_mismatch) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *pub = NULL, *priv = NULL;
	char *serialized = _jose_test_build_jwe(pool, &pub, &priv);

	priv->use = apr_pstrdup(pool, OIDC_JOSE_JWK_SIG_STR);
	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, priv->kid, APR_HASH_KEY_STRING, priv);
	char *plaintext = NULL;
	int plaintext_len = 0;
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE), FALSE);

	/* one for encryption is used */
	priv->use = apr_pstrdup(pool, OIDC_JOSE_JWK_ENC_STR);
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE), TRUE);
	ck_assert_str_eq(plaintext, "this is a secret");

	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

START_TEST(test_jwe_decrypt_no_keys_configured) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *pub = NULL, *priv = NULL;
	char *serialized = _jose_test_build_jwe(pool, &pub, &priv);

	char *plaintext = NULL;
	int plaintext_len = 0;
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, NULL, &plaintext, &plaintext_len, &err, TRUE), FALSE);
	ck_assert_str_eq(err.text, "no decryption keys configured");

	apr_hash_t *empty_keys = apr_hash_make(pool);
	plaintext = NULL;
	plaintext_len = 0;
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, empty_keys, &plaintext, &plaintext_len, &err, TRUE),
			 FALSE);
	ck_assert_str_eq(err.text, "no decryption keys configured");

	oidc_jose_jwk_destroy(priv);
}
END_TEST

/* a key that is meant for signatures is not used to decrypt, one meant for encryption or for nothing in particular is
 */
START_TEST(test_jwe_decrypt_skips_signing_keys) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const unsigned char key[] = "0123456789abcdef0123456789abcdef";
	const char *payload = "{\"sub\":\"joe\"}";
	char *serialized = NULL;
	char *plaintext = NULL;
	int plaintext_len = 0;

	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, NULL, key, sizeof(key) - 1, FALSE, &err);
	ck_assert_ptr_nonnull(sym);
	oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, 1, 0);
	jwe->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_DIR);
	jwe->header.enc = apr_pstrdup(pool, CJOSE_HDR_ENC_A256GCM);
	ck_assert_int_eq(oidc_jose_jwe_encrypt(pool, jwe, sym, payload, (int)_oidc_strlen(payload), &serialized, &err),
			 TRUE);
	oidc_jose_jwt_destroy(jwe);

	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, "1", APR_HASH_KEY_STRING, sym);

	sym->use = apr_pstrdup(pool, "sig");
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE), FALSE);
	ck_assert_msg(_oidc_strstr(err.text, "none of the 1 configured keys is compatible") != NULL, "%s", err.text);

	/* the error says when a key was tried, and failed */
	const unsigned char other[] = "fedcba9876543210fedcba9876543210";
	oidc_jwk_t *wrong = oidc_jose_jwk_create_symmetric_key(pool, NULL, other, sizeof(other) - 1, FALSE, &err);
	ck_assert_ptr_nonnull(wrong);
	apr_hash_t *wrong_keys = apr_hash_make(pool);
	apr_hash_set(wrong_keys, "1", APR_HASH_KEY_STRING, wrong);
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, wrong_keys, &plaintext, &plaintext_len, &err, TRUE),
			 FALSE);
	ck_assert_msg(_oidc_strstr(err.text, "with any of the 1 compatible keys") != NULL, "%s", err.text);
	oidc_jose_jwk_destroy(wrong);

	sym->use = apr_pstrdup(pool, "enc");
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE), TRUE);
	ck_assert_str_eq(plaintext, payload);

	/* the decrypt reports whether it left a plaintext, so one that is still there from the case before would
	 * make this one pass whatever the key is used for */
	plaintext = NULL;
	sym->use = NULL;
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE), TRUE);
	ck_assert_str_eq(plaintext, payload);

	oidc_jose_jwk_destroy(sym);
}
END_TEST

/* the Authentication Tag of AES CBC with HMAC SHA-2 is longer than that of AES GCM, e.g. 32 bytes with
 * A256CBC-HS512, and not held to the length of the latter; the content type of an encrypted JWT, "JWT" for one
 * that holds a signed JWT, is in its header */
START_TEST(test_jwe_encrypt_decrypt_cbc_hs_cty) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const char *dir = oidc_test_srcdir();
	const char *encs[] = {CJOSE_HDR_ENC_A128CBC_HS256, CJOSE_HDR_ENC_A192CBC_HS384, CJOSE_HDR_ENC_A256CBC_HS512};
	const char *payload = "this is a secret";
	oidc_jwk_t *pub = NULL;
	oidc_jwk_t *priv = NULL;
	ck_assert_int_eq(
	    oidc_jose_jwk_parse_pem_public_key(pool, NULL, apr_psprintf(pool, "%s/public.pem", dir), &pub, &err), TRUE);
	ck_assert_int_eq(
	    oidc_jose_jwk_parse_pem_private_key(pool, NULL, apr_psprintf(pool, "%s/private.pem", dir), &priv, &err),
	    TRUE);
	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, priv->kid, APR_HASH_KEY_STRING, priv);

	for (size_t i = 0; i < sizeof(encs) / sizeof(encs[0]); i++) {
		oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, 1, 0);
		jwe->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_RSA_OAEP);
		jwe->header.enc = apr_pstrdup(pool, encs[i]);
		jwe->header.kid = apr_pstrdup(pool, pub->kid);
		jwe->header.cty = apr_pstrdup(pool, "JWT");
		char *serialized = NULL;
		ck_assert_int_eq(
		    oidc_jose_jwe_encrypt(pool, jwe, pub, payload, (int)_oidc_strlen(payload), &serialized, &err),
		    TRUE);
		oidc_jose_jwt_destroy(jwe);

		cjose_err cjose_err;
		cjose_jwe_t *imported = cjose_jwe_import(serialized, _oidc_strlen(serialized), &cjose_err);
		ck_assert_ptr_nonnull(imported);
		const char *cty = cjose_header_get(cjose_jwe_get_protected(imported), CJOSE_HDR_CTY, &cjose_err);
		ck_assert_msg(_oidc_strcmp(cty, "JWT") == 0, "%s: cty is %s", encs[i], cty ? cty : "absent");
		cjose_jwe_release(imported);

		char *plaintext = NULL;
		int plaintext_len = 0;
		ck_assert_msg(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE) ==
				  TRUE,
			      "%s: %s", encs[i], err.text);
		ck_assert_str_eq(plaintext, payload);
	}

	oidc_jose_jwk_destroy(pub);
	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

/* an AES GCM encrypted JWE must carry the full 128-bit Authentication Tag: cjose versions before 0.6.2.2 verify
 * only as many bytes as the JWE supplies (CVE-2023-37464), so a truncated tag is refused here, before cjose */
START_TEST(test_jwe_decrypt_refuses_truncated_gcm_tag) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const unsigned char key[] = "0123456789abcdef0123456789abcdef";
	const char *payload = "{\"sub\":\"joe\"}";
	char *serialized = NULL;
	char *plaintext = NULL;
	int plaintext_len = 0;

	/* the way the state cookie, the session cookie and the cache values are encrypted */
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, NULL, key, sizeof(key) - 1, FALSE, &err);
	ck_assert_ptr_nonnull(sym);
	oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, 1, 0);
	jwe->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_DIR);
	jwe->header.enc = apr_pstrdup(pool, CJOSE_HDR_ENC_A256GCM);
	ck_assert_int_eq(oidc_jose_jwe_encrypt(pool, jwe, sym, payload, (int)_oidc_strlen(payload), &serialized, &err),
			 TRUE);
	oidc_jose_jwt_destroy(jwe);

	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, "1", APR_HASH_KEY_STRING, sym);

	/* the 16 bytes tag is 22 base64url characters and decrypts */
	const char *tag = strrchr(serialized, '.');
	ck_assert_ptr_nonnull(tag);
	ck_assert_int_eq((int)_oidc_strlen(tag + 1), 22);
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE), TRUE);
	ck_assert_str_eq(plaintext, payload);

	/* cut the tag down to 1 byte (2 characters) and to 15 bytes (20 characters) */
	static const int keep[] = {2, 20};
	for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++) {
		char *truncated = apr_pstrndup(pool, serialized, (apr_size_t)(tag + 1 - serialized) + keep[i]);
		plaintext = NULL;
		_oidc_memset(&err, 0, sizeof(err));
		ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, truncated, keys, &plaintext, &plaintext_len, &err, TRUE),
				 FALSE);
		ck_assert_ptr_null(plaintext);
		/* refused by this module's own check, whatever the cjose version in use does */
		ck_assert_msg(_oidc_strstr(err.text, "Authentication Tag") != NULL, "keep=%d: %s", keep[i], err.text);
	}

	/* and without any tag at all */
	plaintext = NULL;
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, apr_pstrndup(pool, serialized, (apr_size_t)(tag + 1 - serialized)),
					       keys, &plaintext, &plaintext_len, &err, TRUE),
			 FALSE);
	ck_assert_ptr_null(plaintext);

	oidc_jose_jwk_destroy(sym);
}
END_TEST

/*
 * ECDH-ES key agreement, direct and followed by AES Key Wrap (RFC 7518 section 4.6), is supported with cjose
 * >= 0.8.0 only, see oidc_jose_ecdh_es_supported(). Whether it must be there is established here, from the
 * version of cjose in use, and not by asking the module: support that went missing with a cjose that does
 * qualify then fails these tests instead of silently skipping them, which is what happened to the tests
 * that were guarded by OIDC_JOSE_EC_SUPPORT, see test_jose_alg2kty
 */
static apr_byte_t _jose_test_ecdh_es_expected(void) {
	int major = 0;
	int minor = 0;
	ck_assert_int_eq(sscanf(cjose_version(), "%d.%d", &major, &minor), 2);
	return ((major > 0) || (minor >= 8)) ? TRUE : FALSE;
}

static const char *const _jose_test_ecdh_es_algs[] = {"ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"};

START_TEST(test_jose_ecdh_es_supported) {
	apr_pool_t *pool = oidc_test_pool_get();
	const apr_byte_t expected = _jose_test_ecdh_es_expected();

	for (size_t i = 0; i < sizeof(_jose_test_ecdh_es_algs) / sizeof(_jose_test_ecdh_es_algs[0]); i++) {
		const char *alg = _jose_test_ecdh_es_algs[i];
		ck_assert_msg(oidc_jose_jwe_algorithm_is_supported(pool, alg) == expected, "%s with cjose %s", alg,
			      cjose_version());
		ck_assert_msg(oidc_jose_alg2kty(alg) == (expected ? OIDC_JOSE_JWK_KTY_EC : -1), "%s with cjose %s", alg,
			      cjose_version());
	}

	/* an AES Key Wrap key size that does not exist does not make an ECDH-ES algorithm */
	ck_assert_int_eq(oidc_jose_jwe_algorithm_is_supported(pool, "ECDH-ES+A512KW"), FALSE);
	ck_assert_int_eq(oidc_jose_alg2kty("ECDH-ES+A512KW"), -1);
}
END_TEST

static const char *const _jose_test_ml_dsa_algs[] = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"};

/*
 * the ML-DSA signature algorithms (RFC 9964) are in cjose >= 1.0.0 only, and there only when cjose was built
 * with them (CJOSE_ENABLE_ML_DSA, off by default), which its version does not tell: see
 * oidc_jose_ml_dsa_supported(). Whether they must be there is established here by having cjose generate an
 * ML-DSA key, and not by asking the module, for the reason that is given at _jose_test_ecdh_es_expected()
 */
START_TEST(test_jose_ml_dsa_supported) {
	apr_pool_t *pool = oidc_test_pool_get();
	apr_byte_t expected = FALSE;

#ifdef CJOSE_HDR_ALG_ML_DSA_44
	/* the headers of cjose >= 1.0.0: the functions for the key type exist, and fail when ML-DSA is not built in */
	cjose_err cjose_err;
	cjose_jwk_t *jwk = cjose_jwk_create_AKP_random(CJOSE_JWK_AKP_ML_DSA_44, &cjose_err);
	if (jwk != NULL) {
		expected = TRUE;

		/* and what is then reported as supported does work: cjose verifies a signature that it produced */
		cjose_header_t *hdr = cjose_header_new(&cjose_err);
		ck_assert_ptr_nonnull(hdr);
		ck_assert(cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_ML_DSA_44, &cjose_err));
		cjose_jws_t *signed_jws = cjose_jws_sign(jwk, hdr, (const uint8_t *)"{}", 2, &cjose_err);
		ck_assert_msg(signed_jws != NULL, "cjose_jws_sign failed: %s", cjose_err.message);
		const char *compact = NULL;
		ck_assert(cjose_jws_export(signed_jws, &compact, &cjose_err));

		cjose_jws_t *jws = cjose_jws_import(compact, _oidc_strlen(compact), &cjose_err);
		ck_assert_msg(jws != NULL, "cjose_jws_import failed: %s", cjose_err.message);
		ck_assert_msg(cjose_jws_verify(jws, jwk, &cjose_err), "cjose_jws_verify failed: %s", cjose_err.message);

		cjose_jws_release(jws);
		cjose_jws_release(signed_jws);
		cjose_header_release(hdr);
		cjose_jwk_release(jwk);
	}
#endif
	/* else the headers of an older cjose: that is libcjose.so.0 at runtime, and no cjose of that name has ML-DSA */

	ck_assert_msg(oidc_jose_ml_dsa_supported() == expected, "cjose %s", cjose_version());

	/*
	 * whatever cjose can do, the module does not offer the algorithms: nothing is conditional on
	 * oidc_jose_ml_dsa_supported() yet, and these are the expectations to change to "expected" when it is
	 */
	for (size_t i = 0; i < sizeof(_jose_test_ml_dsa_algs) / sizeof(_jose_test_ml_dsa_algs[0]); i++) {
		const char *alg = _jose_test_ml_dsa_algs[i];
		ck_assert_msg(oidc_jose_jws_algorithm_is_supported(pool, alg) == FALSE, "%s with cjose %s", alg,
			      cjose_version());
		ck_assert_msg(oidc_jose_alg2kty(alg) == -1, "%s with cjose %s", alg, cjose_version());
	}
}
END_TEST

#define _JOSE_TEST_ECDH_ES_KID_P256 "ecdh-p-256"
#define _JOSE_TEST_ECDH_ES_KID_P384 "ecdh-p-384"
#define _JOSE_TEST_ECDH_ES_KID_P521 "ecdh-p-521"
#define _JOSE_TEST_ECDH_ES_PLAINTEXT "this is a secret"

/*
 * private EC keys and JWEs of _JOSE_TEST_ECDH_ES_PLAINTEXT that are encrypted to them, generated with
 * jwcrypto 1.5.6: an implementation that is independent of cjose
 */
static const char *const _jose_test_ecdh_es_keys[] = {
    "{\"crv\":\"P-256\",\"d\":\"wZ5-9Uqm2dz6gevTqBRqNWOWT-LtSd6CCIJI5bemoEk\",\"kid\":\"ecdh-p-256\","
    "\"kty\":\"EC\",\"x\":\"U6prmPZVcrAJR78zoL9XoFvKjqy5Fgjbsbhc4EmzJxI\",\"y\":\"DM37OCYOHhsXL15AmaZ"
    "yzcmCdnPtS3VJ6Cs5WSOFSgE\"}",
    "{\"crv\":\"P-384\",\"d\":\"-V2hKj9X6PqdG8H0Q9yoqhDnxDEgFtyUCw-UHtg2cXQdiWYctvCe9RexXrcKSj0q\",\""
    "kid\":\"ecdh-p-384\",\"kty\":\"EC\",\"x\":\"eb0asbnZkbGv5lYRaViWeguBVt3jKdd2BIpLWD317Ud3aG5o2hci"
    "wR0Vl3yGSJ7z\",\"y\":\"Q728seYXsCH5zdy9Bbt-oxAhM6Uj3ErexJVfWrDCpYcWsKIq44fTLWEVOYuNKXn6\"}",
    "{\"crv\":\"P-521\",\"d\":\"AElev_iMjQ1a04JyOysBX0qe7YQPIoEd0pU5nY3kwJPIS-NA1aWt-TCxaFISj2KYh2mpa"
    "U5v6pXwT5dpYOg8RU6m\",\"kid\":\"ecdh-p-521\",\"kty\":\"EC\",\"x\":\"AJiwvXU8-bkrzzIdKolWUqVzFpQX"
    "FkxgAv8dikqr4Gj7WwqSNGiBe5j4Mz0wSw1b3Lvg4s5C-xFf12KxdeYlKU50\",\"y\":\"AaQMzv-gKTTdnKsFmGAiBzhH-"
    "a3TTmj98F2P2buyoyw5KeeqIATfjLUkK5zVSFb1-HMExYXeulf8Uhdu-znDYMep\"}"};

/* a P-256 key that none of the JWEs is encrypted to, under the key identifier of the one that some are */
static const char *const _jose_test_ecdh_es_other_p256 =
    "{\"crv\":\"P-256\",\"d\":\"VN03pJemTlMeaZCl7pcyRry2AJT_QV_N4QA-u00z25M\",\"kid\":\"ecdh-p-256\","
    "\"kty\":\"EC\",\"x\":\"ruDeE1gAMNMKQy7n9V0u8-WlRVUQseTuDStD9kjNEyQ\",\"y\":\"dFJNB31RNV7X1ZYogkc"
    "7QyTSmJ2dyn6qE3lwZ17E4is\"}";

typedef struct {
	const char *alg;
	const char *enc;
	const char *kid;
	const char *jwe;
} _jose_test_ecdh_es_vector_t;

/* the first two are what Singpass uses for the ID token and for the response of the userinfo endpoint */
static const _jose_test_ecdh_es_vector_t _jose_test_ecdh_es_vectors[] = {
    {"ECDH-ES+A256KW", "A256CBC-HS512", _JOSE_TEST_ECDH_ES_KID_P256,
     "eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkEyNTZDQkMtSFM1MTIiLCJlcGsiOnsiY3J2IjoiUC0yNTYiLCJrdHki"
     "OiJFQyIsIngiOiJ1RVhDTFAtWkpUYVpUV1RVWDFIOWZlbVlkSDlleS1XZFNiOFd0V0REWFYwIiwieSI6IlJjUGFSNlhzUC1r"
     "b2F5NzV3VDNjc0c2MHhDS0NCZF9OdUhBX2U2Y045UVEifSwia2lkIjoiZWNkaC1wLTI1NiJ9.XoVUTI7sy6_mHQNnBGXevGG"
     "Tpb0cMYBWr4pIzv0IgZT0Z88CAM05BeRaHPcXMyBftQf83VQMTRtf9bICwzrkdV6fbTq8V9lG.WbRu7iug5Xt8-E1NRseTTg"
     "._T_M9BTl5hKJzZiOST1jqgpqLdSipfBrO73cQfpSW_E.4TpUbGbfR30ouXbFNtJgi8sLsTjquo2KmwUXJBDx2Nw"},
    {"ECDH-ES+A256KW", "A256GCM", _JOSE_TEST_ECDH_ES_KID_P384,
     "eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkEyNTZHQ00iLCJlcGsiOnsiY3J2IjoiUC0zODQiLCJrdHkiOiJFQyIs"
     "IngiOiJpcDhtdVZaaGFrM3ZHdmhHZ2JMcnd3QmREQzlEbkNwLXlYYnpZNHU1eGFnRjhFY0VRdkhGZ1EtWVNnSUpvckNkIiwi"
     "eSI6Ik1MRUM0TVRYZUEzV3hMYjB3Q3VDZ1Ywb3RKTm8yRWJHOEloNGlPTUVYVkpnSHc5Nnoyb3JyZWhVcEZaZUFHYTkifSwi"
     "a2lkIjoiZWNkaC1wLTM4NCJ9.xocc7uI7twW8puzUnP1cThWa6b23PGXo5UakBt7xTkwj_rxx02h0lg.h3DrcwtdqIt-D-EX"
     ".i5QBFdmE1DRDQogqOcL4iQ.NJ_ywGX-2LVHaQN-cPKoYA"},
    {"ECDH-ES+A128KW", "A128CBC-HS256", _JOSE_TEST_ECDH_ES_KID_P256,
     "eyJhbGciOiJFQ0RILUVTK0ExMjhLVyIsImVuYyI6IkExMjhDQkMtSFMyNTYiLCJlcGsiOnsiY3J2IjoiUC0yNTYiLCJrdHki"
     "OiJFQyIsIngiOiJsVF8xQUJNM2gzZjNCbEZick5yanRLNVpDSlVkX0lLSG9FNlk2V0NLaGxJIiwieSI6Inhrb0ZTU3dGREdP"
     "Z3E2eFhCQnA5QlNReDA4b0VvN1RHWEh1Z1VRbHoxVjAifSwia2lkIjoiZWNkaC1wLTI1NiJ9.CydFeX0y06ukImMlD783kkL"
     "J9qC0Yrn0pkuNnBxawzMyLtnKnwhCow.n6vQM87xdQvB4X17JVoXwA.WMy9L_FmBPlEf-0Q7YYoOuzo4VwbPWZUz_hN0d_cC"
     "r0.GdvXKNE04BDYhjFpaDUE_g"},
    {"ECDH-ES+A192KW", "A192CBC-HS384", _JOSE_TEST_ECDH_ES_KID_P521,
     "eyJhbGciOiJFQ0RILUVTK0ExOTJLVyIsImVuYyI6IkExOTJDQkMtSFMzODQiLCJlcGsiOnsiY3J2IjoiUC01MjEiLCJrdHki"
     "OiJFQyIsIngiOiJBTVA3VlV2TGpDNE9OOTQ1ZEE5WjNQUzd5THBzZ3lla25Yd3hURlFFSVBiY3ZXMHpMQ3QxQkRtUWI2a0tt"
     "ZHhvT2s2dUhvNFFKVjRjVXplcTBQODZaS0diIiwieSI6IkFWUjNxcFRzUVJBbjZzaFQwQ3l3VmVaVmZWc3k5Sm1FY21tcGdM"
     "d256SkZ2cThRbUhKajZaQmxzTldCcHFqMWVIVGpTeDFiamhpZWF3T0JrZWVQYXNUUGwifSwia2lkIjoiZWNkaC1wLTUyMSJ9"
     ".RTSTdpjnbGImRKDc6ObHGAmIguOCPCfMnCPlOCY95OeejErck_oFkKs7QNse3aT_5ECJuYAg4Is.ff3vbGgZpbMQ-tA5k_9"
     "PAQ.Wb0md3h5i1sn1znnOC_yqNCYDsmMz13LLf62-jifDwQ.Cmf8nKimUwVaMtkuNnj326Y2vw3NJK_Y"},
    {"ECDH-ES", "A256GCM", _JOSE_TEST_ECDH_ES_KID_P256,
     "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTI1NkdDTSIsImVwayI6eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6Ik1h"
     "TGN1OGxOZ3dSXzE2NF9WY0pNbm9CNkdZSkN2RnhOaEpUaTg2dVFtYTQiLCJ5IjoiV1NHRzV0Tko3aW96S3R0Ty1TMm5LY3Z1"
     "VDROaWU0cFdNSWhrUjlJNzRqTSJ9LCJraWQiOiJlY2RoLXAtMjU2In0..eNmgqqXItHrHHKLl.s8pXKpvpRF369-IuLYnjMQ"
     ".XrLzRMJTyrAgqt4zKjRu-Q"},
    {"ECDH-ES", "A128CBC-HS256", _JOSE_TEST_ECDH_ES_KID_P384,
     "eyJhbGciOiJFQ0RILUVTIiwiZW5jIjoiQTEyOENCQy1IUzI1NiIsImVwayI6eyJjcnYiOiJQLTM4NCIsImt0eSI6IkVDIiwi"
     "eCI6IkRiRDFUTnItc3g3NE1Ia3Y1V3c5VnR2STFKM0VwRkl3Y0NJdjFDMmhXOVU5ekVYaWJoRkdVNFlmaDVFVl80dFgiLCJ5"
     "IjoiRVF3NGFsaC1rd19uUUJzbENINzdkM3ltTkoxdDBEQmZUUmMtM28xbXJMVGlid3Fib0tFQnd5QWlLb2JFVF80biJ9LCJr"
     "aWQiOiJlY2RoLXAtMzg0In0..8iAnaBRhLPn_Qoqdes1ZkQ.aqp-aP3YG_6QT83b1cfD9HvKnr7BC58P2jOa5dFAEHM.DDcC"
     "sErgiU2GhQdQGQEvFg"}};

static apr_hash_t *_jose_test_ecdh_es_keys_get(apr_pool_t *pool) {
	oidc_jose_error_t err;
	apr_hash_t *keys = apr_hash_make(pool);
	for (size_t i = 0; i < sizeof(_jose_test_ecdh_es_keys) / sizeof(_jose_test_ecdh_es_keys[0]); i++) {
		oidc_jwk_t *jwk = NULL;
		_jose_test_jwk_parse(pool, _jose_test_ecdh_es_keys[i], &jwk, &err);
		apr_hash_set(keys, jwk->kid, APR_HASH_KEY_STRING, jwk);
	}
	return keys;
}

START_TEST(test_jwe_decrypt_ecdh_es) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const apr_byte_t expected = _jose_test_ecdh_es_expected();
	apr_hash_t *keys = _jose_test_ecdh_es_keys_get(pool);

	for (size_t i = 0; i < sizeof(_jose_test_ecdh_es_vectors) / sizeof(_jose_test_ecdh_es_vectors[0]); i++) {
		const _jose_test_ecdh_es_vector_t *v = &_jose_test_ecdh_es_vectors[i];
		char *plaintext = NULL;
		int plaintext_len = 0;
		_oidc_memset(&err, 0, sizeof(err));
		const apr_byte_t rv = oidc_jose_jwe_decrypt(pool, v->jwe, keys, &plaintext, &plaintext_len, &err, TRUE);
		ck_assert_msg(rv == expected, "%s/%s with cjose %s: %s", v->alg, v->enc, cjose_version(), err.text);

		if (expected) {
			ck_assert_int_eq(plaintext_len, (int)_oidc_strlen(_JOSE_TEST_ECDH_ES_PLAINTEXT));
			ck_assert_str_eq(plaintext, _JOSE_TEST_ECDH_ES_PLAINTEXT);
			continue;
		}

		/* refused: a Key Wrap variant because cjose does not import it, and direct ECDH-ES, which cjose has
		 * implemented since 0.6.0, because it is not one of the algorithms that are decrypted then; either
		 * is reported as what it is and not as a signed JWT that could not be imported */
		ck_assert_ptr_null(plaintext);
		const char *reason = "unsupported JWE \"alg\" value";
		ck_assert_msg(_oidc_strstr(err.text, reason) != NULL, "%s/%s: %s", v->alg, v->enc, err.text);
		oidc_jwt_t *jwt = NULL;
		_oidc_memset(&err, 0, sizeof(err));
		ck_assert_int_eq(oidc_jose_jwt_parse(pool, v->jwe, &jwt, keys, FALSE, &err), FALSE);
		ck_assert_msg(_oidc_strstr(err.text, reason) != NULL, "%s/%s: %s", v->alg, v->enc, err.text);
	}

	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

/* return a copy of a compact serialization in which the first character of the n-th part is replaced */
static char *_jose_test_modify_part(apr_pool_t *pool, const char *compact, int n) {
	char *copy = apr_pstrdup(pool, compact);
	char *p = copy;
	for (int i = 0; i < n; i++) {
		p = strchr(p, '.');
		ck_assert_ptr_nonnull(p);
		p++;
	}
	*p = (*p == 'A') ? 'B' : 'A';
	return copy;
}

/*
 * what must not decrypt with a build that supports ECDH-ES; without that support nothing does, so that the
 * assertions hold regardless
 */
START_TEST(test_jwe_decrypt_ecdh_es_negatives) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	/* ECDH-ES+A256KW to the P-256 key and direct ECDH-ES to that same key */
	const _jose_test_ecdh_es_vector_t *kw = &_jose_test_ecdh_es_vectors[0];
	const _jose_test_ecdh_es_vector_t *direct = &_jose_test_ecdh_es_vectors[4];
	const _jose_test_ecdh_es_vector_t *both[] = {kw, direct};
	char *plaintext = NULL;
	int plaintext_len = 0;
	oidc_jwk_t *jwk = NULL;

	ck_assert_str_eq(kw->alg, "ECDH-ES+A256KW");
	ck_assert_str_eq(direct->alg, "ECDH-ES");
	ck_assert_str_eq(kw->kid, direct->kid);

	for (size_t i = 0; i < sizeof(both) / sizeof(both[0]); i++) {
		const _jose_test_ecdh_es_vector_t *v = both[i];

		/* a key of the right type and on the right curve that the JWE is not encrypted to */
		apr_hash_t *keys = apr_hash_make(pool);
		_jose_test_jwk_parse(pool, _jose_test_ecdh_es_other_p256, &jwk, &err);
		apr_hash_set(keys, v->kid, APR_HASH_KEY_STRING, jwk);
		ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, v->jwe, keys, &plaintext, &plaintext_len, &err, TRUE),
				 FALSE);
		oidc_jose_jwk_list_destroy_hash(keys);

		/* a key on another curve */
		keys = apr_hash_make(pool);
		_jose_test_jwk_parse(pool, _jose_test_ecdh_es_keys[1], &jwk, &err);
		apr_hash_set(keys, v->kid, APR_HASH_KEY_STRING, jwk);
		ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, v->jwe, keys, &plaintext, &plaintext_len, &err, TRUE),
				 FALSE);
		oidc_jose_jwk_list_destroy_hash(keys);

		/* a key of another type */
		oidc_jwk_t *rsa_pub = NULL;
		oidc_jwk_t *rsa = NULL;
		_jose_test_build_jwe(pool, &rsa_pub, &rsa);
		keys = apr_hash_make(pool);
		apr_hash_set(keys, v->kid, APR_HASH_KEY_STRING, rsa);
		_oidc_memset(&err, 0, sizeof(err));
		ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, v->jwe, keys, &plaintext, &plaintext_len, &err, TRUE),
				 FALSE);
		if (_jose_test_ecdh_es_expected())
			ck_assert_msg(_oidc_strstr(err.text, "does not match the JWE \"alg\" header") != NULL, "%s",
				      err.text);
		oidc_jose_jwk_list_destroy_hash(keys);

		/* the right key, when that is for signatures only */
		keys = apr_hash_make(pool);
		_jose_test_jwk_parse(pool, _jose_test_ecdh_es_keys[0], &jwk, &err);
		jwk->use = apr_pstrdup(pool, OIDC_JOSE_JWK_SIG_STR);
		apr_hash_set(keys, v->kid, APR_HASH_KEY_STRING, jwk);
		_oidc_memset(&err, 0, sizeof(err));
		ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, v->jwe, keys, &plaintext, &plaintext_len, &err, TRUE),
				 FALSE);
		if (_jose_test_ecdh_es_expected())
			ck_assert_msg(_oidc_strstr(err.text, "non-encryption") != NULL, "%s", err.text);

		/* the right key and a wrapped key, an Initialization Vector, a ciphertext or an Authentication Tag
		 * that was modified; direct ECDH-ES has no wrapped key to modify */
		jwk->use = NULL;
		for (int part = (v == direct) ? 2 : 1; part <= 4; part++) {
			const char *modified = _jose_test_modify_part(pool, v->jwe, part);
			ck_assert_msg(oidc_jose_jwe_decrypt(pool, modified, keys, &plaintext, &plaintext_len, &err,
							    TRUE) == FALSE,
				      "%s: modified part %d decrypts", v->alg, part);
		}
		oidc_jose_jwk_list_destroy_hash(keys);
	}
}
END_TEST

/*
 * the other direction, which is what encrypting a request object to an EC key of the provider takes, and an
 * encrypted ID token: a signed JWT inside a JWE, parsed in a single call
 */
START_TEST(test_jwe_encrypt_decrypt_ecdh_es) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	apr_hash_t *keys = _jose_test_ecdh_es_keys_get(pool);
	const oidc_jwk_t *ec = apr_hash_get(keys, _JOSE_TEST_ECDH_ES_KID_P256, APR_HASH_KEY_STRING);
	unsigned char secret[32];
	char *plaintext = NULL;
	int plaintext_len = 0;

	/* nothing to encrypt with: test_jose_ecdh_es_supported asserts that the algorithms are not offered */
	if (_jose_test_ecdh_es_expected() == FALSE) {
		oidc_jose_jwk_list_destroy_hash(keys);
		return;
	}

	for (size_t i = 0; i < sizeof(_jose_test_ecdh_es_algs) / sizeof(_jose_test_ecdh_es_algs[0]); i++) {
		char *serialized = NULL;
		oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, 1, 0);
		jwe->header.alg = apr_pstrdup(pool, _jose_test_ecdh_es_algs[i]);
		jwe->header.enc = apr_pstrdup(pool, CJOSE_HDR_ENC_A256GCM);
		jwe->header.kid = apr_pstrdup(pool, ec->kid);
		ck_assert_msg(oidc_jose_jwe_encrypt(pool, jwe, ec, _JOSE_TEST_ECDH_ES_PLAINTEXT,
						    (int)_oidc_strlen(_JOSE_TEST_ECDH_ES_PLAINTEXT), &serialized,
						    &err) == TRUE,
			      "%s: %s", _jose_test_ecdh_es_algs[i], err.text);
		oidc_jose_jwt_destroy(jwe);
		plaintext = NULL;
		ck_assert_msg(oidc_jose_jwe_decrypt(pool, serialized, keys, &plaintext, &plaintext_len, &err, TRUE) ==
				  TRUE,
			      "%s: %s", _jose_test_ecdh_es_algs[i], err.text);
		ck_assert_str_eq(plaintext, _JOSE_TEST_ECDH_ES_PLAINTEXT);
	}

	for (int i = 0; i < 32; i++)
		secret[i] = (unsigned char)(i + 1);
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, "hskid", secret, sizeof(secret), TRUE, &err);
	ck_assert_ptr_nonnull(sym);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, 1, 1);
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("https://idp.example.com"));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_HS256);
	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, sym, FALSE, &err), TRUE);
	const char *s_jwt = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(s_jwt);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_destroy(sym);

	char *s_jwe = NULL;
	oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, 1, 0);
	jwe->header.alg = apr_pstrdup(pool, "ECDH-ES+A256KW");
	jwe->header.enc = apr_pstrdup(pool, CJOSE_HDR_ENC_A256CBC_HS512);
	jwe->header.kid = apr_pstrdup(pool, ec->kid);
	ck_assert_int_eq(oidc_jose_jwe_encrypt(pool, jwe, ec, s_jwt, (int)_oidc_strlen(s_jwt), &s_jwe, &err), TRUE);
	oidc_jose_jwt_destroy(jwe);

	oidc_jwt_t *parsed = NULL;
	ck_assert_msg(oidc_jose_jwt_parse(pool, s_jwe, &parsed, keys, FALSE, &err) == TRUE, "%s", err.text);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(parsed->payload.value.json, "iss")),
			 "https://idp.example.com");
	oidc_jose_jwt_destroy(parsed);

	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

/*
 * a JWE that cjose cannot import is reported as such, with the "alg" or the "enc" that is not supported, and
 * not passed on for an attempt to import it as a signed JWT, which reported no more than an invalid argument
 */
START_TEST(test_jwe_import_error) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	apr_hash_t *keys = apr_hash_make(pool);
	oidc_jwt_t *jwt = NULL;
	char *plaintext = NULL;
	int plaintext_len = 0;

	/* {"alg":"XYZ","enc":"A256GCM"} */
	_oidc_memset(&err, 0, sizeof(err));
	ck_assert_int_eq(
	    oidc_jose_jwt_parse(pool, "eyJhbGciOiJYWVoiLCJlbmMiOiJBMjU2R0NNIn0.YQ.YQ.YQ.YQ", &jwt, keys, FALSE, &err),
	    FALSE);
	ck_assert_ptr_null(jwt);
	ck_assert_msg(_oidc_strstr(err.text, "unsupported JWE \"alg\" value \"XYZ\"") == err.text, "%s", err.text);
	ck_assert_ptr_nonnull(_oidc_strstr(err.text, cjose_version()));
	ck_assert_ptr_null(_oidc_strstr(err.text, "cjose_jws_import"));

	/* {"alg":"dir","enc":"XYZ"} */
	_oidc_memset(&err, 0, sizeof(err));
	ck_assert_int_eq(
	    oidc_jose_jwt_parse(pool, "eyJhbGciOiJkaXIiLCJlbmMiOiJYWVoifQ..YQ.YQ.YQ", &jwt, keys, FALSE, &err), FALSE);
	ck_assert_msg(_oidc_strstr(err.text, "unsupported JWE \"enc\" value \"XYZ\"") == err.text, "%s", err.text);

	/* {"alg":"dir","enc":"A256GCM"} and an Initialization Vector that is not base64url encoded: both are
	 * supported, so that neither is blamed */
	_oidc_memset(&err, 0, sizeof(err));
	ck_assert_int_eq(
	    oidc_jose_jwt_parse(pool, "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..!!.YQ.YQ", &jwt, keys, FALSE, &err),
	    FALSE);
	ck_assert_msg(_oidc_strstr(err.text, "cjose_jwe_import failed") == err.text, "%s", err.text);

	/* five parts without a header to look into */
	_oidc_memset(&err, 0, sizeof(err));
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, "a.b.c.d.e", keys, &plaintext, &plaintext_len, &err, FALSE),
			 FALSE);
	ck_assert_ptr_null(plaintext);
	ck_assert_msg(_oidc_strstr(err.text, "cjose_jwe_import failed") == err.text, "%s", err.text);

	/* three parts are not a JWE and are still passed on, unless a JWE is what must be there */
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, "a.b.c", keys, &plaintext, &plaintext_len, &err, FALSE), TRUE);
	ck_assert_str_eq(plaintext, "a.b.c");
	plaintext = NULL;
	_oidc_memset(&err, 0, sizeof(err));
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, "a.b.c", keys, &plaintext, &plaintext_len, &err, TRUE), FALSE);
	ck_assert_ptr_null(plaintext);
	ck_assert_msg(_oidc_strstr(err.text, "cjose_jwe_import failed") == err.text, "%s", err.text);
}
END_TEST

START_TEST(test_jose_hash_bytes) {
	apr_pool_t *pool = oidc_test_pool_get();
	unsigned char *out = NULL;
	unsigned int out_len = 0;
	oidc_jose_error_t err;

	ck_assert_msg(oidc_jose_hash_bytes(pool, OIDC_JOSE_ALG_SHA256, (const unsigned char *)"abc", 3, &out, &out_len,
					   &err) == TRUE,
		      "oidc_jose_hash_bytes failed");
	ck_assert_msg(out != NULL, "hash output is NULL");
	ck_assert_msg((int)out_len == oidc_jose_hash_length(CJOSE_HDR_ALG_RS256), "hash length mismatch");
}
END_TEST

START_TEST(test_jwk_json_parse_and_jwks) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const char *dir = oidc_test_srcdir();
	char *pub_path = apr_psprintf(pool, "%s/public.pem", dir);

	oidc_jwk_t *pub = NULL;
	if (oidc_jose_jwk_parse_pem_public_key(pool, NULL, pub_path, &pub, &err) != TRUE) {
		char *e = oidc_jose_e2s(pool, err);
		ck_abort_msg("oidc_jose_jwk_parse_pem_public_key failed: %s", e);
	}
	ck_assert_ptr_nonnull(pub);

	char *s_json = NULL;
	ck_assert_msg(oidc_jose_jwk_to_json(pool, pub, &s_json, &err) == TRUE, "oidc_jose_jwk_to_json failed");
	oidc_jose_jwk_destroy(pub);
	json_error_t je;
	oidc_json_t *j = json_loads(s_json, 0, &je);
	ck_assert_ptr_nonnull(j);

	oidc_jwk_t *parsed = oidc_jose_jwk_parse(pool, j, &err);
	ck_assert_ptr_nonnull(parsed);
	ck_assert_ptr_nonnull(parsed->kid);
	oidc_jose_jwk_destroy(parsed);

	ck_assert_msg(oidc_jose_is_jwk(j) == TRUE, "oidc_jose_is_jwk false for JWK json");

	oidc_json_t *jwks = oidc_json_object();
	oidc_json_t *arr = oidc_json_array();
	oidc_json_array_append_new(arr, oidc_json_deep_copy(j));
	oidc_json_array_append_new(arr, oidc_json_deep_copy(j));
	oidc_json_object_set_new(jwks, "keys", arr);
	apr_array_header_t *jwk_list = NULL;
	ck_assert_msg(oidc_jose_jwks_parse_json(pool, jwks, &jwk_list, &err) == TRUE,
		      "oidc_jose_jwks_parse_json failed");
	ck_assert_msg(jwk_list != NULL && jwk_list->nelts == 2, "jwks parse returned wrong number of keys");
	ck_assert_msg(oidc_jose_is_jwks(jwks) == TRUE, "oidc_jose_is_jwks false for jwks json");

	oidc_json_decref(j);
	oidc_json_decref(jwks);
	oidc_jose_jwk_list_destroy(jwk_list);
}
END_TEST

/* the certificate of the example in RFC 7517, appendix B */
static const char *const _jose_test_x5c_cert =
    "MIIDQjCCAiqgAwIBAgIGATz/"
    "FuLiMA0GCSqGSIb3DQEBBQUAMGIxCzAJBgNVBAYTAlVTMQswCQYDVQQIEwJDTzEPMA0GA1UEBxMGRGVudmVyMRwwGgYDVQQKExNQaW5nIE"
    "lkZW50aXR5IENvcnAuMRcwFQYDVQQDEw5CcmlhbiBDYW1wYmVsbDAeFw0xMzAyMjEyMzI5MTVaFw0xODA4MTQyMjI5MTVaMGIxCzAJBgNV"
    "BAYTAlVTMQswCQYDVQQIEwJDTzEPMA0GA1UEBxMGRGVudmVyMRwwGgYDVQQKExNQaW5nIElkZW50aXR5IENvcnAuMRcwFQYDVQQDEw5Ccm"
    "lhbiBDYW1wYmVsbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAL64zn8/QnHYMeZ0LncoXaEde1fiLm1jHjmQsF/"
    "449IYALM9if6amFtPDy2yvz3YlRij66s5gyLCyO7ANuVRJx1NbgizcAblIgjtdf/u3WG7K+IiZhtELto/"
    "A7Fck9Ws6SQvzRvOE8uSirYbgmj6He4iO8NCyvaK0jIQRMMGQwsU1quGmFgHIXPLfnpnfajr1rVTAwtgV5LEZ4Iel+W1GC8ugMhyr4/"
    "p1MtcIM42EA8BzE6ZQqC7VPqPvEjZ2dbZkaBhPbiZAS3YeYBRDWm1p1OZtWamT3cEvqqPpnjL1XyW+"
    "oyVVkaZdklLQp2Btgt9qr21m42f4wTw+"
    "Xrp6rCKNb0CAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAh8zGlfSlcI0o3rYDPBB07aXNswb4ECNIKG0CETTUxmXl9KUL+"
    "9gGlqCz5iWLOgWsnrcKcY0vXPG9J1r9AqBNTqNgHq2G03X09266X5CpOe1zFo+"
    "Owb1zxtp3PehFdfQJ610CDLEaS9V9Rqp17hCyybEpOGVwe8fnk+fbEL2Bo3UPGrpsHzUoaGpDftmWssZkhpBJKVMJyf/"
    "RuP2SmmaIzmnw9JiSlYhzo4tpzd5rFXhjRbg4zW9C+2qok+2+qDM1iJ684gPHMIY8aLWrdgQTxkumGmTqgawR+"
    "N5MDtdPTEQ0XfIBc2cJEUyMTY5MPvACWpkA6SdS4xSvdXK3IVfOWA==";

START_TEST(test_jwk_json_x5c_parse) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jwk_t *jwk = NULL;
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	json_error_t json_err = {0, 0, 0, {'\0'}, {'\0'}};

	// https://datatracker.ietf.org/doc/html/rfc7517#appendix-, n and e removed, the chain of one certificate
	// made one of two
	const char *s_json = apr_psprintf(
	    pool, "{\"kty\":\"RSA\",\"use\":\"sig\",\"alg\":\"RS256\",\"kid\":\"1b94c\",\"x5c\":[\"%s\",\"%s\"]}",
	    _jose_test_x5c_cert, _jose_test_x5c_cert);

	oidc_json_t *j = json_loads(s_json, 0, &json_err);
	ck_assert_ptr_nonnull(j);
	ck_assert_int_eq(oidc_jose_is_jwk(j), TRUE);

	jwk = oidc_jose_jwk_parse(pool, j, &err);
	ck_assert_msg(jwk != NULL, "oidc_jose_jwk_parse failed: %s", oidc_jose_e2s(pool, err));
	ck_assert_ptr_nonnull(jwk->kid);
	ck_assert_str_eq(jwk->use, "sig");
	ck_assert_str_eq(jwk->alg, "RS256");
	ck_assert_int_eq(jwk->x5c->nelts, 2);
	oidc_json_decref(j);

	/* and they are what it is written as */
	char *s_out = NULL;
	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwk, &s_out, &err), TRUE);
	j = json_loads(s_out, 0, &json_err);
	ck_assert_ptr_nonnull(j);
	ck_assert_str_eq(json_string_value(json_object_get(j, "use")), "sig");
	ck_assert_str_eq(json_string_value(json_object_get(j, "alg")), "RS256");
	ck_assert_uint_eq(json_array_size(json_object_get(j, "x5c")), 2);
	oidc_jose_jwk_destroy(jwk);

	/* an empty chain is not written: RFC 7517 has the key in the first certificate */
	json_object_set_new(j, "x5c", json_array());
	jwk = oidc_jose_jwk_parse(pool, j, &err);
	ck_assert_msg(jwk != NULL, "oidc_jose_jwk_parse failed: %s", oidc_jose_e2s(pool, err));
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwk, &s_out, &err), TRUE);
	j = json_loads(s_out, 0, &json_err);
	ck_assert_ptr_nonnull(j);
	ck_assert_ptr_null(json_object_get(j, "x5c"));
	oidc_json_decref(j);
	oidc_jose_jwk_destroy(jwk);
}
END_TEST

/* an EC key can be given by its certificate alone too */
START_TEST(test_jwk_json_x5c_parse_ec) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	oidc_jwk_t *cert = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_pem_public_key(
			     pool, NULL, apr_psprintf(pool, "%s/eccert.pem", oidc_test_srcdir()), &cert, &err),
			 TRUE);
	ck_assert_int_eq(cert->x5c->nelts, 1);

	oidc_json_t *j = json_pack("{s:s,s:s,s:[s]}", "kty", "EC", "kid", "ec-x5c", "x5c",
				   APR_ARRAY_IDX(cert->x5c, 0, const char *));
	oidc_jwk_t *jwk = oidc_jose_jwk_parse(pool, j, &err);
	ck_assert_msg(jwk != NULL, "oidc_jose_jwk_parse failed: %s", oidc_jose_e2s(pool, err));
	ck_assert_int_eq(jwk->kty, OIDC_JOSE_JWK_KTY_EC);
	ck_assert_str_eq(oidc_jose_jwk_default_jws_alg(jwk), "ES512");

	oidc_json_decref(j);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwk_destroy(cert);
}
END_TEST

START_TEST(test_jwk_public_key_parse) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	oidc_jwk_t *jwk = NULL, *jwkCert = NULL;
	BIO *input = NULL, *inputCert = NULL;
	char *json = NULL;
	apr_byte_t isPrivateKey = FALSE;

	char publicKeyFile[512];
	char certificateFile[512];
	char ecCertificateFile[512];
	const char *dir = oidc_test_srcdir();
	snprintf(publicKeyFile, 512, "%s/%s", dir, "/public.pem");
	snprintf(certificateFile, 512, "%s/%s", dir, "/certificate.pem");
	snprintf(ecCertificateFile, 512, "%s/%s", dir, "/eccert.pem");

	input = BIO_new(BIO_s_file());
	ck_assert_ptr_nonnull(input);
	ck_assert_int_eq(BIO_read_filename(input, publicKeyFile), 1);
	ck_assert_int_eq(oidc_jose_jwk_pem_bio_to_jwk(pool, input, NULL, &jwk, isPrivateKey, &err), TRUE);
	BIO_free(input);

	inputCert = BIO_new(BIO_s_file());
	ck_assert_ptr_nonnull(inputCert);
	ck_assert_int_eq(BIO_read_filename(inputCert, certificateFile), 1);
	apr_byte_t rv = oidc_jose_jwk_pem_bio_to_jwk(pool, inputCert, NULL, &jwkCert, isPrivateKey, &err);
	ck_assert_msg(rv == TRUE, "oidc_jose_jwk_pem_bio_to_jwk failed: %s\n", oidc_jose_e2s(pool, err));
	BIO_free(inputCert);

	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwk, &json, &err), TRUE);
	ck_assert_str_eq(
	    json,
	    "{\"kty\":\"RSA\",\"kid\":\"IbLjLR7-C1q0-ypkueZxGIJwBQNaLg46DZMpnPW1kps\",\"e\":\"AQAB\",\"n\":"
	    "\"iGeTXbfV5bMppx7o7qMLCuVIKqbBa_qOzBiNNpe0K8rjg7-1z9GCuSlqbZtM0_5BQ6bGonnSPD--"
	    "PowhFdivS4WNA33O0Kl1tQ0wdH3TOnwueIO9ahfW4q0BGFvMObneK-tjwiNMj1l-cZt8pvuS-3LtTWIzC-"
	    "hTZM4caUmy5olm5PVdmru6C6V5rxkbYBPITFSzl5mpuo_C6RV_MYRwAh60ghs2OEvIWDrJkZnYaF7sjHC9j-"
	    "4kfcM5oY7Zhg8KuHyloudYNzlqjVAPd0MbkLkh1pa8fmHsnN6cgfXYtFK7Z8WjYDUAhTH1JjZCVSFN55A-51dgD4cQNzieLEEkJw\"}");
	oidc_jose_jwk_destroy(jwk);

	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwkCert, &json, &err), TRUE);
	ck_assert_str_eq(
	    json, "{\"kty\":\"RSA\",\"kid\":\"IbLjLR7-C1q0-ypkueZxGIJwBQNaLg46DZMpnPW1kps\",\"e\":\"AQAB\",\"n\":"
		  "\"iGeTXbfV5bMppx7o7qMLCuVIKqbBa_qOzBiNNpe0K8rjg7-1z9GCuSlqbZtM0_5BQ6bGonnSPD--"
		  "PowhFdivS4WNA33O0Kl1tQ0wdH3TOnwueIO9ahfW4q0BGFvMObneK-tjwiNMj1l-cZt8pvuS-3LtTWIzC-"
		  "hTZM4caUmy5olm5PVdmru6C6V5rxkbYBPITFSzl5mpuo_C6RV_MYRwAh60ghs2OEvIWDrJkZnYaF7sjHC9j-"
		  "4kfcM5oY7Zhg8KuHyloudYNzlqjVAPd0MbkLkh1pa8fmHsnN6cgfXYtFK7Z8WjYDUAhTH1JjZCVSFN55A-"
		  "51dgD4cQNzieLEEkJw\",\"x5c\":[\"MIICnTCCAYUCBgFuk1+"
		  "FLDANBgkqhkiG9w0BAQsFADASMRAwDgYDVQQDDAd2aW5jZW50MB4XDTE5MTEyMjEzNDcyMVoXDTI5MTEyMjEzNDkwMVowEj"
		  "EQMA4GA1UEAwwHdmluY2VudDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAIhnk1231eWzKace6O6jCwrlSCqmw"
		  "Wv6jswYjTaXtCvK44O/tc/Rgrkpam2bTNP+QUOmxqJ50jw/"
		  "vj6MIRXYr0uFjQN9ztCpdbUNMHR90zp8LniDvWoX1uKtARhbzDm53ivrY8IjTI9ZfnGbfKb7kvty7U1iMwvoU2TOHGlJsua"
		  "JZuT1XZq7ugulea8ZG2ATyExUs5eZqbqPwukVfzGEcAIetIIbNjhLyFg6yZGZ2Ghe7IxwvY/"
		  "uJH3DOaGO2YYPCrh8paLnWDc5ao1QD3dDG5C5IdaWvH5h7JzenIH12LRSu2fFo2A1AIUx9SY2QlUhTeeQPudXYA+"
		  "HEDc4nixBJCcCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAfAo40il4qw7DfOkke0p1ZFAgLQQS3J5hYNDSRvVv+vxkk9o/"
		  "N++zTMoHbfcDcU5BdVH6Qsr/12PXPX7Ur5WYDq+bWGAK3MAaGtZlmycFeVhoVRfab4TUWUy43H3VyFUNqjGRAVJ/"
		  "VD1RW3fJ18KrQTN2fcKSd88Jqt5TvjROKghq95+8BQtlhrR/"
		  "sQVrjgYwc+eU9ljWI56MQXbpHstl9IewMXnusSPxKRTbutjaxzKaoXRTUncPL6ga0SSxOTdKksM4ZYpPnq0B93silb+"
		  "0qs8aJraGzjAmLE30opfufP+roth19VJxAfYsW5mgAmXP9kEAF+iWB8FB4/"
		  "Q4noNG8Q==\"],\"x5t#S256\":\"hMVJ55Mqi4uAQIztPKUmL2MSfy6iN1Lr3J1CNGAIBms\",\"x5t\":\"0oN6Bx-"
		  "eh6VAmNw1I7o3Dd9JPwE\"}");
	oidc_jose_jwk_destroy(jwkCert);

	inputCert = BIO_new(BIO_s_file());
	ck_assert_ptr_nonnull(inputCert);
	ck_assert_int_eq(BIO_read_filename(inputCert, ecCertificateFile), 1);
	ck_assert_int_eq(oidc_jose_jwk_pem_bio_to_jwk(pool, inputCert, NULL, &jwkCert, isPrivateKey, &err), TRUE);
	BIO_free(inputCert);

	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwkCert, &json, &err), TRUE);
	ck_assert_str_eq(
	    json,
	    "{\"kty\":\"EC\",\"kid\":\"-THDTumMGazABrYTb8xJoYOK2OPiWmho3D-nPC1dSYg\",\"crv\":\"P-521\",\"x\":"
	    "\"AR6Eh9VhdLEA-rm5WR0_T0LjKysJuBkSoXaR8GjphHvoOTrljcACRsVlTES9FMkbxbNEs4JdxPgPJl9G-e9WEJTe\",\"y\":"
	    "\"AammgflZaJuSdycK_ccUXkSXjNQd8NsqJuv9LFpk5Ys1OAiirWm6uktXG8ALNSxSffcurBq8zqZyZ141dV6qSzKQ\",\"x5c\":["
	    "\"MIICBDCCAWagAwIBAgIUdYpkXaCal7IwjHix3n1PP9/"
	    "O6OcwCgYIKoZIzj0EAwIwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTIzMDMyMzIwNDU1MFoXDTMzMDMyMDIwNDU1MFowFDESMBAGA1UEA"
	    "wwJbG9jYWxob3N0MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQBHoSH1WF0sQD6ublZHT9PQuMrKwm4GRKhdpHwaOmEe+"
	    "g5OuWNwAJGxWVMRL0UyRvFs0Szgl3E+A8mX0b571YQlN4BqaaB+Vlom5J3Jwr9xxReRJeM1B3w2yom6/"
	    "0sWmTlizU4CKKtabq6S1cbwAs1LFJ99y6sGrzOpnJnXjV1XqpLMpCjUzBRMB0GA1UdDgQWBBTKfLLXyRVQpnXFf19Bs7eXRPlRmzAfBgNV"
	    "HSMEGDAWgBTKfLLXyRVQpnXFf19Bs7eXRPlRmzAPBgNVHRMBAf8EBTADAQH/"
	    "MAoGCCqGSM49BAMCA4GLADCBhwJBGkoifMDYwsSLSmnnVdFftqTwxrjdgrtPMRzetz/w/"
	    "D9KkM4Mlufgv5jBXuWcEiP9ray2ZgAGhdkvoOfsc8g1l6ICQgEJ+"
	    "9R5K2WKlDTEydmiHiSYQHSVyS61PFskm537AqrLVSRu80Sezu2W4m8IF2UbbRZiUPaHPIx9Xe3GdpqIEmPFfA==\"],\"x5t#S256\":"
	    "\"yCl_u4GL5GrTkf8xvqdF2aixUIhjDdsMFhLUz7O6gVA\",\"x5t\":\"waxmjjAAhxGY5XvH6ufxVxwYGDw\"}");
	oidc_jose_jwk_destroy(jwkCert);
}
END_TEST

START_TEST(test_jwk_private_key_parse) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	oidc_jwk_t *jwk = NULL;
	BIO *input = NULL;
	char *json = NULL;
	apr_byte_t isPrivateKey = TRUE;

	char rsaPrivateKeyFile[512];
	char ecPrivateKeyFile[512];

	const char *dir = oidc_test_srcdir();
	snprintf(rsaPrivateKeyFile, 512, "%s/%s", dir, "/private.pem");
	snprintf(ecPrivateKeyFile, 512, "%s/%s", dir, "/ecpriv.key");

	input = BIO_new(BIO_s_file());
	ck_assert_ptr_nonnull(input);
	ck_assert_int_eq(BIO_read_filename(input, rsaPrivateKeyFile), 1);
	ck_assert_int_eq(oidc_jose_jwk_pem_bio_to_jwk(pool, input, NULL, &jwk, isPrivateKey, &err), TRUE);
	BIO_free(input);

	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwk, &json, &err), TRUE);
	ck_assert_str_eq(
	    json,
	    "{\"kty\":\"RSA\",\"kid\":\"IbLjLR7-C1q0-ypkueZxGIJwBQNaLg46DZMpnPW1kps\",\"e\":\"AQAB\",\"n\":"
	    "\"iGeTXbfV5bMppx7o7qMLCuVIKqbBa_qOzBiNNpe0K8rjg7-1z9GCuSlqbZtM0_5BQ6bGonnSPD--"
	    "PowhFdivS4WNA33O0Kl1tQ0wdH3TOnwueIO9ahfW4q0BGFvMObneK-tjwiNMj1l-cZt8pvuS-3LtTWIzC-"
	    "hTZM4caUmy5olm5PVdmru6C6V5rxkbYBPITFSzl5mpuo_C6RV_MYRwAh60ghs2OEvIWDrJkZnYaF7sjHC9j-"
	    "4kfcM5oY7Zhg8KuHyloudYNzlqjVAPd0MbkLkh1pa8fmHsnN6cgfXYtFK7Z8WjYDUAhTH1JjZCVSFN55A-51dgD4cQNzieLEEkJw\","
	    "\"d\":\"Xc9d-kZERQVC0Dzh1b0sCwJE75Bf1fMr4hHAjJsovjV641ElqRdd4Borp9X2sJVcLTq1wWgmvmjYXgvhdTTg2f-"
	    "vS4dqhPcGjM3VVUhzzPU6wIdZ7W0XzC1PY4E-ozTBJ1Nr-EhujuftnhRhVjYOkAAqU94FXVsaf2mBAKg-"
	    "8WzrWx2MeWjfLcE79DmSL9Iw2areKVRGlKddIIPnHb-Mw9HB7ZCyVTC1v5sqhQPy6qPo8XHdQju_EYRlIOMksU8kcb20R_ezib_"
	    "rHuVwJVlTNk6MvFUIj4ayXdX13Qy4kTBRiQM7pumPaypEE4CrAfTWP0AYnEwz_FGluOpMZNzoAQ\"}");
	oidc_jose_jwk_destroy(jwk);

	input = BIO_new(BIO_s_file());
	ck_assert_ptr_nonnull(input);
	ck_assert_int_eq(BIO_read_filename(input, ecPrivateKeyFile), 1);
	ck_assert_int_eq(oidc_jose_jwk_pem_bio_to_jwk(pool, input, NULL, &jwk, isPrivateKey, &err), TRUE);
	BIO_free(input);

	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, jwk, &json, &err), TRUE);
	ck_assert_str_eq(
	    json, "{\"kty\":\"EC\",\"kid\":\"-THDTumMGazABrYTb8xJoYOK2OPiWmho3D-nPC1dSYg\",\"crv\":\"P-521\",\"x\":"
		  "\"AR6Eh9VhdLEA-rm5WR0_T0LjKysJuBkSoXaR8GjphHvoOTrljcACRsVlTES9FMkbxbNEs4JdxPgPJl9G-e9WEJTe\",\"y\":"
		  "\"AammgflZaJuSdycK_ccUXkSXjNQd8NsqJuv9LFpk5Ys1OAiirWm6uktXG8ALNSxSffcurBq8zqZyZ141dV6qSzKQ\",\"d\":"
		  "\"AKFwyWAZ2FiTTEofXXOC6I2GBPQeEyCnsVzo075hCOcebYgLpzSj8xWfkTqxsUq8FF5cxlKS3jym3qgsuV0Eb0wd\"}");
	oidc_jose_jwk_destroy(jwk);
}
END_TEST

START_TEST(test_jwk_list_destroy) {
	apr_pool_t *pool = oidc_test_pool_get();
	apr_array_header_t *arr = apr_array_make(pool, 2, sizeof(const oidc_jwk_t *));
	oidc_jose_error_t err;
	unsigned char key[32] = {0};
	for (int i = 0; i < 2; i++) {
		char kid[8];
		snprintf(kid, sizeof(kid), "k%02d", i);
		oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(pool, kid, key, 32, TRUE, &err);
		APR_ARRAY_PUSH(arr, const oidc_jwk_t *) = sym;
	}
	oidc_jose_jwk_list_destroy(arr);
	ck_assert_int_eq(arr->nelts, 0);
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

/*
 * Tests migrated from the legacy test/test.c TST_ASSERT-based suite. They
 * exercise JOSE/JWT/JWK parsing and (de)cryption against the spec-supplied
 * RFC vectors used by the original tests.
 */

START_TEST(test_jose_legacy_jwt_parse_hs256) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;

	/* from draft-ietf-oauth-json-web-token-20 §3.1 */
	char *s = apr_pstrdup(pool, "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
				    ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19y"
				    "b290Ijp0cnVlfQ"
				    ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");

	ck_assert_jwt_parses(pool, s, jwt, NULL, err);
	ck_assert_str_eq(jwt->header.alg, "HS256");
	ck_assert_ptr_null(jwt->header.enc);
	ck_assert_ptr_null(jwt->header.kid);
	ck_assert_str_eq(jwt->payload.iss, "joe");
	ck_assert_int_eq((long)jwt->payload.exp, 1300819380L);

	apr_hash_t *keys = apr_hash_make(pool);
	oidc_jwk_t *jwk = NULL;
	_jose_test_jwk_parse(pool,
			     "{\"kty\":\"oct\",\"k\":\"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-"
			     "1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow\"}",
			     &jwk, &err);
	apr_hash_set(keys, "dummy", APR_HASH_KEY_STRING, jwk);
	ck_assert_msg(oidc_jose_jwt_verify(pool, jwt, keys, &err) == TRUE, "oidc_jose_jwt_verify: %s",
		      oidc_jose_e2s(pool, err));
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_destroy(jwk);

	/* corrupt the header byte then re-parse: both forms must fail */
	s[5] = OIDC_CHAR_DOT;
	jwt = NULL;
	ck_assert_int_eq(oidc_jose_jwt_parse(pool, s, &jwt, NULL, FALSE, &err), FALSE);
	oidc_jose_jwt_destroy(jwt);

	s[0] = '\0';
	jwt = NULL;
	ck_assert_int_eq(oidc_jose_jwt_parse(pool, s, &jwt, NULL, FALSE, &err), FALSE);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_jose_legacy_plaintext_jwt_parse) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;

	/* from draft-ietf-oauth-json-web-token-20 §6.1 */
	char *s = apr_pstrdup(
	    pool, "eyJhbGciOiJub25lIn0"
		  ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
		  ".");

	ck_assert_jwt_parses(pool, s, jwt, NULL, err);
	ck_assert_str_eq(jwt->header.alg, "none");
	ck_assert_str_eq(jwt->payload.iss, "joe");
	ck_assert_int_eq((long)jwt->payload.exp, 1300819380L);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_jose_legacy_jwt_get_string_claims) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;
	const char *s =
	    "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9"
	    ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
	    ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
	ck_assert_jwt_parses(pool, s, jwt, NULL, err);

	char *dst = NULL;
	ck_assert_int_eq(oidc_jose_get_string(pool, jwt->header.value.json, "typ", TRUE, &dst, &err), TRUE);
	ck_assert_str_eq(dst, "JWT");

	dst = NULL;
	ck_assert_int_eq(oidc_jose_get_string(pool, jwt->header.value.json, "alg", TRUE, &dst, &err), TRUE);
	ck_assert_str_eq(dst, "HS256");

	dst = NULL;
	/* a non-mandatory missing claim must return TRUE and leave *dst NULL */
	ck_assert_int_eq(oidc_jose_get_string(pool, jwt->header.value.json, "dummy", FALSE, &dst, &err), TRUE);
	ck_assert_ptr_null(dst);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_jose_legacy_jwk_parse_collection) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;

	/* basic EC key */
	_jose_test_jwk_parse(pool,
			     "{\"kty\":\"EC\",\"use\":\"sig\",\"kid\":\"the key\","
			     "\"x\":\"amuk6RkDZi-48mKrzgBN_zUZ_9qupIwTZHJjM03qL-4\","
			     "\"y\":\"ZOESj6_dpPiZZR-fJ-XVszQta28Cjgti7JudooQJ0co\",\"crv\":\"P-256\"}",
			     &jwk, &err);
	oidc_jose_jwk_destroy(jwk);

	/* draft-ietf-jose-json-web-key-41 §A.3 example symmetric key #1 */
	_jose_test_jwk_parse(pool, "{\"kty\":\"oct\",\"alg\":\"A128KW\",\"k\":\"GawgguFyGrWKav7AX4VKUg\"}", &jwk, &err);
	oidc_jose_jwk_destroy(jwk);

	/* §A.3 example symmetric key #2 */
	_jose_test_jwk_parse(
	    pool,
	    "{\"kty\":\"oct\","
	    "\"k\":\"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow\","
	    "\"kid\":\"HMAC key used in JWS A.1 example\"}",
	    &jwk, &err);
	oidc_jose_jwk_destroy(jwk);

	/* draft-ietf-jose-cookbook-08 §3.1 — EC public key (P-521) */
	_jose_test_jwk_parse(
	    pool,
	    "{\"kty\":\"EC\",\"kid\":\"bilbo.baggins@hobbiton.example\",\"use\":\"sig\",\"crv\":\"P-521\","
	    "\"x\":\"AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt\","
	    "\"y\":\"AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1\"}",
	    &jwk, &err);
	oidc_jose_jwk_destroy(jwk);

	/* §3.2 — EC private key (P-521) */
	_jose_test_jwk_parse(
	    pool,
	    "{\"kty\":\"EC\",\"kid\":\"bilbo.baggins@hobbiton.example\",\"use\":\"sig\",\"crv\":\"P-521\","
	    "\"x\":\"AHKZLLOsCOzz5cY97ewNUajB957y-C-U88c3v13nmGZx6sYl_oJXu9A5RkTKqjqvjyekWF-7ytDyRXYgCF5cj0Kt\","
	    "\"y\":\"AdymlHvOiLxXkEhayXQnNCvDX4h9htZaCJN34kfmC6pV5OhQHiraVySsUdaQkAgDPrwQrJmbnX9cwlGfP-HqHZR1\","
	    "\"d\":\"AAhRON2r9cqXX1hg-RoI6R1tX5p2rUAYdmpHZoC1XNM56KtscrX6zbKipQrCW9CGZH3T4ubpnoTKLDYJ_fF3_rJt\"}",
	    &jwk, &err);
	oidc_jose_jwk_destroy(jwk);

	/* §3.3 — RSA public key */
	_jose_test_jwk_parse(pool,
			     "{\"kty\":\"RSA\",\"kid\":\"bilbo.baggins@hobbiton.example\",\"use\":\"sig\","
			     "\"n\":\"n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7n"
			     "qQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ"
			     "6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQb"
			     "S0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc"
			     "5gHdrNP5zw\","
			     "\"e\":\"AQAB\"}",
			     &jwk, &err);
	oidc_jose_jwk_destroy(jwk);

	/* a JWK with an x5c chain is preserved through parsing */
	_jose_test_jwk_parse(
	    pool,
	    "{\"kty\":\"RSA\",\"kid\":\"k1\",\"e\":\"AQAB\","
	    "\"n\":\"iGeTXbfV5bMppx7o7qMLCuVIKqbBa_qOzBiNNpe0K8rjg7-1z9GCuSlqbZtM0_5BQ6bGonnSPD--PowhFdivS4WNA33"
	    "O0Kl1tQ0wdH3TOnwueIO9ahfW4q0BGFvMObneK-tjwiNMj1l-cZt8pvuS-3LtTWIzC-hTZM4caUmy5olm5PVdmru6C6V5rxkbYBP"
	    "ITFSzl5mpuo_C6RV_MYRwAh60ghs2OEvIWDrJkZnYaF7sjHC9j-4kfcM5oY7Zhg8KuHyloudYNzlqjVAPd0MbkLkh1pa8fmHsnN6"
	    "cgfXYtFK7Z8WjYDUAhTH1JjZCVSFN55A-51dgD4cQNzieLEEkJw\","
	    "\"x5c\":[\"MIICnTCCAYUCBgFuk1+FLDANBgkqhkiG9w0BAQsF\"]}",
	    &jwk, &err);
	ck_assert_ptr_nonnull(jwk->x5c);
	ck_assert_str_eq(APR_ARRAY_IDX(jwk->x5c, 0, char *), "MIICnTCCAYUCBgFuk1+FLDANBgkqhkiG9w0BAQsF");
	oidc_jose_jwk_destroy(jwk);
}
END_TEST

START_TEST(test_jose_legacy_jwk_copy_preserves_x5t) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk1 = NULL;

	_jose_test_jwk_parse(pool,
			     "{\"kty\":\"RSA\",\"kid\":\"k1\",\"use\":\"sig\",\"e\":\"AQAB\","
			     "\"n\":\"n4EPtAOCc9AlkeQHPzHStgAbgs7bTZLwUBZdR8_KuKPEHLd4rHVTeT-O-XV2jRojdNhxJWTDvNd7n"
			     "qQ0VEiZQHz_AJmSCpMaJMRBSFKrKb2wqVwGU_NsYOYL-QtiWN2lbzcEe6XC0dApr5ydQLrHqkHHig3RBordaZ"
			     "6Aj-oBHqFEHYpPe7Tpe-OfVfHd1E6cS6M1FZcD1NNLYD5lFHpPI9bTwJlsde3uhGqC0ZCuEHg8lhzwOHrtIQb"
			     "S0FVbb9k3-tVTU4fg_3L_vniUFAKwuCLqKnS2BYwdq_mzSnbLY7h_qixoR7jig3__kRhuaxwUkRz5iaiQkqgc"
			     "5gHdrNP5zw\","
			     "\"x5t\":\"myx5t\",\"x5t#S256\":\"myx5t#S256\"}",
			     &jwk1, &err);
	ck_assert_str_eq(jwk1->x5t, "myx5t");
	ck_assert_str_eq(jwk1->x5t_S256, "myx5t#S256");

	oidc_jwk_t *jwk2 = oidc_jose_jwk_copy(pool, jwk1);
	ck_assert_ptr_nonnull(jwk2);
	ck_assert_str_eq(jwk2->x5t, "myx5t");
	ck_assert_str_eq(jwk2->x5t_S256, "myx5t#S256");

	oidc_jose_jwk_destroy(jwk2);
	oidc_jose_jwk_destroy(jwk1);
}
END_TEST

START_TEST(test_jose_legacy_jwe_decrypt_symmetric_aes_kw) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;

	/* draft-ietf-jose-json-web-encryption-40 §A.3 — AES Key Wrap + AES_128_CBC_HMAC_SHA_256 */
	_jose_test_jwk_parse(pool, "{\"kty\":\"oct\", \"k\":\"GawgguFyGrWKav7AX4VKUg\"}", &jwk, &err);
	const char *s = "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
			"6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ."
			"AxY8DCtDaGlsbGljb3RoZQ."
			"KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
			"U0m_YmjN04DJvceFICbCVQ";

	cjose_err cjose_err;
	cjose_jwe_t *jwe = cjose_jwe_import(s, _oidc_strlen(s), &cjose_err);
	ck_assert_ptr_nonnull(jwe);

	size_t content_len = 0;
	uint8_t *decrypted = cjose_jwe_decrypt(jwe, jwk->cjose_jwk, &content_len, &cjose_err);
	ck_assert_ptr_nonnull(decrypted);
	ck_assert_int_eq(_oidc_strncmp((const char *)decrypted, "Live long and prosper.", content_len), 0);

	cjose_get_dealloc()(decrypted);
	oidc_jose_jwk_destroy(jwk);
	cjose_jwe_release(jwe);
}
END_TEST

#if (OPENSSL_VERSION_NUMBER >= 0x1000100f)
START_TEST(test_jose_legacy_jwt_decrypt_rsa_oaep_gcm) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;

	/* RFC 7516 §A.1 — RSAES-OAEP and AES GCM */
	char *s = apr_pstrdup(pool, "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ."
				    "OKOawDo13gRp2ojaHV7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGe"
				    "ipsEdY3mx_etLbbWSrFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDb"
				    "Sv04uVuxIp5Zms1gNxKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaV"
				    "mqgfwX7XWRxv2322i-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je8"
				    "1860ppamavo35UgoRdbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi"
				    "6UklfCpIMfIjf7iGdXKHzg."
				    "48V1_ALb6US04U3b."
				    "5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oMo4vpzs9tX_EFShS8iB7j6ji"
				    "SdiwkIr3ajwQzaBtQD_A."
				    "XFBoMYUZodetZdvTiFvSkQ");

	char *k =
	    "{\"kty\":\"RSA\","
	    "\"n\":\"oahUIoWw0K0usKNuOR6H4wkf4oBUXHTxRvgb48E-BVvxkeDNjbC4he8rUWcJoZmds2h7M70imEVhRU5djINXtqllXI4D"
	    "FqcI1DgjT9LewND8MW2Krf3Spsk_ZkoFnilakGygTwpZ3uesH-PFABNIUYpOiN15dsQRkgr0vEhxN92i2asbOenSZeyaxziK72Uw"
	    "xrrKoExv6kc5twXTq4h-QChLOln0_mtUZwfsRaMStPs6mS6XrgxnxbWhojf663tuEQueGC-FCMfra36C9knDFGzKsNa7LZK2djYg"
	    "yD3JR_MB_4NUJW_TqOQtwHYbxevoJArm-L5StowjzGy-_bq6Gw\","
	    "\"e\":\"AQAB\","
	    "\"d\":\"kLdtIj6GbDks_ApCSTYQtelcNttlKiOyPzMrXHeI-yk1F7-kpDxY4-WY5NWV5KntaEeXS1j82E375xxhWMHXyvjYecPT"
	    "9fpwR_M9gV8n9Hrh2anTpTD93Dt62ypW3yDsJzBnTnrYu1iwWRgBKrEYY46qAZIrA2xAwnm2X7uGR1hghkqDp0Vqj3kbSCz1XyfC"
	    "s6_LehBwtxHIyh8Ripy40p24moOAbgxVw3rxT_vlt3UVe4WO3JkJOzlpUf-KTVI2Ptgm-dARxTEtE-id-4OJr0h-K-VFs3VSndVT"
	    "IznSxfyrj8ILL6MG_Uv8YAu7VILSB3lOW085-4qE3DzgrTjgyQ\","
	    "\"p\":\"1r52Xk46c-LsfB5P442p7atdPUrxQSy4mti_tZI3Mgf2EuFVbUoDBvaRQ-SWxkbkmoEzL7JXroSBjSrK3YIQgYdMgyAEPT"
	    "PjXv_hI2_1eTSPVZfzL0lffNn03IXqWF5MDFuoUYE0hzb2vhrlN_rKrbfDIwUbTrjjgieRbwC6Cl0\","
	    "\"q\":\"wLb35x7hmQWZsWJmB_vle87ihgZ19S8lBEROLIsZG4ayZVe9Hi9gDVCOBmUDdaDYVTSNx_8Fyw1YYa9XGrGnDew00J28cR"
	    "UoeBB_jKI1oma0Orv1T9aXIWxKwd4gvxFImOWr3QRL9KEBRzk2RatUBnmDZJTIAfwTs0g68UZHvtc\","
	    "\"dp\":\"ZK-YwE7diUh0qR1tR7w8WHtolDx3MZ_OTowiFvgfeQ3SiresXjm9gZ5KLhMXvo-uz-KUJWDxS5pFQ_M0evdo1dKiRTjV"
	    "w_x4NyqyXPM5nULPkcpU827rnpZzAJKpdhWAgqrXGKAECQH0Xt4taznjnd_zVpAmZZq60WPMBMfKcuE\","
	    "\"dq\":\"Dq0gfgJ1DdFGXiLvQEZnuKEN0UUmsJBxkjydc3j4ZYdBiMRAy86x0vHCjywcMlYYg4yoC4YZa9hNVcsjqA3FeiL19rk8"
	    "g6Qn29Tt0cj8qqyFpz9vNDBUfCAiJVeESOjJDZPYHdHY8v1b-o-Z2X5tvLx-TCekf7oxyeKDUqKWjis\","
	    "\"qi\":\"VIMpMYbPf47dT1w_zDUXfPimsSegnMOA1zTaX7aGk_8urY6R8-ZW1FxU7AlWAyLWybqq6t16VFd7hQd0y6flUK4SlOyd"
	    "B61gwanOsXGOAOv82cHq0E3eL4HrtZkUuKvnPrMnsUUFlfUdybVzxyjz9JF_XyaY14ardLSjf4L_FNY\"}";

	oidc_jwk_t *jwk = NULL;
	_jose_test_jwk_parse(pool, k, &jwk, &err);

	cjose_err cjose_err;
	cjose_jwe_t *jwe = cjose_jwe_import(s, _oidc_strlen(s), &cjose_err);
	ck_assert_ptr_nonnull(jwe);

	size_t content_len = 0;
	uint8_t *decrypted = cjose_jwe_decrypt(jwe, jwk->cjose_jwk, &content_len, &cjose_err);
	ck_assert_ptr_nonnull(decrypted);
	ck_assert_int_eq(_oidc_strncmp((const char *)decrypted,
				       "The true sign of intelligence is not knowledge but imagination.", content_len),
			 0);

	cjose_get_dealloc()(decrypted);
	cjose_jwe_release(jwe);
	oidc_jose_jwk_destroy(jwk);
}
END_TEST
#endif

#if (OIDC_JOSE_EC_SUPPORT)
START_TEST(test_jose_legacy_jwt_verify_ec) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;

	/* canonical good JWT */
	char *s_jwt =
	    apr_pstrdup(pool, "eyJhbGciOiJFUzI1NiIsImtpZCI6ImY2cXRqIn0."
			      "eyJzdWIiOiJqb2UiLCJhdWQiOiJhY19vaWNfY2xpZW50IiwianRpIjoib0RXaXZXUEpCNDd6a2pPbTJjeWdEdiIs"
			      "ImlzcyI6Imh0dHBzOlwvXC9sb2NhbGhvc3Q6OTAzMSIsImlhdCI6MTQ2Nzk5NzIwNywiZXhwIjoxNDY3OTk3NTA3"
			      "LCJub25jZSI6IldMeG12NVN0WXlVazlKbFdJOFNhWFRMUGtHWjBWczhhU1Rkal9WUTZyYW8ifQ."
			      "2kqX56QNow37gOlnfLn0SIzwie4mLLIUx_p9OSQa0hiUXKQWQLmMYBjIp5qGh2-R-KPHwNEBxqXwuPgXG4Y7Eg");
	ck_assert_jwt_parses(pool, s_jwt, jwt, NULL, err);

	oidc_jwk_t *jwk = NULL;
	_jose_test_jwk_parse(pool,
			     "{\"kty\":\"EC\",\"kid\":\"f6qtj\",\"use\":\"sig\","
			     "\"x\":\"iARwFlN3B3xa8Zn_O-CVfqry68tXIhO9DckKo1yrNg0\","
			     "\"y\":\"583S_mPS7YVZtLCjx2O69G_JzQPnMxjieOli-9cc_6Q\",\"crv\":\"P-256\"}",
			     &jwk, &err);
	apr_hash_t *keys = apr_hash_make(pool);
	apr_hash_set(keys, "f6qtj", APR_HASH_KEY_STRING, jwk);
	ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), TRUE);
	oidc_jose_jwt_destroy(jwt);

	/* tampered signature byte (capitalised final g) must not verify */
	s_jwt =
	    apr_pstrdup(pool, "eyJhbGciOiJFUzI1NiIsImtpZCI6ImY2cXRqIn0."
			      "eyJzdWIiOiJqb2UiLCJhdWQiOiJhY19vaWNfY2xpZW50IiwianRpIjoib0RXaXZXUEpCNDd6a2pPbTJjeWdEdiIs"
			      "ImlzcyI6Imh0dHBzOlwvXC9sb2NhbGhvc3Q6OTAzMSIsImlhdCI6MTQ2Nzk5NzIwNywiZXhwIjoxNDY3OTk3NTA3"
			      "LCJub25jZSI6IldMeG12NVN0WXlVazlKbFdJOFNhWFRMUGtHWjBWczhhU1Rkal9WUTZyYW8ifQ."
			      "2kqX56QNow37gOlnfLn0SIzwie4mLLIUx_p9OSQa0hiUXKQWQLmMYBjIp5qGh2-R-KPHwNEBxqXwuPgXG4Y7EG");
	jwt = NULL;
	ck_assert_jwt_parses(pool, s_jwt, jwt, NULL, err);
	ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* tampered payload byte must not verify */
	s_jwt =
	    apr_pstrdup(pool, "eyJhbGciOiJFUzI1NiIsImtpZCI6ImY2cXRqIn0."
			      "eyJzdWIiOiJqb2UiLCJHdWQiOiJhY19vaWNfY2xpZW50IiwianRpIjoib0RXaXZXUEpCNDd6a2pPbTJjeWdEdiIs"
			      "ImlzcyI6Imh0dHBzOlwvXC9sb2NhbGhvc3Q6OTAzMSIsImlhdCI6MTQ2Nzk5NzIwNywiZXhwIjoxNDY3OTk3NTA3"
			      "LCJub25jZSI6IldMeG12NVN0WXlVazlKbFdJOFNhWFRMUGtHWjBWczhhU1Rkal9WUTZyYW8ifQ."
			      "2kqX56QNow37gOlnfLn0SIzwie4mLLIUx_p9OSQa0hiUXKQWQLmMYBjIp5qGh2-R-KPHwNEBxqXwuPgXG4Y7Eg");
	jwt = NULL;
	ck_assert_jwt_parses(pool, s_jwt, jwt, NULL, err);
	ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), FALSE);
	oidc_jose_jwt_destroy(jwt);

	oidc_jose_jwk_destroy(jwk);
}
END_TEST
#endif

START_TEST(test_jose_legacy_jwt_verify_rsa) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;

	/* canonical good JWT signed RS256 */
	const char *s_good =
	    "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6IloxTkNqb2plaUhBaWItR204dkZFNnlhNmxQTSJ9."
	    "eyJub25jZSI6ImF2U2s3UzY5RzRrRUU4S200YlBpT2pyZkNoSHQ2bk80WjM5N0xwX2JRbmMsIiwiaWF0IjoxNDExNTgwODc2LCJhdF9oYX"
	    "NoIjoieVRxc29PTlpidVdiTjZUYmdldnVEUSIsInN1YiI6IjYzNDNhMjljLTUzOTktNDRhNy05YjM1LTQ5OTBmNDM3N2M5NiIsImFtciI6"
	    "InBhc3N3b3JkIiwiYXV0aF90aW1lIjoxNDExNTc3MjY3LCJpZHAiOiJpZHNydiIsIm5hbWUiOiJrc29uYXR5IiwiaXNzIjoiaHR0cHM6Ly"
	    "9hZ3N5bmMuY29tIiwiYXVkIjoiYWdzeW5jX2ltcGxpY2l0IiwiZXhwIjoxNDExNTg0NDc1LCJuYmYiOjE0MTE1ODA4NzV9.lEG-"
	    "DgHHa0JuOEuOTBvCqyexjRVcKXBnJJm289o2HyTgclpH80DsOMED9RlXCFfuDY7nw9i2cxUmIMAV42AdTxkMPomK3chytcajvpAZJirlk6"
	    "53bo9GTDXJSKZr5fwyEu--qahsoT5t9qvoWyFdYkvmMHFw1-"
	    "mAHDGgVe23voc9jPuFFIhRRqIn4e8ikzN4VQeEV1UXJD02kYYFn2TRWURgiFyVeTr2r0MTn-auCEsFS_AfR1Bl_"
	    "kmpMfqwrsicf5MTBvfPJeuSMt3t3d3LOGBkg36_z21X-ZRN7wy1KTjagr7iQ_y5csIpmtqs_QM55TTB9dW1HIosJPhiuMEJEA";
	ck_assert_jwt_parses(pool, s_good, jwt, NULL, err);

	const char *s_key =
	    "{\"kty\":\"RSA\",\"e\":\"AQAB\","
	    "\"n\":\"3lDyn_ZvG32Pw5kYbRuVxHsPfe9Xt8s9vOXnt8z7_T-hZZvealNhCxz9VEwTJ7TsZ9CLi5c30FjoEJYFkKdd"
	    "LAdxKo0oOXWc_AWrQvPwht9a-o6dX2fL_9CmXW1hGHXMH0qiLMrFqMSzZeh-GUY6F1woE_eKsAo6LOhP8X77FlEQT2Eu"
	    "71wu8KC4B3sH_9QTco50KNw14-bRY5j2V2TZelvsXJnvrN4lXtEVYWFkREKeXzMH8DhDyZzh0NcHa7dFBa7rDusyfIHj"
	    "uP6uAju_Ao6hhdOGjlKePMVtfusWBAI7MWDChLTqiCTvlZnCpkpTTh5m-i7TbE1TwmdbLceq1w\"}";
	apr_hash_t *keys = apr_hash_make(pool);
	oidc_jwk_t *jwk = NULL;
	_jose_test_jwk_parse(pool, s_key, &jwk, &err);
	apr_hash_set(keys, "dummy", APR_HASH_KEY_STRING, jwk);
	ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), TRUE);
	oidc_jose_jwt_destroy(jwt);

	/* tampered payload (nbf changed from 14... to 15...) must NOT verify */
	const char *s_bad_payload =
	    "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6IloxTkNqb2plaUhBaWItR204dkZFNnlhNmxQTSJ9."
	    "eyJub25jZSI6ImF2U2s3UzY5RzRrRUU4S200YlBpT2pyZkNoSHQ2bk80WjM5N0xwX2JRbmMsIiwiaWF0IjoxNDExNTgwODc2LCJhdF9oYX"
	    "NoIjoieVRxc29PTlpidVdiTjZUYmdldnVEUSIsInN1YiI6IjYzNDNhMjljLTUzOTktNDRhNy05YjM1LTQ5OTBmNDM3N2M5NiIsImFtciI6"
	    "InBhc3N3b3JkIiwiYXV0aF90aW1lIjoxNDExNTc3MjY3LCJpZHAiOiJpZHNydiIsIm5hbWUiOiJrc29uYXR5IiwiaXNzIjoiaHR0cHM6Ly"
	    "9hZ3N5bmMuY29tIiwiYXVkIjoiYWdzeW5jX2ltcGxpY2l0IiwiZXhwIjoxNDExNTg0NDc1LCJuYmYiOjE1MTE1ODA4NzV9.lEG-"
	    "DgHHa0JuOEuOTBvCqyexjRVcKXBnJJm289o2HyTgclpH80DsOMED9RlXCFfuDY7nw9i2cxUmIMAV42AdTxkMPomK3chytcajvpAZJirlk6"
	    "53bo9GTDXJSKZr5fwyEu--qahsoT5t9qvoWyFdYkvmMHFw1-"
	    "mAHDGgVe23voc9jPuFFIhRRqIn4e8ikzN4VQeEV1UXJD02kYYFn2TRWURgiFyVeTr2r0MTn-auCEsFS_AfR1Bl_"
	    "kmpMfqwrsicf5MTBvfPJeuSMt3t3d3LOGBkg36_z21X-ZRN7wy1KTjagr7iQ_y5csIpmtqs_QM55TTB9dW1HIosJPhiuMEJEA";
	jwt = NULL;
	ck_assert_jwt_parses(pool, s_bad_payload, jwt, NULL, err);
	ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* tampered signature byte (final 'A' → 'a') must NOT verify */
	const char *s_bad_sig =
	    "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiIsIng1dCI6IloxTkNqb2plaUhBaWItR204dkZFNnlhNmxQTSJ9."
	    "eyJub25jZSI6ImF2U2s3UzY5RzRrRUU4S200YlBpT2pyZkNoSHQ2bk80WjM5N0xwX2JRbmMsIiwiaWF0IjoxNDExNTgwODc2LCJhdF9oYX"
	    "NoIjoieVRxc29PTlpidVdiTjZUYmdldnVEUSIsInN1YiI6IjYzNDNhMjljLTUzOTktNDRhNy05YjM1LTQ5OTBmNDM3N2M5NiIsImFtciI6"
	    "InBhc3N3b3JkIiwiYXV0aF90aW1lIjoxNDExNTc3MjY3LCJpZHAiOiJpZHNydiIsIm5hbWUiOiJrc29uYXR5IiwiaXNzIjoiaHR0cHM6Ly"
	    "9hZ3N5bmMuY29tIiwiYXVkIjoiYWdzeW5jX2ltcGxpY2l0IiwiZXhwIjoxNDExNTg0NDc1LCJuYmYiOjE0MTE1ODA4NzV9.lEG-"
	    "DgHHa0JuOEuOTBvCqyexjRVcKXBnJJm289o2HyTgclpH80DsOMED9RlXCFfuDY7nw9i2cxUmIMAV42AdTxkMPomK3chytcajvpAZJirlk6"
	    "53bo9GTDXJSKZr5fwyEu--qahsoT5t9qvoWyFdYkvmMHFw1-"
	    "mAHDGgVe23voc9jPuFFIhRRqIn4e8ikzN4VQeEV1UXJD02kYYFn2TRWURgiFyVeTr2r0MTn-auCEsFS_AfR1Bl_"
	    "kmpMfqwrsicf5MTBvfPJeuSMt3t3d3LOGBkg36_z21X-ZRN7wy1KTjagr7iQ_y5csIpmtqs_QM55TTB9dW1HIosJPhiuMEJEa";
	jwt = NULL;
	ck_assert_jwt_parses(pool, s_bad_sig, jwt, NULL, err);
	ck_assert_int_eq(oidc_jose_jwt_verify(pool, jwt, keys, &err), FALSE);
	oidc_jose_jwt_destroy(jwt);

	oidc_jose_jwk_destroy(jwk);
}
END_TEST

START_TEST(test_jose_legacy_jwt_sign_verify_rsa_and_hmac) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	char *cser = NULL;

	const char *s_key =
	    "{\"kty\":\"RSA\",\"e\":\"AQAB\","
	    "\"n\":\"ym7jipmB37CgdonwGFVRuZmRfCl3lVh91fmm5CXHcNlUFZNR3D6Q9r63PpGRnfSsX3dOweh8BXd2AJ3mxvcE4z9xH--tA5EaO"
	    "GI7IVF0Ip_i3flGg85xOADlb8rX3ez1NqkqMVJeeJypKhCCDNfvu_MXSdPLglU969YQF5xKAK8VFRfI6EfxxrZ_3Dvt2CKDV4LTPPJe9KI"
	    "2_LuLQFBJ3MzlCTVxY6gyaljrWaDq7q5Lt3GB1KYS0Yd8COEQwsclOLm0Tddhg4cle-DfaTMi7xsTZsPKyac5x17Y4N4isHhZULuWHX7o1"
	    "bs809xcj-_-YCRq6C61je_mzFhuF4pczw\","
	    "\"d\":\"qvxW_e8DoCnUn8uLHUKTsS1hkXqFI4SHZYFl0jeG6m7ncwHolxvR3ljg9tyGHuFX55sizu7MMuHgrkyxbUWgv0ILD2qmvOiHOT"
	    "DfuRjP-58JRW0UfqiVQTSgl3jCNRW9WdoxZU-ptD6_NGSVNLwAJsUB2r4mm4PctaMuHINKjp_TnuD-5vfi9Tj88hbqvX_0j8T62ZaLRdER"
	    "b1KGDM_8bnqQpnLZ0MZQnpLQ8cKIcjj7p0II6pzvqgdO1RqfYx7qG0cbcIRh26rnB9X4rp5BrbvDzKe6NOqacZUcNUmbPzI01-hiT0HgJv"
	    "V592CBOxt2T31ltQ4wCEdzhQeT3n9_wQ\"}";

	apr_hash_t *keys = apr_hash_make(pool);
	_jose_test_jwk_parse(pool, s_key, &jwk, &err);
	apr_hash_set(keys, "dummy", APR_HASH_KEY_STRING, jwk);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("https://example.org"));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("https://example.org"));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string("sample_client"));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(apr_time_sec(apr_time_now()) + 60));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(apr_time_sec(apr_time_now())));
	jwt->header.alg = apr_pstrdup(pool, CJOSE_HDR_ALG_RS256);

	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwk, FALSE, &err), TRUE);
	cser = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);

	oidc_jwt_t *rsa_jwt = NULL;
	ck_assert_jwt_parses(pool, cser, rsa_jwt, NULL, err);
	ck_assert_int_eq(oidc_jose_jwt_verify(pool, rsa_jwt, keys, &err), TRUE);
	oidc_jose_jwt_destroy(rsa_jwt);

	oidc_jose_jwk_destroy(jwk);

	/* HMAC roundtrip with the same payload */
	const char *secret = "mysecretwithmorethan32characters";
	jwk = oidc_jose_jwk_create_symmetric_key(pool, NULL, (const unsigned char *)secret,
						 (unsigned int)_oidc_strlen(secret), FALSE, &err);
	ck_assert_ptr_nonnull(jwk);
	apr_hash_set(keys, "dummy", APR_HASH_KEY_STRING, jwk);
	jwt->header.alg = apr_pstrdup(pool, "HS256");

	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwk, FALSE, &err), TRUE);
	cser = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);

	oidc_jwt_t *hmac_jwt = NULL;
	ck_assert_jwt_parses(pool, cser, hmac_jwt, NULL, err);
	ck_assert_int_eq(oidc_jose_jwt_verify(pool, hmac_jwt, keys, &err), TRUE);
	oidc_jose_jwt_destroy(hmac_jwt);

	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* the JOSE backend version string is reported in the module's startup log line */
START_TEST(test_jose_version) {
	const char *version = oidc_jose_version();
	ck_assert_ptr_nonnull(version);
	ck_assert_int_gt((int)_oidc_strlen(version), 0);
}
END_TEST

/* the json.c facade wrappers that exist for backend-API completeness but have
 * no product call sites (yet): keep them working */
START_TEST(test_jose_json_facade_scalars) {
	oidc_json_t *j_true = oidc_json_boolean(1);
	ck_assert_int_eq(oidc_json_is_boolean(j_true), 1);
	ck_assert_int_eq(oidc_json_is_true(j_true), 1);
	oidc_json_decref(j_true);

	oidc_json_t *j_false = oidc_json_boolean(0);
	ck_assert_int_eq(oidc_json_is_boolean(j_false), 1);
	ck_assert_int_eq(oidc_json_is_true(j_false), 0);
	oidc_json_decref(j_false);

	oidc_json_t *j_int = oidc_json_integer(42);
	ck_assert_int_eq(oidc_json_is_number(j_int), 1);
	ck_assert(oidc_json_number_value(j_int) == 42.0);
	oidc_json_decref(j_int);

	oidc_json_t *j_real = json_real(1.5);
	ck_assert_int_eq(oidc_json_is_number(j_real), 1);
	ck_assert(oidc_json_number_value(j_real) == 1.5);
	oidc_json_decref(j_real);
}
END_TEST

/*
 * JWK JSON values that neither cjose nor the x5c fallback can make sense of
 */
START_TEST(test_jwk_parse_json_negatives) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	oidc_jwk_t *jwk = NULL;
	json_error_t je;

	/* an x5c JWK without a kty */
	oidc_json_t *j = json_loads("{\"x5c\":[\"AAAA\"]}", 0, &je);
	ck_assert_ptr_nonnull(j);
	ck_assert_int_eq(oidc_jose_jwk_parse_json(pool, j, &jwk, &err), FALSE);
	oidc_json_decref(j);

	/* an x5c JWK with a kty that is neither RSA nor EC, with a certificate that parses */
	j = json_loads(apr_psprintf(pool, "{\"kty\":\"oct\",\"x5c\":[\"%s\"]}", _jose_test_x5c_cert), 0, &je);
	ck_assert_ptr_nonnull(j);
	jwk = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_json(pool, j, &jwk, &err), FALSE);
	oidc_json_decref(j);

	/* a kty that is not a string does not make a JWK */
	j = json_loads("{\"kty\":1}", 0, &je);
	ck_assert_ptr_nonnull(j);
	ck_assert_int_eq(oidc_jose_is_jwk(j), FALSE);
	oidc_json_decref(j);
}
END_TEST

/*
 * JWKS documents without a "keys" array, or with an unparsable element in it
 */
START_TEST(test_jwks_parse_json_negatives) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	apr_array_header_t *jwk_list = NULL;
	json_error_t je;

	oidc_json_t *j = json_loads("{\"nokeys\":true}", 0, &je);
	ck_assert_ptr_nonnull(j);
	ck_assert_int_eq(oidc_jose_is_jwks(j), FALSE);
	ck_assert_int_eq(oidc_jose_jwks_parse_json(pool, j, &jwk_list, &err), FALSE);
	oidc_json_decref(j);

	/* nor does a "keys" member that is not an array */
	j = json_loads("{\"keys\":{\"kty\":\"RSA\"}}", 0, &je);
	ck_assert_ptr_nonnull(j);
	ck_assert_int_eq(oidc_jose_is_jwks(j), FALSE);
	ck_assert_int_eq(oidc_jose_jwks_parse_json(pool, j, &jwk_list, &err), FALSE);
	oidc_json_decref(j);

	j = json_loads("{\"keys\":[{\"kty\":\"nope\"}]}", 0, &je);
	ck_assert_ptr_nonnull(j);
	ck_assert_int_eq(oidc_jose_is_jwks(j), TRUE);
	ck_assert_int_eq(oidc_jose_jwks_parse_json(pool, j, &jwk_list, &err), FALSE);
	oidc_json_decref(j);
}
END_TEST

/*
 * serializing a NULL JWK or one without backend key material must fail cleanly
 */
START_TEST(test_jwk_to_json_negatives) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	char *s_json = NULL;

	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, NULL, &s_json, &err), FALSE);
	ck_assert_int_eq(oidc_jose_jwk_to_public_json(pool, NULL, &s_json, &err), FALSE);

	/* a JWK struct without an underlying cjose key */
	oidc_jwk_t *empty = apr_pcalloc(pool, sizeof(oidc_jwk_t));
	ck_assert_int_eq(oidc_jose_jwk_to_json(pool, empty, &s_json, &err), FALSE);
	ck_assert_int_eq(oidc_jose_jwk_to_public_json(pool, empty, &s_json, &err), FALSE);
}
END_TEST

/*
 * copying a JWK parsed from a certificate preserves the x5c chain
 */
START_TEST(test_jwk_copy_preserves_x5c) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	oidc_jwk_t *jwk = NULL;

	char certificateFile[512];
	const char *dir = oidc_test_srcdir();
	snprintf(certificateFile, 512, "%s/%s", dir, "/certificate.pem");

	ck_assert_int_eq(oidc_jose_jwk_parse_pem_public_key(pool, NULL, certificateFile, &jwk, &err), TRUE);
	ck_assert_ptr_nonnull(jwk->x5c);
	ck_assert_int_gt(jwk->x5c->nelts, 0);

	oidc_jwk_t *copy = oidc_jose_jwk_copy(pool, jwk);
	ck_assert_ptr_nonnull(copy->x5c);
	ck_assert_int_eq(copy->x5c->nelts, jwk->x5c->nelts);
	ck_assert_str_eq(APR_ARRAY_IDX(copy->x5c, 0, const char *), APR_ARRAY_IDX(jwk->x5c, 0, const char *));

	oidc_jose_jwk_destroy(copy);
	oidc_jose_jwk_destroy(jwk);
}
END_TEST

/*
 * a PEM file with a certificate chain yields an x5c array with every chain entry
 */
START_TEST(test_jwk_pem_certificate_chain) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	oidc_jwk_t *jwk = NULL;

	char certificateFile[512];
	const char *dir = oidc_test_srcdir();
	snprintf(certificateFile, 512, "%s/%s", dir, "/certificate.pem");

	/* build a two-entry "chain" by concatenating the same certificate twice */
	FILE *in = fopen(certificateFile, "rb");
	ck_assert_ptr_nonnull(in);
	char buf[8192];
	size_t len = fread(buf, 1, sizeof(buf), in);
	fclose(in);
	ck_assert_int_gt((int)len, 0);
	const char *chainFile = "chain-test.pem";
	FILE *out = fopen(chainFile, "wb");
	ck_assert_ptr_nonnull(out);
	fwrite(buf, 1, len, out);
	fwrite(buf, 1, len, out);
	fclose(out);

	ck_assert_int_eq(oidc_jose_jwk_parse_pem_public_key(pool, NULL, chainFile, &jwk, &err), TRUE);
	ck_assert_ptr_nonnull(jwk->x5c);
	ck_assert_int_eq(jwk->x5c->nelts, 2);

	oidc_jose_jwk_destroy(jwk);
	remove(chainFile);
}
END_TEST

/*
 * PEM parse failures: missing file, non-PEM content, and an unsupported key type
 */
START_TEST(test_jwk_pem_parse_negatives) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	oidc_jwk_t *jwk = NULL;

	/* nonexistent file */
	ck_assert_int_eq(oidc_jose_jwk_parse_pem_private_key(pool, NULL, "/nonexistent/no-such-key.pem", &jwk, &err),
			 FALSE);

	/* garbage content */
	const char *garbageFile = "garbage-test.pem";
	FILE *out = fopen(garbageFile, "wb");
	ck_assert_ptr_nonnull(out);
	fputs("this is not a PEM file at all", out);
	fclose(out);
	jwk = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_pem_private_key(pool, NULL, garbageFile, &jwk, &err), FALSE);
	remove(garbageFile);

	/* an Ed25519 public key: parses as PEM but is not an RSA/EC key */
	const char *ed25519File = "ed25519-test.pem";
	out = fopen(ed25519File, "wb");
	ck_assert_ptr_nonnull(out);
	fputs("-----BEGIN PUBLIC KEY-----\n"
	      "MCowBQYDK2VwAyEAWSqZvR20f8KxEdgHX1VR4YDWaN2H+DjJ1wcRdAyNOto=\n"
	      "-----END PUBLIC KEY-----\n",
	      out);
	fclose(out);
	jwk = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_pem_public_key(pool, NULL, ed25519File, &jwk, &err), FALSE);
	remove(ed25519File);
}
END_TEST

/*
 * the default JWS algorithm follows the EC curve (and is NULL for unknown types)
 */
START_TEST(test_jwk_default_jws_alg_curves) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err = {{'\0'}, 0, {'\0'}, {'\0'}};
	oidc_jwk_t *jwk = NULL;
	json_error_t je;

	ck_assert_ptr_null(oidc_jose_jwk_default_jws_alg(NULL));

	/* P-521: the checked-in EC private key */
	char ecPrivateKeyFile[512];
	const char *dir = oidc_test_srcdir();
	snprintf(ecPrivateKeyFile, 512, "%s/%s", dir, "/ecpriv.key");
	ck_assert_int_eq(oidc_jose_jwk_parse_pem_private_key(pool, NULL, ecPrivateKeyFile, &jwk, &err), TRUE);
	ck_assert_str_eq(oidc_jose_jwk_default_jws_alg(jwk), "ES512");
	oidc_jose_jwk_destroy(jwk);

	/* P-384: a public EC JWK */
	oidc_json_t *j = json_loads("{\"kty\":\"EC\",\"crv\":\"P-384\","
				    "\"x\":\"2N8X_8dcIB0GPw0R_Lm-zFUq49K3QfjN8m7S_pV1-fMowRx8Ay2xngpm6T7tmF8J\","
				    "\"y\":\"EkaOcyWlhvv9JX8ArZ0NjVXGHehmHb-ZcYkDN5W-QNYAhRoPJUrYtgXLOJLi5S18\"}",
				    0, &je);
	ck_assert_ptr_nonnull(j);
	jwk = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_json(pool, j, &jwk, &err), TRUE);
	ck_assert_str_eq(oidc_jose_jwk_default_jws_alg(jwk), "ES384");
	oidc_jose_jwk_destroy(jwk);
	oidc_json_decref(j);

	/* P-256: the public EC JWK of RFC 7517, appendix A.1 */
	j = json_loads("{\"kty\":\"EC\",\"crv\":\"P-256\","
		       "\"x\":\"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4\","
		       "\"y\":\"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM\"}",
		       0, &je);
	ck_assert_ptr_nonnull(j);
	jwk = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_json(pool, j, &jwk, &err), TRUE);
	ck_assert_str_eq(oidc_jose_jwk_default_jws_alg(jwk), "ES256");
	oidc_jose_jwk_destroy(jwk);
	oidc_json_decref(j);
}
END_TEST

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
	apr_byte_t rc = is_private ? oidc_jose_jwk_parse_pem_private_key(pool, NULL, test_jose_fault_file, &jwk, err)
				   : oidc_jose_jwk_parse_pem_public_key(pool, NULL, test_jose_fault_file, &jwk, err);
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

#endif

int main(void) {
	TCase *sup = tcase_create("supported");
	tcase_add_checked_fixture(sup, oidc_test_setup, oidc_test_teardown);

	tcase_add_test(sup, test_jose_jws_supported_algorithms);
	tcase_add_test(sup, test_jose_jws_algorithm_is_supported);
	tcase_add_test(sup, test_jose_alg2kty);
	tcase_add_test(sup, test_jose_alg2keysize);
	tcase_add_test(sup, test_jose_ecdh_es_supported);
	tcase_add_test(sup, test_jose_ml_dsa_supported);
	tcase_add_test(sup, test_jose_jwe_supported_algorithms);
	tcase_add_test(sup, test_jose_jwe_algorithm_is_supported);
	tcase_add_test(sup, test_jose_jwe_supported_encryptions);
	tcase_add_test(sup, test_jose_jwe_encryption_is_supported);

	TCase *core = tcase_create("core");
	tcase_add_checked_fixture(core, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(core, test_jose_hash_and_base64_and_length);
	tcase_add_test(core, test_jose_get_string_and_timestamps);
	tcase_add_test(core, test_jose_compress_uncompress);
	tcase_add_test(core, test_jose_uncompress_detects_uncompressed);
	tcase_add_test(core, test_jose_uncompress_zlib_lookalike_passes_through);
	tcase_add_test(core, test_jose_compress_uncompress_tiny);
#ifdef USE_LIBBROTLI
	tcase_add_test(core, test_jose_uncompress_brotli_high_ratio);
#endif
#if defined(USE_ZLIB) && !defined(USE_LIBBROTLI)
	tcase_add_test(core, test_jose_uncompress_grows_beyond_one_chunk);
	tcase_add_test(core, test_jose_uncompress_refuses_beyond_the_cap);
	tcase_add_test(core, test_jose_uncompress_truncated_stream_passes_through);
#endif
	tcase_add_test(core, test_jose_jwk_and_json_and_copy_lists);
	tcase_add_test(core, test_jose_jwe_decrypt_plaintext);
	tcase_add_test(core, test_jwt_sign_parse_compressed);
	tcase_add_test(core, test_jwk_parse_x5c_malformed);
	tcase_add_test(core, test_jwk_parse_x5c_oversized);
	tcase_add_test(core, test_jwt_hdr_set_json_malformed);
	tcase_add_test(core, test_jwt_parse_payload_not_object);
	tcase_add_test(core, test_jwt_verify_kid_not_found);
	tcase_add_test(core, test_jwt_verify_kty_mismatch);
	tcase_add_test(core, test_jwt_sign_verify_and_encrypt_decrypt);
	tcase_add_test(core, test_jwe_decrypt_kid_not_found);
	tcase_add_test(core, test_jwe_decrypt_kty_mismatch);
	tcase_add_test(core, test_jwe_decrypt_use_mismatch);
	tcase_add_test(core, test_jwe_decrypt_refuses_rsa1_5);
	tcase_add_test(core, test_jwe_decrypt_no_keys_configured);
	tcase_add_test(core, test_jwe_decrypt_refuses_truncated_gcm_tag);
	tcase_add_test(core, test_jwe_decrypt_skips_signing_keys);
	tcase_add_test(core, test_jwe_encrypt_decrypt_cbc_hs_cty);
	tcase_add_test(core, test_jwt_verify_tries_every_key_of_its_type);
	tcase_add_test(core, test_jwe_decrypt_ecdh_es);
	tcase_add_test(core, test_jwe_decrypt_ecdh_es_negatives);
	tcase_add_test(core, test_jwe_encrypt_decrypt_ecdh_es);
	tcase_add_test(core, test_jwe_import_error);
	tcase_add_test(core, test_jose_hash_bytes);
	tcase_add_test(core, test_jwk_json_parse_and_jwks);
	tcase_add_test(core, test_jwk_list_destroy);
	tcase_add_test(core, test_alg2keysize_and_hdr_get_and_jwt_parse);
	tcase_add_test(core, test_jwk_json_x5c_parse);
	tcase_add_test(core, test_jwk_json_x5c_parse_ec);
	tcase_add_test(core, test_jwk_public_key_parse);
	tcase_add_test(core, test_jwk_private_key_parse);
	tcase_add_test(core, test_jose_version);
	tcase_add_test(core, test_jose_json_facade_scalars);
	tcase_add_test(core, test_jwk_parse_json_negatives);
	tcase_add_test(core, test_jwks_parse_json_negatives);
	tcase_add_test(core, test_jwk_to_json_negatives);
	tcase_add_test(core, test_jwk_copy_preserves_x5c);
	tcase_add_test(core, test_jwk_pem_certificate_chain);
	tcase_add_test(core, test_jwk_pem_parse_negatives);
	tcase_add_test(core, test_jwk_default_jws_alg_curves);

	TCase *legacy = tcase_create("legacy");
	tcase_add_checked_fixture(legacy, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(legacy, test_jose_legacy_jwt_parse_hs256);
	tcase_add_test(legacy, test_jose_legacy_plaintext_jwt_parse);
	tcase_add_test(legacy, test_jose_legacy_jwt_get_string_claims);
	tcase_add_test(legacy, test_jose_legacy_jwk_parse_collection);
	tcase_add_test(legacy, test_jose_legacy_jwk_copy_preserves_x5t);
	tcase_add_test(legacy, test_jose_legacy_jwe_decrypt_symmetric_aes_kw);
#if (OPENSSL_VERSION_NUMBER >= 0x1000100f)
	tcase_add_test(legacy, test_jose_legacy_jwt_decrypt_rsa_oaep_gcm);
#endif
#if (OIDC_JOSE_EC_SUPPORT)
	tcase_add_test(legacy, test_jose_legacy_jwt_verify_ec);
#endif
	tcase_add_test(legacy, test_jose_legacy_jwt_verify_rsa);
	tcase_add_test(legacy, test_jose_legacy_jwt_sign_verify_rsa_and_hmac);

	Suite *s = suite_create("jose");
	suite_add_tcase(s, sup);
	suite_add_tcase(s, core);
	suite_add_tcase(s, legacy);

#ifdef OIDC_TEST_FAULTS
	TCase *fault = tcase_create("fault");
	tcase_add_checked_fixture(fault, oidc_test_setup, oidc_test_teardown);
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
	suite_add_tcase(s, fault);
#endif

	return oidc_test_suite_run(s);
}
