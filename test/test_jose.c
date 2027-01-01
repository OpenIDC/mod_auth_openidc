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

/* shared helper: parse a JWK from a JSON string into the supplied outparam */
void _jose_test_jwk_parse(apr_pool_t *pool, const char *s, oidc_jwk_t **jwk, oidc_jose_error_t *err) {
	json_error_t json_err;
	oidc_json_t *json = json_loads(s, 0, &json_err);
	ck_assert_msg(json != NULL, "JSON parse failed: %s", json_err.text);
	*jwk = oidc_jose_jwk_parse(pool, json, err);
	oidc_jose_error_t err_val = *err;
	ck_assert_msg(*jwk != NULL, "oidc_jose_jwk_parse failed: %s", oidc_jose_e2s(pool, err_val));
	oidc_json_decref(json);
}

/* the certificate of the example in RFC 7517, appendix B */
const char *const _jose_test_x5c_cert =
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

int main(void) {
	Suite *s = suite_create("jose");

	TCase *sup = oidc_test_tcase(s, "supported", 0);

	tcase_add_test(sup, test_jose_jws_supported_algorithms);
	tcase_add_test(sup, test_jose_jws_algorithm_is_supported);
	tcase_add_test(sup, test_jose_alg2kty);
	tcase_add_test(sup, test_jose_alg2keysize);
	oidc_test_jose_jwe_supported(sup);
	tcase_add_test(sup, test_jose_ml_dsa_supported);
	tcase_add_test(sup, test_jose_jwe_supported_algorithms);
	tcase_add_test(sup, test_jose_jwe_algorithm_is_supported);
	tcase_add_test(sup, test_jose_jwe_supported_encryptions);
	tcase_add_test(sup, test_jose_jwe_encryption_is_supported);

	TCase *core = oidc_test_tcase(s, "core", 0);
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
	oidc_test_jose_jwk(core);
	oidc_test_jose_jwt(core);
	oidc_test_jose_jwe(core);
	tcase_add_test(core, test_jose_hash_bytes);
	tcase_add_test(core, test_jose_version);
	tcase_add_test(core, test_jose_json_facade_scalars);
	oidc_test_jose_legacy(s);
#ifdef OIDC_TEST_FAULTS
	oidc_test_jose_fault(s);
#endif
	return oidc_test_suite_run(s);
}
