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

#include "test_jose.h"

START_TEST(test_jose_jwk_and_json_and_copy_lists) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const char *dir = oidc_test_srcdir();
	char *pub_path = apr_psprintf(pool, "%s/public.pem", dir);

	oidc_jwk_t *pub = NULL;
	if (oidc_jose_jwk_pem_parse_public_key(pool, NULL, pub_path, &pub, &err) != TRUE) {
		char *e = oidc_jose_e2s(pool, err);
		ck_abort_msg("oidc_jose_jwk_pem_parse_public_key failed: %s", e);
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

START_TEST(test_jwk_json_parse_and_jwks) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_jose_error_t err;
	const char *dir = oidc_test_srcdir();
	char *pub_path = apr_psprintf(pool, "%s/public.pem", dir);

	oidc_jwk_t *pub = NULL;
	if (oidc_jose_jwk_pem_parse_public_key(pool, NULL, pub_path, &pub, &err) != TRUE) {
		char *e = oidc_jose_e2s(pool, err);
		ck_abort_msg("oidc_jose_jwk_pem_parse_public_key failed: %s", e);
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
	ck_assert_int_eq(oidc_jose_jwk_pem_parse_public_key(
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

	ck_assert_int_eq(oidc_jose_jwk_pem_parse_public_key(pool, NULL, certificateFile, &jwk, &err), TRUE);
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

	ck_assert_int_eq(oidc_jose_jwk_pem_parse_public_key(pool, NULL, chainFile, &jwk, &err), TRUE);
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
	ck_assert_int_eq(oidc_jose_jwk_pem_parse_private_key(pool, NULL, "/nonexistent/no-such-key.pem", &jwk, &err),
			 FALSE);

	/* garbage content */
	const char *garbageFile = "garbage-test.pem";
	FILE *out = fopen(garbageFile, "wb");
	ck_assert_ptr_nonnull(out);
	fputs("this is not a PEM file at all", out);
	fclose(out);
	jwk = NULL;
	ck_assert_int_eq(oidc_jose_jwk_pem_parse_private_key(pool, NULL, garbageFile, &jwk, &err), FALSE);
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
	ck_assert_int_eq(oidc_jose_jwk_pem_parse_public_key(pool, NULL, ed25519File, &jwk, &err), FALSE);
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
	ck_assert_int_eq(oidc_jose_jwk_pem_parse_private_key(pool, NULL, ecPrivateKeyFile, &jwk, &err), TRUE);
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

void oidc_test_jose_jwk(TCase *core) {
	tcase_add_test(core, test_jose_jwk_and_json_and_copy_lists);
	tcase_add_test(core, test_jwk_parse_x5c_malformed);
	tcase_add_test(core, test_jwk_parse_x5c_oversized);
	tcase_add_test(core, test_jwk_json_parse_and_jwks);
	tcase_add_test(core, test_jwk_list_destroy);
	tcase_add_test(core, test_jwk_json_x5c_parse);
	tcase_add_test(core, test_jwk_json_x5c_parse_ec);
	tcase_add_test(core, test_jwk_public_key_parse);
	tcase_add_test(core, test_jwk_private_key_parse);
	tcase_add_test(core, test_jwk_parse_json_negatives);
	tcase_add_test(core, test_jwks_parse_json_negatives);
	tcase_add_test(core, test_jwk_to_json_negatives);
	tcase_add_test(core, test_jwk_copy_preserves_x5c);
	tcase_add_test(core, test_jwk_pem_certificate_chain);
	tcase_add_test(core, test_jwk_pem_parse_negatives);
	tcase_add_test(core, test_jwk_default_jws_alg_curves);
}
