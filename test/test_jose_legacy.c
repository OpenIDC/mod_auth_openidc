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
	s[5] = '.';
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

void oidc_test_jose_legacy(Suite *s) {
	TCase *legacy = oidc_test_tcase(s, "legacy", 0);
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
}
