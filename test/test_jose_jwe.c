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

/* shared helper: encrypt "this is a secret" to *out_pub's kid (RSA-OAEP/A128CBC-HS256) and
 * hand back the matching pub/priv key pair so decrypt-path tests can craft a keys hash around it */
static char *_jose_test_build_jwe(apr_pool_t *pool, oidc_jwk_t **out_pub, oidc_jwk_t **out_priv) {
	oidc_jose_error_t err;
	const char *dir = oidc_test_srcdir();
	char *pub_path = apr_psprintf(pool, "%s/public.pem", dir);
	char *priv_path = apr_psprintf(pool, "%s/private.pem", dir);

	oidc_jwk_t *pub = NULL;
	ck_assert_msg(oidc_jose_jwk_pem_parse_public_key(pool, NULL, pub_path, &pub, &err) == TRUE,
		      "parse public pem failed");
	oidc_jwk_t *priv = NULL;
	ck_assert_msg(oidc_jose_jwk_pem_parse_private_key(pool, NULL, priv_path, &priv, &err) == TRUE,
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
	char *rv = apr_pstrcat(pool, apr_pstrmemdup(pool, b64, b64_len), strchr(jwe, '.'), NULL);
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

	ck_assert_int_eq(oidc_jose_jwk_pem_parse_private_key(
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
	    oidc_jose_jwk_pem_parse_public_key(pool, NULL, apr_psprintf(pool, "%s/public.pem", dir), &pub, &err), TRUE);
	ck_assert_int_eq(
	    oidc_jose_jwk_pem_parse_private_key(pool, NULL, apr_psprintf(pool, "%s/private.pem", dir), &priv, &err),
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

	/* three parts are not a JWE and are still passed on, unless a JWE is what must be there;
	 * failure must clear any previous *plaintext */
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, "a.b.c", keys, &plaintext, &plaintext_len, &err, FALSE), TRUE);
	ck_assert_str_eq(plaintext, "a.b.c");
	_oidc_memset(&err, 0, sizeof(err));
	ck_assert_int_eq(oidc_jose_jwe_decrypt(pool, "a.b.c", keys, &plaintext, &plaintext_len, &err, TRUE), FALSE);
	ck_assert_ptr_null(plaintext);
	ck_assert_msg(_oidc_strstr(err.text, "cjose_jwe_import failed") == err.text, "%s", err.text);
}
END_TEST

void oidc_test_jose_jwe_supported(TCase *sup) {
	tcase_add_test(sup, test_jose_ecdh_es_supported);
}

void oidc_test_jose_jwe(TCase *core) {
	tcase_add_test(core, test_jose_jwe_decrypt_plaintext);
	tcase_add_test(core, test_jwe_decrypt_kid_not_found);
	tcase_add_test(core, test_jwe_decrypt_kty_mismatch);
	tcase_add_test(core, test_jwe_decrypt_use_mismatch);
	tcase_add_test(core, test_jwe_decrypt_refuses_rsa1_5);
	tcase_add_test(core, test_jwe_decrypt_no_keys_configured);
	tcase_add_test(core, test_jwe_decrypt_refuses_truncated_gcm_tag);
	tcase_add_test(core, test_jwe_decrypt_skips_signing_keys);
	tcase_add_test(core, test_jwe_encrypt_decrypt_cbc_hs_cty);
	tcase_add_test(core, test_jwe_decrypt_ecdh_es);
	tcase_add_test(core, test_jwe_decrypt_ecdh_es_negatives);
	tcase_add_test(core, test_jwe_encrypt_decrypt_ecdh_es);
	tcase_add_test(core, test_jwe_import_error);
}
