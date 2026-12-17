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
 * Copyright (C) 2013-2017 Ping Identity Corporation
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
 * JSON Web Encryption (JWE) encryption and decryption
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "jose/jose.h"

#include "jose/internal.h"

#include <cjose/cjose.h>

#include "util/util.h"

/*
 * decrypt a JWE using the key whose kid matches the JWE protected header
 */
static uint8_t *oidc_jwe_decrypt_by_kid(apr_pool_t *pool, cjose_jwe_t *jwe, apr_hash_t *keys, const char *kid,
					const char *alg, size_t *content_len, oidc_jose_error_t *err) {
	cjose_err cjose_err;
	const oidc_jwk_t *jwk = apr_hash_get(keys, kid, APR_HASH_KEY_STRING);

	if (jwk == NULL) {
		oidc_jose_error(err, "could not find key with kid: %s", kid);
		return NULL;
	}

	/* make sure the key type is compatible with the algorithm, just as the no-kid path does, rather than
	 * relying solely on cjose to reject a mismatch (defense in depth against key/algorithm confusion) */
	if (jwk->kty != oidc_jose_alg2kty(alg)) {
		oidc_jose_error(err, "key type of key with kid \"%s\" does not match the JWE \"alg\" header \"%s\"",
				kid, alg);
		return NULL;
	}

	if ((jwk->use != NULL) && (_oidc_strcmp(jwk->use, OIDC_JOSE_JWK_ENC_STR) != 0)) {
		oidc_jose_error(err, "cannot use non-encryption (\"use=enc\") key with kid: %s", kid);
		return NULL;
	}

	uint8_t *decrypted = cjose_jwe_decrypt(jwe, jwk->cjose_jwk, content_len, &cjose_err);
	if (decrypted == NULL)
		oidc_jose_error(err, "encrypted JWT could not be decrypted with kid %s: %s", kid,
				oidc_cjose_e2s(pool, cjose_err));
	return decrypted;
}

/*
 * decrypt a JWE by trying every configured key whose kty/use is compatible
 * with the JWE's algorithm
 */
static uint8_t *oidc_jwe_decrypt_any(apr_pool_t *pool, cjose_jwe_t *jwe, apr_hash_t *keys, const char *alg,
				     size_t *content_len, oidc_jose_error_t *err) {
	cjose_err cjose_err;
	uint8_t *decrypted = NULL;
	oidc_jwk_t *jwk = NULL;
	int n_tried = 0;

	for (apr_hash_index_t *hi = apr_hash_first(pool, keys); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, NULL, NULL, (void **)&jwk);

		if (jwk->kty != oidc_jose_alg2kty(alg))
			continue;
		if ((jwk->use) && (_oidc_strcmp(jwk->use, OIDC_JOSE_JWK_ENC_STR) != 0))
			continue;

		n_tried++;
		decrypted = cjose_jwe_decrypt(jwe, jwk->cjose_jwk, content_len, &cjose_err);
		if (decrypted != NULL)
			return decrypted;
	}

	if (n_tried == 0)
		oidc_jose_error(err,
				"encrypted JWT could not be decrypted: none of the %d configured keys is compatible "
				"with alg \"%s\"",
				apr_hash_count(keys), alg);
	else
		oidc_jose_error(
		    err,
		    "encrypted JWT could not be decrypted with any of the %d compatible keys: error for last "
		    "tried key is: %s",
		    n_tried, oidc_cjose_e2s(pool, cjose_err));
	return NULL;
}

/*
 * check that the key management algorithm that a JWE names is one that is decrypted here: those that can be
 * configured and are announced, "dir", which this module uses for the state that it encrypts itself, and
 * RSA-OAEP-256, which a key can be published for and that is decrypted when cjose implements it
 *
 * NB: this is not left to cjose or to oidc_jose_alg2kty, which maps any "alg" that starts with "RS" to an RSA key:
 * the "alg" is chosen by the sender of a JWE, who need not be the Provider, and releases of cjose before
 * 0.6.2.3 implement RSA PKCS #1 v1.5 key encryption ("RSA1_5"); support for that was removed because a private
 * key operation that reveals, e.g. by the time that it takes, whether the padding of its input is valid lets
 * the sender decrypt a message, or sign one, without the key (Bleichenbacher, the Marvin attack)
 */
static apr_byte_t oidc_jwe_alg_is_allowed(apr_pool_t *pool, const char *alg) {
	return ((_oidc_strcmp(alg, CJOSE_HDR_ALG_DIR) == 0) ||
		(_oidc_strcmp(alg, OIDC_JOSE_HDR_ALG_RSA_OAEP_256) == 0) ||
		(oidc_jose_jwe_algorithm_is_supported(pool, alg) == TRUE));
}

/*
 * decrypt a JWT and return the plaintext
 */
static uint8_t *oidc_jwe_decrypt_impl(apr_pool_t *pool, cjose_jwe_t *jwe, apr_hash_t *keys, size_t *content_len,
				      oidc_jose_error_t *err) {

	cjose_err cjose_err;
	cjose_header_t *hdr = cjose_jwe_get_protected(jwe);
	const char *kid = cjose_header_get(hdr, CJOSE_HDR_KID, &cjose_err);
	const char *alg = cjose_header_get(hdr, CJOSE_HDR_ALG, &cjose_err);

	if ((keys == NULL) || (apr_hash_count(keys) == 0)) {
		oidc_jose_error(err, "no decryption keys configured");
		return NULL;
	}

	if (oidc_jwe_alg_is_allowed(pool, alg) == FALSE) {
		oidc_jose_error(err, "unsupported JWE \"alg\" value \"%s\"", alg);
		return NULL;
	}

	if (kid != NULL)
		return oidc_jwe_decrypt_by_kid(pool, jwe, keys, kid, alg, content_len, err);

	return oidc_jwe_decrypt_any(pool, jwe, keys, alg, content_len, err);
}

/* the content encryption algorithms that use AES GCM end in this */
#define OIDC_JWE_ENC_GCM_SUFFIX "GCM"
/* the size in bytes of the AES GCM Authentication Tag, RFC 7518 section 5.3 */
#define OIDC_JWE_GCM_TAG_LEN 16

/*
 * check the size of the Authentication Tag of an AES GCM encrypted JWE: RFC 7518 fixes it at 128 bits, but
 * cjose versions before 0.6.2.2 verify only as many bytes as the JWE carries (CVE-2023-37464), so that a
 * modified JWE with a tag truncated to a single byte is accepted in 1 out of 256 attempts; that would
 * include the state and session cookies, which this module encrypts with A256GCM; distributions ship
 * fixed versions under an unchanged version number, so do not rely on the version but check it here
 */
static apr_byte_t oidc_jwe_gcm_tag_is_valid(cjose_jwe_t *jwe, const char *compact, oidc_jose_error_t *err) {
	cjose_err cjose_err;
	uint8_t *tag = NULL;
	size_t tag_len = 0;
	const char *enc = cjose_header_get(cjose_jwe_get_protected(jwe), CJOSE_HDR_ENC, &cjose_err);
	const size_t enc_len = _oidc_strlen(enc);
	const size_t suffix_len = _oidc_strlen(OIDC_JWE_ENC_GCM_SUFFIX);

	if ((enc_len < suffix_len) || (_oidc_strcmp(enc + enc_len - suffix_len, OIDC_JWE_ENC_GCM_SUFFIX) != 0))
		return TRUE;

	/* the Authentication Tag is the last part of the compact serialization */
	const char *s_tag = strrchr(compact, OIDC_CHAR_DOT);
	if ((s_tag == NULL) ||
	    (cjose_base64url_decode(s_tag + 1, _oidc_strlen(s_tag + 1), &tag, &tag_len, &cjose_err) == false)) {
		oidc_jose_error(err, "could not decode the Authentication Tag of the encrypted JWT");
		return FALSE;
	}
	cjose_get_dealloc()(tag);

	if (tag_len != OIDC_JWE_GCM_TAG_LEN) {
		oidc_jose_error(err, "the Authentication Tag of the %s encrypted JWT is %d bytes instead of %d", enc,
				(int)tag_len, OIDC_JWE_GCM_TAG_LEN);
		return FALSE;
	}

	return TRUE;
}

/* the number of separators in the compact serialization of a JWE, which has five parts: RFC 7516 section 3.1 */
#define OIDC_JWE_COMPACT_SEPARATORS 4

/*
 * check if the input has the five parts of the compact serialization of a JWE, as opposed to the three parts
 * of a signed JWT
 */
static apr_byte_t oidc_jwe_is_compact_jwe(const char *input) {
	int n = 0;
	for (const char *p = input; (p != NULL) && (*p != '\0'); p++)
		if (*p == OIDC_CHAR_DOT)
			n++;
	return (n == OIDC_JWE_COMPACT_SEPARATORS);
}

/*
 * report a JWE that cjose could not import, naming the "alg" or the "enc" in its header when that is one that
 * is not supported: cjose returns no more than "invalid argument" for an algorithm that it does not implement
 */
static void oidc_jwe_import_error(apr_pool_t *pool, const char *input, const char *reason, oidc_jose_error_t *err) {
	char *hdr = NULL;
	char *alg = NULL;
	char *enc = NULL;
	oidc_json_t *json = NULL;
	const char *dot = input ? strchr(input, OIDC_CHAR_DOT) : NULL;

	if ((dot != NULL) && (oidc_util_base64url_decode(pool, &hdr, apr_pstrmemdup(pool, input, dot - input)) > 0) &&
	    (oidc_json_parse(pool, hdr, 0, &json, NULL) == TRUE)) {
		oidc_json_object_get_string(pool, json, OIDC_JOSE_HDR_ALG, &alg, NULL);
		oidc_json_object_get_string(pool, json, OIDC_JOSE_HDR_ENC, &enc, NULL);
		oidc_json_decref(json);
	}

	if ((alg != NULL) && (_oidc_strcmp(alg, CJOSE_HDR_ALG_DIR) != 0) &&
	    (oidc_jose_jwe_algorithm_is_supported(pool, alg) == FALSE))
		oidc_jose_error(err, "unsupported JWE \"alg\" value \"%s\" (cjose %s): cjose_jwe_import failed: %s",
				alg, cjose_version(), reason);
	else if ((enc != NULL) && (oidc_jose_jwe_encryption_is_supported(pool, enc) == FALSE))
		oidc_jose_error(err, "unsupported JWE \"enc\" value \"%s\" (cjose %s): cjose_jwe_import failed: %s",
				enc, cjose_version(), reason);
	else
		oidc_jose_error(err, "cjose_jwe_import failed: %s", reason);
}

/*
 * decrypt a JSON Web Token; unless the import must succeed, input that is not a JWE is passed on as it is, but
 * input in the form of a JWE that cannot be imported is an error, as it cannot be a signed JWT either
 */
apr_byte_t oidc_jose_jwe_decrypt(apr_pool_t *pool, const char *input_json, apr_hash_t *keys, char **plaintext,
				 int *plaintext_len, oidc_jose_error_t *err, apr_byte_t import_must_succeed) {
	cjose_err cjose_err;
	cjose_jwe_t *jwe = cjose_jwe_import(input_json, _oidc_strlen(input_json), &cjose_err);
	if ((jwe != NULL) && (oidc_jwe_gcm_tag_is_valid(jwe, input_json, err) == FALSE)) {
		cjose_jwe_release(jwe);
		return FALSE;
	}
	if (jwe != NULL) {
		size_t content_len = 0;
		uint8_t *decrypted = oidc_jwe_decrypt_impl(pool, jwe, keys, &content_len, err);
		if (decrypted != NULL) {
			*plaintext = apr_pcalloc(pool, content_len + 1);
			_oidc_memcpy(*plaintext, decrypted, content_len);
			(*plaintext)[content_len] = '\0';
			cjose_get_dealloc()(decrypted);
			if (plaintext_len)
				*plaintext_len = (int)content_len;
		}
		cjose_jwe_release(jwe);
	} else if ((import_must_succeed == FALSE) && (oidc_jwe_is_compact_jwe(input_json) == FALSE)) {
		*plaintext = apr_pstrdup(pool, input_json);
		if (plaintext_len)
			*plaintext_len = (int)_oidc_strlen(input_json);
	} else {
		oidc_jwe_import_error(pool, input_json, oidc_cjose_e2s(pool, cjose_err), err);
	}
	return (*plaintext != NULL);
}

/*
 * encrypt a JWT
 */
apr_byte_t oidc_jose_jwe_encrypt(apr_pool_t *pool, oidc_jwt_t *jwe, const oidc_jwk_t *jwk, const char *payload,
				 int payload_len, char **serialized, oidc_jose_error_t *err) {

	cjose_header_t *hdr = (cjose_header_t *)jwe->header.value.json;

	if (jwe->header.alg)
		oidc_jose_jwt_hdr_set(jwe, CJOSE_HDR_ALG, jwe->header.alg);
	if (jwe->header.kid)
		oidc_jose_jwt_hdr_set(jwe, CJOSE_HDR_KID, jwe->header.kid);
	if (jwe->header.enc)
		oidc_jose_jwt_hdr_set(jwe, CJOSE_HDR_ENC, jwe->header.enc);
	if (jwe->header.cty)
		oidc_jose_jwt_hdr_set(jwe, CJOSE_HDR_CTY, jwe->header.cty);

	cjose_err cjose_err;
	cjose_jwe_t *cjose_jwe =
	    cjose_jwe_encrypt(jwk->cjose_jwk, hdr, (const uint8_t *)payload, payload_len, &cjose_err);
	if (cjose_jwe == NULL) {
		oidc_jose_error(err, "cjose_jwe_encrypt failed: %s", oidc_cjose_e2s(pool, cjose_err));
		return FALSE;
	}

	char *cser = cjose_jwe_export(cjose_jwe, &cjose_err);
	if (cser == NULL) {
		oidc_jose_error(err, "cjose_jwe_export failed: %s", oidc_cjose_e2s(pool, cjose_err));
		cjose_jwe_release(cjose_jwe);
		return FALSE;
	}

	*serialized = apr_pstrdup(pool, cser);
	cjose_get_dealloc()(cser);
	cjose_jwe_release(cjose_jwe);

	return TRUE;
}

/*
 * return all supported content encryption key algorithms
 */
apr_array_header_t *oidc_jose_jwe_supported_algorithms(apr_pool_t *pool) {
	apr_array_header_t *result = apr_array_make(pool, 8, sizeof(const char *));
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_A128KW;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_A192KW;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_A256KW;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_RSA_OAEP;
	if (oidc_jose_ecdh_es_supported()) {
		APR_ARRAY_PUSH(result, const char *) = OIDC_JOSE_HDR_ALG_ECDH_ES;
		APR_ARRAY_PUSH(result, const char *) = OIDC_JOSE_HDR_ALG_ECDH_ES_A128KW;
		APR_ARRAY_PUSH(result, const char *) = OIDC_JOSE_HDR_ALG_ECDH_ES_A192KW;
		APR_ARRAY_PUSH(result, const char *) = OIDC_JOSE_HDR_ALG_ECDH_ES_A256KW;
	}
	return result;
}

/*
 * check if the provided content encryption key algorithm is supported
 */
apr_byte_t oidc_jose_jwe_algorithm_is_supported(apr_pool_t *pool, const char *alg) {
	return oidc_jose_array_has_string(oidc_jose_jwe_supported_algorithms(pool), alg);
}

/*
 * return all supported encryption algorithms
 */
apr_array_header_t *oidc_jose_jwe_supported_encryptions(apr_pool_t *pool) {
	apr_array_header_t *result = apr_array_make(pool, 5, sizeof(const char *));
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ENC_A128CBC_HS256;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ENC_A192CBC_HS384;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ENC_A256CBC_HS512;
#if (OIDC_JOSE_GCM_SUPPORT)
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ENC_A256GCM;
#endif
	return result;
}

/*
 * check if the provided encryption algorithm is supported
 */
apr_byte_t oidc_jose_jwe_encryption_is_supported(apr_pool_t *pool, const char *enc) {
	return oidc_jose_array_has_string(oidc_jose_jwe_supported_encryptions(pool), enc);
}
