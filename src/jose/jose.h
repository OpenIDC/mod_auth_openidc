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
 * JSON Object Signing and Encryption
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#ifndef _MOD_AUTH_OPENIDC_JOSE_H_
#define _MOD_AUTH_OPENIDC_JOSE_H_

#include "const.h"

#include <apr_hash.h>
#include <apr_pools.h>
#include <apr_strings.h>
#include <apr_tables.h>

#include "json.h"
#include "types.h"

/* the OIDC_JOSE_*_SUPPORT macros below evaluate OPENSSL_VERSION_NUMBER in #if
 * directives, where the preprocessor treats an undefined identifier as 0; the
 * OpenSSL version must therefore be known before they are defined */
#include <openssl/opensslv.h>

/* opaque forward declaration of the OpenSSL BIO type used in the oidc_jose_jwk_pem_bio_to_jwk() prototype below */
typedef struct bio_st BIO;

#ifndef APR_ARRAY_IDX
#define APR_ARRAY_IDX(ary, i, type) (((type *)(ary)->elts)[i])
#endif

#ifndef APR_ARRAY_PUSH
#define APR_ARRAY_PUSH(ary, type) (*((type *)apr_array_push(ary)))
#endif

#define OIDC_JOSE_ALG_SHA1 "sha1"
#define OIDC_JOSE_ALG_SHA256 "sha256"

/* indicate support for OpenSSL version dependent features */
#define OIDC_JOSE_EC_SUPPORT OPENSSL_VERSION_NUMBER >= 0x1000100f
#define OIDC_JOSE_GCM_SUPPORT OPENSSL_VERSION_NUMBER >= 0x1000100f

/* error message element sizes */
#define OIDC_JOSE_ERROR_TEXT_LENGTH 200
#define OIDC_JOSE_ERROR_SOURCE_LENGTH 80
#define OIDC_JOSE_ERROR_FUNCTION_LENGTH 80

/* the OIDC jwk fields as references in RFC 5741 */
#define OIDC_JOSE_JWK_KID_STR "kid"	    // Key ID
#define OIDC_JOSE_JWK_KTY_STR "kty"	    // Key type
#define OIDC_JOSE_JWK_USE_STR "use"	    // Key usage (enc|sig)
#define OIDC_JOSE_JWK_X5C_STR "x5c"	    // X509 certificate chain
#define OIDC_JOSE_JWK_X5T_STR "x5t"	    // X509 SHA-1 thumbprint
#define OIDC_JOSE_JWK_X5T256_STR "x5t#S256" // X509 SHA-256 thumbprint
#define OIDC_JOSE_JWK_SIG_STR "sig"	    // use signature type
#define OIDC_JOSE_JWK_ENC_STR "enc"	    // use encryption type
#define OIDC_JOSE_JWK_ALG_STR "alg"	    // algorithm intended for use with the key

/* the OIDC jwks fields from RFC 5741 */
#define OIDC_JOSE_JWKS_KEYS_STR "keys" // Array of JWKs

/* Backend-independent JOSE names and values. Key types match cjose and are compile-time asserted. */
#define OIDC_JOSE_HDR_ALG "alg"
#define OIDC_JOSE_HDR_ENC "enc"
#define OIDC_JOSE_HDR_KID "kid"
#define OIDC_JOSE_HDR_ALG_DIR "dir"
#define OIDC_JOSE_HDR_ALG_RSA_OAEP_256 "RSA-OAEP-256"
#define OIDC_JOSE_HDR_ALG_ECDH_ES "ECDH-ES"
#define OIDC_JOSE_HDR_ALG_ECDH_ES_A128KW "ECDH-ES+A128KW"
#define OIDC_JOSE_HDR_ALG_ECDH_ES_A192KW "ECDH-ES+A192KW"
#define OIDC_JOSE_HDR_ALG_ECDH_ES_A256KW "ECDH-ES+A256KW"
#define OIDC_JOSE_HDR_ALG_RS256 "RS256"
#define OIDC_JOSE_HDR_ALG_PS256 "PS256"
#define OIDC_JOSE_HDR_ALG_HS256 "HS256"
#define OIDC_JOSE_HDR_ALG_ES256 "ES256"
#define OIDC_JOSE_HDR_ALG_ES384 "ES384"
#define OIDC_JOSE_HDR_ALG_ES512 "ES512"
#define OIDC_JOSE_HDR_ALG_EDDSA "EdDSA"
#define OIDC_JOSE_HDR_ENC_A256GCM "A256GCM"
#define OIDC_JOSE_HDR_ENC_A128CBC_HS256 "A128CBC-HS256"

#define OIDC_JOSE_JWK_KTY_RSA 1
#define OIDC_JOSE_JWK_KTY_EC 2
#define OIDC_JOSE_JWK_KTY_OCT 3

/* struct for returning errors to the caller */
typedef struct {
	char source[OIDC_JOSE_ERROR_SOURCE_LENGTH];
	int line;
	char function[OIDC_JOSE_ERROR_FUNCTION_LENGTH];
	char text[OIDC_JOSE_ERROR_TEXT_LENGTH];
} oidc_jose_error_t;

/*
 * error handling functions
 */
#define oidc_jose_error(err, msg, ...) _oidc_jose_error_set(err, __FILE__, __LINE__, __FUNCTION__, msg, ##__VA_ARGS__)
#define oidc_jose_error_openssl(err, msg, ...)                                                                         \
	_oidc_jose_error_set(err, __FILE__, __LINE__, __FUNCTION__, "%s() failed: %s", msg,                            \
			     ERR_error_string(ERR_get_error(), NULL), ##__VA_ARGS__)
#define oidc_jose_e2s(pool, err) apr_psprintf(pool, "[%s:%d: %s]: %s", err.source, err.line, err.function, err.text)

/*
 * helper functions
 */

/* helpers to find out about the supported ala/enc algorithms */
apr_array_header_t *oidc_jose_jws_supported_algorithms(apr_pool_t *pool);
apr_byte_t oidc_jose_jws_algorithm_is_supported(apr_pool_t *pool, const char *alg);
apr_array_header_t *oidc_jose_jwe_supported_algorithms(apr_pool_t *pool);
apr_byte_t oidc_jose_jwe_algorithm_is_supported(apr_pool_t *pool, const char *alg);
apr_array_header_t *oidc_jose_jwe_supported_encryptions(apr_pool_t *pool);
apr_byte_t oidc_jose_jwe_encryption_is_supported(apr_pool_t *pool, const char *enc);

/* return the version string of the underlying JOSE backend library */
const char *oidc_jose_version(void);

/*
 * check if the underlying JOSE backend library implements the ML-DSA signature algorithms (RFC 9964), which its
 * version does not tell; NB: the module itself does not verify ML-DSA signatures (yet), whatever this returns
 */
apr_byte_t oidc_jose_ml_dsa_supported(void);

/* hash helpers */
apr_byte_t oidc_jose_hash_string(apr_pool_t *pool, const char *alg, const char *msg, char **hash,
				 unsigned int *hash_len, oidc_jose_error_t *err);
int oidc_jose_hash_length(const char *alg);
apr_byte_t oidc_jose_hash_bytes(apr_pool_t *pool, const char *s_digest, const unsigned char *input,
				unsigned int input_len, unsigned char **output, unsigned int *output_len,
				oidc_jose_error_t *err);
apr_byte_t oidc_jose_hash_and_base64url_encode(apr_pool_t *pool, const char *openssl_hash_algo, const char *input,
					       int input_len, char **output, oidc_jose_error_t *err);

/* Copy a string claim into pool. A missing or wrongly typed claim leaves *result unchanged
 * and returns FALSE only if mandatory. */
apr_byte_t oidc_jose_get_string(apr_pool_t *pool, const oidc_json_t *json, const char *claim_name,
				apr_byte_t is_mandatory, char **result, oidc_jose_error_t *err);
/* Read a numeric claim. A missing or wrongly typed claim sets *result to OIDC_JWT_CLAIM_TIME_EMPTY
 * and returns FALSE only if mandatory. */
apr_byte_t oidc_jose_get_timestamp(const oidc_json_t *json, const char *claim_name, apr_byte_t is_mandatory,
				   double *result, oidc_jose_error_t *err);

apr_byte_t oidc_jose_compress(apr_pool_t *pool, const char *input, int input_len, char **output, int *output_len,
			      oidc_jose_error_t *err);
apr_byte_t oidc_jose_uncompress(apr_pool_t *pool, const char *input, int input_len, char **output, int *output_len,
				oidc_jose_error_t *err);

/* a parsed JWK/JWT JSON object */
typedef struct oidc_jose_json_t {
	/* parsed JSON struct representation */
	oidc_json_t *json;
	/* string representation */
	char *str;
} oidc_jose_json_t;

/*
 * JSON Web Key handling
 */

/* parsed JWK */
struct oidc_jwk_t {
	/* use type */
	char *use;
	/* JWK "alg" (algorithm) parameter (optional; RFC 7517 section 4.4); when set it is published in the
	 * JWKs so an OP can select this key for the named algorithm, and it drives per-alg key duplication */
	char *alg;
	/* key type */
	int kty;
	/* key identifier */
	char *kid;
	/* X.509 Certificate Chain */
	apr_array_header_t *x5c;
	/* X.509 Certificate SHA-1 Thumbprint */
	char *x5t;
	/* X.509 Certificate SHA-256 Thumbprint */
	char *x5t_S256;
	/* backend-private handle to the JOSE library's key object (currently a cjose_jwk_t); typed as
	 * void* so this public header needs no backend types: only the files in jose/,
	 * which include the real backend header, may dereference or operate on it */
	void *cjose_jwk;
};

/* Set *plaintext to NULL on failure, or to a string in pool on success, with plaintext_len (if
 * supplied) receiving the byte count without the trailing NUL. When import_must_succeed is FALSE,
 * input that cannot be imported and does not look like a compact JWE is copied through unchanged. */
apr_byte_t oidc_jose_jwe_decrypt(apr_pool_t *pool, const char *input_json, apr_hash_t *keys, char **plaintext,
				 int *plaintext_len, oidc_jose_error_t *err, apr_byte_t import_must_succeed);
/* Release each parsed or copied key with oidc_jose_jwk_destroy. The pool owns the wrapper.
 * A copy retains the backend key and borrows the source's x5c strings. */
oidc_jwk_t *oidc_jose_jwk_parse(apr_pool_t *pool, const oidc_json_t *json, oidc_jose_error_t *err);
oidc_jwk_t *oidc_jose_jwk_copy(apr_pool_t *pool, const oidc_jwk_t *jwk);
/* parse a JSON object (JWK) in to a JWK struct */
apr_byte_t oidc_jose_jwk_parse_json(apr_pool_t *pool, const oidc_json_t *json, oidc_jwk_t **jwk,
				    oidc_jose_error_t *err);
/* parse a JSON object (JWKS) to a list of JWK structs */
apr_byte_t oidc_jose_jwks_parse_json(apr_pool_t *pool, const oidc_json_t *json, apr_array_header_t **jwk_list,
				     oidc_jose_error_t *err);
/* test if JSON object looks like JWK */
apr_byte_t oidc_jose_is_jwk(const oidc_json_t *json);
/* test if JSON object looks like JWKS */
apr_byte_t oidc_jose_is_jwks(const oidc_json_t *json);
/* convert a JWK struct to a JSON string, including the private key material if the key holds any */
apr_byte_t oidc_jose_jwk_to_json(apr_pool_t *pool, const oidc_jwk_t *jwk, char **s_json, oidc_jose_error_t *err);
/* convert a JWK struct to its JSON string in a published JWK Set: as oidc_jose_jwk_to_json, without private key
 * material */
apr_byte_t oidc_jose_jwk_to_jwks_json(apr_pool_t *pool, const oidc_jwk_t *jwk, char **s_json, oidc_jose_error_t *err);
/* convert the PUBLIC part of a JWK struct to a JSON string (excludes private key material) */
apr_byte_t oidc_jose_jwk_to_public_json(apr_pool_t *pool, const oidc_jwk_t *jwk, char **s_json, oidc_jose_error_t *err);
/* derive the default JWS signing algorithm for a key (RS256 for RSA; ES256/384/512 per EC curve); NULL if unsupported
 */
const char *oidc_jose_jwk_default_jws_alg(const oidc_jwk_t *jwk);
/* destroy resources allocated for a JWK struct */
void oidc_jose_jwk_destroy(oidc_jwk_t *jwk);
/* destroy a list of JWKs structs */
void oidc_jose_jwk_list_destroy_hash(apr_hash_t *keys);
apr_array_header_t *oidc_jose_jwk_list_copy(apr_pool_t *pool, apr_array_header_t *src);
void oidc_jose_jwk_list_destroy(apr_array_header_t *keys_list);
/* create an "oct" symmetric JWK */
oidc_jwk_t *oidc_jose_jwk_create_symmetric_key(apr_pool_t *pool, const char *kid, const unsigned char *key,
					       unsigned int key_len, apr_byte_t set_kid, oidc_jose_error_t *err);

/* jwk_pem.c */
/* parse an X.509 PEM formatted certificate file with a public key to a JWK struct */
apr_byte_t oidc_jose_jwk_pem_parse_public_key(apr_pool_t *pool, const char *kid, const char *filename, oidc_jwk_t **jwk,
					      oidc_jose_error_t *err);
/* parse an X.509 PEM formatted private key file to a JWK */
apr_byte_t oidc_jose_jwk_pem_parse_private_key(apr_pool_t *pool, const char *kid, const char *filename,
					       oidc_jwk_t **jwk, oidc_jose_error_t *err);
/* the same for a key or certificate in PEM that was read into a BIO */
apr_byte_t oidc_jose_jwk_pem_bio_to_jwk(apr_pool_t *pool, BIO *input, const char *kid, oidc_jwk_t **jwk,
					apr_byte_t is_private_key, oidc_jose_error_t *err);

/*
 * JSON Web Token handling
 */

/* represents NULL timestamp */
#define OIDC_JWT_CLAIM_TIME_EMPTY -1

/* a parsed JWT header */
typedef struct oidc_jwt_hdr_t {
	/* parsed header value */
	oidc_jose_json_t value;
	/* JWT "alg" claim value; signing algorithm */
	char *alg;
	/* JWT "kid" claim value; key identifier */
	char *kid;
	/* JWT "enc" claim value; encryption algorithm */
	char *enc;
	/* JWT "cty" claim value; content type (e.g. "JWT" for a Nested JWT) */
	char *cty;
	/* JWT "x5t" thumbprint */
	char *x5t;
} oidc_jwt_hdr_t;

/* parsed JWT payload */
typedef struct oidc_jwt_payload_t {
	/* parsed payload value */
	oidc_jose_json_t value;
	/* JWT "iss" claim value; JWT issuer */
	char *iss;
	/* JWT "sub" claim value; subject/principal */
	char *sub;
	/* parsed JWT "exp" claim value; token expiry */
	double exp;
	/* parsed JWT "iat" claim value; issued-at timestamp */
	double iat;
} oidc_jwt_payload_t;

/* parsed JWT */
typedef struct oidc_jwt_t {
	/* parsed JWT header */
	oidc_jwt_hdr_t header;
	/* parsed JWT payload */
	oidc_jwt_payload_t payload;
	/* backend-private handle to the JOSE library's signature object (currently a cjose_jws_t); typed
	 * as void* so this public header needs no backend types: only the files in jose/,
	 * which include the real backend header, may dereference or operate on it */
	void *cjose_jws;
} oidc_jwt_t;

/* Both successful parsing and oidc_jose_jwt_new return a pool-allocated wrapper. Call
 * oidc_jose_jwt_destroy before clearing the pool to release its JSON and signature resources. */
apr_byte_t oidc_jose_jwt_parse(apr_pool_t *pool, const char *s_json, oidc_jwt_t **j_jwt, apr_hash_t *keys,
			       apr_byte_t compress, oidc_jose_error_t *err);
/* sign a JWT with a JWK */
apr_byte_t oidc_jose_jwt_sign(apr_pool_t *pool, oidc_jwt_t *jwt, const oidc_jwk_t *jwk, apr_byte_t compress,
			      oidc_jose_error_t *err);
/* Verify the signature with a key from the borrowed set. Claim validation is up to the caller. */
apr_byte_t oidc_jose_jwt_verify(apr_pool_t *pool, oidc_jwt_t *jwt, apr_hash_t *keys, oidc_jose_error_t *err);
/* perform compact serialization on a JWT and return the resulting string */
char *oidc_jose_jwt_serialize(apr_pool_t *pool, oidc_jwt_t *jwt, oidc_jose_error_t *err);
/* encrypt JWT */
apr_byte_t oidc_jose_jwe_encrypt(apr_pool_t *pool, oidc_jwt_t *jwe, const oidc_jwk_t *jwk, const char *payload,
				 int payload_len, char **serialized, oidc_jose_error_t *err);

/* create a new JWT */
oidc_jwt_t *oidc_jose_jwt_new(apr_pool_t *pool, int create_header, int create_payload);
/* destroy resources allocated for JWT */
void oidc_jose_jwt_destroy(oidc_jwt_t *jwt);

/* get a header value from a JWT */
const char *oidc_jose_jwt_hdr_get(oidc_jwt_t *jwt, const char *key);
/* set a JWT header member to a string value */
void oidc_jose_jwt_hdr_set(oidc_jwt_t *jwt, const char *key, const char *value);
/* set a JWT header member to a raw (pre-serialized) JSON value */
apr_byte_t oidc_jose_jwt_hdr_set_json(oidc_jwt_t *jwt, const char *key, const char *raw_json, oidc_jose_error_t *err);
/* return the key type of a JWT */
int oidc_jose_jwt_alg2kty(const oidc_jwt_t *jwt);
/* return the key type (cjose kty) that the provided JWA algorithm name requires, or -1 if unknown */
int oidc_jose_alg2kty(const char *alg);
/* return the key size for an algorithm */
unsigned int oidc_jose_alg2keysize(const char *alg);

/* the decoded header of a compact-serialized JWT, and the alg, enc and kid values from it when asked for */
char *oidc_jose_jwt_header_peek(request_rec *r, const char *jwt, char **alg, char **enc, char **kid);

/* hash a string with an OpenSSL digest and base64url-encode the result */
apr_byte_t oidc_jose_hash_string_and_base64url_encode(request_rec *r, const char *openssl_hash_algo, const char *input,
						      char **output);

#endif /* _MOD_AUTH_OPENIDC_JOSE_H_ */
