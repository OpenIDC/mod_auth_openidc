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
 * JSON Web Key (JWK) parsing, copying and serialization; jwk_pem.c makes one from a PEM file or a certificate
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "jose/jose.h"

#include "jose/internal.h"

#include <jansson.h>

#include <cjose/cjose.h>

#include <openssl/obj_mac.h> /* the identifiers of the curves, which cjose 0.8 and later no longer includes */

/*
 * create a new JWK
 */
oidc_jwk_t *oidc_jose_jwk_new(apr_pool_t *pool) {
	oidc_jwk_t *jwk = apr_pcalloc(pool, sizeof(oidc_jwk_t));
	return jwk;
}

#define OIDC_JOSE_HDR_KTY "kty"
#define OIDC_JOSE_HDR_KTY_RSA "RSA"
#define OIDC_JOSE_HDR_KTY_EC "EC"

/*
 * parse a JSON object with an "x5c" JWK representation into a cjose JWK object
 */
static cjose_jwk_t *_oidc_jwk_parse_x5c_spec(apr_pool_t *pool, const json_t *json, oidc_jose_error_t *err) {

	cjose_jwk_t *cjose_jwk = NULL;

	char *kty = NULL;
	oidc_jose_get_string(pool, json, OIDC_JOSE_HDR_KTY, FALSE, &kty, NULL);
	if (kty == NULL) {
		oidc_jose_error(err, "no key type \"" OIDC_JOSE_HDR_KTY "\" found in JWK JSON value");
		return NULL;
	}

	if ((_oidc_strcmp(kty, OIDC_JOSE_HDR_KTY_RSA) != 0) && (_oidc_strcmp(kty, OIDC_JOSE_HDR_KTY_EC) != 0)) {
		oidc_jose_error(err, "no \"" OIDC_JOSE_HDR_KTY_RSA "\" or \"" OIDC_JOSE_HDR_KTY_EC
				     "\" key type found JWK JSON value");
		return NULL;
	}

	const json_t *v = json_object_get(json, OIDC_JOSE_JWK_X5C_STR);
	if (v == NULL) {
		oidc_jose_error(err, "no \"" OIDC_JOSE_JWK_X5C_STR "\" key found in JWK JSON value");
		return NULL;
	}

	oidc_jose_jwk_pem_parse_x5c(pool, json, &cjose_jwk, err);

	return cjose_jwk;
}

/*
 * create a JWK struct from a cjose_jwk object
 */
static oidc_jwk_t *oidc_jwk_from_cjose(apr_pool_t *pool, cjose_jwk_t *cjose_jwk, const char *use) {
	cjose_err cjose_err;
	oidc_jwk_t *jwk = oidc_jose_jwk_new(pool);
	jwk->cjose_jwk = cjose_jwk;
	jwk->kid = apr_pstrdup(pool, cjose_jwk_get_kid(jwk->cjose_jwk, &cjose_err));
	jwk->kty = cjose_jwk_get_kty(jwk->cjose_jwk, &cjose_err);
	jwk->use = apr_pstrdup(pool, use);
	return jwk;
}

/*
 * parse a JSON string to a JWK struct
 */
oidc_jwk_t *oidc_jose_jwk_parse(apr_pool_t *pool, const json_t *json, oidc_jose_error_t *err) {
	oidc_jwk_t *result = NULL;
	cjose_jwk_t *cjose_jwk = NULL;
	cjose_err cjose_err;
	oidc_jose_error_t x5c_err;
	char *use = NULL;
	const json_t *v = NULL;
	const json_t *e = NULL;

	const char *s_json = oidc_json_encode(pool, json, OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT);
	if (s_json == NULL) {
		oidc_jose_error(err, "could not serialize JWK");
		return NULL;
	}

	cjose_jwk = cjose_jwk_import(s_json, _oidc_strlen(s_json), &cjose_err);

	if (cjose_jwk == NULL) {
		// exception because x5c is not supported by cjose natively
		// ignore errors set by oidc_jwk_parse_x5c_spec
		cjose_jwk = _oidc_jwk_parse_x5c_spec(pool, json, &x5c_err);
		if (cjose_jwk == NULL) {
			oidc_jose_error(err, "JWK parsing failed: %s", oidc_cjose_e2s(pool, cjose_err));
			return NULL;
		}
	}

	oidc_jose_get_string(pool, json, OIDC_JOSE_JWK_USE_STR, FALSE, &use, NULL);

	result = oidc_jwk_from_cjose(pool, cjose_jwk, use);

	// set alg
	oidc_jose_get_string(pool, json, OIDC_JOSE_JWK_ALG_STR, FALSE, &result->alg, NULL);

	// set x5c array
	v = json_object_get(json, OIDC_JOSE_JWK_X5C_STR);
	if (v && json_is_array(v)) {
		result->x5c = apr_array_make(pool, (int)json_array_size(v), sizeof(const char *));
		for (size_t i = 0; i < json_array_size(v); i++) {
			e = json_array_get(v, i);
			if (json_is_string(e))
				APR_ARRAY_PUSH(result->x5c, const char *) = apr_pstrdup(pool, json_string_value(e));
		}
	}

	// set x5t#256
	v = json_object_get(json, OIDC_JOSE_JWK_X5T256_STR);
	if (v)
		result->x5t_S256 = apr_pstrdup(pool, json_string_value(v));

	// set x5t
	v = json_object_get(json, OIDC_JOSE_JWK_X5T_STR);
	if (v)
		result->x5t = apr_pstrdup(pool, json_string_value(v));

	return result;
}

/*
 * Retain the backend key. The x5c array is new, but its certificate strings still belong to the source pool.
 */
oidc_jwk_t *oidc_jose_jwk_copy(apr_pool_t *pool, const oidc_jwk_t *src) {
	cjose_err err;
	oidc_jwk_t *dst = oidc_jose_jwk_new(pool);
	dst->cjose_jwk = cjose_jwk_retain(src->cjose_jwk, &err);
	dst->kid = apr_pstrdup(pool, src->kid);
	dst->kty = src->kty;
	dst->use = apr_pstrdup(pool, src->use);
	dst->alg = apr_pstrdup(pool, src->alg);
	dst->x5c = NULL;
	if (src->x5c) {
		dst->x5c = apr_array_make(pool, src->x5c->nelts, sizeof(const char *));
		for (int i = 0; i < src->x5c->nelts; i++)
			APR_ARRAY_PUSH(dst->x5c, const char *) = APR_ARRAY_IDX(src->x5c, i, const char *);
	}
	dst->x5t = apr_pstrdup(pool, src->x5t);
	dst->x5t_S256 = apr_pstrdup(pool, src->x5t_S256);
	return dst;
}

/*
 * destroy resources allocated for a JWK struct
 */
void oidc_jose_jwk_destroy(oidc_jwk_t *jwk) {
	if (jwk && jwk->cjose_jwk) {
		cjose_jwk_release(jwk->cjose_jwk);
		jwk->cjose_jwk = NULL;
	}
}

/*
 * destroy a list of JWKs structs
 */
void oidc_jose_jwk_list_destroy_hash(apr_hash_t *keys) {
	const void *key = NULL;
	apr_ssize_t klen = 0;
	if (keys == NULL)
		return;
	for (apr_hash_index_t *hi = apr_hash_first(NULL, keys); hi; hi = apr_hash_next(hi)) {
		oidc_jwk_t *jwk = NULL;
		apr_hash_this(hi, &key, &klen, (void **)&jwk);
		oidc_jose_jwk_destroy(jwk);
		apr_hash_set(keys, key, klen, NULL);
	}
}

/*
 * copy a list (array) of JWKs
 */
apr_array_header_t *oidc_jose_jwk_list_copy(apr_pool_t *pool, apr_array_header_t *src) {
	apr_array_header_t *dst = NULL;

	if (src == NULL)
		return NULL;

	dst = apr_array_make(pool, src->nelts, sizeof(const oidc_jwk_t *));
	for (int i = 0; i < src->nelts; i++)
		APR_ARRAY_PUSH(dst, oidc_jwk_t *) = oidc_jose_jwk_copy(pool, APR_ARRAY_IDX(src, i, const oidc_jwk_t *));

	return dst;
}

/*
 * destroy a list (array) of JWKs
 */
void oidc_jose_jwk_list_destroy(apr_array_header_t *keys_list) {
	if (keys_list == NULL)
		return;
	oidc_jwk_t **jwk = NULL;
	while ((jwk = apr_array_pop(keys_list))) {
		oidc_jose_jwk_destroy(*jwk);
	}
}

/*
 * parse a JSON object in to a JWK struct
 */
apr_byte_t oidc_jose_jwk_parse_json(apr_pool_t *pool, const json_t *json, oidc_jwk_t **jwk, oidc_jose_error_t *err) {
	*jwk = oidc_jose_jwk_parse(pool, json, err);
	return (*jwk != NULL);
}

/*
 * parse a set of JWKs into a list (array) of JWK structs
 */
apr_byte_t oidc_jose_jwks_parse_json(apr_pool_t *pool, const json_t *json, apr_array_header_t **jwk_list,
				     oidc_jose_error_t *err) {
	const json_t *keys = json_object_get(json, OIDC_JOSE_JWKS_KEYS_STR);
	if ((keys == NULL) || (!json_is_array(keys))) {
		oidc_jose_error(err, "JWKS did not contain \"" OIDC_JOSE_JWKS_KEYS_STR "\" array");
		return FALSE;
	}
	*jwk_list = apr_array_make(pool, (int)json_array_size(keys), sizeof(const oidc_jwk_t *));
	for (size_t i = 0; i < json_array_size(keys); i++) {
		const json_t *elem = json_array_get(keys, i);
		if (elem == NULL)
			continue;
		oidc_jwk_t *jwk;
		if (oidc_jose_jwk_parse_json(pool, elem, &jwk, err) != TRUE) {
			/* the keys parsed so far wrap non-pooled cjose/OpenSSL objects: release them rather
			 * than hand the caller a half-built list it has no reason to clean up after a failure */
			oidc_jose_jwk_list_destroy(*jwk_list);
			*jwk_list = NULL;
			return FALSE;
		}
		APR_ARRAY_PUSH(*jwk_list, const oidc_jwk_t *) = jwk;
	}
	return TRUE;
}

/*
 * check if a JSON object is a JWK
 */
apr_byte_t oidc_jose_is_jwk(const json_t *json) {
	const json_t *kty = json_object_get(json, OIDC_JOSE_JWK_KTY_STR);
	if ((kty == NULL) || (!json_is_string(kty))) {
		return FALSE;
	}
	return TRUE;
}

/*
 * check if a JSON object is a set JWKs
 */
apr_byte_t oidc_jose_is_jwks(const json_t *json) {
	const json_t *keys = json_object_get(json, OIDC_JOSE_JWKS_KEYS_STR);
	if ((keys == NULL) || (!json_is_array(keys))) {
		return FALSE;
	}
	return TRUE;
}

/*
 * produce the serialized JSON JWK representation from an oidc_jwk_t structure, with or without the private key
 * material that it may hold
 */
static apr_byte_t oidc_jwk_to_json_impl(apr_pool_t *pool, const oidc_jwk_t *jwk, apr_byte_t with_private, char **s_json,
					oidc_jose_error_t *oidc_err) {
	apr_byte_t rv = FALSE;
	char *s_cjose = NULL;
	cjose_err err;
	json_t *json = NULL;
	json_t *temp = NULL;
	json_error_t json_error;

	// input sanity checks
	if ((jwk == NULL) || (s_json == NULL))
		goto end;

	// get the JWK string representation from cjose
	s_cjose = cjose_jwk_to_json(jwk->cjose_jwk, with_private ? true : false, &err);
	if (s_cjose == NULL) {
		oidc_jose_error(oidc_err, "oidc_jose_jwk_to_json: cjose_jwk_to_json failed: %s",
				oidc_cjose_e2s(pool, err));
		goto end;
	}

	json = json_loads(s_cjose, 0, &json_error);
	if (json == NULL) {
		oidc_jose_error(oidc_err, "oidc_jose_jwk_to_json: json_loads failed");
		goto end;
	}

	if (jwk->use)
		json_object_set_new(json, OIDC_JOSE_JWK_USE_STR, json_string(jwk->use));

	// set alg (RFC 7517 section 4.4); lets an OP pick this key for the named algorithm
	if (jwk->alg)
		json_object_set_new(json, OIDC_JOSE_JWK_ALG_STR, json_string(jwk->alg));

	// set x5c
	if ((jwk->x5c != NULL) && (jwk->x5c->nelts > 0)) {
		temp = json_array();
		for (int i = 0; i < jwk->x5c->nelts; i++)
			json_array_append_new(temp, json_string(APR_ARRAY_IDX(jwk->x5c, i, const char *)));
		json_object_set_new(json, OIDC_JOSE_JWK_X5C_STR, temp);
	}

	// set x5t#256
	if (jwk->x5t_S256 != NULL)
		json_object_set_new(json, OIDC_JOSE_JWK_X5T256_STR, json_string(jwk->x5t_S256));

	// set x5t
	if (jwk->x5t != NULL)
		json_object_set_new(json, OIDC_JOSE_JWK_X5T_STR, json_string(jwk->x5t));

	// generate the string ...
	*s_json = oidc_json_encode(pool, json, OIDC_JSON_ENCODE_ANY | OIDC_JSON_COMPACT | OIDC_JSON_PRESERVE_ORDER);

	rv = (*s_json != NULL);

end:

	if (json)
		json_decref(json);
	if (s_cjose)
		cjose_get_dealloc()(s_cjose);

	return rv;
}

/*
 * convert a JWK struct to a JSON string, including the private key material if the key holds any
 */
apr_byte_t oidc_jose_jwk_to_json(apr_pool_t *pool, const oidc_jwk_t *jwk, char **s_json, oidc_jose_error_t *err) {
	return oidc_jwk_to_json_impl(pool, jwk, TRUE, s_json, err);
}

/*
 * convert a JWK struct to the JSON string that represents it in a published JWK Set: as oidc_jose_jwk_to_json, i.e.
 * with "use", "alg" and the certificate members, but never with private key material, whatever the key holds
 */
apr_byte_t oidc_jose_jwk_to_jwks_json(apr_pool_t *pool, const oidc_jwk_t *jwk, char **s_json, oidc_jose_error_t *err) {
	return oidc_jwk_to_json_impl(pool, jwk, FALSE, s_json, err);
}

/*
 * convert the public part of a JWK struct to a (pool-allocated) JSON string; unlike oidc_jose_jwk_to_json this
 * excludes private key material, which is required when publishing a key (e.g. the DPoP confirmation header)
 */
apr_byte_t oidc_jose_jwk_to_public_json(apr_pool_t *pool, const oidc_jwk_t *jwk, char **s_json,
					oidc_jose_error_t *err) {
	cjose_err cjose_err;
	char *s_cjose = NULL;

	if ((jwk == NULL) || (s_json == NULL))
		return FALSE;

	s_cjose = cjose_jwk_to_json(jwk->cjose_jwk, FALSE /* public only */, &cjose_err);
	if (s_cjose == NULL) {
		oidc_jose_error(err, "cjose_jwk_to_json failed: %s", oidc_cjose_e2s(pool, cjose_err));
		return FALSE;
	}
	*s_json = apr_pstrdup(pool, s_cjose);
	cjose_get_dealloc()(s_cjose);

	return TRUE;
}

/*
 * derive the default JWS signing algorithm for a key (RSA -> RS256; EC -> ES256/384/512 per curve);
 * returns NULL when the key type/curve is unsupported
 */
const char *oidc_jose_jwk_default_jws_alg(const oidc_jwk_t *jwk) {
	if (jwk == NULL)
		return NULL;
	if (jwk->kty == OIDC_JOSE_JWK_KTY_RSA)
		return OIDC_JOSE_HDR_ALG_RS256;
	if (jwk->kty == OIDC_JOSE_JWK_KTY_EC) {
		if (cjose_jwk_EC_get_curve(jwk->cjose_jwk, NULL) == NID_X9_62_prime256v1)
			return OIDC_JOSE_HDR_ALG_ES256;
		if (cjose_jwk_EC_get_curve(jwk->cjose_jwk, NULL) == NID_secp384r1)
			return OIDC_JOSE_HDR_ALG_ES384;
		if (cjose_jwk_EC_get_curve(jwk->cjose_jwk, NULL) == NID_secp521r1)
			return OIDC_JOSE_HDR_ALG_ES512;
	}
	return NULL;
}

/*
 * set a specified key identifier or generate a key identifier and set it
 */
apr_byte_t oidc_jose_jwk_set_or_generate_kid(apr_pool_t *pool, cjose_jwk_t *cjose_jwk, const char *s_kid,
					     const char *key_params, int key_params_len, oidc_jose_error_t *err) {

	char *jwk_kid = NULL;

	if (s_kid != NULL) {
		jwk_kid = apr_pstrdup(pool, s_kid);
	} else {
		/* calculate a unique key identifier (kid) by fingerprinting the key params */
		if (oidc_jose_hash_and_base64url_encode(pool, OIDC_JOSE_ALG_SHA256, key_params, key_params_len,
							&jwk_kid, err) == FALSE) {
			return FALSE;
		}
	}

	cjose_err cjose_err;
	if (cjose_jwk_set_kid(cjose_jwk, jwk_kid, _oidc_strlen(jwk_kid), &cjose_err) == FALSE) {
		oidc_jose_error(err, "cjose_jwk_set_kid failed: %s", oidc_cjose_e2s(pool, cjose_err));
		return FALSE;
	}

	return TRUE;
}

/*
 * create an "oct" symmetric JWK
 */
oidc_jwk_t *oidc_jose_jwk_create_symmetric_key(apr_pool_t *pool, const char *skid, const unsigned char *key,
					       unsigned int key_len, apr_byte_t set_kid, oidc_jose_error_t *err) {

	cjose_err cjose_err;
	cjose_jwk_t *cjose_jwk = cjose_jwk_create_oct_spec(key, key_len, &cjose_err);
	if (cjose_jwk == NULL) {
		oidc_jose_error(err, "cjose_jwk_create_oct_spec failed: %s", oidc_cjose_e2s(pool, cjose_err));
		return NULL;
	}

	if ((set_kid == TRUE) &&
	    (oidc_jose_jwk_set_or_generate_kid(pool, cjose_jwk, skid, (const char *)key, key_len, err) == FALSE)) {
		cjose_jwk_release(cjose_jwk);
		return NULL;
	}

	oidc_jwk_t *jwk = oidc_jose_jwk_new(pool);
	jwk->cjose_jwk = cjose_jwk;
	jwk->kid = apr_pstrdup(pool, cjose_jwk_get_kid(jwk->cjose_jwk, &cjose_err));
	jwk->kty = cjose_jwk_get_kty(jwk->cjose_jwk, &cjose_err);
	return jwk;
}
