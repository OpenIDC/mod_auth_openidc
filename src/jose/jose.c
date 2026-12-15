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
 * JSON Web Token handling
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include <apr_base64.h>
#define APR_WANT_BYTEFUNC
#include <apr_want.h>

#ifdef USE_LIBBROTLI
#include <brotli/decode.h>
#include <brotli/encode.h>
#endif
#ifdef USE_ZLIB
#include <zlib.h>
#endif

#include "jose/jose.h"

/* cjose exposes the backend JSON type, so this file is the only raw JSON user outside json.c. */
#include <jansson.h>

#include <cjose/cjose.h>

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#endif

#include "util/util.h"

#include "jose/internal.h"

/*
 * assemble an error report
 */
void _oidc_jose_error_set(oidc_jose_error_t *error, const char *source, const int line, const char *function,
			  const char *fmt, ...) {
	if (error == NULL)
		return;
	snprintf(error->source, OIDC_JOSE_ERROR_SOURCE_LENGTH, "%s", source);
	error->line = line;
	snprintf(error->function, OIDC_JOSE_ERROR_FUNCTION_LENGTH, "%s", function);
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(error->text, OIDC_JOSE_ERROR_TEXT_LENGTH, fmt ? fmt : "(null)", ap);
	va_end(ap);
}

/*
 * hash a sequence of bytes with a specific algorithm and return the result as a base64url-encoded \0 terminated string
 */
apr_byte_t oidc_jose_hash_and_base64url_encode(apr_pool_t *pool, const char *openssl_hash_algo, const char *input,
					       int input_len, char **output, oidc_jose_error_t *err) {
	unsigned char *hashed = NULL;
	unsigned int hashed_len = 0;
	if (oidc_jose_hash_bytes(pool, openssl_hash_algo, (const unsigned char *)input, input_len, &hashed, &hashed_len,
				 err) == FALSE)
		return FALSE;
	char *out = NULL;
	size_t out_len;
	cjose_err cjose_err;
	if (cjose_base64url_encode(hashed, hashed_len, &out, &out_len, &cjose_err) == FALSE) {
		oidc_jose_error(err, "cjose_base64url_encode failed: %s", oidc_cjose_e2s(pool, cjose_err));
		return FALSE;
	}
	*output = apr_pstrmemdup(pool, out, out_len);
	cjose_get_dealloc()(out);
	return TRUE;
}

/*
 * check if a string is an element of an array of strings
 */
static apr_byte_t oidc_jose_array_has_string(apr_array_header_t *haystack, const char *needle) {
	int i = 0;
	while (i < haystack->nelts) {
		if (_oidc_strcmp(APR_ARRAY_IDX(haystack, i, const char *), needle) == 0)
			return TRUE;
		i++;
	}
	return FALSE;
}

/*
 * return all supported signing algorithms
 */
apr_array_header_t *oidc_jose_jws_supported_algorithms(apr_pool_t *pool) {
	apr_array_header_t *result = apr_array_make(pool, 12, sizeof(const char *));
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_RS256;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_RS384;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_RS512;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_PS256;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_PS384;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_PS512;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_HS256;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_HS384;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_HS512;
#if (OIDC_JOSE_EC_SUPPORT)
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_ES256;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_ES384;
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_ES512;
#endif
	APR_ARRAY_PUSH(result, const char *) = CJOSE_HDR_ALG_NONE;
	return result;
}

/*
 * check if the provided signing algorithm is supported
 */
apr_byte_t oidc_jose_jws_algorithm_is_supported(apr_pool_t *pool, const char *alg) {
	return oidc_jose_array_has_string(oidc_jose_jws_supported_algorithms(pool), alg);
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

/*
 * get (optional) string from JWT
 */
apr_byte_t oidc_jose_get_string(apr_pool_t *pool, const json_t *json, const char *claim_name, apr_byte_t is_mandatory,
				char **result, oidc_jose_error_t *err) {
	const json_t *v = json_object_get(json, claim_name);
	if (v != NULL) {
		if (json_is_string(v)) {
			*result = apr_pstrdup(pool, json_string_value(v));
		} else if (is_mandatory) {
			oidc_jose_error(err, "mandatory JSON key \"%s\" was found but the type is not a string",
					claim_name);
			return FALSE;
		}
	} else if (is_mandatory) {
		oidc_jose_error(err, "mandatory JSON key \"%s\" could not be found", claim_name);
		return FALSE;
	}
	return TRUE;
}

/*
 * parse (optional) timestamp from payload
 */
apr_byte_t oidc_jose_get_timestamp(const json_t *json, const char *claim_name, apr_byte_t is_mandatory, double *result,
				   oidc_jose_error_t *err) {
	*result = OIDC_JWT_CLAIM_TIME_EMPTY;
	const json_t *v = json_object_get(json, claim_name);
	if (v != NULL) {
		if (json_is_number(v)) {
			*result = json_number_value(v);
		} else if (is_mandatory) {
			oidc_jose_error(err, "mandatory JSON key \"%s\" was found but the type is not a number",
					claim_name);
			return FALSE;
		}
	} else if (is_mandatory) {
		oidc_jose_error(err, "mandatory JSON key \"%s\" could not be found", claim_name);
		return FALSE;
	}
	return TRUE;
}

#define OIDC_CJOSE_UNCOMPRESS_CHUNK 8192
/* absolute cap on the decompressed output to prevent decompression bombs */
#define OIDC_CJOSE_UNCOMPRESS_MAX (10 * 1024 * 1024)

#ifdef USE_LIBBROTLI

/*
 * deflate using libbrotli
 */
static apr_byte_t oidc_jose_brotli_compress(apr_pool_t *pool, const char *input, int input_len, char **output,
					    int *output_len, oidc_jose_error_t *err) {
	size_t len = BrotliEncoderMaxCompressedSize(input_len);
	*output = apr_pcalloc(pool, len);
	if (BrotliEncoderCompress(BROTLI_DEFAULT_QUALITY, BROTLI_DEFAULT_WINDOW, BROTLI_MODE_TEXT, input_len,
				  (const uint8_t *)input, &len, (uint8_t *)*output) != BROTLI_TRUE) {
		oidc_jose_error(err, "BrotliEncoderCompress failed: compression error or buffer too small");
		return FALSE;
	}
	*output_len = len;
	return TRUE;
}

/* Stream Brotli output into a doubling buffer so valid high-ratio payloads fit below the bomb cap. */
static apr_byte_t oidc_jose_brotli_uncompress(apr_pool_t *pool, const char *input, int input_len, char **output,
					      int *output_len, oidc_jose_error_t *err) {
	apr_byte_t rv = FALSE;
	BrotliDecoderResult res = BROTLI_DECODER_RESULT_ERROR;
	size_t len = OIDC_CJOSE_UNCOMPRESS_CHUNK;
	size_t available_in = (size_t)input_len;
	const uint8_t *next_in = (const uint8_t *)input;
	size_t total_out = 0;
	char *buf = apr_pcalloc(pool, len);
	char *tmp = NULL;

	BrotliDecoderState *state = BrotliDecoderCreateInstance(NULL, NULL, NULL);
	if (state == NULL) {
		oidc_jose_error(err, "BrotliDecoderCreateInstance failed");
		return FALSE;
	}

	while (1) {
		size_t available_out = len - total_out;
		uint8_t *next_out = (uint8_t *)(buf + total_out);
		res = BrotliDecoderDecompressStream(state, &available_in, &next_in, &available_out, &next_out, NULL);
		total_out = len - available_out;
		if (res == BROTLI_DECODER_RESULT_SUCCESS)
			break;
		if (res != BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
			/* a decode error, or a truncated stream asking for more input */
			oidc_jose_error(err, "BrotliDecoderDecompressStream failed: %d", res);
			goto end;
		}
		if (len >= OIDC_CJOSE_UNCOMPRESS_MAX) {
			oidc_jose_error(err, "brotli output would exceed %d bytes", OIDC_CJOSE_UNCOMPRESS_MAX);
			goto end;
		}
		/* grow by doubling, as the zlib side does and for the same reasons */
		size_t next = (len > OIDC_CJOSE_UNCOMPRESS_MAX / 2) ? OIDC_CJOSE_UNCOMPRESS_MAX : len * 2;
		tmp = apr_pcalloc(pool, next);
		_oidc_memcpy(tmp, buf, len);
		len = next;
		buf = tmp;
	}

	*output = buf;
	*output_len = (int)total_out;
	rv = TRUE;

end:

	BrotliDecoderDestroyInstance(state);

	return rv;
}

#endif

#ifdef USE_ZLIB

/*
 * deflate using zlib
 */
static apr_byte_t oidc_jose_zlib_compress(apr_pool_t *pool, const char *input, int input_len, char **output,
					  int *output_len, oidc_jose_error_t *err) {
	apr_byte_t rv = FALSE;
	int status = Z_OK;
	z_stream zlib;

	zlib.zalloc = Z_NULL;
	zlib.zfree = Z_NULL;
	zlib.opaque = Z_NULL;
	zlib.next_in = (Bytef *)input;
	zlib.avail_in = input_len;

	/*
	 * Small window and memory settings avoid oversized allocations for short payloads. The zlib
	 * header records the window size, so the default inflate path remains compatible.
	 */
	status = deflateInit2(&zlib, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 12, 5, Z_DEFAULT_STRATEGY);
	if (status != Z_OK) {
		oidc_jose_error(err, "deflateInit2() failed: %d", status);
		goto end;
	}

	/* deflateBound accounts for the zlib header/trailer overhead that dominates for
	 * short inputs; a fixed input_len * 2 buffer made deflate fail on values of a
	 * few bytes, silently preventing such values from being cached */
	/* the (uInt) narrowing is safe: input_len is an int so deflateBound's small
	 * relative overhead keeps the result well within uInt range */
	uLong output_max = deflateBound(&zlib, input_len);
	*output = apr_pcalloc(pool, output_max);
	zlib.next_out = (Bytef *)(*output);
	zlib.avail_out = (uInt)output_max;

	status = deflate(&zlib, Z_FINISH);
	if (status != Z_STREAM_END) {
		oidc_jose_error(err, "deflate() failed: %d", status);
		goto end;
	}

	*output_len = (int)zlib.total_out;

	rv = TRUE;

end:

	deflateEnd(&zlib);

	return rv;
}

/*
 * inflate using zlib
 */
static apr_byte_t oidc_jose_zlib_uncompress(apr_pool_t *pool, const char *input, int input_len, char **output,
					    int *output_len, apr_byte_t *capped, oidc_jose_error_t *err) {
	apr_byte_t rv = FALSE;
	int status = Z_OK;
	size_t len = OIDC_CJOSE_UNCOMPRESS_CHUNK;
	char *tmp = NULL;
	char *buf = apr_pcalloc(pool, len);
	z_stream zlib;

	/* whether inflation was stopped at the output cap: the one failure that must not be passed
	 * through as "not a zlib stream after all" - see the caller */
	*capped = FALSE;

	zlib.zalloc = Z_NULL;
	zlib.zfree = Z_NULL;
	zlib.opaque = Z_NULL;
	zlib.avail_in = (uInt)input_len;
	zlib.next_in = (Bytef *)input;
	zlib.total_out = 0;

	status = inflateInit(&zlib);
	if (status != Z_OK) {
		oidc_jose_error(err, "inflateInit() failed: %d", status);
		goto end;
	}

	while (status == Z_OK) {
		/* Double pooled buffers; fixed growth retains old allocations and becomes quadratic. */
		if (zlib.total_out >= len) {
			if (len >= OIDC_CJOSE_UNCOMPRESS_MAX) {
				*capped = TRUE;
				oidc_jose_error(err, "inflate() output would exceed %d bytes",
						OIDC_CJOSE_UNCOMPRESS_MAX);
				goto end;
			}
			size_t next = (len > OIDC_CJOSE_UNCOMPRESS_MAX / 2) ? OIDC_CJOSE_UNCOMPRESS_MAX : len * 2;
			tmp = apr_pcalloc(pool, next);
			_oidc_memcpy(tmp, buf, len);
			len = next;
			buf = tmp;
		}
		zlib.next_out = (Bytef *)(buf + zlib.total_out);
		zlib.avail_out = (uInt)(len - zlib.total_out);
		status = inflate(&zlib, Z_SYNC_FLUSH);
	}

	if (status != Z_STREAM_END) {
		oidc_jose_error(err, "inflate() failed: %d", status);
		goto end;
	}

	*output_len = (int)zlib.total_out;
	*output = buf;

	rv = TRUE;

end:

	inflateEnd(&zlib);

	return rv;
}

#endif

/*
 * compress using (compile-time) zlib or libbrotli, otherwise just plain copy
 */
apr_byte_t oidc_jose_compress(apr_pool_t *pool, const char *input, int input_len, char **output, int *output_len,
			      oidc_jose_error_t *err) {
#ifdef USE_LIBBROTLI
	return oidc_jose_brotli_compress(pool, input, input_len, output, output_len, err);
#elif defined(USE_ZLIB)
	return oidc_jose_zlib_compress(pool, input, input_len, output, output_len, err);
#else
	*output = apr_pmemdup(pool, input, input_len);
	*output_len = input_len;
	return TRUE;
#endif
}

/* Recognize a possible zlib stream from its RFC 1950 header; callers handle false positives. */
static apr_byte_t oidc_jose_is_zlib(const char *input, int input_len) {
	const unsigned char *b = (const unsigned char *)input;
	if ((input == NULL) || (input_len < 2))
		return FALSE;
	if ((b[0] & 0x0f) != 8)
		return FALSE;
	return (((((unsigned int)b[0]) << 8) | b[1]) % 31) == 0 ? TRUE : FALSE;
}

/*
 * Detect compression from the payload so caches remain readable across build or configuration
 * changes. A build without zlib still cannot decode a zlib payload.
 */
apr_byte_t oidc_jose_uncompress(apr_pool_t *pool, const char *input, int input_len, char **output, int *output_len,
				oidc_jose_error_t *err) {

	if (oidc_jose_is_zlib(input, input_len)) {
#ifdef USE_ZLIB
		/*
		 * The zlib header test has false positives for arbitrary cache values. Treat inflate
		 * errors as uncompressed input; only the decompression-size cap is a hard failure.
		 */
		apr_byte_t capped = FALSE;
		if (oidc_jose_zlib_uncompress(pool, input, input_len, output, output_len, &capped, err) == TRUE)
			return TRUE;
		if (capped == TRUE)
			return FALSE;
#endif
		/* Without zlib support, pass possible zlib input through for downstream validation. */
	}

#ifdef USE_LIBBROTLI
	/* Brotli has no header; a failed decode may simply mean the payload is uncompressed. */
	if (oidc_jose_brotli_uncompress(pool, input, input_len, output, output_len, err) == TRUE)
		return TRUE;
#endif
	/* not compressed, or compressed by an algorithm this build does not have */
	*output = apr_pmemdup(pool, input, input_len);
	*output_len = input_len;
	return TRUE;
}

#if (OPENSSL_VERSION_NUMBER < 0x10100000) || defined(LIBRESSL_VERSION_NUMBER)
EVP_MD_CTX *EVP_MD_CTX_new() {
	return malloc(sizeof(EVP_MD_CTX));
}
void EVP_MD_CTX_free(EVP_MD_CTX *ctx) {
	if (ctx)
		free(ctx);
}
#endif

#define OIDC_JOSE_CJOSE_VERSION_DEPRECATED "0.4."

/*
 * return the version string of the underlying JOSE backend library
 */
const char *oidc_jose_version(void) {
	return cjose_version();
}

/*
 * check for a version of cjose < 0.5.0 that has a version of
 * cjose_jws_verify that resources after a verification failure
 */
apr_byte_t oidc_jose_version_deprecated(apr_pool_t *pool) {
	const char *version = apr_pstrdup(pool, cjose_version());
	return (_oidc_strstr(version, OIDC_JOSE_CJOSE_VERSION_DEPRECATED) == version);
}

/* the first version of cjose that implements ECDH-ES key agreement followed by AES Key Wrap is 0.8.0 */
#define OIDC_JOSE_CJOSE_VERSION_ECDH_ES_MINOR 8

/*
 * check if ECDH-ES key agreement, direct and followed by AES Key Wrap (RFC 7518 section 4.6), is supported:
 * that takes cjose >= 0.8.0, the first release that implements the Key Wrap variants; cjose has implemented
 * direct ECDH-ES since 0.6.0, but its older releases leave the validation of the ephemeral public key that
 * the sender of a JWE supplies to OpenSSL, so the algorithms are supported together or not at all
 *
 * NB: it is the version of cjose in use that is checked, not the one that this was compiled against: those
 * share a library name, so that either may be the newer one
 */
apr_byte_t oidc_jose_ecdh_es_supported(void) {
#if (OIDC_JOSE_EC_SUPPORT)
	const char *version = cjose_version();
	char *minor = NULL;
	const long major = strtol(version, &minor, 10);
	if ((minor == version) || (*minor != OIDC_CHAR_DOT))
		return FALSE;
	return ((major > 0) || (strtol(minor + 1, NULL, 10) >= OIDC_JOSE_CJOSE_VERSION_ECDH_ES_MINOR));
#else
	return FALSE;
#endif
}

/*
 * a compact serialized JWS that names an ML-DSA signature algorithm and that is signed with nothing: its
 * protected header is {"alg":"ML-DSA-44"}, its payload {} and its signature a single zero octet
 */
#define OIDC_JOSE_ML_DSA_PROBE "eyJhbGciOiJNTC1EU0EtNDQifQ.e30.AA"

/*
 * check if the ML-DSA signature algorithms of RFC 9964 - ML-DSA-44, ML-DSA-65 and ML-DSA-87 - are implemented
 * by the cjose that is in use; its version does not tell: cjose 1.0.0 is the first release that has them, and
 * it only builds them in when it is asked to (CJOSE_ENABLE_ML_DSA, off by default, takes OpenSSL >= 3.5). So
 * cjose itself is asked: it resolves the algorithm of a JWS when it imports one, before and without looking at
 * the signature, and it refuses the JWS when it does not implement the algorithm. That takes no function or
 * constant that an older cjose does not have, so that this also compiles against, and answers "no" for, those
 *
 * NB: nothing depends on the answer yet: the module does not verify ML-DSA signatures, whatever cjose can do;
 * this is what support for them is to be made conditional on, as oidc_jose_ecdh_es_supported() is for ECDH-ES
 */
apr_byte_t oidc_jose_ml_dsa_supported(void) {
	cjose_err cjose_err;
	cjose_jws_t *jws = cjose_jws_import(OIDC_JOSE_ML_DSA_PROBE, sizeof(OIDC_JOSE_ML_DSA_PROBE) - 1, &cjose_err);
	const apr_byte_t supported = (jws != NULL);
	/* releasing the NULL that a refused import returns is a no-op in every version of cjose */
	cjose_jws_release(jws);
	return supported;
}

/*
 * hash a byte sequence with the specified algorithm
 */
apr_byte_t oidc_jose_hash_bytes(apr_pool_t *pool, const char *s_digest, const unsigned char *input,
				unsigned int input_len, unsigned char **output, unsigned int *output_len,
				oidc_jose_error_t *err) {
	apr_byte_t rv = FALSE;
	unsigned char md_value[EVP_MAX_MD_SIZE];
	const EVP_MD *evp_digest = NULL;
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	EVP_MD_CTX_init(ctx);

	if ((evp_digest = EVP_get_digestbyname(s_digest)) == NULL) {
		oidc_jose_error(err, "no OpenSSL digest algorithm found for algorithm \"%s\"", s_digest);
		goto end;
	}

	if (!EVP_DigestInit_ex(ctx, evp_digest, NULL)) {
		oidc_jose_error_openssl(err, "EVP_DigestInit_ex");
		goto end;
	}

	if (!EVP_DigestUpdate(ctx, input, input_len)) {
		oidc_jose_error_openssl(err, "EVP_DigestUpdate");
		goto end;
	}

	if (!EVP_DigestFinal(ctx, md_value, output_len)) {
		oidc_jose_error_openssl(err, "EVP_DigestFinal");
		goto end;
	}

	*output = apr_pmemdup(pool, md_value, *output_len);

	rv = TRUE;

end:

	if (ctx)
		EVP_MD_CTX_free(ctx);

	return rv;
}

/* Map JOSE algorithms to digest name and length together; cjose names are not constant expressions. */
static apr_byte_t _oidc_jose_alg_to_sha2(const char *alg, const char **openssl_digest, int *hash_len) {
	const struct {
		const char *algs[4];
		const char *openssl_digest;
		int hash_len;
	} families[] = {
	    {{CJOSE_HDR_ALG_RS256, CJOSE_HDR_ALG_PS256, CJOSE_HDR_ALG_HS256, CJOSE_HDR_ALG_ES256}, LN_sha256, 32},
	    {{CJOSE_HDR_ALG_RS384, CJOSE_HDR_ALG_PS384, CJOSE_HDR_ALG_HS384, CJOSE_HDR_ALG_ES384}, LN_sha384, 48},
	    {{CJOSE_HDR_ALG_RS512, CJOSE_HDR_ALG_PS512, CJOSE_HDR_ALG_HS512, CJOSE_HDR_ALG_ES512}, LN_sha512, 64},
	};
	for (int i = 0; i < (int)(sizeof(families) / sizeof(families[0])); i++) {
		for (int j = 0; j < (int)(sizeof(families[0].algs) / sizeof(const char *)); j++) {
			if (_oidc_strcmp(alg, families[i].algs[j]) == 0) {
				*openssl_digest = families[i].openssl_digest;
				*hash_len = families[i].hash_len;
				return TRUE;
			}
		}
	}
	return FALSE;
}

/*
 * return the OpenSSL hash algorithm associated with a specified JWT algorithm
 */
static const char *oidc_jose_alg_to_openssl_digest(const char *alg) {
	const char *digest = NULL;
	int len = 0;
	return _oidc_jose_alg_to_sha2(alg, &digest, &len) ? digest : NULL;
}

/*
 * hash a string value with the specified algorithm
 */
apr_byte_t oidc_jose_hash_string(apr_pool_t *pool, const char *alg, const char *msg, char **hash,
				 unsigned int *hash_len, oidc_jose_error_t *err) {

	const char *s_digest = oidc_jose_alg_to_openssl_digest(alg);
	if (s_digest == NULL) {
		oidc_jose_error(err, "no OpenSSL digest algorithm name found for algorithm \"%s\"", alg);
		return FALSE;
	}

	return oidc_jose_hash_bytes(pool, s_digest, (const unsigned char *)msg, (unsigned int)_oidc_strlen(msg),
				    (unsigned char **)hash, hash_len, err);
}

/*
 * return hash length for the specified JOSE algorithm
 */
int oidc_jose_hash_length(const char *alg) {
	const char *digest = NULL;
	int len = 0;
	return _oidc_jose_alg_to_sha2(alg, &digest, &len) ? len : 0;
}

/*
 * return the compact-encoded JWT header contents
 */
char *oidc_proto_jwt_header_peek(request_rec *r, const char *compact_encoded_jwt, char **alg, char **enc, char **kid) {
	const char *input = NULL;
	char *result = NULL;
	const char *p = _oidc_strstr(compact_encoded_jwt ? compact_encoded_jwt : "", ".");
	if (p == NULL) {
		oidc_warn(r, "could not parse first element separated by \".\" from input");
		return NULL;
	}
	input = apr_pstrmemdup(r->pool, compact_encoded_jwt, _oidc_strlen(compact_encoded_jwt) - _oidc_strlen(p));
	if (oidc_util_base64url_decode(r->pool, &result, input) <= 0) {
		oidc_warn(r, "oidc_base64url_decode returned an error");
		return NULL;
	}
	/* Parse when kid alone is requested; otherwise a present key ID would be reported as absent. */
	if ((alg != NULL) || (enc != NULL) || (kid != NULL)) {
		oidc_json_t *json = NULL;
		oidc_json_decode_object(r, result, &json);
		if (json) {
			if (alg)
				*alg = apr_pstrdup(
				    r->pool, oidc_json_string_value(oidc_json_object_get(json, OIDC_JOSE_HDR_ALG)));
			if (enc)
				*enc = apr_pstrdup(
				    r->pool, oidc_json_string_value(oidc_json_object_get(json, OIDC_JOSE_HDR_ENC)));
			if (kid)
				*kid = apr_pstrdup(
				    r->pool, oidc_json_string_value(oidc_json_object_get(json, OIDC_JOSE_HDR_KID)));
		}
		oidc_json_decref(json);
	}
	return result;
}

/*
 * openssl hash and base64 encode
 */
apr_byte_t oidc_util_hash_string_and_base64url_encode(request_rec *r, const char *openssl_hash_algo, const char *input,
						      char **output) {
	oidc_jose_error_t err;
	unsigned char *hashed = NULL;
	unsigned int hashed_len = 0;
	if (oidc_jose_hash_bytes(r->pool, openssl_hash_algo, (const unsigned char *)input,
				 (unsigned int)_oidc_strlen(input), &hashed, &hashed_len, &err) == FALSE) {
		oidc_error(r, "oidc_jose_hash_bytes returned an error: %s", err.text);
		return FALSE;
	}

	if (oidc_util_base64url_encode(r, output, (const char *)hashed, hashed_len, OIDC_BASE64URL_PADDING_STRIP) <=
	    0) {
		oidc_error(r, "oidc_base64url_encode returned an error");
		return FALSE;
	}
	return TRUE;
}
