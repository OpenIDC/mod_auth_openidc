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
 * internal header for the jose/ subdirectory: shared cjose-facing helpers
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#ifndef _MOD_AUTH_OPENIDC_JOSE_INTERNAL_H_
#define _MOD_AUTH_OPENIDC_JOSE_INTERNAL_H_

#include "jose/jose.h"

#include <cjose/cjose.h>

/*
 * render a cjose error into a string; defined here rather than in jose/jose.h so the public header stays free of
 * the cjose error type
 */
#define oidc_cjose_e2s(pool, cjose_err)                                                                                \
	apr_psprintf(pool, "%s [file: %s, function: %s, line: %ld]", cjose_err.message, cjose_err.file,                \
		     cjose_err.function, cjose_err.line)

/* Assert that backend-independent key types still match cjose's values. */
OIDC_STATIC_ASSERT(OIDC_JOSE_JWK_KTY_RSA == CJOSE_JWK_KTY_RSA, kty_rsa);
OIDC_STATIC_ASSERT(OIDC_JOSE_JWK_KTY_EC == CJOSE_JWK_KTY_EC, kty_ec);
OIDC_STATIC_ASSERT(OIDC_JOSE_JWK_KTY_OCT == CJOSE_JWK_KTY_OCT, kty_oct);

/*
 * check if ECDH-ES key agreement, direct and followed by AES Key Wrap (RFC 7518 section 4.6), is supported, which
 * depends on the version of cjose that is in use at runtime
 */
apr_byte_t oidc_jose_ecdh_es_supported(void);

/* jwk.c: an empty key, and the key identifier of one: the given one, or else a hash of key_params */
oidc_jwk_t *oidc_jose_jwk_new(apr_pool_t *pool);
apr_byte_t oidc_jose_jwk_set_or_generate_kid(apr_pool_t *pool, cjose_jwk_t *cjose_jwk, const char *s_kid,
					     const char *key_params, int key_params_len, oidc_jose_error_t *err);

/* jwk_pem.c: the key of the first certificate in the "x5c" member of a JWK, as a cjose key */
apr_byte_t oidc_jose_jwk_pem_parse_x5c(apr_pool_t *pool, const oidc_json_t *json, cjose_jwk_t **jwk,
				       oidc_jose_error_t *err);

/* assemble an error report; the oidc_jose_error* macros in jose/jose.h expand to this */
void _oidc_jose_error_set(oidc_jose_error_t *error, const char *source, const int line, const char *function,
			  const char *fmt, ...);

/* return the key type for an algorithm */
/* oidc_jose_alg2kty() is declared in the public jose/jose.h */

/* oidc_jose_jwt_hdr_set() is declared in the public jose/jose.h */

/* whether the cjose version in use is deprecated */
apr_byte_t oidc_jose_version_deprecated(apr_pool_t *pool);

/* check if a string is an element of an array of strings */
apr_byte_t oidc_jose_array_has_string(apr_array_header_t *haystack, const char *needle);

#endif /* _MOD_AUTH_OPENIDC_JOSE_INTERNAL_H_ */
