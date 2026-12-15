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
 */

#ifndef _MOD_AUTH_OPENIDC_UTIL_H_
#define _MOD_AUTH_OPENIDC_UTIL_H_

#include "const.h"
#include "json.h"
#include "types.h"

#include <apr_hash.h>

// base64.c
char *oidc_util_base64_decode(apr_pool_t *pool, const char *input, char **output, int *output_len);
typedef enum {
	OIDC_BASE64URL_PADDING_KEEP = 0,  /* keep the trailing "=" padding */
	OIDC_BASE64URL_PADDING_STRIP = 1, /* strip the padding, per RFC 7515 base64url */
} oidc_base64url_padding_t;

int oidc_util_base64url_encode(request_rec *r, char **dst, const char *src, int src_len,
			       oidc_base64url_padding_t padding);
int oidc_util_base64url_decode(apr_pool_t *pool, char **dst, const char *src);

// expr.c
typedef enum {
	OIDC_APR_EXPR_RESULT_BOOLEAN = 0, /* the expression evaluates to true/false */
	OIDC_APR_EXPR_RESULT_STRING = 1,  /* the expression produces a string value */
} oidc_apr_expr_result_t;

// file.c
/* refuse to read a whole file, or a single cache entry's value, larger than this into memory */
#define OIDC_UTIL_FILE_SIZE_MAX (16 * 1024 * 1024)
apr_byte_t oidc_util_file_is_regular(apr_pool_t *pool, const char *path, apr_byte_t follow, apr_finfo_t *finfo);
apr_byte_t oidc_util_file_read(request_rec *r, const char *path, apr_pool_t *pool, char **result);
apr_byte_t oidc_util_file_read_server(server_rec *s, const char *path, apr_pool_t *pool, char **result);
apr_byte_t oidc_util_file_write(request_rec *r, const char *path, const char *data);

// random.c
apr_byte_t oidc_util_rand_bytes(unsigned char *buf, apr_size_t length);
unsigned int oidc_util_rand_int(unsigned int mod);
apr_byte_t oidc_util_rand_str(request_rec *r, char **output, int len);
char *oidc_util_rand_hex_str(request_rec *r, apr_pool_t *pool, int len);

// util.c
apr_byte_t oidc_util_regexp_substitute(apr_pool_t *pool, const char *input, const char *regexp, const char *replace,
				       char **output, char **error_str);
apr_byte_t oidc_util_regexp_first_match(apr_pool_t *pool, const char *input, const char *regexp, char **output,
					char **error_str);
char *oidc_util_hex_encode(apr_pool_t *pool, const unsigned char *bytes, unsigned int len);
apr_byte_t oidc_util_strcmp_const_time(const char *a, const char *b);
int oidc_util_strnenvcmp(const char *a, const char *b, int len);
char *oidc_util_openssl_version(apr_pool_t *pool);
apr_byte_t oidc_util_issuer_match(const char *a, const char *b);
apr_hash_t *oidc_util_spaced_string_to_hashtable(apr_pool_t *pool, const char *str);
apr_byte_t oidc_util_spaced_string_equals(apr_pool_t *pool, const char *a, const char *b);
apr_byte_t oidc_util_spaced_string_contains(apr_pool_t *pool, const char *str, const char *match);
void oidc_util_table_add_query_encoded_params(apr_pool_t *pool, apr_table_t *table, const char *params);
apr_byte_t oidc_util_cookie_domain_valid(const char *hostname, const char *cookie_domain);
apr_byte_t oidc_util_hostname_endswith(const char *hostname, const char *suffix);
const char *oidc_util_strcasestr(const char *s1, const char *s2);
void oidc_util_apr_hash_clear(apr_hash_t *ht);
apr_time_t oidc_util_apr_time_from_sec(double seconds);
apr_time_t oidc_util_apr_time_add(apr_time_t a, apr_time_t b);

#endif /* _MOD_AUTH_OPENIDC_UTIL_H_ */
