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

#include "util/util.h"

#include <limits.h>
#include <openssl/rand.h>

/*
 * generate a number of random bytes (no per-request logging); they come from the random number generator of
 * OpenSSL, as the keys and the initialization vectors of the JOSE operations do, which is the DRBG of the FIPS
 * provider when OpenSSL is set up to use that provider
 */
apr_byte_t oidc_util_rand_bytes(unsigned char *buf, apr_size_t length) {
	if (length == 0)
		return TRUE;
	/* RAND_bytes takes an int; nothing in here asks for more than a few kilobytes */
	if (length > INT_MAX)
		return FALSE;
	return (RAND_bytes(buf, (int)length) == 1);
}

/*
 * generate a number of random bytes for a request, which is logged when there is one
 */
static apr_byte_t _oidc_util_rand_bytes_log(const request_rec *r, unsigned char *buf, apr_size_t len) {
	apr_byte_t rv = TRUE;
	if (r)
		oidc_debug(r, "use [openssl] for generating %" APR_SIZE_T_FMT " random bytes", len);
	rv = oidc_util_rand_bytes(buf, len);
	if (r)
		oidc_debug(r, "return: %d", rv);
	return rv;
}

/*
 * generate a random integer value in the specified modulo range
 */
unsigned int oidc_util_rand_int(unsigned int mod) {
	unsigned int v = 0;
	unsigned int reject;

	if (mod == 0)
		return 0;
	/* reject the short tail [0, 2^N mod `mod`) so v % mod is uniformly distributed */
	reject = (0u - mod) % mod;
	do {
		if (oidc_util_rand_bytes((unsigned char *)&v, sizeof(v)) != TRUE)
			return 0;
	} while (v < reject);
	return v % mod;
}

/*
 * generate a random string of base64url encoded characters, representing len bytes
 */
apr_byte_t oidc_util_rand_str(request_rec *r, char **str, int len) {
	unsigned char *bytes = apr_pcalloc(r->pool, len);
	if (_oidc_util_rand_bytes_log(r, bytes, len) != TRUE) {
		oidc_error(r, "oidc_util_rand_bytes returned an error");
		return FALSE;
	}
	if (oidc_util_base64url_encode(r, str, (const char *)bytes, len, OIDC_BASE64URL_PADDING_STRIP) <= 0) {
		oidc_error(r, "oidc_base64url_encode returned an error");
		return FALSE;
	}
	return TRUE;
}

/*
 * generate a random string of (lowercase) hexadecimal characters, representing len bytes
 */
char *oidc_util_rand_hex_str(request_rec *r, apr_pool_t *pool, int len) {
	unsigned char *bytes = apr_pcalloc(pool, len);
	if (_oidc_util_rand_bytes_log(r, bytes, len) != TRUE) {
		if (r)
			oidc_error(r, "oidc_util_rand_bytes returned an error");
		return NULL;
	}
	return oidc_util_hex_encode(pool, bytes, len);
}
