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

#include "test_http.h"

START_TEST(test_url_encode_decode) {
	request_rec *r = oidc_test_request_get();
	const char *in = "a b+c%/&=~";
	char *enc = oidc_http_url_encode(r, in);
	ck_assert_ptr_nonnull(enc);
	char *dec = oidc_http_url_decode(r, enc);
	ck_assert_ptr_nonnull(dec);
	ck_assert_msg(_oidc_strcmp(dec, in) == 0, "decoded value matches original");

	// the exact escaping expected of the RFC 3986 unreserved set, matching curl_easy_escape
	ck_assert_str_eq(oidc_http_url_encode(r, "a b+c%/&=~"), "a%20b%2Bc%25%2F%26%3D~");
	ck_assert_str_eq(oidc_http_url_encode(r, "AZaz09-._~"), "AZaz09-._~");
	// multi-byte UTF-8 input is encoded byte-wise
	ck_assert_str_eq(oidc_http_url_encode(r, "caf\xc3\xa9"), "caf%C3%A9");
	ck_assert_str_eq(oidc_http_url_encode(r, ""), "");
	ck_assert_str_eq(oidc_http_url_encode(r, NULL), "");

	// form-decoding: "+" means space, %XX is case-insensitive
	ck_assert_str_eq(oidc_http_url_decode(r, "a+b%2B%2bc"), "a b++c");
	ck_assert_str_eq(oidc_http_url_decode(r, "caf%C3%A9"), "caf\xc3\xa9");
	// malformed and truncated %-sequences are copied through literally
	ck_assert_str_eq(oidc_http_url_decode(r, "100%"), "100%");
	ck_assert_str_eq(oidc_http_url_decode(r, "%zz%1"), "%zz%1");
	ck_assert_str_eq(oidc_http_url_decode(r, "%%20"), "% ");
	ck_assert_str_eq(oidc_http_url_decode(r, ""), "");
	ck_assert_str_eq(oidc_http_url_decode(r, NULL), "");
}
END_TEST

START_TEST(test_url_form_encoded_empty) {
	request_rec *r = oidc_test_request_get();
	ck_assert_ptr_null(oidc_http_url_form_encoded(r, NULL));
	apr_table_t *params = apr_table_make(r->pool, 1);
	ck_assert_ptr_null(oidc_http_url_form_encoded(r, params));
}
END_TEST

START_TEST(test_url_query_encoded_order_and_scale) {
	request_rec *r = oidc_test_request_get();

	/* byte-exact ordering and separators; URL-safe keys/values so encoding is the identity */
	apr_table_t *params = apr_table_make(r->pool, 3);
	apr_table_add(params, "a", "1");
	apr_table_add(params, "b", "2");
	apr_table_add(params, "c", "3");

	ck_assert_str_eq(oidc_http_url_query_encoded(r, "https://example.com/path", params),
			 "https://example.com/path?a=1&b=2&c=3");
	/* a URL that already carries a query gets '&', not '?' */
	ck_assert_str_eq(oidc_http_url_query_encoded(r, "https://example.com/path?z=0", params),
			 "https://example.com/path?z=0&a=1&b=2&c=3");
	ck_assert_str_eq(oidc_http_url_form_encoded(r, params), "a=1&b=2&c=3");

	/*
	 * many parameters must stay linear: the previous accumulate-per-parameter code re-printed the
	 * whole encoded string once per parameter, which is O(n^2) in memory and time and turned a
	 * request-controlled parameter count into an out-of-memory (OSS-Fuzz 551746349). The old code
	 * allocates GBs and dies here; the fixed code finishes in milliseconds.
	 */
	const int n = 20000;
	apr_table_t *many = apr_table_make(r->pool, n);
	for (int i = 0; i < n; i++)
		apr_table_addn(many, apr_psprintf(r->pool, "k%d", i), "v");
	char *big = oidc_http_url_query_encoded(r, "https://example.com/", many);
	ck_assert_ptr_nonnull(big);
	ck_assert_msg(_oidc_strstr(big, "https://example.com/?k0=v&k1=v&") == big, "first params present and in order");
	ck_assert_msg(_oidc_strstr(big, apr_psprintf(r->pool, "&k%d=v", n - 1)) != NULL, "last param present");
}
END_TEST

void oidc_test_http_url(Suite *s) {
	TCase *c = oidc_test_tcase(s, "url", 0);
	tcase_add_test(c, test_url_encode_decode);
	tcase_add_test(c, test_url_form_encoded_empty);
	tcase_add_test(c, test_url_query_encoded_order_and_scale);
}
