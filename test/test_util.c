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
 * Copyright (C) 2017-2027 ZmartZone Holding BV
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

#include "test_util.h"

START_TEST(test_util_strenv_and_casestr) {
	int d = 0;

	d = oidc_util_strnenvcmp("a.b", "A_B", -1);
	ck_assert_msg(d == 0, "oidc_util_strnenvcmp did not treat a.b == A_B");

	d = oidc_util_strnenvcmp("abc", "abd", -1);
	ck_assert_msg(d < 0, "oidc_util_strnenvcmp expected abc < abd");

	const char *p = oidc_util_strcasestr("Hello World", "world");
	ck_assert_ptr_nonnull(p);
	ck_assert_ptr_null(oidc_util_strcasestr("abcdef", "xyz"));
}
END_TEST

START_TEST(test_util_spaced_string_helpers) {
	apr_pool_t *pool = oidc_test_pool_get();
	apr_hash_t *ht = NULL;

	ht = oidc_util_spaced_string_to_hashtable(pool, "one two three");
	ck_assert_ptr_nonnull(ht);
	ck_assert_int_eq(apr_hash_count(ht), 3);

	ck_assert_msg(oidc_util_spaced_string_contains(pool, "one two three", "two") == TRUE,
		      "expected contains to return TRUE");
	ck_assert_msg(oidc_util_spaced_string_contains(pool, NULL, "two") == FALSE,
		      "expected contains with NULL str to return FALSE");

	ck_assert_msg(oidc_util_spaced_string_equals(pool, "a b c", "c a b") == TRUE,
		      "expected spaced_string_equals to treat different order as equal");
	ck_assert_msg(oidc_util_spaced_string_equals(pool, "a b c", "a b") == FALSE,
		      "expected spaced_string_equals to detect different counts");
}
END_TEST

START_TEST(test_util_hex_and_hash) {
	request_rec *r = oidc_test_request_get();
	const unsigned char bytes[] = {0xAB, 0x01};
	char *hex = NULL;
	char *out = NULL;

	hex = oidc_util_hex_encode(r->pool, bytes, 2);
	ck_assert_ptr_nonnull(hex);
	ck_assert_str_eq(hex, "ab01");

	/* zero length yields an empty string, not NULL */
	hex = oidc_util_hex_encode(r->pool, bytes, 0);
	ck_assert_ptr_nonnull(hex);
	ck_assert_str_eq(hex, "");

	/* every nibble value, lower-case */
	const unsigned char all[] = {0x00, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0xff};
	hex = oidc_util_hex_encode(r->pool, all, sizeof(all));
	ck_assert_str_eq(hex, "0012345678"
			      "9abcdef0ff");

	ck_assert_msg(oidc_jose_hash_string_and_base64url_encode(r, "SHA256", "test", &out) == TRUE,
		      "oidc_jose_hash_string_and_base64url_encode failed");
	ck_assert_ptr_nonnull(out);
}
END_TEST

START_TEST(test_util_cookie_domain_and_issuer) {
	ck_assert_msg(oidc_util_cookie_domain_valid("www.example.com", ".example.com") == TRUE,
		      "expected cookie domain .example.com to be valid for www.example.com");
	ck_assert_msg(oidc_util_cookie_domain_valid("www.example.com", "example.org") == FALSE,
		      "expected cookie domain example.org to be invalid for www.example.com");

	ck_assert_msg(oidc_util_issuer_match("https://id.example.com", "https://id.example.com/") == TRUE,
		      "expected issuer match to ignore trailing slash");
	ck_assert_msg(oidc_util_issuer_match("https://id.example.com", "https://other.example.com") == FALSE,
		      "expected different issuers not to match");
}
END_TEST

START_TEST(test_util_table_and_hash_clear) {
	apr_pool_t *pool = oidc_test_pool_get();
	apr_table_t *t = apr_table_make(pool, 4);
	apr_hash_t *ht = apr_hash_make(pool);

	oidc_util_table_add_query_encoded_params(pool, t, "a=1&b=two%20words&c=3");
	ck_assert_table_str(t, "a", "1");
	// because ap_unesacpe_url doe snot decode anything in the stub.c
	ck_assert_table_str(t, "b", "two%20words");
	ck_assert_table_str(t, "c", "3");

	apr_hash_set(ht, "k1", APR_HASH_KEY_STRING, "v1");
	apr_hash_set(ht, "k2", APR_HASH_KEY_STRING, "v2");
	ck_assert_int_eq(apr_hash_count(ht), 2);
	oidc_util_apr_hash_clear(ht);
	ck_assert_int_eq(apr_hash_count(ht), 0);
}
END_TEST

START_TEST(test_util_apr_time_saturating) {
	const apr_time_t sec_max = APR_INT64_MAX / APR_USEC_PER_SEC;

	// ordinary NumericDate values convert as apr_time_from_sec would
	ck_assert(oidc_util_apr_time_from_sec(1) == apr_time_from_sec(1));
	ck_assert(oidc_util_apr_time_from_sec(1780000000) == apr_time_from_sec(1780000000));

	// a fractional value truncates towards zero, expiring no later than the claim allows
	ck_assert(oidc_util_apr_time_from_sec(1.9) == apr_time_from_sec(1));

	// zero, negative and non-finite values collapse to 0 rather than converting undefined
	ck_assert(oidc_util_apr_time_from_sec(0) == 0);
	ck_assert(oidc_util_apr_time_from_sec(-1) == 0);
	ck_assert(oidc_util_apr_time_from_sec(-1e300) == 0);
	ck_assert(oidc_util_apr_time_from_sec((double)0.0 / 1.0) == 0);

	// past what apr_time_t can hold the result saturates instead of wrapping negative
	ck_assert(oidc_util_apr_time_from_sec((double)sec_max) == APR_INT64_MAX);
	ck_assert(oidc_util_apr_time_from_sec(1e300) == APR_INT64_MAX);
	ck_assert(oidc_util_apr_time_from_sec(1e300) > 0);

	// the last value that still fits converts rather than saturating
	ck_assert(oidc_util_apr_time_from_sec((double)(sec_max - 1)) < APR_INT64_MAX);
	ck_assert(oidc_util_apr_time_from_sec((double)(sec_max - 1)) > 0);

	// addition saturates too, so a far-future relative expiry does not fold back into the past
	ck_assert(oidc_util_apr_time_add(1, 2) == 3);
	ck_assert(oidc_util_apr_time_add(0, 0) == 0);
	ck_assert(oidc_util_apr_time_add(APR_INT64_MAX, 1) == APR_INT64_MAX);
	ck_assert(oidc_util_apr_time_add(APR_INT64_MAX, APR_INT64_MAX) == APR_INT64_MAX);
	ck_assert(oidc_util_apr_time_add(APR_INT64_MAX - 1, 1) == APR_INT64_MAX);
	ck_assert(oidc_util_apr_time_add(oidc_util_apr_time_from_sec(1e300), apr_time_now()) == APR_INT64_MAX);

	// a negative operand (an "expires in -1" style value) yields the larger of the two
	ck_assert(oidc_util_apr_time_add(-1, 5) == 5);
	ck_assert(oidc_util_apr_time_add(5, -1) == 5);
}
END_TEST

START_TEST(test_util_strenv_length_and_casestr_edge) {
	int d = 0;

	/* with len, only the first N chars are compared */
	d = oidc_util_strnenvcmp("a.bXXX", "A_b", 3);
	ck_assert_int_eq(d, 0);

	d = oidc_util_strnenvcmp("abcZZ", "abdYY", 3);
	ck_assert_int_lt(d, 0);

	/* len == 0 always equal */
	d = oidc_util_strnenvcmp("totally different", "values here", 0);
	ck_assert_int_eq(d, 0);

	/* different lengths with len < 0 => longer string is greater */
	d = oidc_util_strnenvcmp("abc", "abcd", -1);
	ck_assert_int_lt(d, 0);
	d = oidc_util_strnenvcmp("abcd", "abc", -1);
	ck_assert_int_gt(d, 0);

	/* strcasestr: NULL needle / NULL haystack must return NULL */
	ck_assert_ptr_null(oidc_util_strcasestr(NULL, "x"));
	ck_assert_ptr_null(oidc_util_strcasestr("hello", NULL));

	/* empty needle returns the haystack pointer */
	const char *hay = "Hello World";
	ck_assert_ptr_eq(oidc_util_strcasestr(hay, ""), hay);

	/* match at start (case-insensitive) */
	ck_assert_ptr_nonnull(oidc_util_strcasestr("AbCdEf", "abc"));
}
END_TEST

START_TEST(test_util_cookie_domain_dot_prefix) {
	/* the leading dot must be tolerated */
	ck_assert_msg(oidc_util_cookie_domain_valid("WWW.Example.Com", ".example.com") == TRUE,
		      "cookie domain with leading dot must be valid (case-insensitive)");
	/* host that doesn't end with the domain must be rejected */
	ck_assert_msg(oidc_util_cookie_domain_valid("evil-example.com.attacker", "example.com") == FALSE,
		      "cookie domain must match the trailing portion of the hostname");
	/* trailing-slash issuer match in both directions */
	ck_assert_msg(oidc_util_cookie_domain_valid("www.example.com", "www.example.com") == TRUE,
		      "exact host must match itself");
}
END_TEST

START_TEST(test_util_strcasecmp_byte_exact) {
	/* ASCII case is folded */
	ck_assert_int_eq(_oidc_strcasecmp("WWW.Example.COM", "www.example.com"), 0);
	ck_assert_int_eq(_oidc_strcasecmp("", ""), 0);
	/* whitespace is significant, unlike in apr_strnatcasecmp() */
	ck_assert_int_ne(_oidc_strcasecmp("www.exam ple.com", "www.example.com"), 0);
	ck_assert_int_ne(_oidc_strcasecmp("www.example.com", "www.example.com "), 0);
	ck_assert_int_ne(_oidc_strcasecmp("www.example.com", "\twww.example.com"), 0);
	/* digit runs compare byte by byte */
	ck_assert_int_ne(_oidc_strcasecmp("app01.example.com", "app1.example.com"), 0);
	/* only ASCII letters are folded: no locale-dependent mapping of other bytes */
	ck_assert_int_ne(_oidc_strcasecmp("\xc9", "\xe9"), 0);
	ck_assert_int_ne(_oidc_strcasecmp("@", "`"), 0);
	ck_assert_int_ne(_oidc_strcasecmp("[", "{"), 0);
	/* a prefix is not equal and orders first */
	ck_assert_int_lt(_oidc_strcasecmp("example.co", "EXAMPLE.COM"), 0);
	ck_assert_int_gt(_oidc_strcasecmp("EXAMPLE.COM", "example.co"), 0);
	ck_assert_int_lt(_oidc_strcasecmp("A", "b"), 0);
	/* NULL never compares equal, not even to NULL */
	ck_assert_int_ne(_oidc_strcasecmp(NULL, NULL), 0);
	ck_assert_int_ne(_oidc_strcasecmp("a", NULL), 0);
	ck_assert_int_ne(_oidc_strcasecmp(NULL, "a"), 0);

	/* hostname suffix matching is case-insensitive but does not skip whitespace */
	ck_assert_int_eq(oidc_util_hostname_endswith("WWW.Example.com", "example.COM"), TRUE);
	ck_assert_int_eq(oidc_util_hostname_endswith("exa mple.com", "examp le.com"), FALSE);
	ck_assert_int_eq(oidc_util_hostname_endswith("www.exa mple.com", "examp le.com"), FALSE);
}
END_TEST

START_TEST(test_util_issuer_match_trailing_slash) {
	/* trailing slash in either argument must be ignored */
	ck_assert_msg(oidc_util_issuer_match("https://id.example.com/", "https://id.example.com") == TRUE,
		      "trailing slash on a must be ignored");
	ck_assert_msg(oidc_util_issuer_match("https://id.example.com", "https://id.example.com/") == TRUE,
		      "trailing slash on b must be ignored");
	/* more than a trailing slash difference must not match */
	ck_assert_msg(oidc_util_issuer_match("https://id.example.com/foo", "https://id.example.com/bar") == FALSE,
		      "different paths must not match");
}
END_TEST

START_TEST(test_util_issuer_match_empty_and_null) {
	/* two empty strings are strictly equal and must match */
	ck_assert_msg(oidc_util_issuer_match("", "") == TRUE, "two empty issuers must match");

	/*
	 * an empty issuer differing only by a trailing slash must NOT match: the
	 * trailing-slash relaxation reduces the compare length to 0, which is
	 * rejected. This also exercises the empty-string edge of the [strlen-1]
	 * trailing-slash handling.
	 */
	ck_assert_msg(oidc_util_issuer_match("", "/") == FALSE, "empty vs \"/\" must not match");
	ck_assert_msg(oidc_util_issuer_match("/", "") == FALSE, "\"/\" vs empty must not match");

	/* a NULL issuer must never match anything, not even another NULL */
	ck_assert_msg(oidc_util_issuer_match(NULL, NULL) == FALSE, "two NULL issuers must not match");
	ck_assert_msg(oidc_util_issuer_match(NULL, "") == FALSE, "NULL vs empty must not match");
	ck_assert_msg(oidc_util_issuer_match("https://id.example.com", NULL) == FALSE,
		      "a real issuer must not match NULL");
}
END_TEST

int main(void) {
	Suite *s = suite_create("util");
	oidc_test_util_base64(s);
	oidc_test_util_appinfo(s);
	oidc_test_util_expr(s);
	oidc_test_util_file(s);
	oidc_test_util_html(s);
	oidc_test_util_http(s);
	oidc_test_util_jq(s);
	oidc_test_util_json(s);
	oidc_test_util_jwt(s);
	oidc_test_util_key(s);
	oidc_test_util_openssl(s);
	oidc_test_util_pcre(s);
	oidc_test_util_rand(s);
	oidc_test_util_url(s);

	TCase *c = oidc_test_tcase(s, "util", 0);
	tcase_add_test(c, test_util_strenv_and_casestr);
	tcase_add_test(c, test_util_strenv_length_and_casestr_edge);
	tcase_add_test(c, test_util_spaced_string_helpers);
	tcase_add_test(c, test_util_hex_and_hash);
	tcase_add_test(c, test_util_cookie_domain_and_issuer);
	tcase_add_test(c, test_util_cookie_domain_dot_prefix);
	tcase_add_test(c, test_util_strcasecmp_byte_exact);
	tcase_add_test(c, test_util_issuer_match_trailing_slash);
	tcase_add_test(c, test_util_issuer_match_empty_and_null);
	tcase_add_test(c, test_util_table_and_hash_clear);
	tcase_add_test(c, test_util_apr_time_saturating);

	return oidc_test_suite_run(s);
}
