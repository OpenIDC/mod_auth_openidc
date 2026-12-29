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

START_TEST(test_util_mask_value) {
	request_rec *r = oidc_test_request_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCDebugMaskSecrets);

	// masking is the default
	ck_assert_int_eq(oidc_http_log_mask_secrets(r), TRUE);

	// NULL values are represented as "(null)"
	ck_assert_str_eq(oidc_http_log_mask_value(r, NULL), "(null)");

	// values up to the prefix length are masked entirely so nothing of a short secret leaks
	ck_assert_str_eq(oidc_http_log_mask_value(r, ""), "***");
	ck_assert_str_eq(oidc_http_log_mask_value(r, "abc"), "***");
	ck_assert_str_eq(oidc_http_log_mask_value(r, "abcd"), "***");

	// longer values keep a 4-char prefix plus the length, for log correlation without disclosure
	ck_assert_str_eq(oidc_http_log_mask_value(r, "abcde"), "abcd...(5 chars)");
	ck_assert_str_eq(oidc_http_log_mask_value(r, "eyJhbGciOiJSUzI1NiJ9"), "eyJh...(20 chars)");

	// OIDCDebugMaskSecrets Off hands back the value itself, which is the point of the directive
	ck_assert_ptr_null(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_http_log_mask_secrets(r), FALSE);
	ck_assert_str_eq(oidc_http_log_mask_value(r, "eyJhbGciOiJSUzI1NiJ9"), "eyJhbGciOiJSUzI1NiJ9");
	ck_assert_str_eq(oidc_http_log_mask_value(r, "abc"), "abc");
	// ... but a NULL is still reported as such rather than dereferenced
	ck_assert_str_eq(oidc_http_log_mask_value(r, NULL), "(null)");

	// and back on again
	ck_assert_ptr_null(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_http_log_mask_secrets(r), TRUE);
	ck_assert_str_eq(oidc_http_log_mask_value(r, "eyJhbGciOiJSUzI1NiJ9"), "eyJh...(20 chars)");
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

#ifdef HAVE_LIBPCRE2

START_TEST(test_util_pcre_get_substring_error_arms) {
	apr_pool_t *pool = oidc_test_pool_get();
	char *err = NULL;
	char *sub = NULL;

	/* a pattern without a capture group matches, but group 1 can never be extracted;
	 * the reported reason is mapped from the match rc the caller passes in - drive
	 * each arm of that mapping */
	struct oidc_pcre *pcre = oidc_util_pcre_compile(pool, "[a-z]+", &err);
	ck_assert_ptr_nonnull(pcre);
	ck_assert_int_gt(oidc_util_pcre_exec(pool, pcre, "abc", 3, &err), 0);

	const struct {
		int rc;
		const char *reason;
	} arms[] = {
	    {PCRE2_ERROR_NOSUBSTRING, "no groups of that number"},
	    {PCRE2_ERROR_UNAVAILABLE, "ovector was too small"},
	    {PCRE2_ERROR_UNSET, "did not participate"},
	    {PCRE2_ERROR_NOMEMORY, "memory could not be obtained"},
	    {12345, "pcre2_substring_get_bynumber failed"},
	};
	for (unsigned int i = 0; i < sizeof(arms) / sizeof(arms[0]); i++) {
		err = NULL;
		sub = NULL;
		ck_assert_int_lt(oidc_util_pcre_get_substring(pool, pcre, "abc", arms[i].rc, &sub, &err), 1);
		ck_assert_ptr_null(sub);
		ck_assert_ptr_nonnull(err);
		ck_assert_msg(_oidc_strstr(err, arms[i].reason) != NULL, "expected \"%s\" in error, got: %s",
			      arms[i].reason, err);
	}

	oidc_util_pcre_free_match(pcre);
	oidc_util_pcre_free(pcre);
}
END_TEST

#endif /* HAVE_LIBPCRE2 */

/*
 * a pattern that does not compile must cost the pool nothing: APR pools cannot release individual
 * allocations, so a caller that compiles an invalid pattern repeatedly against a long-lived pool
 * would retain the wrapper and the error message from every attempt.
 */
START_TEST(test_util_pcre_compile_failure_allocates_nothing) {
	apr_pool_t *pool = oidc_test_pool_get();
	apr_pool_t *p = NULL;
	char *before = NULL;
	char *after = NULL;
	char *err = NULL;

	ck_assert_int_eq(apr_pool_create(&p, pool), APR_SUCCESS);

	/* error_str is optional: the cache's build callback has no use for the message */
	ck_assert_ptr_null(oidc_util_pcre_compile(p, "[unterminated", NULL));

	/* APR pools allocate by bumping a pointer, so two adjacent allocations of the same size are
	 * exactly that size apart when nothing was allocated in between */
	before = apr_palloc(p, 64);
	for (int i = 0; i < 32; i++)
		ck_assert_ptr_null(oidc_util_pcre_compile(p, "[unterminated", NULL));
	after = apr_palloc(p, 64);
	ck_assert_msg((after - before) == 64,
		      "32 failing compiles allocated %d bytes from the pool; they must allocate none",
		      (int)(after - before) - 64);

	/* asking for the message does allocate it, which is right for the per-request caller that
	 * logs it out of a request pool */
	ck_assert_ptr_null(oidc_util_pcre_compile(p, "[unterminated", &err));
	ck_assert_ptr_nonnull(err);
	ck_assert_msg(_oidc_strstr(err, "not a valid regular expression") != NULL, "got: %s", err);

	/* a pattern that does compile still yields a usable program; the compiled program itself is
	 * malloc'ed by pcre2 rather than taken from the pool, so it needs the explicit free */
	struct oidc_pcre *compiled = oidc_util_pcre_compile(p, "[a-z]+", NULL);
	ck_assert_ptr_nonnull(compiled);
	oidc_util_pcre_free(compiled);

	apr_pool_destroy(p);
}
END_TEST

START_TEST(test_util_read_form_encoded_params) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);

	char *form = "a=1&b=two%20words&c=3";
	ck_assert_msg(oidc_http_read_form_encoded_params(r, t, form) == TRUE,
		      "oidc_http_read_form_encoded_params returned FALSE");

	ck_assert_table_str(t, "a", "1");
	ck_assert_table_str(t, "b", "two words");
	ck_assert_table_str(t, "c", "3");

	/* arbitrary application fields keep the historical last-value-wins behaviour */
	const char *const no_repeat[] = {OIDC_PROTO_STATE, OIDC_PROTO_CODE, NULL};
	t = apr_table_make(r->pool, 2);
	ck_assert_int_eq(oidc_http_read_form_encoded_params_reject_dup(r, t, "color=red&color=blue", no_repeat), TRUE);
	ck_assert_table_str(t, "color", "blue");

	/* a selected protocol field must occur exactly once, even when the duplicate spelling is
	 * percent-encoded (st%61te decodes to state) */
	t = apr_table_make(r->pool, 2);
	ck_assert_int_eq(oidc_http_read_form_encoded_params_reject_dup(r, t, "state=good&st%61te=bad", no_repeat),
			 FALSE);
	t = apr_table_make(r->pool, 2);
	ck_assert_int_eq(oidc_http_read_form_encoded_params_reject_dup(r, t, "code=one&code=two", no_repeat), FALSE);
}
END_TEST

/* a name that occurs more than once keeps its last value, at the position of its first occurrence, and a
 * table that already holds parameters is merged with */
START_TEST(test_util_read_form_encoded_params_repeated) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);
	apr_table_set(t, "z", "old");
	apr_table_set(t, "keep", "me");

	ck_assert_int_eq(oidc_http_read_form_encoded_params(r, t, "a=1&b=2&A=3&z=new&b=4&=empty&novalue"), TRUE);

	const apr_array_header_t *arr = apr_table_elts(t);
	const apr_table_entry_t *e = (const apr_table_entry_t *)arr->elts;
	ck_assert_int_eq(arr->nelts, 6);
	ck_assert_str_eq(e[0].key, "z");
	ck_assert_str_eq(e[0].val, "new");
	ck_assert_str_eq(e[1].key, "keep");
	ck_assert_str_eq(e[1].val, "me");
	/* table keys are case-insensitive: "A" replaces "a" */
	ck_assert_str_eq(e[2].val, "3");
	ck_assert_str_eq(e[3].key, "b");
	ck_assert_str_eq(e[3].val, "4");
	ck_assert_str_eq(e[4].key, "");
	ck_assert_str_eq(e[4].val, "empty");
	ck_assert_str_eq(e[5].key, "novalue");
	ck_assert_str_eq(e[5].val, "");

	/* a protocol field that must not repeat is refused against what the table already holds, too */
	const char *const no_repeat[] = {OIDC_PROTO_STATE, NULL};
	t = apr_table_make(r->pool, 2);
	apr_table_set(t, OIDC_PROTO_STATE, "first");
	ck_assert_int_eq(oidc_http_read_form_encoded_params_reject_dup(r, t, "x=1&state=second", no_repeat), FALSE);
	ck_assert_table_str(t, OIDC_PROTO_STATE, "first");
}
END_TEST

/* the largest form body that is accepted, 1MB, filled with as many distinct parameters as fit: parsing it takes
 * time linear in their number; setting them in the table one by one took about 20 seconds for it, which anyone
 * can have the server spend with a single POST to the redirect URI */
START_TEST(test_util_read_form_encoded_params_many) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);
	const int n = 100000;
	char *form = apr_palloc(r->pool, (apr_size_t)n * 10 + 1);
	char *p = form;

	/* same first character and same first four characters, the worst case for a table lookup */
	for (int i = 0; i < n; i++)
		p += apr_snprintf(p, 11, "aaaa%05d&", i);
	ck_assert_int_lt((int)(p - form), 1024 * 1024);

	apr_time_t start = apr_time_now();
	ck_assert_int_eq(oidc_http_read_form_encoded_params(r, t, form), TRUE);
	apr_time_t elapsed = apr_time_now() - start;

	ck_assert_int_eq(apr_table_elts(t)->nelts, n);
	ck_assert_table_str(t, "aaaa00000", "");
	ck_assert_table_str(t, "aaaa99999", "");
	ck_assert_msg(elapsed < apr_time_from_sec(10), "parsing %d parameters took %d seconds", n,
		      (int)apr_time_sec(elapsed));
}
END_TEST

START_TEST(test_util_read_post_params_wrong_content_type) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 2);

	r->method_number = M_GET;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	ck_assert_msg(oidc_http_read_post_params(r, t, FALSE, NULL) == FALSE,
		      "oidc_http_read_post_params should return FALSE for non-POST method");

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/json");
	ck_assert_msg(oidc_http_read_post_params(r, t, FALSE, NULL) == FALSE,
		      "oidc_http_read_post_params should return FALSE for wrong content-type");
}
END_TEST

START_TEST(test_util_read_post_params_oversized) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 2);

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");

	r->remaining = (apr_size_t)(1024 * 1024 + 1);

	ck_assert_msg(oidc_http_read_post_params(r, t, FALSE, NULL) == FALSE,
		      "oidc_http_read_post_params should return FALSE for oversized POST body");
}
END_TEST

START_TEST(test_util_read_post_params) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	const char *form = "a=1&b=2";
	r->remaining = (apr_size_t)_oidc_strlen(form);
	r->args = apr_pstrdup(r->pool, form);

	apr_byte_t rc = oidc_http_read_post_params(r, t, FALSE, NULL);
	ck_assert_msg(rc == TRUE, "oidc_http_read_post_params returned FALSE when propagate==FALSE");

	apr_table_t *userdata_post_params = NULL;
	apr_pool_userdata_get((void **)&userdata_post_params, OIDC_USERDATA_POST_PARAMS_KEY, r->pool);
	ck_assert_ptr_null(userdata_post_params);

	rc = oidc_http_read_post_params(r, t, TRUE, NULL);
	ck_assert_msg(rc == TRUE, "oidc_http_read_post_params returned FALSE when propagate==TRUE");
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

START_TEST(test_util_set_trace_parent_flags) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_cmd_trace_parent_set(oidc_test_cmd_get(OIDCTraceParent), NULL, "generate");
	oidc_cmd_metrics_hook_data_set(oidc_test_cmd_get(OIDCMetricsData), NULL, "authn");

	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_TRACE_ID, NULL);
	oidc_http_hdr_set_trace_parent(r, cfg, NULL);

	const char *tp = apr_table_get(r->headers_in, OIDC_HTTP_HDR_TRACE_PARENT);
	ck_assert_ptr_nonnull(tp);
	int len = (int)_oidc_strlen(tp);
	ck_assert_msg(len >= 2, "traceparent header too short");
	ck_assert_msg(_oidc_strncmp(&tp[len - 2], "01", 2) == 0,
		      "traceparent flags byte is not 01 when metrics hook is set");

	/* the generated trace-id is exported into the notes and environment for log correlation
	 * and matches the trace-id field of the traceparent header ("00-<32 hex>-...") */
	const char *tid = apr_table_get(r->notes, "OIDC_TRACE_ID");
	ck_assert_ptr_nonnull(tid);
	ck_assert_int_eq((int)_oidc_strlen(tid), 32);
	ck_assert_msg(_oidc_strncmp(&tp[3], tid, 32) == 0, "OIDC_TRACE_ID does not match the traceparent trace-id");
	tid = apr_table_get(r->subprocess_env, "OIDC_TRACE_ID");
	ck_assert_ptr_nonnull(tid);
	ck_assert_msg(_oidc_strncmp(&tp[3], tid, 32) == 0, "OIDC_TRACE_ID (env) does not match the trace-id");
}
END_TEST

/* the traceparent set for a span: "00-<32 hex trace-id>-<16 hex parent-id>-<2 hex flags>" */
static const char *test_util_trace_parent(request_rec *r, const oidc_cfg_t *cfg, const char *span) {
	oidc_http_hdr_set_trace_parent(r, cfg, span);
	const char *tp = apr_table_get(r->headers_in, OIDC_HTTP_HDR_TRACE_PARENT);
	ck_assert_ptr_nonnull(tp);
	ck_assert_int_eq((int)_oidc_strlen(tp), 55);
	return apr_pstrdup(r->pool, tp);
}

/*
 * a span (e.g. the session or access token the request is processed for) keeps the request's trace-id but gets a
 * parent-id of its own, derived from the span value
 */
START_TEST(test_util_set_trace_parent_span) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cmd_trace_parent_set(oidc_test_cmd_get(OIDCTraceParent), NULL, "generate");

	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_TRACE_ID, NULL);
	const char *request = test_util_trace_parent(r, cfg, NULL);
	const char *span1 = test_util_trace_parent(r, cfg, "session-1");
	const char *span2 = test_util_trace_parent(r, cfg, "session-2");

	/* one trace-id throughout the request */
	ck_assert_int_eq(_oidc_strncmp(request, span1, 35), 0);
	ck_assert_int_eq(_oidc_strncmp(request, span2, 35), 0);

	/* a parent-id per span, the same one for the same span value */
	ck_assert_str_ne(request + 36, span1 + 36);
	ck_assert_str_ne(span1 + 36, span2 + 36);
	ck_assert_str_eq(test_util_trace_parent(r, cfg, "session-1"), span1);

	/* a span on a request that has no trace-id yet still gets a traceparent, with a new trace-id */
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_TRACE_ID, NULL);
	const char *orphan = test_util_trace_parent(r, cfg, "session-1");
	ck_assert_int_ne(_oidc_strncmp(orphan, span1, 35), 0);
	ck_assert_str_eq(orphan + 36, span1 + 36);
}
END_TEST

int main(void) {
	Suite *s = suite_create("util");
	oidc_test_util_base64(s);
	oidc_test_util_appinfo(s);
	oidc_test_util_expr(s);
	oidc_test_util_file(s);
	oidc_test_util_html(s);
	oidc_test_util_jq(s);
	oidc_test_util_json(s);
	oidc_test_util_jwt(s);
	oidc_test_util_key(s);
	oidc_test_util_openssl(s);
	oidc_test_util_rand(s);
	oidc_test_util_url(s);

	TCase *c = oidc_test_tcase(s, "util", 0);
	tcase_add_test(c, test_util_strenv_and_casestr);
	tcase_add_test(c, test_util_strenv_length_and_casestr_edge);
	tcase_add_test(c, test_util_read_form_encoded_params);
	tcase_add_test(c, test_util_read_form_encoded_params_repeated);
	tcase_add_test(c, test_util_read_form_encoded_params_many);
	tcase_add_test(c, test_util_read_post_params_wrong_content_type);
	tcase_add_test(c, test_util_read_post_params_oversized);
	tcase_add_test(c, test_util_read_post_params);
	tcase_add_test(c, test_util_spaced_string_helpers);
	tcase_add_test(c, test_util_hex_and_hash);
	tcase_add_test(c, test_util_cookie_domain_and_issuer);
	tcase_add_test(c, test_util_cookie_domain_dot_prefix);
	tcase_add_test(c, test_util_strcasecmp_byte_exact);
	tcase_add_test(c, test_util_issuer_match_trailing_slash);
	tcase_add_test(c, test_util_issuer_match_empty_and_null);
	tcase_add_test(c, test_util_set_trace_parent_flags);
	tcase_add_test(c, test_util_set_trace_parent_span);
	tcase_add_test(c, test_util_table_and_hash_clear);
	tcase_add_test(c, test_util_mask_value);
	tcase_add_test(c, test_util_apr_time_saturating);
#ifdef HAVE_LIBPCRE2
	tcase_add_test(c, test_util_pcre_get_substring_error_arms);
#endif
	tcase_add_test(c, test_util_pcre_compile_failure_allocates_nothing);

	return oidc_test_suite_run(s);
}
