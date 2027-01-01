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

#include "test_http.h"

START_TEST(test_cookies_and_chunking) {
	request_rec *r = oidc_test_request_get();
	// existing cookie from helper: foo=bar; mod_auth_openidc_session=0123456789abcdef; baz=zot
	char *v = oidc_http_cookie_get(r, "foo");
	ck_assert_ptr_nonnull(v);
	ck_assert_msg(_oidc_strcmp(v, "bar") == 0, "foo cookie value is bar");

	// set up chunked cookies in headers_in to simulate browser
	const char *cookie_header = "big=; big_chunks=3; big_0=AAA; big_1=BBB; big_2=CCC";
	apr_table_set(r->headers_in, "Cookie", cookie_header);
	char *big = oidc_http_cookie_chunked_get(r, "big", 5);
	ck_assert_ptr_nonnull(big);
	ck_assert_msg(_oidc_strcmp(big, "AAABBBCCC") == 0, "chunked cookie reconstructed");
}
END_TEST

START_TEST(test_cookie_set_and_chunked_set) {
	request_rec *r = oidc_test_request_get();
	apr_time_t expires = apr_time_now() + apr_time_from_sec(3600);

	oidc_http_cookie_set(r, "sname", "svalue", expires, "SameSite=Lax");
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	apr_table_entry_t *elts = (apr_table_entry_t *)h->elts;
	int found = 0;
	for (int i = 0; i < h->nelts; i++) {
		if (_oidc_strstr(elts[i].key, "Set-Cookie") || _oidc_strstr(elts[i].val, "sname=svalue")) {
			if (_oidc_strstr(elts[i].val, "sname=svalue")) {
				found = 1;
				break;
			}
		}
	}
	ck_assert_msg(found == 1, "Set-Cookie header contains our cookie");

	/* test chunked cookie */
	char large[1024];
	for (int i = 0; i < 1000; i++)
		large[i] = 'A' + (i % 26);
	large[1000] = '\0';
	ck_assert(oidc_http_cookie_chunked_set(r, "chunked", large, expires, 100, "SameSite=Lax") == TRUE);
	/* ensure chunk counter cookie present in err_headers_out */
	h = apr_table_elts(r->err_headers_out);
	elts = (apr_table_entry_t *)h->elts;
	int found_cnt = 0;
	for (int i = 0; i < h->nelts; i++) {
		if (_oidc_strstr(elts[i].val, "chunked_chunks=")) {
			found_cnt = 1;
			break;
		}
	}
	ck_assert_msg(found_cnt == 1, "chunked counter cookie set");
}
END_TEST

/*
 * a value that would need more chunks than oidc_http_cookie_chunked_get accepts on the way back in
 * must be refused outright rather than written out and dropped on the next request
 */
START_TEST(test_cookie_chunked_set_too_many_chunks) {
	request_rec *r = oidc_test_request_get();
	apr_time_t expires = apr_time_now() + apr_time_from_sec(3600);
	/* 99 chunks of 100 is the maximum, so 9901 characters is the first length that needs 100 */
	char *toolarge = apr_palloc(r->pool, 9902);
	_oidc_memset(toolarge, 'A', 9901);
	toolarge[9901] = '\0';

	ck_assert(oidc_http_cookie_chunked_set(r, "toobig", toolarge, expires, 100, "SameSite=Lax") == FALSE);

	/* nothing was written: neither the counter nor any individual chunk */
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	apr_table_entry_t *elts = (apr_table_entry_t *)h->elts;
	for (int i = 0; i < h->nelts; i++)
		ck_assert_ptr_null(_oidc_strstr(elts[i].val, "toobig"));

	/* 9900 fills the maximum 99 chunks exactly, and is still accepted */
	toolarge[9900] = '\0';
	ck_assert(oidc_http_cookie_chunked_set(r, "toobig", toolarge, expires, 100, "SameSite=Lax") == TRUE);
}
END_TEST

/* Exact multiples must not advertise a trailing empty cookie chunk. */
START_TEST(test_cookie_chunked_set_exact_multiple_roundtrip) {
	request_rec *r = oidc_test_request_get();
	apr_time_t expires = apr_time_now() + apr_time_from_sec(3600);
	char *value = apr_palloc(r->pool, 201);
	for (int i = 0; i < 200; i++)
		value[i] = 'A' + (i % 26);
	value[200] = '\0';

	ck_assert(oidc_http_cookie_chunked_set(r, "exact", value, expires, 100, "SameSite=Lax") == TRUE);

	/* replay the Set-Cookie headers into a Cookie header the way a browser would:
	 * keep the last name=value per name, dropping names set to an empty value (deletes) */
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	apr_table_entry_t *elts = (apr_table_entry_t *)h->elts;
	apr_table_t *jar = apr_table_make(r->pool, 8);
	for (int i = 0; i < h->nelts; i++) {
		if (_oidc_strcmp(elts[i].key, "Set-Cookie") != 0)
			continue;
		char *pair = apr_pstrdup(r->pool, elts[i].val);
		char *semi = strchr(pair, ';');
		if (semi)
			*semi = '\0';
		char *eq = strchr(pair, '=');
		if (eq == NULL)
			continue;
		*eq = '\0';
		if (*(eq + 1) == '\0')
			apr_table_unset(jar, pair);
		else
			apr_table_set(jar, pair, eq + 1);
	}
	char *cookie_header = NULL;
	const apr_array_header_t *j = apr_table_elts(jar);
	apr_table_entry_t *jelts = (apr_table_entry_t *)j->elts;
	for (int i = 0; i < j->nelts; i++)
		cookie_header = apr_psprintf(r->pool, "%s%s%s=%s", cookie_header ? cookie_header : "",
					     cookie_header ? "; " : "", jelts[i].key, jelts[i].val);
	ck_assert_ptr_nonnull(cookie_header);
	apr_table_set(r->headers_in, "Cookie", cookie_header);

	char *readback = oidc_http_cookie_chunked_get(r, "exact", 100);
	ck_assert_ptr_nonnull(readback);
	ck_assert_str_eq(readback, value);
}
END_TEST

/*
 * a request without a parsed path gets a "/" cookie path
 */
START_TEST(test_cookie_path_request_path_null) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = NULL;
	oidc_http_cookie_set(r, "rootpath", "v", OIDC_HTTP_COOKIE_NO_EXPIRES, NULL);
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	apr_table_entry_t *elts = (apr_table_entry_t *)h->elts;
	int found = 0;
	for (int i = 0; i < h->nelts; i++)
		if (_oidc_strstr(elts[i].val, "rootpath=v") && _oidc_strstr(elts[i].val, "Path=/"))
			found = 1;
	ck_assert_msg(found == 1, "cookie set with Path=/ for request without a path");
}
END_TEST

/*
 * a configured OIDCCookiePath that is not a prefix of the request path is ignored with a warning
 */
START_TEST(test_cookie_path_mismatch_warns) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookiePath);
	ck_assert_ptr_null(oidc_cmd_dir_cookie_path_set(cmd, dir_cfg, "/elsewhere"));
	oidc_http_cookie_set(r, "pathck", "v", OIDC_HTTP_COOKIE_NO_EXPIRES, NULL);
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	apr_table_entry_t *elts = (apr_table_entry_t *)h->elts;
	int found = 0;
	for (int i = 0; i < h->nelts; i++)
		if (_oidc_strstr(elts[i].val, "pathck=v") && (_oidc_strstr(elts[i].val, "Path=/elsewhere") == NULL))
			found = 1;
	ck_assert_msg(found == 1, "mismatching cookie path replaced by request path");
}
END_TEST

/*
 * the OIDC_SET_COOKIE_APPEND environment variable replaces the ext parameter,
 * and an oversized cookie triggers the size warning (but is still set)
 */
START_TEST(test_cookie_set_append_env_and_size_warn) {
	request_rec *r = oidc_test_request_get();
	apr_table_set(r->subprocess_env, "OIDC_SET_COOKIE_APPEND", "Partitioned");
	oidc_http_cookie_set(r, "appck", "v", OIDC_HTTP_COOKIE_NO_EXPIRES, "SameSite=Lax");
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	apr_table_entry_t *elts = (apr_table_entry_t *)h->elts;
	int found = 0;
	for (int i = 0; i < h->nelts; i++)
		if (_oidc_strstr(elts[i].val, "appck=v") && _oidc_strstr(elts[i].val, "Partitioned") &&
		    (_oidc_strstr(elts[i].val, "SameSite=Lax") == NULL))
			found = 1;
	ck_assert_msg(found == 1, "append env var wins over the ext parameter");
	apr_table_unset(r->subprocess_env, "OIDC_SET_COOKIE_APPEND");

	char *big = apr_palloc(r->pool, 5001);
	_oidc_memset(big, 'B', 5000);
	big[5000] = '\0';
	oidc_http_cookie_set(r, "bigck", big, OIDC_HTTP_COOKIE_NO_EXPIRES, NULL);
	h = apr_table_elts(r->err_headers_out);
	elts = (apr_table_entry_t *)h->elts;
	found = 0;
	for (int i = 0; i < h->nelts; i++)
		if (_oidc_strstr(elts[i].val, "bigck="))
			found = 1;
	ck_assert_msg(found == 1, "oversized cookie still set after warning");
}
END_TEST

/*
 * negative paths reading a chunked cookie back in
 */
START_TEST(test_cookie_chunked_get_negatives) {
	request_rec *r = oidc_test_request_get();

	/* chunk_size 0 falls back to the plain cookie */
	apr_table_set(r->headers_in, "Cookie", "plain=direct");
	char *v = oidc_http_cookie_chunked_get(r, "plain", 0);
	ck_assert_ptr_nonnull(v);
	ck_assert_msg(_oidc_strcmp(v, "direct") == 0, "chunk_size 0 returns the plain cookie");

	/* a chunk counter beyond the maximum is refused */
	apr_table_set(r->headers_in, "Cookie", "big_chunks=200; big_0=AA");
	ck_assert_ptr_null(oidc_http_cookie_chunked_get(r, "big", 5));

	/* so is a counter that does not hold a number, also where it starts with one, and a count that does not fit
	 * in an int: it is not taken for the counter of a cookie that is not chunked, whatever else is sent */
	static const char *const not_a_count[] = {"many", "3x", "99999999999", "-99999999999"};
	for (size_t i = 0; i < sizeof(not_a_count) / sizeof(not_a_count[0]); i++) {
		apr_table_set(
		    r->headers_in, "Cookie",
		    apr_psprintf(r->pool, "big_chunks=%s; big=plain; big_0=AA; big_1=BB; big_2=CC", not_a_count[i]));
		ck_assert_msg(oidc_http_cookie_chunked_get(r, "big", 5) == NULL,
			      "a cookie was read with the counter \"%s\"", not_a_count[i]);
	}

	/* a counter without a value is what is sent to unset one, and a count of 0 announces no chunks: the cookie
	 * is not chunked then, and is read as it is */
	static const char *const no_count[] = {"", "0"};
	for (size_t i = 0; i < sizeof(no_count) / sizeof(no_count[0]); i++) {
		apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "big_chunks=%s; big=plain", no_count[i]));
		v = oidc_http_cookie_chunked_get(r, "big", 5);
		ck_assert_msg(_oidc_strcmp(v, "plain") == 0, "the cookie was not read with the counter \"%s\"",
			      no_count[i]);
	}

	/* a missing chunk aborts the reassembly: must not return a truncated prefix */
	apr_table_set(r->headers_in, "Cookie", "big_chunks=2; big_0=AA");
	v = oidc_http_cookie_chunked_get(r, "big", 5);
	ck_assert_ptr_null(v);
}
END_TEST

/*
 * clearing a previously chunked cookie unsets every chunk plus the counter cookie
 */
START_TEST(test_cookie_chunked_set_clear) {
	request_rec *r = oidc_test_request_get();
	apr_table_set(r->headers_in, "Cookie", "big_chunks=2; big_0=AA; big_1=BB");
	ck_assert(oidc_http_cookie_chunked_set(r, "big", "", 0, 100, NULL) == TRUE);
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	apr_table_entry_t *elts = (apr_table_entry_t *)h->elts;
	int found_0 = 0, found_1 = 0, found_cnt = 0;
	for (int i = 0; i < h->nelts; i++) {
		if (_oidc_strstr(elts[i].val, "big_0=;") || _oidc_strstr(elts[i].val, "big_0=; "))
			found_0 = 1;
		if (_oidc_strstr(elts[i].val, "big_1=;") || _oidc_strstr(elts[i].val, "big_1=; "))
			found_1 = 1;
		if (_oidc_strstr(elts[i].val, "big_chunks=;") || _oidc_strstr(elts[i].val, "big_chunks=; "))
			found_cnt = 1;
	}
	ck_assert_msg(found_0 && found_1 && found_cnt, "all chunks and the counter cookie cleared");
}
END_TEST

/* count the Set-Cookie response headers that set a cookie whose "<name>=<value>" starts with the given string */
static int test_http_count_set_cookie(const request_rec *r, const char *starts_with) {
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	const apr_table_entry_t *elts = (const apr_table_entry_t *)h->elts;
	int n = 0;
	for (int i = 0; i < h->nelts; i++)
		if ((_oidc_strcmp(elts[i].key, "Set-Cookie") == 0) &&
		    (_oidc_strncmp(elts[i].val, starts_with, _oidc_strlen(starts_with)) == 0))
			n++;
	return n;
}

/*
 * the counter cookie is sent by the client, and clearing a chunked cookie writes a Set-Cookie header for each
 * chunk that it announces: that is only done for a count that could have been written here, and a counter that
 * holds anything else is removed without touching a chunk
 */
START_TEST(test_cookie_chunked_set_clear_count_out_of_bounds) {
	request_rec *r = oidc_test_request_get();

	/* the maximum is still honoured: 99 chunks and the counter, next to the cookie itself */
	apr_table_set(r->headers_in, "Cookie", "big_chunks=99");
	ck_assert(oidc_http_cookie_chunked_set(r, "big", "", 0, 100, NULL) == TRUE);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_"), 100);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_98=;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_chunks=;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big=;"), 1);

	/* one more than the maximum: only the counter goes */
	apr_table_clear(r->err_headers_out);
	apr_table_set(r->headers_in, "Cookie", "big_chunks=100");
	ck_assert(oidc_http_cookie_chunked_set(r, "big", "", 0, 100, NULL) == TRUE);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_chunks=;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big=;"), 1);

	/* a negative count: the same */
	apr_table_clear(r->err_headers_out);
	apr_table_set(r->headers_in, "Cookie", "big_chunks=-1");
	ck_assert(oidc_http_cookie_chunked_set(r, "big", "", 0, 100, NULL) == TRUE);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_chunks=;"), 1);

	/* the largest count that the counter can hold, where a value that fits in one cookie replaces a chunked one */
	apr_table_clear(r->err_headers_out);
	apr_table_set(r->headers_in, "Cookie", "big_chunks=2147483647");
	ck_assert(oidc_http_cookie_chunked_set(r, "big", "value", 0, 100, NULL) == TRUE);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_chunks=;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big=value;"), 1);

	/* a count that does not fit in an int, of either sign, and a counter that does not hold a number, also where
	 * it starts with one: the same */
	static const char *const not_a_count[] = {"99999999999", "-99999999999", "many", "3x"};
	for (size_t i = 0; i < sizeof(not_a_count) / sizeof(not_a_count[0]); i++) {
		apr_table_clear(r->err_headers_out);
		apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "big_chunks=%s", not_a_count[i]));
		ck_assert(oidc_http_cookie_chunked_set(r, "big", "", 0, 100, NULL) == TRUE);
		ck_assert_msg(test_http_count_set_cookie(r, "big_") == 1,
			      "%d cookies were unset for the counter \"%s\"", test_http_count_set_cookie(r, "big_"),
			      not_a_count[i]);
		ck_assert_int_eq(test_http_count_set_cookie(r, "big_chunks=;"), 1);
		ck_assert_int_eq(test_http_count_set_cookie(r, "big=;"), 1);
	}

	/* a counter without a value is what is sent to unset one, and a count of 0 announces no chunks: the cookie
	 * is not chunked then and there is nothing to clear, as before */
	static const char *const no_count[] = {"", "0"};
	for (size_t i = 0; i < sizeof(no_count) / sizeof(no_count[0]); i++) {
		apr_table_clear(r->err_headers_out);
		apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "big_chunks=%s", no_count[i]));
		ck_assert(oidc_http_cookie_chunked_set(r, "big", "", 0, 100, NULL) == TRUE);
		ck_assert_msg(test_http_count_set_cookie(r, "big_") == 0,
			      "%d cookies were unset for the counter \"%s\"", test_http_count_set_cookie(r, "big_"),
			      no_count[i]);
		ck_assert_int_eq(test_http_count_set_cookie(r, "big=;"), 1);
	}
}
END_TEST

/*
 * a chunked cookie whose new value takes fewer chunks than the one that the browser holds: the chunks beyond the
 * new count are unset. They were left where they were, not read any more and sent with every request until the
 * cookie was cleared as a whole (a session cookie: until the browser was closed).
 */
START_TEST(test_cookie_chunked_set_fewer_chunks) {
	request_rec *r = oidc_test_request_get();

	/* five chunks in the browser, two in the new value */
	apr_table_set(r->headers_in, "Cookie", "big_chunks=5; big_0=A; big_1=B; big_2=C; big_3=D; big_4=E");
	ck_assert(oidc_http_cookie_chunked_set(r, "big", "0123456789abcde", 0, 10, NULL) == TRUE);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_0=0123456789;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_1=abcde;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_chunks=2;"), 1);
	ck_assert_msg(test_http_count_set_cookie(r, "big_2=;") == 1, "chunk 2 of the earlier value is not unset");
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_3=;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_4=;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_5="), 0);
	/* the two chunks, the three that are unset, the counter, and the cookie by the name itself */
	ck_assert_int_eq(test_http_count_set_cookie(r, "big"), 7);

	/* as many chunks as there were, or more: nothing to unset */
	static const char *const counts[] = {"2", "1"};
	for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
		apr_table_clear(r->err_headers_out);
		apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "big_chunks=%s; big_0=A", counts[i]));
		ck_assert(oidc_http_cookie_chunked_set(r, "big", "0123456789abcde", 0, 10, NULL) == TRUE);
		ck_assert_int_eq(test_http_count_set_cookie(r, "big"), 4);
	}

	/* a counter that was not written here does not tell which chunks the browser holds: none is unset for it */
	static const char *const not_a_count[] = {"100", "-1", "2147483647", "many"};
	for (size_t i = 0; i < sizeof(not_a_count) / sizeof(not_a_count[0]); i++) {
		apr_table_clear(r->err_headers_out);
		apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "big_chunks=%s", not_a_count[i]));
		ck_assert(oidc_http_cookie_chunked_set(r, "big", "0123456789abcde", 0, 10, NULL) == TRUE);
		ck_assert_msg(test_http_count_set_cookie(r, "big") == 4, "%d cookies were set for the counter \"%s\"",
			      test_http_count_set_cookie(r, "big"), not_a_count[i]);
	}

	/* the largest count that is one: 97 chunks are unset */
	apr_table_clear(r->err_headers_out);
	apr_table_set(r->headers_in, "Cookie", "big_chunks=99");
	ck_assert(oidc_http_cookie_chunked_set(r, "big", "0123456789abcde", 0, 10, NULL) == TRUE);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big_98=;"), 1);
	ck_assert_int_eq(test_http_count_set_cookie(r, "big"), 4 + 97);
}
END_TEST

void oidc_test_http_cookie(Suite *s) {
	TCase *c = oidc_test_tcase(s, "cookie", 0);
	tcase_add_test(c, test_cookies_and_chunking);
	tcase_add_test(c, test_cookie_set_and_chunked_set);
	tcase_add_test(c, test_cookie_chunked_set_too_many_chunks);
	tcase_add_test(c, test_cookie_chunked_set_exact_multiple_roundtrip);
	tcase_add_test(c, test_cookie_path_request_path_null);
	tcase_add_test(c, test_cookie_path_mismatch_warns);
	tcase_add_test(c, test_cookie_set_append_env_and_size_warn);
	tcase_add_test(c, test_cookie_chunked_get_negatives);
	tcase_add_test(c, test_cookie_chunked_set_clear);
	tcase_add_test(c, test_cookie_chunked_set_clear_count_out_of_bounds);
	tcase_add_test(c, test_cookie_chunked_set_fewer_chunks);
}
