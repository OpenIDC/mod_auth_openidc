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

/*
 * Unit tests for the curl-adjacent static helpers exposed via http/internal.h.
 * These exercise the callbacks and builders directly so we cover the curl
 * code paths without standing up a real HTTP transfer.
 */

START_TEST(test_response_data_accumulates) {
	request_rec *r = oidc_test_request_get();
	oidc_curl_resp_data_ctx_t ctx = {r, NULL, 0, 0};

	const char *part1 = "hello ";
	const char *part2 = "world";

	size_t n1 = oidc_http_response_data((void *)part1, 1, _oidc_strlen(part1), &ctx);
	ck_assert_msg(n1 == _oidc_strlen(part1), "first chunk consumed entirely");
	ck_assert_msg(ctx.size == _oidc_strlen(part1), "size grows by first chunk");

	size_t n2 = oidc_http_response_data((void *)part2, 1, _oidc_strlen(part2), &ctx);
	ck_assert_msg(n2 == _oidc_strlen(part2), "second chunk consumed entirely");
	ck_assert_msg(ctx.size == _oidc_strlen(part1) + _oidc_strlen(part2), "size accumulates");

	ck_assert_ptr_nonnull(ctx.memory);
	ck_assert_msg(_oidc_strcmp(ctx.memory, "hello world") == 0, "memory concatenated and NUL-terminated");
}
END_TEST

START_TEST(test_response_data_rejects_oversize) {
	request_rec *r = oidc_test_request_get();
	oidc_curl_resp_data_ctx_t ctx = {r, NULL, 0, 0};

	/* claim a chunk bigger than the cap without actually allocating it; the callback
	 * must reject based on the advertised size before reading from contents */
	char tiny = 'x';
	size_t huge = (size_t)OIDC_CURL_RESPONSE_DATA_SIZE_MAX + 1;
	size_t rv = oidc_http_response_data(&tiny, 1, huge, &ctx);
	ck_assert_msg(rv == 0, "oversize response rejected (returns 0)");
	ck_assert_msg(ctx.size == 0, "context size unchanged on rejection");
}
END_TEST

START_TEST(test_response_data_grows_geometrically) {
	request_rec *r = oidc_test_request_get();
	oidc_curl_resp_data_ctx_t ctx = {r, NULL, 0, 0};
	const size_t chunk = 1024;
	const int n = 1024;
	char *buf = apr_palloc(r->pool, chunk);

	/* every buffer allocated from the request pool stays allocated until the request ends, so the
	 * number of reallocations must grow with the log of the number of chunks, not linearly */
	int allocations = 0;
	for (int i = 0; i < n; i++) {
		const char *prev = ctx.memory;
		memset(buf, 'a' + (i % 26), chunk);
		ck_assert_msg(oidc_http_response_data(buf, 1, chunk, &ctx) == chunk, "chunk %d consumed entirely", i);
		if (ctx.memory != prev)
			allocations++;
	}
	/* an exact-size first buffer followed by 10 doublings holds 1024 chunks of 1024 bytes */
	ck_assert_msg(allocations <= 11, "buffer reallocated %d times for %d chunks", allocations, n);
	ck_assert_msg(ctx.size == chunk * n, "size accumulates over all chunks");
	ck_assert_msg(ctx.capacity <= 2 * (ctx.size + 1), "capacity %lu stays within twice the size %lu",
		      (unsigned long)ctx.capacity, (unsigned long)ctx.size);

	for (int i = 0; i < n; i++) {
		ck_assert_msg(ctx.memory[i * chunk] == 'a' + (i % 26), "first byte of chunk %d preserved", i);
		ck_assert_msg(ctx.memory[(i + 1) * chunk - 1] == 'a' + (i % 26), "last byte of chunk %d preserved", i);
	}
	ck_assert_msg(ctx.memory[ctx.size] == '\0', "memory NUL-terminated");
}
END_TEST

START_TEST(test_response_data_accumulates_up_to_max) {
	request_rec *r = oidc_test_request_get();
	oidc_curl_resp_data_ctx_t ctx = {r, NULL, 0, 0};
	const size_t chunk = 64 * 1024;
	char *buf = apr_palloc(r->pool, chunk);
	memset(buf, 'x', chunk);

	/* the response may grow to exactly the maximum size in chunks; the doubled capacity is clamped
	 * to what that maximum needs */
	while (ctx.size < OIDC_CURL_RESPONSE_DATA_SIZE_MAX)
		ck_assert_msg(oidc_http_response_data(buf, 1, chunk, &ctx) == chunk, "chunk at %lu consumed",
			      (unsigned long)ctx.size);
	ck_assert_msg(ctx.size == OIDC_CURL_RESPONSE_DATA_SIZE_MAX, "size reaches the maximum exactly");
	ck_assert_msg(ctx.capacity == OIDC_CURL_RESPONSE_DATA_SIZE_MAX + 1, "capacity clamped to %d + 1, got %lu",
		      OIDC_CURL_RESPONSE_DATA_SIZE_MAX, (unsigned long)ctx.capacity);

	/* a single byte more is rejected and leaves the data intact */
	ck_assert_msg(oidc_http_response_data(buf, 1, 1, &ctx) == 0, "byte beyond the maximum rejected");
	ck_assert_msg(ctx.size == OIDC_CURL_RESPONSE_DATA_SIZE_MAX, "size unchanged on rejection");
	ck_assert_msg(ctx.memory[ctx.size - 1] == 'x', "data preserved on rejection");
	ck_assert_msg(ctx.memory[ctx.size] == '\0', "memory NUL-terminated");
}
END_TEST

START_TEST(test_response_header_captures_requested_only) {
	request_rec *r = oidc_test_request_get();
	apr_hash_t *hdrs = apr_hash_make(r->pool);
	/* callers seed the hash with empty-string sentinels for each header they
	 * want to capture; the callback fills in the actual value on match */
	apr_hash_set(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING, "");
	oidc_curl_resp_hdr_ctx_t ctx = {r, hdrs};

	const char *wire1 = "DPoP-Nonce: abc123\r\n";
	const char *wire2 = "Content-Type: application/json\r\n";

	size_t n1 = oidc_http_response_header((char *)wire1, 1, _oidc_strlen(wire1), &ctx);
	ck_assert_msg(n1 == _oidc_strlen(wire1), "callback consumes full header line");

	size_t n2 = oidc_http_response_header((char *)wire2, 1, _oidc_strlen(wire2), &ctx);
	ck_assert_msg(n2 == _oidc_strlen(wire2), "non-matching header still fully consumed");

	const char *got = apr_hash_get(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING);
	ck_assert_ptr_nonnull(got);
	ck_assert_msg(_oidc_strcmp(got, "abc123") == 0, "trimmed value stored for requested header");

	/* unrequested header should not have produced an entry under any new key */
	ck_assert_ptr_null(apr_hash_get(hdrs, OIDC_HTTP_HDR_CONTENT_TYPE, APR_HASH_KEY_STRING));
}
END_TEST

START_TEST(test_response_header_empty_value) {
	request_rec *r = oidc_test_request_get();
	apr_hash_t *hdrs = apr_hash_make(r->pool);
	apr_hash_set(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING, "");
	oidc_curl_resp_hdr_ctx_t ctx = {r, hdrs};

	/* empty value after the colon must not under-run the trim loop */
	const char *wire = "DPoP-Nonce:\r\n";
	size_t n = oidc_http_response_header((char *)wire, 1, _oidc_strlen(wire), &ctx);
	ck_assert_msg(n == _oidc_strlen(wire), "empty-value header fully consumed");

	const char *got = apr_hash_get(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING);
	ck_assert_ptr_nonnull(got);
	ck_assert_msg(_oidc_strcmp(got, "") == 0, "empty header value stored as empty string");
}
END_TEST

START_TEST(test_response_header_name_match) {
	request_rec *r = oidc_test_request_get();
	apr_hash_t *hdrs = apr_hash_make(r->pool);
	apr_hash_set(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING, "");
	oidc_curl_resp_hdr_ctx_t ctx = {r, hdrs};

	/* a header name that differs from the requested one only by whitespace is a different header */
	const char *wire1 = "DPoP -Nonce: spoofed\r\n";
	oidc_http_response_header((char *)wire1, 1, _oidc_strlen(wire1), &ctx);
	ck_assert_str_eq(apr_hash_get(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING), "");

	/* header names are case-insensitive, e.g. lowercase over HTTP/2 */
	const char *wire2 = "dpop-nonce: abc123\r\n";
	oidc_http_response_header((char *)wire2, 1, _oidc_strlen(wire2), &ctx);
	ck_assert_str_eq(apr_hash_get(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING), "abc123");
}
END_TEST

START_TEST(test_response_header_no_wanted_headers) {
	request_rec *r = oidc_test_request_get();
	oidc_curl_resp_hdr_ctx_t ctx_null = {r, NULL};
	oidc_curl_resp_hdr_ctx_t ctx_empty = {r, apr_hash_make(r->pool)};

	const char *wire = "Server: nginx\r\n";
	/* both NULL and empty hash short-circuit but still report bytes consumed */
	ck_assert_msg(oidc_http_response_header((char *)wire, 1, _oidc_strlen(wire), &ctx_null) == _oidc_strlen(wire),
		      "NULL hash short-circuit consumes bytes");
	ck_assert_msg(oidc_http_response_header((char *)wire, 1, _oidc_strlen(wire), &ctx_empty) == _oidc_strlen(wire),
		      "empty hash short-circuit consumes bytes");
}
END_TEST

/* count entries in a curl_slist */
static int slist_count(struct curl_slist *l) {
	int n = 0;
	for (; l != NULL; l = l->next)
		n++;
	return n;
}

/* return 1 if any entry in the slist contains needle as a substring */
static int slist_contains(struct curl_slist *l, const char *needle) {
	for (; l != NULL; l = l->next)
		if (l->data && _oidc_strstr(l->data, needle) != NULL)
			return 1;
	return 0;
}

START_TEST(test_build_header_list_bearer_and_content_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	struct curl_slist *l =
	    oidc_http_request_build_header_list(r, cfg, OIDC_HTTP_CONTENT_TYPE_JSON, "tok-abc", NULL);
	ck_assert_ptr_nonnull(l);
	ck_assert_msg(slist_count(l) == 2, "Authorization + Content-Type entries present");
	ck_assert_msg(slist_contains(l, "Authorization: Bearer tok-abc"), "Bearer scheme used when no DPoP");
	ck_assert_msg(slist_contains(l, "Content-Type: " OIDC_HTTP_CONTENT_TYPE_JSON), "Content-Type passed through");
	curl_slist_free_all(l);
}
END_TEST

START_TEST(test_build_header_list_dpop_switches_scheme_and_adds_header) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	struct curl_slist *l = oidc_http_request_build_header_list(r, cfg, NULL, "tok-xyz", "PROOF.JWT.HERE");
	ck_assert_ptr_nonnull(l);
	ck_assert_msg(slist_contains(l, "Authorization: DPoP tok-xyz"),
		      "DPoP scheme replaces Bearer when proof present");
	ck_assert_msg(slist_contains(l, "DPoP: PROOF.JWT.HERE"), "separate DPoP header is appended");
	ck_assert_msg(!slist_contains(l, "Content-Type:"), "no Content-Type when caller passed NULL");
	curl_slist_free_all(l);
}
END_TEST

START_TEST(test_build_header_list_no_inputs) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	struct curl_slist *l = oidc_http_request_build_header_list(r, cfg, NULL, NULL, NULL);
	/* with no incoming traceparent and no inputs, slist should be empty */
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_TRACE_PARENT);
	ck_assert_msg(l == NULL || slist_count(l) == 0, "no entries when no inputs");
	if (l)
		curl_slist_free_all(l);
}
END_TEST

START_TEST(test_user_agent_defaults_and_override) {
	request_rec *r = oidc_test_request_get();

	apr_table_unset(r->subprocess_env, OIDC_USER_AGENT_ENV_VAR);
	const char *ua = oidc_http_user_agent(r);
	ck_assert_ptr_nonnull(ua);
	ck_assert_msg(_oidc_strstr(ua, "libcurl-") != NULL, "default UA mentions libcurl version");

	apr_table_set(r->subprocess_env, OIDC_USER_AGENT_ENV_VAR, "custom-agent/9.9");
	const char *ua2 = oidc_http_user_agent(r);
	ck_assert_ptr_nonnull(ua2);
	ck_assert_msg(_oidc_strcmp(ua2, "custom-agent/9.9") == 0, "env-var override returned verbatim");

	apr_table_unset(r->subprocess_env, OIDC_USER_AGENT_ENV_VAR);
}
END_TEST

START_TEST(test_interface_env_var_passthrough) {
	request_rec *r = oidc_test_request_get();

	apr_table_unset(r->subprocess_env, OIDC_CURL_INTERFACE_ENV_VAR);
	ck_assert_ptr_null(oidc_http_interface(r));

	apr_table_set(r->subprocess_env, OIDC_CURL_INTERFACE_ENV_VAR, "eth0");
	const char *iface = oidc_http_interface(r);
	ck_assert_ptr_nonnull(iface);
	ck_assert_msg(_oidc_strcmp(iface, "eth0") == 0, "interface returned from env var");

	apr_table_unset(r->subprocess_env, OIDC_CURL_INTERFACE_ENV_VAR);
}
END_TEST

/* everything that is named in CURLOPT_SSL_OPTIONS ends up in the value, not only what comes last */
START_TEST(test_curl_ssl_options_parse) {
	request_rec *r = oidc_test_request_get();
	long options = -1;
	long version = -1;

	oidc_http_curl_ssl_options_parse(r, "", &options, &version);
	ck_assert_int_eq(options, 0);
	ck_assert_int_eq(version, 0);

#if LIBCURL_VERSION_NUM >= 0x074700
	oidc_http_curl_ssl_options_parse(r, "CURLSSLOPT_NO_REVOKE CURLSSLOPT_NATIVE_CA", &options, &version);
	ck_assert_int_eq(options, (long)CURLSSLOPT_NO_REVOKE | (long)CURLSSLOPT_NATIVE_CA);
	ck_assert_int_eq(version, 0);
#endif

#if LIBCURL_VERSION_NUM >= 0x073600
	/* the minimum survives a maximum, in either order */
	oidc_http_curl_ssl_options_parse(r, "CURL_SSLVERSION_TLSv1_3 CURL_SSLVERSION_MAX_TLSv1_3", &options, &version);
	ck_assert_int_eq(options, 0);
	ck_assert_int_eq(version, (long)CURL_SSLVERSION_TLSv1_3 | (long)CURL_SSLVERSION_MAX_TLSv1_3);
	oidc_http_curl_ssl_options_parse(r, "CURL_SSLVERSION_MAX_TLSv1_3 CURL_SSLVERSION_TLSv1_2", &options, &version);
	ck_assert_int_eq(version, (long)CURL_SSLVERSION_TLSv1_2 | (long)CURL_SSLVERSION_MAX_TLSv1_3);

	/* either one by itself */
	oidc_http_curl_ssl_options_parse(r, "CURL_SSLVERSION_TLSv1_2", &options, &version);
	ck_assert_int_eq(version, CURL_SSLVERSION_TLSv1_2);
	oidc_http_curl_ssl_options_parse(r, "CURL_SSLVERSION_MAX_TLSv1_2", &options, &version);
	ck_assert_int_eq(version, CURL_SSLVERSION_MAX_TLSv1_2);

	/* versions are numbers, not bits: 1.1 and 1.2 do not add up to 1.3, the highest one is used */
	oidc_http_curl_ssl_options_parse(r, "CURL_SSLVERSION_TLSv1_1 CURL_SSLVERSION_TLSv1_2", &options, &version);
	ck_assert_int_eq(version, CURL_SSLVERSION_TLSv1_2);
#endif
}
END_TEST

void oidc_test_http_curl(Suite *s) {
	TCase *c = oidc_test_tcase(s, "curl_helpers", 0);
	tcase_add_test(c, test_response_data_accumulates);
	tcase_add_test(c, test_response_data_rejects_oversize);
	tcase_add_test(c, test_response_data_grows_geometrically);
	tcase_add_test(c, test_response_data_accumulates_up_to_max);
	tcase_add_test(c, test_response_header_captures_requested_only);
	tcase_add_test(c, test_response_header_empty_value);
	tcase_add_test(c, test_response_header_name_match);
	tcase_add_test(c, test_response_header_no_wanted_headers);
	tcase_add_test(c, test_build_header_list_bearer_and_content_type);
	tcase_add_test(c, test_build_header_list_dpop_switches_scheme_and_adds_header);
	tcase_add_test(c, test_build_header_list_no_inputs);
	tcase_add_test(c, test_user_agent_defaults_and_override);
	tcase_add_test(c, test_interface_env_var_passthrough);
	tcase_add_test(c, test_curl_ssl_options_parse);
}
