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
 * End-to-end tests driving oidc_http_get/post_form/post_json against a
 * loopback HTTP server fixture. These cover the curl handoff that the
 * unit tests in test_http_curl.c cannot reach: request line assembly,
 * header passing, body encoding, response decoding, response_code/headers
 * capture, and retry-on-connect-refused.
 */

static oidc_http_timeout_t e2e_timeout(void) {
	oidc_http_timeout_t t = {
	    .request_timeout = 10,
	    .connect_timeout = 5,
	    .retries = 1,
	    .retry_interval = 10,
	};
	return t;
}

static oidc_http_outgoing_proxy_t e2e_no_proxy(void) {
	oidc_http_outgoing_proxy_t p = {NULL, NULL, OIDC_CONFIG_POS_INT_UNSET};
	return p;
}

static oidc_http_options_t e2e_options(const oidc_http_timeout_t *timeout, const oidc_http_outgoing_proxy_t *proxy,
				       long *status) {
	oidc_http_options_t opts = {
	    .timeout = timeout, .proxy = proxy, .ssl_validate_server = FALSE, .response_code = status};
	return opts;
}

/* an endpoint that is not configured fails before any transfer is attempted: no curl call, no
 * retry back-off -- a NULL URL used to be handed to curl and then retried after the configured
 * retry interval, a delay any client could trigger through a path that ends in that request */
START_TEST(test_e2e_get_null_url) {
	request_rec *r = oidc_test_request_get();
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	/* a retry interval long enough that a retried request would be noticed */
	to.retries = 1;
	to.retry_interval = 5000;
	apr_time_t start = apr_time_now();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_get(r, NULL, NULL, &opts, &response);
	ck_assert_int_eq(ok, FALSE);
	ck_assert_ptr_null(response);
	ck_assert_msg(apr_time_now() - start < apr_time_from_sec(2), "a NULL URL must fail without a retry back-off");
}
END_TEST

/*
 * a token or a DPoP proof with a line break in it is not sent: libcurl would put what follows the break on a line
 * of its own, as a header that the caller never meant to send. The request fails before anything connects.
 */
START_TEST(test_e2e_header_value_with_line_break) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);

	opts.access_token = "AT\r\nX-Injected: 1";
	ck_assert_int_eq(oidc_http_get(r, url, NULL, &opts, &response), FALSE);
	ck_assert_ptr_null(response);
	opts.access_token = "AT\nX-Injected: 1";
	ck_assert_int_eq(oidc_http_get(r, url, NULL, &opts, &response), FALSE);
	opts.access_token = "AT";
	opts.dpop = "proof\rX-Injected: 1";
	ck_assert_int_eq(oidc_http_get(r, url, NULL, &opts, &response), FALSE);
	ck_assert_int_eq(status, 0);

	/* the same request without the line break is the first one that the server sees */
	opts.dpop = "proof";
	ck_assert_int_eq(oidc_http_get(r, url, NULL, &opts, &response), TRUE);
	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_ptr_nonnull(cap);
	ck_assert_int_eq(status, 200);
	ck_assert_str_eq(apr_table_get(cap->headers, "Authorization"), "DPoP AT");
	ck_assert_ptr_null(apr_table_get(cap->headers, "X-Injected"));

	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * what the client writes to the log about a request has no token in it: not the one in the query of the URL, as
 * an introspection request sent with GET has it, in the line about the request or in the one about a transfer
 * that failed, and not the DPoP proof
 */
START_TEST(test_e2e_request_log_has_no_token) {
	request_rec *r = oidc_test_request_get();
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_table_t *params = apr_table_make(r->pool, 2);

	/* nothing listens here: the request is logged and then the failure of the transfer is */
	const char *url = apr_psprintf(r->pool, "http://127.0.0.1:%d/introspect", oidc_test_http_free_port(r->pool));
	apr_table_set(params, "token", "AT-IN-THE-QUERY");
	apr_table_set(params, "hint", "kept");
	opts.dpop = "PROOF-IN-THE-HEADER";
	to.retries = 0;

	oidc_test_log_start(APLOG_DEBUG);
	ck_assert_int_eq(oidc_http_get(r, url, params, &opts, &response), FALSE);
	const char *logged = oidc_test_log_errors_stop();

	ck_assert_msg(_oidc_strstr(logged, "curl_easy_perform") != NULL, "the failure was not logged: %s", logged);
	ck_assert_msg(_oidc_strstr(logged, "token=***") != NULL, "the URL was not logged with its token masked: %s",
		      logged);
	ck_assert_msg(_oidc_strstr(logged, "hint=kept") != NULL, "the rest of the query was not logged: %s", logged);
	ck_assert_msg(_oidc_strstr(logged, "AT-IN-THE-QUERY") == NULL, "the token of the query was logged: %s", logged);
	ck_assert_msg(_oidc_strstr(logged, "PROOF-IN-THE-HEADER") == NULL, "the DPoP proof was logged: %s", logged);
}
END_TEST

START_TEST(test_e2e_get_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"ok\":true}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "curl GET succeeds");
	ck_assert_msg(status == 200, "status decoded from response");
	ck_assert_ptr_nonnull(response);
	ck_assert_msg(_oidc_strcmp(response, "{\"ok\":true}") == 0, "response body returned verbatim");
	ck_assert_ptr_nonnull(cap);
	ck_assert_msg(_oidc_strcmp(cap->method, "GET") == 0, "server saw GET");
	ck_assert_msg(_oidc_strcmp(cap->path, "/") == 0, "server saw root path");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_post_form) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	const char *url = oidc_test_http_server_url(srv, r->pool);
	apr_table_t *params = apr_table_make(r->pool, 3);
	apr_table_set(params, "grant_type", "authorization_code");
	apr_table_set(params, "code", "abc 123");

	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_post_form(r, url, params, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "POST form succeeds");
	ck_assert_ptr_nonnull(cap);
	ck_assert_msg(_oidc_strcmp(cap->method, "POST") == 0, "server saw POST");
	const char *ct = apr_table_get(cap->headers, "Content-Type");
	ck_assert_ptr_nonnull(ct);
	ck_assert_msg(_oidc_strcmp(ct, OIDC_HTTP_CONTENT_TYPE_FORM_ENCODED) == 0, "form content-type sent");
	ck_assert_ptr_nonnull(cap->body);
	ck_assert_msg(_oidc_strstr(cap->body, "grant_type=authorization_code") != NULL,
		      "grant_type param present in body");
	ck_assert_msg(_oidc_strstr(cap->body, "code=abc%20123") != NULL, "code param url-encoded");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_post_json) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"echo\":1}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	const char *url = oidc_test_http_server_url(srv, r->pool);
	oidc_json_t *j = json_pack("{s:s,s:i}", "key", "value", "n", 42);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_post_json(r, url, j, &opts, &response);
	oidc_json_decref(j);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "POST json succeeds");
	const char *ct = apr_table_get(cap->headers, "Content-Type");
	ck_assert_ptr_nonnull(ct);
	ck_assert_msg(_oidc_strcmp(ct, OIDC_HTTP_CONTENT_TYPE_JSON) == 0, "json content-type sent");
	ck_assert_ptr_nonnull(cap->body);
	ck_assert_msg(_oidc_strstr(cap->body, "\"key\"") != NULL && _oidc_strstr(cap->body, "\"value\"") != NULL,
		      "json body contains key/value");
	ck_assert_msg(_oidc_strstr(cap->body, "42") != NULL, "json body contains integer field");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_bearer_authorization) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	opts.access_token = "TOK-BEARER";
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "bearer GET succeeds");
	const char *auth = apr_table_get(cap->headers, OIDC_HTTP_HDR_AUTHORIZATION);
	ck_assert_ptr_nonnull(auth);
	ck_assert_msg(_oidc_strcmp(auth, "Bearer TOK-BEARER") == 0, "Bearer scheme sent");
	ck_assert_table_unset(cap->headers, OIDC_HTTP_HDR_DPOP);

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_dpop_authorization) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	opts.access_token = "TOK-DPOP";
	opts.dpop = "PROOF.JWT.HERE";
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "dpop GET succeeds");
	const char *auth = apr_table_get(cap->headers, OIDC_HTTP_HDR_AUTHORIZATION);
	ck_assert_ptr_nonnull(auth);
	ck_assert_msg(_oidc_strcmp(auth, "DPoP TOK-DPOP") == 0, "DPoP scheme replaces Bearer");
	const char *dpop = apr_table_get(cap->headers, OIDC_HTTP_HDR_DPOP);
	ck_assert_ptr_nonnull(dpop);
	ck_assert_msg(_oidc_strcmp(dpop, "PROOF.JWT.HERE") == 0, "DPoP header carries proof");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_response_hdrs_and_status) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *extra = apr_table_make(r->pool, 2);
	apr_table_set(extra, OIDC_HTTP_HDR_DPOP_NONCE, "nonce-123");
	oidc_test_http_response_t resp = {.status_code = 401,
					  .content_type = "application/json",
					  .body = "{\"error\":\"use_dpop_nonce\"}",
					  .extra_headers = extra};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	const char *url = oidc_test_http_server_url(srv, r->pool);
	apr_hash_t *hdrs = apr_hash_make(r->pool);
	apr_hash_set(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING, "");
	apr_hash_set(hdrs, OIDC_HTTP_HDR_CONTENT_TYPE, APR_HASH_KEY_STRING, "");

	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	opts.response_hdrs = hdrs;
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	(void)oidc_test_http_server_wait(srv);
	/* the call itself succeeds at the transport layer even for 401 */
	ck_assert_msg(ok == TRUE, "non-2xx still returns TRUE; the status is exposed via response_code");
	ck_assert_msg(status == 401, "401 code captured");
	const char *nonce = apr_hash_get(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING);
	ck_assert_ptr_nonnull(nonce);
	ck_assert_msg(_oidc_strcmp(nonce, "nonce-123") == 0, "DPoP-Nonce captured from response");
	const char *ct = apr_hash_get(hdrs, OIDC_HTTP_HDR_CONTENT_TYPE, APR_HASH_KEY_STRING);
	ck_assert_ptr_nonnull(ct);
	ck_assert_msg(_oidc_strstr(ct, "application/json") != NULL, "Content-Type captured");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_basic_auth) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	opts.basic_auth = "alice:s3cret";
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "basic-auth GET succeeds");
	const char *auth = apr_table_get(cap->headers, OIDC_HTTP_HDR_AUTHORIZATION);
	ck_assert_ptr_nonnull(auth);
	/* base64("alice:s3cret") = YWxpY2U6czNjcmV0 */
	ck_assert_msg(_oidc_strstr(auth, "Basic ") != NULL, "Basic scheme");
	ck_assert_msg(_oidc_strstr(auth, "YWxpY2U6czNjcmV0") != NULL, "credentials base64-encoded");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_pass_cookies) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	/* seed the incoming request with two cookies; only one is in pass_cookies */
	apr_table_set(r->headers_in, "Cookie", "keep=yes; drop=no");
	apr_array_header_t *pass = apr_array_make(r->pool, 1, sizeof(const char *));
	APR_ARRAY_PUSH(pass, const char *) = "keep";

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	opts.pass_cookies = pass;
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "GET with pass_cookies succeeds");
	const char *cookie = apr_table_get(cap->headers, "Cookie");
	ck_assert_ptr_nonnull(cookie);
	ck_assert_msg(_oidc_strstr(cookie, "keep=yes") != NULL, "selected cookie forwarded");
	ck_assert_msg(_oidc_strstr(cookie, "drop=no") == NULL, "unselected cookie filtered out");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_get_with_query_params) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	apr_table_t *params = apr_table_make(r->pool, 2);
	apr_table_set(params, "resource", "acct:bob@example.com");
	apr_table_set(params, "rel", "http://openid.net/specs/connect/1.0/issuer");

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_get(r, url, params, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "GET with params succeeds");
	ck_assert_ptr_nonnull(cap->path);
	ck_assert_msg(_oidc_strstr(cap->path, "resource=acct%3Abob%40example.com") != NULL,
		      "first query parameter url-encoded");
	ck_assert_msg(_oidc_strstr(cap->path, "rel=") != NULL, "second query parameter present");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_retry_on_connect_refused) {
	request_rec *r = oidc_test_request_get();

	/* free port with nothing listening -> connect() returns ECONNREFUSED */
	int port = oidc_test_http_free_port(r->pool);
	ck_assert_msg(port > 0, "free port acquired");

	const char *url = apr_psprintf(r->pool, "http://127.0.0.1:%d", port);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = {.request_timeout = 2, .connect_timeout = 2, .retries = 2, .retry_interval = 5};
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();

	apr_time_t before = apr_time_now();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);
	apr_time_t after = apr_time_now();

	ck_assert_msg(ok == FALSE, "connect-refused after retries returns FALSE");
	/* with retries=2, retry_interval=5ms, we expect at least two retry_interval sleeps */
	apr_time_t elapsed_ms = (after - before) / 1000;
	ck_assert_msg(elapsed_ms >= 5, "at least one retry back-off elapsed (got %ldms)", (long)elapsed_ms);
}
END_TEST

/* a retry starts with an empty response: what came in before the first attempt broke off is not part of it */
START_TEST(test_e2e_retry_after_partial_response) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t responses[2] = {
	    {.status_code = 200, .content_type = "application/json", .body = "{\"access_token\":\"A", .missing = 6},
	    {.status_code = 200, .content_type = "application/json", .body = "{\"access_token\":\"AT-1\"}"},
	};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, responses, 2);
	ck_assert_ptr_nonnull(srv);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);

	apr_byte_t ok = oidc_http_get(r, oidc_test_http_server_url(srv, r->pool), NULL, &opts, &response);
	ck_assert_int_eq(ok, TRUE);
	ck_assert_int_eq(status, 200);
	ck_assert_str_eq(response, responses[1].body);
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_e2e_scripted_sequence) {
	request_rec *r = oidc_test_request_get();

	/* two responses served in order from a single server (a 401 then a 200,
	 * like an error-then-retry exchange) — exercises the multi-response mock
	 * server and the per-request capture */
	oidc_test_http_response_t responses[2] = {
	    {.status_code = 401, .content_type = "application/json", .body = "{\"error\":\"invalid_token\"}"},
	    {.status_code = 200, .content_type = "application/json", .body = "{\"ok\":true}"},
	};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, responses, 2);
	ck_assert_ptr_nonnull(srv);
	const char *url = oidc_test_http_server_url(srv, r->pool);
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();

	/* first call hits responses[0] => 401 */
	char *body1 = NULL;
	long status1 = 0;
	oidc_http_options_t opts = e2e_options(&to, &pr, &status1);
	oidc_http_get(r, url, NULL, &opts, &body1);
	ck_assert_int_eq(status1, 401);

	/* second call hits responses[1] => 200 with its own body */
	char *body2 = NULL;
	long status2 = 0;
	opts.response_code = &status2;
	apr_byte_t ok2 = oidc_http_get(r, url, NULL, &opts, &body2);
	ck_assert_int_eq(ok2, TRUE);
	ck_assert_int_eq(status2, 200);
	ck_assert_str_eq(body2, "{\"ok\":true}");

	/* both requests were handled and captured in order */
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	const oidc_test_http_captured_t *c0 = oidc_test_http_server_captured(srv, 0);
	const oidc_test_http_captured_t *c1 = oidc_test_http_server_captured(srv, 1);
	ck_assert_ptr_nonnull(c0);
	ck_assert_ptr_nonnull(c1);
	ck_assert_str_eq(c0->method, "GET");
	ck_assert_str_eq(c1->method, "GET");
	/* a third index was never requested */
	ck_assert_ptr_null(oidc_test_http_server_captured(srv, 2));

	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * the CURLOPT_SSL_OPTIONS environment variable applies every recognized token
 * to the curl handle; client cert/key/passphrase parameters are set on the
 * handle as well (all ignored for a plain http:// target, so the request
 * still succeeds)
 */
START_TEST(test_e2e_ssl_options_and_client_cert) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	apr_table_set(r->subprocess_env, "CURLOPT_SSL_OPTIONS",
		      "CURLSSLOPT_ALLOW_BEAST CURLSSLOPT_NO_REVOKE CURLSSLOPT_NO_PARTIALCHAIN "
		      "CURLSSLOPT_REVOKE_BEST_EFFORT CURLSSLOPT_NATIVE_CA "
		      "CURL_SSLVERSION_TLSv1_0 CURL_SSLVERSION_TLSv1_1 CURL_SSLVERSION_TLSv1_2 "
		      "CURL_SSLVERSION_TLSv1_3 CURL_SSLVERSION_MAX_TLSv1_0 CURL_SSLVERSION_MAX_TLSv1_1 "
		      "CURL_SSLVERSION_MAX_TLSv1_2 CURL_SSLVERSION_MAX_TLSv1_3");

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	opts.ssl_cert = "certificate.pem";
	opts.ssl_key = "private.pem";
	opts.ssl_key_pwd = "secret";
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	(void)oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "GET with SSL options and client cert parameters succeeds over http");
	ck_assert_int_eq(status, 200);

	apr_table_unset(r->subprocess_env, "CURLOPT_SSL_OPTIONS");
	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * a configured CA bundle and local interface are applied to the curl handle
 */
START_TEST(test_e2e_ca_bundle_and_interface) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	cfg->ca_bundle_path = apr_pstrdup(r->pool, "certificate.pem");
	apr_table_set(r->subprocess_env, OIDC_CURL_INTERFACE_ENV_VAR, "127.0.0.1");

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	(void)oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "GET with CA bundle and local interface succeeds");

	apr_table_unset(r->subprocess_env, OIDC_CURL_INTERFACE_ENV_VAR);
	cfg->ca_bundle_path = NULL;
	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * an outgoing proxy with credentials and an auth type is applied to the curl
 * handle; the mock server plays the role of the proxy and serves the request
 */
START_TEST(test_e2e_outgoing_proxy_auth) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	const char *proxy_url = oidc_test_http_server_url(srv, r->pool);
	oidc_http_outgoing_proxy_t pr = {
	    .host_port = proxy_url + _oidc_strlen("http://"),
	    .username_password = "user:secret",
	    .auth_type = CURLAUTH_BASIC,
	};

	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_get(r, "http://target.example.org/api", NULL, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "GET via outgoing proxy succeeds");
	ck_assert_ptr_nonnull(cap);
	/* the proxied request carries the absolute URI of the target */
	ck_assert_ptr_nonnull(_oidc_strstr(cap->path, "target.example.org"));

	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * an incoming traceparent header is propagated on the backend call when configured
 */
START_TEST(test_e2e_traceparent_propagated) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	cfg->trace_parent = OIDC_TRACE_PARENT_PROPAGATE;
	apr_table_set(r->headers_in, "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
	apr_table_set(r->headers_in, "tracestate", "vendor1=opaque1,vendor2=opaque2");

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "GET with traceparent succeeds");
	ck_assert_ptr_nonnull(cap);
	const char *tp = apr_table_get(cap->headers, "traceparent");
	ck_assert_ptr_nonnull(tp);
	ck_assert_msg(_oidc_strstr(tp, "4bf92f3577b34da6a3ce929d0e0e4736") != NULL, "traceparent propagated");
	/* W3C Trace Context: the tracestate travels along with the traceparent */
	const char *ts = apr_table_get(cap->headers, "tracestate");
	ck_assert_ptr_nonnull(ts);
	ck_assert_str_eq(ts, "vendor1=opaque1,vendor2=opaque2");

	cfg->trace_parent = OIDC_TRACE_PARENT_OFF;
	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * a pass_cookies entry that is not present in the incoming request is skipped
 */
START_TEST(test_e2e_pass_cookies_missing_entry) {
	request_rec *r = oidc_test_request_get();
	oidc_test_http_response_t resp = {.status_code = 200, .body = ""};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	apr_table_set(r->headers_in, "Cookie", "present=yes");
	apr_array_header_t *pass = apr_array_make(r->pool, 2, sizeof(const char *));
	APR_ARRAY_PUSH(pass, const char *) = "absent";
	APR_ARRAY_PUSH(pass, const char *) = "present";

	const char *url = oidc_test_http_server_url(srv, r->pool);
	char *response = NULL;
	long status = 0;
	oidc_http_timeout_t to = e2e_timeout();
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	opts.pass_cookies = pass;
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(ok == TRUE, "GET with partially matching pass_cookies succeeds");
	const char *cookie = apr_table_get(cap->headers, "Cookie");
	ck_assert_ptr_nonnull(cookie);
	ck_assert_msg(_oidc_strstr(cookie, "present=yes") != NULL, "present cookie forwarded");
	ck_assert_msg(_oidc_strstr(cookie, "absent") == NULL, "absent cookie skipped");

	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * a request/transfer timeout is not retried: connect to a listening socket
 * that never accepts/responds and verify a single attempt was made
 */
START_TEST(test_e2e_timeout_no_retry) {
	request_rec *r = oidc_test_request_get();

	/* a socket that listens but never accepts: connect succeeds, no response ever comes */
	apr_socket_t *sock = NULL;
	apr_sockaddr_t *sa = NULL;
	ck_assert_int_eq(apr_sockaddr_info_get(&sa, "127.0.0.1", APR_INET, 0, 0, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_create(&sock, sa->family, SOCK_STREAM, APR_PROTO_TCP, r->pool), APR_SUCCESS);
	apr_socket_opt_set(sock, APR_SO_REUSEADDR, 1);
	ck_assert_int_eq(apr_socket_bind(sock, sa), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_listen(sock, 1), APR_SUCCESS);
	apr_sockaddr_t *bound = NULL;
	ck_assert_int_eq(apr_socket_addr_get(&bound, APR_LOCAL, sock), APR_SUCCESS);

	const char *url = apr_psprintf(r->pool, "http://127.0.0.1:%d/", (int)bound->port);
	char *response = NULL;
	long status = 0;
	/* generous retry settings that must NOT be exercised for a timeout */
	oidc_http_timeout_t to = {.request_timeout = 1, .connect_timeout = 1, .retries = 3, .retry_interval = 1500};
	oidc_http_outgoing_proxy_t pr = e2e_no_proxy();

	apr_time_t before = apr_time_now();
	oidc_http_options_t opts = e2e_options(&to, &pr, &status);
	apr_byte_t ok = oidc_http_get(r, url, NULL, &opts, &response);
	apr_time_t after = apr_time_now();

	ck_assert_msg(ok == FALSE, "timed-out request returns FALSE");
	/* one 1s attempt, no retries: with retries we would see >= 2.5s (attempt + interval) */
	apr_time_t elapsed_ms = (after - before) / 1000;
	ck_assert_msg(elapsed_ms < 2500, "timeout was not retried (got %ldms)", (long)elapsed_ms);

	apr_socket_close(sock);
}
END_TEST

void oidc_test_http_e2e(Suite *s) {
	/* the default timeout of a test case is too tight for the retry test's back-off and connect timeouts */
	TCase *c = oidc_test_tcase(s, "e2e_curl", 30);
	tcase_add_test(c, test_e2e_get_null_url);
	tcase_add_test(c, test_e2e_get_happy_path);
	tcase_add_test(c, test_e2e_header_value_with_line_break);
	tcase_add_test(c, test_e2e_request_log_has_no_token);
	tcase_add_test(c, test_e2e_post_form);
	tcase_add_test(c, test_e2e_post_json);
	tcase_add_test(c, test_e2e_bearer_authorization);
	tcase_add_test(c, test_e2e_dpop_authorization);
	tcase_add_test(c, test_e2e_response_hdrs_and_status);
	tcase_add_test(c, test_e2e_basic_auth);
	tcase_add_test(c, test_e2e_pass_cookies);
	tcase_add_test(c, test_e2e_get_with_query_params);
	tcase_add_test(c, test_e2e_retry_on_connect_refused);
	tcase_add_test(c, test_e2e_retry_after_partial_response);
	tcase_add_test(c, test_e2e_scripted_sequence);
	tcase_add_test(c, test_e2e_ssl_options_and_client_cert);
	tcase_add_test(c, test_e2e_ca_bundle_and_interface);
	tcase_add_test(c, test_e2e_outgoing_proxy_auth);
	tcase_add_test(c, test_e2e_traceparent_propagated);
	tcase_add_test(c, test_e2e_pass_cookies_missing_entry);
	tcase_add_test(c, test_e2e_timeout_no_retry);
}
