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

START_TEST(test_proxy_options_and_s2auth) {
	const char *const *opts = oidc_http_proxy_auth_options();
	ck_assert_ptr_nonnull(opts);
	int found_basic = 0, found_digest = 0, found_ntlm = 0, found_any = 0;
	for (int i = 0; opts[i] != NULL; i++) {
		if (_oidc_strcmp(opts[i], OIDC_HTTP_PROXY_AUTH_BASIC) == 0)
			found_basic = 1;
		if (_oidc_strcmp(opts[i], OIDC_HTTP_PROXY_AUTH_DIGEST) == 0)
			found_digest = 1;
		if (_oidc_strcmp(opts[i], OIDC_HTTP_PROXY_AUTH_NTLM) == 0)
			found_ntlm = 1;
		if (_oidc_strcmp(opts[i], OIDC_HTTP_PROXY_AUTH_ANY) == 0)
			found_any = 1;
	}
	ck_assert_msg(found_basic && found_digest && found_ntlm && found_any, "proxy options include expected values");

	unsigned long v;
	v = oidc_http_proxy_s2auth(OIDC_HTTP_PROXY_AUTH_BASIC);
	ck_assert_msg(v == CURLAUTH_BASIC, "basic maps to CURLAUTH_BASIC");
	v = oidc_http_proxy_s2auth(OIDC_HTTP_PROXY_AUTH_DIGEST);
	ck_assert_msg(v == CURLAUTH_DIGEST, "digest maps to CURLAUTH_DIGEST");
	v = oidc_http_proxy_s2auth(OIDC_HTTP_PROXY_AUTH_NTLM);
	ck_assert_msg(v == CURLAUTH_NTLM, "ntlm maps to CURLAUTH_NTLM");
	v = oidc_http_proxy_s2auth("no-such");
	ck_assert_msg(v == CURLAUTH_NONE, "unknown maps to CURLAUTH_NONE");
}
END_TEST

START_TEST(test_proxy_s2auth_negotiate) {
#ifdef CURLAUTH_NEGOTIATE
	ck_assert_msg(oidc_http_proxy_s2auth(OIDC_HTTP_PROXY_AUTH_NEGOTIATE) == CURLAUTH_NEGOTIATE,
		      "negotiate maps to CURLAUTH_NEGOTIATE");
#endif
}
END_TEST

START_TEST(test_init_and_cleanup_noop) {
	oidc_http_init();
	oidc_http_cleanup();
	ck_assert_msg(1 == 1, "init/cleanup execute without crash");
}
END_TEST

START_TEST(test_http_options) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_http_options_t short_opts = oidc_http_options_short(r, cfg, TRUE);
	oidc_http_options_t long_opts = oidc_http_options_long(r, cfg, FALSE);

	ck_assert_ptr_eq(short_opts.timeout, oidc_cfg_http_timeout_short_get(cfg));
	ck_assert_ptr_eq(long_opts.timeout, oidc_cfg_http_timeout_long_get(cfg));
	ck_assert_int_eq(short_opts.ssl_validate_server, TRUE);
	ck_assert_int_eq(long_opts.ssl_validate_server, FALSE);
	ck_assert_ptr_eq(short_opts.proxy, oidc_cfg_outgoing_proxy_get(cfg));
	ck_assert_ptr_eq(long_opts.pass_cookies, oidc_cfg_dir_pass_cookies_get(r));
	ck_assert_ptr_null(short_opts.ssl_cert);
	ck_assert_ptr_null(long_opts.access_token);
	ck_assert_ptr_null(short_opts.response_code);
	ck_assert_ptr_null(long_opts.response_hdrs);
}
END_TEST

/*
 * the key under which to cache what a URL returned says how its server was validated, so that who shares a cache
 * uses only what comes from a server that it would have accepted itself
 */
START_TEST(test_http_cache_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *url = "https://idp.example.com/jwks";
	char *old_path = cfg->ca_bundle_path;

	cfg->ca_bundle_path = NULL;
	ck_assert_str_eq(oidc_http_cache_key(r->pool, cfg, url, TRUE), "https://idp.example.com/jwks#validated");
	ck_assert_str_eq(oidc_http_cache_key(r->pool, cfg, url, FALSE), "https://idp.example.com/jwks#unvalidated");

	/* against the CA certificates of OIDCCABundlePath, which a server that is not validated is not held to */
	cfg->ca_bundle_path = apr_pstrdup(r->pool, "/etc/ssl/ca.pem");
	ck_assert_str_eq(oidc_http_cache_key(r->pool, cfg, url, TRUE),
			 "https://idp.example.com/jwks#validated:/etc/ssl/ca.pem");
	ck_assert_str_eq(oidc_http_cache_key(r->pool, cfg, url, FALSE), "https://idp.example.com/jwks#unvalidated");

	cfg->ca_bundle_path = old_path;
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/* a client that goes away in the middle of its request body, or before the response is sent */
START_TEST(test_http_fault_client_gone) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *params = apr_table_make(r->pool, 4);

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, "a=b&c=d");
	r->remaining = (apr_off_t)_oidc_strlen(r->args);
	oidc_test_fault_arm("ap_get_client_block", 0, 1);
	ck_assert_int_eq(oidc_http_read_post_params(r, params, FALSE, NULL), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("ap_get_client_block"), 1);
	ck_assert_int_eq(apr_table_elts(params)->nelts, 0);

	/* the same in the middle of a body that is sent in chunks: what was read of it is not used */
	apr_table_set(r->headers_in, "Transfer-Encoding", "chunked");
	char *pad = apr_palloc(r->pool, 9001);
	memset(pad, 'x', 9000);
	pad[9000] = '\0';
	r->args = apr_pstrcat(r->pool, "a=b&c=", pad, NULL);
	oidc_test_fault_arm("ap_get_client_block", 2, 1);
	ck_assert_int_eq(oidc_http_read_post_params(r, params, FALSE, NULL), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("ap_get_client_block"), 1);
	ck_assert_int_eq(apr_table_elts(params)->nelts, 0);
	apr_table_unset(r->headers_in, "Transfer-Encoding");

	oidc_test_fault_arm("ap_pass_brigade", 0, 1);
	ck_assert_int_eq(oidc_http_send(r, "data", 4, "text/plain", OK), HTTP_INTERNAL_SERVER_ERROR);
	ck_assert_uint_eq(oidc_test_fault_fired("ap_pass_brigade"), 1);
	ck_assert_int_eq(oidc_http_send(r, "data", 4, "text/plain", OK), OK);
}
END_TEST
#endif

int main(void) {
	Suite *s = suite_create("http");

	TCase *c = oidc_test_tcase(s, "http", 0);
	tcase_add_test(c, test_http_options);
	tcase_add_test(c, test_http_cache_key);
	tcase_add_test(c, test_proxy_options_and_s2auth);
	tcase_add_test(c, test_proxy_s2auth_negotiate);
	tcase_add_test(c, test_init_and_cleanup_noop);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(c, test_http_fault_client_gone);
#endif

	oidc_test_http_cookie(s);
	oidc_test_http_hdr(s);
	oidc_test_http_log(s);
	oidc_test_http_url(s);
	oidc_test_http_curl(s);
	oidc_test_http_e2e(s);

	return oidc_test_suite_run(s);
}
