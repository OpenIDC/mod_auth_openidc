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

#include "cfg/cfg_int.h"
#include "cfg/dir.h"
#include "check_util.h"
#include "http/http.h"
#include "http/internal.h"
#include "http_server.h"
#include "util.h"
#ifdef OIDC_TEST_FAULTS
#include "fault.h"
#endif
#include <curl/curl.h>
#include <jansson.h> /* this test builds JSON fixtures with the backend API directly (no longer pulled in via jose/jose.h) */

START_TEST(test_http_accept) {
	request_rec *r = oidc_test_request_get();

	// ie 9/10/11
	apr_table_set(r->headers_in, "Accept", "text/html, application/xhtml+xml, */*");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "text/html") == TRUE, "Accept: text/html (ie 9/10/11)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "application/json") == FALSE,
		      "Accept: application/json (ie 9/10/11)");

	// firefox
	apr_table_set(r->headers_in, "Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "text/html") == TRUE, "Accept: text/html (firefox)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "application/json") == FALSE,
		      "Accept: application/json (firefox)");

	// chrome/safari
	apr_table_set(r->headers_in, "Accept",
		      "application/xml,application/xhtml+xml,text/html;q=0.9, text/plain;q=0.8,image/png,*/*;q=0.5");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "text/html") == TRUE, "Accept: text/html (chrome/safari)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "application/json") == FALSE,
		      "Accept: application/json (chrome/safari)");

	// safari 5
	apr_table_set(r->headers_in, "Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "text/html") == TRUE, "Accept: text/html (safari 5)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "application/json") == FALSE,
		      "Accept: application/json (safari 5)");

	// ie 8
	apr_table_set(r->headers_in, "Accept",
		      "image/jpeg, application/x-ms-application, image/gif, application/xaml+xml, image/pjpeg, "
		      "application/x-ms-xbap, application/x-shockwave-flash, application/msword, */*");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "text/html") == FALSE, "Accept: text/html (ie 8)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "*/*") == TRUE, "Accept: */* (ie 8)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "application/json") == FALSE,
		      "Accept: application/json (ie 8)");

	// edge
	apr_table_set(r->headers_in, "Accept", "text/html, application/xhtml+xml, image/jxr, */*");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "text/html") == TRUE, "Accept: text/html (edge)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "application/json") == FALSE,
		      "Accept: application/json (edge)");

	// opera
	apr_table_set(r->headers_in, "Accept",
		      "text/html, application/xml;q=0.9, application/xhtml+xml, image/png, image/webp, image/jpeg, "
		      "image/gif, image/x-xbitmap, */*;q=0.1");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "text/html") == TRUE, "Accept: text/html (opera)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "application/json") == FALSE,
		      "Accept: application/json (opera)");

	// xmlhttprequest
	apr_table_set(r->headers_in, "Accept", "application/json");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "text/html") == FALSE, "Accept: text/html (opera)");
	ck_assert_msg(oidc_http_hdr_in_accept_contains(r, "application/json") == TRUE,
		      "Accept: application/json (opera)");
}
END_TEST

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

START_TEST(test_log_redact_body) {
	request_rec *r = oidc_test_request_get();

	// NULL body passes through as NULL
	ck_assert_ptr_null(oidc_http_log_redact_body(r, NULL));

	// a body without sensitive parameters is left untouched
	const char *plain = "grant_type=client_credentials&scope=openid";
	ck_assert_str_eq(oidc_http_log_redact_body(r, plain), plain);

	// each well-known sensitive parameter value is masked; the "code=" needle must not
	// match inside "authorization_code" or "code_verifier"
	ck_assert_str_eq(oidc_http_log_redact_body(r,
						   "grant_type=authorization_code&code=abc123&client_secret=verysecret&"
						   "code_verifier=xyz789&redirect_uri=https%3A%2F%2Fexample.org"),
			 "grant_type=authorization_code&code=***&client_secret=***&"
			 "code_verifier=***&redirect_uri=https%3A%2F%2Fexample.org");

	// a sensitive value at the end of the body (no trailing separator) is masked too
	ck_assert_str_eq(oidc_http_log_redact_body(r, "refresh_token=rt-1&access_token=at-1"),
			 "refresh_token=***&access_token=***");

	// client_assertion values (private_key_jwt) are masked
	ck_assert_str_eq(oidc_http_log_redact_body(r, "client_assertion=eyJhbGciOi.abc.def&scope=openid"),
			 "client_assertion=***&scope=openid");

	// a parameter that occurs more than once is masked at every occurrence, not just the first
	ck_assert_str_eq(oidc_http_log_redact_body(r, "code=first&scope=openid&code=second&code=third"),
			 "code=***&scope=openid&code=***&code=***");

	// the needle only matches at a parameter boundary: a parameter whose name merely ends in a
	// sensitive one keeps its value
	ck_assert_str_eq(oidc_http_log_redact_body(r, "xcode=keepme&code=hideme"), "xcode=keepme&code=***");
	/* an empty value is still masked, a leading/trailing "&" and a value-less name are kept as they are */
	ck_assert_str_eq(oidc_http_log_redact_body(r, "code=&scope=openid"), "code=***&scope=openid");
	ck_assert_str_eq(oidc_http_log_redact_body(r, "&code=x&"), "&code=***&");
	ck_assert_str_eq(oidc_http_log_redact_body(r, "code&scope=openid&code=y"), "code&scope=openid&code=***");
	ck_assert_str_eq(oidc_http_log_redact_body(r, "code=a=b&x=code=c"), "code=***&x=code=c");

	// ... including as the very first parameter of the body
	ck_assert_str_eq(oidc_http_log_redact_body(r, "my_access_token=keepme&scope=openid"),
			 "my_access_token=keepme&scope=openid");
}
END_TEST

/* the value of a header that carries a credential or a token is masked in the debug log, where the helpers that
 * read and set headers used to write it in full: the session cookie, the Authorization header and the tokens
 * that are passed to the application */
START_TEST(test_hdr_value_for_log) {
	request_rec *r = oidc_test_request_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCDebugMaskSecrets);
	const char *secret = "0123456789abcdef0123456789abcdef";
	const char *log = NULL;

	/* credentials and tokens: a 4-character prefix and the length is all that is left */
	static const char *const masked[] = {"Cookie",
					     "cookie",
					     "Set-Cookie",
					     "Authorization",
					     "DPoP",
					     "OIDC_access_token",
					     "OIDC_refresh_token",
					     "OIDC_id_token",
					     "OIDC_id_token_payload",
					     "OIDC_userinfo_jwt",
					     "OIDC_userinfo_json",
					     "OIDC_signed_jwt",
					     "oidc-access-token",
					     "X-Remote-User",
					     "X-Custom-Userinfo"};
	for (size_t i = 0; i < sizeof(masked) / sizeof(masked[0]); i++) {
		log = oidc_http_hdr_value_for_log(r, masked[i], secret);
		ck_assert_msg(_oidc_strstr(log, "456789") == NULL, "%s is logged as: %s", masked[i], log);
		ck_assert_msg(_oidc_strstr(log, "0123...(32 chars)") != NULL, "%s is logged as: %s", masked[i], log);
	}

	/* headers that carry neither, and claims, are logged as they are */
	static const char *const plain[] = {"Content-Type",
					    "content-type",
					    "Host",
					    "User-Agent",
					    "X-Forwarded-Proto",
					    "Cache-Control",
					    "X-Requested-With",
					    "OIDC_access_token_expires",
					    "OIDC_access_token_type",
					    "OIDC_scope",
					    "OIDC_CLAIM_email",
					    "oidc-claim-groups"};
	for (size_t i = 0; i < sizeof(plain) / sizeof(plain[0]); i++)
		ck_assert_ptr_eq(oidc_http_hdr_value_for_log(r, plain[i], secret), secret);

	/* a redirect keeps its URL; only the parameters that carry a token or a code are masked */
	ck_assert_str_eq(oidc_http_hdr_value_for_log(r, "Location", "https://op.example.com/logout"),
			 "https://op.example.com/logout");
	ck_assert_str_eq(oidc_http_hdr_value_for_log(r, "Location",
						     "https://op.example.com/logout?id_token_hint=eyJhbGciOi.eyJz.c2ln&"
						     "post_logout_redirect_uri=https%3A%2F%2Frp.example.com%2F"),
			 "https://op.example.com/logout?id_token_hint=***&"
			 "post_logout_redirect_uri=https%3A%2F%2Frp.example.com%2F");
	ck_assert_str_eq(oidc_http_hdr_value_for_log(
			     r, "Location", "https://op.example.com/authorize?response_type=code&state=abc&nonce=def"),
			 "https://op.example.com/authorize?response_type=code&state=abc&nonce=def");

	ck_assert_ptr_null(oidc_http_hdr_value_for_log(r, "Cookie", NULL));

	/* the access token and the session identifier in a request to the redirect URI are masked as well */
	ck_assert_str_eq(oidc_http_log_redact_body(r, "remove_at_cache=some-access-token"), "remove_at_cache=***");
	ck_assert_str_eq(oidc_http_log_redact_body(r, "revoke_session=some-session-id&x=y"), "revoke_session=***&x=y");

	/* OIDCDebugMaskSecrets Off: everything is logged as it is */
	ck_assert_ptr_null(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "Off"));
	ck_assert_ptr_eq(oidc_http_hdr_value_for_log(r, "Cookie", secret), secret);
	ck_assert_ptr_eq(oidc_http_hdr_value_for_log(r, "OIDC_access_token", secret), secret);
	ck_assert_ptr_null(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "On"));
}
END_TEST

START_TEST(test_log_redact_json) {
	request_rec *r = oidc_test_request_get();

	// NULL body passes through as NULL
	ck_assert_ptr_null(oidc_http_log_redact_json(r, NULL));

	// a response without credentials is left untouched
	const char *plain = "{\"active\":true,\"sub\":\"joe\",\"scope\":\"openid\"}";
	ck_assert_str_eq(oidc_http_log_redact_json(r, plain), plain);

	// a token endpoint response: every credential masked, everything else kept verbatim
	ck_assert_str_eq(
	    oidc_http_log_redact_json(r, "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
					 "\"refresh_token\":\"RT-1\",\"id_token\":\"eyJ.a.b\"}"),
	    "{\"access_token\":\"***\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
	    "\"refresh_token\":\"***\",\"id_token\":\"***\"}");

	// a dynamic client registration response
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"client_id\":\"c1\",\"client_secret\":\"s3cr3t\","
						      "\"registration_access_token\":\"RAT-1\"}"),
			 "{\"client_id\":\"c1\",\"client_secret\":\"***\","
			 "\"registration_access_token\":\"***\"}");

	// whitespace between the member name, the colon and the value is tolerated
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{ \"access_token\" : \"AT-1\" }"),
			 "{ \"access_token\" : \"***\" }");

	// a non-string value is left alone rather than guessed at
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"access_token\":null}"), "{\"access_token\":null}");

	// a member whose name merely ends in a sensitive one keeps its value
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"my_access_token\":\"keepme\"}"),
			 "{\"my_access_token\":\"keepme\"}");

	// a body that is not JSON at all must pass through unchanged
	const char *html = "<html><body>Internal Server Error</body></html>";
	ck_assert_str_eq(oidc_http_log_redact_json(r, html), html);

	// a truncated body whose value never closes is masked to the end, so that the partial
	// token it starts with does not reach the log
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"access_token\":\"AT-trunc"), "{\"access_token\":\"***");
	/* repeated members and an empty value */
	ck_assert_str_eq(
	    oidc_http_log_redact_json(r, "{\"access_token\":\"\",\"access_token\":\"x\",\"id_token\":\"y\"}"),
	    "{\"access_token\":\"***\",\"access_token\":\"***\",\"id_token\":\"***\"}");

	// more than one occurrence is masked, not just the first
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"a\":{\"access_token\":\"1\"},"
						      "\"b\":{\"access_token\":\"2\"}}"),
			 "{\"a\":{\"access_token\":\"***\"},\"b\":{\"access_token\":\"***\"}}");
}
END_TEST

START_TEST(test_hdr_getters_and_forwarded) {
	request_rec *r = oidc_test_request_get();
	apr_table_set(r->headers_in, "User-Agent", "MyAgent/1.0");
	apr_table_set(r->headers_in, "Content-Type", "text/plain");
	apr_table_set(r->headers_in, "Content-Length", "123");
	apr_table_set(r->headers_in, "X-Forwarded-For", "192.0.2.1, 10.0.0.1");
	apr_table_set(r->headers_in, "X-Forwarded-Host", "host1, host2");
	apr_table_set(r->headers_in, "Forwarded", "for=192.0.2.60; proto=http; by=203.0.113.43");

	ck_assert_ptr_nonnull(oidc_http_hdr_in_user_agent_get(r));
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_user_agent_get(r), "MyAgent/1.0") == 0, "user-agent matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_content_type_get(r), "text/plain") == 0, "content-type matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_content_length_get(r), "123") == 0, "content-length matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_x_forwarded_for_get(r), "192.0.2.1") == 0,
		      "left-most X-Forwarded-For returned");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_x_forwarded_host_get(r), "host1") == 0,
		      "left-most X-Forwarded-Host returned");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_forwarded_get(r, "proto"), "http") == 0, "forwarded proto parsed");
}
END_TEST

START_TEST(test_hdr_normalize_query_form) {
	request_rec *r = oidc_test_request_get();
	const char *name = "X(Invalid):Header/Name\t";
	char *norm = oidc_http_hdr_normalize_name(r, name);
	ck_assert_ptr_nonnull(norm);
	// ensure separators replaced by '-'
	ck_assert_msg(_oidc_strstr(norm, "-") != NULL, "normalized contains '-' character");

	apr_table_t *params = apr_table_make(r->pool, 3);
	apr_table_set(params, "a", "1");
	apr_table_set(params, "b c", "d/e");
	char *qurl = oidc_http_url_query_encoded(r, "https://example.com/path", params);
	ck_assert_ptr_nonnull(qurl);
	// should contain 'a=1' and encoded b+c
	ck_assert_msg(_oidc_strstr(qurl, "a=1") != NULL, "query contains a=1");
	ck_assert_msg(_oidc_strstr(qurl, "b+c=") != NULL || _oidc_strstr(qurl, "b%20c=") != NULL,
		      "query contains encoded b c key");

	char *form = oidc_http_url_form_encoded(r, params);
	ck_assert_ptr_nonnull(form);
	ck_assert_msg(_oidc_strstr(form, "a=1") != NULL, "form contains a=1");
}
END_TEST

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

START_TEST(test_proxy_options_and_s2auth) {
	const char **opts = oidc_http_proxy_auth_options();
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

START_TEST(test_hdr_setters_and_cookie_set) {
	request_rec *r = oidc_test_request_get();
	oidc_http_hdr_in_set(r, "X-Test-Header", "test-val");
	ck_assert_msg(_oidc_strcmp(apr_table_get(r->headers_in, "X-Test-Header"), "test-val") == 0,
		      "header in set/get works");

	oidc_http_hdr_in_cookie_set(r, "a=b;c=d");
	ck_assert_ptr_nonnull(oidc_http_hdr_in_cookie_get(r));
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_cookie_get(r), "a=b;c=d") == 0, "cookie header set/get works");
}
END_TEST

START_TEST(test_hdr_out_location_and_traceparent) {
	request_rec *r = oidc_test_request_get();
	oidc_http_hdr_out_location_set(r, "https://example.com/redirect");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_out_location_get(r), "https://example.com/redirect") == 0,
		      "location out set/get works");

	apr_table_set(r->headers_in, "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_traceparent_get(r),
				   "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") == 0,
		      "traceparent get works");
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
 * CR/LF in an outgoing header value must be replaced with spaces (response splitting defense)
 */
START_TEST(test_hdr_out_crlf_sanitized) {
	request_rec *r = oidc_test_request_get();
	oidc_http_hdr_out_location_set(r, "https://example.com/\r\nSet-Cookie: evil=1");
	const char *loc = oidc_http_hdr_out_location_get(r);
	ck_assert_ptr_nonnull(loc);
	ck_assert_ptr_null(_oidc_strstr(loc, "\r"));
	ck_assert_ptr_null(_oidc_strstr(loc, "\n"));
	ck_assert_ptr_nonnull(_oidc_strstr(loc, " Set-Cookie: evil=1"));
}
END_TEST

/*
 * a Forwarded element terminated by a space (not a semicolon) is still parsed correctly
 */
START_TEST(test_forwarded_space_terminated) {
	request_rec *r = oidc_test_request_get();
	apr_table_set(r->headers_in, "Forwarded", "host=example.org proto=https");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_forwarded_get(r, "host"), "example.org") == 0,
		      "space-terminated forwarded element parsed");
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

START_TEST(test_proxy_s2auth_negotiate) {
#ifdef CURLAUTH_NEGOTIATE
	ck_assert_msg(oidc_http_proxy_s2auth(OIDC_HTTP_PROXY_AUTH_NEGOTIATE) == CURLAUTH_NEGOTIATE,
		      "negotiate maps to CURLAUTH_NEGOTIATE");
#endif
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

START_TEST(test_other_header_getters) {
	request_rec *r = oidc_test_request_get();
	apr_table_set(r->headers_in, "X-Requested-With", "XMLHttpRequest");
	apr_table_set(r->headers_in, "Sec-Fetch-Mode", "navigate");
	apr_table_set(r->headers_in, "Sec-Fetch-Dest", "document");
	apr_table_set(r->headers_in, "Authorization", "Bearer tok123");
	apr_table_set(r->headers_in, "X-Forwarded-Proto", "https, http");
	apr_table_set(r->headers_in, "X-Forwarded-Port", "443, 80");
	apr_table_set(r->headers_in, "Host", "host.example.com");

	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_x_requested_with_get(r), "XMLHttpRequest") == 0,
		      "X-Requested-With matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_sec_fetch_mode_get(r), "navigate") == 0, "Sec-Fetch-Mode matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_sec_fetch_dest_get(r), "document") == 0, "Sec-Fetch-Dest matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_authorization_get(r), "Bearer tok123") == 0,
		      "Authorization matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_x_forwarded_proto_get(r), "https") == 0,
		      "X-Forwarded-Proto left-most matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_x_forwarded_port_get(r), "443") == 0,
		      "X-Forwarded-Port left-most matches");
	ck_assert_msg(_oidc_strcmp(oidc_http_hdr_in_host_get(r), "host.example.com") == 0, "Host header matches");
}
END_TEST

START_TEST(test_init_and_cleanup_noop) {
	oidc_http_init();
	oidc_http_cleanup();
	ck_assert_msg(1 == 1, "init/cleanup execute without crash");
}
END_TEST

/*
 * Unit tests for the curl-adjacent static helpers exposed via http_int.h.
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
 * End-to-end tests driving oidc_http_get/post_form/post_json against a
 * loopback HTTP server fixture. These cover the curl handoff that the
 * unit tests above cannot reach: request line assembly, header passing,
 * body encoding, response decoding, response_code/headers capture,
 * and retry-on-connect-refused.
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

	oidc_test_fault_arm("ap_pass_brigade", 0, 1);
	ck_assert_int_eq(oidc_http_send(r, "data", 4, "text/plain", OK), HTTP_INTERNAL_SERVER_ERROR);
	ck_assert_uint_eq(oidc_test_fault_fired("ap_pass_brigade"), 1);
	ck_assert_int_eq(oidc_http_send(r, "data", 4, "text/plain", OK), OK);
}
END_TEST
#endif

int main(void) {
	TCase *accept = tcase_create("accept");
	tcase_add_checked_fixture(accept, oidc_test_setup, oidc_test_teardown);

	tcase_add_test(accept, test_http_accept);
	tcase_add_test(accept, test_http_options);
	tcase_add_test(accept, test_url_encode_decode);
	tcase_add_test(accept, test_log_redact_body);
	tcase_add_test(accept, test_hdr_value_for_log);
	tcase_add_test(accept, test_log_redact_json);
	tcase_add_test(accept, test_hdr_getters_and_forwarded);
	tcase_add_test(accept, test_hdr_normalize_query_form);
	tcase_add_test(accept, test_cookies_and_chunking);
	tcase_add_test(accept, test_proxy_options_and_s2auth);
	tcase_add_test(accept, test_hdr_setters_and_cookie_set);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(accept, test_http_fault_client_gone);
#endif
	tcase_add_test(accept, test_hdr_out_location_and_traceparent);
	tcase_add_test(accept, test_cookie_set_and_chunked_set);
	tcase_add_test(accept, test_cookie_chunked_set_too_many_chunks);
	tcase_add_test(accept, test_cookie_chunked_set_exact_multiple_roundtrip);
	tcase_add_test(accept, test_hdr_out_crlf_sanitized);
	tcase_add_test(accept, test_forwarded_space_terminated);
	tcase_add_test(accept, test_url_form_encoded_empty);
	tcase_add_test(accept, test_url_query_encoded_order_and_scale);
	tcase_add_test(accept, test_proxy_s2auth_negotiate);
	tcase_add_test(accept, test_cookie_path_request_path_null);
	tcase_add_test(accept, test_cookie_path_mismatch_warns);
	tcase_add_test(accept, test_cookie_set_append_env_and_size_warn);
	tcase_add_test(accept, test_cookie_chunked_get_negatives);
	tcase_add_test(accept, test_cookie_chunked_set_clear);
	tcase_add_test(accept, test_cookie_chunked_set_clear_count_out_of_bounds);
	tcase_add_test(accept, test_other_header_getters);
	tcase_add_test(accept, test_init_and_cleanup_noop);

	TCase *curl_helpers = tcase_create("curl_helpers");
	tcase_add_checked_fixture(curl_helpers, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(curl_helpers, test_response_data_accumulates);
	tcase_add_test(curl_helpers, test_response_data_rejects_oversize);
	tcase_add_test(curl_helpers, test_response_data_grows_geometrically);
	tcase_add_test(curl_helpers, test_response_data_accumulates_up_to_max);
	tcase_add_test(curl_helpers, test_response_header_captures_requested_only);
	tcase_add_test(curl_helpers, test_response_header_empty_value);
	tcase_add_test(curl_helpers, test_response_header_name_match);
	tcase_add_test(curl_helpers, test_response_header_no_wanted_headers);
	tcase_add_test(curl_helpers, test_build_header_list_bearer_and_content_type);
	tcase_add_test(curl_helpers, test_build_header_list_dpop_switches_scheme_and_adds_header);
	tcase_add_test(curl_helpers, test_build_header_list_no_inputs);
	tcase_add_test(curl_helpers, test_user_agent_defaults_and_override);
	tcase_add_test(curl_helpers, test_interface_env_var_passthrough);
	tcase_add_test(curl_helpers, test_curl_ssl_options_parse);

	TCase *e2e = tcase_create("e2e_curl");
	tcase_add_checked_fixture(e2e, oidc_test_setup, oidc_test_teardown);
	/* default tcase timeout is too tight for the retry test's back-off + connect timeouts */
	tcase_set_timeout(e2e, 30);
	tcase_add_test(e2e, test_e2e_get_null_url);
	tcase_add_test(e2e, test_e2e_get_happy_path);
	tcase_add_test(e2e, test_e2e_post_form);
	tcase_add_test(e2e, test_e2e_post_json);
	tcase_add_test(e2e, test_e2e_bearer_authorization);
	tcase_add_test(e2e, test_e2e_dpop_authorization);
	tcase_add_test(e2e, test_e2e_response_hdrs_and_status);
	tcase_add_test(e2e, test_e2e_basic_auth);
	tcase_add_test(e2e, test_e2e_pass_cookies);
	tcase_add_test(e2e, test_e2e_get_with_query_params);
	tcase_add_test(e2e, test_e2e_retry_on_connect_refused);
	tcase_add_test(e2e, test_e2e_retry_after_partial_response);
	tcase_add_test(e2e, test_e2e_scripted_sequence);
	tcase_add_test(e2e, test_e2e_ssl_options_and_client_cert);
	tcase_add_test(e2e, test_e2e_ca_bundle_and_interface);
	tcase_add_test(e2e, test_e2e_outgoing_proxy_auth);
	tcase_add_test(e2e, test_e2e_traceparent_propagated);
	tcase_add_test(e2e, test_e2e_pass_cookies_missing_entry);
	tcase_add_test(e2e, test_e2e_timeout_no_retry);

	Suite *s = suite_create("http");
	suite_add_tcase(s, accept);
	suite_add_tcase(s, curl_helpers);
	suite_add_tcase(s, e2e);

	return oidc_test_suite_run(s);
}
