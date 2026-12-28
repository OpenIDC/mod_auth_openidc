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

/* proto/discovery.c: WebFinger discovery */

#include "test_proto.h"

START_TEST(test_proto_discovery_account_no_at_sign) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	char *issuer = NULL;
	/* missing '@' is rejected before any HTTP call */
	ck_assert_int_eq(oidc_proto_discovery_account_based(r, c, "not-an-account", &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

START_TEST(test_proto_discovery_account_unreachable_endpoint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	/* drive the account → webfinger path against a known-closed loopback port:
	 * exercises the "@" split, resource/domain assembly and the HTTP-failure
	 * return path in oidc_proto_webfinger_discovery without a live server. */
	int port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(port, 0);
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *issuer = NULL;
	const char *acct = apr_psprintf(r->pool, "alice@127.0.0.1:%d", port);
	ck_assert_int_eq(oidc_proto_discovery_account_based(r, c, acct, &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

#if OPENSSL_VERSION_NUMBER >= 0x10100000L
#define E2E_WEBFINGER_REL "&rel=http%3A%2F%2Fopenid.net%2Fspecs%2Fconnect%2F1.0%2Fissuer"

/* OpenID Connect Discovery 1.0 section 2: the issuer of an account or a URL is asked of its host, at an https URL */
START_TEST(test_proto_discovery_webfinger) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *cert = apr_psprintf(r->pool, "%s/certificate.pem", oidc_test_srcdir());
	const char *key = apr_psprintf(r->pool, "%s/private.pem", oidc_test_srcdir());
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/jrd+json",
					  .body = "{\"links\":[{\"rel\":\"http://openid.net/specs/connect/1.0/"
						  "issuer\",\"href\":\"https://op.example.com\"}]}"};
	oidc_test_http_server_t *srv = NULL;
	char *issuer = NULL;
	int port = 0;

	/* the server's certificate is self-signed */
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* an account: the resource is "acct:" and the account, the host what follows its "@" */
	srv = oidc_test_http_server_start_tls(r->pool, &resp, 1, cert, key);
	ck_assert_ptr_nonnull(srv);
	port = oidc_test_http_server_port(srv);
	ck_assert_int_eq(
	    oidc_proto_discovery_account_based(r, c, apr_psprintf(r->pool, "alice@127.0.0.1:%d", port), &issuer), TRUE);
	ck_assert_str_eq(issuer, "https://op.example.com");
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	ck_assert_str_eq(oidc_test_http_server_wait(srv)->method, "GET");
	ck_assert_str_eq(oidc_test_http_server_wait(srv)->path,
			 apr_psprintf(r->pool, "/.well-known/webfinger?resource=acct%%3Aalice%%40127.0.0.1%%3A%d%s",
				      port, E2E_WEBFINGER_REL));
	oidc_test_http_server_stop(srv);

	/* a URL: the resource is the URL, the host that of the URL, with its port */
	srv = oidc_test_http_server_start_tls(r->pool, &resp, 1, cert, key);
	ck_assert_ptr_nonnull(srv);
	port = oidc_test_http_server_port(srv);
	issuer = NULL;
	ck_assert_int_eq(
	    oidc_proto_discovery_url_based(r, c, apr_psprintf(r->pool, "https://127.0.0.1:%d/joe", port), &issuer),
	    TRUE);
	ck_assert_str_eq(issuer, "https://op.example.com");
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	ck_assert_str_eq(oidc_test_http_server_wait(srv)->path,
			 apr_psprintf(r->pool,
				      "/.well-known/webfinger?resource=https%%3A%%2F%%2F127.0.0.1%%3A%d%%2Fjoe%s", port,
				      E2E_WEBFINGER_REL));
	oidc_test_http_server_stop(srv);

	/* with validation on, the self-signed certificate is refused and no request is made; without a retry, which
	 * would wait for a server that has given up */
	ck_assert_ptr_null(
	    oidc_cmd_http_timeout_short_set(oidc_test_cmd_get(OIDCHTTPTimeoutShort), NULL, "5", "2", "0:300"));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 1);
	srv = oidc_test_http_server_start_tls(r->pool, &resp, 1, cert, key);
	ck_assert_ptr_nonnull(srv);
	port = oidc_test_http_server_port(srv);
	issuer = NULL;
	ck_assert_int_eq(
	    oidc_proto_discovery_account_based(r, c, apr_psprintf(r->pool, "alice@127.0.0.1:%d", port), &issuer),
	    FALSE);
	ck_assert_ptr_null(issuer);
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 0);
	oidc_test_http_server_stop(srv);
}
END_TEST
#endif

/* internal helper exposed by src/proto/discovery.c for unit-testing the webfinger response parser */
extern apr_byte_t oidc_proto_discovery_webfinger_issuer_get(request_rec *r, const char *response, char **issuer);

START_TEST(test_proto_discovery_webfinger_issuer_get_happy) {
	request_rec *r = oidc_test_request_get();
	const char *resp = "{\"links\":[{\"href\":\"https://idp.example.com\"}]}";
	char *issuer = NULL;
	ck_assert_int_eq(oidc_proto_discovery_webfinger_issuer_get(r, resp, &issuer), TRUE);
	ck_assert_str_eq(issuer, "https://idp.example.com");
}
END_TEST

START_TEST(test_proto_discovery_webfinger_issuer_get_invalid_json) {
	request_rec *r = oidc_test_request_get();
	char *issuer = NULL;
	ck_assert_int_eq(oidc_proto_discovery_webfinger_issuer_get(r, "not json", &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

START_TEST(test_proto_discovery_webfinger_issuer_get_missing_links) {
	request_rec *r = oidc_test_request_get();
	char *issuer = NULL;
	ck_assert_int_eq(oidc_proto_discovery_webfinger_issuer_get(r, "{\"foo\":1}", &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

START_TEST(test_proto_discovery_webfinger_issuer_get_links_not_array) {
	request_rec *r = oidc_test_request_get();
	char *issuer = NULL;
	ck_assert_int_eq(oidc_proto_discovery_webfinger_issuer_get(r, "{\"links\":\"oops\"}", &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

START_TEST(test_proto_discovery_webfinger_issuer_get_first_link_not_object) {
	request_rec *r = oidc_test_request_get();
	char *issuer = NULL;
	ck_assert_int_eq(oidc_proto_discovery_webfinger_issuer_get(r, "{\"links\":[\"oops\"]}", &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

START_TEST(test_proto_discovery_webfinger_issuer_get_missing_href) {
	request_rec *r = oidc_test_request_get();
	char *issuer = NULL;
	ck_assert_int_eq(oidc_proto_discovery_webfinger_issuer_get(r, "{\"links\":[{\"rel\":\"x\"}]}", &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

START_TEST(test_proto_discovery_webfinger_issuer_get_href_not_https) {
	request_rec *r = oidc_test_request_get();
	const char *resp = "{\"links\":[{\"href\":\"http://idp.example.com\"}]}";
	char *issuer = NULL;
	ck_assert_int_eq(oidc_proto_discovery_webfinger_issuer_get(r, resp, &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

START_TEST(test_proto_discovery_url_unreachable_endpoint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	/* same idea against a URL input — exercises apr_uri_parse, the host+port
	 * stitching in oidc_proto_discovery_url_based and the HTTP-failure return
	 * in the shared webfinger helper. */
	int port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(port, 0);
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *issuer = NULL;
	const char *url = apr_psprintf(r->pool, "https://127.0.0.1:%d/alice", port);
	ck_assert_int_eq(oidc_proto_discovery_url_based(r, c, url, &issuer), FALSE);
	ck_assert_ptr_null(issuer);
}
END_TEST

void oidc_test_proto_discovery(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "discovery", 0);
	tcase_add_test(tc, test_proto_discovery_account_no_at_sign);
	tcase_add_test(tc, test_proto_discovery_account_unreachable_endpoint);
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
	tcase_add_test(tc, test_proto_discovery_webfinger);
#endif
	tcase_add_test(tc, test_proto_discovery_url_unreachable_endpoint);
	tcase_add_test(tc, test_proto_discovery_webfinger_issuer_get_happy);
	tcase_add_test(tc, test_proto_discovery_webfinger_issuer_get_invalid_json);
	tcase_add_test(tc, test_proto_discovery_webfinger_issuer_get_missing_links);
	tcase_add_test(tc, test_proto_discovery_webfinger_issuer_get_links_not_array);
	tcase_add_test(tc, test_proto_discovery_webfinger_issuer_get_first_link_not_object);
	tcase_add_test(tc, test_proto_discovery_webfinger_issuer_get_missing_href);
	tcase_add_test(tc, test_proto_discovery_webfinger_issuer_get_href_not_https);
}
