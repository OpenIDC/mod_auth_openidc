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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

#include "test_metadata.h"

#include "http/http.h"

#include <openssl/opensslv.h>

/*
 * Tests for oidc_metadata_provider_retrieve — drive the HTTP fetch +
 * JSON-decode + is_valid pipeline against the loopback server.
 */

START_TEST(test_metadata_retrieve_success) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(cfg);
	/* the call uses the provider's ssl_validate_server flag */
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = VALID_METADATA_JSON};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_json_t *j = NULL;
	char *response = NULL;
	apr_byte_t ok = oidc_metadata_provider_retrieve(r, cfg, "https://idp.example.com",
							oidc_test_http_server_url(srv, r->pool), &j, &response);
	ck_assert_int_eq(ok, TRUE);
	ck_assert_ptr_nonnull(j);
	ck_assert_ptr_nonnull(response);
	ck_assert_msg(_oidc_strstr(response, "\"issuer\"") != NULL, "raw response should contain the issuer key");

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "GET");

	oidc_json_decref(j);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_metadata_retrieve_http_failure) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(cfg);
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	int port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(port, 0);
	const char *url = apr_psprintf(r->pool, "http://127.0.0.1:%d/.well-known", port);

	oidc_json_t *j = NULL;
	char *response = NULL;
	/* nothing listening => HTTP fetch fails => FALSE */
	ck_assert_int_eq(oidc_metadata_provider_retrieve(r, cfg, "https://idp.example.com", url, &j, &response), FALSE);
}
END_TEST

START_TEST(test_metadata_retrieve_invalid_metadata) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(cfg);
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* JSON parses, but the issuer field is missing => is_valid rejects it */
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"authorization_endpoint\":\"https://idp.example.com/authorize\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_json_t *j = NULL;
	char *response = NULL;
	ck_assert_int_eq(oidc_metadata_provider_retrieve(r, cfg, "https://idp.example.com",
							 oidc_test_http_server_url(srv, r->pool), &j, &response),
			 FALSE);
	ck_assert_ptr_null(j);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* the key of a source is the URL and how its server is validated, as the HTTP client says it */
START_TEST(test_metadata_source_cache_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *url = "https://idp.example.com/jwks";
	const oidc_metadata_source_t validated = {.url = url, .ssl_validate_server = TRUE};
	const oidc_metadata_source_t unvalidated = {.url = url, .ssl_validate_server = FALSE};

	ck_assert_str_eq(oidc_metadata_source_cache_key(r, cfg, &validated),
			 oidc_http_cache_key(r->pool, cfg, url, TRUE));
	ck_assert_str_eq(oidc_metadata_source_cache_key(r, cfg, &unvalidated),
			 oidc_http_cache_key(r->pool, cfg, url, FALSE));
	ck_assert_str_ne(oidc_metadata_source_cache_key(r, cfg, &validated),
			 oidc_metadata_source_cache_key(r, cfg, &unvalidated));
}
END_TEST

#if OPENSSL_VERSION_NUMBER >= 0x10100000L
/*
 * a source is asked as it is keyed: a server with a certificate that cannot be validated answers the source that
 * does not validate it and is refused by the one that does, before a request is made. So what the first one obtains
 * is kept under a key that the second one does not read.
 */
START_TEST(test_metadata_source_fetch_validates_as_keyed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *cert = apr_psprintf(r->pool, "%s/certificate.pem", oidc_test_srcdir());
	const char *key = apr_psprintf(r->pool, "%s/private.pem", oidc_test_srcdir());
	const oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"keys\":[]}"};
	/* without a retry, which would wait for a server that has given up */
	const oidc_http_timeout_t timeout = {
	    .request_timeout = 5, .connect_timeout = 2, .retries = 0, .retry_interval = 300};
	oidc_metadata_source_t source = {.url = NULL, .ssl_validate_server = FALSE};
	oidc_test_http_server_t *srv = NULL;
	char *response = NULL;

	srv = oidc_test_http_server_start_tls(r->pool, &resp, 1, cert, key);
	ck_assert_ptr_nonnull(srv);
	source.url = oidc_test_http_server_url(srv, r->pool);
	ck_assert_int_eq(oidc_metadata_source_fetch(r, cfg, &source, &timeout, &response), TRUE);
	ck_assert_str_eq(response, "{\"keys\":[]}");
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	oidc_test_http_server_stop(srv);

	srv = oidc_test_http_server_start_tls(r->pool, &resp, 1, cert, key);
	ck_assert_ptr_nonnull(srv);
	source.url = oidc_test_http_server_url(srv, r->pool);
	source.ssl_validate_server = TRUE;
	response = NULL;
	ck_assert_int_eq(oidc_metadata_source_fetch(r, cfg, &source, &timeout, &response), FALSE);
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 0);
	oidc_test_http_server_stop(srv);
}
END_TEST
#endif

void oidc_test_metadata_retrieve(Suite *s) {
	TCase *retrieve = oidc_test_tcase(s, "retrieve", 30);
	tcase_add_test(retrieve, test_metadata_retrieve_success);
	tcase_add_test(retrieve, test_metadata_retrieve_http_failure);
	tcase_add_test(retrieve, test_metadata_retrieve_invalid_metadata);
	tcase_add_test(retrieve, test_metadata_source_cache_key);
#if OPENSSL_VERSION_NUMBER >= 0x10100000L
	tcase_add_test(retrieve, test_metadata_source_fetch_validates_as_keyed);
#endif
	oidc_test_metadata_jwks(retrieve);
}
