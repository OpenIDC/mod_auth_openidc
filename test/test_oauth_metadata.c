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

#include "test_oauth.h"

#include "http/http.h"
#include "metadata/metadata.h"

/* OIDCOAuthServerMetadataURL: the AS configuration is retrieved from the
 * metadata document (first call, populating the cache) and re-read from the
 * cache on the next request */
START_TEST(test_oauth_check_userid_metadata_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* introspection endpoint server: serve two identical "active" responses */
	oidc_test_http_response_t intro_resp[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\",\"client_id\":\"rp-1\"}"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\",\"client_id\":\"rp-1\"}"}};
	oidc_test_http_server_t *intro_srv = oidc_test_http_server_start_seq(r->pool, intro_resp, 2);
	ck_assert_ptr_nonnull(intro_srv);

	/* metadata server: points the introspection_endpoint at the server above */
	const char *metadata_body =
	    apr_psprintf(r->pool, "{\"issuer\":\"https://idp.example.com\",\"introspection_endpoint\":\"%s\"}",
			 oidc_test_http_server_url(intro_srv, r->pool));
	oidc_test_http_response_t md_resp = {
	    .status_code = 200, .content_type = "application/json", .body = metadata_body};
	oidc_test_http_server_t *md_srv = oidc_test_http_server_start(r->pool, &md_resp);
	ck_assert_ptr_nonnull(md_srv);

	cmd_parms *cmd_md = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd_md, NULL, oidc_test_http_server_url(md_srv, r->pool)));
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));

	/* first call: retrieves the metadata over HTTP, caches it and introspects */
	int rc = oidc_oauth_check_userid(r, cfg, "AT-MD-1");
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "alice");

	/* the metadata document must have been fetched exactly once */
	(void)oidc_test_http_server_wait(md_srv);
	oidc_test_http_server_stop(md_srv);

	/* second call: the metadata comes from the cache (the metadata server is
	 * down now), a fresh token forces a second introspection round-trip */
	r->user = NULL;
	rc = oidc_oauth_check_userid(r, cfg, "AT-MD-2");
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "alice");

	oidc_test_http_server_stop(intro_srv);
}
END_TEST

/* a positive OIDCProviderMetadataRefreshInterval must be treated as seconds when computing the
 * AS-metadata cache expiry; without apr_time_from_sec() on that branch the entry would expire in
 * microseconds and be re-fetched on almost every request */
START_TEST(test_oauth_metadata_cache_expiry_seconds) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* introspection endpoint: one "active" response so the initial call succeeds */
	oidc_test_http_response_t intro_resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\",\"client_id\":\"rp-1\"}"};
	oidc_test_http_server_t *intro_srv = oidc_test_http_server_start(r->pool, &intro_resp);
	ck_assert_ptr_nonnull(intro_srv);

	const char *metadata_body =
	    apr_psprintf(r->pool, "{\"issuer\":\"https://idp.example.com\",\"introspection_endpoint\":\"%s\"}",
			 oidc_test_http_server_url(intro_srv, r->pool));
	oidc_test_http_response_t md_resp = {
	    .status_code = 200, .content_type = "application/json", .body = metadata_body};
	oidc_test_http_server_t *md_srv = oidc_test_http_server_start(r->pool, &md_resp);
	ck_assert_ptr_nonnull(md_srv);

	const char *md_url = oidc_test_http_server_url(md_srv, r->pool);
	cmd_parms *cmd_md = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd_md, NULL, md_url));
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));
	/* the minimum accepted interval (30s) selects the configured-interval expiry branch and far
	 * outlives this test, so with a correct seconds->microseconds conversion the entry stays cached */
	cmd_parms *cmd_ri = oidc_test_cmd_get(OIDCProviderMetadataRefreshInterval);
	ck_assert_ptr_null(oidc_cmd_provider_metadata_refresh_interval_set(cmd_ri, NULL, "30"));

	/* retrieves the metadata over HTTP and caches it with the interval-based expiry */
	int rc = oidc_oauth_check_userid(r, cfg, "AT-CACHE-1");
	ck_assert_int_eq(rc, OK);

	(void)oidc_test_http_server_wait(md_srv);
	oidc_test_http_server_stop(md_srv);
	oidc_test_http_server_stop(intro_srv);

	/* a 30s TTL cannot have elapsed; a 30us one (seconds mistaken for microseconds) already has */
	char *s_json = NULL;
	oidc_cache_get_oauth_provider(r, oidc_http_cache_key(r->pool, cfg, md_url, FALSE), &s_json);
	ck_assert_ptr_nonnull(s_json);

	/* it is cached as what a server returned that was not validated: not for a virtual host on the same cache
	 * that validates the server of that URL, which looks under another key */
	s_json = NULL;
	oidc_cache_get_oauth_provider(r, oidc_http_cache_key(r->pool, cfg, md_url, TRUE), &s_json);
	ck_assert_ptr_null(s_json);
	oidc_cache_get_oauth_provider(r, md_url, &s_json);
	ck_assert_ptr_null(s_json);
}
END_TEST

/* metadata-derived introspection endpoints must land in a per-request config view and never mutate
 * the shared, process-lifetime server config (which would be a cross-request use-after-free under
 * threaded MPMs, since the strings are request-pool-scoped) */
START_TEST(test_oauth_metadata_does_not_mutate_shared_config) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	oidc_test_http_response_t intro_resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\",\"client_id\":\"rp-1\"}"};
	oidc_test_http_server_t *intro_srv = oidc_test_http_server_start(r->pool, &intro_resp);
	ck_assert_ptr_nonnull(intro_srv);

	const char *metadata_body =
	    apr_psprintf(r->pool, "{\"issuer\":\"https://idp.example.com\",\"introspection_endpoint\":\"%s\"}",
			 oidc_test_http_server_url(intro_srv, r->pool));
	oidc_test_http_response_t md_resp = {
	    .status_code = 200, .content_type = "application/json", .body = metadata_body};
	oidc_test_http_server_t *md_srv = oidc_test_http_server_start(r->pool, &md_resp);
	ck_assert_ptr_nonnull(md_srv);

	cmd_parms *cmd_md = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd_md, NULL, oidc_test_http_server_url(md_srv, r->pool)));
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));

	/* no statically-configured introspection endpoint on the shared config to start with */
	ck_assert_ptr_null((void *)oidc_cfg_oauth_introspection_endpoint_url_get(cfg));

	int rc = oidc_oauth_check_userid(r, cfg, "AT-SHARED-1");
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "alice");

	/* the metadata-derived endpoint drove introspection above but must NOT have leaked into the
	 * shared server config; with the per-request view it stays unset */
	ck_assert_ptr_null((void *)oidc_cfg_oauth_introspection_endpoint_url_get(cfg));

	oidc_test_http_server_stop(md_srv);
	oidc_test_http_server_stop(intro_srv);
}
END_TEST

START_TEST(test_oauth_metadata_provider_retrieve_success) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *body = "{\"issuer\":\"https://idp.example.com\","
			   "\"introspection_endpoint\":\"https://idp.example.com/introspect\"}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = body};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));

	oidc_json_t *metadata = NULL;
	char *response = NULL;
	ck_assert_int_eq(oidc_metadata_oauth_provider_retrieve(r, cfg, oidc_test_http_server_url(srv, r->pool),
							       &metadata, &response),
			 TRUE);
	ck_assert_ptr_nonnull(metadata);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(metadata, "issuer")), "https://idp.example.com");

	oidc_json_decref(metadata);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_oauth_metadata_provider_retrieve_invalid_json) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* server replies with non-JSON content => decode-and-check-error fails => FALSE */
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "this is not json"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));

	oidc_json_t *metadata = NULL;
	char *response = NULL;
	ck_assert_int_eq(oidc_metadata_oauth_provider_retrieve(r, cfg, oidc_test_http_server_url(srv, r->pool),
							       &metadata, &response),
			 FALSE);
	ck_assert_ptr_null(metadata);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* an unreachable OIDCOAuthServerMetadataURL and one serving unusable metadata both
 * fall back to the shared configuration */
START_TEST(test_oauth_check_userid_metadata_url_failures) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* 1: unreachable metadata URL; no shared introspection endpoint or keys => 401 */
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(
	    cmd, NULL, apr_psprintf(r->pool, "http://127.0.0.1:%d/metadata", free_port)));
	cmd = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-META-DEAD"), HTTP_UNAUTHORIZED);

	/* 2: metadata that fetches but does not parse as AS metadata */
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"unrelated\":true}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	cmd = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd, NULL, oidc_test_http_server_url(srv, r->pool)));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-META-BAD"), HTTP_UNAUTHORIZED);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

void oidc_test_oauth_metadata(Suite *s) {
	TCase *c = oidc_test_tcase(s, "metadata", 30);
	tcase_add_test(c, test_oauth_metadata_provider_retrieve_success);
	tcase_add_test(c, test_oauth_metadata_provider_retrieve_invalid_json);
	tcase_add_test(c, test_oauth_check_userid_metadata_url);
	tcase_add_test(c, test_oauth_metadata_cache_expiry_seconds);
	tcase_add_test(c, test_oauth_metadata_does_not_mutate_shared_config);
	tcase_add_test(c, test_oauth_check_userid_metadata_url_failures);
}
