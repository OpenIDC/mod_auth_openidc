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

/* handle/provider.c: the provider of a request, from the configuration or the metadata */

#include "test_handle.h"

#include <cjose/cjose.h> /* how many hold a key is something that only cjose tells, when one of them lets go */

/* minimum-viable OpenID Connect provider metadata used by the static-config tests below */
#define OIDC_TEST_PROVIDER_METADATA_JSON                                                                               \
	"{"                                                                                                            \
	"\"issuer\":\"https://idp.example.com\","                                                                      \
	"\"authorization_endpoint\":\"https://idp.example.com/authorize\","                                            \
	"\"token_endpoint\":\"https://idp.example.com/token\","                                                        \
	"\"userinfo_endpoint\":\"https://idp.example.com/userinfo\","                                                  \
	"\"jwks_uri\":\"https://idp.example.com/jwks\","                                                               \
	"\"response_types_supported\":[\"code\",\"id_token\",\"id_token token\"],"                                     \
	"\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\"]"                   \
	"}"

/* the key under which the metadata of url is cached for the provider as it is configured now */
#define oidc_test_provider_cache_key(url)                                                                              \
	oidc_http_cache_key(r->pool, cfg, url, oidc_cfg_provider_ssl_validate_server_get(oidc_cfg_provider_get(cfg)))

START_TEST(test_handle_mod_provider_static_config_no_metadata_url) {
	/* default fixture has no metadata_dir and no provider_metadata_url => the
	 * early-return branch hands back the configured provider as-is */
	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), TRUE);
	ck_assert_ptr_nonnull(provider);
	ck_assert_ptr_eq(provider, oidc_cfg_provider_get(cfg));
}
END_TEST

START_TEST(test_handle_mod_provider_static_config_metadata_url_cached) {
	oidc_provider_t *cfg_provider = oidc_cfg_provider_get(cfg);

	/* configure a metadata URL (no metadata dir) and pre-seed the provider cache,
	 * so static config takes the cache-hit branch (validate-decode, no HTTP fetch) */
	const char *metadata_url = "https://idp.example.com/.well-known/openid-configuration";
	oidc_cfg_provider_metadata_url_set(r->pool, cfg_provider, metadata_url);
	oidc_cache_set_provider(r, oidc_test_provider_cache_key(metadata_url), OIDC_TEST_PROVIDER_METADATA_JSON,
				apr_time_now() + apr_time_from_sec(300));

	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), TRUE);
	ck_assert_ptr_nonnull(provider);
	/* a metadata-derived provider is a fresh copy, not the configured struct */
	ck_assert_ptr_ne(provider, cfg_provider);
}
END_TEST

START_TEST(test_handle_mod_provider_static_config_metadata_url_fetch) {
	oidc_provider_t *cfg_provider = oidc_cfg_provider_get(cfg);
	oidc_cfg_provider_ssl_validate_server_set(r->pool, cfg_provider, 0);

	/* serve the metadata from the loopback server and point the provider at it;
	 * with an empty cache this drives the HTTP retrieve + validate + cache-set path */
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = OIDC_TEST_PROVIDER_METADATA_JSON};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_metadata_url_set(r->pool, cfg_provider, oidc_test_http_server_url(srv, r->pool));

	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), TRUE);
	ck_assert_ptr_nonnull(provider);
	ck_assert_ptr_ne(provider, cfg_provider);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "GET");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_handle_mod_provider_static_config_metadata_url_fetch_fails) {
	oidc_provider_t *cfg_provider = oidc_cfg_provider_get(cfg);
	oidc_cfg_provider_ssl_validate_server_set(r->pool, cfg_provider, 0);

	/* point the provider at a port with nothing listening: the metadata fetch
	 * fails (cache miss + connection refused) and static config returns FALSE */
	int port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(port, 0);
	oidc_cfg_provider_metadata_url_set(r->pool, cfg_provider,
					   apr_psprintf(r->pool, "http://127.0.0.1:%d/metadata", port));

	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), FALSE);
}
END_TEST

/*
 * the metadata that was obtained without validating the server of OIDCProviderMetadataURL, by a virtual host with
 * OIDCSSLValidateServer Off, is not the provider of a virtual host on the same cache that validates that server,
 * which has to obtain it itself: it got its endpoints and its jwks_uri from whatever had answered the other one.
 * The same for one that validates against the CA certificates of OIDCCABundlePath
 */
START_TEST(test_handle_mod_provider_static_config_metadata_not_from_unvalidated) {
	oidc_provider_t *cfg_provider = oidc_cfg_provider_get(cfg);
	oidc_provider_t *provider = NULL;
	int port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(port, 0);
	const char *metadata_url = apr_psprintf(r->pool, "http://127.0.0.1:%d/metadata", port);
	oidc_cfg_provider_metadata_url_set(r->pool, cfg_provider, metadata_url);

	/* what a virtual host that does not validate stored, and finds */
	oidc_cfg_provider_ssl_validate_server_set(r->pool, cfg_provider, 0);
	oidc_cache_set_provider(r, oidc_test_provider_cache_key(metadata_url), OIDC_TEST_PROVIDER_METADATA_JSON,
				apr_time_now() + apr_time_from_sec(300));
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), TRUE);

	/* one that validates does not: it asks the server, and nothing listens there */
	oidc_cfg_provider_ssl_validate_server_set(r->pool, cfg_provider, 1);
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), FALSE);

	/* what it stores itself is found by it, and not by one that validates against other CA certificates */
	oidc_cache_set_provider(r, oidc_test_provider_cache_key(metadata_url), OIDC_TEST_PROVIDER_METADATA_JSON,
				apr_time_now() + apr_time_from_sec(300));
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), TRUE);
	cfg->ca_bundle_path = apr_pstrdup(r->pool, "/etc/ssl/certs/of-another-virtual-host.pem");
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), FALSE);
	cfg->ca_bundle_path = NULL;
}
END_TEST

START_TEST(test_handle_mod_get_provider_from_session_no_issuer) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an empty session has no issuer => returns FALSE */
	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_from_session(r, cfg, session, &provider), FALSE);
	ck_assert_ptr_null(provider);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_mod_get_provider_from_session_with_issuer) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(oidc_cfg_provider_get(cfg)));

	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_from_session(r, cfg, session, &provider), TRUE);
	ck_assert_ptr_nonnull(provider);

	oidc_session_free(r, session);
}
END_TEST

/* OIDCProviderMetadataURL: metadata that decodes but is invalid, and metadata that
 * is valid but cannot be parsed into the provider configuration */
START_TEST(test_handle_mod_static_provider_metadata_url_negatives) {
	oidc_provider_t *provider = NULL;

	/* 1: decodes as JSON but fails metadata validation (no issuer) */
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"unrelated\":true}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	ck_assert_ptr_null(oidc_cfg_provider_metadata_url_set(r->pool, oidc_cfg_provider_get(cfg),
							      oidc_test_http_server_url(srv, r->pool)));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, oidc_cfg_provider_get(cfg), 0);
	ck_assert_int_eq(oidc_provider_static_config(r, cfg, &provider), FALSE);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* a session that names an issuer no provider is configured for is corrupted */
START_TEST(test_handle_mod_get_provider_from_session_unknown_issuer) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	cfg->metadata_dir = apr_pstrdup(r->pool, "/no-such-metadata-dir");
	oidc_session_set_issuer(r, session, "https://unknown.example.org");
	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_from_session(r, cfg, session, &provider), FALSE);

	oidc_session_free(r, session);
}
END_TEST

#define OIDC_TEST_PROVIDER_KEY_LISTS 3

/*
 * with OIDCProviderMetadataURL the provider of a request is a copy of the configured one, in the pool of the
 * request, and it holds the keys of the configured one: it lets go of them when the request ends. It never did,
 * so that every request added a holder to each of the keys that are configured for the provider, and a key
 * counts no more than 2^32 of them.
 */
START_TEST(test_handle_mod_provider_static_config_copy_releases_its_keys) {
	oidc_provider_t *cfg_provider = oidc_cfg_provider_get(cfg);
	const char *metadata_url = "https://idp.example.com/.well-known/openid-configuration";
	oidc_cfg_provider_metadata_url_set(r->pool, cfg_provider, metadata_url);
	oidc_cache_set_provider(r, oidc_test_provider_cache_key(metadata_url), OIDC_TEST_PROVIDER_METADATA_JSON,
				apr_time_now() + apr_time_from_sec(300));

	/* a key in each of the lists of the configured provider, each with a hold of this test on it as well */
	cjose_jwk_t *held[OIDC_TEST_PROVIDER_KEY_LISTS];
	apr_array_header_t *list[OIDC_TEST_PROVIDER_KEY_LISTS];
	for (int i = 0; i < OIDC_TEST_PROVIDER_KEY_LISTS; i++) {
		oidc_jwk_t *jwk = NULL;
		cjose_err err;
		ck_assert_int_eq(
		    oidc_util_key_symmetric_create(r, "a-shared-secret-that-is-long-enough", 0, NULL, TRUE, &jwk),
		    TRUE);
		list[i] = apr_array_make(r->pool, 1, sizeof(oidc_jwk_t *));
		APR_ARRAY_PUSH(list[i], oidc_jwk_t *) = jwk;
		held[i] = cjose_jwk_retain((cjose_jwk_t *)jwk->cjose_jwk, &err);
		ck_assert_ptr_nonnull(held[i]);
	}
	oidc_cfg_provider_client_keys_set_keys(cfg_provider, list[0]);
	oidc_cfg_provider_verify_public_keys_set_keys(cfg_provider, list[1]);
	cfg_provider->jwks_uri.jwk_list = list[2];

	/* three requests, each with a pool of its own that ends with it */
	for (int n = 0; n < 3; n++) {
		request_rec request = *r;
		oidc_provider_t *provider = NULL;
		ck_assert_int_eq(apr_pool_create(&request.pool, r->pool), APR_SUCCESS);
		ck_assert_int_eq(oidc_provider_static_config(&request, cfg, &provider), TRUE);
		ck_assert_ptr_ne(provider, cfg_provider);
		ck_assert_int_eq(oidc_cfg_provider_client_keys_get(provider)->nelts, 1);
		ck_assert_int_eq(oidc_cfg_provider_verify_public_keys_get(provider)->nelts, 1);
		ck_assert_int_eq(oidc_cfg_provider_signed_jwks_uri_keys_get(provider)->nelts, 1);
		apr_pool_destroy(request.pool);
	}

	/* once the configured provider lets go of its keys, the hold of this test is the last one on each */
	oidc_cfg_provider_destroy(cfg_provider);
	for (int i = 0; i < OIDC_TEST_PROVIDER_KEY_LISTS; i++)
		ck_assert_msg(cjose_jwk_release(held[i]) == false,
			      "the key of list %d is still held by the provider of a request that has ended", i);
}
END_TEST

void oidc_test_handle_provider(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "provider", 0);
	tcase_add_test(tc, test_handle_mod_provider_static_config_no_metadata_url);
	tcase_add_test(tc, test_handle_mod_provider_static_config_metadata_url_cached);
	tcase_add_test(tc, test_handle_mod_provider_static_config_metadata_url_fetch);
	tcase_add_test(tc, test_handle_mod_provider_static_config_metadata_url_fetch_fails);
	tcase_add_test(tc, test_handle_mod_provider_static_config_copy_releases_its_keys);
	tcase_add_test(tc, test_handle_mod_provider_static_config_metadata_not_from_unvalidated);
	tcase_add_test(tc, test_handle_mod_get_provider_from_session_no_issuer);
	tcase_add_test(tc, test_handle_mod_get_provider_from_session_with_issuer);
	tcase_add_test(tc, test_handle_mod_static_provider_metadata_url_negatives);
	tcase_add_test(tc, test_handle_mod_get_provider_from_session_unknown_issuer);
}
