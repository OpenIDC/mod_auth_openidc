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

/*
 * Tests for oidc_metadata_jwks_get — drive the HTTP fetch + JWKS-validity +
 * cache pipeline.
 */

START_TEST(test_metadata_jwks_get_forced_refresh) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *jwks_body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks_body};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;

	oidc_json_t *j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	ck_assert_ptr_nonnull(oidc_json_object_get(j, "keys"));

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "GET");

	oidc_json_decref(j);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* the "kid" of the first key in a JWKs document, for telling two responses apart */
static const char *oidc_test_jwks_first_kid(const oidc_json_t *j) {
	const oidc_json_t *keys = oidc_json_object_get(j, "keys");
	if ((keys == NULL) || (oidc_json_array_size(keys) < 1))
		return NULL;
	return oidc_json_string_value(oidc_json_object_get(oidc_json_array_get(keys, 0), "kid"));
}

/* A second forced JWKS refresh within the per-URI window must use the cache. */
START_TEST(test_metadata_jwks_get_forced_refresh_throttled) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* two distinguishable documents, so a second fetch would be visible in the result */
	oidc_test_http_response_t resp[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k2\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);

	const char *base = oidc_test_http_server_url(srv, r->pool);
	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = apr_psprintf(r->pool, "%s/a", base);
	jwks_uri.refresh_interval = 60;

	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), FALSE);

	/* first forced refresh: fetches, and records the attempt */
	oidc_json_t *j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k1");
	oidc_json_decref(j);

	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);

	/* second forced refresh inside the window: still the cached document, so no fetch happened -
	 * a fetch would have returned the second (k2) response */
	j = NULL;
	refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k1");
	oidc_json_decref(j);

	/* the rate limit is per jwks_uri: a different one still refreshes. This also consumes the
	 * second response, letting the server thread finish so the request count can be read. */
	oidc_jwks_uri_t other = {0};
	other.uri = apr_psprintf(r->pool, "%s/b", base);
	other.refresh_interval = 60;
	j = NULL;
	refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &other, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k2");
	oidc_json_decref(j);

	/* exactly one fetch per distinct jwks_uri; the throttled one never hit the network */
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	ck_assert_str_eq(oidc_test_http_server_captured(srv, 0)->path, "/a");
	ck_assert_str_eq(oidc_test_http_server_captured(srv, 1)->path, "/b");

	oidc_test_http_server_stop(srv);
}
END_TEST

/* A failed forced fetch is already covered by the marker written before the request. It must not
 * immediately fall through to a second fetch, nor may the next unauthenticated request retry it. */
START_TEST(test_metadata_jwks_get_failed_refresh_remains_throttled) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *jwks_body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"unexpected-second-fetch\","
				"\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp[2] = {
	    {.status_code = 500, .content_type = "text/plain", .body = "temporarily unavailable"},
	    {.status_code = 200, .content_type = "application/json", .body = jwks_body}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;
	oidc_json_t *j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	/* Disable the guard explicitly to consume the server's second response. If either guarded call
	 * above fetched twice, the first assertion would have returned this successful document instead. */
	apr_table_set(r->subprocess_env, "OIDC_JWKS_FORCED_REFRESH_INTERVAL", "0");
	refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "unexpected-second-fetch");
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	apr_table_unset(r->subprocess_env, "OIDC_JWKS_FORCED_REFRESH_INTERVAL");
	oidc_test_http_server_stop(srv);
}
END_TEST

static int e2e_jwks_cache_failure_mode = 0;
static int e2e_jwks_cache_set_calls = 0;

static apr_byte_t e2e_jwks_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	*value = NULL;
	return (e2e_jwks_cache_failure_mode == 1) ? FALSE : TRUE;
}

static apr_byte_t e2e_jwks_cache_set(request_rec *r, const char *section, const char *key, const char *value,
				     apr_time_t expiry) {
	e2e_jwks_cache_set_calls++;
	return (e2e_jwks_cache_failure_mode == 2) ? FALSE : TRUE;
}

static oidc_cache_t e2e_jwks_failure_cache = {"jwks-failure",	  1,   NULL, NULL, e2e_jwks_cache_get,
					      e2e_jwks_cache_set, NULL};

/* a shared-cache error is not a miss: the forced-refresh guard reports "throttled" and the fetch it
 * protects must not happen anyway through the fallback path */
START_TEST(test_metadata_jwks_get_cache_errors_fail_closed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *old_impl = (oidc_cache_t *)cfg->cache.impl;
	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = "http://127.0.0.1:9/jwks-must-not-be-fetched";
	jwks_uri.refresh_interval = 60;
	cfg->cache.impl = &e2e_jwks_failure_cache;

	e2e_jwks_cache_failure_mode = 1;
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);
	oidc_json_t *j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	e2e_jwks_cache_failure_mode = 2;
	e2e_jwks_cache_set_calls = 0;
	refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);
	ck_assert_int_eq(e2e_jwks_cache_set_calls, 1);

	cfg->cache.impl = old_impl;
	e2e_jwks_cache_failure_mode = 0;
}
END_TEST

/*
 * the keys as the provider has them now, which is what the key to encrypt a request object with is taken from,
 * are fetched once in an interval, and that is not the fetch for a key that is not in the cache: each has a rate
 * limit of its own. With one for both, every encrypted request object used up the fetch that a login needs whose
 * ID token is signed with a key that the provider added since
 */
START_TEST(test_metadata_jwks_get_latest_has_its_own_rate_limit) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_test_http_response_t resp[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k2\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;

	/* the latest keys: fetched, and that leaves the fetch for a key that is not in the cache */
	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_metadata_jwks_get_latest(r, cfg, &jwks_uri, 0, &j), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k1");
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), FALSE);

	/* the latest keys again, within the interval: the cached ones, a fetch would have returned k2 */
	j = NULL;
	ck_assert_int_eq(oidc_metadata_jwks_get_latest(r, cfg, &jwks_uri, 0, &j), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k1");
	oidc_json_decref(j);

	/* a key that is not in the cache: fetched, although the latest keys were fetched a moment ago */
	j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k2");
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);

	/* and each is limited from then on: both return what that fetch stored */
	j = NULL;
	ck_assert_int_eq(oidc_metadata_jwks_get_latest(r, cfg, &jwks_uri, 0, &j), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k2");
	oidc_json_decref(j);
	j = NULL;
	refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k2");
	oidc_json_decref(j);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * the keys that were obtained without validating the server of the jwks_uri, by a virtual host with
 * OIDCSSLValidateServer Off, are not the keys of a virtual host on the same cache that validates it: each has the
 * keys that it obtained itself, and the rate limit of a forced refresh goes with them
 */
START_TEST(test_metadata_jwks_get_not_from_unvalidated) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_test_http_response_t resp[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"unvalidated\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"validated\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;

	/* without validation: a forced refresh, which stores the keys and is rate-limited from then on */
	oidc_json_t *j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "unvalidated");
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);

	/* with validation: those keys are not found, so they are obtained, and no forced refresh was made yet */
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 1), FALSE);
	j = NULL;
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 1, &j, &refresh), TRUE);
	ck_assert_int_eq(refresh, TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "validated");
	oidc_json_decref(j);

	/* each finds its own from then on */
	j = NULL;
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "unvalidated");
	oidc_json_decref(j);
	j = NULL;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 1, &j, &refresh), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "validated");
	oidc_json_decref(j);
	ck_assert_int_eq(refresh, FALSE);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * the rate-limit window is configurable with the OIDC_JWKS_FORCED_REFRESH_INTERVAL environment
 * variable: 0 disables the guard entirely, and anything outside 0-3600 (or not an integer at all)
 * falls back to the 60s default rather than silently removing the guard
 */
START_TEST(test_metadata_jwks_get_forced_refresh_interval_envvar) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_test_http_response_t resp[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k2\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = apr_psprintf(r->pool, "%s/a", oidc_test_http_server_url(srv, r->pool));
	jwks_uri.refresh_interval = 60;

	/* the guard is on by default: the first forced refresh fetches and stamps */
	oidc_json_t *j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k1");
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);

	/* out of range: falls back to the default, so the stamp still throttles */
	apr_table_set(r->subprocess_env, "OIDC_JWKS_FORCED_REFRESH_INTERVAL", "3601");
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);

	/* negative and non-integer values likewise fall back to the default */
	apr_table_set(r->subprocess_env, "OIDC_JWKS_FORCED_REFRESH_INTERVAL", "-1");
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);
	apr_table_set(r->subprocess_env, "OIDC_JWKS_FORCED_REFRESH_INTERVAL", "60x");
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);

	/* the upper bound itself is accepted */
	apr_table_set(r->subprocess_env, "OIDC_JWKS_FORCED_REFRESH_INTERVAL", "3600");
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), TRUE);

	/* 0 disables the guard: no longer throttled despite the marker left in the cache, and a second
	 * forced refresh really does fetch again - it returns the second (k2) response */
	apr_table_set(r->subprocess_env, "OIDC_JWKS_FORCED_REFRESH_INTERVAL", "0");
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), FALSE);

	j = NULL;
	refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(oidc_test_jwks_first_kid(j), "k2");
	oidc_json_decref(j);

	/* with the guard off no marker is written either, so it stays unthrottled */
	ck_assert_int_eq(oidc_metadata_jwks_forced_refresh_throttled(r, cfg, &jwks_uri, 0), FALSE);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	apr_table_unset(r->subprocess_env, "OIDC_JWKS_FORCED_REFRESH_INTERVAL");
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_metadata_jwks_get_http_failure) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	int port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(port, 0);
	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = apr_psprintf(r->pool, "http://127.0.0.1:%d/jwks", port);
	jwks_uri.refresh_interval = 60;

	oidc_json_t *j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);
}
END_TEST

/*
 * after a successful refresh the JWKs is cached; a follow-up call with refresh=FALSE
 * must serve the cached copy and skip the HTTP round-trip
 */
START_TEST(test_metadata_jwks_get_cache_hit) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *jwks_body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks_body};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;

	/* first call: forced refresh populates the cache */
	oidc_json_t *j1 = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j1, &refresh), TRUE);
	ck_assert_ptr_nonnull(j1);
	oidc_json_decref(j1);

	/* stop the server so a second HTTP request would fail; cache should still serve */
	oidc_test_http_server_stop(srv);

	oidc_json_t *j2 = NULL;
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j2, &refresh), TRUE);
	ck_assert_ptr_nonnull(j2);
	ck_assert_ptr_nonnull(oidc_json_object_get(j2, "keys"));
	oidc_json_decref(j2);
}
END_TEST

/*
 * a JWKs document that does not contain a "keys" array must be rejected; refresh=FALSE
 * keeps the cache-miss path linear (single HTTP attempt) since our one-shot test server
 * only services one request
 */
START_TEST(test_metadata_jwks_get_missing_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"not_keys\":[]}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);

	oidc_test_http_server_stop(srv);
}
END_TEST

/* non-JSON response body must be rejected (same single-HTTP-attempt setup as above) */
START_TEST(test_metadata_jwks_get_invalid_json) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "this is not json"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);

	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * Tests for the signed_jwks_uri branch of oidc_metadata_jwks_get — the JWKs
 * document is served as the payload of a signed JWT that must verify against
 * the keys pinned in jwks_uri->jwk_list.
 */

/* build an HS256-signed JWT whose payload is a JWKs document with one key, which has the kid given */
static char *signed_jwks_make_jwt_kid(request_rec *r, const char *secret, const char *kid) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, FALSE, &jwk), TRUE);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	oidc_json_object_set_new(
	    jwt->payload.value.json, "keys",
	    json_loads(
		apr_psprintf(r->pool, "[{\"kty\":\"oct\",\"kid\":\"%s\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]", kid), 0,
		NULL));

	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* build an HS256-signed JWT whose payload is a JWKs document */
static char *signed_jwks_make_jwt(request_rec *r, const char *secret) {
	return signed_jwks_make_jwt_kid(r, secret, "k1");
}

/* the kid of the first key in a JWKs document */
static const char *signed_jwks_first_kid(const oidc_json_t *j_jwks) {
	const oidc_json_t *key = oidc_json_array_get(oidc_json_object_get(j_jwks, "keys"), 0);
	ck_assert_ptr_nonnull(key);
	return oidc_json_string_value(oidc_json_object_get(key, "kid"));
}

/* build the pinned verifier key list: one key carrying a kid and one without,
 * covering both kid-registration branches of the signed_jwks loop */
static apr_array_header_t *signed_jwks_make_verifier_list(request_rec *r, const char *secret) {
	oidc_jwk_t *jwk_kid = NULL;
	oidc_jwk_t *jwk_no_kid = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk_kid), TRUE);
	ck_assert_ptr_nonnull(jwk_kid->kid);
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, FALSE, &jwk_no_kid), TRUE);
	ck_assert_ptr_null(jwk_no_kid->kid);
	apr_array_header_t *jwk_list = apr_array_make(r->pool, 2, sizeof(oidc_jwk_t *));
	APR_ARRAY_PUSH(jwk_list, oidc_jwk_t *) = jwk_kid;
	APR_ARRAY_PUSH(jwk_list, oidc_jwk_t *) = jwk_no_kid;
	return jwk_list;
}

static void signed_jwks_destroy_verifier_list(apr_array_header_t *jwk_list) {
	for (int i = 0; i < jwk_list->nelts; i++)
		oidc_jose_jwk_destroy(APR_ARRAY_IDX(jwk_list, i, oidc_jwk_t *));
}

START_TEST(test_metadata_jwks_get_signed_happy) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = "signed-jwks-shared-secret-long-enough";
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/jwt", .body = signed_jwks_make_jwt(r, secret)};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.signed_uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;
	jwks_uri.jwk_list = signed_jwks_make_verifier_list(r, secret);

	oidc_json_t *j = NULL;
	apr_byte_t refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	ck_assert_ptr_nonnull(oidc_json_object_get(j, "keys"));
	oidc_json_decref(j);

	/* the unwrapped payload must have been cached under the signed_uri key;
	 * stop the server so a cache miss would surface as an HTTP failure */
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	oidc_json_t *j2 = NULL;
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j2, &refresh), TRUE);
	ck_assert_ptr_nonnull(j2);
	ck_assert_ptr_nonnull(oidc_json_object_get(j2, "keys"));
	oidc_json_decref(j2);

	signed_jwks_destroy_verifier_list(jwks_uri.jwk_list);
}
END_TEST

/* a signed JWKs response signed with the wrong key must be rejected */
START_TEST(test_metadata_jwks_get_signed_bad_signature) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/jwt",
					  .body = signed_jwks_make_jwt(r, "attacker-controlled-other-secret")};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.signed_uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;
	jwks_uri.jwk_list = signed_jwks_make_verifier_list(r, "signed-jwks-shared-secret-long-enough");

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	oidc_test_http_server_stop(srv);
	signed_jwks_destroy_verifier_list(jwks_uri.jwk_list);
}
END_TEST

/* a response that is not a JWT at all must be rejected when signed_jwks_uri is used */
START_TEST(test_metadata_jwks_get_signed_not_a_jwt) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"keys\":[]}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.signed_uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;
	jwks_uri.jwk_list = signed_jwks_make_verifier_list(r, "signed-jwks-shared-secret-long-enough");

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	oidc_test_http_server_stop(srv);
	signed_jwks_destroy_verifier_list(jwks_uri.jwk_list);
}
END_TEST

/*
 * two providers with the same signed JWKS URL and another key to verify it with: the one whose key did not sign what
 * is served there gets no keys, also not from the cache once the other one has verified and stored them
 */
START_TEST(test_metadata_jwks_get_signed_cache_other_verifier) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = "signed-jwks-shared-secret-long-enough";
	const char *jwt = signed_jwks_make_jwt(r, secret);
	/* asked three times: by B with nothing in the cache, by A, and by B when what is in the cache does not verify
	 */
	const oidc_test_http_response_t resp[] = {{.status_code = 200, .content_type = "application/jwt", .body = jwt},
						  {.status_code = 200, .content_type = "application/jwt", .body = jwt},
						  {.status_code = 200, .content_type = "application/jwt", .body = jwt}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 3);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t a = {0};
	a.signed_uri = oidc_test_http_server_url(srv, r->pool);
	a.refresh_interval = 60;
	a.jwk_list = signed_jwks_make_verifier_list(r, secret);
	oidc_jwks_uri_t b = a;
	b.jwk_list = signed_jwks_make_verifier_list(r, "the-key-of-another-provider-long-enough");

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &b, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &a, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	oidc_json_decref(j);
	j = NULL;

	/* B is not handed what was verified with the key of A */
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &b, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* and A has its keys in the cache as before: nothing listens any more */
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &a, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	oidc_json_decref(j);

	signed_jwks_destroy_verifier_list(a.jwk_list);
	signed_jwks_destroy_verifier_list(b.jwk_list);
}
END_TEST

/*
 * a provider that has a key to verify the content of a URL with is not handed the keys that another one obtained
 * from that URL as a plain JWKS URI, which nothing has signed
 */
START_TEST(test_metadata_jwks_get_signed_cache_not_from_plain) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *jwks = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	const oidc_test_http_response_t resp[] = {
	    {.status_code = 200, .content_type = "application/json", .body = jwks},
	    {.status_code = 200, .content_type = "application/json", .body = jwks}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t plain = {0};
	plain.uri = oidc_test_http_server_url(srv, r->pool);
	plain.refresh_interval = 60;
	oidc_jwks_uri_t pinned = {0};
	pinned.signed_uri = plain.uri;
	pinned.refresh_interval = 60;
	pinned.jwk_list = signed_jwks_make_verifier_list(r, "signed-jwks-shared-secret-long-enough");

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &plain, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	oidc_json_decref(j);
	j = NULL;

	/* asks for itself, and what is served is not a JWT */
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &pinned, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* the plain one has its keys in the cache as before */
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &plain, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	oidc_json_decref(j);

	signed_jwks_destroy_verifier_list(pinned.jwk_list);
}
END_TEST

/*
 * the key to verify with is replaced, as the provider signs with a new one: the JWT in the cache, which the old key
 * signed, is not used any more and the new one is obtained, although the entry has not expired
 */
START_TEST(test_metadata_jwks_get_signed_cache_follows_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret_old = "signed-jwks-shared-secret-long-enough";
	const char *secret_new = "the-key-that-replaces-it-long-enough";
	const oidc_test_http_response_t resp[] = {{.status_code = 200,
						   .content_type = "application/jwt",
						   .body = signed_jwks_make_jwt_kid(r, secret_old, "old")},
						  {.status_code = 200,
						   .content_type = "application/jwt",
						   .body = signed_jwks_make_jwt_kid(r, secret_new, "new")}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t before = {0};
	before.signed_uri = oidc_test_http_server_url(srv, r->pool);
	before.refresh_interval = 60;
	before.jwk_list = signed_jwks_make_verifier_list(r, secret_old);
	oidc_jwks_uri_t after = before;
	after.jwk_list = signed_jwks_make_verifier_list(r, secret_new);

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &before, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(signed_jwks_first_kid(j), "old");
	oidc_json_decref(j);
	j = NULL;

	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &after, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(signed_jwks_first_kid(j), "new");
	oidc_json_decref(j);
	j = NULL;

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* which is what the cache has now: nothing listens any more */
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &after, 0, &j, &refresh), TRUE);
	ck_assert_str_eq(signed_jwks_first_kid(j), "new");
	oidc_json_decref(j);
	j = NULL;

	/* and the old key gets nothing from it */
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &before, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	signed_jwks_destroy_verifier_list(before.jwk_list);
	signed_jwks_destroy_verifier_list(after.jwk_list);
}
END_TEST

/*
 * a signed JWKS URI without a key to verify its content with is not used: what it serves was taken for the keys
 * of the provider as it came, when it was no JWT at all. Here it serves a plain JWKS document, and nothing is
 * fetched: the first request that the server gets is the one that the test makes itself afterwards.
 */
START_TEST(test_metadata_jwks_get_signed_without_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.signed_uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);
	refresh = TRUE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	/* an empty list of keys is no key either */
	jwks_uri.jwk_list = apr_array_make(r->pool, 1, sizeof(oidc_jwk_t *));
	refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), FALSE);
	ck_assert_ptr_null(j);

	char *response = NULL;
	oidc_http_options_t opts = oidc_http_options_short(r, cfg, 0);
	ck_assert_int_eq(
	    oidc_http_get(r, apr_pstrcat(r->pool, jwks_uri.signed_uri, "?first", NULL), NULL, &opts, &response), TRUE);
	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_ptr_nonnull(cap);
	ck_assert_str_eq(cap->path, "/?first");
	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * a provider with a signed JWKS URI and a plain one, as one that advertises both in its metadata, and no key for
 * the signed one: the keys come from the plain one. The signed one, which nothing listens on here, is left alone;
 * it was the one that was asked, and a JWT that nothing verified was then parsed as a JWKS document, which failed.
 */
START_TEST(test_metadata_jwks_get_signed_without_key_uses_plain) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.signed_uri = apr_psprintf(r->pool, "http://127.0.0.1:%d/signed", oidc_test_http_free_port(r->pool));
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 60;

	oidc_json_t *j = NULL;
	apr_byte_t refresh = FALSE;
	ck_assert_int_eq(oidc_metadata_jwks_get(r, cfg, &jwks_uri, 0, &j, &refresh), TRUE);
	ck_assert_ptr_nonnull(j);
	ck_assert_ptr_nonnull(oidc_json_object_get(j, "keys"));
	oidc_json_decref(j);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_ptr_nonnull(cap);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* when the .conf supplies no "signed_jwks_uri_key", the setter must fall back to the globally
 * configured (OIDCProviderSignedJwksUri) verification keys passed as the default, not leave them
 * unset — otherwise a provider that advertises a signed_jwks_uri would skip signature verification */
START_TEST(test_metadata_signed_jwks_uri_keys_global_fallback) {
	request_rec *r = oidc_test_request_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	apr_array_header_t *def = signed_jwks_make_verifier_list(r, "signed-jwks-shared-secret-long-enough");
	ck_assert_ptr_eq((void *)oidc_cfg_provider_signed_jwks_uri_keys_set(r->pool, provider, NULL, def), NULL);
	/* the fallback inherits a private (retaining) copy of the global keys, not the same array */
	apr_array_header_t *got = oidc_cfg_provider_signed_jwks_uri_keys_get(provider);
	ck_assert_ptr_nonnull(got);
	ck_assert_ptr_ne(got, def);
	ck_assert_int_eq(got->nelts, def->nelts);

	signed_jwks_destroy_verifier_list(got);
	signed_jwks_destroy_verifier_list(def);
}
END_TEST

void oidc_test_metadata_jwks(TCase *retrieve) {
	tcase_add_test(retrieve, test_metadata_jwks_get_forced_refresh);
	tcase_add_test(retrieve, test_metadata_jwks_get_forced_refresh_throttled);
	tcase_add_test(retrieve, test_metadata_jwks_get_failed_refresh_remains_throttled);
	tcase_add_test(retrieve, test_metadata_jwks_get_cache_errors_fail_closed);
	tcase_add_test(retrieve, test_metadata_jwks_get_latest_has_its_own_rate_limit);
	tcase_add_test(retrieve, test_metadata_jwks_get_not_from_unvalidated);
	tcase_add_test(retrieve, test_metadata_jwks_get_forced_refresh_interval_envvar);
	tcase_add_test(retrieve, test_metadata_jwks_get_http_failure);
	tcase_add_test(retrieve, test_metadata_jwks_get_cache_hit);
	tcase_add_test(retrieve, test_metadata_jwks_get_missing_keys);
	tcase_add_test(retrieve, test_metadata_jwks_get_invalid_json);
	tcase_add_test(retrieve, test_metadata_jwks_get_signed_happy);
	tcase_add_test(retrieve, test_metadata_jwks_get_signed_bad_signature);
	tcase_add_test(retrieve, test_metadata_jwks_get_signed_not_a_jwt);
	tcase_add_test(retrieve, test_metadata_jwks_get_signed_cache_other_verifier);
	tcase_add_test(retrieve, test_metadata_jwks_get_signed_cache_not_from_plain);
	tcase_add_test(retrieve, test_metadata_jwks_get_signed_cache_follows_key);
	tcase_add_test(retrieve, test_metadata_jwks_get_signed_without_key);
	tcase_add_test(retrieve, test_metadata_jwks_get_signed_without_key_uses_plain);
	tcase_add_test(retrieve, test_metadata_signed_jwks_uri_keys_global_fallback);
}
