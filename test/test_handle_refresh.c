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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

/* handle/refresh.c: refreshing the access token */

#include "test_handle.h"

/*
 * Tests for handle/refresh.c — drive oidc_refresh_token_grant and
 * oidc_refresh_access_token_when_due through their early-exit
 * branches and a happy-path refresh against the loopback server.
 */

START_TEST(test_handle_refresh_grant_no_refresh_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no refresh token stored => FALSE */
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), FALSE);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_grant_success) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "OLD-RT");

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-NEW\",\"token_type\":\"Bearer\","
						  "\"expires_in\":3600,\"refresh_token\":\"NEW-RT\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	char *new_at = NULL, *new_att = NULL, *new_idt = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, &new_at, &new_att, &new_idt), TRUE);
	ck_assert_str_eq(new_at, "AT-NEW");
	ck_assert_str_eq(new_att, "Bearer");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-NEW");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "NEW-RT");

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(_oidc_strstr(cap->body, "grant_type=refresh_token") != NULL, "refresh grant_type sent");
	ck_assert_msg(_oidc_strstr(cap->body, "refresh_token=OLD-RT") != NULL, "old refresh_token sent");

	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_grant_failure) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "BAD-RT");

	oidc_test_http_response_t resp = {
	    .status_code = 400, .content_type = "application/json", .body = "{\"error\":\"invalid_grant\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), FALSE);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* a JSON response that is not an OAuth 2.0 error but has no access token either is a failed refresh */
START_TEST(test_handle_refresh_grant_no_access_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-GATEWAY");
	oidc_session_set_access_token(r, session, "AT-KEEP");
	oidc_session_set_access_token_type(r, session, "Bearer");

	oidc_test_http_response_t resp = {
	    .status_code = 503, .content_type = "application/json", .body = "{\"message\":\"Service unavailable\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), FALSE);
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-KEEP");
	ck_assert_str_eq(oidc_session_get_access_token_type(r, session), "Bearer");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "RT-GATEWAY");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_before_expiry_ttl_negative) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	apr_byte_t needs_save = FALSE;
	/* ttl_minimum < 0 => no-op, returns TRUE */
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, -1, -1, &needs_save), TRUE);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_before_expiry_no_expiry_stored) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	apr_byte_t needs_save = FALSE;
	/* no access_token_expires stored => FALSE */
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 0, -1, &needs_save), FALSE);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_before_expiry_no_refresh_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	/* set expires_in => positive expiry stored */
	oidc_session_set_access_token_expires(r, session, 3600);

	apr_byte_t needs_save = FALSE;
	/* no refresh_token in session => FALSE */
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 0, -1, &needs_save), FALSE);

	oidc_session_free(r, session);
}
END_TEST

/* mirror the (deliberately file-local) refresh-cache lock markers from handle/refresh.c */
#define TEST_REFRESH_LOCK_VALUE "needstobelargerthanafewcharacters"
#define TEST_REFRESH_FAILED_LOCK_VALUE "alsoneedstobelargerthanafewcharactersbutdifferent"

START_TEST(test_handle_refresh_grant_cached_results_clamps_and_id_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a cached grant result with an out-of-int-range expires_in must be clamped, and with
	 * session_max_duration == 0 a valid cached id_token updates the session expiry; "valid"
	 * includes verifiable, so the provider is configured with the key it was signed with */
	oidc_cfg_provider_session_max_duration_set(r->pool, provider, 0);
	const char *secret = "cached-idtoken-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-cr1", secret);
	char *s_json = apr_psprintf(r->pool,
				    "{\"access_token\":\"AT-CACHED\",\"token_type\":\"Bearer\","
				    "\"expires_in\":9999999999999,\"id_token\":\"%s\","
				    "\"refresh_token\":\"RT-CACHED-1b\",\"ts\":%" APR_TIME_T_FMT "}",
				    id_token, apr_time_sec(apr_time_now()));
	oidc_session_set_refresh_token(r, session, "RT-CACHED-1");
	oidc_cache_set_refresh_token(r, "RT-CACHED-1", s_json, apr_time_now() + apr_time_from_sec(30));

	char *new_at = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, &new_at, NULL, NULL), TRUE);
	ck_assert_str_eq(new_at, "AT-CACHED");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "RT-CACHED-1b");
	/* Avoid ck_assert_int_gt: check 0.9.x truncates apr_time_t operands to int. */
	apr_time_t session_expires = oidc_session_get_session_expires(r, session);
	apr_time_t now = apr_time_now();
	ck_assert_msg(session_expires > now,
		      "session expiry (%" APR_TIME_T_FMT ") is not in the future (%" APR_TIME_T_FMT ")",
		      session_expires, now);

	/* a cached result with a garbage id_token and an expires_in below INT_MIN still applies
	 * the access token; the id_token parse failure is only logged */
	s_json = "{\"access_token\":\"AT-CACHED-2\",\"token_type\":\"Bearer\","
		 "\"expires_in\":-9999999999999,\"id_token\":\"not-a-jwt\"}";
	oidc_session_set_refresh_token(r, session, "RT-CACHED-2");
	oidc_cache_set_refresh_token(r, "RT-CACHED-2", s_json, apr_time_now() + apr_time_from_sec(30));
	new_at = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, &new_at, NULL, NULL), TRUE);
	ck_assert_str_eq(new_at, "AT-CACHED-2");

	oidc_session_free(r, session);
}
END_TEST

/* seed the refresh-token cache with a grant result carrying `id_token`, so that
 * oidc_refresh_token_grant applies that id_token without contacting the OP */
static void e2e_refresh_cache_seed(request_rec *r, oidc_session_t *session, const char *rt, const char *id_token) {
	char *s_json = apr_psprintf(r->pool,
				    "{\"access_token\":\"AT-%s\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
				    "\"id_token\":\"%s\",\"refresh_token\":\"%s-next\",\"ts\":%" APR_TIME_T_FMT "}",
				    rt, id_token, rt, apr_time_sec(apr_time_now()));
	oidc_session_set_refresh_token(r, session, rt);
	oidc_cache_set_refresh_token(r, rt, s_json, apr_time_now() + apr_time_from_sec(30));
}

/* a refreshed id_token whose signature verifies against the provider's key is applied:
 * its claims and its serialized form go into the session and it is handed back to the caller */
START_TEST(test_handle_refresh_grant_id_token_validated) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "refresh-idtoken-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *id_token = e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-rv", secret);
	e2e_refresh_cache_seed(r, session, "RT-IDT-OK", id_token);

	char *new_idt = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, &new_idt), TRUE);
	ck_assert_ptr_nonnull(new_idt);
	ck_assert_str_eq(new_idt, id_token);

	const oidc_json_t *claims = oidc_session_get_idtoken_claims(r, session);
	ck_assert_ptr_nonnull(claims);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(claims, OIDC_CLAIM_SUB)), "alice");
	/* store_id_token defaults to on, so the serialized form is persisted too */
	ck_assert_str_eq(oidc_session_get_idtoken(r, session), id_token);

	oidc_session_free(r, session);
}
END_TEST

/* a refreshed id_token that does not verify contributes nothing: not its claims, not its
 * serialized form, and it is not handed back as the caller's new id_token. The grant itself
 * still succeeds - the refreshed access token is unaffected by a bad id_token */
START_TEST(test_handle_refresh_grant_id_token_bad_signature) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_cfg_provider_client_secret_set(r->pool, provider, "refresh-idtoken-secret-long-enough");

	/* signed with a key the provider is not configured with */
	char *id_token = e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "mallory", "nonce-rb",
						"an-entirely-different-secret-key1");
	e2e_refresh_cache_seed(r, session, "RT-IDT-BADSIG", id_token);

	char *new_at = NULL, *new_idt = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, &new_at, NULL, &new_idt), TRUE);
	ck_assert_str_eq(new_at, "AT-RT-IDT-BADSIG");

	ck_assert_ptr_null(new_idt);
	ck_assert_ptr_null(oidc_session_get_idtoken_claims(r, session));
	ck_assert_ptr_null(oidc_session_get_idtoken(r, session));

	oidc_session_free(r, session);
}
END_TEST

/* OpenID Connect Core 1.0 section 12.2: a refreshed id_token must not move an established
 * session to a different subject, however well signed it is */
START_TEST(test_handle_refresh_grant_id_token_sub_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "refresh-idtoken-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* the session was established for "alice" */
	oidc_json_t *prior = oidc_json_object();
	oidc_json_object_set_new(prior, OIDC_CLAIM_SUB, oidc_json_string("alice"));
	oidc_session_set_idtoken_claims(r, session, prior);
	oidc_json_decref(prior);

	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "mallory", "nonce-rs", secret);
	e2e_refresh_cache_seed(r, session, "RT-IDT-SUB", id_token);

	char *new_idt = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, &new_idt), TRUE);
	ck_assert_ptr_null(new_idt);

	/* the claims established at authentication time are retained */
	const oidc_json_t *claims = oidc_session_get_idtoken_claims(r, session);
	ck_assert_ptr_nonnull(claims);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(claims, OIDC_CLAIM_SUB)), "alice");
	ck_assert_ptr_null(oidc_session_get_idtoken(r, session));

	/* the same subject refreshing is applied normally */
	id_token = e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-rs2", secret);
	e2e_refresh_cache_seed(r, session, "RT-IDT-SUB-OK", id_token);
	new_idt = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, &new_idt), TRUE);
	ck_assert_str_eq(new_idt, id_token);

	oidc_session_free(r, session);
}
END_TEST

/* an OP that legitimately issues unsigned id_tokens keeps working across a refresh: section
 * 3.1.3.7 item 6 lets the TLS-protected back-channel stand in for the signature check, and a
 * refresh response is such a back-channel response */
START_TEST(test_handle_refresh_grant_id_token_unsigned) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_jose_error_t err;
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "none");
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("https://idp.example.com"));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string("client_id"));
	oidc_json_object_set_new(jwt->payload.value.json, OIDC_CLAIM_SUB, oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + 600));
	char *id_token = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(id_token);
	oidc_jose_jwt_destroy(jwt);

	e2e_refresh_cache_seed(r, session, "RT-IDT-NONE", id_token);

	char *new_idt = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, &new_idt), TRUE);
	ck_assert_str_eq(new_idt, id_token);
	const oidc_json_t *claims = oidc_session_get_idtoken_claims(r, session);
	ck_assert_ptr_nonnull(claims);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(claims, OIDC_CLAIM_SUB)), "alice");

	/* ... but not when the operator has pinned a real signing algorithm */
	ck_assert_ptr_null(oidc_cfg_provider_id_token_signed_response_alg_set(r->pool, provider, "RS256"));
	e2e_refresh_cache_seed(r, session, "RT-IDT-NONE-PINNED", id_token);
	new_idt = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, &new_idt), TRUE);
	ck_assert_ptr_null(new_idt);

	oidc_session_free(r, session);
}
END_TEST

/* what another caller writes into the refresh token cache while our own refresh request is in flight */
typedef struct e2e_refresh_race_t {
	request_rec *r;
	const char *refresh_token;
	const char *s_json;
} e2e_refresh_race_t;

static void e2e_refresh_race_populate(void *data) {
	const e2e_refresh_race_t *race = data;
	oidc_cache_set_refresh_token(race->r, race->refresh_token, race->s_json,
				     apr_time_now() + apr_time_from_sec(30));
}

/*
 * two callers refresh the same (rotating) refresh token: the other one wins, so the OP refuses our own grant, but the
 * other caller has cached its results by then and those are used instead of failing the request
 */
START_TEST(test_handle_refresh_grant_recovers_concurrent_result) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-RACE");

	/* the other caller writes from the mock server's thread, so it gets a request of its own on a pool of
	 * its own */
	apr_pool_t *pool = NULL;
	ck_assert_int_eq(apr_pool_create(&pool, NULL), APR_SUCCESS);
	request_rec *other = apr_pmemdup(pool, r, sizeof(request_rec));
	other->pool = pool;
	e2e_refresh_race_t race = {.r = other,
				   .refresh_token = "RT-RACE",
				   .s_json = "{\"access_token\":\"AT-OTHER\",\"token_type\":\"Bearer\","
					     "\"expires_in\":3600,\"refresh_token\":\"RT-RACE-2\"}"};

	oidc_test_http_response_t resp = {.status_code = 400,
					  .content_type = "application/json",
					  .body = "{\"error\":\"invalid_grant\"}",
					  .on_request = e2e_refresh_race_populate,
					  .on_request_data = &race};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *new_at = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, &new_at, NULL, NULL), TRUE);
	ck_assert_str_eq(new_at, "AT-OTHER");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "RT-RACE-2");

	/* the refresh token was not locked out: the cache still holds the other caller's results */
	char *s_cached = NULL;
	ck_assert_int_eq(oidc_cache_get_refresh_token(r, "RT-RACE", &s_cached), TRUE);
	ck_assert_str_eq(s_cached, race.s_json);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
	apr_pool_destroy(pool);
}
END_TEST

START_TEST(test_handle_refresh_grant_cache_locks) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a prior failed refresh (failed-lock marker) aborts without contacting the OP */
	oidc_session_set_refresh_token(r, session, "RT-ABORT");
	oidc_cache_set_refresh_token(r, "RT-ABORT", TEST_REFRESH_FAILED_LOCK_VALUE,
				     apr_time_now() + apr_time_from_sec(30));
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), FALSE);

	/* an unparseable cached value falls through to a refresh attempt of our own; with an
	 * unreachable token endpoint that attempt fails */
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, "http://127.0.0.1:1/token");
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_session_set_refresh_token(r, session, "RT-BADJSON");
	oidc_cache_set_refresh_token(r, "RT-BADJSON", "{not-valid-json", apr_time_now() + apr_time_from_sec(30));
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), FALSE);

	/* an in-progress lock marker makes us back off; when it expires (without results having
	 * been populated) we attempt our own refresh, which fails against the dead endpoint */
	oidc_session_set_refresh_token(r, session, "RT-LOCKWAIT");
	oidc_cache_set_refresh_token(r, "RT-LOCKWAIT", TEST_REFRESH_LOCK_VALUE,
				     apr_time_now() + apr_time_from_msec(600));
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), FALSE);

	/* An overlong lock marker exhausts the bounded wait, then the dead endpoint fails our refresh. */
	oidc_session_set_refresh_token(r, session, "RT-LOCKSTUCK");
	oidc_cache_set_refresh_token(r, "RT-LOCKSTUCK", TEST_REFRESH_LOCK_VALUE,
				     apr_time_now() + apr_time_from_sec(30));
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), FALSE);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_before_expiry_due_paths) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	apr_byte_t needs_save = FALSE;

	/* the session must carry an issuer for the provider lookup */
	oidc_session_set_issuer(r, session, "https://idp.example.com");

	/* expiry is far enough out: no refresh needed */
	oidc_session_set_refresh_token(r, session, "RT-NOTDUE");
	oidc_session_set_access_token_expires(r, session, 3600);
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, -1, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);

	/* within the TTL window and the refresh fails against a dead endpoint */
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, "http://127.0.0.1:1/token");
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_session_set_refresh_token(r, session, "RT-DUE-FAIL");
	oidc_session_set_access_token_expires(r, session, 30);
	needs_save = TRUE;
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, -1, &needs_save), FALSE);
	ck_assert_int_eq(needs_save, FALSE);

	/* within the TTL window and the refresh succeeds; a scope returned from the token
	 * endpoint is stored in the session */
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-DUE\",\"token_type\":\"Bearer\","
						  "\"expires_in\":3600,\"refresh_token\":\"RT-DUE-OK2\","
						  "\"scope\":\"openid profile\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");
	oidc_session_set_refresh_token(r, session, "RT-DUE-OK");
	oidc_session_set_access_token_expires(r, session, 30);
	needs_save = FALSE;
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, -1, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, TRUE);
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-DUE");
	ck_assert_str_eq(oidc_session_get_scope(r, session), "openid profile");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* a refresh response without expires_in: the new access token gets the lifetime of the previous one */
START_TEST(test_handle_refresh_grant_no_expires_in) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	apr_byte_t needs_save = FALSE;

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-NOEXP\",\"token_type\":\"Bearer\","
						  "\"refresh_token\":\"RT-NOEXP-2\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	/* obtained 570 seconds ago with a lifetime of 600 seconds: due */
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	oidc_session_set_refresh_token(r, session, "RT-NOEXP");
	oidc_session_set_access_token_last_refresh(r, session, apr_time_now() - apr_time_from_sec(570));
	oidc_session_set_access_token_expires(r, session, 30);
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, -1, &needs_save), TRUE);
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-NOEXP");
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* the timestamps are in seconds: allow for rounding and for a slow run */
	apr_time_t ttl = apr_time_sec(oidc_session_get_access_token_expires(r, session) - apr_time_now());
	ck_assert_msg((ttl > 540) && (ttl <= 601), "unexpected time to live: %" APR_TIME_T_FMT, ttl);

	/* so the next request does not refresh again: nothing listens on the token endpoint any more */
	needs_save = FALSE;
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, -1, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);

	/* without a known lifetime there is nothing to go by and no expiry is made up */
	oidc_session_free(r, session);
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-NOEXP");
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), TRUE);
	ck_assert_msg(oidc_session_get_access_token_expires(r, session) <= 0, "no expiry stored");

	oidc_session_free(r, session);
}
END_TEST

/* the interval trigger: due once the access token is older than the interval, without needing an expiry */
START_TEST(test_handle_refresh_interval_due_paths) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	apr_byte_t needs_save = FALSE;

	oidc_session_set_issuer(r, session, "https://idp.example.com");

	/* no refresh token: fails early, even when not due */
	oidc_session_set_access_token_last_refresh(r, session, apr_time_now());
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, -1, 300, &needs_save), FALSE);

	/* refreshed recently and no expiry stored: not due, and the missing expiry is not an error */
	oidc_session_set_refresh_token(r, session, "RT-INTERVAL");
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, -1, 300, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);

	/* the same with a TTL requirement configured: the interval keeps an unknown expiry from failing */
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, 300, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);

	/* ... whereas the TTL requirement alone still fails on an unknown expiry */
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, -1, &needs_save), FALSE);

	/* older than the interval: due, and the refresh fails against a dead endpoint */
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, "http://127.0.0.1:1/token");
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_session_set_refresh_token(r, session, "RT-INTERVAL-FAIL");
	oidc_session_set_access_token_last_refresh(r, session, apr_time_now() - apr_time_from_sec(301));
	needs_save = TRUE;
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, -1, 300, &needs_save), FALSE);
	ck_assert_int_eq(needs_save, FALSE);

	/* whichever comes first: an expiry far out does not hold back a due interval ... */
	oidc_session_set_refresh_token(r, session, "RT-INTERVAL-FIRST");
	oidc_session_set_access_token_expires(r, session, 3600);
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, 300, &needs_save), FALSE);

	/* ... and a recent refresh does not hold back a due TTL */
	oidc_session_set_refresh_token(r, session, "RT-TTL-FIRST");
	oidc_session_set_access_token_last_refresh(r, session, apr_time_now());
	oidc_session_set_access_token_expires(r, session, 30);
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, 300, &needs_save), FALSE);

	/* neither due */
	oidc_session_set_access_token_expires(r, session, 3600);
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, 300, &needs_save), TRUE);

	/* due and the refresh succeeds: the new access token is stored and the refresh timestamp reset */
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-INTERVAL\",\"token_type\":\"Bearer\","
						  "\"expires_in\":3600,\"refresh_token\":\"RT-INTERVAL-OK2\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");
	oidc_session_set_refresh_token(r, session, "RT-INTERVAL-OK");
	apr_time_t t_old = apr_time_now() - apr_time_from_sec(301);
	oidc_session_set_access_token_last_refresh(r, session, t_old);
	needs_save = FALSE;
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, 60, 300, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, TRUE);
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-INTERVAL");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "RT-INTERVAL-OK2");
	ck_assert_msg(oidc_session_get_access_token_last_refresh(r, session) > t_old, "refresh timestamp reset");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* a session without a refresh timestamp (none stored at login) is due right away */
START_TEST(test_handle_refresh_interval_no_timestamp) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	apr_byte_t needs_save = FALSE;

	oidc_session_set_issuer(r, session, "https://idp.example.com");
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, "http://127.0.0.1:1/token");
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_session_set_refresh_token(r, session, "RT-NO-TS");
	ck_assert_int_eq(oidc_session_get_access_token_last_refresh(r, session), -1);
	ck_assert_int_eq(oidc_refresh_access_token_when_due(r, c, session, -1, 300, &needs_save), FALSE);

	oidc_session_free(r, session);
}
END_TEST

/* make a session pass the checks for the host that it was created for and for its maximum duration */
static void _session_set_valid_for_host(request_rec *r, oidc_session_t *session) {
	oidc_session_set_cookie_domain(r, session, "www.example.com");
	oidc_session_set_session_expires(r, session, apr_time_now() + apr_time_from_sec(3600));
}

START_TEST(test_handle_refresh_request_error_arms) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a return_to URL that fails redirect validation is a hard error */
	r->args = "refresh=https%3A%2F%2Fevil.example.com%2F&access_token=AT-X";
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_INTERNAL_SERVER_ERROR);

	/* matching access_token but no issuer in the session: the provider lookup fails */
	oidc_session_set_access_token(r, session, "AT-1");
	_session_set_valid_for_host(r, session);
	r->args = "refresh=https%3A%2F%2Fwww.example.com%2Fprotected%2F&access_token=AT-1";
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "error_code=session_corruption") != NULL, "session_corruption error reported");

	/* with an issuer but no refresh_token in the session: the grant itself fails */
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "error_code=refresh_failed") != NULL, "refresh_failed error reported");

	oidc_session_free(r, session);
}
END_TEST

/*
 * Additional tests for handle/refresh.c — exercise the
 * oidc_refresh_token_request HTTP handler through its error and
 * happy-path branches.
 */

START_TEST(test_handle_refresh_request_no_return_to) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = "";
	/* no ?refresh=... in args => HTTP_INTERNAL_SERVER_ERROR */
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_request_no_access_token_param) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* valid return_to URL but no ?access_token= => 302 redirect with error_code=no_access_token */
	r->args = "refresh=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "error_code=no_access_token") != NULL, "missing access_token error reported");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_request_session_has_no_access_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = "refresh=https%3A%2F%2Fwww.example.com%2Fprotected%2F&access_token=AT-CLIENT";
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "error_code=no_access_token_exists") != NULL, "missing session AT reported");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_request_access_token_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_access_token(r, session, "AT-SERVER");

	r->args = "refresh=https%3A%2F%2Fwww.example.com%2Fprotected%2F&access_token=AT-OTHER";
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "error_code=no_access_token_match") != NULL, "XSRF mismatch reported");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_request_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-NEW\",\"token_type\":\"Bearer\","
						  "\"expires_in\":3600,\"refresh_token\":\"RT-NEW\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	/* session must carry an issuer (for provider lookup) and a matching access token */
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	oidc_session_set_access_token(r, session, "AT-MATCHING");
	oidc_session_set_refresh_token(r, session, "RT-OLD");
	_session_set_valid_for_host(r, session);

	r->args = "refresh=https%3A%2F%2Fwww.example.com%2Fprotected%2F&access_token=AT-MATCHING";
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	/* on success the Location header is the return_to URL with no error_code appended */
	ck_assert_msg(_oidc_strstr(loc, "error_code=") == NULL, "no error code on the happy path");
	ck_assert_msg(_oidc_strstr(loc, "https://www.example.com/protected/") != NULL, "redirected to return_to");
	/* and the session reflects the refreshed tokens */
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-NEW");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "RT-NEW");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/*
 * the refresh hook is passed the session as the cookie has it: it must refuse one that was created for
 * another host or that is past its maximum duration, as a request to the application is refused,
 * before a token is refreshed for it
 */
START_TEST(test_handle_refresh_request_session_checks) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* nothing listens on the token endpoint: a refresh that is attempted is reported as "refresh_failed" */
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, "http://127.0.0.1:1/token");
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	oidc_session_set_access_token(r, session, "AT-1");
	oidc_session_set_refresh_token(r, session, "RT-1");
	r->args = "refresh=https%3A%2F%2Fwww.example.com%2Fprotected%2F&access_token=AT-1";

	/* a session that was created for another host */
	oidc_session_set_cookie_domain(r, session, "other.example.com");
	oidc_session_set_session_expires(r, session, apr_time_now() + apr_time_from_sec(3600));
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "error_code=cookie_domain_mismatch") != NULL, "cookie domain reported");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-1");
	ck_assert_str_eq(session->remote_user, "alice");

	/* a session without a host is refused in the same way */
	oidc_session_set_cookie_domain(r, session, NULL);
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	loc = apr_table_get(r->headers_out, "Location");
	ck_assert_msg(_oidc_strstr(loc, "error_code=cookie_domain_mismatch") != NULL, "missing cookie domain reported");

	/* a session that is past its maximum duration: it is refused and removed */
	oidc_session_set_cookie_domain(r, session, "www.example.com");
	oidc_session_set_session_expires(r, session, apr_time_now() - apr_time_from_sec(1));
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	loc = apr_table_get(r->headers_out, "Location");
	ck_assert_msg(_oidc_strstr(loc, "error_code=session_expired") != NULL, "expired session reported");
	ck_assert_ptr_null(session->remote_user);

	/* a wrong access token is reported as such, whatever the state of the session: nothing about
	 * the session is told to, or done for, a caller that does not hold the token */
	oidc_session_set_access_token(r, session, "AT-1");
	r->args = "refresh=https%3A%2F%2Fwww.example.com%2Fprotected%2F&access_token=AT-OTHER";
	ck_assert_int_eq(oidc_refresh_token_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	loc = apr_table_get(r->headers_out, "Location");
	ck_assert_msg(_oidc_strstr(loc, "error_code=no_access_token_match") != NULL, "token mismatch comes first");

	oidc_session_free(r, session);
}
END_TEST

/*
 * Additional tests for handle/refresh.c — the cache-hit fast path and the
 * id_token-in-response path that oidc_refresh_token_grant_apply_id_token
 * handles.
 */

START_TEST(test_handle_refresh_grant_cache_hit) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-CACHED");

	/* first call hits the token endpoint and populates the refresh-token cache */
	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"access_token\":\"AT-FRESH\",\"token_type\":\"Bearer\","
		    "\"expires_in\":3600,\"refresh_token\":\"RT-CACHED\",\"scope\":\"openid\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, NULL), TRUE);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* second call must come from the cache; point the token endpoint at a port
	 * with nothing listening so any actual HTTP request would fail */
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider,
						 apr_psprintf(r->pool, "http://127.0.0.1:%d/token", free_port));

	/* the session of a parallel request still has the scope of before the refresh */
	oidc_session_set_scope(r, session, "openid profile");

	char *new_at = NULL, *new_att = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, &new_at, &new_att, NULL), TRUE);
	ck_assert_str_eq(new_at, "AT-FRESH");
	ck_assert_str_eq(new_att, "Bearer");
	ck_assert_str_eq(oidc_session_get_scope(r, session), "openid");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_refresh_grant_with_id_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-IDTOKEN");

	/* Use a clean refresh-cache key so this test always reaches the token endpoint. */
	oidc_cache_set_refresh_token(r, "RT-IDTOKEN", NULL, 0);

	/* the token endpoint also returns an id_token => triggers
	 * oidc_refresh_token_grant_apply_id_token (parse, claims store, expiry update) */
	const char *secret = "refresh-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "n-refresh", secret);

	oidc_test_http_response_t resp = {0};
	resp.status_code = 200;
	resp.content_type = "application/json";
	resp.body = apr_psprintf(r->pool,
				 "{\"access_token\":\"AT-NEW\",\"token_type\":\"Bearer\","
				 "\"expires_in\":3600,\"refresh_token\":\"NEW-RT\",\"id_token\":\"%s\"}",
				 id_token);
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	char *new_id = NULL;
	ck_assert_int_eq(oidc_refresh_token_grant(r, c, session, provider, NULL, NULL, &new_id), TRUE);
	ck_assert_ptr_nonnull(new_id);
	ck_assert_str_eq(new_id, id_token);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

void oidc_test_handle_refresh(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "refresh", 30);
	tcase_add_test(tc, test_handle_refresh_grant_no_refresh_token);
	tcase_add_test(tc, test_handle_refresh_grant_success);
	tcase_add_test(tc, test_handle_refresh_grant_failure);
	tcase_add_test(tc, test_handle_refresh_grant_no_access_token);
	tcase_add_test(tc, test_handle_refresh_grant_no_expires_in);
	tcase_add_test(tc, test_handle_refresh_before_expiry_ttl_negative);
	tcase_add_test(tc, test_handle_refresh_before_expiry_no_expiry_stored);
	tcase_add_test(tc, test_handle_refresh_before_expiry_no_refresh_token);
	tcase_add_test(tc, test_handle_refresh_request_no_return_to);
	tcase_add_test(tc, test_handle_refresh_request_no_access_token_param);
	tcase_add_test(tc, test_handle_refresh_request_session_has_no_access_token);
	tcase_add_test(tc, test_handle_refresh_request_access_token_mismatch);
	tcase_add_test(tc, test_handle_refresh_request_happy_path);
	tcase_add_test(tc, test_handle_refresh_request_session_checks);
	tcase_add_test(tc, test_handle_refresh_grant_cache_hit);
	tcase_add_test(tc, test_handle_refresh_grant_with_id_token);
	tcase_add_test(tc, test_handle_refresh_grant_cached_results_clamps_and_id_token);
	tcase_add_test(tc, test_handle_refresh_grant_id_token_validated);
	tcase_add_test(tc, test_handle_refresh_grant_id_token_bad_signature);
	tcase_add_test(tc, test_handle_refresh_grant_id_token_sub_mismatch);
	tcase_add_test(tc, test_handle_refresh_grant_id_token_unsigned);
	tcase_add_test(tc, test_handle_refresh_grant_cache_locks);
	tcase_add_test(tc, test_handle_refresh_grant_recovers_concurrent_result);
	tcase_add_test(tc, test_handle_refresh_before_expiry_due_paths);
	tcase_add_test(tc, test_handle_refresh_interval_due_paths);
	tcase_add_test(tc, test_handle_refresh_interval_no_timestamp);
	tcase_add_test(tc, test_handle_refresh_request_error_arms);
}
