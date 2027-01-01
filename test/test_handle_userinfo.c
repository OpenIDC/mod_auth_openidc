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

/* handle/userinfo.c: the claims from the userinfo endpoint */

#include "test_handle.h"

/*
 * Tests for handle/userinfo.c — drive oidc_userinfo_retrieve_claims /
 * oidc_userinfo_refresh_claims / oidc_userinfo_store_claims against the
 * loopback HTTP server fixture.
 */

START_TEST(test_handle_userinfo_retrieve_no_endpoint) {
	/* fresh provider with no userinfo_endpoint set */
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result = oidc_userinfo_retrieve_claims(r, cfg, provider, "AT", "Bearer", NULL,
							  apr_pstrdup(r->pool, "alice"), &userinfo);
	ck_assert_int_eq(result, FALSE);
	ck_assert_ptr_null(userinfo.claims);
}
END_TEST

START_TEST(test_handle_userinfo_retrieve_no_access_token) {
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, "https://idp.example.com/userinfo");

	oidc_proto_userinfo_response_t userinfo = {0};
	/* without an access token there is nothing to ask */
	apr_byte_t result = oidc_userinfo_retrieve_claims(r, cfg, provider, NULL, "Bearer", NULL,
							  apr_pstrdup(r->pool, "alice"), &userinfo);
	ck_assert_int_eq(result, FALSE);
}
END_TEST

START_TEST(test_handle_userinfo_retrieve_success_no_session) {
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"sub\":\"alice\",\"name\":\"Alice Example\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result = oidc_userinfo_retrieve_claims(r, cfg, provider, "AT", "Bearer", NULL,
							  apr_pstrdup(r->pool, "alice"), &userinfo);
	ck_assert_int_eq(result, TRUE);
	ck_assert_ptr_nonnull(userinfo.claims);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(userinfo.claims, "name")), "Alice Example");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_json_decref(userinfo.claims);
}
END_TEST

START_TEST(test_handle_userinfo_retrieve_failure_no_session) {
	oidc_test_http_response_t resp = {
	    .status_code = 401, .content_type = "application/json", .body = "{\"error\":\"invalid_token\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_proto_userinfo_response_t userinfo = {0};
	/* userinfo call fails and no session is provided => no refresh path */
	apr_byte_t result = oidc_userinfo_retrieve_claims(r, cfg, provider, "AT", "Bearer", NULL,
							  apr_pstrdup(r->pool, "alice"), &userinfo);
	ck_assert_int_eq(result, FALSE);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_handle_userinfo_retrieve_non_401_no_refresh) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-NO-REFRESH");

	/* userinfo endpoint returns a non-401 error (500): the access token is not "expired/invalid",
	 * so the refresh grant must NOT be attempted */
	oidc_test_http_response_t resp = {
	    .status_code = 500, .content_type = "application/json", .body = "{\"error\":\"server_error\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* A dead endpoint and absent FAILED marker prove no refresh was attempted. */
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider,
						 apr_psprintf(r->pool, "http://127.0.0.1:%d/token", free_port));

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result = oidc_userinfo_retrieve_claims(r, cfg, provider, "AT", "Bearer", session, NULL, &userinfo);
	ck_assert_int_eq(result, FALSE);

	char *cached = NULL;
	oidc_cache_get_refresh_token(r, "RT-NO-REFRESH", &cached);
	ck_assert_ptr_null(cached);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* a connectivity error (no HTTP response at all) must not trigger a token refresh */
START_TEST(test_handle_userinfo_retrieve_connectivity_error) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-CONN-ERR");

	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider,
						    apr_psprintf(r->pool, "http://127.0.0.1:%d/userinfo", free_port));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result = oidc_userinfo_retrieve_claims(r, cfg, provider, "AT", "Bearer", session, NULL, &userinfo);
	ck_assert_int_eq(result, FALSE);
	/* the refresh grant was never entered */
	char *cached = NULL;
	oidc_cache_get_refresh_token(r, "RT-CONN-ERR", &cached);
	ck_assert_ptr_null(cached);

	oidc_session_free(r, session);
}
END_TEST

/* a 401 from the userinfo endpoint triggers a token refresh and a successful retry;
 * the id_token "sub" for the retry is taken from the session's id_token claims */
START_TEST(test_handle_userinfo_retrieve_refresh_and_retry) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-RETRY-OK");
	oidc_json_t *idt_claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_idtoken_claims(r, session, idt_claims);

	/* userinfo: first a 401, then success */
	oidc_test_http_response_t ui_responses[2] = {
	    {.status_code = 401, .content_type = "application/json", .body = "{\"error\":\"invalid_token\"}"},
	    {.status_code = 200, .content_type = "application/json", .body = "{\"sub\":\"alice\",\"tier\":\"gold\"}"},
	};
	oidc_test_http_server_t *ui_srv = oidc_test_http_server_start_seq(r->pool, ui_responses, 2);
	ck_assert_ptr_nonnull(ui_srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(ui_srv, r->pool));

	/* token endpoint: hands out a fresh access token for the refresh grant */
	oidc_test_http_response_t tok_resp = {.status_code = 200,
					      .content_type = "application/json",
					      .body = "{\"access_token\":\"AT-FRESHER\",\"token_type\":\"Bearer\","
						      "\"expires_in\":3600}"};
	oidc_test_http_server_t *tok_srv = oidc_test_http_server_start(r->pool, &tok_resp);
	ck_assert_ptr_nonnull(tok_srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(tok_srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result =
	    oidc_userinfo_retrieve_claims(r, cfg, provider, "AT-STALE", "Bearer", session, NULL, &userinfo);
	ck_assert_int_eq(result, TRUE);
	ck_assert_ptr_nonnull(userinfo.claims);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(userinfo.claims, "tier")), "gold");
	ck_assert_int_eq(oidc_test_http_server_request_count(ui_srv), 2);
	/* the retry presented the refreshed access token */
	const oidc_test_http_captured_t *cap = oidc_test_http_server_captured(ui_srv, 1);
	ck_assert_ptr_nonnull(cap);
	const char *auth = apr_table_get(cap->headers, "Authorization");
	ck_assert_ptr_nonnull(auth);
	ck_assert_ptr_nonnull(_oidc_strstr(auth, "AT-FRESHER"));

	oidc_test_http_server_stop(ui_srv);
	oidc_test_http_server_stop(tok_srv);
	oidc_json_decref(idt_claims);
	oidc_json_decref(userinfo.claims);
	oidc_session_free(r, session);
}
END_TEST

/* a 401 whose follow-up token refresh fails yields no claims */
START_TEST(test_handle_userinfo_retrieve_refresh_fails) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-REFRESH-FAILS");

	oidc_test_http_response_t resp = {
	    .status_code = 401, .content_type = "application/json", .body = "{\"error\":\"invalid_token\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider,
						 apr_psprintf(r->pool, "http://127.0.0.1:%d/token", free_port));

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result = oidc_userinfo_retrieve_claims(r, cfg, provider, "AT", "Bearer", session, NULL, &userinfo);
	ck_assert_int_eq(result, FALSE);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* a 401 followed by a successful refresh but a still-failing retry yields no claims */
START_TEST(test_handle_userinfo_retrieve_retry_fails) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-RETRY-FAILS");

	oidc_test_http_response_t ui_responses[2] = {
	    {.status_code = 401, .content_type = "application/json", .body = "{\"error\":\"invalid_token\"}"},
	    {.status_code = 401, .content_type = "application/json", .body = "{\"error\":\"invalid_token\"}"},
	};
	oidc_test_http_server_t *ui_srv = oidc_test_http_server_start_seq(r->pool, ui_responses, 2);
	ck_assert_ptr_nonnull(ui_srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(ui_srv, r->pool));

	oidc_test_http_response_t tok_resp = {.status_code = 200,
					      .content_type = "application/json",
					      .body = "{\"access_token\":\"AT-STILL-BAD\",\"token_type\":\"Bearer\","
						      "\"expires_in\":3600}"};
	oidc_test_http_server_t *tok_srv = oidc_test_http_server_start(r->pool, &tok_resp);
	ck_assert_ptr_nonnull(tok_srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(tok_srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result = oidc_userinfo_retrieve_claims(r, cfg, provider, "AT", "Bearer", session, NULL, &userinfo);
	ck_assert_int_eq(result, FALSE);
	ck_assert_int_eq(oidc_test_http_server_request_count(ui_srv), 2);

	oidc_test_http_server_stop(ui_srv);
	oidc_test_http_server_stop(tok_srv);
	oidc_session_free(r, session);
}
END_TEST

/*
 * a request that is repeated with a DPoP nonce and then gets no answer is not an access token that the provider
 * refused: the 401 was the challenge for the nonce, and the access token is not refreshed for it
 */
START_TEST(test_handle_userinfo_retrieve_dpop_nonce_retry_no_answer) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-DPOP-NONCE");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(
	    oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-dpop#%s/private.pem", oidc_test_srcdir())));

	apr_table_t *nonce_hdrs = apr_table_make(r->pool, 1);
	apr_table_set(nonce_hdrs, "DPoP-Nonce", "server-nonce-1");
	oidc_test_http_response_t resp = {.status_code = 401,
					  .content_type = "application/json",
					  .body = "{\"error\":\"use_dpop_nonce\"}",
					  .extra_headers = nonce_hdrs};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	/* the server answers one request: the second one connects, and waits for an answer until it times out */
	cfg->http_timeout_long.request_timeout = 1;

	/* a dead token endpoint, so that a refresh that is tried leaves the marker of one that failed */
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider,
						 apr_psprintf(r->pool, "http://127.0.0.1:%d/token", free_port));

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result =
	    oidc_userinfo_retrieve_claims(r, cfg, provider, "AT-DPOP", "DPoP", session, NULL, &userinfo);
	ck_assert_int_eq(result, FALSE);
	/* no refresh was tried: one that fails leaves its marker for the refresh token */
	char *cached = NULL;
	oidc_cache_get_refresh_token(r, "RT-DPOP-NONCE", &cached);
	ck_assert_ptr_null(cached);
	ck_assert_int_eq(userinfo.response_code, 0);

	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* a JWT with the given claims, signed with HS256 and the key that the module derives from the client secret */
static char *test_handle_userinfo_sign_hs256(const char *secret, oidc_json_t *payload) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	json_object_update(jwt->payload.value.json, payload);
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/*
 * the request that is repeated after a refresh of the access token is judged by its own answer: the first answer
 * here is a signed JWT (refused with a 401, and for another user), the second one an error in plain JSON. With
 * OIDC_NO_USERINFO_SUB set nothing but the check for an error response stands between that error and the session,
 * and that check is for an answer that is not a JWT: it has to see that the second answer is not one.
 */
START_TEST(test_handle_userinfo_retrieve_retry_after_signed_jwt) {
	const char *secret = "userinfo-signed-response-secret-long";
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-RETRY-JWT");
	oidc_json_t *idt_claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_idtoken_claims(r, session, idt_claims);
	apr_table_set(r->subprocess_env, "OIDC_NO_USERINFO_SUB", "true");

	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_userinfo_signed_response_alg_set(r->pool, provider, "HS256"));
	oidc_json_t *payload = json_pack("{s:s}", "sub", "bob");
	const char *jwt = test_handle_userinfo_sign_hs256(secret, payload);
	oidc_json_decref(payload);
	ck_assert_ptr_nonnull(jwt);

	oidc_test_http_response_t ui_responses[2] = {
	    {.status_code = 401, .content_type = "application/jwt", .body = jwt},
	    {.status_code = 200, .content_type = "application/json", .body = "{\"error\":\"invalid_token\"}"},
	};
	oidc_test_http_server_t *ui_srv = oidc_test_http_server_start_seq(r->pool, ui_responses, 2);
	ck_assert_ptr_nonnull(ui_srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(ui_srv, r->pool));

	oidc_test_http_response_t tok_resp = {.status_code = 200,
					      .content_type = "application/json",
					      .body = "{\"access_token\":\"AT-AFTER-JWT\",\"token_type\":\"Bearer\","
						      "\"expires_in\":3600}"};
	oidc_test_http_server_t *tok_srv = oidc_test_http_server_start(r->pool, &tok_resp);
	ck_assert_ptr_nonnull(tok_srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(tok_srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	oidc_proto_userinfo_response_t userinfo = {0};
	apr_byte_t result =
	    oidc_userinfo_retrieve_claims(r, cfg, provider, "AT-STALE", "Bearer", session, NULL, &userinfo);
	/* both requests were made, the second one with the refreshed access token */
	ck_assert_int_eq(oidc_test_http_server_request_count(ui_srv), 2);
	const oidc_test_http_captured_t *cap = oidc_test_http_server_captured(ui_srv, 1);
	ck_assert_ptr_nonnull(cap);
	ck_assert_ptr_nonnull(_oidc_strstr(apr_table_get(cap->headers, "Authorization"), "AT-AFTER-JWT"));
	/* and the error of the second answer is not taken for the claims of the user */
	ck_assert_int_eq(result, FALSE);
	ck_assert_ptr_null(userinfo.claims);
	ck_assert_ptr_null(userinfo.s_claims);
	ck_assert_ptr_null(userinfo.jwt);
	ck_assert_int_eq(userinfo.response_code, 200);

	oidc_test_http_server_stop(ui_srv);
	oidc_test_http_server_stop(tok_srv);
	oidc_json_decref(idt_claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_store_and_clear_claims) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "name", "Alice");
	oidc_userinfo_store_claims(r, cfg, session, provider, claims, "the-jwt");

	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(stored, "sub")), "alice");
	ck_assert_str_eq(oidc_session_get_userinfo_jwt(r, session), "the-jwt");

	/* passing NULL clears both */
	oidc_userinfo_store_claims(r, cfg, session, provider, NULL, NULL);
	ck_assert_ptr_null(oidc_session_get_userinfo_claims(r, session));
	ck_assert_ptr_null(oidc_session_get_userinfo_jwt(r, session));

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_refresh_no_interval) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	apr_byte_t needs_save = FALSE;
	/* default interval is -1 => no-op, returns TRUE, needs_save untouched */
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, cfg, session, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);

	oidc_session_free(r, session);
}
END_TEST

/* refresh-claims short-circuits: no provider in the session, no userinfo endpoint,
 * and a last-refresh timestamp that is still fresh */
START_TEST(test_handle_userinfo_refresh_claims_short_circuits) {
	oidc_session_t *session = NULL;
	apr_byte_t needs_save = FALSE;

	/* 1: interval set but no issuer in the session => provider resolution fails */
	oidc_session_load(r, &session);
	oidc_session_set_userinfo_refresh_interval(r, session, 1);
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, cfg, session, &needs_save), FALSE);
	ck_assert_int_eq(needs_save, TRUE);
	oidc_session_free(r, session);

	/* 2: provider resolves but has no userinfo endpoint */
	needs_save = FALSE;
	oidc_session_load(r, &session);
	oidc_session_set_userinfo_refresh_interval(r, session, 1);
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, cfg, session, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);
	oidc_session_free(r, session);

	/* 3: endpoint set but the last refresh is inside the interval */
	needs_save = FALSE;
	oidc_session_load(r, &session);
	oidc_session_set_userinfo_refresh_interval(r, session, 3600);
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, "https://idp.example.com/userinfo");
	oidc_session_reset_userinfo_last_refresh(r, session);
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, cfg, session, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);
	oidc_session_free(r, session);
}
END_TEST

/*
 * the provider of the session is looked up when the claims are due, and not for a request in which they are not:
 * a session whose provider cannot be had, here one without an issuer, goes on until they are due
 */
START_TEST(test_handle_userinfo_refresh_not_due_needs_no_provider) {
	oidc_session_t *session = NULL;
	apr_byte_t needs_save = FALSE;

	oidc_session_load(r, &session);
	oidc_session_set_userinfo_refresh_interval(r, session, 3600);
	oidc_session_reset_userinfo_last_refresh(r, session);
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, cfg, session, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);

	/* due: the provider is needed, and that there is none is an error */
	oidc_session_set_userinfo_refresh_interval(r, session, 0);
	apr_sleep(apr_time_from_msec(10));
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, cfg, session, &needs_save), FALSE);
	ck_assert_int_eq(needs_save, TRUE);
	oidc_session_free(r, session);
}
END_TEST

/* the client-cookie session type refuses to pass the userinfo JWT, and a
 * server-cache session without a stored JWT is a silent no-op */
START_TEST(test_handle_userinfo_pass_as_jwt_negatives) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_session_set_userinfo_jwt(r, session, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig-bytes");

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "jwt")));

	/* 1: client-cookie sessions cannot store a userinfo JWT */
	cfg->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_USERINFO_JWT);
	cfg->session_type = OIDC_SESSION_TYPE_SERVER_CACHE;

	/* 2: no JWT stored in the session */
	oidc_session_set_userinfo_jwt(r, session, NULL);
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_USERINFO_JWT);

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

/* "claims" is dispatched to oidc_pass_app_claims and lands as individual claim headers */
START_TEST(test_handle_userinfo_pass_as_claims) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "tier", "gold");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "claims")));

	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	const char *hdr = apr_table_get(r->headers_in, "OIDC_CLAIM_tier");
	ck_assert_ptr_nonnull(hdr);
	ck_assert_str_eq(hdr, "gold");

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

#ifdef USE_LIBJQ
/* OIDCUserInfoClaimsExpr filters the userinfo claims through JQ before passing them */
START_TEST(test_handle_userinfo_pass_as_jq_filter) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "secret", "dont-pass");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "claims")));
	cmd = oidc_test_cmd_get(OIDCUserInfoClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_dir_userinfo_claims_expr_set(cmd, dir_cfg, "{sub: .sub}"));

	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_ptr_nonnull(apr_table_get(r->headers_in, "OIDC_CLAIM_sub"));
	ck_assert_table_unset(r->headers_in, "OIDC_CLAIM_secret");

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

/* a JQ filter whose result is not a JSON object suppresses claim passing altogether */
START_TEST(test_handle_userinfo_pass_as_jq_filter_invalid_result) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "claims")));
	cmd = oidc_test_cmd_get(OIDCUserInfoClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_dir_userinfo_claims_expr_set(cmd, dir_cfg, ".sub"));

	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_unset(r->headers_in, "OIDC_CLAIM_sub");

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST
#endif

/* a positive OIDC_USERINFO_SIGNED_JWT_CACHE_TTL caches the signed JWT for that many seconds */
START_TEST(test_handle_userinfo_pass_as_signed_jwt_fixed_ttl) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *dir = oidc_test_srcdir();
	cmd_parms *key_cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(
	    key_cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir))));

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "signed_jwt")));

	apr_table_set(r->subprocess_env, "OIDC_USERINFO_SIGNED_JWT_CACHE_TTL", "60");
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	apr_table_unset(r->subprocess_env, "OIDC_USERINFO_SIGNED_JWT_CACHE_TTL");

	ck_assert_ptr_nonnull(apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT));

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/* the userinfo passed on as a signed JWT gets a jti from random bytes: when there are none, nothing is passed on,
 * rather than a JWT without the claim */
START_TEST(test_handle_fault_userinfo_signed_jwt) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	cmd_parms *key_cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(
	    key_cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", oidc_test_srcdir()))));
	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "signed_jwt")));

	oidc_test_fault_arm("RAND_bytes", 0, -1);
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 1);
	oidc_test_fault_clear();
	ck_assert_ptr_null(apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT));

	/* nor when it cannot be serialized, or the hash under which it is cached cannot be had */
	const char *names[] = {"cjose_jws_export",
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
			       "EVP_DigestInit_ex",
#endif
			       NULL};
	for (int i = 0; names[i] != NULL; i++) {
		oidc_test_fault_arm(names[i], 0, 1);
		oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
		ck_assert_uint_eq(oidc_test_fault_fired(names[i]), 1);
		oidc_test_fault_clear();
		ck_assert_ptr_null(apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT));
	}

	/* with randomness it is passed on, with a jti */
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	const char *jwt = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(jwt);
	ck_assert_ptr_nonnull(oidc_test_jwt_part_str_get(r->pool, jwt, 1, OIDC_CLAIM_JTI));

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST
#endif

START_TEST(test_handle_userinfo_pass_as_no_claims) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no claims in session: must not crash and must not set headers */
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	oidc_session_free(r, session);
}
END_TEST

/*
 * Additional tests for handle/userinfo.c — exercise the
 * oidc_userinfo_refresh_claims happy path (interval > 0, session ready,
 * loopback userinfo endpoint) and the oidc_userinfo_pass_as dispatcher
 * for the "json" pass-as variant.
 */

START_TEST(test_handle_userinfo_refresh_with_interval) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"sub\":\"alice\",\"email\":\"alice@example.com\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* arm the session so the refresh logic decides to call the userinfo endpoint */
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	oidc_session_set_access_token(r, session, "AT-1");
	oidc_session_set_access_token_type(r, session, "Bearer");
	oidc_session_set_userinfo_refresh_interval(r, session, 60);
	/* last_refresh defaults to 0 => long enough ago to trigger a refresh */

	apr_byte_t needs_save = FALSE;
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, cfg, session, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, TRUE);

	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(stored, "email")), "alice@example.com");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_pass_as_jwt) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* seed the session with both claims and the JWT representation of those claims */
	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_session_set_userinfo_jwt(r, session, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig-bytes");

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "jwt")));

	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	const char *hdr = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_USERINFO_JWT);
	ck_assert_ptr_nonnull(hdr);
	ck_assert_str_eq(hdr, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig-bytes");

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_pass_as_signed_jwt_without_private_keys) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "signed_jwt")));

	/* the test fixture has an empty private_keys array, so signed-JWT creation
	 * silently fails and no header is set (the function is a void, this is its
	 * graceful-degradation path) */
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	ck_assert_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_pass_as_signed_jwt_with_private_keys) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* load test/private.pem so cfg->private_keys holds an RSA signing key with kid "rsa-1" */
	const char *dir = oidc_test_srcdir();
	cmd_parms *key_cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *key_err = oidc_cmd_private_keys_set(
	    key_cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir)));
	ck_assert_msg(key_err == NULL, "could not load private key: %s", key_err);

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "signed_jwt")));

	/* with a private signing key configured, the claims are signed and passed as a compact JWT */
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	const char *hdr = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(hdr);

	/* a compact JWS has exactly two '.' separators (header.payload.signature) */
	const char *dot1 = _oidc_strstr(hdr, ".");
	ck_assert_ptr_nonnull(dot1);
	const char *dot2 = _oidc_strstr(dot1 + 1, ".");
	ck_assert_ptr_nonnull(dot2);

	/* confirm it was signed with the configured RSA key; parse the header via
	 * oidc_jose_jwt_header_peek rather than substring-matching the serialized JSON,
	 * whose whitespace (e.g. the space after the colon) differs across cjose versions */
	char *alg = NULL, *kid = NULL;
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, hdr, &alg, NULL, &kid));
	ck_assert_str_eq(alg, "RS256");
	ck_assert_str_eq(kid, "rsa-1");

	/* decode the payload and confirm the userinfo claim plus the synthesized iss/exp claims */
	char *dec_pl = NULL;
	ck_assert_int_gt(
	    oidc_util_base64url_decode(r->pool, &dec_pl, apr_pstrmemdup(r->pool, dot1 + 1, dot2 - (dot1 + 1))), 0);
	ck_assert_ptr_nonnull(_oidc_strstr(dec_pl, "\"sub\":\"alice\""));
	ck_assert_ptr_nonnull(_oidc_strstr(dec_pl, "\"iss\":\"https://idp.example.com\""));
	ck_assert_ptr_nonnull(_oidc_strstr(dec_pl, "\"exp\""));

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

/*
 * the issuer of the signed JWT is the provider that the user logged in at, which the session holds. It was the
 * issuer in the configuration of the server, which is there only for a single provider that is configured with
 * its issuer: with a directory of providers, and with a provider whose metadata is retrieved from its URL, the
 * JWT had no "iss" claim at all.
 */
START_TEST(test_handle_userinfo_pass_as_signed_jwt_issuer_of_session) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	const char *configured = apr_pstrdup(r->pool, oidc_cfg_provider_issuer_get(provider));

	const char *dir = oidc_test_srcdir();
	cmd_parms *key_cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *key_err = oidc_cmd_private_keys_set(
	    key_cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir)));
	ck_assert_msg(key_err == NULL, "could not load private key: %s", key_err);

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_session_set_issuer(r, session, "https://op.of.the.session.example.org");

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "signed_jwt")));

	/* no issuer in the configuration, as with a metadata directory: the one of the session */
	provider->issuer = NULL;
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	const char *hdr = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(hdr);
	const char *iss = oidc_test_jwt_part_str_get(r->pool, hdr, 1, OIDC_CLAIM_ISS);
	ck_assert_msg(iss != NULL, "the signed JWT has no \"iss\" claim");
	ck_assert_str_eq(iss, "https://op.of.the.session.example.org");

	/* a session that has no issuer gets the one of the configuration, as it did */
	provider->issuer = (char *)configured;
	oidc_session_set_issuer(r, session, NULL);
	apr_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	hdr = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(hdr);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, hdr, 1, OIDC_CLAIM_ISS), configured);

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_pass_as_signed_jwt_cached) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *dir = oidc_test_srcdir();
	cmd_parms *key_cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *key_err = oidc_cmd_private_keys_set(
	    key_cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir)));
	ck_assert_msg(key_err == NULL, "could not load private key: %s", key_err);

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "signed_jwt")));

	/* a non-negative cache TTL makes the signed JWT eligible for caching; "0" derives the
	 * cache expiry from the JWT "exp" claim */
	apr_table_set(r->subprocess_env, "OIDC_USERINFO_SIGNED_JWT_CACHE_TTL", "0");

	/* first pass: cache miss => sign + serialize + store in the cache */
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	const char *first = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(first);
	first = apr_pstrdup(r->pool, first);

	/* second pass with identical claims: cache hit => the exact same serialized JWT is returned */
	apr_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	const char *second = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(second);
	ck_assert_str_eq(first, second);

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_pass_as_json) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* seed the session with userinfo claims and configure the dir to pass them as a JSON header */
	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "groups", "admins");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, "json"));

	/* must not crash and must populate the OIDC_userinfo_json header on r->headers_in */
	oidc_userinfo_pass_as(r, cfg, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	const char *hdr = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_USERINFO_JSON);
	ck_assert_ptr_nonnull(hdr);
	ck_assert_msg(_oidc_strstr(hdr, "\"sub\":\"alice\"") != NULL,
		      "JSON-encoded userinfo should be passed as a header");

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

void oidc_test_handle_userinfo(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "userinfo", 30);
	tcase_add_test(tc, test_handle_userinfo_retrieve_no_endpoint);
	tcase_add_test(tc, test_handle_userinfo_retrieve_no_access_token);
	tcase_add_test(tc, test_handle_userinfo_retrieve_success_no_session);
	tcase_add_test(tc, test_handle_userinfo_retrieve_failure_no_session);
	tcase_add_test(tc, test_handle_userinfo_retrieve_non_401_no_refresh);
	tcase_add_test(tc, test_handle_userinfo_store_and_clear_claims);
	tcase_add_test(tc, test_handle_userinfo_refresh_no_interval);
	tcase_add_test(tc, test_handle_userinfo_refresh_with_interval);
	tcase_add_test(tc, test_handle_userinfo_pass_as_no_claims);
	tcase_add_test(tc, test_handle_userinfo_pass_as_jwt);
	tcase_add_test(tc, test_handle_userinfo_pass_as_signed_jwt_without_private_keys);
	tcase_add_test(tc, test_handle_userinfo_pass_as_signed_jwt_with_private_keys);
	tcase_add_test(tc, test_handle_userinfo_pass_as_signed_jwt_issuer_of_session);
	tcase_add_test(tc, test_handle_userinfo_pass_as_signed_jwt_cached);
	tcase_add_test(tc, test_handle_userinfo_pass_as_json);
	tcase_add_test(tc, test_handle_userinfo_retrieve_connectivity_error);
	tcase_add_test(tc, test_handle_userinfo_retrieve_refresh_and_retry);
	tcase_add_test(tc, test_handle_userinfo_retrieve_refresh_fails);
	tcase_add_test(tc, test_handle_userinfo_retrieve_retry_fails);
	tcase_add_test(tc, test_handle_userinfo_retrieve_retry_after_signed_jwt);
	tcase_add_test(tc, test_handle_userinfo_retrieve_dpop_nonce_retry_no_answer);
	tcase_add_test(tc, test_handle_userinfo_refresh_claims_short_circuits);
	tcase_add_test(tc, test_handle_userinfo_refresh_not_due_needs_no_provider);
	tcase_add_test(tc, test_handle_userinfo_pass_as_jwt_negatives);
	tcase_add_test(tc, test_handle_userinfo_pass_as_claims);
#ifdef USE_LIBJQ
	tcase_add_test(tc, test_handle_userinfo_pass_as_jq_filter);
	tcase_add_test(tc, test_handle_userinfo_pass_as_jq_filter_invalid_result);
#endif
	tcase_add_test(tc, test_handle_userinfo_pass_as_signed_jwt_fixed_ttl);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(tc, test_handle_fault_userinfo_signed_jwt);
#endif
}
