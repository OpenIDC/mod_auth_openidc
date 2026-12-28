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

#include <stdarg.h>

#include "cache/cache.h"
#include "cfg/cfg_int.h"
#include "cfg/dir.h"
#include "cfg/oauth.h"
#include "check_util.h"
#include "handle/handle.h"
#include "handle/oauth.h"
#include "http/http.h"
#include "http_server.h"
#include "mod_auth_openidc.h"
#include "proto/proto.h"
#include "session/session.h"
#include "state/state.h"
#include "util.h"
#ifdef OIDC_TEST_FAULTS
#include "fault.h"
/* the version of OpenSSL, which the wrappers of fault.c are there for */
#include <openssl/opensslv.h>
#endif
#include "util/html.h"
#include "util/key.h"
#include "util/request_state.h"
#include "util/url.h"
#include "util/util.h"
#include <jansson.h> /* this test builds JSON fixtures with the backend API directly (no longer pulled in via jose/jose.h) */

/* the top-level dispatch entry for OIDCRedirectURI requests lives in
 * mod_auth_openidc.c and has no public header — declare it here so the
 * dispatch tests below can exercise the routing decisions directly */
extern int oidc_redirect_uri_request(request_rec *r, oidc_cfg_t *c, oidc_session_t *session);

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

/*
 * Tests for handle/userinfo.c — drive oidc_userinfo_retrieve_claims /
 * oidc_userinfo_refresh_claims / oidc_userinfo_store_claims against the
 * loopback HTTP server fixture.
 */

START_TEST(test_handle_userinfo_retrieve_no_endpoint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* fresh provider with no userinfo_endpoint set */
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	const char *result = oidc_userinfo_retrieve_claims(r, c, provider, "AT", "Bearer", NULL,
							   apr_pstrdup(r->pool, "alice"), &claims, &userinfo_jwt);
	ck_assert_ptr_null(result);
	ck_assert_ptr_null(claims);
}
END_TEST

START_TEST(test_handle_userinfo_retrieve_no_access_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, "https://idp.example.com/userinfo");

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	/* NULL access_token short-circuits to NULL */
	const char *result = oidc_userinfo_retrieve_claims(r, c, provider, NULL, "Bearer", NULL,
							   apr_pstrdup(r->pool, "alice"), &claims, &userinfo_jwt);
	ck_assert_ptr_null(result);
}
END_TEST

START_TEST(test_handle_userinfo_retrieve_success_no_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"sub\":\"alice\",\"name\":\"Alice Example\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	const char *result = oidc_userinfo_retrieve_claims(r, c, provider, "AT", "Bearer", NULL,
							   apr_pstrdup(r->pool, "alice"), &claims, &userinfo_jwt);
	ck_assert_ptr_nonnull(result);
	ck_assert_ptr_nonnull(claims);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(claims, "name")), "Alice Example");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_handle_userinfo_retrieve_failure_no_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {
	    .status_code = 401, .content_type = "application/json", .body = "{\"error\":\"invalid_token\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	/* userinfo call fails and no session is provided => no refresh path => NULL */
	const char *result = oidc_userinfo_retrieve_claims(r, c, provider, "AT", "Bearer", NULL,
							   apr_pstrdup(r->pool, "alice"), &claims, &userinfo_jwt);
	ck_assert_ptr_null(result);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_handle_userinfo_retrieve_non_401_no_refresh) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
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

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	const char *result =
	    oidc_userinfo_retrieve_claims(r, c, provider, "AT", "Bearer", session, NULL, &claims, &userinfo_jwt);
	ck_assert_ptr_null(result);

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
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_refresh_token(r, session, "RT-CONN-ERR");

	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider,
						    apr_psprintf(r->pool, "http://127.0.0.1:%d/userinfo", free_port));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	const char *result =
	    oidc_userinfo_retrieve_claims(r, c, provider, "AT", "Bearer", session, NULL, &claims, &userinfo_jwt);
	ck_assert_ptr_null(result);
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
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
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

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	const char *result =
	    oidc_userinfo_retrieve_claims(r, c, provider, "AT-STALE", "Bearer", session, NULL, &claims, &userinfo_jwt);
	ck_assert_ptr_nonnull(result);
	ck_assert_ptr_nonnull(claims);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(claims, "tier")), "gold");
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
	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

/* a 401 whose follow-up token refresh fails yields no claims */
START_TEST(test_handle_userinfo_retrieve_refresh_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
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

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	const char *result =
	    oidc_userinfo_retrieve_claims(r, c, provider, "AT", "Bearer", session, NULL, &claims, &userinfo_jwt);
	ck_assert_ptr_null(result);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* a 401 followed by a successful refresh but a still-failing retry yields no claims */
START_TEST(test_handle_userinfo_retrieve_retry_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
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

	oidc_json_t *claims = NULL;
	char *userinfo_jwt = NULL;
	const char *result =
	    oidc_userinfo_retrieve_claims(r, c, provider, "AT", "Bearer", session, NULL, &claims, &userinfo_jwt);
	ck_assert_ptr_null(result);
	ck_assert_int_eq(oidc_test_http_server_request_count(ui_srv), 2);

	oidc_test_http_server_stop(ui_srv);
	oidc_test_http_server_stop(tok_srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_store_and_clear_claims) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "name", "Alice");
	oidc_userinfo_store_claims(r, c, session, provider, claims, "the-jwt");

	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(stored, "sub")), "alice");
	ck_assert_str_eq(oidc_session_get_userinfo_jwt(r, session), "the-jwt");

	/* passing NULL clears both */
	oidc_userinfo_store_claims(r, c, session, provider, NULL, NULL);
	ck_assert_ptr_null(oidc_session_get_userinfo_claims(r, session));
	ck_assert_ptr_null(oidc_session_get_userinfo_jwt(r, session));

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_refresh_no_interval) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	apr_byte_t needs_save = FALSE;
	/* default interval is -1 => no-op, returns TRUE, needs_save untouched */
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, c, session, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);

	oidc_session_free(r, session);
}
END_TEST

/* refresh-claims short-circuits: no provider in the session, no userinfo endpoint,
 * and a last-refresh timestamp that is still fresh */
START_TEST(test_handle_userinfo_refresh_claims_short_circuits) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	apr_byte_t needs_save = FALSE;

	/* 1: interval set but no issuer in the session => provider resolution fails */
	oidc_session_load(r, &session);
	oidc_session_set_userinfo_refresh_interval(r, session, 1);
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, c, session, &needs_save), FALSE);
	ck_assert_int_eq(needs_save, TRUE);
	oidc_session_free(r, session);

	/* 2: provider resolves but has no userinfo endpoint */
	needs_save = FALSE;
	oidc_session_load(r, &session);
	oidc_session_set_userinfo_refresh_interval(r, session, 1);
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, c, session, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);
	oidc_session_free(r, session);

	/* 3: endpoint set but the last refresh is inside the interval */
	needs_save = FALSE;
	oidc_session_load(r, &session);
	oidc_session_set_userinfo_refresh_interval(r, session, 3600);
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, "https://idp.example.com/userinfo");
	oidc_session_reset_userinfo_last_refresh(r, session);
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, c, session, &needs_save), TRUE);
	ck_assert_int_eq(needs_save, FALSE);
	oidc_session_free(r, session);
}
END_TEST

/* the client-cookie session type refuses to pass the userinfo JWT, and a
 * server-cache session without a stored JWT is a silent no-op */
START_TEST(test_handle_userinfo_pass_as_jwt_negatives) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_session_set_userinfo_jwt(r, session, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig-bytes");

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "jwt")));

	/* 1: client-cookie sessions cannot store a userinfo JWT */
	c->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_USERINFO_JWT);
	c->session_type = OIDC_SESSION_TYPE_SERVER_CACHE;

	/* 2: no JWT stored in the session */
	oidc_session_set_userinfo_jwt(r, session, NULL);
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_USERINFO_JWT);

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

/* "claims" is dispatched to oidc_pass_app_claims and lands as individual claim headers */
START_TEST(test_handle_userinfo_pass_as_claims) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "tier", "gold");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "claims")));

	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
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
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "secret", "dont-pass");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "claims")));
	cmd = oidc_test_cmd_get(OIDCUserInfoClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_dir_userinfo_claims_expr_set(cmd, dir_cfg, "{sub: .sub}"));

	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_ptr_nonnull(apr_table_get(r->headers_in, "OIDC_CLAIM_sub"));
	ck_assert_table_unset(r->headers_in, "OIDC_CLAIM_secret");

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

/* a JQ filter whose result is not a JSON object suppresses claim passing altogether */
START_TEST(test_handle_userinfo_pass_as_jq_filter_invalid_result) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "claims")));
	cmd = oidc_test_cmd_get(OIDCUserInfoClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_dir_userinfo_claims_expr_set(cmd, dir_cfg, ".sub"));

	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_unset(r->headers_in, "OIDC_CLAIM_sub");

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST
#endif

/* a positive OIDC_USERINFO_SIGNED_JWT_CACHE_TTL caches the signed JWT for that many seconds */
START_TEST(test_handle_userinfo_pass_as_signed_jwt_fixed_ttl) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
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
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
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
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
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
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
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
		oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
		ck_assert_uint_eq(oidc_test_fault_fired(names[i]), 1);
		oidc_test_fault_clear();
		ck_assert_ptr_null(apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT));
	}

	/* with randomness it is passed on, with a jti */
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	const char *jwt = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(jwt);
	ck_assert_ptr_nonnull(oidc_test_jwt_part_str_get(r->pool, jwt, 1, OIDC_CLAIM_JTI));

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST
#endif

START_TEST(test_handle_userinfo_pass_as_no_claims) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no claims in session: must not crash and must not set headers */
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	oidc_session_free(r, session);
}
END_TEST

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

/*
 * Tests for handle/response.c — cover oidc_response_make_sid_iss_unique,
 * oidc_response_post_preserve_javascript and oidc_response_save_in_session.
 * The two full authorization-response handlers
 * (oidc_response_authorization_redirect / _post) are exercised through their
 * state-mismatch error paths, which is what an unauthenticated direct hit on
 * the redirect URI will trigger.
 */

START_TEST(test_handle_response_make_sid_iss_unique) {
	request_rec *r = oidc_test_request_get();
	char *u = oidc_response_make_sid_iss_unique(r, "sid123", "https://idp.example.com");
	ck_assert_ptr_nonnull(u);
	ck_assert_str_eq(u, "sid123@https://idp.example.com");
}
END_TEST

START_TEST(test_handle_response_post_preserve_disabled_by_default) {
	request_rec *r = oidc_test_request_get();
	/* OIDCPreservePost defaults to off => returns FALSE without inspecting POST data */
	char *js = NULL;
	char *jm = NULL;
	ck_assert_int_eq(oidc_response_post_preserve_javascript(r, "https://www.example.com/protected/", &js, &jm),
			 FALSE);
	ck_assert_ptr_null(js);
	ck_assert_ptr_null(jm);
}
END_TEST

START_TEST(test_handle_response_save_in_session_minimal) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* construct a minimal id_token with the fields oidc_response_save_in_session needs */
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;

	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "id-token-serialized",
	    .id_token_jwt = jwt,
	    .access_token = "access-token",
	    .access_token_type = "Bearer",
	    .expires_in = 3600,
	    .refresh_token = "refresh-token",
	    .scope = "openid profile",
	    .state = "state-1",
	    .original_url = "https://www.example.com/protected/",
	};
	apr_byte_t rc = oidc_response_save_in_session(r, c, session, provider, &response);
	ck_assert_int_eq(rc, TRUE);
	ck_assert_str_eq(session->remote_user, "alice");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "access-token");
	ck_assert_str_eq(oidc_session_get_access_token_type(r, session), "Bearer");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "refresh-token");
	ck_assert_str_eq(oidc_session_get_scope(r, session), "openid profile");
	ck_assert_str_eq(oidc_session_get_issuer(r, session), "https://idp.example.com");
	ck_assert_str_eq(oidc_session_get_original_url(r, session), "https://www.example.com/protected/");
	/* without a sid claim the session is indexed by sub only, never by a sid derived from it */
	ck_assert_ptr_null(session->sid);
	ck_assert_ptr_nonnull(session->sub);
	ck_assert_msg(_oidc_strstr(session->sub, "alice@") != NULL, "sub index should embed sub");

	oidc_jose_jwt_destroy(jwt);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_save_in_session_with_userinfo) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;
	/* embed a sid claim into the id_token payload */
	oidc_json_object_set_new(jwt->payload.value.json, "sid", oidc_json_string("session-id-xyz"));

	oidc_json_t *userinfo = json_pack("{s:s,s:s}", "sub", "alice", "email", "alice@example.com");

	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "id-token",
	    .id_token_jwt = jwt,
	    .userinfo_claims = userinfo,
	    .access_token = "AT",
	    .access_token_type = "Bearer",
	    .expires_in = 600,
	    .scope = "openid",
	    .state = "state-2",
	    .original_url = "https://www.example.com/protected/",
	    .userinfo_jwt = "userinfo-jwt-here",
	};
	apr_byte_t rc = oidc_response_save_in_session(r, c, session, provider, &response);
	ck_assert_int_eq(rc, TRUE);

	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(stored, "email")), "alice@example.com");

	ck_assert_str_eq(oidc_session_get_userinfo_jwt(r, session), "userinfo-jwt-here");
	/* sid should be derived from the SID claim */
	ck_assert_msg(_oidc_strstr(session->sid, "session-id-xyz@") != NULL, "sid should embed the claim");

	oidc_json_decref(userinfo);
	oidc_jose_jwt_destroy(jwt);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_save_in_session_sub_index) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);

	/* an id_token carrying a distinct "sid" and "sub" */
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;
	oidc_json_object_set_new(jwt->payload.value.json, "sid", oidc_json_string("real-sid"));

	/* back-channel logout NOT enabled (default): no secondary "sub" index is created */
	oidc_session_t *s1 = NULL;
	oidc_session_load(r, &s1);
	ck_assert_int_eq(oidc_cfg_provider_backchannel_logout_supported_get(provider), 0);
	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "idt",
	    .id_token_jwt = jwt,
	    .access_token = "AT",
	    .access_token_type = "Bearer",
	    .expires_in = 600,
	    .scope = "openid",
	    .state = "st",
	    .original_url = "https://www.example.com/protected/",
	};
	ck_assert_int_eq(oidc_response_save_in_session(r, c, s1, provider, &response), TRUE);
	ck_assert_msg(_oidc_strstr(s1->sid, "real-sid@") != NULL, "sid is derived from the sid claim");
	ck_assert_ptr_null(s1->sub);
	oidc_session_free(r, s1);

	/* back-channel logout enabled: the session is additionally indexed by "sub" */
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));
	oidc_session_t *s2 = NULL;
	oidc_session_load(r, &s2);
	ck_assert_int_eq(oidc_response_save_in_session(r, c, s2, provider, &response), TRUE);
	ck_assert_ptr_nonnull(s2->sub);
	ck_assert_msg(_oidc_strstr(s2->sub, "alice@") != NULL, "sub index is derived from the sub claim");
	/* and the secondary index resolves to the session uuid in a cache section of its own */
	char *by_sub = NULL;
	oidc_cache_get_sub(r, oidc_response_make_sid_iss_unique(r, "alice", iss), &by_sub);
	ck_assert_str_eq(by_sub, s2->uuid);
	char *by_sid = NULL;
	oidc_cache_get_sid(r, oidc_response_make_sid_iss_unique(r, "alice", iss), &by_sid);
	ck_assert_ptr_null(by_sid);
	oidc_session_free(r, s2);
	oidc_jose_jwt_destroy(jwt);

	/* an id_token without "sid": indexed by "sub" only, never in the sid section, with or without
	 * back-channel logout */
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 0));
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "carol");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;
	oidc_session_t *s3 = NULL;
	oidc_session_load(r, &s3);
	response.remote_user = "carol";
	response.id_token_jwt = jwt;
	ck_assert_int_eq(oidc_response_save_in_session(r, c, s3, provider, &response), TRUE);
	ck_assert_ptr_null(s3->sid);
	ck_assert_str_eq(s3->sub, oidc_response_make_sid_iss_unique(r, "carol", iss));
	by_sub = NULL;
	oidc_cache_get_sub(r, s3->sub, &by_sub);
	ck_assert_str_eq(by_sub, s3->uuid);
	by_sid = NULL;
	oidc_cache_get_sid(r, s3->sub, &by_sid);
	ck_assert_ptr_null(by_sid);
	oidc_session_free(r, s3);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_state_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no state parameter at all => state-mismatch handler, with no default SSO URL => BAD_REQUEST */
	r->args = "";
	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_state_mismatch_with_sso_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* OIDCDefaultURL acts as a fallback for state-mismatch failures => 302 redirect */
	cmd_parms *cmd = oidc_test_cmd_get("OIDCDefaultURL");
	ck_assert_ptr_null(oidc_cmd_default_sso_url_set(cmd, NULL, "https://www.example.com/fallback"));

	r->args = "";
	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://www.example.com/fallback") != NULL, "redirect to OIDCDefaultURL");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_post_non_post_method) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* M_GET is the test fixture default => oidc_http_read_post_params returns FALSE
	 * => oidc_response_authorization_post rejects the malformed request */
	r->method_number = M_GET;
	int rc = oidc_response_authorization_post(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* a form_post authorization response that repeats a security-critical parameter is rejected */
START_TEST(test_handle_response_authorization_post_duplicate_param) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, "state=a&code=x&state=b");
	r->remaining = (apr_size_t)_oidc_strlen(r->args);
	ck_assert_int_eq(oidc_response_authorization_post(r, c, session), HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* a query-mode authorization response that repeats a security-critical parameter is rejected */
START_TEST(test_handle_response_authorization_redirect_duplicate_param) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = apr_pstrdup(r->pool, "code=a&code=b");
	ck_assert_int_eq(oidc_response_authorization_redirect(r, c, session), HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_post_only_response_mode_fragment) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* POST body with only response_mode=fragment is treated as "no real data" =>
	 * the handler returns HTTP_INTERNAL_SERVER_ERROR via the "Invalid Request" path */
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	const char *form = "response_mode=fragment";
	r->args = apr_pstrdup(r->pool, form);
	r->remaining = (apr_size_t)_oidc_strlen(form);

	int rc = oidc_response_authorization_post(r, c, session);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

/* build a state cookie that oidc_response_proto_state_restore will accept, returning
 * the matching state fingerprint that the test must pass via the state query param */
static char *e2e_build_state_cookie(request_rec *r, oidc_cfg_t *c, const char *response_type) {
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "rndnonce");
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, response_type);
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, c, "rndnonce");
	char *cookie = oidc_proto_state_to_cookie(r, c, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "foo=bar; %s=%s; baz=zot", cookie_name, cookie));
	oidc_proto_state_destroy(ps);
	return fingerprint;
}

START_TEST(test_handle_response_authorization_redirect_error_param) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	char *state = e2e_build_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE);
	/* state restoration succeeds; an "error" param is present so the handler maps to authorization_error */
	r->args = apr_psprintf(r->pool, "state=%s&error=invalid_request&error_description=Bad+request",
			       oidc_http_url_encode(r, state));
	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* build an HS256-signed id_token signed with the symmetric key derived from the provider's
 * client_secret, with the standard claims that oidc_proto_validate_idtoken requires */
static char *e2e_sign_idtoken_hs256(request_rec *r, const char *issuer, const char *client_id, const char *sub,
				    const char *nonce, const char *secret) {
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	ck_assert_ptr_nonnull(jwk);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(pool, "HS256");
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(issuer));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string(client_id));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string(sub));
	oidc_json_object_set_new(jwt->payload.value.json, "nonce", oidc_json_string(nonce));
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + 600));
	/* keep payload.iss / .sub / .iat / .exp in sync with the JSON for the validator */
	jwt->payload.iss = apr_pstrdup(pool, issuer);
	jwt->payload.sub = apr_pstrdup(pool, sub);
	jwt->payload.iat = now;
	jwt->payload.exp = now + 600;

	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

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

START_TEST(test_handle_response_authorization_redirect_code_flow_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "code-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	/* the token endpoint is on our loopback server */
	oidc_test_http_response_t resp = {0};
	resp.status_code = 200;
	resp.content_type = "application/json";
	/* build the id_token the token endpoint will return; signed HS256 with the same secret */
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-code", secret);
	resp.body = apr_psprintf(r->pool,
				 "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
				 "\"refresh_token\":\"RT-1\",\"id_token\":\"%s\"}",
				 id_token);
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* proto_state mirrors what oidc_request_auth would have stored: response_type=code,
	 * response_mode=query (matching the default for the redirect handler) and a pkce_state
	 * so the s256 verifier (the default PKCE method) can derive a verifier */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "nonce-code");
	oidc_proto_state_set_state(ps, "s-code");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_CODE);
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	oidc_proto_state_set_pkce_state(ps, "pkce-state-1234567890abcdef1234567890abcdef1234567890ab");
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, c, "nonce-code");
	char *cookie = oidc_proto_state_to_cookie(r, c, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "foo=bar; %s=%s; baz=zot", cookie_name, cookie));
	oidc_proto_state_destroy(ps);

	r->args = apr_psprintf(r->pool, "state=%s&code=the-auth-code", oidc_http_url_encode(r, fingerprint));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_str_eq(loc, "https://www.example.com/protected/index.html");
	/* the token endpoint exchange + id_token validation should have populated the session */
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-1");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "RT-1");

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "code=the-auth-code") != NULL,
		      "token endpoint must be hit with the authorization code");

	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_idtoken_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* configure the provider with a client_secret so the HS256 id_token verification succeeds */
	const char *secret = "shared-secret-for-hs256-verification";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* build a proto_state with response_type=id_token and response_mode=query so the response
	 * mode reported by the redirect handler ("query") lines up with what's in the cookie */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "nonce-1");
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN);
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, c, "nonce-1");
	char *cookie = oidc_proto_state_to_cookie(r, c, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "foo=bar; %s=%s; baz=zot", cookie_name, cookie));
	oidc_proto_state_destroy(ps);

	char *id_token = e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, fingerprint),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_str_eq(loc, "https://www.example.com/protected/index.html");
	ck_assert_ptr_nonnull(r->user);
	/* default OIDCRemoteUserClaim is "sub@" which post-fixes the username with the issuer */
	ck_assert_str_eq(r->user, "alice@idp.example.com");
	/* the session must now reflect the new authentication */
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");
	ck_assert_str_eq(oidc_session_get_issuer(r, session), "https://idp.example.com");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_unknown_response_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* state validates, but the response_type stored in the cookie is unsupported
	 * => oidc_response_flows fails => authorization_error => HTTP_BAD_REQUEST */
	char *state = e2e_build_state_cookie(r, c, "totally_bogus_flow");
	r->args = apr_psprintf(r->pool, "state=%s", oidc_http_url_encode(r, state));
	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* defined further down alongside the logout tests */
static void e2e_post_body(request_rec *r, const char *body);

/* build a state cookie for an implicit/hybrid flow; the extra knobs (prompt,
 * original_method, issuer) parameterize the negative-path variants */
static char *e2e_implicit_state_cookie_mode(request_rec *r, oidc_cfg_t *c, const char *response_type,
					    const char *response_mode, const char *nonce, const char *prompt,
					    const char *original_method, const char *issuer) {
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, nonce);
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, issuer ? issuer : "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, original_method ? original_method : OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, response_type);
	oidc_proto_state_set_response_mode(ps, response_mode);
	if (prompt)
		oidc_proto_state_set_prompt(ps, prompt);
	oidc_proto_state_set_auth_request_params(ps, "custom=param");
	oidc_proto_state_set_path_scope(ps, "openid profile");
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, c, nonce);
	char *cookie = oidc_proto_state_to_cookie(r, c, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "foo=bar; %s=%s; baz=zot", cookie_name, cookie));
	oidc_proto_state_destroy(ps);
	return fingerprint;
}

static char *e2e_implicit_state_cookie(request_rec *r, oidc_cfg_t *c, const char *response_type, const char *nonce,
				       const char *prompt, const char *original_method, const char *issuer) {
	return e2e_implicit_state_cookie_mode(r, c, response_type, OIDC_PROTO_RESPONSE_MODE_QUERY, nonce, prompt,
					      original_method, issuer);
}

/* SHA-256 half hash, base64url-encoded, as used by the c_hash/at_hash claims */
static const char *e2e_half_hash_b64url(request_rec *r, const char *value) {
	oidc_jose_error_t err;
	char *calc = NULL;
	unsigned int calc_len = 0;
	char *out = NULL;
	ck_assert_int_eq(oidc_jose_hash_string(r->pool, "HS256", value, &calc, &calc_len, &err), TRUE);
	ck_assert_int_gt(
	    oidc_util_base64url_encode(r, &out, calc, oidc_jose_hash_length("HS256") / 2, OIDC_BASE64URL_PADDING_STRIP),
	    0);
	return out;
}

/* build an HS256-signed id_token for the hybrid flows: standard claims plus
 * nonce and optional c_hash/at_hash values */
static char *e2e_sign_hybrid_idtoken_handle(request_rec *r, const char *secret, const char *nonce, const char *code,
					    const char *access_token) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("https://idp.example.com"));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string("client_id"));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "nonce", oidc_json_string(nonce));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + 600));
	if (code != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "c_hash",
					 oidc_json_string(e2e_half_hash_b64url(r, code)));
	if (access_token != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "at_hash",
					 oidc_json_string(e2e_half_hash_b64url(r, access_token)));
	jwt->payload.iss = apr_pstrdup(r->pool, "https://idp.example.com");
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.iat = now;
	jwt->payload.exp = now + 600;

	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* hybrid flow "code id_token token": front-channel tokens validated via c_hash/at_hash,
 * arriving fragment-style through the POST entrypoint */
START_TEST(test_handle_response_hybrid_code_idtoken_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "hybrid-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));
	/* session management on: the per-path params/scope from the proto state are persisted */
	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check");

	/* the code is still exchanged at the token endpoint */
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE_IDTOKEN_TOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-hyb1", NULL, NULL, NULL);
	char *id_token = e2e_sign_hybrid_idtoken_handle(r, secret, "nonce-hyb1", "the-code", "AT-hyb1");
	char *body = apr_psprintf(
	    r->pool, "response_mode=fragment&state=%s&code=the-code&id_token=%s&access_token=AT-hyb1&token_type=Bearer",
	    oidc_http_url_encode(r, state), oidc_http_url_encode(r, id_token));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* hybrid flow "code id_token": the access token comes from the token endpoint */
START_TEST(test_handle_response_hybrid_code_idtoken) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "hybrid-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-hyb2\",\"token_type\":\"Bearer\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE_IDTOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-hyb2", NULL, NULL, NULL);
	char *id_token = e2e_sign_hybrid_idtoken_handle(r, secret, "nonce-hyb2", "the-code", NULL);
	char *body = apr_psprintf(r->pool, "response_mode=fragment&state=%s&code=the-code&id_token=%s",
				  oidc_http_url_encode(r, state), oidc_http_url_encode(r, id_token));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-hyb2");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* hybrid flow "code token" carries no id_token in the front channel: when the token
 * endpoint does not return one either, the handler must refuse to authenticate */
START_TEST(test_handle_response_hybrid_code_token_no_idtoken) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "hybrid-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE_TOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-hyb3", NULL, NULL, NULL);
	char *body = apr_psprintf(r->pool,
				  "response_mode=fragment&state=%s&code=the-code&access_token=AT-hyb3"
				  "&token_type=Bearer",
				  oidc_http_url_encode(r, state));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, c, session);
	ck_assert_int_ne(rc, HTTP_MOVED_TEMPORARILY);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* implicit flow "id_token token": no code, no token endpoint call; the access token
 * is presented at the userinfo endpoint and the claims land in the session */
START_TEST(test_handle_response_implicit_idtoken_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "implicit-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	oidc_test_http_response_t ui_resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"sub\":\"alice\",\"tier\":\"gold\"}"};
	oidc_test_http_server_t *ui_srv = oidc_test_http_server_start(r->pool, &ui_resp);
	ck_assert_ptr_nonnull(ui_srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(ui_srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, c, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN_TOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-imp1", NULL, NULL, NULL);
	char *id_token = e2e_sign_hybrid_idtoken_handle(r, secret, "nonce-imp1", NULL, "AT-imp1");
	char *body =
	    apr_psprintf(r->pool, "response_mode=fragment&state=%s&id_token=%s&access_token=AT-imp1&token_type=Bearer",
			 oidc_http_url_encode(r, state), oidc_http_url_encode(r, id_token));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");
	/* the userinfo claims were resolved and stored */
	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(stored, "tier")), "gold");

	(void)oidc_test_http_server_wait(ui_srv);
	oidc_test_http_server_stop(ui_srv);
	oidc_session_free(r, session);
}
END_TEST

/* an expired state (OIDCStateTimeout elapsed) yields the timeout error page */
START_TEST(test_handle_response_state_expired) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	c->state_timeout = 0;
	char *state = e2e_build_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE);
	r->args = apr_psprintf(r->pool, "state=%s&code=the-code", oidc_http_url_encode(r, state));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* an expired state with a default SSO URL configured but overridden via the env var
 * still renders the error page and then redirects to the default SSO URL */
START_TEST(test_handle_response_state_expired_no_default_url_env) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	c->state_timeout = 0;
	c->default_sso_url = apr_pstrdup(r->pool, "/sso");
	apr_table_set(r->subprocess_env, "OIDC_NO_DEFAULT_URL_ON_STATE_TIMEOUT", "1");
	char *state = e2e_build_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE);
	r->args = apr_psprintf(r->pool, "state=%s&code=the-code", oidc_http_url_encode(r, state));

	int rc = oidc_response_authorization_redirect(r, c, session);
	apr_table_unset(r->subprocess_env, "OIDC_NO_DEFAULT_URL_ON_STATE_TIMEOUT");
	/* the state-mismatch handler still sends the user to the default SSO URL */
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);

	oidc_session_free(r, session);
}
END_TEST

/* a state cookie whose recomputed fingerprint does not match the state parameter */
START_TEST(test_handle_response_state_fingerprint_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* serialize a legitimate proto state but store it under a forged state value */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "fp-nonce");
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_CODE);
	oidc_proto_state_set_timestamp_now(ps);
	char *cookie = oidc_proto_state_to_cookie(r, c, ps);
	oidc_proto_state_destroy(ps);
	const char *forged_state = "forged-state-value-1234567890abcdef1234567";
	apr_table_set(r->headers_in, "Cookie",
		      apr_psprintf(r->pool, "%s=%s", oidc_state_cookie_name(r, forged_state), cookie));
	r->args = apr_psprintf(r->pool, "state=%s&code=the-code", oidc_http_url_encode(r, forged_state));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* hybrid "code id_token": the id_token parses but the code exchange fails, so the
 * already-allocated JWT is destroyed on the failure path */
START_TEST(test_handle_response_hybrid_token_endpoint_error) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "hybrid-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	/* the token endpoint refuses the code exchange */
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider,
						 apr_psprintf(r->pool, "http://127.0.0.1:%d/token", free_port));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE_IDTOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-hyb4", NULL, NULL, NULL);
	char *id_token = e2e_sign_hybrid_idtoken_handle(r, secret, "nonce-hyb4", "the-code", NULL);
	char *body = apr_psprintf(r->pool, "response_mode=fragment&state=%s&code=the-code&id_token=%s",
				  oidc_http_url_encode(r, state), oidc_http_url_encode(r, id_token));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, c, session);
	ck_assert_int_ne(rc, HTTP_MOVED_TEMPORARILY);

	oidc_session_free(r, session);
}
END_TEST

/* a plain code flow against a token endpoint that returns no id_token must not authenticate */
START_TEST(test_handle_response_code_flow_no_idtoken) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "code-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	char *state = e2e_build_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE);
	r->args = apr_psprintf(r->pool, "state=%s&code=the-auth-code", oidc_http_url_encode(r, state));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* OIDCRemoteUserClaim names a claim that is not in the id_token */
START_TEST(test_handle_response_remote_user_claim_missing) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "remote-user-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	c->remote_user_claim.claim_name = "no_such_claim";

	char *state = e2e_implicit_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-ru1", NULL, NULL, NULL);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-ru1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* a prompt=none re-authentication that comes back as a different user is refused */
START_TEST(test_handle_response_prompt_none_user_changed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "bob@idp.example.com");

	const char *secret = "prompt-none-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *state = e2e_implicit_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-pn1",
						OIDC_PROTO_PROMPT_NONE, NULL, NULL);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-pn1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_ne(rc, HTTP_MOVED_TEMPORARILY);

	oidc_session_free(r, session);
}
END_TEST

/* prompt=none with no prior session user must establish the new identity, not reject as changed */
START_TEST(test_handle_response_prompt_none_no_prior_user) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = NULL;

	const char *secret = "prompt-none-no-prior-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *state = e2e_implicit_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-pn0",
						OIDC_PROTO_PROMPT_NONE, NULL, NULL);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-pn0", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");

	oidc_session_free(r, session);
}
END_TEST

/* an issuer without an https:// prefix is appended verbatim to the remote user */
START_TEST(test_handle_response_non_https_issuer_postfix) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "plain-issuer-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	oidc_cfg_provider_issuer_set(r->pool, provider, "op.example.org");

	char *state = e2e_implicit_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-iss1", NULL, NULL,
						"op.example.org");
	char *id_token = e2e_sign_idtoken_hs256(r, "op.example.org", "client_id", "alice", "nonce-iss1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@op.example.org");

	oidc_session_free(r, session);
}
END_TEST

/* a preserved form POST is restored through the configured restore template */
START_TEST(test_handle_response_post_restore_template) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "post-restore-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	const char *dir = oidc_test_srcdir();
	c->post_restore_template = apr_psprintf(r->pool, "%s/post_restore.template", dir);

	char *state = e2e_implicit_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-pr1", NULL,
						OIDC_METHOD_FORM_POST, NULL);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-pr1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/* POST preservation: a failed POST read and the preserve-template success leg */
START_TEST(test_handle_response_post_preserve_javascript_legs) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPreservePost);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, dir_cfg, "On"));

	/* an oversized POST body (> 1MB) cannot be read */
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, "a=b");
	r->remaining = (apr_size_t)(1024 * 1024 + 1);
	char *js = NULL;
	char *jm = NULL;
	ck_assert_int_eq(oidc_response_post_preserve_javascript(r, NULL, &js, &jm), FALSE);

	/* a proper form POST rendered through the configured preserve template */
	const char *dir = oidc_test_srcdir();
	c->post_preserve_template = apr_psprintf(r->pool, "%s/post_preserve.template", dir);
	e2e_post_body(r, "field1=value1&field2=value2");
	ck_assert_int_eq(oidc_response_post_preserve_javascript(r, "https://www.example.com/return", &js, &jm), TRUE);
}
END_TEST

/* defined further down alongside the logout tests; used here for the form-post entrypoint tests */
static void e2e_post_body(request_rec *r, const char *body);

START_TEST(test_handle_response_authorization_error_prompt_none) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* build a state whose proto_state carries prompt=none */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "rndnonce");
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_CODE);
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	oidc_proto_state_set_prompt(ps, OIDC_PROTO_PROMPT_NONE);
	oidc_proto_state_set_timestamp_now(ps);
	char *fingerprint = oidc_state_browser_fingerprint(r, c, "rndnonce");
	char *cookie = oidc_proto_state_to_cookie(r, c, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", cookie_name, cookie));
	oidc_proto_state_destroy(ps);

	/* an error response under prompt=none must redirect the parent window to logout rather than
	 * render an error page */
	r->args = apr_psprintf(r->pool, "state=%s&error=login_required&error_description=x",
			       oidc_http_url_encode(r, fingerprint));
	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, OK);
	const char *head = oidc_util_request_state_get(r, "head");
	ck_assert_ptr_nonnull(head);
	ck_assert_msg(_oidc_strstr(head, "session=logout") != NULL,
		      "prompt=none error must redirect the parent window to logout");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_browser_back) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an established session whose stored request-state equals the state in the URL is a browser-back
	 * event: redirect to the original URL without re-processing the authorization response */
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_request_state(r, session, "bb-state");
	oidc_session_set_original_url(r, session, "https://www.example.com/protected/page");

	r->args = "state=bb-state&code=whatever";
	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_str_eq(loc, "https://www.example.com/protected/page");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_post_preserve_javascript) {
	request_rec *r = oidc_test_request_get();

	/* enable POST preservation for this location and present a form POST with parameters */
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPreservePost);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, dir_cfg, "On"));
	e2e_post_body(r, "name=alice&grp=admins");

	char *js = NULL;
	char *jm = NULL;
	apr_byte_t rv = oidc_response_post_preserve_javascript(r, "https://www.example.com/protected/", &js, &jm);
	ck_assert_int_eq(rv, TRUE);
	ck_assert_ptr_nonnull(js);
	ck_assert_ptr_nonnull(jm);
	ck_assert_str_eq(jm, "preserveOnLoad()");
	ck_assert_msg(_oidc_strstr(js, "mod_auth_openidc_preserve_post_params") != NULL,
		      "generated javascript must reference the preserve-post session storage");
	ck_assert_msg(_oidc_strstr(js, "name") != NULL, "the POSTed parameters must be embedded in the javascript");
	/* the parameters are joined into one object literal, in POST order, comma-separated without spaces */
	ck_assert_msg(_oidc_strstr(js, "JSON.stringify({ 'name': 'alice','grp': 'admins' })") != NULL,
		      "unexpected preserved-POST object literal in: %s", js);
}
END_TEST

START_TEST(test_handle_response_save_in_session_session_mgmt) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* session management on (check_session_iframe set) + a session_state provided + an explicit cookie domain */
	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check_session");
	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;

	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "id-token",
	    .id_token_jwt = jwt,
	    .session_state = "the-session-state",
	    .state = "state-3",
	    .original_url = "https://www.example.com/protected/",
	};
	apr_byte_t rc = oidc_response_save_in_session(r, c, session, provider, &response);
	ck_assert_int_eq(rc, TRUE);
	ck_assert_str_eq(oidc_session_get_session_state(r, session), "the-session-state");
	ck_assert_str_eq(oidc_session_get_cookie_domain(r, session), "www.example.com");

	oidc_jose_jwt_destroy(jwt);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_save_in_session_no_session_state) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* check_session_iframe set but no session_state in the response => the "no session_state provided"
	 * branch; session_max_duration==0 => the hard expiry is derived from the id_token exp claim */
	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check_session");
	oidc_cfg_provider_session_max_duration_set(r->pool, provider, 0);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;

	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "id-token",
	    .id_token_jwt = jwt,
	    .state = "state-4",
	    .original_url = "https://www.example.com/protected/",
	};
	apr_byte_t rc = oidc_response_save_in_session(r, c, session, provider, &response);
	ck_assert_int_eq(rc, TRUE);
	ck_assert(oidc_session_get_session_expires(r, session) == apr_time_from_sec(jwt->payload.exp));
	ck_assert_ptr_null(oidc_session_get_session_state(r, session));
	ck_assert_str_eq(session->remote_user, "alice");

	oidc_jose_jwt_destroy(jwt);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_state_restore_no_cookie) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a (non-empty) state with no matching state cookie => proto-state restore fails in
	 * oidc_response_proto_state_restore; with a pre-existing error in the environment and no default
	 * SSO URL the mismatch handler short-circuits to 400 */
	apr_table_set(r->subprocess_env, OIDC_ERROR_ENVVAR, "earlier error");
	r->args = "state=no-such-cookie";
	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_finish_form_post_restore) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "shared-secret-for-hs256-verification";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* same as the id_token happy path but with original_method=form_post: instead of a 302 the handler
	 * must return an HTML page that restores and re-POSTs the preserved form data */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "nonce-fp");
	oidc_proto_state_set_state(ps, "s-fp");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/form-target");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_FORM_POST);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN);
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, c, "nonce-fp");
	char *cookie = oidc_proto_state_to_cookie(r, c, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", cookie_name, cookie));
	oidc_proto_state_destroy(ps);

	char *id_token = e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-fp", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, fingerprint),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, c, session);
	ck_assert_int_eq(rc, OK);
	const char *head = oidc_util_request_state_get(r, "head");
	ck_assert_ptr_nonnull(head);
	ck_assert_msg(_oidc_strstr(head, "mod_auth_openidc_preserve_post_params") != NULL,
		      "form_post finish must emit the POST-restore javascript");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_post_state_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a real form POST with parameters reaches oidc_response_process through the POST entrypoint; the
	 * state has no matching cookie so it ends in a state-mismatch 400 */
	e2e_post_body(r, "state=no-cookie&code=abc");
	int rc = oidc_response_authorization_post(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/*
 * Tests for handle/discovery.c — cover the is_discovery_response classifier
 * and the request-side branches that don't require a configured metadata
 * directory or upstream OP.
 */

START_TEST(test_handle_is_discovery_response) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* the default args have neither iss nor disc_user => FALSE */
	ck_assert_int_eq(oidc_discovery_is_response(r, c), FALSE);

	/* iss parameter present => TRUE */
	r->args = "iss=https%3A%2F%2Fidp.example.com";
	ck_assert_int_eq(oidc_discovery_is_response(r, c), TRUE);

	/* disc_user parameter present => TRUE */
	r->args = "disc_user=alice%40example.com";
	ck_assert_int_eq(oidc_discovery_is_response(r, c), TRUE);
}
END_TEST

START_TEST(test_handle_discovery_request_external_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* configure an external discovery handler via the dir cmd */
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCDiscoverURL);
	ck_assert_ptr_null(oidc_cmd_dir_discover_url_set(cmd, dir_cfg, "https://disco.example.com/select"));

	int rc = oidc_discovery_request(r, c);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://disco.example.com/select?") != NULL,
		      "should redirect to the configured discovery handler");
	/* the target_link_uri/return-to and the callback (redirect_uri) must be present */
	ck_assert_msg(_oidc_strstr(loc, "target_link_uri=") != NULL, "redirect carries target_link_uri");
	ck_assert_msg(_oidc_strstr(loc, "oidc_callback=") != NULL, "redirect carries the callback URI");
}
END_TEST

START_TEST(test_handle_discovery_response_static_provider_redirects) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* iss matches the static provider's issuer and target_link_uri is on our host;
	 * no OIDCMetadataDir is configured so this falls into oidc_discovery_response_static,
	 * which dispatches to oidc_request_authenticate_user -> 302 to the authorization_endpoint */
	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2Fwhatever";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/authorize") != NULL,
		      "redirect must hit the static authorization_endpoint");
}
END_TEST

START_TEST(test_handle_discovery_response_3rd_party_ignores_scopes_and_params) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* Third-party SSO without CSRF proof must ignore Discovery-only request parameters. */
	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2Fwhatever"
		  "&scopes=adminscope"
		  "&auth_request_params=acr_values%3Dweak";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "adminscope") == NULL, "attacker-chosen scope must not reach the OP");
	ck_assert_msg(_oidc_strstr(loc, "acr_values") == NULL,
		      "attacker-chosen authorization request parameter must not reach the OP");
	/* nor may it make the browser POST to the target_link_uri after login */
	ck_assert_ptr_null(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY_CSRF));
}
END_TEST

START_TEST(test_handle_discovery_response_issuer_input_trimmed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* stray whitespace around the user-typed iss value is trimmed before the issuer
	 * match, so the padded value still selects the static provider (it would return
	 * HTTP_INTERNAL_SERVER_ERROR on an issuer mismatch without the trim) */
	r->args = "iss=%20%09https%3A%2F%2Fidp.example.com%20"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2Fwhatever";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/authorize") != NULL,
		      "redirect must hit the static authorization_endpoint");
}
END_TEST

START_TEST(test_handle_discovery_response_static_provider_iss_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* a different iss than the configured static provider's => INTERNAL_SERVER_ERROR */
	r->args = "iss=https%3A%2F%2Fother.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

START_TEST(test_handle_discovery_response_target_link_uri_open_redirect) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* iss is valid but target_link_uri points to a different host => open-redirect rejected */
	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fevil.example.com%2Foops";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

/* point OIDCMetadataDir at a fresh empty temp dir so oidc_discovery_response
 * takes the resolve-issuer (non-static) code path */
static void e2e_discovery_set_empty_metadata_dir(request_rec *r) {
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));
}

/* a user identifier entered on the discovery page that cannot be resolved via
 * URL-based (webfinger) discovery produces a 404 error page; the https://
 * normalization prefix is applied first */
START_TEST(test_handle_discovery_response_user_discovery_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	e2e_discovery_set_empty_metadata_dir(r);

	/* 127.0.0.1:1 => https://127.0.0.1:1 => connection refused */
	r->args = "disc_user=127.0.0.1%3A1"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);
}
END_TEST

/* an account-shaped issuer value (containing "@") triggers account-based
 * (webfinger) discovery; an unresolvable domain produces a 404 error page */
START_TEST(test_handle_discovery_response_account_discovery_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	e2e_discovery_set_empty_metadata_dir(r);

	r->args = "iss=jane%40127.0.0.1%3A1"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);
}
END_TEST

/* Reject a disallowed discovery host before attempting its WebFinger request. */
START_TEST(test_handle_discovery_response_url_based_issuer_not_allowed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	e2e_discovery_set_empty_metadata_dir(r);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCDiscoverIssuersAllowed);
	ck_assert_ptr_null(oidc_cmd_discover_issuers_allowed_set(cmd, NULL, "^https://other\\.example\\.com$"));

	r->args = "disc_user=127.0.0.1%3A1"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_discovery_response_account_based_issuer_not_allowed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	e2e_discovery_set_empty_metadata_dir(r);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCDiscoverIssuersAllowed);
	ck_assert_ptr_null(oidc_cmd_discover_issuers_allowed_set(cmd, NULL, "^https://other\\.example\\.com$"));

	r->args = "iss=jane%40127.0.0.1%3A1"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_discovery_request_with_metadata_dir) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* point OIDCMetadataDir at a fresh temp dir with one provider entry, then
	 * exercise the form-generation branch of oidc_discovery_request */
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));

	/* write minimum-viable provider + client metadata under the temp dir */
	const char *provider_json = "{\"issuer\":\"https://idp.example.com\","
				    "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
				    "\"token_endpoint\":\"https://idp.example.com/token\","
				    "\"jwks_uri\":\"https://idp.example.com/jwks\","
				    "\"response_types_supported\":[\"code\"],"
				    "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}";
	apr_file_t *f = NULL;
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.provider", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	apr_size_t len = (apr_size_t)_oidc_strlen(provider_json);
	apr_file_write(f, provider_json, &len);
	apr_file_close(f);

	const char *client_json = "{\"client_id\":\"rp-test\",\"client_secret\":\"sekret\"}";
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.client", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	len = (apr_size_t)_oidc_strlen(client_json);
	apr_file_write(f, client_json, &len);
	apr_file_close(f);

	int rc = oidc_discovery_request(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_discovery_response_no_target_link_uri_no_sso_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* iss is set so it looks like a discovery response, but there's no target_link_uri
	 * and no OIDCDefaultURL configured => INTERNAL_SERVER_ERROR */
	r->args = "iss=https%3A%2F%2Fidp.example.com";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/* helper: populate a temp OIDCMetadataDir with provider + client metadata */
static void e2e_write_metadata_dir(request_rec *r, const char *jwks_uri) {
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco2");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco2");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));

	const char *provider_json = apr_psprintf(r->pool,
						 "{\"issuer\":\"https://idp.example.com\","
						 "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
						 "\"token_endpoint\":\"https://idp.example.com/token\","
						 "\"jwks_uri\":\"%s\","
						 "\"response_types_supported\":[\"code\"],"
						 "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}",
						 jwks_uri);
	apr_file_t *f = NULL;
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.provider", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	apr_size_t len = (apr_size_t)_oidc_strlen(provider_json);
	apr_file_write(f, provider_json, &len);
	apr_file_close(f);

	const char *client_json = "{\"client_id\":\"rp-test\",\"client_secret\":\"sekret\"}";
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.client", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	len = (apr_size_t)_oidc_strlen(client_json);
	apr_file_write(f, client_json, &len);
	apr_file_close(f);
}

/* a discovery request without an OIDCMetadataDir (used to segfault in apr_dir_open)
 * or with one that cannot be listed has no providers to offer */
START_TEST(test_handle_discovery_request_no_providers) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	c->metadata_dir = NULL;
	ck_assert_int_eq(oidc_discovery_request(r, c), HTTP_UNAUTHORIZED);

	c->metadata_dir = apr_pstrdup(r->pool, "/no-such-metadata-dir");
	ck_assert_int_eq(oidc_discovery_request(r, c), HTTP_UNAUTHORIZED);
}
END_TEST

/* per-path scope/auth-request-params show up in the discovery page form, the provider
 * links and the external discovery redirect; the CSRF cookie honors SameSite=None */
START_TEST(test_handle_discovery_request_path_params) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	e2e_write_metadata_dir(r, "https://idp.example.com/jwks");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPathScope);
	ck_assert_ptr_null(oidc_cmd_dir_path_scope_set(cmd, dir_cfg, "openid profile"));
	cmd = oidc_test_cmd_get(OIDCPathAuthRequestParams);
	ck_assert_ptr_null(oidc_cmd_dir_path_auth_request_params_set(cmd, dir_cfg, "prompt=consent"));
	c->cookie_same_site_discovery_csrf = OIDC_SAMESITE_COOKIE_NONE;

	/* the internal discovery page with the per-path values in links and form */
	ck_assert_int_eq(oidc_discovery_request(r, c), OK);

	/* the external discovery page with the per-path values as query parameters */
	cmd = oidc_test_cmd_get(OIDCDiscoverURL);
	ck_assert_ptr_null(oidc_cmd_dir_discover_url_set(cmd, dir_cfg, "https://disco.example.com/select"));
	int rc = oidc_discovery_request(r, c);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_ptr_nonnull(_oidc_strstr(loc, "scopes="));
	ck_assert_ptr_nonnull(_oidc_strstr(loc, "auth_request_params="));
}
END_TEST

/* target_link_uri validation: unparsable URLs, a cookie-domain mismatch and
 * cookie-path mismatches */
START_TEST(test_handle_discovery_response_target_link_uri_negatives) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	/* 1: a target_link_uri without a hostname */
	r->args = "iss=https%3A%2F%2Fidp.example.com&target_link_uri=not-a-url";
	ck_assert_int_eq(oidc_discovery_response(r, c), HTTP_UNAUTHORIZED);

	/* 2: a cookie domain that does not cover the target_link_uri host */
	c->cookie_domain = apr_pstrdup(r->pool, "other.example.net");
	r->args = "iss=https%3A%2F%2Fidp.example.com&"
		  "target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	ck_assert_int_eq(oidc_discovery_response(r, c), HTTP_UNAUTHORIZED);
	c->cookie_domain = NULL;

	/* 3: a cookie path that is not a prefix of the target_link_uri path */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookiePath);
	ck_assert_ptr_null(oidc_cmd_dir_cookie_path_set(cmd, dir_cfg, "/app"));
	r->args = "iss=https%3A%2F%2Fidp.example.com&"
		  "target_link_uri=https%3A%2F%2Fwww.example.com%2Fother%2F";
	ck_assert_int_eq(oidc_discovery_response(r, c), HTTP_UNAUTHORIZED);

	/* 4: a prefix that does not end on a path-segment boundary */
	r->args = "iss=https%3A%2F%2Fidp.example.com&"
		  "target_link_uri=https%3A%2F%2Fwww.example.com%2Fappx";
	ck_assert_int_eq(oidc_discovery_response(r, c), HTTP_UNAUTHORIZED);
}
END_TEST

/* a user-initiated discovery response with a valid CSRF cookie/parameter pair, a
 * trailing-slash issuer and a metadata-dir provider proceeds to authentication;
 * an invalid pair is treated as third-party initiated SSO */
START_TEST(test_handle_discovery_response_csrf_and_authenticate) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	e2e_write_metadata_dir(r, "https://idp.example.com/jwks");
	c->default_sso_url = apr_pstrdup(r->pool, "/landing");

	/* a matching CSRF cookie/query pair; the issuer carries a trailing slash and no
	 * target_link_uri is provided so the default SSO URL applies */
	apr_table_set(r->headers_in, "Cookie", "x_csrf=csrf-token-123");
	r->args = "iss=https%3A%2F%2Fidp.example.com%2F&x_csrf=csrf-token-123";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_ptr_nonnull(_oidc_strstr(loc, "https://idp.example.com/authorize"));
	/* ...and records that it passed, so a preserved POST may be restored after login */
	ck_assert_ptr_nonnull(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY_CSRF));

	/* a mismatching pair fails the CSRF check (third-party initiated SSO, no dynamic
	 * registration) but still resolves the (statically registered) provider */
	apr_table_set(r->headers_in, "Cookie", "x_csrf=csrf-token-123");
	apr_table_unset(r->headers_out, "Location");
	r->args = "iss=https%3A%2F%2Fidp.example.com&x_csrf=some-other-value";
	rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
}
END_TEST

/* the test-jwks-uri short-circuit fetches the provider JWKs and returns OK */
START_TEST(test_handle_discovery_response_test_jwks_uri) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"keys\":[]}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_write_metadata_dir(r, oidc_test_http_server_url(srv, r->pool));
	c->default_sso_url = apr_pstrdup(r->pool, "/landing");

	r->args = "iss=https%3A%2F%2Fidp.example.com&test-jwks-uri=1";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, OK);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * Tests for handle/info.c — drive oidc_info_request through the early
 * validation branches and a happy-path JSON response.
 */

START_TEST(test_handle_info_unknown_format) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = "info=xml";
	int rc = oidc_info_request(r, c, session, FALSE);
	ck_assert_int_eq(rc, HTTP_UNSUPPORTED_MEDIA_TYPE);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_info_no_remote_user) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = "info=json";
	/* session->remote_user is NULL by default */
	int rc = oidc_info_request(r, c, session, FALSE);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_info_no_hook_data_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "alice");

	r->args = "info=json";
	/* no OIDCInfoHook directive applied => NOT_FOUND */
	int rc = oidc_info_request(r, c, session, FALSE);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_info_json_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_access_token(r, session, "AT-123");
	oidc_session_set_access_token_type(r, session, "Bearer");

	/* enable two of the info hook fields via the cmd setter */
	cmd_parms *cmd_iat = oidc_test_cmd_get(OIDCInfoHook);
	ck_assert_ptr_null(oidc_cmd_info_hook_data_set(cmd_iat, NULL, OIDC_HOOK_INFO_TIMESTAMP));
	cmd_parms *cmd_user = oidc_test_cmd_get(OIDCInfoHook);
	ck_assert_ptr_null(oidc_cmd_info_hook_data_set(cmd_user, NULL, OIDC_HOOK_INFO_SESSION_REMOTE_USER));

	r->args = "info=json&extend_session=false";
	int rc = oidc_info_request(r, c, session, FALSE);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_info_refresh_access_token_and_full_output) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* enable all the info hook output sections that need session data */
	const char *keys[] = {
	    OIDC_HOOK_INFO_ID_TOKEN,	    OIDC_HOOK_INFO_USER_INFO,	  OIDC_HOOK_INFO_SESSION_EXP,
	    OIDC_HOOK_INFO_SESSION_TIMEOUT, OIDC_HOOK_INFO_SESSION,	  OIDC_HOOK_INFO_REFRESH_TOKEN,
	    OIDC_HOOK_INFO_ACCES_TOKEN_EXP, OIDC_HOOK_INFO_ID_TOKEN_HINT, NULL};
	for (int i = 0; keys[i] != NULL; i++)
		ck_assert_ptr_null(oidc_cmd_info_hook_data_set(oidc_test_cmd_get(OIDCInfoHook), NULL, keys[i]));

	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	oidc_session_set_refresh_token(r, session, "RT-INFO");
	oidc_session_set_access_token(r, session, "AT-OLD");
	oidc_session_set_access_token_expires(r, session, 3600);
	oidc_session_set_idtoken(r, session, "SERIALIZED-ID-TOKEN");
	oidc_json_t *claims = oidc_json_object();
	oidc_json_object_set_new(claims, "sub", oidc_json_string("alice"));
	oidc_session_set_idtoken_claims(r, session, claims);
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_json_decref(claims);

	/* an unparseable refresh interval is ignored; the HTML format response renders */
	r->args = "info=html&access_token_refresh_interval=notanumber&extend_session=false";
	ck_assert_int_eq(oidc_info_request(r, c, session, FALSE), OK);

	/* a recent refresh within the interval: nothing to do, JSON response renders */
	oidc_session_set_access_token_last_refresh(r, session, apr_time_now());
	r->args = "info=json&access_token_refresh_interval=3600&extend_session=false";
	ck_assert_int_eq(oidc_info_request(r, c, session, FALSE), OK);

	/* refresh due but the token endpoint is unreachable */
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, "http://127.0.0.1:1/token");
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_session_set_access_token_last_refresh(r, session, apr_time_from_sec(1));
	r->args = "info=json&access_token_refresh_interval=1&extend_session=false";
	ck_assert_int_eq(oidc_info_request(r, c, session, FALSE), HTTP_INTERNAL_SERVER_ERROR);

	/* refresh due and the token endpoint delivers: the session is updated. Use a fresh
	 * refresh_token - the prior failed attempt above locked "RT-INFO" out of further
	 * refresh attempts for OIDC_REFRESH_CACHE_TTL seconds (see handle/refresh.c) */
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-INFO\",\"token_type\":\"Bearer\","
						  "\"expires_in\":3600,\"refresh_token\":\"RT-INFO-2\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");
	oidc_session_set_refresh_token(r, session, "RT-INFO-FRESH");
	oidc_session_set_access_token_last_refresh(r, session, apr_time_from_sec(1));
	ck_assert_int_eq(oidc_info_request(r, c, session, FALSE), OK);
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-INFO");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_info_refresh_failures_without_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	ck_assert_ptr_null(
	    oidc_cmd_info_hook_data_set(oidc_test_cmd_get(OIDCInfoHook), NULL, OIDC_HOOK_INFO_TIMESTAMP));
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_refresh_token(r, session, "RT-NOISS");

	/* an access-token refresh that is due cannot resolve a provider without an issuer */
	r->args = "info=json&access_token_refresh_interval=1";
	ck_assert_int_eq(oidc_info_request(r, c, session, FALSE), HTTP_INTERNAL_SERVER_ERROR);

	/* same for the userinfo claims refresh on the extend-session path */
	oidc_session_set_userinfo_refresh_interval(r, session, 1);
	r->args = "info=json";
	ck_assert_int_eq(oidc_info_request(r, c, session, FALSE), HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

/*
 * Tests for handle/dpop.c — cover the disabled path, the missing-parameter
 * paths and the case where DPoP creation fails because no private keys are
 * configured.
 */

START_TEST(test_handle_dpop_disabled_by_default) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* OIDCDPoPMode defaults to off => the DPoP API is disabled => rc stays at HTTP_BAD_REQUEST */
	int rc = oidc_dpop_request(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

/*
 * Helper that flips the (otherwise-undirective) DPoP API switch and sets
 * OIDC_DPOP_API_INSECURE so the loopback request_rec doesn't trip the
 * "remote_ip != local_ip" guard (both are NULL in the test fixture, and
 * _oidc_strnatcasecmp(NULL, NULL) deliberately returns -1).
 */
static void e2e_dpop_enable(request_rec *r, oidc_cfg_t *c) {
	c->dpop_api_enabled = 1;
	apr_table_set(r->subprocess_env, "OIDC_DPOP_API_INSECURE", "1");
}

START_TEST(test_handle_dpop_missing_access_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	e2e_dpop_enable(r, c);
	r->args = "";

	int rc = oidc_dpop_request(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_dpop_missing_url_parameter) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	e2e_dpop_enable(r, c);
	/* access_token is supplied but the url is not */
	r->args = "dpop=AT-xyz";

	int rc = oidc_dpop_request(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_dpop_create_fails_without_private_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	e2e_dpop_enable(r, c);
	/* both required params are present, but the test fixture has an empty private_keys array
	 * so oidc_proto_dpop_create cannot sign the proof and returns FALSE */
	r->args = "dpop=AT-xyz&url=https%3A%2F%2Frs.example.com%2Fapi";

	int rc = oidc_dpop_request(r, c);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/*
 * the endpoint hands out proofs bound to this server's key, so it must only ever answer a request
 * that arrived locally; anything else has to be refused rather than proxied for
 */
START_TEST(test_handle_dpop_rejects_non_local_request) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	c->dpop_api_enabled = 1;
	/* without the escape hatch the fixture's request looks remote (remote_ip and local_ip are
	 * both NULL, and _oidc_strnatcasecmp(NULL, NULL) deliberately reports "different") */
	apr_table_unset(r->subprocess_env, "OIDC_DPOP_API_INSECURE");
	r->args = "dpop=AT-xyz&url=https%3A%2F%2Frs.example.com%2Fapi";

	int rc = oidc_dpop_request(r, c);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

/* the "htm" claim out of the payload of a compact-serialized DPoP proof */
static const char *e2e_dpop_proof_htm(request_rec *r, const char *proof) {
	const char *first = _oidc_strstr(proof, ".");
	ck_assert_ptr_nonnull((void *)first);
	const char *second = _oidc_strstr(first + 1, ".");
	ck_assert_ptr_nonnull((void *)second);

	char *payload_b64 = apr_pstrmemdup(r->pool, first + 1, (apr_size_t)(second - (first + 1)));
	char *payload_json = NULL;
	ck_assert_int_gt(oidc_util_base64url_decode(r->pool, &payload_json, payload_b64), 0);

	oidc_json_t *payload = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, payload_json, &payload), TRUE);
	const char *htm = apr_pstrdup(r->pool, oidc_json_string_value(oidc_json_object_get(payload, OIDC_CLAIM_HTM)));
	oidc_json_decref(payload);
	return htm;
}

/* the DPoP proof out of the JSON response body the endpoint sent */
static const char *e2e_dpop_response_proof(request_rec *r) {
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	oidc_json_t *json = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, body, &json), TRUE);
	const char *proof =
	    apr_pstrdup(r->pool, oidc_json_string_value(oidc_json_object_get(json, OIDC_HTTP_HDR_DPOP)));
	oidc_json_decref(json);
	ck_assert_ptr_nonnull((void *)proof);
	return proof;
}

/*
 * the whole point of the endpoint: with a key to sign with it returns a JSON object carrying the
 * proof, for each of the HTTP methods it accepts
 */
START_TEST(test_handle_dpop_returns_proof) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *kerr = oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir));
	ck_assert_msg(kerr == NULL, "could not load private key: %s", kerr);

	e2e_dpop_enable(r, c);

	/* the method defaults to GET when the parameter is absent */
	r->args = "dpop=AT-xyz&url=https%3A%2F%2Frs.example.com%2Fapi";
	ck_assert_int_eq(oidc_dpop_request(r, c), OK);
	const char *proof = e2e_dpop_response_proof(r);
	char *alg = NULL;
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, proof, &alg, NULL, NULL));
	/* PS256 rather than RS256: RFC 9449 prefers the PSS variants for DPoP proofs */
	ck_assert_str_eq(alg, "PS256");
	ck_assert_str_eq(e2e_dpop_proof_htm(r, proof), "GET");

	/* an explicit method reaches the proof upper-cased, and a nonce is accepted alongside it */
	r->args = "dpop=AT-xyz&url=https%3A%2F%2Frs.example.com%2Fapi&method=post&nonce=n-123";
	ck_assert_int_eq(oidc_dpop_request(r, c), OK);
	ck_assert_str_eq(e2e_dpop_proof_htm(r, e2e_dpop_response_proof(r)), "POST");

	/* any other method is passed through verbatim rather than defaulted, which is what makes
	 * "method=PUT" work; note that only GET and POST are matched case-insensitively, so a
	 * lower-case anything-else reaches the "htm" claim as it was given */
	r->args = "dpop=AT-xyz&url=https%3A%2F%2Frs.example.com%2Fapi&method=PUT";
	ck_assert_int_eq(oidc_dpop_request(r, c), OK);
	ck_assert_str_eq(e2e_dpop_proof_htm(r, e2e_dpop_response_proof(r)), "PUT");
}
END_TEST

/*
 * Additional tests for handle/userinfo.c — exercise the
 * oidc_userinfo_refresh_claims happy path (interval > 0, session ready,
 * loopback userinfo endpoint) and the oidc_userinfo_pass_as dispatcher
 * for the "json" pass-as variant.
 */

START_TEST(test_handle_userinfo_refresh_with_interval) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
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
	ck_assert_int_eq(oidc_userinfo_refresh_claims(r, c, session, &needs_save), TRUE);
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
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* seed the session with both claims and the JWT representation of those claims */
	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_session_set_userinfo_jwt(r, session, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig-bytes");

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "jwt")));

	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	const char *hdr = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_USERINFO_JWT);
	ck_assert_ptr_nonnull(hdr);
	ck_assert_str_eq(hdr, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig-bytes");

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_pass_as_signed_jwt_without_private_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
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
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	ck_assert_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_pass_as_signed_jwt_with_private_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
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
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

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

START_TEST(test_handle_userinfo_pass_as_signed_jwt_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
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
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	const char *first = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(first);
	first = apr_pstrdup(r->pool, first);

	/* second pass with identical claims: cache hit => the exact same serialized JWT is returned */
	apr_table_unset(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	const char *second = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_SIGNED_JWT);
	ck_assert_ptr_nonnull(second);
	ck_assert_str_eq(first, second);

	oidc_json_decref(claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_userinfo_pass_as_json) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* seed the session with userinfo claims and configure the dir to pass them as a JSON header */
	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "groups", "admins");
	oidc_session_set_userinfo_claims(r, session, claims);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, "json"));

	/* must not crash and must populate the OIDC_userinfo_json header on r->headers_in */
	oidc_userinfo_pass_as(r, c, session, OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	const char *hdr = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_USERINFO_JSON);
	ck_assert_ptr_nonnull(hdr);
	ck_assert_msg(_oidc_strstr(hdr, "\"sub\":\"alice\"") != NULL,
		      "JSON-encoded userinfo should be passed as a header");

	oidc_json_decref(claims);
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
 * Tests migrated from the legacy test/test.c TST_ASSERT-based suite covering
 * the Require-claim authz worker, remote-user claim mapping, the
 * is-auth-capable heuristics, open-redirect prevention and cookie-domain checks.
 */

/* helper that re-applies the same Require-claim pattern used throughout the legacy tests */
static authz_status _legacy_authz(request_rec *r, oidc_json_t *json, const char *require_args) {
	const void *parsed = NULL;
	ck_assert_ptr_null(oidc_authz_24_parse_config(oidc_test_cmd_get("Require"), require_args, &parsed));
	ck_assert_ptr_nonnull(parsed);
	return oidc_authz_24_worker(r, json, require_args, parsed, oidc_authz_match_claim);
}

/*
 * The specifications of a "Require claim" line are told apart when the configuration is read and each one is
 * evaluated as an expression of its own. The tests below record what a line is evaluated to with a match
 * function that never matches. The expression stubs are a model of httpd: that the result is what httpd makes
 * of these lines was established by comparing two builds of the module in httpd itself.
 */
static apr_array_header_t *_authz_recorded = NULL;

static apr_byte_t _authz_record(request_rec *r, const char *spec, oidc_json_t *claims) {
	(void)claims;
	APR_ARRAY_PUSH(_authz_recorded, const char *) = apr_pstrdup(r->pool, spec);
	return FALSE;
}

/* have a line evaluated that was parsed beforehand, with the match function that records and never matches */
static void _authz_evaluate(request_rec *r, const char *line, const void *parsed) {
	oidc_json_t *claims = oidc_json_object();
	r->user = "dummy";
	_authz_recorded = apr_array_make(r->pool, 4, sizeof(const char *));
	ck_assert_int_eq(oidc_authz_24_worker(r, claims, line, parsed, _authz_record), AUTHZ_DENIED);
	oidc_json_decref(claims);
	/* a line that is denied is added to a list in the request environment, which is copied each time: that
	 * adds up over the thousands of lines that one request is used for here */
	apr_table_unset(r->subprocess_env, "OIDC_AUTHZ_ERROR");
}

/* the words of a line that is evaluated as a whole and split afterwards, which is what a line used to mean */
static const apr_array_header_t *_authz_words(request_rec *r, const char *line) {
	apr_array_header_t *words = apr_array_make(r->pool, 4, sizeof(const char *));
	ap_expr_info_t whole;
	memset(&whole, 0, sizeof(whole));
	whole.filename = line;
	const char *t = ap_expr_str_exec(r, &whole, NULL);
	const char *w = ap_getword_conf(r->pool, &t);
	while (w[0] != '\0') {
		APR_ARRAY_PUSH(words, const char *) = w;
		w = ap_getword_conf(r->pool, &t);
	}
	return words;
}

/* assert that the specifications that were recorded for a line are the expected ones */
static void _authz_assert_recorded(const char *line, const apr_array_header_t *expected) {
	const apr_array_header_t *specs = _authz_recorded;
	ck_assert_msg(specs->nelts == expected->nelts, "\"%s\": %d specifications, expected %d", line, specs->nelts,
		      expected->nelts);
	for (int i = 0; i < specs->nelts; i++)
		ck_assert_msg(
		    _oidc_strcmp(APR_ARRAY_IDX(specs, i, const char *), APR_ARRAY_IDX(expected, i, const char *)) == 0,
		    "\"%s\": specification %d is \"%s\", expected \"%s\"", line, i,
		    APR_ARRAY_IDX(specs, i, const char *), APR_ARRAY_IDX(expected, i, const char *));
}

/* assert that a line is accepted and evaluated to the expected specifications */
static void _authz_assert_specs(request_rec *r, const char *line, const apr_array_header_t *expected) {
	const void *parsed = NULL;
	ck_assert_ptr_null(oidc_authz_24_parse_config(oidc_test_cmd_get("Require"), line, &parsed));
	ck_assert_ptr_nonnull(parsed);
	_authz_evaluate(r, line, parsed);
	_authz_assert_recorded(line, expected);
}

/* assert that a line is evaluated to the given specifications; the list ends with NULL */
static void _authz_assert_specs_are(request_rec *r, const char *line, ...) {
	apr_array_header_t *expected = apr_array_make(r->pool, 4, sizeof(const char *));
	va_list ap;
	va_start(ap, line);
	const char *spec = va_arg(ap, const char *);
	while (spec != NULL) {
		APR_ARRAY_PUSH(expected, const char *) = spec;
		spec = va_arg(ap, const char *);
	}
	va_end(ap);
	_authz_assert_specs(r, line, expected);
}

/* quoting and escape sequences: a line means what it meant when it was split after it was evaluated */
START_TEST(test_handle_authz_specs_quoting) {
	request_rec *r = oidc_test_request_get();

	_authz_assert_specs_are(r, "sub:a sub:b", "sub:a", "sub:b", NULL);
	_authz_assert_specs_are(r, "  sub:a \t sub:b  ", "sub:a", "sub:b", NULL);
	_authz_assert_specs_are(r, "\"name:Hans Jones\" 'dept:Human Resources' sub:a", "name:Hans Jones",
				"dept:Human Resources", "sub:a", NULL);
	_authz_assert_specs_are(r, "\"a\"b c", "a", "b", "c", NULL);
	_authz_assert_specs_are(r, "a\"b c\"", "a\"b", "c\"", NULL);
	_authz_assert_specs_are(r, "\"not closed a b", "not closed a b", NULL);

	/* the expression parser takes a backslash off, so that one for a regular expression is written twice */
	_authz_assert_specs_are(r, "\"email~^alice@example\\\\.com$\"", "email~^alice@example\\.com$", NULL);
	_authz_assert_specs_are(r, "email~^alice@example\\\\.com$", "email~^alice@example\\.com$", NULL);
	_authz_assert_specs_are(r, "\"sub~^user\\\\d+$\"", "sub~^user\\d+$", NULL);
	_authz_assert_specs_are(r, "\"name~\\w+ Jones$\"", "name~w+ Jones$", NULL);
	_authz_assert_specs_are(r, "\"a\\\\\\\\b\"", "a\\b", NULL);

	/* an escape sequence for a space separates two specifications, one for a quote opens or closes one */
	_authz_assert_specs_are(r, "a\\ b", "a", "b", NULL);
	_authz_assert_specs_are(r, "a\\40b a\\tb", "a", "b", "a", "b", NULL);
	_authz_assert_specs_are(r, "\\\"a b\\\" c", "a b", "c", NULL);
	_authz_assert_specs_are(r, "\\42a b\\42 c", "a b", "c", NULL);
	_authz_assert_specs_are(r, "\\47a b\\47 c", "a b", "c", NULL);
	_authz_assert_specs_are(r, "\"a\\\\\\\" b\" c", "a\" b", "c", NULL);
	_authz_assert_specs_are(r, "'a\\\\\\' b' c", "a' b", "c", NULL);
	_authz_assert_specs_are(r, "a\\101b", "aAb", NULL);

	/* an empty specification in quotes ends the list, as an empty word did */
	_authz_assert_specs_are(r, "sub:a \"\" sub:b", "sub:a", NULL);
	_authz_assert_specs_are(r, "", NULL);
	_authz_assert_specs_are(r, "   ", NULL);
	_authz_assert_specs_are(r, NULL, NULL);

	/* text after a NUL character is cut off, a back reference is empty */
	_authz_assert_specs_are(r, "a\\0b c", "a", NULL);
	_authz_assert_specs_are(r, "a $1 b$2 $3\"c d\"", "a", "b", "c d", NULL);
	_authz_assert_specs_are(r, "\\0x y$1\"c d\" \"e\\\\$2\" f\"", "c d", "e\" f", NULL);
}
END_TEST

/* what a variable holds is part of the specification that it is written in */
START_TEST(test_handle_authz_specs_variables) {
	request_rec *r = oidc_test_request_get();

	apr_table_set(r->headers_in, "X-Dept", "sales");
	_authz_assert_specs_are(r, "\"dept:%{HTTP:X-Dept}\" sub:a", "dept:sales", "sub:a", NULL);
	_authz_assert_specs_are(r, "dept:%{HTTP:X-Dept} sub:a", "dept:sales", "sub:a", NULL);
	_authz_assert_specs_are(r, "dept:\\%{HTTP:X-Dept}", "dept:%{HTTP:X-Dept}", NULL);
	/* text after a NUL character is cut off up to the next variable, which an escaped percent does not start */
	_authz_assert_specs_are(r, "a\\0b %{HTTP:X-Dept} c", "asales", "c", NULL);
	_authz_assert_specs_are(r, "a\\0b\\%{HTTP:X-Dept} c", "a", NULL);
	_authz_assert_specs_are(r, "x:%{HTTP:%{HTTP:X-Dept}} \"y %{HTTP:X\\}} z\"", "x:", "y  z", NULL);

	/* whitespace and quotes in it do not start another specification */
	apr_table_set(r->headers_in, "X-Dept", "x\" \"sub~.");
	_authz_assert_specs_are(r, "\"dept:%{HTTP:X-Dept}\" sub:a", "dept:x\" \"sub~.", "sub:a", NULL);
	apr_table_set(r->headers_in, "X-Dept", "x' 'sub~.");
	_authz_assert_specs_are(r, "'dept:%{HTTP:X-Dept}' sub:a", "dept:x' 'sub~.", "sub:a", NULL);
	apr_table_set(r->headers_in, "X-Dept", "x sub~.");
	_authz_assert_specs_are(r, "dept:%{HTTP:X-Dept} sub:a", "dept:x sub~.", "sub:a", NULL);
	apr_table_set(r->headers_in, "X-Dept", "\"sub~.\"");
	_authz_assert_specs_are(r, "%{HTTP:X-Dept} sub:a", "\"sub~.\"", "sub:a", NULL);
	apr_table_set(r->headers_in, "X-Dept", "Human Resources");
	_authz_assert_specs_are(r, "dept:%{HTTP:X-Dept}", "dept:Human Resources", NULL);

	/* a backslash at the end of it does not take the closing quote with it */
	apr_table_set(r->headers_in, "X-Dept", "x\\");
	_authz_assert_specs_are(r, "\"dept:%{HTTP:X-Dept}\" sub:a", "dept:x\\", "sub:a", NULL);
	/* two backslashes in it stand for one, as in any word */
	apr_table_set(r->headers_in, "X-Dept", "a\\\\b");
	_authz_assert_specs_are(r, "\"dept:%{HTTP:X-Dept}\" dept:%{HTTP:X-Dept}", "dept:a\\b", "dept:a\\b", NULL);

	/* one that is empty: a specification without quotes is not there, one in quotes ends the list */
	apr_table_unset(r->headers_in, "X-Dept");
	_authz_assert_specs_are(r, "%{HTTP:X-Dept} sub:a", "sub:a", NULL);
	_authz_assert_specs_are(r, "sub:a \"%{HTTP:X-Dept}\" sub:b", "sub:a", NULL);
	apr_table_set(r->subprocess_env, "HINT", "h1");
	_authz_assert_specs_are(r, "\"uid:%{ENV:HINT}\"", "uid:h1", NULL);
}
END_TEST

/* a line whose variables hold no whitespace, quote or backslash is evaluated to the words that it was split into
 * before */
START_TEST(test_handle_authz_specs_as_before) {
	request_rec *r = oidc_test_request_get();
	static const char *const lines[] = {
	    "sub:user42",
	    "\"email~^alice@example\\\\.com$\"",
	    "\"sub~^user\\\\d+$\"",
	    "\"name~\\w+ Jones$\"",
	    "\"name:Hans Jones\"",
	    "sub:nobody sub:user42",
	    "\"dept:%{HTTP:X-A}\"",
	    "dept:%{HTTP:X-A}",
	    "\"\" sub:user42",
	    "%{HTTP:X-None} sub:user42",
	    "\"%{HTTP:X-None}\" sub:user42",
	    "\"a\"b c",
	    "a\"b c\"",
	    "'a b' \"c d\"",
	    "\"unterminated a b",
	    "a\\ b",
	    "a\\40b",
	    "\"a\\42 b\" c",
	    "\\\"a b\\\"",
	    "a\\\\\\\\b",
	    "\"a\\\\\\\" b\" c",
	    "\"a\\\\\" b",
	    "a\\0b c",
	    "\"a\\0b\" c",
	    "$1\"a b\"",
	    "a $1 b $0",
	    "sub~^a{1,3}$",
	    "x:%{md5:%{HTTP:X-A}} y",
	    "\"x %{HTTP:X-A\\}} y\" z",
	    "$0+\"A|%{HTTP:X-None}\\w",
	    "\",\"\\bx1",
	    "\\'sub^  =\\f''",
	    ")\\134%{nosuchvar}=  x1 \\\"\"\\ '",
	    "%{HTTP:X-B} +$0 a\\101",
	    "\\$ A*$1x1sub%{HTTP:X-A\\}}user\\x",
	    "\"\\}|~",
	    "user $\\f$1%{HTTP:X-B}",
	    "\\42",
	    "=%{HTTP:X-A\\}}A\\42'",
	    "\"%{HTTP:X-A}\t%{HTTP:%{HTTP:X-A}}=\\7\"\"",
	    "\"\\7",
	    "\",",
	    "\\fsub",
	    ").*\\r^)user\\w",
	    "\\d'%{HTTP:X-None}?\",  b+~. \\\"",
	    "\\}% \"\\. (\\ |",
	    ".\\134user*\"\\.%{HTTP:X-A}\\\\%{HTTP:X-B}).\"\\\"a",
	    "(\\\\\\7\"    \"'\"'",
	    "'.",
	    "%{HTTP:X-A\\}}(\"",
	    "'%{HTTP:X-A\\}}:,",
	    "\\%",
	    "'~@aa:'",
	    "-\\\"!%{HTTP:X-None}^\t/",
	    "%{HTTP:X+ \";\\w~",
	    "\\b*' ,",
	    "*\\134\\d\" \"'\\z",
	    "\"~*\\  ,%{HTTP:X-A})   'a",
	    "-!\"\\\\z",
	    "\"$0\\\\z",
	    "\\\".|%{nosuchvar}.*\"",
	    "\\134",
	    "b%{HTTP:X-B}    \\.",
	    "~-;\\%:'\\f?/",
	    "\\nb\\47\"",
	};

	apr_table_set(r->headers_in, "X-A", "alpha");
	apr_table_set(r->headers_in, "X-B", "be.ta");
	for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++)
		_authz_assert_specs(r, lines[i], _authz_words(r, lines[i]));
}
END_TEST

/* make up a line from the given characters */
static const char *_authz_random_line(request_rec *r, unsigned int *seed, const char *alphabet, size_t max) {
	const size_t n = strlen(alphabet);
	*seed = (*seed * 1103515245U) + 12345U;
	const size_t len = (*seed >> 16) % max;
	char *line = apr_pcalloc(r->pool, len + 1);
	for (size_t i = 0; i < len; i++) {
		*seed = (*seed * 1103515245U) + 12345U;
		line[i] = alphabet[(*seed >> 16) % n];
	}
	return line;
}

/* the same for lines that are made up of the characters that tell specifications apart */
START_TEST(test_handle_authz_specs_random) {
	request_rec *r = oidc_test_request_get();
	unsigned int seed = 20261209;
	const void *parsed = NULL;
	int compared = 0;

	/* without a variable: the words that the line was split into before; a line that is refused, for an
	 * escape sequence that the expression parser does not know, was refused before */
	for (int i = 0; i < 4000; i++) {
		const char *line = _authz_random_line(r, &seed, "\\\\\\\\\"\"''  \t$0179a:n.b", 24);
		if (oidc_authz_24_parse_config(oidc_test_cmd_get("Require"), line, &parsed) == NULL) {
			_authz_evaluate(r, line, parsed);
			_authz_assert_recorded(line, _authz_words(r, line));
			compared++;
		}
	}
	ck_assert_int_gt(compared, 3000);

	/* with variables, closed or not: a line that is accepted is evaluated, whatever it holds */
	for (int i = 0; i < 4000; i++) {
		const char *line = _authz_random_line(r, &seed, "\\\\\"' $0%%{{}}a:HTTP", 24);
		if (oidc_authz_24_parse_config(oidc_test_cmd_get("Require"), line, &parsed) == NULL)
			_authz_evaluate(r, line, parsed);
	}
}
END_TEST

/* a claim is matched against the specifications, and a line that cannot be parsed or evaluated matches nothing */
START_TEST(test_handle_authz_specs_match) {
	request_rec *r = oidc_test_request_get();
	const void *parsed = NULL;
	oidc_json_t *claims = NULL;
	r->user = "dummy";
	const char *json = "{\"sub\":\"mallory\",\"dept\":\"none\",\"name\":\"Hans Jones\"}";
	ck_assert_int_eq(oidc_json_decode_object(r, json, &claims), TRUE);

	ck_assert_int_eq(_legacy_authz(r, claims, "sub:alice \"name:Hans Jones\""), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, claims, "sub:alice name:Hans Jones"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, claims, "\"name~^\\\\w+ Jones$\""), AUTHZ_GRANTED);

	/* a value that says more than one thing does not add a specification that matches */
	apr_table_set(r->headers_in, "X-Dept", "none");
	ck_assert_int_eq(_legacy_authz(r, claims, "\"dept:%{HTTP:X-Dept}\""), AUTHZ_GRANTED);
	apr_table_set(r->headers_in, "X-Dept", "x\" \"sub~.");
	ck_assert_int_eq(_legacy_authz(r, claims, "\"dept:%{HTTP:X-Dept}\""), AUTHZ_DENIED);
	apr_table_set(r->headers_in, "X-Dept", "x sub~.");
	ck_assert_int_eq(_legacy_authz(r, claims, "dept:%{HTTP:X-Dept}"), AUTHZ_DENIED);

	/* an empty specification in quotes ends the list before one that would match */
	ck_assert_int_eq(_legacy_authz(r, claims, "\"\" sub:mallory"), AUTHZ_DENIED);

	/* an expression that cannot be evaluated denies, also when a specification before it matches */
	ck_assert_int_eq(_legacy_authz(r, claims, "sub:mallory \"x:%{error:now}\""), AUTHZ_DENIED);

	/* an expression that cannot be parsed is a configuration error: the stubbed parser refuses "#" and an
	 * escape sequence that httpd does not know */
	cmd_parms *cmd = oidc_test_cmd_get("Require");
	ck_assert_ptr_nonnull(oidc_authz_24_parse_config(cmd, "sub:mallory # sub:a", &parsed));
	ck_assert_ptr_nonnull(oidc_authz_24_parse_config(cmd, "sub:mallory \"x:a\\8\"", &parsed));
	/* also in text that is in none of the specifications, because it comes after a NUL character */
	ck_assert_ptr_nonnull(oidc_authz_24_parse_config(cmd, "sub:mallory \\0 \\8", &parsed));
	ck_assert_ptr_nonnull(oidc_authz_24_parse_config(cmd, "\\0\\1234", &parsed));
	ck_assert_ptr_null(parsed);

	/* a line that was not parsed beforehand is split into words as it is */
	ck_assert_int_eq(oidc_authz_24_worker(r, claims, "sub:alice \"name:Hans Jones\"", NULL, oidc_authz_match_claim),
			 AUTHZ_GRANTED);
	ck_assert_int_eq(oidc_authz_24_worker(r, claims, NULL, NULL, oidc_authz_match_claim), AUTHZ_DENIED);

	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_handle_legacy_authz_worker) {
	request_rec *r = oidc_test_request_get();
	r->user = "dummy";

	const char *claims = "{"
			     "\"sub\":\"stef\","
			     "\"areal\":1.1,"
			     "\"anull\":null,"
			     "\"anint\":99,"
			     "\"anegativeint\":-99,"
			     "\"aminusoneint\":-1,"
			     "\"nested\":{\"level1\":{\"level2\":\"hans\"},"
			     "\"nestedarray\":[\"b\",\"c\",true,\"false\",[\"d\",\"e\"]],"
			     "\"somebool\":false},"
			     "\"somearray\":[\"one\",\"two\",\"three\"],"
			     "\"somebool\":false,"
			     "\"sometrue\":true,"
			     "\"realm_access\":{\"roles\":[\"someRole1\",\"someRole2\"]},"
			     "\"resource_access\":{\"someClient\":{\"roles\":[\"someRole3\",\"someRole4\"]}},"
			     "\"https://test.com/pay\":\"alot\","
			     "\"https://company.com/productAccess\":[\"snake2\",\"snake2ref\",\"fxt\"]"
			     "}";
	json_error_t err;
	oidc_json_t *json = json_loads(claims, 0, &err);
	ck_assert_msg(json != NULL, "JSON parsed [%s]", err.text);

	/* simple sub claim — denied / granted */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sub:hans"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sub:stef"), AUTHZ_GRANTED);

	/* nested-dotted-path claims */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1.level2:hans"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray:a"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray:c"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1:a"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim somebool:a"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim somebool.level1:a"), AUTHZ_DENIED);

	/* Keycloak-style role checks */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim realm_access.roles:someRole1"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim resource_access.someClient.roles:someRole4"),
			 AUTHZ_GRANTED);

	/* namespaced (URI-shaped) keys */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim https://test.com/pay:alot"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim https://company.com/productAccess:snake2"),
			 AUTHZ_GRANTED);

	/* PCRE expressions */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1.level2~.an."), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1.level2~zan."), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray~."), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray~.b"), AUTHZ_DENIED);
	/* every string in an array is tried, the first and the ones after it */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray~^b$"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray~^c$"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim email~...$"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sub~...$"), AUTHZ_GRANTED);
	/* repeated evaluation of the same pattern exercises the compiled-pattern cache hit path */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sub~...$"), AUTHZ_GRANTED);

	/* numeric / null comparisons */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim areal:1.1"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anull:null"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim areal:null"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:99"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:100"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anegativeint:-99"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anegativeint:$99"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim aminusoneint:-1"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anull:x"), AUTHZ_DENIED);

	/* true and false are matched by that word only */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sometrue:true"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sometrue:false"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim somebool:false"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim somebool:true"), AUTHZ_DENIED);

	/* a value in an array is matched by its type, but an array in an array is not looked into */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray:true"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray:d"), AUTHZ_DENIED);

	oidc_json_decref(json);
}
END_TEST

/* a line that is denied is added to OIDC_AUTHZ_ERROR, for an error document to tell what was required */
START_TEST(test_handle_authz_error_env) {
	request_rec *r = oidc_test_request_get();
	r->user = "dummy";
	oidc_json_t *json = json_pack("{s:s}", "sub", "alice");

	ck_assert_ptr_null(apr_table_get(r->subprocess_env, "OIDC_AUTHZ_ERROR"));
	ck_assert_int_eq(_legacy_authz(r, json, "sub:bob"), AUTHZ_DENIED);
	ck_assert_table_str(r->subprocess_env, "OIDC_AUTHZ_ERROR", "sub:bob");
	ck_assert_int_eq(_legacy_authz(r, json, "sub:carol email~x"), AUTHZ_DENIED);
	ck_assert_table_str(r->subprocess_env, "OIDC_AUTHZ_ERROR", "sub:bob,sub:carol email~x");

	/* a line that is granted adds nothing */
	ck_assert_int_eq(_legacy_authz(r, json, "sub:alice"), AUTHZ_GRANTED);
	ck_assert_table_str(r->subprocess_env, "OIDC_AUTHZ_ERROR", "sub:bob,sub:carol email~x");

	oidc_json_decref(json);
}
END_TEST

/* the name of a claim may itself contain ":" or "~", so a provider could name a claim "iss:https" and give it the
 * rest of the value that "Require claim iss:https://..." asks for; when the claim that the spec names is there,
 * it alone decides */
START_TEST(test_handle_authz_claim_name_cannot_take_over_value) {
	request_rec *r = oidc_test_request_get();
	oidc_json_t *json = NULL;
	r->user = "dummy";

	/* what a provider other than https://idp.example.com can put in its id_token or userinfo response */
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{"
						 "\"iss\":\"https://rogue.example.net\","
						 "\"iss:https\":\"//idp.example.com\","
						 "\"iss~^https\":\"//idp\\\\.example\\\\.com$\","
						 "\"aud\":[\"client_id\"],"
						 "\"aud:api\":\"//orders\","
						 "\"groups\":[\"users\"],"
						 "\"groups:urn\":\"admins\""
						 "}",
						 &json),
			 TRUE);

	ck_assert_int_eq(_legacy_authz(r, json, "Require claim iss:https://idp.example.com"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim iss~^https://idp\\.example\\.com$"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim aud:api://orders"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim groups:urn:admins"), AUTHZ_DENIED);

	/* the claims that the specs name still match on their own values */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim iss:https://rogue.example.net"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim iss~^https://rogue\\."), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim aud:client_id"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim groups:users"), AUTHZ_GRANTED);
	oidc_json_decref(json);

	/* names that contain a separator keep working when no shorter claim reads the spec as its value, also
	 * next to a claim that the spec only reaches into as an object */
	json = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{"
						 "\"https://test.com/pay\":\"alot\","
						 "\"urn:oid:1.3.6.1.4.1.5923.1.1.1.7\":[\"urn:x:staff\"],"
						 "\"realm\":{\"roles\":[\"a\"]},"
						 "\"realm.roles\":[\"b\"]"
						 "}",
						 &json),
			 TRUE);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim https://test.com/pay:alot"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim urn:oid:1.3.6.1.4.1.5923.1.1.1.7:urn:x:staff"),
			 AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim realm.roles:a"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim realm.roles:b"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim realm.roles:c"), AUTHZ_DENIED);
	oidc_json_decref(json);
}
END_TEST

/* stripping cookies from a Cookie header with very many of them takes time and memory linear in their number:
 * appending each kept cookie to the result so far took 3.5GB and 20 seconds for 40,000 cookies, i.e. for the
 * 120KB of Cookie header lines that an authenticated client can send */
START_TEST(test_handle_mod_strip_cookies_many) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	const int n = 30000;

	ck_assert_ptr_null(oidc_cmd_dir_strip_cookies_set(oidc_test_cmd_get(OIDCStripCookies), dir_cfg, "strip"));

	/* "strip=1;a;a; ... ;a": the first one is stripped, the others are kept */
	char *cookies = apr_palloc(r->pool, 7 + (apr_size_t)n * 2 + 1);
	char *expected = apr_palloc(r->pool, (apr_size_t)n * 3 + 1);
	char *p = cookies + apr_snprintf(cookies, 8, "strip=1");
	char *q = expected;
	for (int i = 0; i < n; i++) {
		*p++ = ';';
		*p++ = 'a';
		if (i > 0) {
			*q++ = ';';
			*q++ = ' ';
		}
		*q++ = 'a';
	}
	*p = '\0';
	*q = '\0';
	apr_table_setn(r->headers_in, "Cookie", cookies);

	apr_time_t start = apr_time_now();
	oidc_pass_strip_cookies(r);
	apr_time_t elapsed = apr_time_now() - start;

	ck_assert_str_eq(apr_table_get(r->headers_in, "Cookie"), expected);
	ck_assert_msg(elapsed < apr_time_from_sec(5), "stripping %d cookies took %d seconds", n,
		      (int)apr_time_sec(elapsed));

	/* nothing is left when every cookie is stripped */
	apr_table_setn(r->headers_in, "Cookie", "strip=1; strip=2");
	oidc_pass_strip_cookies(r);
	ck_assert_ptr_null(apr_table_get(r->headers_in, "Cookie"));
}
END_TEST

START_TEST(test_handle_legacy_remote_user) {
	request_rec *r = oidc_test_request_get();
	char *remote_user = NULL;
	oidc_json_t *json = NULL;

	/* simple username extracted by regex first-match (no replace) */
	ck_assert_int_eq(oidc_json_decode_object(r, "{\"upn\":\"nneul@umsystem.edu\"}", &json), TRUE);
	oidc_pass_remote_user(r, "upn", "^(.*)@umsystem\\.edu", NULL, json, &remote_user);
	ck_assert_str_eq(remote_user, "nneul");
	ck_assert_int_eq(oidc_pass_remote_user(r, "upn", "^(.*)@umsystem\\.edu", "$1", json, &remote_user), TRUE);
	ck_assert_str_eq(remote_user, "nneul");
	oidc_json_decref(json);

	/* regex with replace expression that swaps captured groups */
	json = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, "{\"email\":\"nneul@umsystem.edu\"}", &json), TRUE);
	ck_assert_int_eq(oidc_pass_remote_user(r, "email", "^(.*)@([^.]+)\\..+$", "$2\\$1", json, &remote_user), TRUE);
	ck_assert_str_eq(remote_user, "umsystem\\nneul");
	oidc_json_decref(json);

	/* UTF-8 username — must round-trip through the replace expression intact */
	json = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, "{ \"name\": \"Dominik František Bučík\" }", &json), TRUE);
	ck_assert_int_eq(oidc_pass_remote_user(r, "name", "^(.*)$", "$1@test.com", json, &remote_user), TRUE);
	ck_assert_str_eq(remote_user, "Dominik František Bučík@test.com");
	oidc_json_decref(json);

	json = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, "{ \"preferred_username\": \"dbucik\" }", &json), TRUE);
	ck_assert_int_eq(oidc_pass_remote_user(r, "preferred_username", "^(.*)$", "$1@test.com", json, &remote_user),
			 TRUE);
	ck_assert_str_eq(remote_user, "dbucik@test.com");
	oidc_json_decref(json);
}
END_TEST

START_TEST(test_handle_legacy_is_auth_capable_request) {
	request_rec *r = oidc_test_request_get();

	apr_table_set(r->headers_in, "Accept", "*/*");
	ck_assert_int_eq(oidc_request_is_auth_capable(r), TRUE);

	apr_table_set(r->headers_in, "X-Requested-With", "XMLHttpRequest");
	ck_assert_int_eq(oidc_request_is_auth_capable(r), FALSE);
	apr_table_unset(r->headers_in, "X-Requested-With");

	apr_table_set(r->headers_in, "Sec-Fetch-Mode", "navigate");
	ck_assert_int_eq(oidc_request_is_auth_capable(r), TRUE);
	apr_table_unset(r->headers_in, "Sec-Fetch-Mode");

	apr_table_set(r->headers_in, "Sec-Fetch-Mode", "cors");
	ck_assert_int_eq(oidc_request_is_auth_capable(r), FALSE);
	apr_table_unset(r->headers_in, "Sec-Fetch-Mode");

	apr_table_set(r->headers_in, "Sec-Fetch-Dest", "iframe");
	ck_assert_int_eq(oidc_request_is_auth_capable(r), FALSE);
	apr_table_unset(r->headers_in, "Sec-Fetch-Dest");

	apr_table_set(r->headers_in, "Sec-Fetch-Dest", "image");
	ck_assert_int_eq(oidc_request_is_auth_capable(r), FALSE);
	apr_table_unset(r->headers_in, "Sec-Fetch-Dest");

	apr_table_set(r->headers_in, "Sec-Fetch-Dest", "document");
	ck_assert_int_eq(oidc_request_is_auth_capable(r), TRUE);
	apr_table_unset(r->headers_in, "Sec-Fetch-Dest");

	apr_table_set(r->headers_in, "Accept", "application/json");
	ck_assert_int_eq(oidc_request_is_auth_capable(r), FALSE);
	apr_table_unset(r->headers_in, "Accept");
}
END_TEST

START_TEST(test_handle_legacy_open_redirect) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	char *err_str = NULL, *err_desc = NULL;

	/* a same-host URL is allowed; a different-host URL is not */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://www.example.com/somewhere",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 TRUE);
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://evil.example.com/somewhere",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	/* a hostname that differs from the current one only by whitespace is a different host */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://www.exam ple.com/somewhere",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);

	/* a same-host URL with a scheme other than http(s) is not, in any case */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "HTTPS://www.example.com/somewhere",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 TRUE);
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "javascript://www.example.com/%0aalert(1)",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "JaVaScRiPt://www.example.com/%0aalert(1)",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "data://www.example.com/x", OIDC_REDIRECT_URL_SAME_HOST,
						    &err_str, &err_desc),
			 FALSE);

	/* now walk the open-redirect payload list — every entry must be REJECTED */
	const char *dir = oidc_test_srcdir();
	const char *filename = apr_psprintf(r->pool, "%s/%s", dir, "open-redirect-payload-list.txt");
	apr_file_t *f = NULL;
	apr_status_t rv = apr_file_open(&f, filename, APR_READ, APR_OS_DEFAULT, r->pool);
	ck_assert_msg(rv == APR_SUCCESS, "could not open open-redirect-payload-list.txt at %s", filename);

	char line_buf[8096];
	while (apr_file_gets(line_buf, sizeof(line_buf), f) == APR_SUCCESS) {
		size_t line_s = _oidc_strlen(line_buf);
		if (line_s > 0 && line_buf[line_s - 1] == '\n')
			line_buf[line_s - 1] = '\0';
		err_str = NULL;
		err_desc = NULL;
		ck_assert_msg(oidc_redirect_url_validate(r, c, line_buf, OIDC_REDIRECT_URL_SAME_HOST, &err_str,
							 &err_desc) == FALSE,
			      "open-redirect payload was accepted: %s", line_buf);
	}
	apr_file_close(f);
}
END_TEST

START_TEST(test_handle_legacy_check_cookie_domain) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	oidc_session_t *session = NULL;

	oidc_session_load(r, &session);
	oidc_session_set_cookie_domain(r, session, "ab001sb161djbn.xyz.com");
	apr_table_set(r->headers_in, "Host", "ab001SB161djbn.xyz.com");

	ck_assert_int_eq(oidc_session_check_cookie_domain(r, c, session), TRUE);
	ck_assert_int_eq(oidc_request_check_cookie_domain(r, c, "https://WWW.example.com/protected/index.html"), TRUE);

	c->cookie_domain = ".XYZ.com";
	ck_assert_int_eq(oidc_request_check_cookie_domain(r, c, "https://ab001sb161djbn.xyz.com/protected/index.html"),
			 TRUE);

	c->cookie_domain = "ab001SB161djbn.xyz.com";
	ck_assert_int_eq(oidc_request_check_cookie_domain(r, c, "https://ab001sb161djbn.xyz.com/protected/index.html"),
			 TRUE);

	c->cookie_domain = NULL;
	oidc_session_free(r, session);
}
END_TEST

/*
 * Additional tests for mod_auth_openidc.c top-level helpers — exercise the
 * header/cookie scrubbing branches, the no-metadata static-provider path,
 * the various OIDCPassClaimsAs / OIDCPassIDTokenAs / OIDCUnAuthAction
 * dispatches, plus a handful of validate_redirect_url corner cases that
 * the open-redirect payload list does not reach.
 */

START_TEST(test_handle_mod_scrub_headers_default_prefix) {
	request_rec *r = oidc_test_request_get();

	/* default OIDCClaimPrefix is OIDC_, so the OIDC_-prefixed header set by
	 * the fixture must be removed while other headers survive */
	apr_table_set(r->headers_in, "OIDC_foo", "evil");
	apr_table_set(r->headers_in, "X-Original", "kept");

	oidc_pass_scrub_headers(r);

	ck_assert_table_unset(r->headers_in, "OIDC_foo");
	ck_assert_table_str(r->headers_in, "X-Original", "kept");
}
END_TEST

START_TEST(test_handle_mod_scrub_headers_empty_prefix_with_whitelist) {
	request_rec *r = oidc_test_request_get();

	/* with an empty OIDCClaimPrefix the whitelist set is overlaid on top of
	 * the default OIDC_-prefix scrub: this exercises the apr_hash_overlay
	 * branch in oidc_pass_scrub_headers */
	cmd_parms *cmd_prefix = oidc_test_cmd_get(OIDCClaimPrefix);
	ck_assert_ptr_null(oidc_cmd_claim_prefix_set(cmd_prefix, NULL, ""));
	cmd_parms *cmd_wl = oidc_test_cmd_get(OIDCWhiteListedClaims);
	ck_assert_ptr_null(oidc_cmd_white_listed_claims_set(cmd_wl, NULL, "X-Custom-Scrub"));

	apr_table_set(r->headers_in, "X-Custom-Scrub", "should-be-scrubbed");
	apr_table_set(r->headers_in, "X-Other", "should-survive");

	oidc_pass_scrub_headers(r);

	ck_assert_table_unset(r->headers_in, "X-Custom-Scrub");
	ck_assert_table_str(r->headers_in, "X-Other", "should-survive");
}
END_TEST

START_TEST(test_handle_mod_scrub_headers_custom_prefix) {
	request_rec *r = oidc_test_request_get();

	/* a prefix that does not start with OIDC_ triggers the second scrub pass
	 * that removes the custom-prefix headers on top of the OIDC_ ones */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCClaimPrefix);
	ck_assert_ptr_null(oidc_cmd_claim_prefix_set(cmd, NULL, "MY_"));

	apr_table_set(r->headers_in, "MY_email", "scrubbed");
	apr_table_set(r->headers_in, "OIDC_foo", "scrubbed");
	apr_table_set(r->headers_in, "X-Other", "kept");

	oidc_pass_scrub_headers(r);

	ck_assert_table_unset(r->headers_in, "MY_email");
	ck_assert_table_unset(r->headers_in, "OIDC_foo");
	ck_assert_table_str(r->headers_in, "X-Other", "kept");
}
END_TEST

START_TEST(test_handle_mod_scrub_headers_name_variants) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	/* a configured header name must be scrubbed in every spelling the application may read it
	 * under: another case (HTTP/2 lowercases all header names) or '_' instead of '-' */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCAuthNHeader);
	ck_assert_ptr_null(oidc_cmd_dir_authn_header_set(cmd, dir_cfg, "X-Remote-User"));
	cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, "json:X-User-Info"));
	cmd = oidc_test_cmd_get(OIDCClaimPrefix);
	ck_assert_ptr_null(oidc_cmd_claim_prefix_set(cmd, NULL, ""));
	cmd = oidc_test_cmd_get(OIDCWhiteListedClaims);
	ck_assert_ptr_null(oidc_cmd_white_listed_claims_set(cmd, NULL, "groups"));

	apr_table_addn(r->headers_in, "x-remote-user", "admin");
	apr_table_addn(r->headers_in, "X_Remote_User", "admin");
	apr_table_addn(r->headers_in, "x-user-info", "{\"sub\":\"admin\"}");
	apr_table_addn(r->headers_in, "GROUPS", "admins");
	apr_table_addn(r->headers_in, "X-Other", "kept");

	oidc_pass_scrub_headers(r);

	ck_assert_table_unset(r->headers_in, "X-Remote-User");
	ck_assert_table_unset(r->headers_in, "X_Remote_User");
	ck_assert_table_unset(r->headers_in, "X-User-Info");
	ck_assert_table_unset(r->headers_in, "groups");
	ck_assert_table_str(r->headers_in, "X-Other", "kept");
}
END_TEST

/* the value of a scrubbed header may be a claim or a token: the header is reported by its name only */
START_TEST(test_handle_mod_scrub_headers_value_not_logged) {
	request_rec *r = oidc_test_request_get();

	apr_table_set(r->headers_in, "OIDC_CLAIM_email", "alice.private@example.org");
	apr_table_set(r->headers_in, "OIDC_access_token", "opaque-access-token-value");

	oidc_test_log_start(APLOG_DEBUG);
	oidc_pass_scrub_headers(r);
	const char *log = oidc_test_log_errors_stop();

	ck_assert_table_unset(r->headers_in, "OIDC_CLAIM_email");
	ck_assert_table_unset(r->headers_in, "OIDC_access_token");
	ck_assert_msg(_oidc_strstr(log, "scrubbed suspicious request header (OIDC_CLAIM_email)") != NULL,
		      "the scrubbed header must be reported by its name, got: %s", log);
	ck_assert_msg(_oidc_strstr(log, "scrubbed suspicious request header (OIDC_access_token)") != NULL,
		      "the scrubbed header must be reported by its name, got: %s", log);
	ck_assert_msg(_oidc_strstr(log, "alice.private") == NULL, "a claim value was logged: %s", log);
	ck_assert_msg(_oidc_strstr(log, "opaque-access") == NULL, "a token value was logged: %s", log);
}
END_TEST

/*
 * a sub-request (r->main) or an internal redirect (r->prev) into a location with another configuration runs the
 * authentication again on the headers that this module set for the request that it came from, e.g. through
 * DirectoryIndex or ErrorDocument: they are scrubbed as always, but not reported as suspicious
 */
START_TEST(test_handle_mod_scrub_headers_subrequest_not_suspicious) {
	request_rec *r = oidc_test_request_get();

	for (int i = 0; i < 2; i++) {
		request_rec subr = *r;
		subr.main = (i == 0) ? r : NULL;
		subr.prev = (i == 1) ? r : NULL;
		subr.headers_in = apr_table_make(r->pool, 2);
		apr_table_set(subr.headers_in, "OIDC_CLAIM_email", "alice.private@example.org");
		apr_table_set(subr.headers_in, "X-Other", "kept");

		oidc_test_log_start(APLOG_WARNING);
		oidc_pass_scrub_headers(&subr);
		const char *log = oidc_test_log_errors_stop();
		ck_assert_msg(_oidc_strstr(log, "scrubbed") == NULL, "reported above the debug level: %s", log);
		ck_assert_table_unset(subr.headers_in, "OIDC_CLAIM_email");
		ck_assert_table_str(subr.headers_in, "X-Other", "kept");

		apr_table_set(subr.headers_in, "OIDC_CLAIM_email", "alice.private@example.org");
		oidc_test_log_start(APLOG_DEBUG);
		oidc_pass_scrub_headers(&subr);
		log = oidc_test_log_errors_stop();
		ck_assert_msg(_oidc_strstr(log, "scrubbed request header (OIDC_CLAIM_email)") != NULL,
			      "the scrubbed header must be reported at the debug level, got: %s", log);
		ck_assert_msg(_oidc_strstr(log, "alice.private") == NULL, "a claim value was logged: %s", log);
		ck_assert_table_unset(subr.headers_in, "OIDC_CLAIM_email");
	}
}
END_TEST

START_TEST(test_handle_mod_strip_cookies_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCStripCookies);
	ck_assert_ptr_null(oidc_cmd_dir_strip_cookies_set(cmd, dir_cfg, "session-id"));
	ck_assert_ptr_null(oidc_cmd_dir_strip_cookies_set(cmd, dir_cfg, "tracker"));

	/* leading whitespace and an all-whitespace token both exercise the
	 * cookie-trim and empty-segment-skip code paths */
	apr_table_set(r->headers_in, "Cookie", "session-id=abc; keep=this; ; tracker=xyz; mod_auth_openidc_session=ok");

	oidc_pass_strip_cookies(r);

	const char *cookies = apr_table_get(r->headers_in, "Cookie");
	ck_assert_ptr_nonnull(cookies);
	ck_assert_msg(_oidc_strstr(cookies, "session-id") == NULL, "session-id must be stripped, got: %s", cookies);
	ck_assert_msg(_oidc_strstr(cookies, "tracker=") == NULL, "tracker must be stripped, got: %s", cookies);
	ck_assert_msg(_oidc_strstr(cookies, "keep=this") != NULL, "unmatched cookies must survive, got: %s", cookies);
	ck_assert_msg(_oidc_strstr(cookies, "mod_auth_openidc_session=ok") != NULL,
		      "unrelated cookies must survive, got: %s", cookies);
}
END_TEST

START_TEST(test_handle_mod_provider_static_config_no_metadata_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* default fixture has no metadata_dir and no provider_metadata_url => the
	 * early-return branch hands back the configured provider as-is */
	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_static_config(r, c, &provider), TRUE);
	ck_assert_ptr_nonnull(provider);
	ck_assert_ptr_eq(provider, oidc_cfg_provider_get(c));
}
END_TEST

START_TEST(test_handle_mod_provider_static_config_metadata_url_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *cfg_provider = oidc_cfg_provider_get(c);

	/* configure a metadata URL (no metadata dir) and pre-seed the provider cache,
	 * so static config takes the cache-hit branch (validate-decode, no HTTP fetch) */
	const char *metadata_url = "https://idp.example.com/.well-known/openid-configuration";
	oidc_cfg_provider_metadata_url_set(r->pool, cfg_provider, metadata_url);
	oidc_cache_set_provider(r, metadata_url, OIDC_TEST_PROVIDER_METADATA_JSON,
				apr_time_now() + apr_time_from_sec(300));

	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_static_config(r, c, &provider), TRUE);
	ck_assert_ptr_nonnull(provider);
	/* a metadata-derived provider is a fresh copy, not the configured struct */
	ck_assert_ptr_ne(provider, cfg_provider);
}
END_TEST

START_TEST(test_handle_mod_provider_static_config_metadata_url_fetch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *cfg_provider = oidc_cfg_provider_get(c);
	oidc_cfg_provider_ssl_validate_server_set(r->pool, cfg_provider, 0);

	/* serve the metadata from the loopback server and point the provider at it;
	 * with an empty cache this drives the HTTP retrieve + validate + cache-set path */
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = OIDC_TEST_PROVIDER_METADATA_JSON};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_metadata_url_set(r->pool, cfg_provider, oidc_test_http_server_url(srv, r->pool));

	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_static_config(r, c, &provider), TRUE);
	ck_assert_ptr_nonnull(provider);
	ck_assert_ptr_ne(provider, cfg_provider);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "GET");

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_handle_mod_provider_static_config_metadata_url_fetch_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *cfg_provider = oidc_cfg_provider_get(c);
	oidc_cfg_provider_ssl_validate_server_set(r->pool, cfg_provider, 0);

	/* point the provider at a port with nothing listening: the metadata fetch
	 * fails (cache miss + connection refused) and static config returns FALSE */
	int port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(port, 0);
	oidc_cfg_provider_metadata_url_set(r->pool, cfg_provider,
					   apr_psprintf(r->pool, "http://127.0.0.1:%d/metadata", port));

	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_static_config(r, c, &provider), FALSE);
}
END_TEST

START_TEST(test_handle_mod_set_app_claims_pass_none) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassClaimsAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "none", NULL));

	/* PASS_NONE short-circuits => returns TRUE without populating env vars */
	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	ck_assert_int_eq(oidc_pass_app_claims(r, c, claims), TRUE);
	ck_assert_table_unset(r->subprocess_env, "OIDC_CLAIM_sub");
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_handle_mod_set_app_claims_pass_both) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* default OIDCPassClaimsAs is "both" => the claim ends up as an env var */
	oidc_json_t *claims = json_pack("{s:s}", "sub", "alice");
	ck_assert_int_eq(oidc_pass_app_claims(r, c, claims), TRUE);
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_sub", "alice");
	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_handle_mod_log_session_expires) {
	request_rec *r = oidc_test_request_get();

	/* exercises the rfc822-date + debug-log path; no observable side effect
	 * other than not crashing on a far-future expiry */
	oidc_session_log_expires(r, "test", apr_time_now() + apr_time_from_sec(900));
}
END_TEST

START_TEST(test_handle_mod_check_cookie_domain_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* session cookie issued for another host must be rejected */
	oidc_session_set_cookie_domain(r, session, "other-host.example.com");
	ck_assert_int_eq(oidc_session_check_cookie_domain(r, c, session), FALSE);

	/* as must one issued for a host that differs from the current one only by whitespace */
	oidc_session_set_cookie_domain(r, session, "www.exam ple.com");
	ck_assert_int_eq(oidc_session_check_cookie_domain(r, c, session), FALSE);
	oidc_session_set_cookie_domain(r, session, "WWW.Example.COM");
	ck_assert_int_eq(oidc_session_check_cookie_domain(r, c, session), TRUE);

	/* and a NULL session cookie domain must also fail (the OR-clause guard) */
	oidc_session_set_cookie_domain(r, session, NULL);
	ck_assert_int_eq(oidc_session_check_cookie_domain(r, c, session), FALSE);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_mod_get_provider_from_session_no_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an empty session has no issuer => returns FALSE */
	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_from_session(r, c, session, &provider), FALSE);
	ck_assert_ptr_null(provider);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_mod_get_provider_from_session_with_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(oidc_cfg_provider_get(c)));

	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_from_session(r, c, session, &provider), TRUE);
	ck_assert_ptr_nonnull(provider);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_mod_get_remote_user_missing_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_json_t *json = json_pack("{s:s}", "sub", "alice");
	char *remote_user = NULL;

	/* requested claim missing => FALSE, remote_user left untouched */
	ck_assert_int_eq(oidc_pass_remote_user(r, "preferred_username", NULL, NULL, json, &remote_user), FALSE);
	ck_assert_ptr_null(remote_user);

	/* claim present but not a string => FALSE as well */
	oidc_json_object_set_new(json, "preferred_username", oidc_json_integer(42));
	ck_assert_int_eq(oidc_pass_remote_user(r, "preferred_username", NULL, NULL, json, &remote_user), FALSE);
	oidc_json_decref(json);
}
END_TEST

START_TEST(test_handle_mod_validate_redirect_url_backslash_relative) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	char *err_str = NULL, *err_desc = NULL;

	/* a hostname-less URL whose only path is the empty string can't be
	 * relative-validated: the "starts with /" check fails and we get
	 * "Malformed URL" */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "evil", OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_ptr_nonnull(err_str);
	ck_assert_str_eq(err_str, "Malformed URL");
}
END_TEST

START_TEST(test_handle_mod_validate_redirect_url_allowed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRedirectURLsAllowed);
	ck_assert_ptr_null(oidc_cmd_redirect_urls_allowed_set(cmd, NULL, "^https://[a-z]+\\.example\\.com/"));

	char *err_str = NULL, *err_desc = NULL;
	/* matching the configured regex bypasses the same-host check */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://other.example.com/return",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 TRUE);

	/* a URL that does not match the regex is rejected with "URL not allowed" */
	err_str = NULL;
	err_desc = NULL;
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://evil.test/return", OIDC_REDIRECT_URL_SAME_HOST,
						    &err_str, &err_desc),
			 FALSE);
	ck_assert_ptr_nonnull(err_str);
	ck_assert_str_eq(err_str, "URL not allowed");
}
END_TEST

START_TEST(test_handle_mod_get_remote_user_regexp) {
	request_rec *r = oidc_test_request_get();
	oidc_json_t *json = json_pack("{s:s}", "email", "Alice@Example.COM");
	char *remote_user = NULL;

	/* substitution path (reg_exp + replace): rewrite the claim value */
	ck_assert_int_eq(oidc_pass_remote_user(r, "email", "^(.*)@.*$", "$1", json, &remote_user), TRUE);
	ck_assert_ptr_nonnull(remote_user);

	/* first-match path (reg_exp, replace == NULL): extract the first capture group */
	remote_user = NULL;
	ck_assert_int_eq(oidc_pass_remote_user(r, "email", "([A-Za-z]+)", NULL, json, &remote_user), TRUE);
	ck_assert_ptr_nonnull(remote_user);

	/* an invalid regex on the substitution path fails and clears the out-param */
	remote_user = NULL;
	ck_assert_int_eq(oidc_pass_remote_user(r, "email", "(", "$1", json, &remote_user), FALSE);
	ck_assert_ptr_null(remote_user);

	/* an invalid regex on the first-match path fails and clears the out-param */
	remote_user = NULL;
	ck_assert_int_eq(oidc_pass_remote_user(r, "email", "(", NULL, json, &remote_user), FALSE);
	ck_assert_ptr_null(remote_user);

	oidc_json_decref(json);
}
END_TEST

START_TEST(test_handle_mod_validate_redirect_url_edge_cases) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	char *err_str = NULL, *err_desc = NULL;

	/* a NULL URL is rejected up front */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, NULL, OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_ptr_nonnull(err_str);
	ck_assert_str_eq(err_str, "Invalid URL");

	/* a URL exceeding the maximum length is rejected before parsing */
	char *too_long = apr_pcalloc(r->pool, 20001);
	for (int i = 0; i < 20000; i++)
		too_long[i] = 'a';
	too_long[0] = '/';
	err_str = NULL;
	err_desc = NULL;
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, too_long, OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_ptr_nonnull(err_str);
	ck_assert_str_eq(err_str, "URL too long");

	/* a relative URL carrying a CR/LF header-splitting character is rejected */
	err_str = NULL;
	err_desc = NULL;
	ck_assert_int_eq(
	    oidc_redirect_url_validate(r, c, "/path\ninjected", OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
	    FALSE);
	ck_assert_ptr_nonnull(err_str);
}
END_TEST

START_TEST(test_handle_mod_check_cookie_domain_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookieDomain);
	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(cmd, NULL, "example.com"));

	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	/* a session cookie issued for the explicitly configured domain is accepted */
	oidc_session_set_cookie_domain(r, session, "example.com");
	ck_assert_int_eq(oidc_session_check_cookie_domain(r, c, session), TRUE);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_mod_session_pass_tokens_full) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassRefreshToken);
	ck_assert_ptr_null(oidc_cmd_dir_pass_refresh_token_set(cmd, dir_cfg, "On"));

	/* populate every field oidc_pass_session_tokens propagates and mark the
	 * session as new so the samesite-update branch flips needs_save */
	oidc_session_set_access_token(r, session, "AT-1");
	oidc_session_set_access_token_type(r, session, "Bearer");
	oidc_session_set_access_token_expires(r, session, 3600);
	oidc_session_set_refresh_token(r, session, "RT-1");
	oidc_session_set_scope(r, session, "openid profile");
	oidc_session_set_session_new(r, session, 1);

	/* keep the inactivity timer far from expiry so it does not also trigger */
	session->expiry = apr_time_now() + apr_time_from_sec(3600 * 24);

	apr_byte_t needs_save = FALSE;
	oidc_pass_session_tokens(r, c, session, TRUE, &needs_save);
	ck_assert_int_eq(needs_save, TRUE);

	/* the new-session bit must have been cleared as a side effect */
	ck_assert_int_eq(oidc_session_get_session_new(r, session), 0);

	/* values must have been propagated to subprocess_env */
	ck_assert_table_str(r->subprocess_env, "OIDC_access_token", "AT-1");
	ck_assert_table_str(r->subprocess_env, "OIDC_access_token_type", "Bearer");
	ck_assert_table_str(r->subprocess_env, "OIDC_scope", "openid profile");
	ck_assert_table_str(r->subprocess_env, "OIDC_refresh_token", "RT-1");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_mod_original_request_method_post_form) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	/* with OIDCPreservePost off the function always returns GET regardless of
	 * the request's actual method */
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	ck_assert_str_eq(oidc_request_original_method(r, c, FALSE), OIDC_METHOD_GET);

	/* with OIDCPreservePost on, POST+form-encoded => FORM_POST */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPreservePost);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, dir_cfg, "On"));
	ck_assert_str_eq(oidc_request_original_method(r, c, FALSE), OIDC_METHOD_FORM_POST);

	/* same setting but the request is a GET => still GET */
	r->method_number = M_GET;
	ck_assert_str_eq(oidc_request_original_method(r, c, FALSE), OIDC_METHOD_GET);
}
END_TEST

START_TEST(test_handle_mod_check_user_id_unauth_action_407) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAuthAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "407", NULL));

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, HTTP_PROXY_AUTHENTICATION_REQUIRED);
}
END_TEST

/* the authentication hook declines without an AuthType and dispatches oauth20 */
START_TEST(test_handle_mod_check_user_id_authtype_variants) {
	request_rec *r = oidc_test_request_get();

	/* an AuthType this module does not own is declined */
	oidc_test_set_auth_type("Basic");
	ck_assert_int_eq(oidc_check_user_id(r), DECLINED);

	/* oauth20 without any bearer token: the OAuth flow rejects the request */
	oidc_test_set_auth_type("oauth20");
	apr_table_unset(r->headers_in, "Authorization");
	ck_assert_int_eq(oidc_check_user_id(r), HTTP_UNAUTHORIZED);
	oidc_test_set_auth_type(NULL);
}
END_TEST

/* an empty OIDCClaimPrefix without a claim whitelist is flagged as insecure */
START_TEST(test_handle_mod_scrub_headers_insecure) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	c->claim_prefix = apr_pstrdup(r->pool, "");
	apr_table_set(r->headers_in, "X-Innocent", "value");
	oidc_pass_scrub_headers(r);
	ck_assert_ptr_nonnull(apr_table_get(r->headers_in, "X-Innocent"));
}
END_TEST

/* OIDCProviderMetadataURL: metadata that decodes but is invalid, and metadata that
 * is valid but cannot be parsed into the provider configuration */
START_TEST(test_handle_mod_static_provider_metadata_url_negatives) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = NULL;

	/* 1: decodes as JSON but fails metadata validation (no issuer) */
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"unrelated\":true}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	ck_assert_ptr_null(oidc_cfg_provider_metadata_url_set(r->pool, oidc_cfg_provider_get(c),
							      oidc_test_http_server_url(srv, r->pool)));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, oidc_cfg_provider_get(c), 0);
	ck_assert_int_eq(oidc_provider_static_config(r, c, &provider), FALSE);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* a session that names an issuer no provider is configured for is corrupted */
START_TEST(test_handle_mod_get_provider_from_session_unknown_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	c->metadata_dir = apr_pstrdup(r->pool, "/no-such-metadata-dir");
	oidc_session_set_issuer(r, session, "https://unknown.example.org");
	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_provider_from_session(r, c, session, &provider), FALSE);

	oidc_session_free(r, session);
}
END_TEST

/* the original request method is restored from the discovery response parameter */
START_TEST(test_handle_mod_original_request_method_discovery_response) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* make the current request hit the redirect URI and carry discovery-response params */
	apr_uri_parse(r->pool, oidc_util_url_redirect_uri(r, c), &r->parsed_uri);
	r->args = "iss=https%3A%2F%2Fidp.example.com&method=form_post";

	/* 3rd-party initiated SSO, i.e. no valid CSRF cookie/parameter pair: "form_post" is ignored */
	ck_assert_str_eq(oidc_request_original_method(r, c, TRUE), OIDC_METHOD_GET);

	/* a Discovery response that passed its CSRF check may restore the preserved POST */
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_DISCOVERY_CSRF, "");
	ck_assert_str_eq(oidc_request_original_method(r, c, TRUE), OIDC_METHOD_FORM_POST);

	/* an unknown or absent value is not stored as-is but falls back to GET */
	r->args = "iss=https%3A%2F%2Fidp.example.com&method=FORM_POST";
	ck_assert_str_eq(oidc_request_original_method(r, c, TRUE), OIDC_METHOD_GET);
	r->args = "iss=https%3A%2F%2Fidp.example.com&method=%3Cscript%3E";
	ck_assert_str_eq(oidc_request_original_method(r, c, TRUE), OIDC_METHOD_GET);
	r->args = "iss=https%3A%2F%2Fidp.example.com&method=get";
	ck_assert_str_eq(oidc_request_original_method(r, c, TRUE), OIDC_METHOD_GET);
	r->args = "iss=https%3A%2F%2Fidp.example.com";
	ck_assert_str_eq(oidc_request_original_method(r, c, TRUE), OIDC_METHOD_GET);
}
END_TEST

/* a redirect URL starting with slash-backslash is refused: the backslash is normalized to a forward
 * slash first, and the resulting "//evil.example.org/" parses as a URL with that hostname, so it is
 * the same-host check that refuses it */
START_TEST(test_handle_mod_validate_redirect_url_slash_backslash) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	char *err_str = NULL;
	char *err_desc = NULL;
	ck_assert_int_eq(
	    oidc_redirect_url_validate(r, c, "/\\evil.example.org/", OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
	    FALSE);
	ck_assert_str_eq(err_str, "Invalid Request");
	ck_assert_ptr_nonnull(_oidc_strstr(err_desc, "evil.example.org"));
	ck_assert_ptr_nonnull(_oidc_strstr(err_desc, "does not match the hostname of the current request"));
}
END_TEST

/* leading whitespace does not hide a network-path reference: "<space>//host" parses as a path without a
 * hostname, but a browser strips the whitespace from the Location header and goes to that host; it is
 * refused, also when it matches OIDCRedirectURLsAllowed */
START_TEST(test_handle_mod_validate_redirect_url_leading_whitespace) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	static const char *const urls[] = {" //evil.example.org/", "\t//evil.example.org/", " /\\evil.example.org/",
					   " https://evil.example.org/", NULL};

	/* the first pass is without OIDCRedirectURLsAllowed, the second one with an expression that matches */
	for (int pass = 0; pass < 2; pass++) {
		if (pass == 1) {
			cmd_parms *cmd = oidc_test_cmd_get(OIDCRedirectURLsAllowed);
			ck_assert_ptr_null(oidc_cmd_redirect_urls_allowed_set(cmd, NULL, "evil\\.example\\.org"));
		}
		for (int i = 0; urls[i] != NULL; i++) {
			char *err_str = NULL;
			char *err_desc = NULL;
			ck_assert_msg(oidc_redirect_url_validate(r, c, urls[i], OIDC_REDIRECT_URL_SAME_HOST, &err_str,
								 &err_desc) == FALSE,
				      "pass %d: \"%s\" was accepted", pass, urls[i]);
			/* which check refuses it depends on how this version of APR parses it */
			ck_assert_ptr_nonnull(err_str);
		}
	}
}
END_TEST

/*
 * Tests for handle/revoke.c — oidc_revoke_session and oidc_revoke_at_cache_remove.
 */

START_TEST(test_handle_revoke_session_no_id) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* no ?revoke_session= => BAD_REQUEST */
	r->args = "";
	int rc = oidc_revoke_session(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_revoke_session_server_cache) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* test fixture uses server-cache session type; cache_set with NULL value returns TRUE => OK */
	r->args = "revoke_session=session-uuid-1";
	int rc = oidc_revoke_session(r, c);
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "");
}
END_TEST

/* a cache that cannot delete: what the file cache reports for an entry that the server may not remove, and
 * memcache and Redis for a server that is down */
static apr_byte_t e2e_no_delete_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	*value = NULL;
	return TRUE;
}

static apr_byte_t e2e_no_delete_cache_set(request_rec *r, const char *section, const char *key, const char *value,
					  apr_time_t expiry) {
	return (value != NULL);
}

static oidc_cache_t e2e_no_delete_cache = {"no-delete", 1, NULL, NULL, e2e_no_delete_cache_get, e2e_no_delete_cache_set,
					   NULL};

/* a session that could not be removed from the cache is not reported as revoked */
START_TEST(test_handle_revoke_session_delete_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_cache_t *old_impl = (oidc_cache_t *)c->cache.impl;

	r->args = "revoke_session=session-uuid-1";
	c->cache.impl = &e2e_no_delete_cache;
	int rc = oidc_revoke_session(r, c);
	c->cache.impl = old_impl;
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

START_TEST(test_handle_revoke_at_cache_remove_no_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* no ?remove_at_cache= value => BAD_REQUEST (same as revoke_session with no id) */
	r->args = "";
	int rc = oidc_revoke_at_cache_remove(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_revoke_at_cache_remove_not_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	r->args = "remove_at_cache=AT-not-in-cache";
	oidc_test_log_errors_start();
	int rc = oidc_revoke_at_cache_remove(r, c);
	const char *errors = oidc_test_log_errors_stop();
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);

	/* the access token, which may well be a valid one that just is not cached, is not written to the error log */
	ck_assert_msg(_oidc_strstr(errors, "no cached access token found") != NULL, "logged: %s", errors);
	ck_assert_msg(_oidc_strstr(errors, "AT-not-in-cache") == NULL, "logged: %s", errors);
}
END_TEST

START_TEST(test_handle_revoke_at_cache_remove_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* prime the AT cache then remove */
	oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, c, "AT-cached"), "{\"sub\":\"alice\"}",
				    apr_time_now() + apr_time_from_sec(3600));
	r->args = "remove_at_cache=AT-cached";
	int rc = oidc_revoke_at_cache_remove(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

/* with OIDCOAuthServerMetadataURL the validation result is cached under a key that binds the introspection
 * endpoint from the metadata, which the removal must compute the same way */
START_TEST(test_handle_revoke_at_cache_remove_metadata_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	const char *md_url = "https://idp.example.com/.well-known/oauth-authorization-server";
	char *value = NULL;

	ck_assert_ptr_null(
	    oidc_cmd_oauth_metadata_url_set(oidc_test_cmd_get(OIDCOAuthServerMetadataURL), NULL, md_url));
	oidc_cache_set_oauth_provider(r, md_url,
				      "{\"issuer\":\"https://idp.example.com\",\"introspection_endpoint\":"
				      "\"https://idp.example.com/introspect\"}",
				      apr_time_now() + apr_time_from_sec(3600));

	const char *key = oidc_oauth_cache_key_resolved(r, c, "AT-md");
	ck_assert_ptr_nonnull(key);
	ck_assert_str_ne(key, oidc_oauth_cache_key(r, c, "AT-md"));
	oidc_cache_set_access_token(r, key, "{\"sub\":\"alice\"}", apr_time_now() + apr_time_from_sec(3600));

	r->args = "remove_at_cache=AT-md";
	ck_assert_int_eq(oidc_revoke_at_cache_remove(r, c), OK);
	oidc_cache_get_access_token(r, key, &value);
	ck_assert_ptr_null(value);
}
END_TEST

/*
 * Tests for handle/check_session.c — oidc_check_session_request entry point.
 */

START_TEST(test_handle_check_session_no_cmd) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = "";
	int rc = oidc_check_session_request(r, c, session);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_unknown_cmd) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = "session=something_unrecognized";
	int rc = oidc_check_session_request(r, c, session);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_logout) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* session=logout maps to oidc_logout_request with the OIDCDefaultSLOURL as the URL */
	r->args = "session=logout";
	int rc = oidc_check_session_request(r, c, session);
	/* no OIDCDefaultSLOURL configured => the logout helper renders the "Logged Out" HTML page */
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_iframe_op_unconfigured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* check_session_iframe not configured on the static provider => NOT_FOUND */
	r->args = "session=iframe_op";
	int rc = oidc_check_session_request(r, c, session);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_iframe_op_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check-session");

	r->args = "session=iframe_op";
	int rc = oidc_check_session_request(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_table_str(r->headers_out, "Location", "https://idp.example.com/check-session");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_iframe_rp_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check-session");
	/* client_id is already "client_id" by default => iframe_rp generates the JS body */

	r->args = "session=iframe_rp";
	int rc = oidc_check_session_request(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_check_uses_session_path_params) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a session created for an originally protected path that had per-path scope and auth request params */
	oidc_session_set_path_scope(r, session, "custom_path_scope");
	oidc_session_set_path_auth_request_params(r, session, "custom_param=xyz");

	/* the silent session-management "check" re-authentication runs at the redirect URI (whose own per-path
	 * config is empty here), so it must reuse the values persisted in the session rather than dropping them */
	r->args = "session=check";
	int rc = oidc_check_session_request(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "custom_path_scope") != NULL,
		      "check re-auth must carry the session-stored per-path scope, got: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "custom_param=xyz") != NULL,
		      "check re-auth must carry the session-stored per-path auth request params, got: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "prompt=none") != NULL, "check re-auth uses prompt=none");

	oidc_session_free(r, session);
}
END_TEST

/*
 * Tests for mod_auth_openidc.c oidc_check_user_id — the main Apache
 * authentication hook.
 *
 * ap_auth_type() in the test stub always returns "openid-connect", so
 * oidc_content_enabled is TRUE and the dispatcher routes to the OIDC branch.
 */

START_TEST(test_handle_check_user_id_subrequest_does_not_recycle_user) {
	request_rec *r = oidc_test_request_get();

	/* neither a user authenticated by another module or configuration, nor the empty user set
	 * by an anonymous "pass" location, may satisfy this location's authentication on a sub-request
	 * (r->main set) or an internally-redirected request (r->prev set); without a session of its
	 * own the request falls through to the regular unauthenticated handling (not auth-capable =>
	 * 401); ap_is_initial_req in the stub keys off main/prev being NULL */
	const char *users[] = {"alice", "", NULL};
	for (int i = 0; i < 3; i++) {
		r->user = users[i] ? apr_pstrdup(r->pool, users[i]) : NULL;

		request_rec subr = *r;
		subr.main = r;
		subr.prev = NULL;
		subr.user = NULL;
		ck_assert_int_eq(oidc_check_user_id(&subr), HTTP_UNAUTHORIZED);
		ck_assert_ptr_null(subr.user);

		request_rec subr2 = *r;
		subr2.main = NULL;
		subr2.prev = r;
		subr2.user = NULL;
		ck_assert_int_eq(oidc_check_user_id(&subr2), HTTP_UNAUTHORIZED);
		ck_assert_ptr_null(subr2.user);
	}
}
END_TEST

START_TEST(test_handle_check_user_id_unauthenticated_redirects_to_op) {
	request_rec *r = oidc_test_request_get();

	/* oidc_handle_unauthenticated_user rejects non-auth-capable requests up-front
	 * with 401; setting Accept to a wildcard takes the request through the
	 * authentication dispatch => 302 to the authorization_endpoint */
	apr_table_set(r->headers_in, "Accept", "*/*");

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/authorize") != NULL,
		      "redirect must target the configured authorization_endpoint, got: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "client_id=client_id") != NULL,
		      "authn request must carry the configured client_id");
	ck_assert_msg(_oidc_strstr(loc, "response_type=code") != NULL, "authn request defaults to code flow");
}
END_TEST

/*
 * a request whose path is the configured OIDCRedirectURI is routed to the redirect-URI dispatcher
 * rather than treated as a protected resource, so an unauthenticated one is served instead of
 * being sent off to the OP
 */
START_TEST(test_handle_check_user_id_redirect_uri) {
	request_rec *r = oidc_test_request_get();

	/* the fixture's OIDCRedirectURI is https://www.example.com/protected/ */
	ck_assert_int_eq(apr_uri_parse(r->pool, "https://www.example.com/protected/?jwks=1", &r->parsed_uri),
			 APR_SUCCESS);
	r->args = "jwks=1";
	r->method_number = M_GET;
	r->user = NULL;
	apr_table_set(r->headers_in, "Accept", "*/*");

	/* ?jwks is handled in the content handler, which the authn phase signals with r->user="" */
	ck_assert_int_eq(oidc_check_user_id(r), OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");
	/* ... and not redirected to the OP, which is what a protected resource would have done */
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));
}
END_TEST

START_TEST(test_handle_check_user_id_unauthenticated_not_auth_capable) {
	request_rec *r = oidc_test_request_get();

	/* without a wildcard Accept and without OIDCUnAuthExpr the request is not
	 * considered auth-capable (likely an XHR-style call) => 401 instead of 302 */
	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_check_user_id_existing_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* build and persist a session under a known uuid, then inject the matching
	 * session cookie into r->headers_in so the second oidc_session_load (inside
	 * oidc_check_user_id) finds it in the shm cache and resumes it */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	const char *uuid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "alice@idp.example.com");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(oidc_cfg_provider_get(c)));
	oidc_session_set_session_expires(r, session, apr_time_now() + apr_time_from_sec(3600));
	oidc_session_set_cookie_domain(r, session, "www.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	/* inject the matching cookie into the next-call's input headers */
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice@idp.example.com");

	/* free the OUR session (the second one loaded inside oidc_check_user_id is
	 * freed by oidc_check_userid_openidc_existing_session) */
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_user_id_existing_session_expired) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* same setup but session_expires is already in the past => the
	 * oidc_check_max_session_duration helper short-circuits to a re-authentication
	 * (302 to OP) when the request is auth-capable */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	const char *uuid = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "alice@idp.example.com");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(oidc_cfg_provider_get(c)));
	oidc_session_set_session_expires(r, session, apr_time_now() - apr_time_from_sec(60));
	oidc_session_set_cookie_domain(r, session, "www.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	apr_table_set(r->headers_in, "Accept", "*/*");

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/authorize") != NULL,
		      "expired session must trigger re-authentication, got: %s", loc);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_user_id_unauth_action_pass) {
	request_rec *r = oidc_test_request_get();

	/* OIDCUnAuthAction "pass" => no session + no redirect, just set r->user="" and OK */
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCUnAuthAction");
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "pass", NULL));

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");
}
END_TEST

START_TEST(test_handle_check_user_id_unauth_action_return_401) {
	request_rec *r = oidc_test_request_get();

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCUnAuthAction");
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "401", NULL));

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_check_user_id_unauth_action_return_410) {
	request_rec *r = oidc_test_request_get();

	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCUnAuthAction");
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "410", NULL));

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, HTTP_GONE);
}
END_TEST

START_TEST(test_handle_check_user_id_oauth_mixed_options) {
	request_rec *r = oidc_test_request_get();

	/* AuthType auth-openidc + an OPTIONS request with no bearer token:
	 * oidc_check_mixed_userid_oauth short-circuits to OK with an empty user */
	oidc_test_set_auth_type(OIDC_AUTH_TYPE_OPENID_BOTH);
	r->method_number = M_OPTIONS;

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "");
}
END_TEST

START_TEST(test_handle_check_user_id_oauth_mixed_browser_fallback) {
	request_rec *r = oidc_test_request_get();

	/* AuthType auth-openidc, no bearer token and not OPTIONS: the mixed handler
	 * falls back to the OIDC browser flow => 302 to the OP for an auth-capable
	 * request */
	oidc_test_set_auth_type(OIDC_AUTH_TYPE_OPENID_BOTH);
	apr_table_set(r->headers_in, "Accept", "*/*");

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
}
END_TEST

START_TEST(test_handle_check_user_id_oauth_mixed_bearer) {
	request_rec *r = oidc_test_request_get();

	/* a bearer token routes the mixed handler to the OAuth resource-server path
	 * (oidc_oauth_check_userid); with no token validation configured it is
	 * rejected => 401 */
	oidc_test_set_auth_type(OIDC_AUTH_TYPE_OPENID_BOTH);
	apr_table_set(r->headers_in, "Authorization", "Bearer some-access-token");

	int rc = oidc_check_user_id(r);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_fixups_enabled) {
	request_rec *r = oidc_test_request_get();

	/* with the module enabled (AuthType openid-connect) the fixups hook runs the
	 * metrics timing and returns OK */
	ck_assert_int_eq(oidc_fixups(r), OK);
}
END_TEST

/*
 * Tests for handle/jwks.c and handle/content.c
 */

START_TEST(test_handle_jwks_request_empty_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* the fixture has an empty public_keys array => return "{ keys: [] }" with OK */
	int rc = oidc_jwks_request(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_jwks_request_with_public_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* publish one RSA public key (test/public.pem) at the JWKs endpoint so the serialization loop runs */
	const char *dir = oidc_test_srcdir();
	const char *err =
	    oidc_cmd_public_keys_set(oidc_test_cmd_get(OIDCPublicKeyFiles), NULL,
				     apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/public.pem", dir)));
	ck_assert_msg(err == NULL, "could not load public key: %s", err);
	ck_assert_int_gt(oidc_cfg_public_keys_get(c)->nelts, 0);

	int rc = oidc_jwks_request(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

/* the JWKs endpoint publishes public key material only, also for a key that holds a private part */
START_TEST(test_handle_jwks_request_never_publishes_private_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	oidc_json_t *json = NULL;

	/* OIDCPublicKeyFiles does not accept a private key, so put one in the list of keys directly */
	ck_assert_int_eq(
	    oidc_jose_jwk_parse_pem_private_key(
		r->pool, "rsa-priv", apr_psprintf(r->pool, "%s/private.pem", oidc_test_srcdir()), &jwk, &err),
	    TRUE);
	APR_ARRAY_PUSH(c->public_keys, const oidc_jwk_t *) = jwk;

	ck_assert_int_eq(oidc_jwks_request(r, c), OK);
	ck_assert_int_eq(oidc_json_decode_object(r, oidc_util_request_state_get(r, "sent_body"), &json), TRUE);
	const oidc_json_t *key = oidc_json_array_get(oidc_json_object_get(json, "keys"), 0);
	ck_assert_ptr_nonnull(key);

	/* the public members are there */
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(key, "kty")), "RSA");
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(key, "kid")), "rsa-priv");
	ck_assert_ptr_nonnull(oidc_json_object_get(key, "n"));
	ck_assert_ptr_nonnull(oidc_json_object_get(key, "e"));

	/* the private exponent and the CRT parameters are not */
	static const char *const priv[] = {"d", "p", "q", "dp", "dq", "qi"};
	for (size_t i = 0; i < sizeof(priv) / sizeof(priv[0]); i++)
		ck_assert_msg(oidc_json_object_get(key, priv[i]) == NULL, "private member \"%s\" was published",
			      priv[i]);

	oidc_json_decref(json);
	apr_array_pop(c->public_keys);
	oidc_jose_jwk_destroy(jwk);
}
END_TEST

START_TEST(test_handle_content_handler_jwks) {
	request_rec *r = oidc_test_request_get();

	/* match the configured OIDCRedirectURI path */
	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "jwks";
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_content_handler_unknown_redirect_uri_request) {
	request_rec *r = oidc_test_request_get();

	/* matches redirect URI but the request carries none of the recognized parameters */
	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "";
	int rc = oidc_content_handler(r);
	/* the unknown-redirect-URI-request branch leaves rc at OK */
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_content_handler_non_redirect_no_state) {
	request_rec *r = oidc_test_request_get();

	/* path does NOT match the configured OIDCRedirectURI and no request state hints are set
	 * => the dispatcher silently falls through with rc=DECLINED */
	r->parsed_uri.path = apr_pstrdup(r->pool, "/somewhere/else");
	r->args = "";
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, DECLINED);
}
END_TEST

/*
 * Tests for handle/logout.c — drive oidc_logout and oidc_logout_request
 * through the local-logout, front-channel and backchannel branches that
 * the existing test_logout_request doesn't reach.
 */

START_TEST(test_handle_logout_op_request_with_id_token_hint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* configure end_session_endpoint + seed the session with an id_token + issuer so
	 * oidc_logout_build_op_request injects id_token_hint into the OP request URL */
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_idtoken(r, session, "stored-id-token-jwt-here");
	oidc_cfg_provider_end_session_endpoint_set(r->pool, provider, "https://idp.example.com/endsession");

	r->args = "logout=https%3A%2F%2Fwww.example.com%2Floggedout";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	/* the resulting URL must contain the end_session_endpoint, the post_logout_redirect_uri
	 * and an id_token_hint that round-trips through oidc_http_url_encode */
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/endsession?") != NULL,
		      "must redirect to the end_session_endpoint");
	ck_assert_msg(_oidc_strstr(loc, "id_token_hint=stored-id-token-jwt-here") != NULL,
		      "must propagate the id_token_hint from the session");
	ck_assert_msg(_oidc_strstr(loc, "post_logout_redirect_uri=https%3A%2F%2Fwww.example.com%2Floggedout") != NULL,
		      "must url-encode and append the post_logout_redirect_uri");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_op_request_no_session_no_extra_params) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* end_session_endpoint configured, session has no idtoken (empty session) and no
	 * logout_request_params on the provider => the redirect URL has only the
	 * post_logout_redirect_uri appended */
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_cfg_provider_end_session_endpoint_set(r->pool, provider, "https://idp.example.com/endsession?fixed=1");

	r->args = "logout=https%3A%2F%2Fwww.example.com%2Floggedout";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	/* end_session_endpoint already contains '?' so the next param must be appended with '&' */
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/endsession?fixed=1&"
					"post_logout_redirect_uri=https%3A%2F%2Fwww.example.com%2Floggedout") != NULL,
		      "Location must preserve existing query and use '&' as the separator: got %s", loc);
	/* no id_token_hint and no logout_request_params should land here */
	ck_assert_msg(_oidc_strstr(loc, "id_token_hint=") == NULL, "no id_token_hint expected");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_local_no_return_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no ?logout= and no end_session_endpoint configured => local-logout HTML response */
	r->args = "";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/*
 * a logout request is handled without a session and removes the session cookie, which for OIDCSessionType
 * "client-cookie" is a chunked one: the counter cookie that such a request sends along must not make it write
 * a Set-Cookie header for each of the chunks that it announces
 */
START_TEST(test_handle_logout_client_cookie_chunk_count_out_of_bounds) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	int set_cookies = 0;

	c->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s_chunks=100", oidc_cfg_dir_cookie_get(r)));
	oidc_session_load(r, &session);
	ck_assert_ptr_null(session->remote_user);

	r->args = "logout=get";
	ck_assert_int_eq(oidc_logout(r, c, session), OK);

	/* the session cookie and its counter are removed, and that is all */
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	const apr_table_entry_t *elts = (const apr_table_entry_t *)h->elts;
	for (int i = 0; i < h->nelts; i++)
		if (_oidc_strcmp(elts[i].key, "Set-Cookie") == 0)
			set_cookies++;
	ck_assert_int_eq(set_cookies, 2);

	c->session_type = OIDC_SESSION_TYPE_SERVER_CACHE;
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_local_with_return_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* return URL pointing to our hostname is accepted by the open-redirect guard */
	r->args = "logout=https%3A%2F%2Fwww.example.com%2Flogged-out";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_table_str(r->headers_out, "Location", "https://www.example.com/logged-out");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_invalid_return_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a return URL on a different host is rejected as a potential open redirect */
	r->args = "logout=https%3A%2F%2Fevil.example.com%2Foops";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_ne(rc, HTTP_MOVED_TEMPORARILY);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_request_no_url_no_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* direct entry: no session, no URL => "Logged Out" HTML page */
	int rc = oidc_logout_request(r, c, session, NULL, FALSE);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_request_frontchannel_get) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* front-channel "get" style: spec-compliant iframe logout; OP supplies sid+iss */
	r->args = "logout=get&sid=session-id&iss=https%3A%2F%2Fidp.example.com";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);
	/* the recommended caching headers must be emitted */
	const char *cc = apr_table_get(r->err_headers_out, "Cache-Control");
	ck_assert_ptr_nonnull(cc);
	ck_assert_msg(_oidc_strstr(cc, "no-cache") != NULL, "front-channel logout must set no-cache");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_request_frontchannel_img) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* "img" style returns a transparent pixel rather than an HTML body */
	r->args = "logout=img";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/* build a backchannel-logout JWT with the spec-required events claim, HS256-signed
 * with the given symmetric secret (default: NULL events claim is omitted, default:
 * NULL nonce claim is omitted) */
/* the _ex form additionally allows omitting the spec-required "jti" (pass NULL) and "iat"
 * (pass with_iat = FALSE), so the validation of those can be tested; the plain form below
 * keeps the signature its ten callers use */
static char *e2e_sign_backchannel_logout_jwt_ex(request_rec *r, const char *iss, const char *aud, const char *sub,
						const char *jti, apr_byte_t with_events, apr_byte_t with_nonce,
						apr_byte_t with_iat, const char *secret) {
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	ck_assert_ptr_nonnull(jwk);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(pool, "HS256");
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(iss));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string(aud));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string(sub));
	if (jti != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "jti", oidc_json_string(jti));
	apr_time_t now = apr_time_sec(apr_time_now());
	if (with_iat)
		oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	if (with_events) {
		oidc_json_t *events = oidc_json_object();
		oidc_json_object_set_new(events, "http://schemas.openid.net/event/backchannel-logout",
					 oidc_json_object());
		oidc_json_object_set_new(jwt->payload.value.json, "events", events);
	}
	if (with_nonce)
		oidc_json_object_set_new(jwt->payload.value.json, "nonce", oidc_json_string("n1"));
	jwt->payload.iss = apr_pstrdup(pool, iss);
	jwt->payload.sub = apr_pstrdup(pool, sub);
	if (with_iat)
		jwt->payload.iat = now;

	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

static char *e2e_sign_backchannel_logout_jwt(request_rec *r, const char *iss, const char *aud, const char *sub,
					     const char *jti, apr_byte_t with_events, apr_byte_t with_nonce,
					     const char *secret) {
	return e2e_sign_backchannel_logout_jwt_ex(r, iss, aud, sub, jti, with_events, with_nonce, TRUE, secret);
}

/* wrap a compact JWT string in a symmetric JWE (A256KW/A256GCM) using a key derived from the secret the
 * same way the module derives its decryption key, so it round-trips through oidc_logout_backchannel_parse_jwt */
static char *e2e_encrypt_symmetric(request_rec *r, const char *plaintext, const char *secret) {
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, oidc_jose_alg2keysize("A256KW"),
							OIDC_JOSE_ALG_SHA256, TRUE, &jwk),
			 TRUE);
	ck_assert_ptr_nonnull(jwk);

	oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwe->header.alg = apr_pstrdup(pool, "A256KW");
	jwe->header.enc = apr_pstrdup(pool, "A256GCM");
	char *cser = NULL;
	ck_assert_int_eq(oidc_jose_jwe_encrypt(pool, jwe, jwk, plaintext, (int)_oidc_strlen(plaintext), &cser, &err),
			 TRUE);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwe);
	return cser;
}

/* prepare a POST body the way oidc_http_read_post_params expects it */
static void e2e_post_body(request_rec *r, const char *body) {
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, body);
	r->remaining = (apr_size_t)_oidc_strlen(body);
}

START_TEST(test_handle_logout_backchannel_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice", "jti-1",
							   TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);
	/* the recommended caching headers should have been emitted */
	const char *cc = apr_table_get(r->err_headers_out, "Cache-Control");
	ck_assert_ptr_nonnull(cc);

	oidc_session_free(r, session);
}
END_TEST

/* a sid/sub index entry can outlive the session entry it points to (superseded login, cache
 * eviction): a back-channel logout for it must still succeed and clear the index, and must not
 * hand an untouched (uninitialized) session struct to oidc_session_extract */
START_TEST(test_handle_logout_backchannel_dangling_sid_index) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* index "alice" to a session uuid that has no entry behind it */
	const char *sid = oidc_response_make_sid_iss_unique(r, "alice", "https://idp.example.com");
	ck_assert_int_eq(oidc_cache_set_sub(r, sid, "no-such-session-uuid", apr_time_now() + apr_time_from_sec(60)),
			 TRUE);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-dangling", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	/* the dangling index entry must be gone */
	char *uuid = NULL;
	oidc_cache_get_sub(r, sid, &uuid);
	ck_assert_ptr_null(uuid);

	oidc_session_free(r, session);
}
END_TEST

/* a logout token missing a claim that OpenID Connect Back-Channel Logout 1.0 section 2.4
 * makes REQUIRED must be rejected: "iat" is what bounds replay, and "jti" is what makes a
 * replay detectable at all */
static void e2e_backchannel_logout_missing_claim(const char *jti, apr_byte_t with_iat) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt_ex(r, "https://idp.example.com", "client_id", "alice", jti,
							      TRUE, FALSE, with_iat, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	ck_assert_int_eq(oidc_logout(r, c, session), HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}

START_TEST(test_handle_logout_backchannel_missing_iat) {
	e2e_backchannel_logout_missing_claim("jti-no-iat", FALSE);
}
END_TEST

START_TEST(test_handle_logout_backchannel_missing_jti) {
	e2e_backchannel_logout_missing_claim(NULL, TRUE);
}
END_TEST

START_TEST(test_handle_logout_backchannel_encrypted) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* Decrypt an HS256 logout token before its provider is known using the client-secret-derived key. */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-enc", TRUE, FALSE, secret);
	char *logout_jwe = e2e_encrypt_symmetric(r, logout_jwt, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwe));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_by_sub) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* create and persist a session indexed by a real "sid" AND (back-channel logout enabled) by "sub" */
	const char *uuid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, iss);
	oidc_session_set_session_expires(r, session, session->expiry);
	session->sid = oidc_response_make_sid_iss_unique(r, "real-sid", iss);
	session->sub = oidc_response_make_sid_iss_unique(r, "alice-sub", iss);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	/* a back-channel logout token carrying only "sub" must locate the session via the secondary index */
	char *logout_jwt =
	    e2e_sign_backchannel_logout_jwt(r, iss, "client_id", "alice-sub", "jti-by-sub", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	/* the session and BOTH of its cache index entries are now gone */
	char *v = NULL;
	oidc_cache_get_session(r, uuid, &v);
	ck_assert_ptr_null(v);
	oidc_cache_get_sid(r, oidc_response_make_sid_iss_unique(r, "real-sid", iss), &v);
	ck_assert_ptr_null(v);
	oidc_cache_get_sub(r, oidc_response_make_sid_iss_unique(r, "alice-sub", iss), &v);
	ck_assert_ptr_null(v);

	oidc_session_free(r, session);
}
END_TEST

/* log "sub" in with an id_token that carries "sid" (none when NULL) and return the stored session */
static oidc_session_t *e2e_login_session(request_rec *r, oidc_cfg_t *c, oidc_provider_t *provider, const char *sub,
					 const char *sid) {
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, sub);
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;
	if (sid != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "sid", oidc_json_string(sid));
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_auth_response_t response = {
	    .remote_user = sub,
	    .id_token = "idt",
	    .id_token_jwt = jwt,
	    .access_token = "AT",
	    .access_token_type = "Bearer",
	    .expires_in = 600,
	    .scope = "openid",
	    .state = "st",
	    .original_url = "https://www.example.com/protected/",
	};
	ck_assert_int_eq(oidc_response_save_in_session(r, c, session, provider, &response), TRUE);
	oidc_jose_jwt_destroy(jwt);
	return session;
}

static apr_byte_t e2e_session_cached(request_rec *r, const char *uuid) {
	char *v = NULL;
	oidc_cache_get_session(r, uuid, &v);
	return (v != NULL) ? TRUE : FALSE;
}

/* an unauthenticated front-channel logout request, i.e. one that carries no session */
static void e2e_frontchannel_logout(request_rec *r, oidc_cfg_t *c, const char *sid, const char *iss) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	r->args = apr_psprintf(r->pool, "logout=get&sid=%s&iss=%s", oidc_http_url_encode(r, sid),
			       oidc_http_url_encode(r, iss));
	ck_assert_int_eq(oidc_logout(r, c, session), OK);
	oidc_session_free(r, session);
}

static int e2e_backchannel_logout(request_rec *r, oidc_cfg_t *c, const char *iss, const char *sub, const char *jti,
				  const char *secret) {
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, iss, "client_id", sub, jti, TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	int rc = oidc_logout(r, c, session);
	oidc_session_free(r, session);
	return rc;
}

/*
 * front-channel logout is unauthenticated: naming a user's (often guessable) sub as the "sid" must not
 * terminate that user's session, whether the sub is indexed because back-channel logout is enabled or
 * because the id_token carried no sid
 */
START_TEST(test_handle_logout_frontchannel_cannot_reach_sub_index) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);

	oidc_session_t *carol = e2e_login_session(r, c, provider, "carol@example.com", NULL);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));
	oidc_session_t *alice = e2e_login_session(r, c, provider, "alice@example.com", "alice-sid");
	ck_assert_ptr_nonnull(alice->sub);

	e2e_frontchannel_logout(r, c, "alice@example.com", iss);
	ck_assert_int_eq(e2e_session_cached(r, alice->uuid), TRUE);
	e2e_frontchannel_logout(r, c, "carol@example.com", iss);
	ck_assert_int_eq(e2e_session_cached(r, carol->uuid), TRUE);

	/* the sid itself does terminate the session, and clears its sub index too */
	e2e_frontchannel_logout(r, c, "alice-sid", iss);
	ck_assert_int_eq(e2e_session_cached(r, alice->uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_sub(r, alice->sub, &v);
	ck_assert_ptr_null(v);

	oidc_session_free(r, carol);
	oidc_session_free(r, alice);
}
END_TEST

/* a sub-only back-channel logout token terminates a session whose id_token carried no sid, also
 * without back-channel logout being advertised */
START_TEST(test_handle_logout_backchannel_by_sub_without_sid_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	oidc_session_t *carol = e2e_login_session(r, c, provider, "carol", NULL);
	ck_assert_int_eq(e2e_session_cached(r, carol->uuid), TRUE);

	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "carol", "jti-no-sid-claim", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, carol->uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_sub(r, carol->sub, &v);
	ck_assert_ptr_null(v);

	oidc_session_free(r, carol);
}
END_TEST

/* a session created by an earlier version has its sub index entry in the sid section; a sub-only
 * back-channel logout token must still find it */
START_TEST(test_handle_logout_backchannel_by_sub_legacy_index) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	const char *uuid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
	const char *legacy = oidc_response_make_sid_iss_unique(r, "dave", iss);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "dave");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, iss);
	oidc_session_set_session_expires(r, session, session->expiry);
	session->sid = apr_pstrdup(r->pool, legacy);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "dave", "jti-legacy-index", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_sid(r, legacy, &v);
	ck_assert_ptr_null(v);

	oidc_session_free(r, session);
}
END_TEST

/* the Set-Cookie headers of the response that set or clear the session cookie */
static int e2e_session_cookies_set(request_rec *r) {
	const char *prefix = apr_psprintf(r->pool, "%s=", oidc_cfg_dir_cookie_get(r));
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	const apr_table_entry_t *elts = (const apr_table_entry_t *)h->elts;
	int n = 0;
	for (int i = 0; i < h->nelts; i++)
		if ((_oidc_strcmp(elts[i].key, "Set-Cookie") == 0) &&
		    (_oidc_strncmp(elts[i].val, prefix, _oidc_strlen(prefix)) == 0))
			n++;
	return n;
}

/*
 * the sub index is shared by the sessions of a user and points to the latest one: a logout by the sid of an earlier
 * session must leave it to that one, or a logout token that carries only the sub no longer finds it; and the
 * response to a back-channel logout, which goes to the provider, sets no session cookie (a front-channel one comes
 * from the browser, and clears its cookie)
 */
START_TEST(test_handle_logout_by_sid_keeps_sub_index_of_newer_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *earlier = e2e_login_session(r, c, provider, "erin", "erin-sid-1");
	oidc_session_t *later = e2e_login_session(r, c, provider, "erin", "erin-sid-2");
	char *v = NULL;
	oidc_cache_get_sub(r, later->sub, &v);
	ck_assert_ptr_nonnull(v);
	ck_assert_str_eq(v, later->uuid);

	e2e_frontchannel_logout(r, c, "erin-sid-1", iss);
	ck_assert_int_eq(e2e_session_cached(r, earlier->uuid), FALSE);
	ck_assert_int_eq(e2e_session_cached(r, later->uuid), TRUE);
	v = NULL;
	oidc_cache_get_sub(r, later->sub, &v);
	ck_assert_msg((v != NULL) && (_oidc_strcmp(v, later->uuid) == 0),
		      "the sub index of the later session was removed with the earlier one");

	/* the provider's request carries no cookies of the browser, which the fixture's request has */
	apr_table_unset(r->headers_in, "Cookie");
	apr_table_clear(r->err_headers_out);
	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "erin", "jti-sub-of-later", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, later->uuid), FALSE);
	ck_assert_msg(e2e_session_cookies_set(r) == 0, "a session cookie was set: %s",
		      apr_table_get(r->err_headers_out, "Set-Cookie"));

	oidc_session_free(r, earlier);
	oidc_session_free(r, later);
}
END_TEST

/* a revoked session takes its sid and sub index entries with it, as in a logout, and the response, which goes to the
 * caller of the revocation, sets no session cookie */
START_TEST(test_handle_revoke_session_removes_index_entries) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *session = e2e_login_session(r, c, provider, "frank", "frank-sid");
	ck_assert_ptr_nonnull(session->sid);
	ck_assert_ptr_nonnull(session->sub);

	apr_table_clear(r->err_headers_out);
	r->args = apr_psprintf(r->pool, "revoke_session=%s", session->uuid);
	ck_assert_int_eq(oidc_revoke_session(r, c), OK);
	ck_assert_str_eq(r->user, "");
	ck_assert_int_eq(e2e_session_cached(r, session->uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_sid(r, session->sid, &v);
	ck_assert_ptr_null(v);
	oidc_cache_get_sub(r, session->sub, &v);
	ck_assert_ptr_null(v);
	ck_assert_int_eq(e2e_session_cookies_set(r), 0);

	oidc_session_free(r, session);
}
END_TEST

/* a copy of the stored session as a request loads it that is still working with it */
static oidc_session_t *e2e_session_in_flight(request_rec *r, oidc_cfg_t *c, const char *uuid) {
	oidc_session_t *z = apr_pcalloc(r->pool, sizeof(oidc_session_t));
	ck_assert_int_eq(oidc_session_load_cache_by_uuid(r, c, uuid, z), TRUE);
	ck_assert_int_eq(oidc_session_extract(r, z), TRUE);
	return z;
}

/*
 * discussion #1405: a back-channel logout that removes a session while a request on another worker is still
 * working with it, e.g. refreshing its access token, is not undone when that request stores the session; a
 * revocation is not either
 */
START_TEST(test_handle_logout_backchannel_not_undone_by_request_in_flight) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *session = e2e_login_session(r, c, provider, "gina", "gina-sid");
	oidc_session_t *in_flight = e2e_session_in_flight(r, c, session->uuid);
	apr_table_unset(r->headers_in, "Cookie");
	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "gina", "jti-in-flight", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, session->uuid), FALSE);

	oidc_session_set_access_token(r, in_flight, "AT-refreshed");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_msg(e2e_session_cached(r, session->uuid) == FALSE,
		      "the back-channel logout was undone by a request that was using the session");
	oidc_session_free(r, in_flight);
	oidc_session_free(r, session);

	session = e2e_login_session(r, c, provider, "gina", "gina-sid-2");
	in_flight = e2e_session_in_flight(r, c, session->uuid);
	r->args = apr_psprintf(r->pool, "revoke_session=%s", session->uuid);
	ck_assert_int_eq(oidc_revoke_session(r, c), OK);
	oidc_session_set_access_token(r, in_flight, "AT-refreshed");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_msg(e2e_session_cached(r, session->uuid) == FALSE,
		      "the revocation was undone by a request that was using the session");
	oidc_session_free(r, in_flight);
	oidc_session_free(r, session);
}
END_TEST

/*
 * a back-channel logout of a session that has expired by its own account while the cache still has it: it is removed
 * as any other, and the response, which goes to the provider, sets no cookie
 */
START_TEST(test_handle_logout_backchannel_expired_session_sets_no_cookie) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *session = e2e_login_session(r, c, provider, "ivan", "ivan-sid");
	char *s_json = NULL;
	ck_assert_int_eq(oidc_cache_get_session(r, session->uuid, &s_json), TRUE);
	ck_assert_ptr_nonnull(s_json);
	json_error_t err;
	json_t *json = json_loads(s_json, 0, &err);
	ck_assert_ptr_nonnull(json);
	ck_assert_ptr_nonnull(json_object_get(json, "e"));
	ck_assert_int_eq(json_object_set_new(json, "e", json_integer(1)), 0);
	char *s_expired = json_dumps(json, JSON_COMPACT);
	ck_assert_ptr_nonnull(s_expired);
	ck_assert_int_eq(oidc_cache_set_session(r, session->uuid, s_expired, apr_time_now() + apr_time_from_sec(3600)),
			 TRUE);
	free(s_expired);
	json_decref(json);

	apr_table_unset(r->headers_in, "Cookie");
	apr_table_clear(r->err_headers_out);
	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "ivan", "jti-expired", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, session->uuid), FALSE);
	ck_assert_msg(e2e_session_cookies_set(r) == 0, "a back-channel logout of an expired session set a cookie: %s",
		      apr_table_get(r->err_headers_out, "Set-Cookie"));

	oidc_session_free(r, session);
}
END_TEST

/*
 * a back-channel logout of a session that the cache has lost, e.g. evicted, but that a request is still working with:
 * the index entry says that there was such a session, so it leaves the marker of its removal all the same, and that
 * request does not store it again
 */
START_TEST(test_handle_logout_backchannel_of_evicted_session_not_undone) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *session = e2e_login_session(r, c, provider, "judy", "judy-sid");
	oidc_session_t *in_flight = e2e_session_in_flight(r, c, session->uuid);
	ck_assert_int_eq(oidc_cache_set_session(r, session->uuid, NULL, 0), TRUE);

	apr_table_unset(r->headers_in, "Cookie");
	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "judy", "jti-evicted", secret), OK);

	oidc_session_set_access_token(r, in_flight, "AT-refreshed");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_msg(e2e_session_cached(r, session->uuid) == FALSE,
		      "the back-channel logout of an evicted session was undone by a request that was using it");

	oidc_session_free(r, in_flight);
	oidc_session_free(r, session);
}
END_TEST

/*
 * a revocation of a session that is in the cache but cannot be read leaves the marker of its removal, as one that can
 * be read does: a request that is using it has a copy from when it could
 */
START_TEST(test_handle_revoke_session_unreadable_leaves_marker) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	const apr_time_t future = apr_time_now() + apr_time_from_sec(3600);

	oidc_session_t *z = NULL;
	oidc_session_load(r, &z);
	const char *uuid = apr_pstrdup(r->pool, z->uuid);
	oidc_session_free(r, z);

	/* an entry that is not the session that its key says it is */
	const char *s_json =
	    apr_psprintf(r->pool, "{\"i\":\"some-other-id\",\"e\":%d,\"r\":\"kate\"}", (int)apr_time_sec(future));
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, s_json, future), TRUE);

	r->args = apr_psprintf(r->pool, "revoke_session=%s", uuid);
	ck_assert_int_eq(oidc_revoke_session(r, c), OK);
	ck_assert_int_eq(e2e_session_cached(r, uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_session_removed(r, uuid, &v);
	ck_assert_ptr_nonnull(v);
}
END_TEST

/* the revocation endpoint is not authenticated: a request for a session that is not there leaves nothing behind */
START_TEST(test_handle_revoke_session_unknown_leaves_no_marker) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	const char *uuid = "6666666666666666666666666666666666666666666666666666666666666666";

	r->args = apr_psprintf(r->pool, "revoke_session=%s", uuid);
	ck_assert_int_eq(oidc_revoke_session(r, c), OK);
	char *v = NULL;
	oidc_cache_get_session_removed(r, uuid, &v);
	ck_assert_ptr_null(v);
}
END_TEST

START_TEST(test_handle_logout_backchannel_missing_events_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* JWT signs and verifies, but no events claim => spec violation => BAD_REQUEST */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice", "jti-2",
							   FALSE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_nonce_claim_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* a logout token containing a "nonce" claim is rejected per OIDC backchannel spec */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice", "jti-3",
							   TRUE, TRUE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_no_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* POST to the backchannel endpoint without a logout_token => BAD_REQUEST */
	r->args = "logout=backchannel";
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->remaining = 0;
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_get_method_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a GET to the backchannel endpoint cannot carry POST parameters => BAD_REQUEST */
	r->args = "logout=backchannel";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_unsigned_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an alg "none" logout token parses but must be rejected as unsigned */
	const char *logout_jwt = "eyJhbGciOiJub25lIn0."
				 "eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6ImFsaWNlIn0.";
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_unknown_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	/* metadata-driven multi-provider setup: an unknown issuer does not fall
	 * back to the static provider but fails to resolve */
	c->metadata_dir = apr_pstrdup(r->pool, "/no-such-metadata-dir");

	/* a valid signature but an issuer no provider is configured for */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://unknown.example.org", "client_id", "alice",
							   "jti-unknown-iss", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* a logout token without an "iss" claim, which anyone can send since the provider is looked up before the
 * signature is verified, is refused: with OIDCMetadataDir the lookup dereferenced the missing issuer */
START_TEST(test_handle_logout_backchannel_no_issuer_metadata_dir) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	c->metadata_dir = apr_pstrdup(r->pool, "/no-such-metadata-dir");

	/* {"alg":"HS256"} . {} . <any signature>, and one where "iss" is not a string */
	static const char *const tokens[] = {"eyJhbGciOiJIUzI1NiJ9.e30.AA", "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOjEyM30.AA"};
	for (size_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++) {
		char *body = apr_psprintf(r->pool, "logout_token=%s", tokens[i]);
		e2e_post_body(r, body);
		r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
		r->remaining = (apr_size_t)_oidc_strlen(r->args);
		ck_assert_int_eq(oidc_logout(r, c, session), HTTP_BAD_REQUEST);
	}

	/* the same lookup by any other caller without an issuer finds no provider */
	ck_assert_ptr_null(oidc_provider_for_issuer(r, c, NULL, FALSE));

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_alg_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	/* the provider is pinned to RS256 id_tokens: an HS256 logout token must be refused */
	oidc_cfg_provider_id_token_signed_response_alg_set(r->pool, provider, "RS256");

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-alg-mismatch", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_bad_signature) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_cfg_provider_client_secret_set(r->pool, provider, "the-real-client-secret-0123456789");

	/* signed with a different secret than the provider's client secret */
	char *logout_jwt =
	    e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice", "jti-bad-sig", TRUE,
					    FALSE, "a-completely-different-secret-0123456789");
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_no_sub_no_sid) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* verifies fine but carries neither a "sub" nor a "sid" claim */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", NULL,
							   "jti-no-sub-sid", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_frontchannel_no_iss_static_provider) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an Entra-ID-style front-channel logout carrying a sid but no iss: the
	 * statically configured provider is used as a fallback */
	r->args = "logout=get&sid=some-unknown-sid";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_frontchannel_accept_png_pixel) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* "get" style logout with an Accept header preferring image/png yields the
	 * transparent pixel (prepped into request state for the content handler) */
	apr_table_set(r->headers_in, "Accept", "image/png");
	r->args = "logout=get";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/*
 * An unauthenticated front-channel logout clears local state without revoking tokens. The later
 * authenticated logout is the positive control for the mock server's single request.
 */
START_TEST(test_handle_logout_frontchannel_by_sid_does_not_revoke) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);

	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_revocation_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* Bound the positive-control POST so an unexpected earlier revocation fails quickly. */
	oidc_http_timeout_t *timeout = oidc_cfg_http_timeout_long_get(c);
	timeout->request_timeout = 1;
	timeout->connect_timeout = 1;
	timeout->retries = 0;

	/* create and persist a session indexed by sid, holding a token that could be revoked */
	const char *uuid = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
	oidc_session_t *stored = NULL;
	oidc_session_load(r, &stored);
	stored->uuid = apr_pstrdup(r->pool, uuid);
	stored->remote_user = apr_pstrdup(r->pool, "alice");
	stored->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, stored, iss);
	oidc_session_set_session_expires(r, stored, stored->expiry);
	oidc_session_set_refresh_token(r, stored, "RT-victim");
	stored->sid = oidc_response_make_sid_iss_unique(r, "fc-sid", iss);
	ck_assert_int_eq(oidc_session_save(r, stored, OIDC_SESSION_SAVE_NEW), TRUE);

	/* the incoming front-channel request itself carries no session */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	r->args = apr_psprintf(r->pool, "logout=get&sid=fc-sid&iss=%s", oidc_http_url_encode(r, iss));
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	/* the stored session is gone */
	char *v = NULL;
	oidc_cache_get_session(r, uuid, &v);
	ck_assert_ptr_null(v);
	oidc_session_free(r, session);

	/* a logout that does carry the session may revoke, and is what the server captures */
	oidc_session_t *owner = NULL;
	oidc_session_load(r, &owner);
	owner->remote_user = apr_pstrdup(r->pool, "bob");
	oidc_session_set_issuer(r, owner, iss);
	oidc_session_set_refresh_token(r, owner, "RT-owner");
	r->args = NULL;
	ck_assert_int_eq(oidc_logout_request(r, c, owner, NULL, TRUE), OK);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_ptr_nonnull(cap);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "token=RT-owner") != NULL,
		      "the authenticated logout must be the one that revokes: got %s", cap->body);
	ck_assert_msg(_oidc_strstr(cap->body, "RT-victim") == NULL,
		      "an unauthenticated front-channel logout must not revoke the session's tokens: got %s",
		      cap->body);

	oidc_test_http_server_stop(srv);
	oidc_session_free(r, owner);
	oidc_session_free(r, stored);
}
END_TEST

/* seed a fresh session that qualifies for the revoke-on-logout branch */
static oidc_session_t *e2e_revocable_session(request_rec *r, const oidc_provider_t *provider) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_refresh_token(r, session, "RT-neg");
	return session;
}

/* token revocation negative paths: no issuer in the session, disabled via env
 * var, a failing token endpoint auth setup and an unreachable endpoint */
START_TEST(test_handle_logout_revoke_tokens_negatives) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;

	/* 1: no issuer in the session so no provider can be resolved */
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_refresh_token(r, session, "RT-neg");
	ck_assert_int_eq(oidc_logout_request(r, c, session, NULL, TRUE), OK);
	oidc_session_free(r, session);

	/* 2: revocation disabled through the environment variable */
	session = e2e_revocable_session(r, provider);
	oidc_cfg_provider_revocation_endpoint_url_set(r->pool, provider, "https://idp.example.com/revoke");
	apr_table_set(r->subprocess_env, "OIDC_DONT_REVOKE_TOKENS_BEFORE_LOGOUT", "1");
	ck_assert_int_eq(oidc_logout_request(r, c, session, NULL, TRUE), OK);
	apr_table_unset(r->subprocess_env, "OIDC_DONT_REVOKE_TOKENS_BEFORE_LOGOUT");
	oidc_session_free(r, session);

	/* 3: a token endpoint auth method that cannot be satisfied (no client keys) */
	session = e2e_revocable_session(r, provider);
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(r->pool, c, provider, "private_key_jwt"));
	ck_assert_int_eq(oidc_logout_request(r, c, session, NULL, TRUE), OK);
	oidc_cfg_provider_token_endpoint_auth_set(r->pool, c, provider, "client_secret_basic");
	oidc_session_free(r, session);

	/* 4: an unreachable revocation endpoint makes the revocation call fail with a warning */
	session = e2e_revocable_session(r, provider);
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_revocation_endpoint_url_set(r->pool, provider,
						      apr_psprintf(r->pool, "http://127.0.0.1:%d/revoke", free_port));
	ck_assert_int_eq(oidc_logout_request(r, c, session, NULL, TRUE), OK);
	oidc_session_free(r, session);
}
END_TEST

/* an unparsable logout token is rejected outright */
START_TEST(test_handle_logout_backchannel_garbage_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	char *body = "logout_token=this-is-not-a-jwt";
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* replaying the same jti is caught by the replay cache */
START_TEST(test_handle_logout_backchannel_jti_replay) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-replayed", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));

	oidc_session_load(r, &session);
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);
	ck_assert_int_eq(oidc_logout(r, c, session), OK);
	oidc_session_free(r, session);

	/* the exact same token again: the jti is in the replay cache now */
	oidc_session_load(r, &session);
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);
	ck_assert_int_eq(oidc_logout(r, c, session), HTTP_BAD_REQUEST);
	oidc_session_free(r, session);
}
END_TEST

/* a back-channel logout request that repeats the logout_token is rejected, not silently last-wins */
START_TEST(test_handle_logout_backchannel_duplicate_logout_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-dup", TRUE, FALSE, secret);
	char *enc = oidc_http_url_encode(r, logout_jwt);
	char *body = apr_psprintf(r->pool, "logout_token=%s&logout_token=%s", enc, enc);
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	ck_assert_int_eq(oidc_logout(r, c, session), HTTP_BAD_REQUEST);
	oidc_session_free(r, session);
}
END_TEST

/* a cache backend that errors only on the jti section, so the surrounding sid/session lookups still
 * work and the fail-open behaviour can be observed in isolation */
static const oidc_cache_t *e2e_jti_passthrough_impl = NULL;
static int e2e_jti_cache_failure_mode = 0; /* 1 = fail the jti-section get, 2 = fail the jti-section set */

static apr_byte_t e2e_jti_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	if ((e2e_jti_cache_failure_mode == 1) && (_oidc_strcmp(section, OIDC_CACHE_SECTION_JTI) == 0)) {
		*value = NULL;
		return FALSE;
	}
	return e2e_jti_passthrough_impl->get(r, section, key, value);
}

static apr_byte_t e2e_jti_cache_set(request_rec *r, const char *section, const char *key, const char *value,
				    apr_time_t expiry) {
	if ((e2e_jti_cache_failure_mode == 2) && (_oidc_strcmp(section, OIDC_CACHE_SECTION_JTI) == 0))
		return FALSE;
	return e2e_jti_passthrough_impl->set(r, section, key, value, expiry);
}

static oidc_cache_t e2e_jti_failure_cache = {"jti-section-failure", 1,	 NULL, NULL, e2e_jti_cache_get,
					     e2e_jti_cache_set,	    NULL};

/* JTI cache errors fail open without preventing back-channel logout from clearing the sid index. */
START_TEST(test_handle_logout_backchannel_jti_cache_errors_fail_open) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_cache_t *old_impl = (oidc_cache_t *)c->cache.impl;
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	for (int mode = 1; mode <= 2; mode++) {
		const char *sub = apr_psprintf(r->pool, "alice-%d", mode);
		oidc_session_t *session = NULL;
		oidc_session_load(r, &session);

		/* a sub index pointing at a (dangling) session uuid, so the logout has real work to do */
		const char *sid = oidc_response_make_sid_iss_unique(r, sub, "https://idp.example.com");
		ck_assert_int_eq(
		    oidc_cache_set_sub(r, sid, "no-such-session-uuid", apr_time_now() + apr_time_from_sec(60)), TRUE);

		char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", sub,
								   apr_psprintf(r->pool, "jti-cache-error-%d", mode),
								   TRUE, FALSE, secret);
		char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
		e2e_post_body(r, body);
		r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
		r->remaining = (apr_size_t)_oidc_strlen(r->args);

		e2e_jti_passthrough_impl = old_impl;
		e2e_jti_cache_failure_mode = mode;
		c->cache.impl = &e2e_jti_failure_cache;
		ck_assert_int_eq(oidc_logout(r, c, session), OK);
		c->cache.impl = old_impl;
		e2e_jti_cache_failure_mode = 0;

		/* the logout still ran to completion and cleared the sub index */
		char *uuid = NULL;
		oidc_cache_get_sub(r, sid, &uuid);
		ck_assert_ptr_null(uuid);

		oidc_session_free(r, session);
	}
}
END_TEST

/* an events claim without the back-channel logout member object is rejected */
START_TEST(test_handle_logout_backchannel_events_wrong_member) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* like e2e_sign_backchannel_logout_jwt but with an events object lacking the blogout key */
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(pool, "HS256");
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("https://idp.example.com"));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string("client_id"));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "jti", oidc_json_string("jti-wrong-events"));
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_t *events = oidc_json_object();
	oidc_json_object_set_new(events, "http://schemas.openid.net/event/some-other-event", oidc_json_object());
	oidc_json_object_set_new(jwt->payload.value.json, "events", events);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.sub = apr_pstrdup(pool, "alice");
	jwt->payload.iat = now;
	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwk, FALSE, &err), TRUE);
	char *logout_jwt = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(logout_jwt);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);

	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* refreshing the id_token_hint before logout fails soft when the token endpoint is unusable */
START_TEST(test_handle_logout_op_request_refresh_hint_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_idtoken(r, session, "stored-id-token-jwt-here");
	oidc_cfg_provider_end_session_endpoint_set(r->pool, provider, "https://idp.example.com/endsession");
	apr_table_set(r->subprocess_env, "OIDC_REFRESH_TOKENS_BEFORE_LOGOUT", "1");

	r->args = "logout=https%3A%2F%2Fwww.example.com%2Floggedout";
	int rc = oidc_logout(r, c, session);
	apr_table_unset(r->subprocess_env, "OIDC_REFRESH_TOKENS_BEFORE_LOGOUT");
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	/* the refresh failed (no refresh token, no token endpoint) so no id_token_hint is sent */
	ck_assert_msg(_oidc_strstr(loc, "id_token_hint=") == NULL, "no id_token_hint after failed refresh: got %s",
		      loc);

	oidc_session_free(r, session);
}
END_TEST

/*
 * Tests for handle/request_uri.c — the request-object-by-reference
 * endpoint that the OP fetches when the RP advertises a request_uri
 * during the authorization request.
 */

START_TEST(test_handle_request_uri_missing_param) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* call without a request_uri= parameter => BAD_REQUEST */
	r->args = "";
	int rc = oidc_request_uri(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_request_uri_not_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* parameter present but the referenced ID is not in the request-uri cache => NOT_FOUND */
	r->args = "request_uri=missing-ref";
	int rc = oidc_request_uri(r, c);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);
}
END_TEST

START_TEST(test_handle_request_uri_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* prime the request-uri cache with a JWT-shaped payload then serve it back */
	const char *ref = "abc123";
	const char *jwt = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJjbGllbnQifQ.";
	oidc_cache_set_request_uri(r, ref, jwt, apr_time_now() + apr_time_from_sec(60));

	r->args = apr_psprintf(r->pool, "request_uri=%s", ref);
	int rc = oidc_request_uri(r, c);
	ck_assert_int_eq(rc, OK);
	/* oidc_http_content_prep stamps r->user="" and stores the body + content-type
	 * in the request state for the content handler to flush */
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");
	ck_assert_str_eq(oidc_util_request_state_get(r, "data"), jwt);
	ck_assert_str_eq(oidc_util_request_state_get(r, "content_type"), OIDC_HTTP_CONTENT_TYPE_JWT);
	/* the cache entry is consumed in a single shot — a follow-up call must 404 */
	char *check = NULL;
	oidc_cache_get_request_uri(r, ref, &check);
	ck_assert_ptr_null(check);
}
END_TEST

/*
 * Tests for the oidc_redirect_uri_request dispatcher in
 * mod_auth_openidc.c — focus on the routing decisions (which branch is
 * selected for a given request shape) rather than re-testing the
 * sub-handlers, which the other suites above cover.
 */

START_TEST(test_handle_dispatch_jwks) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* ?jwks must short-circuit to OK and stamp r->user="" so the
	 * authn hook lets the content handler serve the JWKS document;
	 * oidc_util_url_has_parameter matches on "name=" so the value is irrelevant */
	r->args = "jwks=1";
	r->method_number = M_GET;
	r->user = NULL;
	int rc = oidc_redirect_uri_request(r, c, session);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");

	oidc_session_free(r, session);
}
END_TEST

/* a request for the info hook is handled as one, with the session checks that come with it, also when it
 * names a request that is served without a session as well: the content handler serves "info" first */
START_TEST(test_handle_dispatch_info_takes_precedence) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	r->method_number = M_GET;

	static const char *const args[] = {"jwks=1&info=json", "info=json&jwks=1", "dpop=x&info=json"};
	for (size_t i = 0; i < sizeof(args) / sizeof(args[0]); i++) {
		r->args = apr_pstrdup(r->pool, args[i]);
		r->user = NULL;
		/* no session: refused, instead of left to the content handler with an empty user */
		ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_UNAUTHORIZED);
		ck_assert_ptr_null(r->user);
	}

	/* a session that is not valid for this host is refused as it is for a plain info request */
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_cookie_domain(r, session, "other.example.com");
	r->args = "jwks=1&info=json";
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_UNAUTHORIZED);

	oidc_session_free(r, session);
}
END_TEST

/*
 * the remaining dispatch-table entries whose handlers are thin wrappers around a sub-feature: each
 * is asserted to have been routed to, by the distinctive status its sub-handler returns when the
 * request carries nothing else it can use.
 */

START_TEST(test_handle_dispatch_request_uri) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a request object is fetched by reference from the cache; an unknown reference is a 404 */
	r->args = "request_uri=nonexistent";
	r->method_number = M_GET;
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_NOT_FOUND);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_dispatch_remove_at_cache) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a token that was never cached cannot be invalidated */
	r->args = "remove_at_cache=at-1";
	r->method_number = M_GET;
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_NOT_FOUND);

	/* ... one that was is removed */
	char *entry = NULL;
	oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, c, "at-1"), "{\"sub\":\"alice\"}",
				    apr_time_now() + apr_time_from_sec(60));
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), OK);
	oidc_cache_get_access_token(r, oidc_oauth_cache_key(r, c, "at-1"), &entry);
	ck_assert_ptr_null(entry);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_dispatch_revoke_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* the named session is dropped from the server-side cache, and r->user is stamped so the
	 * authorization phase does not reject the (unauthenticated) revocation call */
	char *entry = NULL;
	oidc_cache_set_session(r, "sess-1", "{\"sub\":\"alice\"}", apr_time_now() + apr_time_from_sec(60));
	r->args = "revoke_session=sess-1";
	r->method_number = M_GET;
	r->user = NULL;
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), OK);
	ck_assert_ptr_nonnull(r->user);
	oidc_cache_get_session(r, "sess-1", &entry);
	ck_assert_ptr_null(entry);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_dispatch_dpop) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* ?dpop must short-circuit to OK and stamp r->user="" so the
	 * authn hook lets the content handler serve the DPoP proof */
	r->args = "dpop=1";
	r->method_number = M_GET;
	r->user = NULL;
	int rc = oidc_redirect_uri_request(r, c, session);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_dispatch_info_no_session_returns_unauthorized) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* ?info on an empty session (remote_user == NULL) must return 401
	 * without touching any of the info-handler internals */
	ck_assert_ptr_null(session->remote_user);
	r->args = "info=json";
	r->method_number = M_GET;
	int rc = oidc_redirect_uri_request(r, c, session);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_dispatch_unknown_args_returns_500) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a GET to the redirect URI carrying args that match none of the
	 * recognised parameters falls through to the invalid-request handler
	 * which returns HTTP_INTERNAL_SERVER_ERROR via oidc_util_html_send_error */
	r->args = "unrecognized=1";
	r->method_number = M_GET;
	int rc = oidc_redirect_uri_request(r, c, session);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_dispatch_empty_args_routes_to_implicit_flow) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a "bare" GET to the redirect URI (no args) is the implicit-flow
	 * fragment-mode bootstrap: the dispatcher must hand off to
	 * oidc_javascript_implicit which preps an HTML page and returns OK */
	r->args = NULL;
	r->method_number = M_GET;
	r->user = NULL;
	int rc = oidc_redirect_uri_request(r, c, session);
	ck_assert_int_eq(rc, OK);
	/* oidc_util_html_content_prep stores the body under the "body" request
	 * state key and stamps r->user="" so the content handler runs */
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");
	const char *html = oidc_util_request_state_get(r, "body");
	ck_assert_ptr_nonnull(html);
	ck_assert_msg(_oidc_strstr(html, "form") != NULL,
		      "implicit-flow body must contain the fragment-collecting form");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_dispatch_logout_takes_precedence_over_post_authn) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* A POST with ?logout= must reach back-channel logout before authorization-response handling. */
	r->args = "logout=backchannel";
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->remaining = 0;
	int rc = oidc_redirect_uri_request(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* (re-)populate the session fields that oidc_handle_existing_session consumes; the
 * logout/authenticate error actions kill the session so each sub-scenario re-seeds it */
static void existing_session_seed(request_rec *r, oidc_session_t *session, apr_byte_t with_issuer) {
	session->remote_user = apr_pstrdup(r->pool, "alice");
	if (with_issuer)
		oidc_session_set_issuer(r, session, "https://idp.example.com");
	/* must match the current host so oidc_session_check_cookie_domain passes */
	oidc_session_set_cookie_domain(r, session, "www.example.com");
	/* keep the session within its maximum duration */
	oidc_session_set_session_expires(r, session, apr_time_now() + apr_time_from_sec(3600));
}

/* drive an authorization response, a bare error response and a discovery response
 * through the redirect-URI dispatch table (rather than calling the handlers directly) */
START_TEST(test_handle_dispatch_response_and_discovery) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;

	/* 1: a complete code-flow authorization response through the dispatcher */
	const char *secret = "dispatch-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));
	oidc_test_http_response_t resp = {0};
	resp.status_code = 200;
	resp.content_type = "application/json";
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-dsp", secret);
	resp.body = apr_psprintf(r->pool,
				 "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
				 "\"id_token\":\"%s\"}",
				 id_token);
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_session_load(r, &session);
	char *state = e2e_implicit_state_cookie(r, c, OIDC_PROTO_RESPONSE_TYPE_CODE, "nonce-dsp", NULL, NULL, NULL);
	r->args = apr_psprintf(r->pool, "state=%s&code=the-auth-code", oidc_http_url_encode(r, state));
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_MOVED_TEMPORARILY);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);

	/* 2: an error parameter without a state parameter takes the error branch */
	oidc_session_load(r, &session);
	r->args = "error=access_denied&error_description=denied";
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_BAD_REQUEST);
	oidc_session_free(r, session);

	/* 3: a discovery response through the dispatcher */
	oidc_session_load(r, &session);
	c->default_sso_url = apr_pstrdup(r->pool, "/landing");
	r->args = "iss=https%3A%2F%2Fidp.example.com";
	int rc = oidc_redirect_uri_request(r, c, session);
	ck_assert_msg((rc == HTTP_MOVED_TEMPORARILY) || (rc == HTTP_INTERNAL_SERVER_ERROR) || (rc == HTTP_UNAUTHORIZED),
		      "discovery response dispatched, got %d", rc);
	oidc_session_free(r, session);
}
END_TEST

/* a healthy session copies its id_token claims, userinfo claims and scope into the
 * request state and passes the id_token payload/serialized forms as app info */
START_TEST(test_handle_dispatch_existing_session_passes_tokens) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));
	cmd_parms *it_cmd = oidc_test_cmd_get(OIDCPassIDTokenAs);
	ck_assert_ptr_null(oidc_cmd_dir_pass_idtoken_as_set(it_cmd, dir_cfg, "claims"));
	ck_assert_ptr_null(oidc_cmd_dir_pass_idtoken_as_set(it_cmd, dir_cfg, "payload"));
	ck_assert_ptr_null(oidc_cmd_dir_pass_idtoken_as_set(it_cmd, dir_cfg, "serialized"));
	existing_session_seed(r, session, TRUE);
	oidc_json_t *idt_claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_idtoken_claims(r, session, idt_claims);
	oidc_json_t *ui_claims = json_pack("{s:s}", "tier", "gold");
	oidc_session_set_userinfo_claims(r, session, ui_claims);
	oidc_session_set_scope(r, session, "openid profile");
	oidc_session_set_idtoken(r, session, "serialized-id-token");

	r->args = "info=json";
	r->method_number = M_GET;
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), OK);
	/* the id_token payload and its serialized form were passed to the app */
	ck_assert_ptr_nonnull(apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_ID_TOKEN_PAYLOAD));
	const char *hdr = apr_table_get(r->headers_in, OIDC_DEFAULT_HEADER_PREFIX OIDC_APP_INFO_ID_TOKEN);
	ck_assert_ptr_nonnull(hdr);
	ck_assert_str_eq(hdr, "serialized-id-token");

	oidc_json_decref(idt_claims);
	oidc_json_decref(ui_claims);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_dispatch_info_happy_sets_authn_header) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a healthy session passing through the existing-session handler must set both
	 * r->user and the configured OIDCAuthNHeader request header */
	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));
	ck_assert_ptr_null(oidc_cmd_dir_authn_header_set(oidc_test_cmd_get(OIDCAuthNHeader), dir_cfg, "X-Remote-User"));
	existing_session_seed(r, session, TRUE);
	r->args = "info=json";
	r->method_number = M_GET;
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");
	ck_assert_table_str(r->headers_in, "X-Remote-User", "alice");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_existing_session_cookie_domain_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an authenticated session whose stored cookie domain does not match the
	 * current host must be rejected */
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_cookie_domain(r, session, "other.example.com");
	r->args = "info=json";
	r->method_number = M_GET;
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_UNAUTHORIZED);

	oidc_session_free(r, session);
}
END_TEST

/* the issuer claim that is passed to the application is the one the id_token was validated for: header and
 * environment variable names are case-insensitive, so an "iss" in the userinfo response, or a claim such as
 * "ISS" in either set, would otherwise replace it and name another provider as the source of the claims */
START_TEST(test_handle_existing_session_issuer_claim_is_the_validated_one) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	oidc_session_t *session = NULL;
	oidc_json_t *id_token_claims = NULL;
	oidc_json_t *userinfo_claims = NULL;
	oidc_session_load(r, &session);
	r->args = "info=json";
	r->method_number = M_GET;

	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));
	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(oidc_test_cmd_get(OIDCPassClaimsAs), dir_cfg, "both", NULL));
	/* NB: OIDCPassUserInfoAs is deliberately left at its default "claims", which every test must find in
	 * place, also when the tests do not fork and an earlier one has destroyed the pool that held it */

	existing_session_seed(r, session, TRUE);
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{\"iss\":\"https://idp.example.com\",\"sub\":\"alice\","
						 "\"ISS\":\"https://other.example.org\",\"email\":\"a@example.com\"}",
						 &id_token_claims),
			 TRUE);
	oidc_session_set_idtoken_claims(r, session, id_token_claims);
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{\"sub\":\"alice\",\"iss\":\"https://other.example.org\","
						 "\"Iss\":\"https://another.example.org\",\"name\":\"Alice\"}",
						 &userinfo_claims),
			 TRUE);
	oidc_session_set_userinfo_claims(r, session, userinfo_claims);

	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), OK);

	ck_assert_str_eq(apr_table_get(r->headers_in, "OIDC_CLAIM_iss"), "https://idp.example.com");
	ck_assert_str_eq(apr_table_get(r->subprocess_env, "OIDC_CLAIM_iss"), "https://idp.example.com");
	/* the other claims of both sets are passed as before */
	ck_assert_str_eq(apr_table_get(r->headers_in, "OIDC_CLAIM_email"), "a@example.com");
	ck_assert_str_eq(apr_table_get(r->headers_in, "OIDC_CLAIM_name"), "Alice");

	oidc_json_decref(id_token_claims);
	oidc_json_decref(userinfo_claims);
	oidc_session_free(r, session);
}
END_TEST

/* the session that the info hook retains for the content handler is released with the request when that
 * handler does not run, here because the request is refused: it was leaked, once for every such request */
START_TEST(test_handle_info_retained_session_is_released_with_the_request) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	apr_pool_t *pool = NULL;

	/* a request with a pool of its own, so that it can be destroyed here */
	ck_assert_int_eq(apr_pool_create(&pool, r->pool), APR_SUCCESS);
	request_rec *rr = apr_pmemdup(pool, r, sizeof(request_rec));
	rr->pool = pool;
	rr->args = "info=json";
	rr->method_number = M_GET;

	oidc_session_load(rr, &session);
	session->remote_user = apr_pstrdup(rr->pool, "alice");
	oidc_session_set_cookie_domain(rr, session, "other.example.com");

	/* keep a reference to the session state to see whether it is let go of */
	json_t *state = (json_t *)session->state;
	ck_assert_ptr_nonnull(state);
	json_incref(state);
	ck_assert_int_eq((int)state->refcount, 2);

	/* refused because of the cookie domain, so that the content handler will not run */
	ck_assert_int_eq(oidc_redirect_uri_request(rr, c, session), HTTP_UNAUTHORIZED);
	apr_pool_destroy(pool);

	ck_assert_int_eq((int)state->refcount, 1);
	json_decref(state);
}
END_TEST

START_TEST(test_handle_existing_session_refresh_error_actions) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRefreshAccessTokenBeforeExpiry);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	r->args = "info=json";
	r->method_number = M_GET;

	/* pin the configured cookie domain to the value the session seed stores */
	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));

	/* make the access token due for refresh while no refresh token is available,
	 * so oidc_refresh_access_token_when_due fails */
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "60", NULL));

	/* default action: 502 */
	existing_session_seed(r, session, TRUE);
	oidc_session_set_access_token_expires(r, session, 30);
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_BAD_GATEWAY);

	/* logout action: the session is killed and the logged-out page is prepped */
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "60", "logout_on_error"));
	existing_session_seed(r, session, TRUE);
	oidc_session_set_access_token_expires(r, session, 30);
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), OK);

	/* authenticate action: the session is killed and re-authentication starts; the fixture
	 * request is not auth-capable (no HTML-accepting user agent) so this lands on a 401 */
	ck_assert_ptr_null(
	    oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "60", "authenticate_on_error"));
	existing_session_seed(r, session, TRUE);
	oidc_session_set_access_token_expires(r, session, 30);
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_UNAUTHORIZED);

	oidc_session_free(r, session);
}
END_TEST

/* the interval directive drives the same error actions from the existing-session path */
START_TEST(test_handle_existing_session_refresh_interval_error_actions) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRefreshAccessTokenInterval);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	r->args = "info=json";
	r->method_number = M_GET;

	/* pin the configured cookie domain to the value the session seed stores */
	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));

	/* no refresh token available, so the interval refresh fails; no expiry is needed for that */
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "300", NULL));

	/* default action: 502 */
	existing_session_seed(r, session, TRUE);
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_BAD_GATEWAY);

	/* logout action: the session is killed and the logged-out page is prepped */
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "300", "logout_on_error"));
	existing_session_seed(r, session, TRUE);
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_existing_session_userinfo_error_actions) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUserInfoRefreshInterval);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	r->args = "info=json";
	r->method_number = M_GET;

	/* pin the configured cookie domain to the value the session seed stores */
	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));

	/* default action (502), via the provider-lookup failure: the session carries a
	 * userinfo refresh interval that is due but no issuer to resolve a provider with */
	existing_session_seed(r, session, FALSE);
	oidc_session_set_userinfo_refresh_interval(r, session, 1);
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_BAD_GATEWAY);

	/* logout action, via an unreachable userinfo endpoint */
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, "http://127.0.0.1:1/userinfo");
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_refresh_interval_set(cmd, NULL, "1", "logout_on_error"));
	existing_session_seed(r, session, TRUE);
	oidc_session_set_userinfo_refresh_interval(r, session, 1);
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), OK);

	/* authenticate action: kills the session and starts re-authentication; the fixture
	 * request is not auth-capable (no HTML-accepting user agent) so this lands on a 401 */
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_refresh_interval_set(cmd, NULL, "1", "authenticate_on_error"));
	existing_session_seed(r, session, TRUE);
	oidc_session_set_userinfo_refresh_interval(r, session, 1);
	ck_assert_int_eq(oidc_redirect_uri_request(r, c, session), HTTP_UNAUTHORIZED);

	oidc_session_free(r, session);
}
END_TEST

/*
 * Tests for handle/authz.c — drive oidc_authz_24_checker_claim through the
 * anonymous shortcuts, the OAuth20 vs OpenID-Connect denial branches and
 * the OIDCUnAutzAction policy paths so oidc_authz_24_unauthorized_user,
 * oidc_authz_merge_claims, oidc_authz_get_claims_idtoken_scope and
 * oidc_authz_skip_to_content_handler all get exercised.
 */

START_TEST(test_handle_authz_24_claim_granted_from_idtoken) {
	request_rec *r = oidc_test_request_get();
	r->user = apr_pstrdup(r->pool, "alice");
	/* seed an id_token in the request state so merge_claims has something to evaluate */
	oidc_json_t *id_token = json_pack("{s:s}", "sub", "alice");
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);
	oidc_json_decref(id_token);

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:alice", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

#ifdef USE_LIBJQ

/* Require claims_expr: the jq expression evaluates to true against the
 * claims merged from the request state */
START_TEST(test_handle_authz_24_claims_expr_granted) {
	request_rec *r = oidc_test_request_get();
	r->user = apr_pstrdup(r->pool, "alice");
	oidc_json_t *id_token = json_pack("{s:s,s:[s,s]}", "sub", "alice", "groups", "users", "admins");
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);
	oidc_json_decref(id_token);

	/* NB: the Require line is split on unquoted whitespace by ap_getword_conf,
	 * so a real-world jq expression argument is either quoted or space-free */
	authz_status rc = oidc_authz_24_checker_claims_expr(r, ".groups|index(\"admins\")!=null", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

/* Require claims_expr: a jq expression that does not evaluate to true denies */
START_TEST(test_handle_authz_24_claims_expr_denied) {
	request_rec *r = oidc_test_request_get();
	r->user = apr_pstrdup(r->pool, "alice");
	oidc_json_t *id_token = json_pack("{s:s}", "sub", "alice");
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);
	oidc_json_decref(id_token);

	authz_status rc = oidc_authz_24_checker_claims_expr(r, ".sub==\"bob\"", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
}
END_TEST

#endif /* USE_LIBJQ */

START_TEST(test_handle_authz_24_anonymous_unauth_pass) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAuthAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "pass", NULL));

	r->user = apr_pstrdup(r->pool, "");
	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

START_TEST(test_handle_authz_24_anonymous_skip_via_discovery_state) {
	request_rec *r = oidc_test_request_get();
	r->user = apr_pstrdup(r->pool, "");
	/* discovery state set => skip_to_content_handler short-circuits to GRANTED */
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_DISCOVERY, "1");

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

START_TEST(test_handle_authz_24_anonymous_options_method) {
	request_rec *r = oidc_test_request_get();
	r->user = apr_pstrdup(r->pool, "");
	r->method_number = M_OPTIONS;

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

/*
 * the request states that send an anonymous request on to the content handler, one at a time: each of them
 * grants on its own, and without any of them the request is not granted
 */
START_TEST(test_handle_authz_24_anonymous_skip_via_each_state) {
	static const char *const keys[] = {OIDC_REQUEST_STATE_KEY_DISCOVERY, OIDC_REQUEST_STATE_KEY_AUTHN_POST,
					   OIDC_REQUEST_STATE_KEY_AUTHN_PRESERVE, OIDC_REQUEST_STATE_KEY_HTTP,
					   OIDC_REQUEST_STATE_KEY_HTML};
	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		request_rec *r = oidc_test_request_get();
		r->user = apr_pstrdup(r->pool, "");
		oidc_util_request_state_set(r, keys[i], "1");
		ck_assert_msg(oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL) == AUTHZ_GRANTED,
			      "request state \"%s\" did not skip authorization", keys[i]);
		oidc_util_request_state_set(r, keys[i], NULL);
	}
}
END_TEST

START_TEST(test_handle_authz_24_anonymous_without_skip_not_granted) {
	request_rec *r = oidc_test_request_get();
	r->user = apr_pstrdup(r->pool, "");

	ck_assert_int_ne(oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL), AUTHZ_GRANTED);
}
END_TEST

/* OIDCUnAuthAction pass is about anonymous requests: an authenticated user still has to match the claims */
START_TEST(test_handle_authz_24_authenticated_unauth_pass_still_checks_claims) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAuthAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "pass", NULL));

	r->user = apr_pstrdup(r->pool, "alice");
	oidc_json_t *id_token = json_pack("{s:s}", "sub", "alice");
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);
	oidc_json_decref(id_token);

	ck_assert_int_ne(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_GRANTED);
	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:alice", NULL), AUTHZ_GRANTED);
}
END_TEST

START_TEST(test_handle_authz_24_oauth20_denied) {
	request_rec *r = oidc_test_request_get();
	r->user = apr_pstrdup(r->pool, "alice");
	/* setting r->ap_auth_type doesn't influence ap_auth_type(r) in the fixture
	 * (that reads from core_dir_config), so we just verify the worker denies
	 * when the claim doesn't match the id_token */
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_OAUTH20);

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
}
END_TEST

START_TEST(test_handle_authz_24_oauth20_sets_bearer_scope_error) {
	request_rec *r = oidc_test_request_get();
	r->user = apr_pstrdup(r->pool, "alice");
	/* oidc_test_set_auth_type actually drives ap_auth_type(r), unlike r->ap_auth_type
	 * in this fixture, so this reaches the OAuth20-specific denial branch in
	 * oidc_authz_24_unauthorized_user rather than the OIDCUnAutzAction switch */
	oidc_test_set_auth_type(OIDC_AUTH_TYPE_OPENID_OAUTH20);

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	ck_assert_table_str(r->subprocess_env, "OIDC_OAUTH_BEARER_SCOPE_ERROR",
			    "Bearer error=\"insufficient_scope\", error_description=\"Different scope(s) or other "
			    "claims required\"");

	oidc_test_set_auth_type(NULL);
}
END_TEST

START_TEST(test_handle_authz_24_unautz_authenticate_redirects) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	/* OIDCUnAutzAction must be explicitly set to "auth" - the default is 403, which never
	 * reaches the OIDC_UNAUTZ_AUTHENTICATE case at all */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unautz_action_set(cmd, dir_cfg, "auth", NULL));

	/* An HTML-capable request without an unauth expression reaches static-provider step-up authentication. */
	apr_table_set(r->headers_in, "Accept", "text/html");
	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	ck_assert_int_eq(r->header_only, 1);
	/* the real authorization redirect was captured into the HTML refresh meta tag, not
	 * left on the outgoing Location header (that was cleared) */
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));
	/* oidc_util_html_send writes straight to the response body via ap_pass_brigade; the
	 * test stub captures that under the "sent_body" request state key */
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "https://idp.example.com/authorize") != NULL,
		      "stepup body carries the authorization redirect");
}
END_TEST

START_TEST(test_handle_authz_24_unautz_authenticate_xhr_denied_401) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	/* OIDCUnAutzAction must be explicitly set to "auth" to reach the AUTHENTICATE case */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unautz_action_set(cmd, dir_cfg, "auth", NULL));

	/* no unauth_expression configured, and an XHR-shaped request is not auth-capable,
	 * so the exception check denies with a plain 401 instead of redirecting */
	apr_table_set(r->headers_in, "X-Requested-With", "XMLHttpRequest");

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));
	ck_assert_ptr_null(oidc_util_request_state_get(r, "sent_body"));
}
END_TEST

START_TEST(test_handle_authz_24_unautz_authenticate_expr_bypasses_xhr_check) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	/* OIDCUnAutzAction must be explicitly set to "auth" to reach the AUTHENTICATE case */
	ck_assert_ptr_null(oidc_cmd_dir_unautz_action_set(oidc_test_cmd_get(OIDCUnAutzAction), dir_cfg, "auth", NULL));

	/*
	 * An OIDCUnAuthAction expression replaces the XHR heuristic. Here the stub evaluator reports
	 * an error, so the default authenticate action drives the redirect.
	 */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAuthAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "401", "req('X-Requested-With')"));
	apr_table_set(r->headers_in, "X-Requested-With", "XMLHttpRequest");

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	/* the XHR header did NOT stop the redirect: the stepup HTML-refresh page was sent */
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "https://idp.example.com/authorize") != NULL,
		      "stepup body carries the authorization redirect despite the XHR header");
}
END_TEST

START_TEST(test_handle_authz_24_oidc_unautz_return_401) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unautz_action_set(cmd, dir_cfg, "401", "Denied"));

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
}
END_TEST

START_TEST(test_handle_authz_24_oidc_unautz_return_302) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unautz_action_set(cmd, dir_cfg, "302", "https://www.example.com/denied"));

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	/* the redirect is a refresh in the page that is sent, with only its headers */
	ck_assert_int_eq(r->header_only, 1);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "url=https://www.example.com/denied") != NULL, "refresh to the URL: %s", body);
}
END_TEST

/* with OIDCMetadataDir the provider is chosen on the discovery page that the content handler sends, so the
 * request is let through to it, with an empty user */
START_TEST(test_handle_authz_24_unautz_authenticate_discovery) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);
	ck_assert_ptr_null(oidc_cmd_dir_unautz_action_set(oidc_test_cmd_get(OIDCUnAutzAction), dir_cfg, "auth", NULL));
	apr_table_set(r->headers_in, "Accept", "text/html");
	e2e_discovery_set_empty_metadata_dir(r);

	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_GRANTED);
	ck_assert_str_eq(r->user, "");
	ck_assert_ptr_nonnull(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY));
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));
}
END_TEST

/* a step-up authentication request that cannot be made, here for want of the provider's metadata, is denied */
START_TEST(test_handle_authz_24_unautz_authenticate_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);
	ck_assert_ptr_null(oidc_cmd_dir_unautz_action_set(oidc_test_cmd_get(OIDCUnAutzAction), dir_cfg, "auth", NULL));
	apr_table_set(r->headers_in, "Accept", "text/html");
	ck_assert_ptr_null(
	    oidc_cfg_provider_metadata_url_set(r->pool, oidc_cfg_provider_get(c), "http://127.0.0.1:1/metadata"));

	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_DENIED);
	ck_assert_str_eq(r->user, "alice");
	ck_assert_ptr_null(oidc_util_request_state_get(r, "sent_body"));
}
END_TEST

/*
 * Tests for handle/request.c — the cookie-domain sanity checks and the
 * oidc_request_authenticate_user branches the authz/response suites miss.
 */

START_TEST(test_handle_request_check_cookie_domain) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* a same-host original URL shares cookies with the redirect URI */
	ck_assert_int_eq(oidc_request_check_cookie_domain(r, c, "https://www.example.com/protected/x"), TRUE);

	/* an http:// original URL cannot share cookies with an https:// redirect URI */
	ck_assert_int_eq(oidc_request_check_cookie_domain(r, c, "http://www.example.com/protected/x"), FALSE);

	/* a different hostname (no OIDCCookieDomain configured) cannot share cookies */
	ck_assert_int_eq(oidc_request_check_cookie_domain(r, c, "https://other.example.org/protected/x"), FALSE);

	/* with OIDCCookieDomain configured, a host outside that domain cannot share cookies */
	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));
	ck_assert_int_eq(oidc_request_check_cookie_domain(r, c, "https://elsewhere.example.org/x"), FALSE);
	ck_assert_int_eq(oidc_request_check_cookie_domain(r, c, "https://www.example.com/protected/x"), TRUE);
}
END_TEST

START_TEST(test_handle_request_authenticate_user_branches) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	/* a NULL original URL cannot be stored in the state */
	ck_assert_int_eq(oidc_request_authenticate_user(r, c, &(oidc_request_authn_t){.provider = provider}),
			 HTTP_INTERNAL_SERVER_ERROR);

	/* an original URL on a different host fails the cookie-domain sanity check */
	ck_assert_int_eq(
	    oidc_request_authenticate_user(
		r, c, &(oidc_request_authn_t){.provider = provider, .original_url = "https://other.example.org/x"}),
	    HTTP_INTERNAL_SERVER_ERROR);

	/* happy path with a configured response_mode, a check_session_iframe (so the per-path
	 * params/scope are persisted in the state) and SameSite=None state cookies */
	c->cookie_same_site_state = OIDC_SAMESITE_COOKIE_NONE;
	ck_assert_ptr_null(oidc_cfg_provider_response_mode_set(r->pool, provider, "query"));
	ck_assert_ptr_null(
	    oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check"));
	ck_assert_int_eq(oidc_request_authenticate_user(
			     r, c,
			     &(oidc_request_authn_t){.provider = provider,
						     .original_url = "https://www.example.com/protected/x",
						     .auth_request_params = "acr_values=urn:level:1",
						     .path_scope = "extra_scope"}),
			 HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/authorize") != NULL,
		      "redirects to the authorization endpoint");
	ck_assert_msg(_oidc_strstr(loc, "response_mode=query") != NULL, "carries the configured response_mode");
}
END_TEST

START_TEST(test_handle_request_authenticate_user_too_many_state_cookies) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	/* an existing valid state cookie + OIDCStateMaxNumberOfCookies 1 (without deleting
	 * the oldest) means no additional state cookie may be set: 503 */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "n");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_CODE);
	oidc_proto_state_set_timestamp_now(ps);
	char *cv = oidc_proto_state_to_cookie(r, c, ps);
	oidc_proto_state_destroy(ps);
	ck_assert_ptr_nonnull(cv);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "mod_auth_openidc_state_existing=%s", cv));

	ck_assert_ptr_null(oidc_cmd_max_number_of_state_cookies_set(oidc_test_cmd_get(OIDCStateMaxNumberOfCookies),
								    NULL, "1", "false"));

	ck_assert_int_eq(
	    oidc_request_authenticate_user(
		r, c,
		&(oidc_request_authn_t){.provider = provider, .original_url = "https://www.example.com/protected/x"}),
	    HTTP_SERVICE_UNAVAILABLE);
}
END_TEST

START_TEST(test_handle_request_authenticate_user_discovery_and_static_metadata) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* provider == NULL with an OIDCMetadataDir configured: discovery is deferred to the
	 * content handler by stamping the discovery request state and r->user="" */
	char *tmpl = oidc_test_mkdtemp(r->pool, "mod_auth_openidc_test");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for mod_auth_openidc_test");
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(oidc_test_cmd_get(OIDCMetadataDir), NULL, tmpl));
	ck_assert_int_eq(oidc_request_authenticate_user(
			     r, c, &(oidc_request_authn_t){.original_url = "https://www.example.com/protected/x"}),
			 OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");
	ck_assert_ptr_nonnull(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY));
	apr_dir_remove(tmpl, r->pool);
}
END_TEST

START_TEST(test_handle_request_authenticate_user_static_config_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	/* provider == NULL, no metadata dir, but an OIDCProviderMetadataURL that cannot be
	 * retrieved: oidc_provider_static_config fails and the request errors out */
	ck_assert_ptr_null(oidc_cfg_provider_metadata_url_set(r->pool, provider, "http://127.0.0.1:1/metadata"));
	ck_assert_int_eq(oidc_request_authenticate_user(
			     r, c, &(oidc_request_authn_t){.original_url = "https://www.example.com/protected/x"}),
			 HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/*
 * Additional tests for handle/content.c — exercise the request-state
 * branches in oidc_content_handler that the existing tests don't reach.
 */

START_TEST(test_handle_content_handler_redirect_uri_http_state) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "";
	oidc_http_content_prep(r, "hi", 2, "text/plain");
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_content_handler_redirect_uri_html_state) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "";
	oidc_util_html_content_prep(r, OIDC_REQUEST_STATE_KEY_HTML, "T", NULL, NULL, "<p>x</p>");
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_content_handler_redirect_uri_info_no_session) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "info=json";
	/* dispatches to oidc_info_request which short-circuits to 401 (no remote_user) */
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

/* put a session for a user in the cache and its cookie on the request, as a browser would present it */
static void _content_session_cookie(request_rec *r, oidc_cfg_t *c, const char *user) {
	oidc_session_t *s = e2e_login_session(r, c, oidc_cfg_provider_get(c), user, NULL);
	ck_assert_ptr_nonnull(s->uuid);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), s->uuid));
	oidc_session_free(r, s);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCInfoHook);
	ck_assert_ptr_null(oidc_cmd_info_hook_data_set(cmd, NULL, OIDC_HOOK_INFO_ACCES_TOKEN));

	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "info=json&extend_session=false";
}

/*
 * a request for session info that the authentication hook did not retain a session for is not served
 * from the session cookie when the request was not authenticated with that session: the session that the
 * cookie refers to was not checked then
 */
START_TEST(test_handle_content_handler_info_session_not_authenticated) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	_content_session_cookie(r, c, "alice");

	/* let through without authentication: a CORS preflight, or a request that also asks for the JWKs */
	r->user = "";
	r->ap_auth_type = NULL;
	r->method_number = M_OPTIONS;
	ck_assert_int_eq(oidc_content_handler(r), HTTP_UNAUTHORIZED);
	r->method_number = M_GET;
	r->ap_auth_type = OIDC_AUTH_TYPE_OPENID_OAUTH20;
	ck_assert_int_eq(oidc_content_handler(r), HTTP_UNAUTHORIZED);
	r->user = NULL;
	ck_assert_int_eq(oidc_content_handler(r), HTTP_UNAUTHORIZED);

	/* authenticated with an access token, also when that is one of the same user */
	r->user = "mallory";
	r->ap_auth_type = OIDC_AUTH_TYPE_OPENID_OAUTH20;
	ck_assert_int_eq(oidc_content_handler(r), HTTP_UNAUTHORIZED);
	r->user = "alice";
	ck_assert_int_eq(oidc_content_handler(r), HTTP_UNAUTHORIZED);

	/* a user without an authentication type that says how it was established */
	r->ap_auth_type = NULL;
	ck_assert_int_eq(oidc_content_handler(r), HTTP_UNAUTHORIZED);

	/* authenticated with a session, but not with the one that the cookie refers to */
	r->user = "mallory";
	r->ap_auth_type = OIDC_AUTH_TYPE_OPENID_CONNECT;
	ck_assert_int_eq(oidc_content_handler(r), HTTP_UNAUTHORIZED);

	/* nothing was sent for any of them */
	ck_assert_ptr_null(oidc_util_request_state_get(r, "sent_body"));
}
END_TEST

/*
 * Apache does not run the authentication hook for an internal redirect or a sub-request that the same
 * configuration applies to, so that no session is retained for it: a request for session info that comes
 * from a request that was authenticated with the session is served from the session cookie
 */
START_TEST(test_handle_content_handler_info_session_inherited) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	_content_session_cookie(r, c, "alice");

	r->user = "alice";
	r->ap_auth_type = "OpenID-Connect";
	ck_assert_int_eq(oidc_content_handler(r), OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_ptr_nonnull(_oidc_strstr(body, "\"" OIDC_HOOK_INFO_ACCES_TOKEN "\""));
}
END_TEST

START_TEST(test_handle_content_handler_redirect_uri_dpop_disabled) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "dpop=1";
	int rc = oidc_content_handler(r);
	/* DPoP is disabled in the fixture => oidc_dpop_request returns BAD_REQUEST */
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_content_handler_discovery_state) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->parsed_uri.path = apr_pstrdup(r->pool, "/somewhere/else");
	r->args = "";
	/* configure an external discovery handler so oidc_discovery_request takes the
	 * 302-to-external-page path rather than dereferencing a NULL metadata dir */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCDiscoverURL);
	ck_assert_ptr_null(oidc_cmd_dir_discover_url_set(cmd, dir_cfg, "https://disco.example.com/select"));
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_DISCOVERY, "1");
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
}
END_TEST

START_TEST(test_handle_content_handler_authn_post_state) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = apr_pstrdup(r->pool, "/somewhere/else");
	r->args = "";
	oidc_util_html_content_prep(r, OIDC_REQUEST_STATE_KEY_AUTHN_POST, "Auth", NULL, NULL, "<form>x</form>");
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_content_handler_authn_preserve_state) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = apr_pstrdup(r->pool, "/somewhere/else");
	r->args = "";
	oidc_util_html_content_prep(r, OIDC_REQUEST_STATE_KEY_AUTHN_PRESERVE, "Pres", NULL, NULL, "<p>x</p>");
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_content_handler_http_state_non_redirect) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = apr_pstrdup(r->pool, "/somewhere/else");
	r->args = "";
	oidc_http_content_prep(r, "x", 1, "text/plain");
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_content_handler_html_state_non_redirect) {
	request_rec *r = oidc_test_request_get();
	r->parsed_uri.path = apr_pstrdup(r->pool, "/somewhere/else");
	r->args = "";
	oidc_util_html_content_prep(r, OIDC_REQUEST_STATE_KEY_HTML, "T", NULL, NULL, "<p>x</p>");
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, OK);
}
END_TEST

/*
 * Additional test for handle/info.c — configure every hook field that the
 * test fixture can populate from session state so oidc_info_build_json
 * exercises the access_token, id_token_hint, refresh_token, session-info
 * and session-expiry branches plus the oidc_info_add_access_token /
 * oidc_info_add_session helpers.
 */

START_TEST(test_handle_info_json_full_hook_data) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_access_token(r, session, "AT-XYZ");
	oidc_session_set_access_token_type(r, session, "Bearer");
	oidc_session_set_access_token_expires(r, session, 3600);
	oidc_session_set_idtoken(r, session, "id-token-jwt");
	oidc_session_set_refresh_token(r, session, "RT-XYZ");

	const char *fields[] = {OIDC_HOOK_INFO_TIMESTAMP,	OIDC_HOOK_INFO_ACCES_TOKEN,
				OIDC_HOOK_INFO_ACCES_TOKEN_EXP, OIDC_HOOK_INFO_ID_TOKEN_HINT,
				OIDC_HOOK_INFO_SESSION,		OIDC_HOOK_INFO_SESSION_EXP,
				OIDC_HOOK_INFO_SESSION_TIMEOUT, OIDC_HOOK_INFO_SESSION_REMOTE_USER,
				OIDC_HOOK_INFO_REFRESH_TOKEN};
	for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
		cmd_parms *cmd = oidc_test_cmd_get(OIDCInfoHook);
		ck_assert_ptr_null(oidc_cmd_info_hook_data_set(cmd, NULL, fields[i]));
	}

	r->args = "info=json&extend_session=false";
	int rc = oidc_info_request(r, c, session, FALSE);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/*
 * Additional tests for handle/logout.c — drive oidc_logout_revoke_tokens
 * by configuring a revocation endpoint pointing to the loopback HTTP
 * server and verifying the POST body that lands on the server.
 */

START_TEST(test_handle_logout_revoke_tokens) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_revocation_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* session must have a remote_user (so the revoke branch runs) and an issuer
	 * matching the static provider so oidc_provider_from_session resolves it */
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_refresh_token(r, session, "RT-revoke");

	int rc = oidc_logout_request(r, c, session, NULL, TRUE);
	ck_assert_int_eq(rc, OK);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_ptr_nonnull(cap);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "token=RT-revoke") != NULL,
		      "revocation POST must include the refresh token: got %s", cap->body);
	ck_assert_msg(_oidc_strstr(cap->body, "token_type_hint=refresh_token") != NULL,
		      "revocation POST must hint refresh_token as the token type");

	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_revoke_tokens_no_endpoint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no revocation_endpoint URL => oidc_logout_revoke_tokens early-returns silently */
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_refresh_token(r, session, "RT-x");

	int rc = oidc_logout_request(r, c, session, NULL, TRUE);
	ck_assert_int_eq(rc, OK);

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

/*
 * Additional test for handle/discovery.c — the metadata-dir + test-config
 * branch of oidc_discovery_response_authenticate which is otherwise
 * unreached.
 */

START_TEST(test_handle_discovery_response_test_config_short_circuit) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));

	const char *provider_json = "{\"issuer\":\"https://idp.example.com\","
				    "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
				    "\"token_endpoint\":\"https://idp.example.com/token\","
				    "\"jwks_uri\":\"https://idp.example.com/jwks\","
				    "\"response_types_supported\":[\"code\"],"
				    "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}";
	apr_file_t *f = NULL;
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.provider", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	apr_size_t len = (apr_size_t)_oidc_strlen(provider_json);
	apr_file_write(f, provider_json, &len);
	apr_file_close(f);
	const char *client_json = "{\"client_id\":\"rp-test\",\"client_secret\":\"sekret\"}";
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.client", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	len = (apr_size_t)_oidc_strlen(client_json);
	apr_file_write(f, client_json, &len);
	apr_file_close(f);

	/* iss + target_link_uri on our host + test-config => the authenticate branch
	 * resolves the issuer from the metadata dir and short-circuits to OK */
	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F"
		  "&test-config=1";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

/*
 * OIDCDiscoverIssuersAllowed bounds which issuers a Discovery response may
 * resolve to; verify it rejects a non-matching issuer and still allows a
 * matching one, using the same metadata-dir/test-config setup as above.
 */
static void oidc_test_discovery_write_metadata_dir(request_rec *r, const char *tmpl) {
	const char *provider_json = "{\"issuer\":\"https://idp.example.com\","
				    "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
				    "\"token_endpoint\":\"https://idp.example.com/token\","
				    "\"jwks_uri\":\"https://idp.example.com/jwks\","
				    "\"response_types_supported\":[\"code\"],"
				    "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}";
	apr_file_t *f = NULL;
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.provider", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	apr_size_t len = (apr_size_t)_oidc_strlen(provider_json);
	apr_file_write(f, provider_json, &len);
	apr_file_close(f);
	const char *client_json = "{\"client_id\":\"rp-test\",\"client_secret\":\"sekret\"}";
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.client", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	len = (apr_size_t)_oidc_strlen(client_json);
	apr_file_write(f, client_json, &len);
	apr_file_close(f);
}

START_TEST(test_handle_discovery_response_issuer_not_allowed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));
	oidc_test_discovery_write_metadata_dir(r, tmpl);

	cmd = oidc_test_cmd_get(OIDCDiscoverIssuersAllowed);
	ck_assert_ptr_null(oidc_cmd_discover_issuers_allowed_set(cmd, NULL, "^https://other\\.example\\.com$"));

	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F"
		  "&test-config=1";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_discovery_response_issuer_allowed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));
	oidc_test_discovery_write_metadata_dir(r, tmpl);

	cmd = oidc_test_cmd_get(OIDCDiscoverIssuersAllowed);
	ck_assert_ptr_null(oidc_cmd_discover_issuers_allowed_set(cmd, NULL, "^https://idp\\.example\\.com$"));

	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F"
		  "&test-config=1";
	int rc = oidc_discovery_response(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/*
 * a login needs random values that an attacker cannot guess (the nonce, from which the state is derived, and the PKCE
 * code verifier): without randomness each of them fails the login, rather than being sent out as whatever the buffer
 * held
 */
START_TEST(test_handle_fault_authenticate_without_randomness) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	unsigned int skip = 0;

	for (;; skip++) {
		apr_table_clear(r->headers_out);
		apr_table_clear(r->err_headers_out);
		oidc_test_fault_arm("RAND_bytes", skip, 1);
		int rc = oidc_request_authenticate_user(
		    r, c,
		    &(oidc_request_authn_t){.provider = provider,
					    .original_url = "https://www.example.com/protected/x"});
		if (oidc_test_fault_fired("RAND_bytes") == 0) {
			/* every random value has failed once: with randomness the login starts */
			ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
			break;
		}
		ck_assert_msg(rc == HTTP_INTERNAL_SERVER_ERROR, "random value %u failed, the login returned %d", skip,
			      rc);
		ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));
	}
	/* the nonce and the code verifier at least */
	ck_assert_uint_ge(skip, 2);
	/* the last round did not get to its fault: not left armed for the teardown */
	oidc_test_fault_clear();
}
END_TEST
#endif

int main(void) {
	TCase *userinfo = tcase_create("userinfo");
	tcase_add_checked_fixture(userinfo, oidc_test_setup, oidc_test_teardown);
	tcase_set_timeout(userinfo, 30);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_no_endpoint);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_no_access_token);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_success_no_session);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_failure_no_session);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_non_401_no_refresh);
	tcase_add_test(userinfo, test_handle_userinfo_store_and_clear_claims);
	tcase_add_test(userinfo, test_handle_userinfo_refresh_no_interval);
	tcase_add_test(userinfo, test_handle_userinfo_refresh_with_interval);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_no_claims);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_jwt);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_signed_jwt_without_private_keys);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_signed_jwt_with_private_keys);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_signed_jwt_cached);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_json);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_connectivity_error);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_refresh_and_retry);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_refresh_fails);
	tcase_add_test(userinfo, test_handle_userinfo_retrieve_retry_fails);
	tcase_add_test(userinfo, test_handle_userinfo_refresh_claims_short_circuits);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_jwt_negatives);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_claims);
#ifdef USE_LIBJQ
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_jq_filter);
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_jq_filter_invalid_result);
#endif
	tcase_add_test(userinfo, test_handle_userinfo_pass_as_signed_jwt_fixed_ttl);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(userinfo, test_handle_fault_userinfo_signed_jwt);
#endif

	TCase *refresh = tcase_create("refresh");
	tcase_add_checked_fixture(refresh, oidc_test_setup, oidc_test_teardown);
	tcase_set_timeout(refresh, 30);
	tcase_add_test(refresh, test_handle_refresh_grant_no_refresh_token);
	tcase_add_test(refresh, test_handle_refresh_grant_success);
	tcase_add_test(refresh, test_handle_refresh_grant_failure);
	tcase_add_test(refresh, test_handle_refresh_grant_no_access_token);
	tcase_add_test(refresh, test_handle_refresh_grant_no_expires_in);
	tcase_add_test(refresh, test_handle_refresh_before_expiry_ttl_negative);
	tcase_add_test(refresh, test_handle_refresh_before_expiry_no_expiry_stored);
	tcase_add_test(refresh, test_handle_refresh_before_expiry_no_refresh_token);
	tcase_add_test(refresh, test_handle_refresh_request_no_return_to);
	tcase_add_test(refresh, test_handle_refresh_request_no_access_token_param);
	tcase_add_test(refresh, test_handle_refresh_request_session_has_no_access_token);
	tcase_add_test(refresh, test_handle_refresh_request_access_token_mismatch);
	tcase_add_test(refresh, test_handle_refresh_request_happy_path);
	tcase_add_test(refresh, test_handle_refresh_request_session_checks);
	tcase_add_test(refresh, test_handle_refresh_grant_cache_hit);
	tcase_add_test(refresh, test_handle_refresh_grant_with_id_token);
	tcase_add_test(refresh, test_handle_refresh_grant_cached_results_clamps_and_id_token);
	tcase_add_test(refresh, test_handle_refresh_grant_id_token_validated);
	tcase_add_test(refresh, test_handle_refresh_grant_id_token_bad_signature);
	tcase_add_test(refresh, test_handle_refresh_grant_id_token_sub_mismatch);
	tcase_add_test(refresh, test_handle_refresh_grant_id_token_unsigned);
	tcase_add_test(refresh, test_handle_refresh_grant_cache_locks);
	tcase_add_test(refresh, test_handle_refresh_grant_recovers_concurrent_result);
	tcase_add_test(refresh, test_handle_refresh_before_expiry_due_paths);
	tcase_add_test(refresh, test_handle_refresh_interval_due_paths);
	tcase_add_test(refresh, test_handle_refresh_interval_no_timestamp);
	tcase_add_test(refresh, test_handle_refresh_request_error_arms);

	TCase *response = tcase_create("response");
	tcase_add_checked_fixture(response, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(response, test_handle_response_make_sid_iss_unique);
	tcase_add_test(response, test_handle_response_post_preserve_disabled_by_default);
	tcase_add_test(response, test_handle_response_save_in_session_minimal);
	tcase_add_test(response, test_handle_response_save_in_session_with_userinfo);
	tcase_add_test(response, test_handle_response_save_in_session_sub_index);
	tcase_add_test(response, test_handle_response_authorization_redirect_state_mismatch);
	tcase_add_test(response, test_handle_response_authorization_redirect_state_mismatch_with_sso_url);
	tcase_add_test(response, test_handle_response_authorization_post_non_post_method);
	tcase_add_test(response, test_handle_response_authorization_post_duplicate_param);
	tcase_add_test(response, test_handle_response_authorization_redirect_duplicate_param);
	tcase_add_test(response, test_handle_response_authorization_post_only_response_mode_fragment);
	tcase_add_test(response, test_handle_response_authorization_redirect_error_param);
	tcase_add_test(response, test_handle_response_authorization_redirect_unknown_response_type);
	tcase_add_test(response, test_handle_response_authorization_redirect_idtoken_happy_path);
	tcase_add_test(response, test_handle_response_hybrid_code_idtoken_token);
	tcase_add_test(response, test_handle_response_hybrid_code_idtoken);
	tcase_add_test(response, test_handle_response_hybrid_code_token_no_idtoken);
	tcase_add_test(response, test_handle_response_implicit_idtoken_token);
	tcase_add_test(response, test_handle_response_state_expired);
	tcase_add_test(response, test_handle_response_state_expired_no_default_url_env);
	tcase_add_test(response, test_handle_response_state_fingerprint_mismatch);
	tcase_add_test(response, test_handle_response_hybrid_token_endpoint_error);
	tcase_add_test(response, test_handle_response_code_flow_no_idtoken);
	tcase_add_test(response, test_handle_response_remote_user_claim_missing);
	tcase_add_test(response, test_handle_response_prompt_none_user_changed);
	tcase_add_test(response, test_handle_response_prompt_none_no_prior_user);
	tcase_add_test(response, test_handle_response_non_https_issuer_postfix);
	tcase_add_test(response, test_handle_response_post_restore_template);
	tcase_add_test(response, test_handle_response_post_preserve_javascript_legs);
	tcase_add_test(response, test_handle_response_authorization_redirect_code_flow_happy_path);
	tcase_add_test(response, test_handle_response_authorization_error_prompt_none);
	tcase_add_test(response, test_handle_response_browser_back);
	tcase_add_test(response, test_handle_response_post_preserve_javascript);
	tcase_add_test(response, test_handle_response_save_in_session_session_mgmt);
	tcase_add_test(response, test_handle_response_save_in_session_no_session_state);
	tcase_add_test(response, test_handle_response_state_restore_no_cookie);
	tcase_add_test(response, test_handle_response_finish_form_post_restore);
	tcase_add_test(response, test_handle_response_authorization_post_state_mismatch);

	TCase *discovery = tcase_create("discovery");
	tcase_add_checked_fixture(discovery, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(discovery, test_handle_is_discovery_response);
	tcase_add_test(discovery, test_handle_discovery_request_external_url);
	tcase_add_test(discovery, test_handle_discovery_response_no_target_link_uri_no_sso_url);
	tcase_add_test(discovery, test_handle_discovery_response_static_provider_redirects);
	tcase_add_test(discovery, test_handle_discovery_response_issuer_input_trimmed);
	tcase_add_test(discovery, test_handle_discovery_response_3rd_party_ignores_scopes_and_params);
	tcase_add_test(discovery, test_handle_discovery_response_static_provider_iss_mismatch);
	tcase_add_test(discovery, test_handle_discovery_response_target_link_uri_open_redirect);
	tcase_add_test(discovery, test_handle_discovery_response_user_discovery_fails);
	tcase_add_test(discovery, test_handle_discovery_response_account_discovery_fails);
	tcase_add_test(discovery, test_handle_discovery_response_url_based_issuer_not_allowed);
	tcase_add_test(discovery, test_handle_discovery_response_account_based_issuer_not_allowed);
	tcase_add_test(discovery, test_handle_discovery_request_with_metadata_dir);
	tcase_add_test(discovery, test_handle_discovery_response_test_config_short_circuit);
	tcase_add_test(discovery, test_handle_discovery_response_issuer_not_allowed);
	tcase_add_test(discovery, test_handle_discovery_response_issuer_allowed);
	tcase_add_test(discovery, test_handle_discovery_request_no_providers);
	tcase_add_test(discovery, test_handle_discovery_request_path_params);
	tcase_add_test(discovery, test_handle_discovery_response_target_link_uri_negatives);
	tcase_add_test(discovery, test_handle_discovery_response_csrf_and_authenticate);
	tcase_add_test(discovery, test_handle_discovery_response_test_jwks_uri);

	TCase *info = tcase_create("info");
	tcase_add_checked_fixture(info, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(info, test_handle_info_unknown_format);
	tcase_add_test(info, test_handle_info_no_remote_user);
	tcase_add_test(info, test_handle_info_no_hook_data_configured);
	tcase_add_test(info, test_handle_info_json_happy_path);
	tcase_add_test(info, test_handle_info_json_full_hook_data);
	tcase_add_test(info, test_handle_info_refresh_access_token_and_full_output);
	tcase_add_test(info, test_handle_info_refresh_failures_without_issuer);

	TCase *dpop = tcase_create("dpop");
	tcase_add_checked_fixture(dpop, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(dpop, test_handle_dpop_disabled_by_default);
	tcase_add_test(dpop, test_handle_dpop_missing_access_token);
	tcase_add_test(dpop, test_handle_dpop_missing_url_parameter);
	tcase_add_test(dpop, test_handle_dpop_create_fails_without_private_keys);
	tcase_add_test(dpop, test_handle_dpop_rejects_non_local_request);
	tcase_add_test(dpop, test_handle_dpop_returns_proof);

	TCase *legacy = tcase_create("legacy");
	tcase_add_checked_fixture(legacy, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(legacy, test_handle_legacy_authz_worker);
	tcase_add_test(legacy, test_handle_authz_error_env);
	tcase_add_test(legacy, test_handle_authz_specs_quoting);
	tcase_add_test(legacy, test_handle_authz_specs_variables);
	tcase_add_test(legacy, test_handle_authz_specs_as_before);
	tcase_add_test(legacy, test_handle_authz_specs_random);
	tcase_add_test(legacy, test_handle_authz_specs_match);
	tcase_add_test(legacy, test_handle_authz_claim_name_cannot_take_over_value);
	tcase_add_test(legacy, test_handle_legacy_remote_user);
	tcase_add_test(legacy, test_handle_legacy_is_auth_capable_request);
	tcase_add_test(legacy, test_handle_legacy_open_redirect);
	tcase_add_test(legacy, test_handle_legacy_check_cookie_domain);

	TCase *mod_main = tcase_create("mod_main");
	tcase_add_checked_fixture(mod_main, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(mod_main, test_handle_mod_scrub_headers_default_prefix);
	tcase_add_test(mod_main, test_handle_mod_scrub_headers_empty_prefix_with_whitelist);
	tcase_add_test(mod_main, test_handle_mod_scrub_headers_custom_prefix);
	tcase_add_test(mod_main, test_handle_mod_scrub_headers_name_variants);
	tcase_add_test(mod_main, test_handle_mod_scrub_headers_value_not_logged);
	tcase_add_test(mod_main, test_handle_mod_scrub_headers_subrequest_not_suspicious);
	tcase_add_test(mod_main, test_handle_mod_strip_cookies_configured);
	tcase_add_test(mod_main, test_handle_mod_strip_cookies_many);
	tcase_add_test(mod_main, test_handle_mod_provider_static_config_no_metadata_url);
	tcase_add_test(mod_main, test_handle_mod_provider_static_config_metadata_url_cached);
	tcase_add_test(mod_main, test_handle_mod_provider_static_config_metadata_url_fetch);
	tcase_add_test(mod_main, test_handle_mod_provider_static_config_metadata_url_fetch_fails);
	tcase_add_test(mod_main, test_handle_mod_set_app_claims_pass_none);
	tcase_add_test(mod_main, test_handle_mod_set_app_claims_pass_both);
	tcase_add_test(mod_main, test_handle_mod_log_session_expires);
	tcase_add_test(mod_main, test_handle_mod_check_cookie_domain_mismatch);
	tcase_add_test(mod_main, test_handle_mod_get_provider_from_session_no_issuer);
	tcase_add_test(mod_main, test_handle_mod_get_provider_from_session_with_issuer);
	tcase_add_test(mod_main, test_handle_mod_get_remote_user_missing_claim);
	tcase_add_test(mod_main, test_handle_mod_validate_redirect_url_backslash_relative);
	tcase_add_test(mod_main, test_handle_mod_validate_redirect_url_allowed);
	tcase_add_test(mod_main, test_handle_mod_get_remote_user_regexp);
	tcase_add_test(mod_main, test_handle_mod_validate_redirect_url_edge_cases);
	tcase_add_test(mod_main, test_handle_mod_check_cookie_domain_configured);
	tcase_add_test(mod_main, test_handle_mod_session_pass_tokens_full);
	tcase_add_test(mod_main, test_handle_mod_original_request_method_post_form);
	tcase_add_test(mod_main, test_handle_mod_check_user_id_unauth_action_407);
	tcase_add_test(mod_main, test_handle_mod_check_user_id_authtype_variants);
	tcase_add_test(mod_main, test_handle_mod_scrub_headers_insecure);
	tcase_add_test(mod_main, test_handle_mod_static_provider_metadata_url_negatives);
	tcase_add_test(mod_main, test_handle_mod_get_provider_from_session_unknown_issuer);
	tcase_add_test(mod_main, test_handle_mod_original_request_method_discovery_response);
	tcase_add_test(mod_main, test_handle_mod_validate_redirect_url_slash_backslash);
	tcase_add_test(mod_main, test_handle_mod_validate_redirect_url_leading_whitespace);

	TCase *logout = tcase_create("logout");
	tcase_add_checked_fixture(logout, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(logout, test_handle_logout_local_no_return_url);
	tcase_add_test(logout, test_handle_logout_client_cookie_chunk_count_out_of_bounds);
	tcase_add_test(logout, test_handle_logout_local_with_return_url);
	tcase_add_test(logout, test_handle_logout_invalid_return_url);
	tcase_add_test(logout, test_handle_logout_request_no_url_no_session);
	tcase_add_test(logout, test_handle_logout_request_frontchannel_get);
	tcase_add_test(logout, test_handle_logout_request_frontchannel_img);
	tcase_add_test(logout, test_handle_logout_backchannel_no_token);
	tcase_add_test(logout, test_handle_logout_backchannel_happy_path);
	tcase_add_test(logout, test_handle_logout_backchannel_dangling_sid_index);
	tcase_add_test(logout, test_handle_logout_backchannel_missing_iat);
	tcase_add_test(logout, test_handle_logout_backchannel_missing_jti);
	tcase_add_test(logout, test_handle_logout_backchannel_encrypted);
	tcase_add_test(logout, test_handle_logout_backchannel_by_sub);
	tcase_add_test(logout, test_handle_logout_backchannel_by_sub_without_sid_claim);
	tcase_add_test(logout, test_handle_logout_backchannel_by_sub_legacy_index);
	tcase_add_test(logout, test_handle_logout_frontchannel_cannot_reach_sub_index);
	tcase_add_test(logout, test_handle_logout_by_sid_keeps_sub_index_of_newer_session);
	tcase_add_test(logout, test_handle_logout_backchannel_not_undone_by_request_in_flight);
	tcase_add_test(logout, test_handle_logout_backchannel_expired_session_sets_no_cookie);
	tcase_add_test(logout, test_handle_logout_backchannel_of_evicted_session_not_undone);
	tcase_add_test(logout, test_handle_logout_backchannel_missing_events_claim);
	tcase_add_test(logout, test_handle_logout_backchannel_nonce_claim_rejected);
	tcase_add_test(logout, test_handle_logout_op_request_with_id_token_hint);
	tcase_add_test(logout, test_handle_logout_op_request_no_session_no_extra_params);
	tcase_add_test(logout, test_handle_logout_revoke_tokens);
	tcase_add_test(logout, test_handle_logout_revoke_tokens_no_endpoint);
	tcase_add_test(logout, test_handle_logout_backchannel_get_method_rejected);
	tcase_add_test(logout, test_handle_logout_backchannel_unsigned_rejected);
	tcase_add_test(logout, test_handle_logout_backchannel_unknown_issuer);
	tcase_add_test(logout, test_handle_logout_backchannel_no_issuer_metadata_dir);
	tcase_add_test(logout, test_handle_logout_backchannel_alg_mismatch);
	tcase_add_test(logout, test_handle_logout_backchannel_bad_signature);
	tcase_add_test(logout, test_handle_logout_backchannel_no_sub_no_sid);
	tcase_add_test(logout, test_handle_logout_frontchannel_no_iss_static_provider);
	tcase_add_test(logout, test_handle_logout_frontchannel_accept_png_pixel);
	tcase_add_test(logout, test_handle_logout_frontchannel_by_sid_does_not_revoke);
	tcase_add_test(logout, test_handle_logout_revoke_tokens_negatives);
	tcase_add_test(logout, test_handle_logout_op_request_refresh_hint_fails);
	tcase_add_test(logout, test_handle_logout_backchannel_garbage_token);
	tcase_add_test(logout, test_handle_logout_backchannel_jti_replay);
	tcase_add_test(logout, test_handle_logout_backchannel_duplicate_logout_token);
	tcase_add_test(logout, test_handle_logout_backchannel_jti_cache_errors_fail_open);
	tcase_add_test(logout, test_handle_logout_backchannel_events_wrong_member);

	TCase *content = tcase_create("content");
	tcase_add_checked_fixture(content, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(content, test_handle_jwks_request_empty_keys);
	tcase_add_test(content, test_handle_jwks_request_with_public_key);
	tcase_add_test(content, test_handle_jwks_request_never_publishes_private_key);
	tcase_add_test(content, test_handle_content_handler_jwks);
	tcase_add_test(content, test_handle_content_handler_unknown_redirect_uri_request);
	tcase_add_test(content, test_handle_content_handler_non_redirect_no_state);
	tcase_add_test(content, test_handle_content_handler_redirect_uri_http_state);
	tcase_add_test(content, test_handle_content_handler_redirect_uri_html_state);
	tcase_add_test(content, test_handle_content_handler_redirect_uri_info_no_session);
	tcase_add_test(content, test_handle_content_handler_info_session_not_authenticated);
	tcase_add_test(content, test_handle_content_handler_info_session_inherited);
	tcase_add_test(content, test_handle_content_handler_redirect_uri_dpop_disabled);
	tcase_add_test(content, test_handle_content_handler_discovery_state);
	tcase_add_test(content, test_handle_content_handler_authn_post_state);
	tcase_add_test(content, test_handle_content_handler_authn_preserve_state);
	tcase_add_test(content, test_handle_content_handler_http_state_non_redirect);
	tcase_add_test(content, test_handle_content_handler_html_state_non_redirect);

	TCase *authz_24 = tcase_create("authz_24");
	tcase_add_checked_fixture(authz_24, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(authz_24, test_handle_authz_24_claim_granted_from_idtoken);
#ifdef USE_LIBJQ
	tcase_add_test(authz_24, test_handle_authz_24_claims_expr_granted);
	tcase_add_test(authz_24, test_handle_authz_24_claims_expr_denied);
#endif
	tcase_add_test(authz_24, test_handle_authz_24_anonymous_unauth_pass);
	tcase_add_test(authz_24, test_handle_authz_24_anonymous_skip_via_discovery_state);
	tcase_add_test(authz_24, test_handle_authz_24_anonymous_options_method);
	tcase_add_test(authz_24, test_handle_authz_24_anonymous_skip_via_each_state);
	tcase_add_test(authz_24, test_handle_authz_24_anonymous_without_skip_not_granted);
	tcase_add_test(authz_24, test_handle_authz_24_authenticated_unauth_pass_still_checks_claims);
	tcase_add_test(authz_24, test_handle_authz_24_oauth20_denied);
	tcase_add_test(authz_24, test_handle_authz_24_oauth20_sets_bearer_scope_error);
	tcase_add_test(authz_24, test_handle_authz_24_oidc_unautz_return_401);
	tcase_add_test(authz_24, test_handle_authz_24_oidc_unautz_return_302);
	tcase_add_test(authz_24, test_handle_authz_24_unautz_authenticate_redirects);
	tcase_add_test(authz_24, test_handle_authz_24_unautz_authenticate_xhr_denied_401);
	tcase_add_test(authz_24, test_handle_authz_24_unautz_authenticate_expr_bypasses_xhr_check);
	tcase_add_test(authz_24, test_handle_authz_24_unautz_authenticate_discovery);
	tcase_add_test(authz_24, test_handle_authz_24_unautz_authenticate_fails);

	TCase *checkuid = tcase_create("check_user_id");
	tcase_add_checked_fixture(checkuid, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(checkuid, test_handle_check_user_id_subrequest_does_not_recycle_user);
	tcase_add_test(checkuid, test_handle_check_user_id_unauthenticated_redirects_to_op);
	tcase_add_test(checkuid, test_handle_check_user_id_unauthenticated_not_auth_capable);
	tcase_add_test(checkuid, test_handle_check_user_id_redirect_uri);
	tcase_add_test(checkuid, test_handle_check_user_id_existing_session);
	tcase_add_test(checkuid, test_handle_check_user_id_existing_session_expired);
	tcase_add_test(checkuid, test_handle_check_user_id_unauth_action_pass);
	tcase_add_test(checkuid, test_handle_check_user_id_unauth_action_return_401);
	tcase_add_test(checkuid, test_handle_check_user_id_unauth_action_return_410);
	tcase_add_test(checkuid, test_handle_check_user_id_oauth_mixed_options);
	tcase_add_test(checkuid, test_handle_check_user_id_oauth_mixed_browser_fallback);
	tcase_add_test(checkuid, test_handle_check_user_id_oauth_mixed_bearer);
	tcase_add_test(checkuid, test_handle_fixups_enabled);

	TCase *revoke = tcase_create("revoke");
	tcase_add_checked_fixture(revoke, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(revoke, test_handle_revoke_session_no_id);
	tcase_add_test(revoke, test_handle_revoke_session_server_cache);
	tcase_add_test(revoke, test_handle_revoke_session_delete_fails);
	tcase_add_test(revoke, test_handle_revoke_session_removes_index_entries);
	tcase_add_test(revoke, test_handle_revoke_session_unknown_leaves_no_marker);
	tcase_add_test(revoke, test_handle_revoke_session_unreadable_leaves_marker);
	tcase_add_test(revoke, test_handle_revoke_at_cache_remove_no_token);
	tcase_add_test(revoke, test_handle_revoke_at_cache_remove_not_cached);
	tcase_add_test(revoke, test_handle_revoke_at_cache_remove_cached);

	TCase *session_mgmt = tcase_create("session_mgmt");
	tcase_add_checked_fixture(session_mgmt, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(session_mgmt, test_handle_check_session_no_cmd);
	tcase_add_test(session_mgmt, test_handle_check_session_unknown_cmd);
	tcase_add_test(session_mgmt, test_handle_check_session_logout);
	tcase_add_test(session_mgmt, test_handle_check_session_iframe_op_unconfigured);
	tcase_add_test(session_mgmt, test_handle_check_session_iframe_op_configured);
	tcase_add_test(session_mgmt, test_handle_check_session_iframe_rp_configured);
	tcase_add_test(session_mgmt, test_handle_check_session_check_uses_session_path_params);

	TCase *request_uri = tcase_create("request_uri");
	tcase_add_checked_fixture(request_uri, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(request_uri, test_handle_request_uri_missing_param);
	tcase_add_test(request_uri, test_handle_request_uri_not_cached);
	tcase_add_test(request_uri, test_handle_request_uri_happy_path);

	TCase *dispatch = tcase_create("dispatch");
	tcase_add_checked_fixture(dispatch, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(dispatch, test_handle_dispatch_jwks);
	tcase_add_test(dispatch, test_handle_dispatch_info_takes_precedence);
	tcase_add_test(dispatch, test_handle_dispatch_dpop);
	tcase_add_test(dispatch, test_handle_dispatch_request_uri);
	tcase_add_test(dispatch, test_handle_dispatch_remove_at_cache);
	tcase_add_test(dispatch, test_handle_revoke_at_cache_remove_metadata_url);
	tcase_add_test(dispatch, test_handle_dispatch_revoke_session);
	tcase_add_test(dispatch, test_handle_dispatch_info_no_session_returns_unauthorized);
	tcase_add_test(dispatch, test_handle_dispatch_unknown_args_returns_500);
	tcase_add_test(dispatch, test_handle_dispatch_empty_args_routes_to_implicit_flow);
	tcase_add_test(dispatch, test_handle_dispatch_logout_takes_precedence_over_post_authn);
	tcase_add_test(dispatch, test_handle_dispatch_response_and_discovery);
	tcase_add_test(dispatch, test_handle_dispatch_existing_session_passes_tokens);
	tcase_add_test(dispatch, test_handle_dispatch_info_happy_sets_authn_header);
	tcase_add_test(dispatch, test_handle_existing_session_cookie_domain_mismatch);
	tcase_add_test(dispatch, test_handle_existing_session_issuer_claim_is_the_validated_one);
	tcase_add_test(dispatch, test_handle_info_retained_session_is_released_with_the_request);
	tcase_add_test(dispatch, test_handle_existing_session_refresh_error_actions);
	tcase_add_test(dispatch, test_handle_existing_session_refresh_interval_error_actions);
	tcase_add_test(dispatch, test_handle_existing_session_userinfo_error_actions);

	Suite *s = suite_create("handle");
	suite_add_tcase(s, userinfo);
	suite_add_tcase(s, refresh);
	suite_add_tcase(s, response);
	suite_add_tcase(s, discovery);
	suite_add_tcase(s, info);
	suite_add_tcase(s, dpop);
	suite_add_tcase(s, legacy);
	suite_add_tcase(s, mod_main);
	suite_add_tcase(s, logout);
	suite_add_tcase(s, content);
	suite_add_tcase(s, authz_24);

	TCase *auth_request = tcase_create("auth_request");
	tcase_add_checked_fixture(auth_request, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(auth_request, test_handle_request_check_cookie_domain);
	tcase_add_test(auth_request, test_handle_request_authenticate_user_branches);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(auth_request, test_handle_fault_authenticate_without_randomness);
#endif
	tcase_add_test(auth_request, test_handle_request_authenticate_user_too_many_state_cookies);
	tcase_add_test(auth_request, test_handle_request_authenticate_user_discovery_and_static_metadata);
	tcase_add_test(auth_request, test_handle_request_authenticate_user_static_config_fails);
	suite_add_tcase(s, auth_request);

	suite_add_tcase(s, checkuid);
	suite_add_tcase(s, revoke);
	suite_add_tcase(s, session_mgmt);
	suite_add_tcase(s, request_uri);
	suite_add_tcase(s, dispatch);

	return oidc_test_suite_run(s);
}
