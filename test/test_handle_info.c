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

/* handle/info.c: the session info hook */

#include "test_handle.h"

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

void oidc_test_handle_info(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "info", 0);
	tcase_add_test(tc, test_handle_info_unknown_format);
	tcase_add_test(tc, test_handle_info_no_remote_user);
	tcase_add_test(tc, test_handle_info_no_hook_data_configured);
	tcase_add_test(tc, test_handle_info_json_happy_path);
	tcase_add_test(tc, test_handle_info_json_full_hook_data);
	tcase_add_test(tc, test_handle_info_refresh_access_token_and_full_output);
	tcase_add_test(tc, test_handle_info_refresh_failures_without_issuer);
}
