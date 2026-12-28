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

/* the module's hooks (mod_auth_openidc.c): check_user_id and fixups */

#include "test_handle.h"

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

void oidc_test_handle_hooks(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "hooks", 0);
	tcase_add_test(tc, test_handle_mod_check_user_id_unauth_action_407);
	tcase_add_test(tc, test_handle_mod_check_user_id_authtype_variants);
	tcase_add_test(tc, test_handle_check_user_id_subrequest_does_not_recycle_user);
	tcase_add_test(tc, test_handle_check_user_id_unauthenticated_redirects_to_op);
	tcase_add_test(tc, test_handle_check_user_id_unauthenticated_not_auth_capable);
	tcase_add_test(tc, test_handle_check_user_id_redirect_uri);
	tcase_add_test(tc, test_handle_check_user_id_existing_session);
	tcase_add_test(tc, test_handle_check_user_id_existing_session_expired);
	tcase_add_test(tc, test_handle_check_user_id_unauth_action_pass);
	tcase_add_test(tc, test_handle_check_user_id_unauth_action_return_401);
	tcase_add_test(tc, test_handle_check_user_id_unauth_action_return_410);
	tcase_add_test(tc, test_handle_check_user_id_oauth_mixed_options);
	tcase_add_test(tc, test_handle_check_user_id_oauth_mixed_browser_fallback);
	tcase_add_test(tc, test_handle_check_user_id_oauth_mixed_bearer);
	tcase_add_test(tc, test_handle_fixups_enabled);
}
