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

/* handle/content.c: the content handler */

#include "test_handle.h"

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

void oidc_test_handle_content(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "content", 0);
	tcase_add_test(tc, test_handle_content_handler_jwks);
	tcase_add_test(tc, test_handle_content_handler_unknown_redirect_uri_request);
	tcase_add_test(tc, test_handle_content_handler_non_redirect_no_state);
	tcase_add_test(tc, test_handle_content_handler_redirect_uri_http_state);
	tcase_add_test(tc, test_handle_content_handler_redirect_uri_html_state);
	tcase_add_test(tc, test_handle_content_handler_redirect_uri_info_no_session);
	tcase_add_test(tc, test_handle_content_handler_info_session_not_authenticated);
	tcase_add_test(tc, test_handle_content_handler_info_session_inherited);
	tcase_add_test(tc, test_handle_content_handler_redirect_uri_dpop_disabled);
	tcase_add_test(tc, test_handle_content_handler_discovery_state);
	tcase_add_test(tc, test_handle_content_handler_authn_post_state);
	tcase_add_test(tc, test_handle_content_handler_authn_preserve_state);
	tcase_add_test(tc, test_handle_content_handler_http_state_non_redirect);
	tcase_add_test(tc, test_handle_content_handler_html_state_non_redirect);
}
