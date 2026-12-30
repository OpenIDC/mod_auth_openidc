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

/* handle/check_session.c: OpenID Connect Session Management */

#include "test_handle.h"

/*
 * Tests for handle/check_session.c — oidc_check_session_request entry point.
 */

START_TEST(test_handle_check_session_no_cmd) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = "";
	int rc = oidc_check_session_request(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_unknown_cmd) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = "session=something_unrecognized";
	int rc = oidc_check_session_request(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_logout) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* session=logout maps to oidc_logout_request with the OIDCDefaultSLOURL as the URL */
	r->args = "session=logout";
	int rc = oidc_check_session_request(r, cfg, session);
	/* no OIDCDefaultSLOURL configured => the logout helper renders the "Logged Out" HTML page */
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_iframe_op_unconfigured) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* check_session_iframe not configured on the static provider => NOT_FOUND */
	r->args = "session=iframe_op";
	int rc = oidc_check_session_request(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_iframe_op_configured) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check-session");

	r->args = "session=iframe_op";
	int rc = oidc_check_session_request(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_table_str(r->headers_out, "Location", "https://idp.example.com/check-session");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_check_session_iframe_rp_configured) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check-session");
	/* client_id is already "client_id" by default => iframe_rp generates the JS body */

	r->args = "session=iframe_rp";
	int rc = oidc_check_session_request(r, cfg, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/*
 * the origin that the page of the RP posts its messages to, and accepts them from, is the one of the provider's
 * check_session_iframe: its URL up to the path. It was that URL cut at the first place where the text of its path
 * is found, which is in "https://" for a path of "/" and in "//login" for a path of "/login" on a host whose name
 * starts with "login": the origin was "https:" or "https:/" then, which no window has, so that no message was
 * posted and none accepted.
 */
START_TEST(test_handle_check_session_iframe_rp_target_origin) {
	static const struct {
		const char *iframe;
		const char *origin;
	} urls[] = {
	    {"https://idp.example.com/check-session", "https:\\/\\/idp.example.com"},
	    {"https://idp.example.com/", "https:\\/\\/idp.example.com"},
	    {"https://login.example.com/login", "https:\\/\\/login.example.com"},
	    {"https://op/op", "https:\\/\\/op"},
	    {"https://idp.example.com:8443/a/b?c=d#e", "https:\\/\\/idp.example.com:8443"},
	    {"https://idp.example.com", "https:\\/\\/idp.example.com"},
	    {"https://idp.example.com?iss=https://idp.example.com/x", "https:\\/\\/idp.example.com"},
	    {"https://[2001:db8::1]:8443/check", "https:\\/\\/[2001:db8::1]:8443"},
	};

	for (size_t i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
		oidc_session_t *session = NULL;
		oidc_session_load(r, &session);
		oidc_cfg_provider_check_session_iframe_set(r->pool, provider, urls[i].iframe);
		r->args = "session=iframe_rp";
		ck_assert_int_eq(oidc_check_session_request(r, cfg, session), OK);

		/* the page has the origin as a JavaScript string, in which a "/" is escaped */
		const char *head = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTML_HEAD);
		ck_assert_ptr_nonnull(head);
		const char *expected = apr_psprintf(r->pool, "var targetOrigin  = '%s';", urls[i].origin);
		const char *found = _oidc_strstr(head, "var targetOrigin");
		ck_assert_ptr_nonnull(found);
		ck_assert_msg(_oidc_strstr(head, expected) != NULL, "for %s the page has: %s", urls[i].iframe,
			      apr_pstrmemdup(r->pool, found, strcspn(found, "\n")));
		oidc_session_free(r, session);
	}
}
END_TEST

START_TEST(test_handle_check_session_check_uses_session_path_params) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a session created for an originally protected path that had per-path scope and auth request params */
	oidc_session_set_path_scope(r, session, "custom_path_scope");
	oidc_session_set_path_auth_request_params(r, session, "custom_param=xyz");

	/* the silent session-management "check" re-authentication runs at the redirect URI (whose own per-path
	 * config is empty here), so it must reuse the values persisted in the session rather than dropping them */
	r->args = "session=check";
	int rc = oidc_check_session_request(r, cfg, session);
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

void oidc_test_handle_check_session(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "check_session", 0);
	tcase_add_test(tc, test_handle_check_session_no_cmd);
	tcase_add_test(tc, test_handle_check_session_unknown_cmd);
	tcase_add_test(tc, test_handle_check_session_logout);
	tcase_add_test(tc, test_handle_check_session_iframe_op_unconfigured);
	tcase_add_test(tc, test_handle_check_session_iframe_op_configured);
	tcase_add_test(tc, test_handle_check_session_iframe_rp_configured);
	tcase_add_test(tc, test_handle_check_session_iframe_rp_target_origin);
	tcase_add_test(tc, test_handle_check_session_check_uses_session_path_params);
}
