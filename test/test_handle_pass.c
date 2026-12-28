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

/* handle/pass.c: what is passed on to the application, and what is taken out of a request first */

#include "test_handle.h"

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

void oidc_test_handle_pass(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "pass", 0);
	tcase_add_test(tc, test_handle_legacy_remote_user);
	tcase_add_test(tc, test_handle_mod_scrub_headers_default_prefix);
	tcase_add_test(tc, test_handle_mod_scrub_headers_empty_prefix_with_whitelist);
	tcase_add_test(tc, test_handle_mod_scrub_headers_custom_prefix);
	tcase_add_test(tc, test_handle_mod_scrub_headers_name_variants);
	tcase_add_test(tc, test_handle_mod_scrub_headers_value_not_logged);
	tcase_add_test(tc, test_handle_mod_scrub_headers_subrequest_not_suspicious);
	tcase_add_test(tc, test_handle_mod_strip_cookies_configured);
	tcase_add_test(tc, test_handle_mod_strip_cookies_many);
	tcase_add_test(tc, test_handle_mod_set_app_claims_pass_none);
	tcase_add_test(tc, test_handle_mod_set_app_claims_pass_both);
	tcase_add_test(tc, test_handle_mod_get_remote_user_missing_claim);
	tcase_add_test(tc, test_handle_mod_get_remote_user_regexp);
	tcase_add_test(tc, test_handle_mod_session_pass_tokens_full);
	tcase_add_test(tc, test_handle_mod_scrub_headers_insecure);
}
