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
 * DISCLAIMER OF WARRANTIES:
 *
 * THE SOFTWARE PROVIDED HEREUNDER IS PROVIDED ON AN "AS IS" BASIS, WITHOUT
 * ANY WARRANTIES OR REPRESENTATIONS EXPRESS, IMPLIED OR STATUTORY; INCLUDING,
 * WITHOUT LIMITATION, WARRANTIES OF QUALITY, PERFORMANCE, NONINFRINGEMENT,
 * MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.  NOR ARE THERE ANY
 * WARRANTIES CREATED BY A COURSE OR DEALING, COURSE OF PERFORMANCE OR TRADE
 * USAGE.  FURTHERMORE, THERE ARE NO WARRANTIES THAT THE SOFTWARE WILL MEET
 * YOUR NEEDS OR BE FREE FROM ERRORS, OR THAT THE OPERATION OF THE SOFTWARE
 * WILL BE UNINTERRUPTED.  IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

#include "test_cfg.h"

/*
 * Tests for the cfg/dir.c directive setters. These follow the existing
 * test_cmd_* pattern: drive each oidc_cmd_dir_*_set through its valid /
 * invalid input matrix and assert the dir_cfg getter reflects the change.
 */

#ifdef USE_LIBJQ

/* OIDCFilterClaimsExpr / OIDCUserInfoClaimsExpr parse their argument as an
 * Apache expression holding a jq filter */
START_TEST(test_cmd_filter_claims_expr) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCFilterClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_filter_claims_expr_set(cmd, NULL, ".my_claims"));
	ck_assert_ptr_nonnull(oidc_cfg_filter_claims_expr_get(cfg));
}
END_TEST

START_TEST(test_cmd_dir_userinfo_claims_expr) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUserInfoClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_dir_userinfo_claims_expr_set(cmd, dir_cfg, ".claims_for_app"));
	ck_assert_ptr_nonnull(oidc_cfg_dir_userinfo_claims_expr_get(r));
}
END_TEST

#endif /* USE_LIBJQ */

START_TEST(test_cmd_dir_pass_userinfo_as) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassUserInfoAs);

	/* every documented variant must parse — the cmd handler writes into its arg buffer
	 * (to split the "type:name" form), so the arg must be pool-allocated (mutable) */
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "claims")));
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "json")));
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "jwt")));
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "signed_jwt")));
	/* "type:name" form is accepted, the colon-suffix sets a custom header name */
	ck_assert_ptr_null(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "json:CUSTOM-HDR")));
	const apr_array_header_t *arr = oidc_cfg_dir_pass_userinfo_as_get(r);
	ck_assert_ptr_nonnull(arr);
	ck_assert_int_gt(arr->nelts, 0);

	/* unknown variant rejected */
	ck_assert_ptr_nonnull(oidc_cmd_dir_pass_userinfo_as_set(cmd, dir_cfg, apr_pstrdup(r->pool, "totally_bogus")));
}
END_TEST

START_TEST(test_cmd_dir_pass_claims_as) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassClaimsAs);

	/* one-arg form sets pass_in and leaves encoding at default */
	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "headers", NULL));
	ck_assert_int_eq(oidc_cfg_dir_pass_info_in_get(r), OIDC_APPINFO_PASS_HEADERS);

	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "environment", NULL));
	ck_assert_int_eq(oidc_cfg_dir_pass_info_in_get(r), OIDC_APPINFO_PASS_ENVVARS);

	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "both", NULL));
	/* OIDC_APPINFO_PASS_BOTH is a dir.c-internal alias for HEADERS|ENVVARS */
	ck_assert_int_eq(oidc_cfg_dir_pass_info_in_get(r), OIDC_APPINFO_PASS_HEADERS | OIDC_APPINFO_PASS_ENVVARS);

	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "none", NULL));
	ck_assert_int_eq(oidc_cfg_dir_pass_info_in_get(r), OIDC_APPINFO_PASS_NONE);

	/* two-arg form sets the encoding too */
	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "headers", "base64url"));
	ck_assert_int_eq(oidc_cfg_dir_pass_info_encoding_get(r), OIDC_APPINFO_ENCODING_BASE64URL);

	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "headers", "latin1"));
	ck_assert_int_eq(oidc_cfg_dir_pass_info_encoding_get(r), OIDC_APPINFO_ENCODING_LATIN1);

	/* both args reject unknowns */
	ck_assert_ptr_nonnull(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "BOGUS", NULL));
	ck_assert_ptr_nonnull(oidc_cmd_dir_pass_claims_as_set(cmd, dir_cfg, "headers", "BOGUS-ENC"));
}
END_TEST

START_TEST(test_cmd_dir_accept_oauth_token_in) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");

	/* every documented source must parse */
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "header"));
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "post"));
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "query"));
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "basic"));
	/* cookie with the default name */
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "cookie"));
	ck_assert_str_eq(oidc_cfg_dir_accept_token_in_option_get(r, OIDC_OAUTH_ACCEPT_TOKEN_IN_OPTION_COOKIE_NAME),
			 "PA.global");
	/* cookie with a custom name */
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "cookie:my-at-cookie"));
	ck_assert_str_eq(oidc_cfg_dir_accept_token_in_option_get(r, OIDC_OAUTH_ACCEPT_TOKEN_IN_OPTION_COOKIE_NAME),
			 "my-at-cookie");

	/* unknown source rejected */
	ck_assert_ptr_nonnull(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "smoke_signal"));
}
END_TEST

/*
 * Tests for cfg/dir.c uncovered setters/getters.
 */

START_TEST(test_cmd_dir_strip_pass_cookies) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCStripCookies);

	ck_assert_ptr_null(oidc_cmd_dir_strip_cookies_set(cmd, dir_cfg, "tracker-cookie"));
	const apr_array_header_t *arr = oidc_cfg_dir_strip_cookies_get(r);
	ck_assert_ptr_nonnull(arr);
	ck_assert_int_eq(arr->nelts, 1);

	cmd = oidc_test_cmd_get(OIDCPassCookies);
	ck_assert_ptr_null(oidc_cmd_dir_pass_cookies_set(cmd, dir_cfg, "session_id"));
	arr = oidc_cfg_dir_pass_cookies_get(r);
	ck_assert_ptr_nonnull(arr);
	ck_assert_int_eq(arr->nelts, 1);
}
END_TEST

START_TEST(test_cmd_dir_preserve_post) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPreservePost);

	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, dir_cfg, "On"));
	ck_assert_int_eq(oidc_cfg_dir_preserve_post_get(r), 1);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, dir_cfg, "Off"));
	ck_assert_int_eq(oidc_cfg_dir_preserve_post_get(r), 0);
	ck_assert_ptr_nonnull(oidc_cmd_dir_preserve_post_set(cmd, dir_cfg, "maybe"));
}
END_TEST

START_TEST(test_cmd_dir_unauthz_action) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);

	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "403", NULL));
	ck_assert_int_eq(oidc_cfg_dir_unauthz_action_get(r), OIDC_UNAUTHZ_RETURN403);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "401", NULL));
	ck_assert_int_eq(oidc_cfg_dir_unauthz_action_get(r), OIDC_UNAUTHZ_RETURN401);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "auth", NULL));
	ck_assert_int_eq(oidc_cfg_dir_unauthz_action_get(r), OIDC_UNAUTHZ_AUTHENTICATE);

	/* 302 requires the 2nd URL argument */
	ck_assert_ptr_nonnull(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "302", NULL));
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "302", "https://app.example.com/unauthz"));
	ck_assert_int_eq(oidc_cfg_dir_unauthz_action_get(r), OIDC_UNAUTHZ_RETURN302);
	ck_assert_str_eq(oidc_cfg_dir_unauthz_arg_get(r), "https://app.example.com/unauthz");

	/* unknown action rejected */
	ck_assert_ptr_nonnull(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "503", NULL));
}
END_TEST

START_TEST(test_cmd_dir_path_auth_request_params_and_scope) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPathAuthRequestParams);

	ck_assert_ptr_null(oidc_cmd_dir_path_auth_request_params_set(cmd, dir_cfg, "prompt=login"));
	cmd = oidc_test_cmd_get(OIDCPathScope);
	ck_assert_ptr_null(oidc_cmd_dir_path_scope_set(cmd, dir_cfg, "openid profile"));
}
END_TEST

START_TEST(test_cmd_dir_refresh_access_token_before_expiry) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRefreshAccessTokenBeforeExpiry);

	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "60", NULL));
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_before_expiry_get(r), 60);

	/* the 2nd arg sets the on-error action */
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "120", "logout_on_error"));
	ck_assert_int_eq(oidc_cfg_dir_action_on_error_refresh_get(r), OIDC_ON_ERROR_LOGOUT);

	/* -1 switches it off */
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "-1", NULL));
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_before_expiry_get(r), -1);

	/* below the min (0) other than -1, or unknown 2nd arg are rejected */
	ck_assert_ptr_nonnull(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "-99", NULL));
	ck_assert_ptr_nonnull(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "-2", NULL));
	ck_assert_ptr_nonnull(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, dir_cfg, "60", "bogus_action"));
}
END_TEST

START_TEST(test_cmd_dir_refresh_access_token_interval) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRefreshAccessTokenInterval);

	/* not configured: no interval-based refresh */
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_interval_get(r), -1);

	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "300", NULL));
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_interval_get(r), 300);

	/* the 2nd arg sets the on-error action shared with OIDCRefreshAccessTokenBeforeExpiry */
	ck_assert_ptr_null(
	    oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "600", "authenticate_on_error"));
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_interval_get(r), 600);
	ck_assert_int_eq(oidc_cfg_dir_action_on_error_refresh_get(r), OIDC_ON_ERROR_AUTH);

	/* -1 switches it off, still accepting the on-error action */
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "-1", "502_on_error"));
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_interval_get(r), -1);
	ck_assert_int_eq(oidc_cfg_dir_action_on_error_refresh_get(r), OIDC_ON_ERROR_502);

	/* below the min (1) other than -1, above the max or an unknown 2nd arg are rejected and leave
	 * the configured value alone; the range error mentions the off value */
	const char *err = oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "0", NULL);
	ck_assert_ptr_nonnull(err);
	ck_assert_msg(_oidc_strstr(err, "-1 to switch it off") != NULL, "error mentions the off value: %s", err);
	ck_assert_ptr_nonnull(oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "-2", NULL));
	ck_assert_ptr_nonnull(oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "notanumber", NULL));
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_interval_get(r), -1);
	ck_assert_ptr_nonnull(oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "31536001", NULL));
	ck_assert_ptr_nonnull(oidc_cmd_dir_refresh_access_token_interval_set(cmd, dir_cfg, "60", "bogus_action"));
}
END_TEST

START_TEST(test_cmd_dir_cookie_and_path_and_state_prefix) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookie);
	ck_assert_ptr_null(oidc_cmd_dir_cookie_set(cmd, dir_cfg, "my_session_cookie"));
	ck_assert_str_eq(oidc_cfg_dir_cookie_get(r), "my_session_cookie");

	cmd = oidc_test_cmd_get(OIDCCookiePath);
	ck_assert_ptr_null(oidc_cmd_dir_cookie_path_set(cmd, dir_cfg, "/app/"));
	ck_assert_str_eq(oidc_cfg_dir_cookie_path_get(r), "/app/");

	cmd = oidc_test_cmd_get(OIDCStateCookiePrefix);
	ck_assert_ptr_null(oidc_cmd_dir_state_cookie_prefix_set(cmd, dir_cfg, "state_"));
	ck_assert_str_eq(oidc_cfg_dir_state_cookie_prefix_get(r), "state_");

	cmd = oidc_test_cmd_get(OIDCAuthNHeader);
	ck_assert_ptr_null(oidc_cmd_dir_authn_header_set(cmd, dir_cfg, "X-Remote-User"));
	ck_assert_str_eq(oidc_cfg_dir_authn_header_get(r), "X-Remote-User");
}
END_TEST

START_TEST(test_cmd_dir_pass_access_refresh_token) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassAccessToken);
	ck_assert_ptr_null(oidc_cmd_dir_pass_access_token_set(cmd, dir_cfg, "Off"));
	ck_assert_int_eq(oidc_cfg_dir_pass_access_token_get(r), 0);
	ck_assert_ptr_null(oidc_cmd_dir_pass_access_token_set(cmd, dir_cfg, "On"));
	ck_assert_int_eq(oidc_cfg_dir_pass_access_token_get(r), 1);

	cmd = oidc_test_cmd_get(OIDCPassRefreshToken);
	ck_assert_ptr_null(oidc_cmd_dir_pass_refresh_token_set(cmd, dir_cfg, "On"));
	ck_assert_int_eq(oidc_cfg_dir_pass_refresh_token_get(r), 1);
	ck_assert_ptr_nonnull(oidc_cmd_dir_pass_refresh_token_set(cmd, dir_cfg, "maybe"));
}
END_TEST

START_TEST(test_cmd_dir_token_introspection_interval) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthTokenIntrospectionInterval);

	ck_assert_ptr_null(oidc_cmd_dir_token_introspection_interval_set(cmd, dir_cfg, "30"));
	ck_assert_int_eq(oidc_cfg_dir_token_introspection_interval_get(r), 30);

	/* -1 means "never expire" - allowed; -2 not allowed */
	ck_assert_ptr_null(oidc_cmd_dir_token_introspection_interval_set(cmd, dir_cfg, "-1"));
	ck_assert_ptr_nonnull(oidc_cmd_dir_token_introspection_interval_set(cmd, dir_cfg, "-2"));
}
END_TEST

START_TEST(test_cmd_dir_pass_idtoken_as) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPassIDTokenAs);

	ck_assert_ptr_null(oidc_cmd_dir_pass_idtoken_as_set(cmd, dir_cfg, "claims"));
	ck_assert_ptr_null(oidc_cmd_dir_pass_idtoken_as_set(cmd, dir_cfg, "payload"));
	ck_assert_ptr_null(oidc_cmd_dir_pass_idtoken_as_set(cmd, dir_cfg, "serialized"));
	ck_assert_ptr_null(oidc_cmd_dir_pass_idtoken_as_set(cmd, dir_cfg, "off"));
	/* unknown variant rejected */
	ck_assert_ptr_nonnull(oidc_cmd_dir_pass_idtoken_as_set(cmd, dir_cfg, "totally_bogus"));
}
END_TEST

START_TEST(test_cfg_dir_accept_oauth_token_in2str) {
	apr_pool_t *pool = oidc_test_pool_get();

	const char *s = oidc_cfg_dir_accept_oauth_token_in2str(pool, OIDC_OAUTH_ACCEPT_TOKEN_IN_HEADER);
	ck_assert_ptr_nonnull(s);
	ck_assert_ptr_nonnull(_oidc_strstr(s, "header"));

	s = oidc_cfg_dir_accept_oauth_token_in2str(pool,
						   OIDC_OAUTH_ACCEPT_TOKEN_IN_HEADER | OIDC_OAUTH_ACCEPT_TOKEN_IN_POST);
	ck_assert_ptr_nonnull(_oidc_strstr(s, "header"));
	ck_assert_ptr_nonnull(_oidc_strstr(s, "post"));
}
END_TEST

START_TEST(test_cfg_dir_config_merge) {
	apr_pool_t *pool = oidc_test_pool_get();

	oidc_dir_cfg_t *base = oidc_cfg_dir_config_create(pool, NULL);
	oidc_dir_cfg_t *add = oidc_cfg_dir_config_create(pool, NULL);

	/* drive a couple of fields via the public setters so the merge has something to pick from */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookie);
	ck_assert_ptr_null(oidc_cmd_dir_cookie_set(cmd, base, "base_cookie"));
	cmd = oidc_test_cmd_get(OIDCCookiePath);
	ck_assert_ptr_null(oidc_cmd_dir_cookie_path_set(cmd, add, "/add-path/"));

	oidc_dir_cfg_t *merged = oidc_cfg_dir_config_merge(pool, base, add);
	ck_assert_ptr_nonnull(merged);

	/* swap merged into the request's per-dir config so the getters resolve against it */
	request_rec *r = oidc_test_request_get();
	void *prev = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, merged);
	ck_assert_str_eq(oidc_cfg_dir_cookie_get(r), "base_cookie");
	ck_assert_str_eq(oidc_cfg_dir_cookie_path_get(r), "/add-path/");
	/* restore the original dir cfg so teardown doesn't see something unexpected */
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, prev);
}
END_TEST

/*
 * a directive that takes more than one argument replaces the one of the enclosing section as a whole: an argument
 * that it leaves out is at its default, and is not what the enclosing section set for it
 */
START_TEST(test_cfg_dir_config_merge_directive_as_a_whole) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	void *prev = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	oidc_dir_cfg_t *base = oidc_cfg_dir_config_create(pool, NULL);
	oidc_dir_cfg_t *add = oidc_cfg_dir_config_create(pool, NULL);

	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(oidc_test_cmd_get(OIDCUnAuthAction), base, "401",
							  "%{HTTP:X-Requested-With} == 'XMLHttpRequest'"));
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(oidc_test_cmd_get(OIDCUnAutzAction), base, "302",
							   "https://app.example.com/denied"));
	ck_assert_ptr_null(
	    oidc_cmd_dir_pass_claims_as_set(oidc_test_cmd_get(OIDCPassClaimsAs), base, "environment", "base64url"));

	/* a section that sets none of them inherits each of them with all its arguments */
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, oidc_cfg_dir_config_merge(pool, base, add));
	ck_assert_int_eq(oidc_cfg_dir_unauth_expr_is_set(r), TRUE);
	ck_assert_int_eq(oidc_cfg_dir_unauthz_action_get(r), OIDC_UNAUTHZ_RETURN302);
	ck_assert_str_eq(oidc_cfg_dir_unauthz_arg_get(r), "https://app.example.com/denied");
	ck_assert_int_eq(oidc_cfg_dir_pass_info_in_get(r), OIDC_APPINFO_PASS_ENVVARS);
	ck_assert_int_eq(oidc_cfg_dir_pass_info_encoding_get(r), OIDC_APPINFO_ENCODING_BASE64URL);

	/* a section that sets them with their first argument only */
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(oidc_test_cmd_get(OIDCUnAuthAction), add, "pass", NULL));
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(oidc_test_cmd_get(OIDCUnAutzAction), add, "401", NULL));
	ck_assert_ptr_null(oidc_cmd_dir_pass_claims_as_set(oidc_test_cmd_get(OIDCPassClaimsAs), add, "headers", NULL));
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, oidc_cfg_dir_config_merge(pool, base, add));

	/* "pass" for every request: with the expression of the enclosing section it held only for the requests
	 * that the expression matches, and the others were sent off to authenticate */
	ck_assert_int_eq(oidc_cfg_dir_unauth_expr_is_set(r), FALSE);
	ck_assert_int_eq(oidc_cfg_dir_unauth_action_get(r), OIDC_UNAUTH_PASS);
	/* no text for the 401: not the URL that the enclosing section redirects to */
	ck_assert_int_eq(oidc_cfg_dir_unauthz_action_get(r), OIDC_UNAUTHZ_RETURN401);
	ck_assert_ptr_null(oidc_cfg_dir_unauthz_arg_get(r));
	/* the default encoding */
	ck_assert_int_eq(oidc_cfg_dir_pass_info_in_get(r), OIDC_APPINFO_PASS_HEADERS);
	ck_assert_int_eq(oidc_cfg_dir_pass_info_encoding_get(r), OIDC_APPINFO_ENCODING_LATIN1);

	ap_set_module_config(r->per_dir_config, &auth_openidc_module, prev);
}
END_TEST

/* Cover explicit zero and unset-sentinel directory merge behavior. */
START_TEST(test_cfg_dir_config_merge_inherit) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	void *prev = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	oidc_dir_cfg_t *base, *add, *merged;
	cmd_parms *cmd;

	/* pos_int: base configured, add left unset -> merged inherits base */
	base = oidc_cfg_dir_config_create(pool, NULL);
	add = oidc_cfg_dir_config_create(pool, NULL);
	cmd = oidc_test_cmd_get(OIDCPreservePost);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, base, "On"));
	merged = oidc_cfg_dir_config_merge(pool, base, add);
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, merged);
	ck_assert_int_eq(oidc_cfg_dir_preserve_post_get(r), 1);

	/* pos_int: an explicit "Off" (0) on add must override a truthy base,
	 * i.e. 0 is a configured value, not "unset" */
	base = oidc_cfg_dir_config_create(pool, NULL);
	add = oidc_cfg_dir_config_create(pool, NULL);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, base, "On"));
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, add, "Off"));
	merged = oidc_cfg_dir_config_merge(pool, base, add);
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, merged);
	ck_assert_int_eq(oidc_cfg_dir_preserve_post_get(r), 0);

	/* pos_int: neither side configured -> getter resolves to its default */
	base = oidc_cfg_dir_config_create(pool, NULL);
	add = oidc_cfg_dir_config_create(pool, NULL);
	merged = oidc_cfg_dir_config_merge(pool, base, add);
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, merged);
	ck_assert_int_eq(oidc_cfg_dir_preserve_post_get(r), 0);

	/* introspect interval: add at the -2 default must inherit base's value,
	 * not collapse to the getter's 0 default */
	base = oidc_cfg_dir_config_create(pool, NULL);
	add = oidc_cfg_dir_config_create(pool, NULL);
	cmd = oidc_test_cmd_get(OIDCOAuthTokenIntrospectionInterval);
	ck_assert_ptr_null(oidc_cmd_dir_token_introspection_interval_set(cmd, base, "30"));
	merged = oidc_cfg_dir_config_merge(pool, base, add);
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, merged);
	ck_assert_int_eq(oidc_cfg_dir_token_introspection_interval_get(r), 30);

	/* refresh triggers: a nested location inherits an unset value, but can switch an inherited one off */
	base = oidc_cfg_dir_config_create(pool, NULL);
	add = oidc_cfg_dir_config_create(pool, NULL);
	cmd = oidc_test_cmd_get(OIDCRefreshAccessTokenInterval);
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_interval_set(cmd, base, "300", NULL));
	cmd = oidc_test_cmd_get(OIDCRefreshAccessTokenBeforeExpiry);
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, base, "60", NULL));
	merged = oidc_cfg_dir_config_merge(pool, base, add);
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, merged);
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_interval_get(r), 300);
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_before_expiry_get(r), 60);

	cmd = oidc_test_cmd_get(OIDCRefreshAccessTokenInterval);
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_interval_set(cmd, add, "-1", NULL));
	cmd = oidc_test_cmd_get(OIDCRefreshAccessTokenBeforeExpiry);
	ck_assert_ptr_null(oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd, add, "-1", NULL));
	merged = oidc_cfg_dir_config_merge(pool, base, add);
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, merged);
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_interval_get(r), -1);
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_before_expiry_get(r), -1);

	/* ... and neither side configured resolves to the (off) default */
	base = oidc_cfg_dir_config_create(pool, NULL);
	add = oidc_cfg_dir_config_create(pool, NULL);
	merged = oidc_cfg_dir_config_merge(pool, base, add);
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, merged);
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_interval_get(r), -1);
	ck_assert_int_eq(oidc_cfg_dir_refresh_access_token_before_expiry_get(r), -1);

	/* restore the original dir cfg so teardown doesn't see something unexpected */
	ap_set_module_config(r->per_dir_config, &auth_openidc_module, prev);
}
END_TEST

void oidc_test_cfg_dir(Suite *s) {
	TCase *dir = oidc_test_tcase(s, "dir", 0);
#ifdef USE_LIBJQ
	tcase_add_test(dir, test_cmd_filter_claims_expr);
	tcase_add_test(dir, test_cmd_dir_userinfo_claims_expr);
#endif
	tcase_add_test(dir, test_cmd_dir_pass_userinfo_as);
	tcase_add_test(dir, test_cmd_dir_pass_claims_as);
	tcase_add_test(dir, test_cmd_dir_accept_oauth_token_in);
	tcase_add_test(dir, test_cmd_dir_strip_pass_cookies);
	tcase_add_test(dir, test_cmd_dir_preserve_post);
	tcase_add_test(dir, test_cmd_dir_unauthz_action);
	tcase_add_test(dir, test_cmd_dir_path_auth_request_params_and_scope);
	tcase_add_test(dir, test_cmd_dir_refresh_access_token_before_expiry);
	tcase_add_test(dir, test_cmd_dir_refresh_access_token_interval);
	tcase_add_test(dir, test_cmd_dir_cookie_and_path_and_state_prefix);
	tcase_add_test(dir, test_cmd_dir_pass_access_refresh_token);
	tcase_add_test(dir, test_cmd_dir_token_introspection_interval);
	tcase_add_test(dir, test_cmd_dir_pass_idtoken_as);
	tcase_add_test(dir, test_cfg_dir_accept_oauth_token_in2str);
	tcase_add_test(dir, test_cfg_dir_config_merge);
	tcase_add_test(dir, test_cfg_dir_config_merge_directive_as_a_whole);
	tcase_add_test(dir, test_cfg_dir_config_merge_inherit);
}
