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

/* a request that comes with a session (mod_auth_openidc.c), and what the session itself says about its cookie domain
 * and expiry */

#include "test_handle.h"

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

void oidc_test_handle_existing_session(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "existing_session", 0);
	tcase_add_test(tc, test_handle_mod_log_session_expires);
	tcase_add_test(tc, test_handle_mod_check_cookie_domain_mismatch);
	tcase_add_test(tc, test_handle_mod_check_cookie_domain_configured);
	tcase_add_test(tc, test_handle_existing_session_cookie_domain_mismatch);
	tcase_add_test(tc, test_handle_existing_session_issuer_claim_is_the_validated_one);
	tcase_add_test(tc, test_handle_existing_session_refresh_error_actions);
	tcase_add_test(tc, test_handle_existing_session_refresh_interval_error_actions);
	tcase_add_test(tc, test_handle_existing_session_userinfo_error_actions);
}
