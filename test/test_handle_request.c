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

/* handle/request.c: the authentication request */

#include "test_handle.h"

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

void oidc_test_handle_request(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "request", 0);
	tcase_add_test(tc, test_handle_legacy_is_auth_capable_request);
	tcase_add_test(tc, test_handle_legacy_check_cookie_domain);
	tcase_add_test(tc, test_handle_mod_original_request_method_post_form);
	tcase_add_test(tc, test_handle_mod_original_request_method_discovery_response);
	tcase_add_test(tc, test_handle_request_check_cookie_domain);
	tcase_add_test(tc, test_handle_request_authenticate_user_branches);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(tc, test_handle_fault_authenticate_without_randomness);
#endif
	tcase_add_test(tc, test_handle_request_authenticate_user_too_many_state_cookies);
	tcase_add_test(tc, test_handle_request_authenticate_user_discovery_and_static_metadata);
	tcase_add_test(tc, test_handle_request_authenticate_user_static_config_fails);
}
