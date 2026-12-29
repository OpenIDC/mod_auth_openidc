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

#include "test_oauth.h"

/*
 * Tests for oidc_oauth_get_bearer_token — exercise the Authorization-header
 * extraction path (default OIDCOAuthAcceptTokenAs setting is "header") and the
 * "no token anywhere" failure path.
 */

START_TEST(test_oauth_bearer_from_header) {
	request_rec *r = oidc_test_request_get();
	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "Bearer AT-XYZ");

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), TRUE);
	ck_assert_ptr_nonnull(token);
	ck_assert_str_eq(token, "AT-XYZ");
}
END_TEST

START_TEST(test_oauth_bearer_from_header_with_leading_spaces) {
	request_rec *r = oidc_test_request_get();
	/* the parser must skip any whitespace between the scheme and the token */
	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "Bearer    AT-PAD");

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), TRUE);
	ck_assert_str_eq(token, "AT-PAD");
}
END_TEST

START_TEST(test_oauth_bearer_not_present) {
	request_rec *r = oidc_test_request_get();
	/* make sure no Authorization header is set */
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	ck_assert_ptr_null(token);
}
END_TEST

START_TEST(test_oauth_bearer_wrong_scheme) {
	request_rec *r = oidc_test_request_get();
	/* default OIDCOAuthAcceptTokenAs is "header" only; Basic-scheme auth is rejected */
	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "Basic dXNlcjpwYXNz");

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	ck_assert_ptr_null(token);
}
END_TEST

/*
 * Tests for the non-header bearer-token sources. The default
 * OIDCOAuthAcceptTokenAs is "header"; we flip it to query / cookie via
 * the cmd setter for these tests.
 */

START_TEST(test_oauth_bearer_from_query) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "query"));

	r->args = "access_token=AT-FROM-QUERY";

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), TRUE);
	ck_assert_str_eq(token, "AT-FROM-QUERY");
}
END_TEST

START_TEST(test_oauth_bearer_from_cookie) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	/* the default cookie name is "PA.global" */
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "cookie"));

	apr_table_set(r->headers_in, "Cookie", "other=foo; PA.global=AT-FROM-COOKIE; bla=baz");

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), TRUE);
	ck_assert_str_eq(token, "AT-FROM-COOKIE");
}
END_TEST

/* a repeated access_token in the query string is rejected, so no bearer token is extracted */
START_TEST(test_oauth_bearer_from_query_duplicate_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "query"));

	r->args = "access_token=AT-ONE&access_token=AT-TWO";

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	ck_assert_ptr_null(token);
}
END_TEST

/* a repeated access_token in a form-encoded POST body is likewise rejected */
START_TEST(test_oauth_bearer_from_post_duplicate_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "post"));

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, "access_token=AT-ONE&access_token=AT-TWO");
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	ck_assert_ptr_null(token);
}
END_TEST

START_TEST(test_oauth_bearer_from_basic_header) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	/* enable basic-scheme token acceptance and provide "Authorization: Basic <b64(user:AT-XYZ)>";
	 * oidc_oauth_token_from_basic must strip the "user:" prefix and return just the token */
	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "basic"));
	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "Basic dXNlcjpBVC1YWVo=");

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), TRUE);
	ck_assert_ptr_nonnull(token);
	ck_assert_str_eq(token, "AT-XYZ");
}
END_TEST

START_TEST(test_oauth_bearer_from_basic_header_no_colon) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "basic"));
	/* b64("noseparator") — no colon in the decoded payload => token_from_basic returns NULL */
	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "Basic bm9zZXBhcmF0b3I=");

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	ck_assert_ptr_null(token);
}
END_TEST

/*
 * a token with a control character in it is not a token: a parameter of the query and the password of a Basic header
 * are decoded first, so a line break in one of them would otherwise travel on, into the Authorization header of a
 * request to the provider and into the log
 */
START_TEST(test_oauth_bearer_control_character_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	const char *token = "unset";

	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "query"));
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	r->args = "access_token=AT%0d%0aX-Injected:%201";
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	ck_assert_ptr_null(token);

	/* a line feed alone, a tab, a DEL */
	r->args = "access_token=AT%0aX-Injected:%201";
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	r->args = "access_token=AT%09";
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	r->args = "access_token=AT%7f";
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);

	/* what a token is made of passes, as does a byte above 0x7f */
	r->args = "access_token=AT-._~%2B%2F%3D%20%c3%a9";
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), TRUE);
	ck_assert_str_eq(token, "AT-._~+/= \xc3\xa9");

	/* Basic: "user:AT\r\nX-Injected: 1" */
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "basic"));
	r->args = NULL;
	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "Basic dXNlcjpBVA0KWC1JbmplY3RlZDogMQ==");
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	ck_assert_ptr_null(token);
}
END_TEST

/*
 * an Authorization header that is not understood is reported with its scheme; one of a single word has none, the
 * word is what the client meant as its credential, and that is not written to the log as it is
 */
START_TEST(test_oauth_bearer_unsupported_scheme_log) {
	request_rec *r = oidc_test_request_get();
	const char *token = NULL;

	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "Digest username=bob");
	oidc_test_log_start(APLOG_WARNING);
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	const char *logged = apr_pstrdup(r->pool, oidc_test_log_errors_stop());
	ck_assert_msg(_oidc_strstr(logged, "scheme: Digest") != NULL, "the scheme was not logged: %s", logged);
	ck_assert_msg(_oidc_strstr(logged, "bob") == NULL, "the rest of the header was logged: %s", logged);

	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "eyJhbGciOiJIUzI1NiJ9.A-BARE-TOKEN.signature");
	oidc_test_log_start(APLOG_WARNING);
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
	logged = oidc_test_log_errors_stop();
	ck_assert_msg(_oidc_strstr(logged, "unsupported authentication scheme") != NULL, "nothing was logged: %s",
		      logged);
	ck_assert_msg(_oidc_strstr(logged, "A-BARE-TOKEN") == NULL, "the credential was logged: %s", logged);
}
END_TEST

/* prepare a POST body the way oidc_http_read_post_params expects it */
static void e2e_post_body(request_rec *r, const char *body) {
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, body);
	r->remaining = (apr_size_t)_oidc_strlen(body);
}

START_TEST(test_oauth_bearer_from_post) {
	request_rec *r = oidc_test_request_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "post"));
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	e2e_post_body(r, "access_token=AT-FROM-POST&other=val");

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), TRUE);
	ck_assert_ptr_nonnull(token);
	ck_assert_str_eq(token, "AT-FROM-POST");
}
END_TEST

/* OIDCOAuthAcceptTokenAs cookie without the cookie present */
START_TEST(test_oauth_bearer_from_cookie_missing) {
	request_rec *r = oidc_test_request_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	apr_table_unset(r->headers_in, "Cookie");
	cmd_parms *cmd = oidc_test_cmd_get("OIDCOAuthAcceptTokenAs");
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	ck_assert_ptr_null(oidc_cmd_dir_accept_oauth_token_in_set(cmd, dir_cfg, "cookie"));

	const char *token = NULL;
	ck_assert_int_eq(oidc_oauth_get_bearer_token(r, &token), FALSE);
}
END_TEST

void oidc_test_oauth_bearer(Suite *s) {
	TCase *c = oidc_test_tcase(s, "bearer", 0);
	tcase_add_test(c, test_oauth_bearer_from_header);
	tcase_add_test(c, test_oauth_bearer_from_header_with_leading_spaces);
	tcase_add_test(c, test_oauth_bearer_not_present);
	tcase_add_test(c, test_oauth_bearer_wrong_scheme);
	tcase_add_test(c, test_oauth_bearer_from_query);
	tcase_add_test(c, test_oauth_bearer_from_query_duplicate_rejected);
	tcase_add_test(c, test_oauth_bearer_control_character_rejected);
	tcase_add_test(c, test_oauth_bearer_unsupported_scheme_log);
	tcase_add_test(c, test_oauth_bearer_from_post_duplicate_rejected);
	tcase_add_test(c, test_oauth_bearer_from_cookie);
	tcase_add_test(c, test_oauth_bearer_from_basic_header);
	tcase_add_test(c, test_oauth_bearer_from_basic_header_no_colon);
	tcase_add_test(c, test_oauth_bearer_from_post);
	tcase_add_test(c, test_oauth_bearer_from_cookie_missing);
}
