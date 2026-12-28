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

/* what a request to the redirect URI is for and the handler it goes to (mod_auth_openidc.c) */

#include "test_handle.h"

/*
 * Tests for the oidc_redirect_uri_request dispatcher in
 * mod_auth_openidc.c — focus on the routing decisions (which branch is
 * selected for a given request shape) rather than re-testing the
 * sub-handlers, which the other files cover.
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

void oidc_test_handle_dispatch(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "dispatch", 0);
	tcase_add_test(tc, test_handle_dispatch_jwks);
	tcase_add_test(tc, test_handle_dispatch_info_takes_precedence);
	tcase_add_test(tc, test_handle_dispatch_dpop);
	tcase_add_test(tc, test_handle_dispatch_request_uri);
	tcase_add_test(tc, test_handle_dispatch_remove_at_cache);
	tcase_add_test(tc, test_handle_dispatch_revoke_session);
	tcase_add_test(tc, test_handle_dispatch_info_no_session_returns_unauthorized);
	tcase_add_test(tc, test_handle_dispatch_unknown_args_returns_500);
	tcase_add_test(tc, test_handle_dispatch_empty_args_routes_to_implicit_flow);
	tcase_add_test(tc, test_handle_dispatch_logout_takes_precedence_over_post_authn);
	tcase_add_test(tc, test_handle_dispatch_response_and_discovery);
	tcase_add_test(tc, test_handle_dispatch_existing_session_passes_tokens);
	tcase_add_test(tc, test_handle_dispatch_info_happy_sets_authn_header);
	tcase_add_test(tc, test_handle_info_retained_session_is_released_with_the_request);
}
