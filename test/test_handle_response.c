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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

/* handle/response.c: the authentication response */

#include "test_handle.h"

/*
 * Tests for handle/response.c — cover oidc_response_make_sid_iss_unique,
 * oidc_response_post_preserve_javascript and oidc_response_save_in_session.
 * The two full authorization-response handlers
 * (oidc_response_authorization_redirect / _post) are exercised through their
 * state-mismatch error paths, which is what an unauthenticated direct hit on
 * the redirect URI will trigger.
 */

START_TEST(test_handle_response_make_sid_iss_unique) {
	char *u = oidc_response_make_sid_iss_unique(r, "sid123", "https://idp.example.com");
	ck_assert_ptr_nonnull(u);
	ck_assert_str_eq(u, "sid123@https://idp.example.com");
}
END_TEST

START_TEST(test_handle_response_post_preserve_disabled_by_default) {
	/* OIDCPreservePost defaults to off => returns FALSE without inspecting POST data */
	char *js = NULL;
	char *jm = NULL;
	ck_assert_int_eq(oidc_response_post_preserve_javascript(r, "https://www.example.com/protected/", &js, &jm),
			 FALSE);
	ck_assert_ptr_null(js);
	ck_assert_ptr_null(jm);
}
END_TEST

START_TEST(test_handle_response_save_in_session_minimal) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* construct a minimal id_token with the fields oidc_response_save_in_session needs */
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;

	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "id-token-serialized",
	    .id_token_jwt = jwt,
	    .access_token = "access-token",
	    .access_token_type = "Bearer",
	    .expires_in = 3600,
	    .refresh_token = "refresh-token",
	    .scope = "openid profile",
	    .state = "state-1",
	    .original_url = "https://www.example.com/protected/",
	};
	apr_byte_t rc = oidc_response_save_in_session(r, cfg, session, provider, &response);
	ck_assert_int_eq(rc, TRUE);
	ck_assert_str_eq(session->remote_user, "alice");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "access-token");
	ck_assert_str_eq(oidc_session_get_access_token_type(r, session), "Bearer");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "refresh-token");
	ck_assert_str_eq(oidc_session_get_scope(r, session), "openid profile");
	ck_assert_str_eq(oidc_session_get_issuer(r, session), "https://idp.example.com");
	ck_assert_str_eq(oidc_session_get_original_url(r, session), "https://www.example.com/protected/");
	/* without a sid claim the session is indexed by sub only, never by a sid derived from it */
	ck_assert_ptr_null(session->sid);
	ck_assert_ptr_nonnull(session->sub);
	ck_assert_msg(_oidc_strstr(session->sub, "alice@") != NULL, "sub index should embed sub");

	oidc_jose_jwt_destroy(jwt);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_save_in_session_with_userinfo) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;
	/* embed a sid claim into the id_token payload */
	oidc_json_object_set_new(jwt->payload.value.json, "sid", oidc_json_string("session-id-xyz"));

	oidc_json_t *userinfo = json_pack("{s:s,s:s}", "sub", "alice", "email", "alice@example.com");

	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "id-token",
	    .id_token_jwt = jwt,
	    .userinfo_claims = userinfo,
	    .access_token = "AT",
	    .access_token_type = "Bearer",
	    .expires_in = 600,
	    .scope = "openid",
	    .state = "state-2",
	    .original_url = "https://www.example.com/protected/",
	    .userinfo_jwt = "userinfo-jwt-here",
	};
	apr_byte_t rc = oidc_response_save_in_session(r, cfg, session, provider, &response);
	ck_assert_int_eq(rc, TRUE);

	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(stored, "email")), "alice@example.com");

	ck_assert_str_eq(oidc_session_get_userinfo_jwt(r, session), "userinfo-jwt-here");
	/* sid should be derived from the SID claim */
	ck_assert_msg(_oidc_strstr(session->sid, "session-id-xyz@") != NULL, "sid should embed the claim");

	oidc_json_decref(userinfo);
	oidc_jose_jwt_destroy(jwt);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_save_in_session_sub_index) {
	const char *iss = oidc_cfg_provider_issuer_get(provider);

	/* an id_token carrying a distinct "sid" and "sub" */
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;
	oidc_json_object_set_new(jwt->payload.value.json, "sid", oidc_json_string("real-sid"));

	/* back-channel logout NOT enabled (default): no secondary "sub" index is created */
	oidc_session_t *s1 = NULL;
	oidc_session_load(r, &s1);
	ck_assert_int_eq(oidc_cfg_provider_backchannel_logout_supported_get(provider), 0);
	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "idt",
	    .id_token_jwt = jwt,
	    .access_token = "AT",
	    .access_token_type = "Bearer",
	    .expires_in = 600,
	    .scope = "openid",
	    .state = "st",
	    .original_url = "https://www.example.com/protected/",
	};
	ck_assert_int_eq(oidc_response_save_in_session(r, cfg, s1, provider, &response), TRUE);
	ck_assert_msg(_oidc_strstr(s1->sid, "real-sid@") != NULL, "sid is derived from the sid claim");
	ck_assert_ptr_null(s1->sub);
	oidc_session_free(r, s1);

	/* back-channel logout enabled: the session is additionally indexed by "sub" */
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));
	oidc_session_t *s2 = NULL;
	oidc_session_load(r, &s2);
	ck_assert_int_eq(oidc_response_save_in_session(r, cfg, s2, provider, &response), TRUE);
	ck_assert_ptr_nonnull(s2->sub);
	ck_assert_msg(_oidc_strstr(s2->sub, "alice@") != NULL, "sub index is derived from the sub claim");
	/* and the secondary index resolves to the session uuid in a cache section of its own */
	char *by_sub = NULL;
	oidc_cache_get_sub(r, oidc_response_make_sid_iss_unique(r, "alice", iss), &by_sub);
	ck_assert_str_eq(by_sub, s2->uuid);
	char *by_sid = NULL;
	oidc_cache_get_sid(r, oidc_response_make_sid_iss_unique(r, "alice", iss), &by_sid);
	ck_assert_ptr_null(by_sid);
	oidc_session_free(r, s2);
	oidc_jose_jwt_destroy(jwt);

	/* an id_token without "sid": indexed by "sub" only, never in the sid section, with or without
	 * back-channel logout */
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 0));
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "carol");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;
	oidc_session_t *s3 = NULL;
	oidc_session_load(r, &s3);
	response.remote_user = "carol";
	response.id_token_jwt = jwt;
	ck_assert_int_eq(oidc_response_save_in_session(r, cfg, s3, provider, &response), TRUE);
	ck_assert_ptr_null(s3->sid);
	ck_assert_str_eq(s3->sub, oidc_response_make_sid_iss_unique(r, "carol", iss));
	by_sub = NULL;
	oidc_cache_get_sub(r, s3->sub, &by_sub);
	ck_assert_str_eq(by_sub, s3->uuid);
	by_sid = NULL;
	oidc_cache_get_sid(r, s3->sub, &by_sid);
	ck_assert_ptr_null(by_sid);
	oidc_session_free(r, s3);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_state_mismatch) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no state parameter at all => state-mismatch handler, with no default SSO URL => BAD_REQUEST */
	r->args = "";
	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_state_mismatch_with_sso_url) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* OIDCDefaultURL acts as a fallback for state-mismatch failures => 302 redirect */
	cmd_parms *cmd = oidc_test_cmd_get("OIDCDefaultURL");
	ck_assert_ptr_null(oidc_cmd_default_sso_url_set(cmd, NULL, "https://www.example.com/fallback"));

	r->args = "";
	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://www.example.com/fallback") != NULL, "redirect to OIDCDefaultURL");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_post_non_post_method) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* M_GET is the test fixture default => oidc_http_read_post_params returns FALSE
	 * => oidc_response_authorization_post rejects the malformed request */
	r->method_number = M_GET;
	int rc = oidc_response_authorization_post(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* a form_post authorization response that repeats a security-critical parameter is rejected */
START_TEST(test_handle_response_authorization_post_duplicate_param) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, "state=a&code=x&state=b");
	r->remaining = (apr_size_t)_oidc_strlen(r->args);
	ck_assert_int_eq(oidc_response_authorization_post(r, cfg, session), HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* a query-mode authorization response that repeats a security-critical parameter is rejected */
START_TEST(test_handle_response_authorization_redirect_duplicate_param) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	r->args = apr_pstrdup(r->pool, "code=a&code=b");
	ck_assert_int_eq(oidc_response_authorization_redirect(r, cfg, session), HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_post_only_response_mode_fragment) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* POST body with only response_mode=fragment is treated as "no real data" =>
	 * the handler returns HTTP_INTERNAL_SERVER_ERROR via the "Invalid Request" path */
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	const char *form = "response_mode=fragment";
	r->args = apr_pstrdup(r->pool, form);
	r->remaining = (apr_size_t)_oidc_strlen(form);

	int rc = oidc_response_authorization_post(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);

	oidc_session_free(r, session);
}
END_TEST

/* build a state cookie that oidc_response_proto_state_restore will accept, returning
 * the matching state fingerprint that the test must pass via the state query param */
static char *e2e_build_state_cookie(request_rec *r, oidc_cfg_t *cfg, const char *response_type) {
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "rndnonce");
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, response_type);
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, cfg, "rndnonce");
	char *cookie = oidc_proto_state_to_cookie(r, cfg, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "foo=bar; %s=%s; baz=zot", cookie_name, cookie));
	oidc_proto_state_destroy(ps);
	return fingerprint;
}

START_TEST(test_handle_response_authorization_redirect_error_param) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	char *state = e2e_build_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_CODE);
	/* state restoration succeeds; an "error" param is present so the handler maps to authorization_error */
	r->args = apr_psprintf(r->pool, "state=%s&error=invalid_request&error_description=Bad+request",
			       oidc_http_url_encode(r, state));
	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_code_flow_happy_path) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "code-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	/* the token endpoint is on our loopback server */
	oidc_test_http_response_t resp = {0};
	resp.status_code = 200;
	resp.content_type = "application/json";
	/* build the id_token the token endpoint will return; signed HS256 with the same secret */
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-code", secret);
	resp.body = apr_psprintf(r->pool,
				 "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
				 "\"refresh_token\":\"RT-1\",\"id_token\":\"%s\"}",
				 id_token);
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* proto_state mirrors what oidc_request_auth would have stored: response_type=code,
	 * response_mode=query (matching the default for the redirect handler) and a pkce_state
	 * so the s256 verifier (the default PKCE method) can derive a verifier */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "nonce-code");
	oidc_proto_state_set_state(ps, "s-code");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_CODE);
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	oidc_proto_state_set_pkce_state(ps, "pkce-state-1234567890abcdef1234567890abcdef1234567890ab");
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, cfg, "nonce-code");
	char *cookie = oidc_proto_state_to_cookie(r, cfg, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "foo=bar; %s=%s; baz=zot", cookie_name, cookie));
	oidc_proto_state_destroy(ps);

	r->args = apr_psprintf(r->pool, "state=%s&code=the-auth-code", oidc_http_url_encode(r, fingerprint));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_str_eq(loc, "https://www.example.com/protected/index.html");
	/* the token endpoint exchange + id_token validation should have populated the session */
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-1");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "RT-1");

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "code=the-auth-code") != NULL,
		      "token endpoint must be hit with the authorization code");

	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_idtoken_happy_path) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* configure the provider with a client_secret so the HS256 id_token verification succeeds */
	const char *secret = "shared-secret-for-hs256-verification";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* build a proto_state with response_type=id_token and response_mode=query so the response
	 * mode reported by the redirect handler ("query") lines up with what's in the cookie */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "nonce-1");
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN);
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, cfg, "nonce-1");
	char *cookie = oidc_proto_state_to_cookie(r, cfg, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "foo=bar; %s=%s; baz=zot", cookie_name, cookie));
	oidc_proto_state_destroy(ps);

	char *id_token = e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, fingerprint),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_str_eq(loc, "https://www.example.com/protected/index.html");
	ck_assert_ptr_nonnull(r->user);
	/* default OIDCRemoteUserClaim is "sub@" which post-fixes the username with the issuer */
	ck_assert_str_eq(r->user, "alice@idp.example.com");
	/* the session must now reflect the new authentication */
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");
	ck_assert_str_eq(oidc_session_get_issuer(r, session), "https://idp.example.com");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_redirect_unknown_response_type) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* state validates, but the response_type stored in the cookie is unsupported
	 * => oidc_response_flows fails => authorization_error => HTTP_BAD_REQUEST */
	char *state = e2e_build_state_cookie(r, cfg, "totally_bogus_flow");
	r->args = apr_psprintf(r->pool, "state=%s", oidc_http_url_encode(r, state));
	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* SHA-256 half hash, base64url-encoded, as used by the c_hash/at_hash claims */
static const char *e2e_half_hash_b64url(request_rec *r, const char *value) {
	oidc_jose_error_t err;
	char *calc = NULL;
	unsigned int calc_len = 0;
	char *out = NULL;
	ck_assert_int_eq(oidc_jose_hash_string(r->pool, "HS256", value, &calc, &calc_len, &err), TRUE);
	ck_assert_int_gt(
	    oidc_util_base64url_encode(r, &out, calc, oidc_jose_hash_length("HS256") / 2, OIDC_BASE64URL_PADDING_STRIP),
	    0);
	return out;
}

/* build an HS256-signed id_token for the hybrid flows: standard claims plus
 * nonce and optional c_hash/at_hash values */
static char *e2e_sign_hybrid_idtoken_handle(request_rec *r, const char *secret, const char *nonce, const char *code,
					    const char *access_token) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("https://idp.example.com"));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string("client_id"));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "nonce", oidc_json_string(nonce));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + 600));
	if (code != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "c_hash",
					 oidc_json_string(e2e_half_hash_b64url(r, code)));
	if (access_token != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "at_hash",
					 oidc_json_string(e2e_half_hash_b64url(r, access_token)));
	jwt->payload.iss = apr_pstrdup(r->pool, "https://idp.example.com");
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.iat = now;
	jwt->payload.exp = now + 600;

	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* hybrid flow "code id_token token": front-channel tokens validated via c_hash/at_hash,
 * arriving fragment-style through the POST entrypoint */
START_TEST(test_handle_response_hybrid_code_idtoken_token) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "hybrid-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));
	/* session management on: the per-path params/scope from the proto state are persisted */
	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check");

	/* the code is still exchanged at the token endpoint */
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, cfg, OIDC_PROTO_RESPONSE_TYPE_CODE_IDTOKEN_TOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-hyb1", NULL, NULL, NULL);
	char *id_token = e2e_sign_hybrid_idtoken_handle(r, secret, "nonce-hyb1", "the-code", "AT-hyb1");
	char *body = apr_psprintf(
	    r->pool, "response_mode=fragment&state=%s&code=the-code&id_token=%s&access_token=AT-hyb1&token_type=Bearer",
	    oidc_http_url_encode(r, state), oidc_http_url_encode(r, id_token));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* hybrid flow "code id_token": the access token comes from the token endpoint */
START_TEST(test_handle_response_hybrid_code_idtoken) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "hybrid-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-hyb2\",\"token_type\":\"Bearer\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, cfg, OIDC_PROTO_RESPONSE_TYPE_CODE_IDTOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-hyb2", NULL, NULL, NULL);
	char *id_token = e2e_sign_hybrid_idtoken_handle(r, secret, "nonce-hyb2", "the-code", NULL);
	char *body = apr_psprintf(r->pool, "response_mode=fragment&state=%s&code=the-code&id_token=%s",
				  oidc_http_url_encode(r, state), oidc_http_url_encode(r, id_token));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-hyb2");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* hybrid flow "code token" carries no id_token in the front channel: when the token
 * endpoint does not return one either, the handler must refuse to authenticate */
START_TEST(test_handle_response_hybrid_code_token_no_idtoken) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "hybrid-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, cfg, OIDC_PROTO_RESPONSE_TYPE_CODE_TOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-hyb3", NULL, NULL, NULL);
	char *body = apr_psprintf(r->pool,
				  "response_mode=fragment&state=%s&code=the-code&access_token=AT-hyb3"
				  "&token_type=Bearer",
				  oidc_http_url_encode(r, state));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, cfg, session);
	ck_assert_int_ne(rc, HTTP_MOVED_TEMPORARILY);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* implicit flow "id_token token": no code, no token endpoint call; the access token
 * is presented at the userinfo endpoint and the claims land in the session */
START_TEST(test_handle_response_implicit_idtoken_token) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "implicit-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	oidc_test_http_response_t ui_resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"sub\":\"alice\",\"tier\":\"gold\"}"};
	oidc_test_http_server_t *ui_srv = oidc_test_http_server_start(r->pool, &ui_resp);
	ck_assert_ptr_nonnull(ui_srv);
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(ui_srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, cfg, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN_TOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-imp1", NULL, NULL, NULL);
	char *id_token = e2e_sign_hybrid_idtoken_handle(r, secret, "nonce-imp1", NULL, "AT-imp1");
	char *body =
	    apr_psprintf(r->pool, "response_mode=fragment&state=%s&id_token=%s&access_token=AT-imp1&token_type=Bearer",
			 oidc_http_url_encode(r, state), oidc_http_url_encode(r, id_token));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");
	/* the userinfo claims were resolved and stored */
	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(stored, "tier")), "gold");

	(void)oidc_test_http_server_wait(ui_srv);
	oidc_test_http_server_stop(ui_srv);
	oidc_session_free(r, session);
}
END_TEST

/* an expired state (OIDCStateTimeout elapsed) yields the timeout error page */
START_TEST(test_handle_response_state_expired) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	cfg->state_timeout = 0;
	char *state = e2e_build_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_CODE);
	r->args = apr_psprintf(r->pool, "state=%s&code=the-code", oidc_http_url_encode(r, state));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* an expired state with a default SSO URL configured but overridden via the env var
 * still renders the error page and then redirects to the default SSO URL */
START_TEST(test_handle_response_state_expired_no_default_url_env) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	cfg->state_timeout = 0;
	cfg->default_sso_url = apr_pstrdup(r->pool, "/sso");
	apr_table_set(r->subprocess_env, "OIDC_NO_DEFAULT_URL_ON_STATE_TIMEOUT", "1");
	char *state = e2e_build_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_CODE);
	r->args = apr_psprintf(r->pool, "state=%s&code=the-code", oidc_http_url_encode(r, state));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	apr_table_unset(r->subprocess_env, "OIDC_NO_DEFAULT_URL_ON_STATE_TIMEOUT");
	/* the state-mismatch handler still sends the user to the default SSO URL */
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);

	oidc_session_free(r, session);
}
END_TEST

/* a state cookie whose recomputed fingerprint does not match the state parameter */
START_TEST(test_handle_response_state_fingerprint_mismatch) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* serialize a legitimate proto state but store it under a forged state value */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "fp-nonce");
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_CODE);
	oidc_proto_state_set_timestamp_now(ps);
	char *cookie = oidc_proto_state_to_cookie(r, cfg, ps);
	oidc_proto_state_destroy(ps);
	const char *forged_state = "forged-state-value-1234567890abcdef1234567";
	apr_table_set(r->headers_in, "Cookie",
		      apr_psprintf(r->pool, "%s=%s", oidc_state_cookie_name(r, forged_state), cookie));
	r->args = apr_psprintf(r->pool, "state=%s&code=the-code", oidc_http_url_encode(r, forged_state));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* hybrid "code id_token": the id_token parses but the code exchange fails, so the
 * already-allocated JWT is destroyed on the failure path */
START_TEST(test_handle_response_hybrid_token_endpoint_error) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "hybrid-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	/* the token endpoint refuses the code exchange */
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider,
						 apr_psprintf(r->pool, "http://127.0.0.1:%d/token", free_port));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	char *state = e2e_implicit_state_cookie_mode(r, cfg, OIDC_PROTO_RESPONSE_TYPE_CODE_IDTOKEN,
						     OIDC_PROTO_RESPONSE_MODE_FRAGMENT, "nonce-hyb4", NULL, NULL, NULL);
	char *id_token = e2e_sign_hybrid_idtoken_handle(r, secret, "nonce-hyb4", "the-code", NULL);
	char *body = apr_psprintf(r->pool, "response_mode=fragment&state=%s&code=the-code&id_token=%s",
				  oidc_http_url_encode(r, state), oidc_http_url_encode(r, id_token));
	e2e_post_body(r, body);

	int rc = oidc_response_authorization_post(r, cfg, session);
	ck_assert_int_ne(rc, HTTP_MOVED_TEMPORARILY);

	oidc_session_free(r, session);
}
END_TEST

/* a plain code flow against a token endpoint that returns no id_token must not authenticate */
START_TEST(test_handle_response_code_flow_no_idtoken) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "code-flow-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	char *state = e2e_build_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_CODE);
	r->args = apr_psprintf(r->pool, "state=%s&code=the-auth-code", oidc_http_url_encode(r, state));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

/* OIDCRemoteUserClaim names a claim that is not in the id_token */
START_TEST(test_handle_response_remote_user_claim_missing) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "remote-user-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	cfg->remote_user_claim.claim_name = "no_such_claim";

	char *state =
	    e2e_implicit_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-ru1", NULL, NULL, NULL);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-ru1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* a prompt=none re-authentication that comes back as a different user is refused */
START_TEST(test_handle_response_prompt_none_user_changed) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "bob@idp.example.com");

	const char *secret = "prompt-none-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *state = e2e_implicit_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-pn1",
						OIDC_PROTO_PROMPT_NONE, NULL, NULL);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-pn1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_ne(rc, HTTP_MOVED_TEMPORARILY);

	oidc_session_free(r, session);
}
END_TEST

/* prompt=none with no prior session user must establish the new identity, not reject as changed */
START_TEST(test_handle_response_prompt_none_no_prior_user) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = NULL;

	const char *secret = "prompt-none-no-prior-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *state = e2e_implicit_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-pn0",
						OIDC_PROTO_PROMPT_NONE, NULL, NULL);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-pn0", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@idp.example.com");

	oidc_session_free(r, session);
}
END_TEST

/* an issuer without an https:// prefix is appended verbatim to the remote user */
START_TEST(test_handle_response_non_https_issuer_postfix) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "plain-issuer-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	oidc_cfg_provider_issuer_set(r->pool, provider, "op.example.org");

	char *state = e2e_implicit_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-iss1", NULL, NULL,
						"op.example.org");
	char *id_token = e2e_sign_idtoken_hs256(r, "op.example.org", "client_id", "alice", "nonce-iss1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_str_eq(session->remote_user, "alice@op.example.org");

	oidc_session_free(r, session);
}
END_TEST

/*
 * OIDCPreservePostTemplates as a server has it: a preserve and a restore template in a configuration, that of the
 * fixture or that of a virtual host under it. Each file has a mark that tells whose it is
 */
static void test_post_templates_set(oidc_cfg_t *c, const char *mark, const char *preserve_fmt, const char *restore_fmt,
				    const char **preserve, const char **restore) {
	const char *dir = oidc_test_mkdtemp(r->pool, "oidc-test-post-templates");
	ck_assert_ptr_nonnull(dir);
	*preserve = apr_psprintf(r->pool, "%s/preserve.html", dir);
	*restore = apr_psprintf(r->pool, "%s/restore.html", dir);
	ck_assert_int_eq(
	    oidc_util_file_write(r, *preserve, apr_psprintf(r->pool, "<!-- preserve of %s -->%s", mark, preserve_fmt)),
	    TRUE);
	ck_assert_int_eq(
	    oidc_util_file_write(r, *restore, apr_psprintf(r->pool, "<!-- restore of %s -->%s", mark, restore_fmt)),
	    TRUE);
	/* the directive sets it in the configuration that the server has at that moment */
	void *current = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	ap_set_module_config(r->server->module_config, &auth_openidc_module, c);
	ck_assert_ptr_null(oidc_cmd_post_preserve_templates_set(oidc_test_cmd_get(OIDCPreservePostTemplates), NULL,
								*preserve, *restore));
	ap_set_module_config(r->server->module_config, &auth_openidc_module, current);
}

/*
 * the configuration of a virtual host under the fixture's: a configuration of its own with the templates marked
 * "mark" (none when NULL), merged with the fixture's as a server does. It uses the cache of the fixture; a server
 * gives each host its own when it starts
 */
static oidc_cfg_t *test_post_templates_host(const char *mark) {
	const char *preserve = NULL;
	const char *restore = NULL;
	oidc_cfg_t *add = oidc_cfg_server_create(r->server->process->pconf, r->server);
	if (mark != NULL)
		test_post_templates_set(add, mark, "%s %s", "%s", &preserve, &restore);
	oidc_cfg_t *host = oidc_cfg_server_merge(r->server->process->pconf, cfg, add);
	host->cache.cfg = cfg->cache.cfg;
	return host;
}

/* the page that a host makes of a form POST that has to be kept, with its template; "" when it has none */
static const char *test_post_preserve_page(oidc_cfg_t *host) {
	char *js = NULL;
	char *jm = NULL;
	ap_set_module_config(r->server->module_config, &auth_openidc_module, host);
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA, NULL);
	e2e_post_body(r, "field1=value1&field2=value2");
	ck_assert_int_eq(oidc_response_post_preserve_javascript(r, "https://www.example.com/return", &js, &jm), TRUE);
	ap_set_module_config(r->server->module_config, &auth_openidc_module, cfg);
	const char *page = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA);
	return page ? page : "";
}

#define TEST_POST_TEMPLATES_SECRET "post-restore-shared-secret-long-enough"

/* what a host answers to the authorization response of a login that started with a form POST, and the page */
static int test_post_restore_page(oidc_cfg_t *host, const char *nonce, const char **page) {
	oidc_session_t *session = NULL;
	ap_set_module_config(r->server->module_config, &auth_openidc_module, host);
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA, NULL);
	oidc_session_load(r, &session);
	r->method_number = M_GET;
	char *state = e2e_implicit_state_cookie(r, host, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, nonce, NULL,
						OIDC_METHOD_FORM_POST, NULL);
	char *id_token = e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", nonce,
						TEST_POST_TEMPLATES_SECRET);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));
	int rc = oidc_response_authorization_redirect(r, host, session);
	oidc_session_free(r, session);
	ap_set_module_config(r->server->module_config, &auth_openidc_module, cfg);
	*page = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA);
	if (*page == NULL)
		*page = "";
	return rc;
}

#define ck_assert_page(page, expected)                                                                                 \
	ck_assert_msg(_oidc_strstr(page, expected) != NULL, "expected \"%s\" in the page: \"%s\"", expected, page)

/*
 * virtual hosts with templates of their own, served by one process: each gets the pages of its own configuration,
 * and a host that names none those of the server it is in. They were kept in one place for the whole process,
 * filled by the first request that needed one, so that every host had the pages of that request's host.
 */
START_TEST(test_handle_response_post_templates_per_virtual_host) {
	const char *preserve = NULL;
	const char *restore = NULL;
	const char *page = NULL;
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(oidc_test_cmd_get(OIDCPreservePost), dir_cfg, "On"));
	oidc_cfg_provider_client_secret_set(r->pool, provider, TEST_POST_TEMPLATES_SECRET);

	test_post_templates_set(cfg, "the main server", "%s %s", "%s", &preserve, &restore);
	oidc_cfg_t *one = test_post_templates_host("host one");
	oidc_cfg_t *two = test_post_templates_host("host two");
	oidc_cfg_t *none = test_post_templates_host(NULL);

	ck_assert_page(test_post_preserve_page(one), "<!-- preserve of host one -->");
	ck_assert_page(test_post_preserve_page(two), "<!-- preserve of host two -->");
	ck_assert_page(test_post_preserve_page(none), "<!-- preserve of the main server -->");
	ck_assert_page(test_post_preserve_page(cfg), "<!-- preserve of the main server -->");
	ck_assert_page(test_post_preserve_page(one), "<!-- preserve of host one -->");

	/* the other way around for the restore pages: the first request is not one for the first host */
	ck_assert_int_eq(test_post_restore_page(two, "nonce-vh1", &page), OK);
	ck_assert_page(page, "<!-- restore of host two -->https:\\/\\/www.example.com\\/protected\\/index.html");
	ck_assert_int_eq(test_post_restore_page(one, "nonce-vh2", &page), OK);
	ck_assert_page(page, "<!-- restore of host one -->");
	ck_assert_int_eq(test_post_restore_page(none, "nonce-vh3", &page), OK);
	ck_assert_page(page, "<!-- restore of the main server -->");
	ck_assert_int_eq(test_post_restore_page(cfg, "nonce-vh4", &page), OK);
	ck_assert_page(page, "<!-- restore of the main server -->");
}
END_TEST

/*
 * the templates are read when the configuration is, by the process that starts the server and before it has a
 * thread: a request does not read a file, so a template that the user of the children cannot read is used all
 * the same, and so is one that is gone by then. They were read by the first request that needed one, into the
 * pool of the process, which the threads of a child share without a lock.
 */
START_TEST(test_handle_response_post_templates_read_with_the_configuration) {
	const char *preserve = NULL;
	const char *restore = NULL;
	const char *page = NULL;
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(oidc_test_cmd_get(OIDCPreservePost), dir_cfg, "On"));
	oidc_cfg_provider_client_secret_set(r->pool, provider, TEST_POST_TEMPLATES_SECRET);

	test_post_templates_set(cfg, "the main server", "%s %s", "%s", &preserve, &restore);
	ck_assert_int_eq(apr_file_remove(preserve, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_file_remove(restore, r->pool), APR_SUCCESS);

	ck_assert_page(test_post_preserve_page(cfg), "<!-- preserve of the main server -->");
	ck_assert_int_eq(test_post_restore_page(cfg, "nonce-rc1", &page), OK);
	ck_assert_page(page, "<!-- restore of the main server -->");
}
END_TEST

/*
 * templates that are refused for what is in them, a format specifier that is not "%s" or not the number of them
 * that the page takes: restoring the form is an error, and not an empty page, and for keeping the form the page
 * of the module itself is used, so that it is kept.
 */
START_TEST(test_handle_response_post_templates_refused) {
	const char *preserve = NULL;
	const char *restore = NULL;
	const char *page = NULL;
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(oidc_test_cmd_get(OIDCPreservePost), dir_cfg, "On"));
	oidc_cfg_provider_client_secret_set(r->pool, provider, TEST_POST_TEMPLATES_SECRET);

	test_post_templates_set(cfg, "the main server", "%s only", "%s and %x", &preserve, &restore);

	ck_assert_int_eq(test_post_restore_page(cfg, "nonce-rf1", &page), HTTP_INTERNAL_SERVER_ERROR);
	ck_assert_str_eq(page, "");

	char *js = NULL;
	char *jm = NULL;
	e2e_post_body(r, "field1=value1&field2=value2");
	ck_assert_int_eq(oidc_response_post_preserve_javascript(r, "https://www.example.com/return", &js, &jm), TRUE);
	ck_assert_ptr_nonnull(js);
	ck_assert_msg(_oidc_strstr(js, "mod_auth_openidc_preserve_post_params") != NULL, "the script is: %s", js);
	ck_assert_ptr_nonnull(jm);
}
END_TEST

/* a preserved form POST is restored through the configured restore template */
START_TEST(test_handle_response_post_restore_template) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "post-restore-shared-secret-long-enough";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	const char *dir = oidc_test_srcdir();
	ck_assert_ptr_null(oidc_cmd_post_preserve_templates_set(
	    oidc_test_cmd_get(OIDCPreservePostTemplates), NULL, apr_psprintf(r->pool, "%s/post_preserve.template", dir),
	    apr_psprintf(r->pool, "%s/post_restore.template", dir)));

	char *state = e2e_implicit_state_cookie(r, cfg, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN, "nonce-pr1", NULL,
						OIDC_METHOD_FORM_POST, NULL);
	char *id_token =
	    e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-pr1", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, state),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, OK);
	/* the page is the template's, with the URL that the form goes back to */
	const char *page = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA);
	ck_assert_ptr_nonnull(page);
	ck_assert_ptr_nonnull(_oidc_strstr(page, "<title>Restoring...</title>"));
	ck_assert_ptr_nonnull(
	    _oidc_strstr(page, "document.forms[0].action = \"https:\\/\\/www.example.com\\/protected\\/index.html\";"));

	oidc_session_free(r, session);
}
END_TEST

/* POST preservation: a failed POST read and the preserve-template success leg */
START_TEST(test_handle_response_post_preserve_javascript_legs) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPreservePost);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, dir_cfg, "On"));

	/* an oversized POST body (> 1MB) cannot be read */
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, "a=b");
	r->remaining = (apr_size_t)(1024 * 1024 + 1);
	char *js = NULL;
	char *jm = NULL;
	ck_assert_int_eq(oidc_response_post_preserve_javascript(r, NULL, &js, &jm), FALSE);

	/* a proper form POST rendered through the configured preserve template */
	const char *dir = oidc_test_srcdir();
	ck_assert_ptr_null(oidc_cmd_post_preserve_templates_set(
	    oidc_test_cmd_get(OIDCPreservePostTemplates), NULL, apr_psprintf(r->pool, "%s/post_preserve.template", dir),
	    apr_psprintf(r->pool, "%s/post_restore.template", dir)));
	e2e_post_body(r, "field1=value1&field2=value2");
	ck_assert_int_eq(oidc_response_post_preserve_javascript(r, "https://www.example.com/return", &js, &jm), TRUE);
	/* the page is the template's, and not the script of the module itself */
	ck_assert_ptr_null(js);
	const char *page = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA);
	ck_assert_ptr_nonnull(page);
	ck_assert_ptr_nonnull(_oidc_strstr(page, "<title>Preserving...</title>"));
	ck_assert_ptr_nonnull(_oidc_strstr(page, "{ 'field1': 'value1','field2': 'value2' }"));
}
END_TEST

START_TEST(test_handle_response_authorization_error_prompt_none) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* build a state whose proto_state carries prompt=none */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "rndnonce");
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_CODE);
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	oidc_proto_state_set_prompt(ps, OIDC_PROTO_PROMPT_NONE);
	oidc_proto_state_set_timestamp_now(ps);
	char *fingerprint = oidc_state_browser_fingerprint(r, cfg, "rndnonce");
	char *cookie = oidc_proto_state_to_cookie(r, cfg, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", cookie_name, cookie));
	oidc_proto_state_destroy(ps);

	/* an error response under prompt=none must redirect the parent window to logout rather than
	 * render an error page */
	r->args = apr_psprintf(r->pool, "state=%s&error=login_required&error_description=x",
			       oidc_http_url_encode(r, fingerprint));
	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, OK);
	const char *head = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTML_HEAD);
	ck_assert_ptr_nonnull(head);
	ck_assert_msg(_oidc_strstr(head, "session=logout") != NULL,
		      "prompt=none error must redirect the parent window to logout");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_browser_back) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an established session whose stored request-state equals the state in the URL is a browser-back
	 * event: redirect to the original URL without re-processing the authorization response */
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_request_state(r, session, "bb-state");
	oidc_session_set_original_url(r, session, "https://www.example.com/protected/page");

	r->args = "state=bb-state&code=whatever";
	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_str_eq(loc, "https://www.example.com/protected/page");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_post_preserve_javascript) {
	/* enable POST preservation for this location and present a form POST with parameters */
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPreservePost);
	ck_assert_ptr_null(oidc_cmd_dir_preserve_post_set(cmd, dir_cfg, "On"));
	e2e_post_body(r, "name=alice&grp=admins");

	char *js = NULL;
	char *jm = NULL;
	apr_byte_t rv = oidc_response_post_preserve_javascript(r, "https://www.example.com/protected/", &js, &jm);
	ck_assert_int_eq(rv, TRUE);
	ck_assert_ptr_nonnull(js);
	ck_assert_ptr_nonnull(jm);
	ck_assert_str_eq(jm, "preserveOnLoad()");
	ck_assert_msg(_oidc_strstr(js, "mod_auth_openidc_preserve_post_params") != NULL,
		      "generated javascript must reference the preserve-post session storage");
	ck_assert_msg(_oidc_strstr(js, "name") != NULL, "the POSTed parameters must be embedded in the javascript");
	/* the parameters are joined into one object literal, in POST order, comma-separated without spaces */
	ck_assert_msg(_oidc_strstr(js, "JSON.stringify({ 'name': 'alice','grp': 'admins' })") != NULL,
		      "unexpected preserved-POST object literal in: %s", js);
}
END_TEST

START_TEST(test_handle_response_save_in_session_session_mgmt) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* session management on (check_session_iframe set) + a session_state provided + an explicit cookie domain */
	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check_session");
	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(oidc_test_cmd_get(OIDCCookieDomain), NULL, "www.example.com"));

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;

	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "id-token",
	    .id_token_jwt = jwt,
	    .session_state = "the-session-state",
	    .state = "state-3",
	    .original_url = "https://www.example.com/protected/",
	};
	apr_byte_t rc = oidc_response_save_in_session(r, cfg, session, provider, &response);
	ck_assert_int_eq(rc, TRUE);
	ck_assert_str_eq(oidc_session_get_session_state(r, session), "the-session-state");
	ck_assert_str_eq(oidc_session_get_cookie_domain(r, session), "www.example.com");

	oidc_jose_jwt_destroy(jwt);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_save_in_session_no_session_state) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* check_session_iframe set but no session_state in the response => the "no session_state provided"
	 * branch; session_max_duration==0 => the hard expiry is derived from the id_token exp claim */
	oidc_cfg_provider_check_session_iframe_set(r->pool, provider, "https://idp.example.com/check_session");
	oidc_cfg_provider_session_max_duration_set(r->pool, provider, 0);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;

	oidc_auth_response_t response = {
	    .remote_user = "alice",
	    .id_token = "id-token",
	    .id_token_jwt = jwt,
	    .state = "state-4",
	    .original_url = "https://www.example.com/protected/",
	};
	apr_byte_t rc = oidc_response_save_in_session(r, cfg, session, provider, &response);
	ck_assert_int_eq(rc, TRUE);
	ck_assert(oidc_session_get_session_expires(r, session) == apr_time_from_sec(jwt->payload.exp));
	ck_assert_ptr_null(oidc_session_get_session_state(r, session));
	ck_assert_str_eq(session->remote_user, "alice");

	oidc_jose_jwt_destroy(jwt);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_state_restore_no_cookie) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a (non-empty) state with no matching state cookie => proto-state restore fails in
	 * oidc_response_proto_state_restore; with a pre-existing error in the environment and no default
	 * SSO URL the mismatch handler short-circuits to 400 */
	apr_table_set(r->subprocess_env, OIDC_ERROR_ENVVAR, "earlier error");
	r->args = "state=no-such-cookie";
	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_finish_form_post_restore) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "shared-secret-for-hs256-verification";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* same as the id_token happy path but with original_method=form_post: instead of a 302 the handler
	 * must return an HTML page that restores and re-POSTs the preserved form data */
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "nonce-fp");
	oidc_proto_state_set_state(ps, "s-fp");
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/form-target");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_FORM_POST);
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_IDTOKEN);
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, cfg, "nonce-fp");
	char *cookie = oidc_proto_state_to_cookie(r, cfg, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", cookie_name, cookie));
	oidc_proto_state_destroy(ps);

	char *id_token = e2e_sign_idtoken_hs256(r, "https://idp.example.com", "client_id", "alice", "nonce-fp", secret);
	r->args = apr_psprintf(r->pool, "state=%s&id_token=%s", oidc_http_url_encode(r, fingerprint),
			       oidc_http_url_encode(r, id_token));

	int rc = oidc_response_authorization_redirect(r, cfg, session);
	ck_assert_int_eq(rc, OK);
	const char *head = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTML_HEAD);
	ck_assert_ptr_nonnull(head);
	ck_assert_msg(_oidc_strstr(head, "mod_auth_openidc_preserve_post_params") != NULL,
		      "form_post finish must emit the POST-restore javascript");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_response_authorization_post_state_mismatch) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a real form POST with parameters reaches oidc_response_process through the POST entrypoint; the
	 * state has no matching cookie so it ends in a state-mismatch 400 */
	e2e_post_body(r, "state=no-cookie&code=abc");
	int rc = oidc_response_authorization_post(r, cfg, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

void oidc_test_handle_response(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "response", 0);
	tcase_add_test(tc, test_handle_response_make_sid_iss_unique);
	tcase_add_test(tc, test_handle_response_post_preserve_disabled_by_default);
	tcase_add_test(tc, test_handle_response_save_in_session_minimal);
	tcase_add_test(tc, test_handle_response_save_in_session_with_userinfo);
	tcase_add_test(tc, test_handle_response_save_in_session_sub_index);
	tcase_add_test(tc, test_handle_response_authorization_redirect_state_mismatch);
	tcase_add_test(tc, test_handle_response_authorization_redirect_state_mismatch_with_sso_url);
	tcase_add_test(tc, test_handle_response_authorization_post_non_post_method);
	tcase_add_test(tc, test_handle_response_authorization_post_duplicate_param);
	tcase_add_test(tc, test_handle_response_authorization_redirect_duplicate_param);
	tcase_add_test(tc, test_handle_response_authorization_post_only_response_mode_fragment);
	tcase_add_test(tc, test_handle_response_authorization_redirect_error_param);
	tcase_add_test(tc, test_handle_response_authorization_redirect_unknown_response_type);
	tcase_add_test(tc, test_handle_response_authorization_redirect_idtoken_happy_path);
	tcase_add_test(tc, test_handle_response_hybrid_code_idtoken_token);
	tcase_add_test(tc, test_handle_response_hybrid_code_idtoken);
	tcase_add_test(tc, test_handle_response_hybrid_code_token_no_idtoken);
	tcase_add_test(tc, test_handle_response_implicit_idtoken_token);
	tcase_add_test(tc, test_handle_response_state_expired);
	tcase_add_test(tc, test_handle_response_state_expired_no_default_url_env);
	tcase_add_test(tc, test_handle_response_state_fingerprint_mismatch);
	tcase_add_test(tc, test_handle_response_hybrid_token_endpoint_error);
	tcase_add_test(tc, test_handle_response_code_flow_no_idtoken);
	tcase_add_test(tc, test_handle_response_remote_user_claim_missing);
	tcase_add_test(tc, test_handle_response_prompt_none_user_changed);
	tcase_add_test(tc, test_handle_response_prompt_none_no_prior_user);
	tcase_add_test(tc, test_handle_response_non_https_issuer_postfix);
	tcase_add_test(tc, test_handle_response_post_templates_per_virtual_host);
	tcase_add_test(tc, test_handle_response_post_templates_read_with_the_configuration);
	tcase_add_test(tc, test_handle_response_post_templates_refused);
	tcase_add_test(tc, test_handle_response_post_restore_template);
	tcase_add_test(tc, test_handle_response_post_preserve_javascript_legs);
	tcase_add_test(tc, test_handle_response_authorization_redirect_code_flow_happy_path);
	tcase_add_test(tc, test_handle_response_authorization_error_prompt_none);
	tcase_add_test(tc, test_handle_response_browser_back);
	tcase_add_test(tc, test_handle_response_post_preserve_javascript);
	tcase_add_test(tc, test_handle_response_save_in_session_session_mgmt);
	tcase_add_test(tc, test_handle_response_save_in_session_no_session_state);
	tcase_add_test(tc, test_handle_response_state_restore_no_cookie);
	tcase_add_test(tc, test_handle_response_finish_form_post_restore);
	tcase_add_test(tc, test_handle_response_authorization_post_state_mismatch);
}
