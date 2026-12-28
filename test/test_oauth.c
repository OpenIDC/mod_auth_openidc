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

#include "cache/cache.h"
#include "cfg/dir.h"
#include "cfg/oauth.h"
#include "check_util.h"
#include "handle/handle.h"
#include "handle/oauth.h"
#include "http_server.h"
#include "metrics/metrics.h"
#include "util.h"
#include "util/key.h"
#include "util/request_state.h"

/* handle/oauth.c exports this as non-static but has no header declaration; the
 * metadata-retrieve tests below drive the helper directly to cover the
 * HTTP + JSON-decode branches */
extern apr_byte_t oidc_oauth_metadata_provider_retrieve(request_rec *r, const oidc_cfg_t *cfg, const char *url,
							oidc_json_t **j_metadata, char **response);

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
 * Tests for oidc_oauth_check_userid — drive the introspection path
 * against the loopback HTTP server and cover both the no-token and the
 * inactive-token failure modes.
 */

START_TEST(test_oauth_check_userid_no_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	int rc = oidc_oauth_check_userid(r, cfg, NULL);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
	const char *hdr = apr_table_get(r->err_headers_out, "WWW-Authenticate");
	ck_assert_ptr_nonnull(hdr);
	ck_assert_msg(_oidc_strstr(hdr, "Bearer") != NULL, "WWW-Authenticate should advertise Bearer");
}
END_TEST

START_TEST(test_oauth_check_userid_options_no_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	r->method_number = M_OPTIONS;

	/* the request is let through unauthenticated, so a claim header the client
	 * supplied itself must not survive to the backend */
	apr_table_set(r->headers_in, "OIDC_CLAIM_sub", "admin");
	apr_table_set(r->headers_in, "X-Original", "kept");

	/* OPTIONS without a token is special-cased: returns OK with an empty user */
	int rc = oidc_oauth_check_userid(r, cfg, NULL);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");
	ck_assert_table_unset(r->headers_in, "OIDC_CLAIM_sub");
	ck_assert_table_str(r->headers_in, "X-Original", "kept");
}
END_TEST

/* helper: wire the introspection endpoint to point at the test server and disable TLS validation */
static void e2e_set_introspection_endpoint(oidc_cfg_t *cfg, const char *url) {
	cmd_parms *cmd_ep = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpoint);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_url_set(cmd_ep, NULL, url));
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));
	(void)cfg;
}

START_TEST(test_oauth_check_userid_introspection_active) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\","
						  "\"client_id\":\"rp-1\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));

	int rc = oidc_oauth_check_userid(r, cfg, "AT-VALID");
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "token=AT-VALID") != NULL, "token sent in form body");

	oidc_test_http_server_stop(srv);
}
END_TEST

/* introspect token with client_secret_jwt at a fresh test server; returns the client_assertion it received */
static const char *e2e_introspection_client_assertion(request_rec *r, oidc_cfg_t *cfg, const char *token,
						      const char **endpoint) {
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"active\":true,\"sub\":\"alice\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	*endpoint = oidc_test_http_server_url(srv, r->pool);
	e2e_set_introspection_endpoint(cfg, *endpoint);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, token), OK);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	const char *start = _oidc_strstr(cap->body, OIDC_PROTO_CLIENT_ASSERTION "=");
	ck_assert_msg(start != NULL, "no client_assertion in: %s", cap->body);
	start += _oidc_strlen(OIDC_PROTO_CLIENT_ASSERTION "=");
	const char *end = _oidc_strstr(start, "&");
	const char *assertion = end ? apr_pstrmemdup(r->pool, start, end - start) : apr_pstrdup(r->pool, start);

	oidc_test_http_server_stop(srv);
	return assertion;
}

/* RFC 10070: OIDCOAuthIntrospectionEndpointAuthAud addresses the client assertion to the AS issuer identifier */
START_TEST(test_oauth_check_userid_introspection_client_assertion_aud) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *endpoint = NULL;
	const char *assertion = NULL;
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	ck_assert_ptr_null(oidc_cmd_oauth_client_id_set(oidc_test_cmd_get(OIDCOAuthClientID), NULL, "rs-1"));
	ck_assert_ptr_null(oidc_cmd_oauth_client_secret_set(oidc_test_cmd_get(OIDCOAuthClientSecret), NULL,
							    "rs-secret-rs-secret-rs-secret-rs-secret"));
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_auth_set(
	    oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointAuth), NULL, OIDC_PROTO_CLIENT_SECRET_JWT));

	/* not configured: addressed to the introspection endpoint URL and not typed, as before */
	assertion = e2e_introspection_client_assertion(r, cfg, "AT-AUD-ENDPOINT", &endpoint);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 1, OIDC_CLAIM_AUD), endpoint);
	ck_assert_ptr_null(oidc_test_jwt_part_str_get(r->pool, assertion, 0, OIDC_CLAIM_TYP));

	/* configured: addressed to the issuer identifier and typed */
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_auth_aud_set(
	    oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointAuthAud), NULL, "https://as.example.com"));
	assertion = e2e_introspection_client_assertion(r, cfg, "AT-AUD-ISSUER", &endpoint);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 1, OIDC_CLAIM_AUD), "https://as.example.com");
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 0, OIDC_CLAIM_TYP),
			 OIDC_PROTO_CLIENT_ASSERTION_JWT_TYP);
}
END_TEST

START_TEST(test_oauth_check_userid_introspection_inactive) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"active\":false}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));

	int rc = oidc_oauth_check_userid(r, cfg, "AT-INACTIVE");
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
	const char *hdr = apr_table_get(r->err_headers_out, "WWW-Authenticate");
	ck_assert_ptr_nonnull(hdr);
	ck_assert_msg(_oidc_strstr(hdr, "invalid_token") != NULL, "must signal invalid_token");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* Without active, a real-valued NumericDate expiry can establish token validity. */
START_TEST(test_oauth_check_userid_introspection_mandatory_real_expiry) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	apr_time_t exp = apr_time_sec(apr_time_now()) + 300;
	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = apr_psprintf(r->pool, "{\"sub\":\"alice\",\"exp\":%" APR_TIME_T_FMT ".5}", exp)};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_ptr_null(oidc_cmd_oauth_token_expiry_claim_set(oidc_test_cmd_get(OIDCOAuthTokenExpiryClaim), NULL,
								 OIDC_CLAIM_EXP, "absolute", "mandatory"));

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-REAL-EXP"), OK);
	ck_assert_str_eq(r->user, "alice");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_oauth_check_userid_introspection_error_response) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* the AS returns a JSON error object — the introspection must fail */
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"error\":\"invalid_token\",\"error_description\":\"expired\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));

	int rc = oidc_oauth_check_userid(r, cfg, "AT-ERR");
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_oauth_check_userid_introspection_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* the AS response includes an "exp" claim so the result is eligible for caching */
	int exp_ts = (int)apr_time_sec(apr_time_now()) + 3600;
	const char *body =
	    apr_psprintf(r->pool, "{\"active\":true,\"sub\":\"alice\",\"exp\":%d,\"scope\":\"openid\"}", exp_ts);
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = body};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));

	/* prime the cache via a real introspection */
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-CACHE"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* clear r->user, then call again with the same token; the cache hit must satisfy us
	 * without going back to the (now-gone) introspection endpoint */
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-CACHE"), OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");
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

/*
 * Tests for the local-JWT access-token validation path (no introspection
 * endpoint configured), which is reached via oidc_oauth_validate_token.
 */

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

START_TEST(test_oauth_check_userid_redirect_uri_jwks) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* point the request path at the configured OIDCRedirectURI and ask for ?jwks=:
	 * oidc_oauth_check_userid_redirect_uri must stamp r->user="" and return OK
	 * so the content handler can serve the JWKS document. */
	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "jwks=1";
	r->user = NULL;

	int rc = oidc_oauth_check_userid(r, cfg, NULL);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");
}
END_TEST

START_TEST(test_oauth_check_userid_redirect_uri_remove_at_cache) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* same path but with ?remove_at_cache= — the dispatcher hands off to
	 * oidc_revoke_at_cache_remove which 404s on a cache miss. */
	r->parsed_uri.path = apr_pstrdup(r->pool, "/protected/");
	r->args = "remove_at_cache=AT-not-cached";

	int rc = oidc_oauth_check_userid(r, cfg, NULL);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);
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

/* build an HS256-signed JWT access token with the raw shared secret as key */
static char *e2e_sign_jwt_access_token_hs256(request_rec *r, const char *secret, int exp_offset_secs) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, FALSE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + exp_offset_secs));
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.iat = now;
	jwt->payload.exp = now + exp_offset_secs;
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* configure the shared verification secret and the client_secret the JWT
 * validation path derives its decryption key candidate from */
static const char *e2e_setup_jwt_validation(request_rec *r, oidc_cfg_t *cfg) {
	const char *secret = "0123456789abcdef0123456789abcdef";
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthVerifySharedKeys);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_shared_keys_set(cmd, NULL, secret));
	oidc_cfg_provider_client_secret_set(r->pool, oidc_cfg_provider_get(cfg), secret);
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	return secret;
}

/* local JWT access-token validation succeeds against OIDCOAuthVerifySharedKeys
 * and sets REMOTE_USER from the default "sub" claim */
START_TEST(test_oauth_check_userid_jwt_valid_hs256) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, 300);

	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* a locally validated JWT access token is cached keyed by the token: the first request
 * populates the cache and subsequent requests are served from it, skipping re-verification */
START_TEST(test_oauth_check_userid_jwt_validation_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *s_cache_entry = NULL;

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, 300);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");

	/* the first validation must have populated the access-token cache */
	oidc_cache_get_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), &s_cache_entry);
	ck_assert_ptr_nonnull(s_cache_entry);

	/* plant a synthetic cache entry for the same token; the next request must then be
	 * served from the cache (sub=bob) instead of re-verifying the JWT (sub=alice) */
	apr_time_t now = apr_time_sec(apr_time_now());
	const char *planted = apr_psprintf(
	    r->pool, "{\"r\":{\"sub\":\"bob\",\"exp\":%" APR_TIME_T_FMT "},\"t\":%" APR_TIME_T_FMT "}", now + 300, now);
	oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), planted,
				    apr_time_now() + apr_time_from_sec(300));
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "bob");

	/* remove the planted entry: a cache that outlives this test would serve it to a later test that signs the
	 * identical token (same claims and key, within the same second) */
	ck_assert_int_eq(oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), NULL, 0), TRUE);
}
END_TEST

/* an expired JWT access token must be rejected by the local validation path */
START_TEST(test_oauth_check_userid_jwt_expired) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, -3600);

	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

/* a JWT access token signed with a different key must fail signature validation */
START_TEST(test_oauth_check_userid_jwt_bad_signature) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	(void)e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, "fedcba9876543210fedcba9876543210", 300);

	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

/* build an HS256-signed JWT access token with an optional "aud" claim (a string or an array,
 * owned by the caller) and an optional "iss" claim; pass exp_offset_secs == 0 to omit "exp" */
static char *e2e_sign_jwt_access_token_claims(request_rec *r, const char *secret, int exp_offset_secs, oidc_json_t *aud,
					      const char *iss) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, FALSE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	if (exp_offset_secs != 0)
		oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + exp_offset_secs));
	if (aud != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "aud", aud);
	if (iss != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(iss));
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.iat = now;
	jwt->payload.exp = now + exp_offset_secs;
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* build an HS256-signed JWT access token whose "exp" is a JSON real rather than a JSON integer:
 * a NumericDate is a JSON number and may hold a non-integer value (RFC 7519 section 2) */
static char *e2e_sign_jwt_access_token_real_exp(request_rec *r, const char *secret, int exp_offset_secs) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	oidc_json_t *payload = NULL;
	apr_time_t now = apr_time_sec(apr_time_now());

	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, FALSE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");

	/* the JSON parser only yields a real for a literal that carries a fraction, so parse one in */
	ck_assert_int_eq(
	    oidc_json_decode_object(r, apr_psprintf(r->pool, "{\"exp\":%" APR_TIME_T_FMT ".5}", now + exp_offset_secs),
				    &payload),
	    TRUE);
	oidc_json_t *exp = oidc_json_object_get(payload, OIDC_CLAIM_EXP);
	ck_assert_int_eq(oidc_json_is_real(exp), TRUE);

	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set(jwt->payload.value.json, OIDC_CLAIM_EXP, exp);
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.iat = now;
	jwt->payload.exp = now + exp_offset_secs;
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);

	oidc_json_decref(payload);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

#define OIDC_TEST_OAUTH_AUD "https://my-api.example.org"
#define OIDC_TEST_OAUTH_ISS "https://issuer.example.org"

/* a validly signed JWT access token that the AS issued for a *different* resource server must
 * be rejected once this resource server's audience is configured (RFC 9068 section 4) */
START_TEST(test_oauth_check_userid_jwt_wrong_audience) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	char *access_token =
	    e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string("https://other-api.example.org"), NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);
}
END_TEST

/* the same token is accepted when its "aud" claim matches the configured audience */
START_TEST(test_oauth_check_userid_jwt_matching_audience) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	char *access_token =
	    e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string(OIDC_TEST_OAUTH_AUD), NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* "aud" may be an array of strings: this resource server must be among its values, and other
 * audiences may legitimately be present alongside it */
START_TEST(test_oauth_check_userid_jwt_audience_array) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	oidc_json_t *aud = oidc_json_array();
	oidc_json_array_append_new(aud, oidc_json_string("https://other-api.example.org"));
	oidc_json_array_append_new(aud, oidc_json_string(OIDC_TEST_OAUTH_AUD));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, aud, NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* with an audience configured, a token that carries no "aud" claim at all cannot satisfy it */
START_TEST(test_oauth_check_userid_jwt_no_audience_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, NULL, NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/* the audience is enforced on the cache-hit path as well: vhosts that verify with the same keys
 * share validation cache entries even when they bind to different audiences */
START_TEST(test_oauth_check_userid_jwt_audience_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	char *access_token =
	    e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string(OIDC_TEST_OAUTH_AUD), NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");

	/* plant claims for the same token as another vhost would have cached them: valid, but
	 * issued for a different resource server */
	apr_time_t now = apr_time_sec(apr_time_now());
	const char *planted =
	    apr_psprintf(r->pool,
			 "{\"r\":{\"sub\":\"bob\",\"aud\":\"https://other-api.example.org\",\"exp\":%" APR_TIME_T_FMT
			 "},\"t\":%" APR_TIME_T_FMT "}",
			 now + 300, now);
	oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), planted,
				    apr_time_now() + apr_time_from_sec(300));
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);

	/* remove the planted entry: a cache that outlives this test would serve it to a later test that signs the
	 * identical token (same claims and key, within the same second) */
	ck_assert_int_eq(oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), NULL, 0), TRUE);
}
END_TEST

/*
 * Cross-vhost cache binding: a second vhost inherits the test server's cache and crypto passphrase
 * by merging, but configures its own verifier; a validation result cached by one verifier must
 * never satisfy another.
 */

/* create the per-server config of a second vhost on which directives can be set with e2e_vhost_cmd */
static server_rec *e2e_vhost_create(request_rec *r) {
	server_rec *s = apr_pmemdup(r->pool, r->server, sizeof(server_rec));
	s->module_config = apr_pcalloc(r->pool, sizeof(void *) * (auth_openidc_module.module_index + 1));
	ap_set_module_config(s->module_config, &auth_openidc_module, oidc_cfg_server_create(r->pool, s));
	return s;
}

static cmd_parms *e2e_vhost_cmd(server_rec *s, const char *primitive) {
	cmd_parms *cmd = oidc_test_cmd_get(primitive);
	cmd->server = s;
	return cmd;
}

/* merge the vhost config onto the test server's, as Apache does for a <VirtualHost> */
static oidc_cfg_t *e2e_vhost_merge(request_rec *r, oidc_cfg_t *base, server_rec *s) {
	return oidc_cfg_server_merge(r->pool, base, ap_get_module_config(s->module_config, &auth_openidc_module));
}

static oidc_cfg_t *e2e_vhost_with_shared_key(request_rec *r, oidc_cfg_t *base, const char *secret) {
	server_rec *s = e2e_vhost_create(r);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_shared_keys_set(e2e_vhost_cmd(s, OIDCOAuthVerifySharedKeys), NULL, secret));
	return e2e_vhost_merge(r, base, s);
}

/* a JWT validated by one vhost must not be accepted from the cache by a vhost with another key */
START_TEST(test_oauth_check_userid_jwt_cached_other_verifier) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_hs256(r, secret, 300);
	oidc_cfg_t *other = e2e_vhost_with_shared_key(r, cfg, "fedcba9876543210fedcba9876543210");

	/* cold: the other vhost rejects the token on its signature */
	ck_assert_int_eq(oidc_oauth_check_userid(r, other, access_token), HTTP_UNAUTHORIZED);

	/* the vhost that holds the signing key validates it and populates the cache */
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");

	/* warm: the other vhost must still verify the signature itself */
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, other, access_token), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);

	/* a vhost configured with the same key does share the cached result */
	oidc_cfg_t *same = e2e_vhost_with_shared_key(r, cfg, secret);
	ck_assert_str_eq(oidc_oauth_cache_key(r, same, access_token), oidc_oauth_cache_key(r, cfg, access_token));
	ck_assert_ptr_nonnull(oidc_oauth_cache_key(r, other, access_token));
	ck_assert_str_ne(oidc_oauth_cache_key(r, other, access_token), oidc_oauth_cache_key(r, cfg, access_token));
	ck_assert_int_eq(oidc_oauth_check_userid(r, same, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* a merged vhost config verifying with the given "kid#file" public keys, in this order, plus an optional shared key */
static oidc_cfg_t *e2e_vhost_with_public_keys(request_rec *r, const char *const *keys, const char *secret) {
	server_rec *s = e2e_vhost_create(r);
	for (int i = 0; keys[i] != NULL; i++) {
		const char *hash = strchr(keys[i], '#');
		const char *arg =
		    apr_psprintf(r->pool, "%.*s#%s/%s", (int)(hash - keys[i]), keys[i], oidc_test_srcdir(), hash + 1);
		ck_assert_ptr_null(
		    oidc_cmd_oauth_verify_public_keys_set(e2e_vhost_cmd(s, OIDCOAuthVerifyCertFiles), NULL, arg));
	}
	if (secret != NULL)
		ck_assert_ptr_null(
		    oidc_cmd_oauth_verify_shared_keys_set(e2e_vhost_cmd(s, OIDCOAuthVerifySharedKeys), NULL, secret));
	/* merge onto an empty base so that the keys above are the only ones in play */
	return e2e_vhost_merge(r, oidc_cfg_server_create(r->pool, r->server), s);
}

static const char *e2e_cache_key_public_keys(request_rec *r, const char *const *keys, const char *secret,
					     const char *access_token) {
	const char *key = oidc_oauth_cache_key(r, e2e_vhost_with_public_keys(r, keys, secret), access_token);
	ck_assert_ptr_nonnull(key);
	return key;
}

/*
 * the cache key of a JWT validation result is bound to the configured RSA/EC public keys as well as
 * to the shared keys, and does not depend on the order in which they were configured
 */
START_TEST(test_oauth_cache_key_public_keys) {
	request_rec *r = oidc_test_request_get();
	const char *token = "the-access-token";
	static const char *const k1[] = {"k1#public.pem", NULL};
	static const char *const k2[] = {"k2#certificate.pem", NULL};
	static const char *const k1_k2[] = {"k1#public.pem", "k2#certificate.pem", NULL};
	static const char *const k2_k1[] = {"k2#certificate.pem", "k1#public.pem", NULL};
	static const char *const none[] = {NULL};

	const char *key_k1 = e2e_cache_key_public_keys(r, k1, NULL, token);
	const char *key_k2 = e2e_cache_key_public_keys(r, k2, NULL, token);
	const char *key_k1_k2 = e2e_cache_key_public_keys(r, k1_k2, NULL, token);

	/* deterministic for the same configuration, and still ends in the token itself */
	ck_assert_str_eq(e2e_cache_key_public_keys(r, k1, NULL, token), key_k1);
	ck_assert_ptr_nonnull(_oidc_strstr(key_k1, ".the-access-token"));

	/* another public key, or an additional one, yields another key */
	ck_assert_str_ne(key_k1, key_k2);
	ck_assert_str_ne(key_k1, key_k1_k2);
	ck_assert_str_ne(key_k2, key_k1_k2);

	/* the same set of public keys configured in another order yields the same key */
	ck_assert_str_eq(e2e_cache_key_public_keys(r, k2_k1, NULL, token), key_k1_k2);

	/* public and shared keys are bound together: adding a shared key changes it, and the shared key
	 * alone is not the same verifier as the shared key plus a public key */
	const char *secret = "0123456789abcdef0123456789abcdef";
	const char *key_k1_secret = e2e_cache_key_public_keys(r, k1, secret, token);
	ck_assert_str_ne(key_k1_secret, key_k1);
	ck_assert_str_ne(key_k1_secret, e2e_cache_key_public_keys(r, none, secret, token));
	ck_assert_str_eq(e2e_cache_key_public_keys(r, k1, secret, token), key_k1_secret);
}
END_TEST

/* an introspection result cached for one introspection endpoint must not satisfy a vhost that
 * introspects at another endpoint */
START_TEST(test_oauth_check_userid_introspection_cached_other_endpoint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	int exp_ts = (int)apr_time_sec(apr_time_now()) + 3600;
	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = apr_psprintf(r->pool, "{\"active\":true,\"sub\":\"alice\",\"exp\":%d}", exp_ts)};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-OTHER-AS"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* the other vhost's authorization server reports the token as inactive */
	oidc_test_http_response_t inactive = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"active\":false}"};
	oidc_test_http_server_t *srv2 = oidc_test_http_server_start(r->pool, &inactive);
	ck_assert_ptr_nonnull(srv2);
	server_rec *s = e2e_vhost_create(r);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_url_set(
	    e2e_vhost_cmd(s, OIDCOAuthIntrospectionEndpoint), NULL, oidc_test_http_server_url(srv2, r->pool)));
	oidc_cfg_t *other = e2e_vhost_merge(r, cfg, s);

	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, other, "AT-OTHER-AS"), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);
	(void)oidc_test_http_server_wait(srv2);
	oidc_test_http_server_stop(srv2);
}
END_TEST

/* an introspection result must not satisfy a vhost that validates JWTs locally */
START_TEST(test_oauth_check_userid_introspection_cached_jwt_vhost) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* the test server validates JWTs locally */
	(void)e2e_setup_jwt_validation(r, cfg);

	/* a vhost that introspects populates the cache with its result */
	int exp_ts = (int)apr_time_sec(apr_time_now()) + 3600;
	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = apr_psprintf(r->pool, "{\"active\":true,\"sub\":\"alice\",\"exp\":%d}", exp_ts)};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	server_rec *s = e2e_vhost_create(r);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_url_set(
	    e2e_vhost_cmd(s, OIDCOAuthIntrospectionEndpoint), NULL, oidc_test_http_server_url(srv, r->pool)));
	ck_assert_ptr_null(
	    oidc_cmd_oauth_ssl_validate_server_set(e2e_vhost_cmd(s, OIDCOAuthSSLValidateServer), NULL, "Off"));
	oidc_cfg_t *introspecting = e2e_vhost_merge(r, cfg, s);
	ck_assert_int_eq(oidc_oauth_check_userid(r, introspecting, "AT-OPAQUE"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* the opaque token is not a JWT signed with the local key */
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-OPAQUE"), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);
}
END_TEST

/* a JWT access token issued by an issuer other than the configured one must be rejected */
START_TEST(test_oauth_check_userid_jwt_wrong_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_issuer_set(oidc_test_cmd_get(OIDCOAuthVerifyIssuer), NULL, OIDC_TEST_OAUTH_ISS));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, NULL, "https://evil-issuer.example.org");

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/* ... and accepted when the "iss" claim matches */
START_TEST(test_oauth_check_userid_jwt_matching_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_issuer_set(oidc_test_cmd_get(OIDCOAuthVerifyIssuer), NULL, OIDC_TEST_OAUTH_ISS));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, NULL, OIDC_TEST_OAUTH_ISS);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/* with an issuer configured, a token that carries no "iss" claim cannot satisfy it */
START_TEST(test_oauth_check_userid_jwt_no_issuer_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_issuer_set(oidc_test_cmd_get(OIDCOAuthVerifyIssuer), NULL, OIDC_TEST_OAUTH_ISS));
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 300, NULL, NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/* a JWT access token without an "exp" claim would never expire, so it must be rejected */
START_TEST(test_oauth_check_userid_jwt_no_exp) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_claims(r, secret, 0, NULL, NULL);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/* backwards compatibility: with neither an audience nor an issuer configured, neither claim is
 * verified and a token issued for another resource server is still accepted - which is exactly
 * what OIDCOAuthVerifyAudience exists to prevent */
START_TEST(test_oauth_check_userid_jwt_no_audience_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_claims(
	    r, secret, 300, oidc_json_string("https://other-api.example.org"), "https://evil-issuer.example.org");

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");
}
END_TEST

/*
 * RFC 7519 permits a real-valued exp. This test checks acceptance and cache presence; the
 * mandatory introspection test guards numeric parsing because the cache API does not expose TTL.
 */
START_TEST(test_oauth_check_userid_jwt_real_exp) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *s_cache_entry = NULL;

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	char *access_token = e2e_sign_jwt_access_token_real_exp(r, secret, 300);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), OK);
	ck_assert_str_eq(r->user, "alice");

	oidc_cache_get_access_token(r, oidc_oauth_cache_key(r, cfg, access_token), &s_cache_entry);
	ck_assert_ptr_nonnull(s_cache_entry);
}
END_TEST

/* Decrypt with OIDCOAuthDecryptSharedKeys and verify the inner token with OIDCOAuthVerifySharedKeys. */
START_TEST(test_oauth_check_userid_jwt_encrypted_decrypt_shared_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	char *access_token = NULL;

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	const char *enc_secret = "fedcba9876543210fedcba9876543210";
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthDecryptSharedKeys);
	ck_assert_ptr_null(oidc_cmd_oauth_decrypt_shared_keys_set(cmd, NULL, enc_secret));

	/* wrap the signed JWT in a dir/A256GCM JWE encrypted with the dedicated decryption key */
	char *signed_jwt = e2e_sign_jwt_access_token_hs256(r, secret, 300);
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, enc_secret, 0, NULL, FALSE, &jwk), TRUE);
	oidc_jwt_t *jwe = oidc_jose_jwt_new(r->pool, TRUE, FALSE);
	jwe->header.alg = apr_pstrdup(r->pool, OIDC_JOSE_HDR_ALG_DIR);
	jwe->header.enc = apr_pstrdup(r->pool, OIDC_JOSE_HDR_ENC_A256GCM);
	ck_assert_int_eq(
	    oidc_jose_jwe_encrypt(r->pool, jwe, jwk, signed_jwt, (int)_oidc_strlen(signed_jwt), &access_token, &err),
	    TRUE);
	ck_assert_ptr_nonnull(access_token);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwe);

	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	ck_assert_int_eq(rc, OK);
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "alice");

	oidc_jose_jwk_list_destroy_hash(oidc_cfg_oauth_decrypt_shared_keys_get(cfg));
}
END_TEST

/* OIDCOAuthServerMetadataURL: the AS configuration is retrieved from the
 * metadata document (first call, populating the cache) and re-read from the
 * cache on the next request */
START_TEST(test_oauth_check_userid_metadata_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* introspection endpoint server: serve two identical "active" responses */
	oidc_test_http_response_t intro_resp[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\",\"client_id\":\"rp-1\"}"},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\",\"client_id\":\"rp-1\"}"}};
	oidc_test_http_server_t *intro_srv = oidc_test_http_server_start_seq(r->pool, intro_resp, 2);
	ck_assert_ptr_nonnull(intro_srv);

	/* metadata server: points the introspection_endpoint at the server above */
	const char *metadata_body =
	    apr_psprintf(r->pool, "{\"issuer\":\"https://idp.example.com\",\"introspection_endpoint\":\"%s\"}",
			 oidc_test_http_server_url(intro_srv, r->pool));
	oidc_test_http_response_t md_resp = {
	    .status_code = 200, .content_type = "application/json", .body = metadata_body};
	oidc_test_http_server_t *md_srv = oidc_test_http_server_start(r->pool, &md_resp);
	ck_assert_ptr_nonnull(md_srv);

	cmd_parms *cmd_md = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd_md, NULL, oidc_test_http_server_url(md_srv, r->pool)));
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));

	/* first call: retrieves the metadata over HTTP, caches it and introspects */
	int rc = oidc_oauth_check_userid(r, cfg, "AT-MD-1");
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "alice");

	/* the metadata document must have been fetched exactly once */
	(void)oidc_test_http_server_wait(md_srv);
	oidc_test_http_server_stop(md_srv);

	/* second call: the metadata comes from the cache (the metadata server is
	 * down now), a fresh token forces a second introspection round-trip */
	r->user = NULL;
	rc = oidc_oauth_check_userid(r, cfg, "AT-MD-2");
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "alice");

	oidc_test_http_server_stop(intro_srv);
}
END_TEST

/* a positive OIDCProviderMetadataRefreshInterval must be treated as seconds when computing the
 * AS-metadata cache expiry; without apr_time_from_sec() on that branch the entry would expire in
 * microseconds and be re-fetched on almost every request */
START_TEST(test_oauth_metadata_cache_expiry_seconds) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* introspection endpoint: one "active" response so the initial call succeeds */
	oidc_test_http_response_t intro_resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\",\"client_id\":\"rp-1\"}"};
	oidc_test_http_server_t *intro_srv = oidc_test_http_server_start(r->pool, &intro_resp);
	ck_assert_ptr_nonnull(intro_srv);

	const char *metadata_body =
	    apr_psprintf(r->pool, "{\"issuer\":\"https://idp.example.com\",\"introspection_endpoint\":\"%s\"}",
			 oidc_test_http_server_url(intro_srv, r->pool));
	oidc_test_http_response_t md_resp = {
	    .status_code = 200, .content_type = "application/json", .body = metadata_body};
	oidc_test_http_server_t *md_srv = oidc_test_http_server_start(r->pool, &md_resp);
	ck_assert_ptr_nonnull(md_srv);

	const char *md_url = oidc_test_http_server_url(md_srv, r->pool);
	cmd_parms *cmd_md = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd_md, NULL, md_url));
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));
	/* the minimum accepted interval (30s) selects the configured-interval expiry branch and far
	 * outlives this test, so with a correct seconds->microseconds conversion the entry stays cached */
	cmd_parms *cmd_ri = oidc_test_cmd_get(OIDCProviderMetadataRefreshInterval);
	ck_assert_ptr_null(oidc_cmd_provider_metadata_refresh_interval_set(cmd_ri, NULL, "30"));

	/* retrieves the metadata over HTTP and caches it with the interval-based expiry */
	int rc = oidc_oauth_check_userid(r, cfg, "AT-CACHE-1");
	ck_assert_int_eq(rc, OK);

	(void)oidc_test_http_server_wait(md_srv);
	oidc_test_http_server_stop(md_srv);
	oidc_test_http_server_stop(intro_srv);

	/* a 30s TTL cannot have elapsed; a 30us one (seconds mistaken for microseconds) already has */
	char *s_json = NULL;
	oidc_cache_get_oauth_provider(r, md_url, &s_json);
	ck_assert_ptr_nonnull(s_json);
}
END_TEST

/* metadata-derived introspection endpoints must land in a per-request config view and never mutate
 * the shared, process-lifetime server config (which would be a cross-request use-after-free under
 * threaded MPMs, since the strings are request-pool-scoped) */
START_TEST(test_oauth_metadata_does_not_mutate_shared_config) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	oidc_test_http_response_t intro_resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"active\":true,\"sub\":\"alice\",\"scope\":\"openid\",\"client_id\":\"rp-1\"}"};
	oidc_test_http_server_t *intro_srv = oidc_test_http_server_start(r->pool, &intro_resp);
	ck_assert_ptr_nonnull(intro_srv);

	const char *metadata_body =
	    apr_psprintf(r->pool, "{\"issuer\":\"https://idp.example.com\",\"introspection_endpoint\":\"%s\"}",
			 oidc_test_http_server_url(intro_srv, r->pool));
	oidc_test_http_response_t md_resp = {
	    .status_code = 200, .content_type = "application/json", .body = metadata_body};
	oidc_test_http_server_t *md_srv = oidc_test_http_server_start(r->pool, &md_resp);
	ck_assert_ptr_nonnull(md_srv);

	cmd_parms *cmd_md = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd_md, NULL, oidc_test_http_server_url(md_srv, r->pool)));
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));

	/* no statically-configured introspection endpoint on the shared config to start with */
	ck_assert_ptr_null((void *)oidc_cfg_oauth_introspection_endpoint_url_get(cfg));

	int rc = oidc_oauth_check_userid(r, cfg, "AT-SHARED-1");
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "alice");

	/* the metadata-derived endpoint drove introspection above but must NOT have leaked into the
	 * shared server config; with the per-request view it stays unset */
	ck_assert_ptr_null((void *)oidc_cfg_oauth_introspection_endpoint_url_get(cfg));

	oidc_test_http_server_stop(md_srv);
	oidc_test_http_server_stop(intro_srv);
}
END_TEST

/* sub-requests and internal redirects do not recycle the user from the initial request: the
 * user set by another module or configuration must not satisfy this location's authentication */
START_TEST(test_oauth_check_userid_subrequest) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *secret = e2e_setup_jwt_validation(r, cfg);

	/* an authenticated user, and the empty user set by an anonymous "pass" location */
	const char *users[] = {"alice", ""};
	for (int i = 0; i < 2; i++) {
		r->user = apr_pstrdup(r->pool, users[i]);

		request_rec *sub = apr_pmemdup(r->pool, r, sizeof(request_rec));
		sub->main = r;
		sub->prev = NULL;
		sub->user = NULL;
		ck_assert_int_eq(oidc_oauth_check_userid(sub, cfg, NULL), HTTP_UNAUTHORIZED);
		ck_assert_ptr_null(sub->user);

		request_rec *redir = apr_pmemdup(r->pool, r, sizeof(request_rec));
		redir->main = NULL;
		redir->prev = r;
		redir->user = NULL;
		ck_assert_int_eq(oidc_oauth_check_userid(redir, cfg, NULL), HTTP_UNAUTHORIZED);
		ck_assert_ptr_null(redir->user);
	}

	/* a sub-request that carries a valid bearer token is authenticated on its own merits */
	r->user = apr_pstrdup(r->pool, "mallory");
	request_rec *sub = apr_pmemdup(r->pool, r, sizeof(request_rec));
	sub->main = r;
	sub->prev = NULL;
	sub->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(sub, cfg, e2e_sign_jwt_access_token_hs256(r, secret, 300)), OK);
	ck_assert_ptr_nonnull(sub->user);
	ck_assert_str_eq(sub->user, "alice");
}
END_TEST

START_TEST(test_oauth_metadata_provider_retrieve_success) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *body = "{\"issuer\":\"https://idp.example.com\","
			   "\"introspection_endpoint\":\"https://idp.example.com/introspect\"}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = body};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));

	oidc_json_t *metadata = NULL;
	char *response = NULL;
	ck_assert_int_eq(oidc_oauth_metadata_provider_retrieve(r, cfg, oidc_test_http_server_url(srv, r->pool),
							       &metadata, &response),
			 TRUE);
	ck_assert_ptr_nonnull(metadata);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(metadata, "issuer")), "https://idp.example.com");

	oidc_json_decref(metadata);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_oauth_metadata_provider_retrieve_invalid_json) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* server replies with non-JSON content => decode-and-check-error fails => FALSE */
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "this is not json"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));

	oidc_json_t *metadata = NULL;
	char *response = NULL;
	ck_assert_int_eq(oidc_oauth_metadata_provider_retrieve(r, cfg, oidc_test_http_server_url(srv, r->pool),
							       &metadata, &response),
			 FALSE);
	ck_assert_ptr_null(metadata);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_oauth_check_userid_jwt_no_keys_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	/* no introspection endpoint and no client_secret => oidc_util_key_symmetric_create
	 * cannot derive a verification key => the JWT validation path fails => 401 */
	int rc = oidc_oauth_check_userid(r, cfg, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.x");
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
	const char *hdr = apr_table_get(r->err_headers_out, "WWW-Authenticate");
	ck_assert_ptr_nonnull(hdr);
	ck_assert_msg(_oidc_strstr(hdr, "JWT token could not be validated") != NULL,
		      "the error description should reference JWT validation");
}
END_TEST

/* an unreachable OIDCOAuthServerMetadataURL and one serving unusable metadata both
 * fall back to the shared configuration */
START_TEST(test_oauth_check_userid_metadata_url_failures) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* 1: unreachable metadata URL; no shared introspection endpoint or keys => 401 */
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(
	    cmd, NULL, apr_psprintf(r->pool, "http://127.0.0.1:%d/metadata", free_port)));
	cmd = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-META-DEAD"), HTTP_UNAUTHORIZED);

	/* 2: metadata that fetches but does not parse as AS metadata */
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"unrelated\":true}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	cmd = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);
	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd, NULL, oidc_test_http_server_url(srv, r->pool)));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-META-BAD"), HTTP_UNAUTHORIZED);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* the GET introspection method with bearer-token client authentication (an empty
 * OIDCOAuthIntrospectionClientAuthBearerToken re-uses the token being introspected) */
START_TEST(test_oauth_check_userid_introspection_get_bearer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	/* extra spaces after the Bearer scheme are skipped */
	apr_table_set(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION, "Bearer   AT-GET-BEARER");

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"active\":true,\"sub\":\"alice\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointMethod);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_method_set(cmd, NULL, "GET"));
	cmd = oidc_test_cmd_get(OIDCOAuthClientID);
	ck_assert_ptr_null(oidc_cmd_oauth_client_id_set(cmd, NULL, "rp-1"));
	cmd = oidc_test_cmd_get(OIDCOAuthClientSecret);
	ck_assert_ptr_null(oidc_cmd_oauth_client_secret_set(cmd, NULL, "rp-secret"));
	cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointAuth);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_auth_set(cmd, NULL, "bearer_access_token"));
	cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionClientAuthBearerToken);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_client_auth_bearer_token_set(cmd, NULL, ""));

	int rc = oidc_oauth_check_userid(r, cfg, NULL);
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "alice");

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "GET");
	ck_assert_msg(_oidc_strstr(cap->path, "token=AT-GET-BEARER") != NULL, "token sent as query parameter");
	const char *auth = apr_table_get(cap->headers, OIDC_HTTP_HDR_AUTHORIZATION);
	ck_assert_ptr_nonnull(auth);
	ck_assert_str_eq(auth, "Bearer AT-GET-BEARER");

	oidc_test_http_server_stop(srv);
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

/* the OIDCOAuthTokenExpiryClaim matrix: mandatory-and-missing, mandatory-and-malformed,
 * optional-and-malformed, non-positive and relative expiry values */
START_TEST(test_oauth_expiry_claim_variants) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	oidc_test_http_server_t *srv = NULL;
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json"};

	/* 1: mandatory expiry claim missing */
	ck_assert_ptr_null(oidc_cmd_oauth_token_expiry_claim_set(oidc_test_cmd_get(OIDCOAuthTokenExpiryClaim), NULL,
								 OIDC_CLAIM_EXP, "absolute", "mandatory"));
	resp.body = "{\"sub\":\"alice\"}";
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-EXP-1"), HTTP_UNAUTHORIZED);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* 2: mandatory expiry claim that is not a number */
	resp.body = "{\"sub\":\"alice\",\"exp\":\"tomorrow\"}";
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-EXP-2"), HTTP_UNAUTHORIZED);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* 3: optional expiry claim that is not a number: default caching applies */
	ck_assert_ptr_null(oidc_cmd_oauth_token_expiry_claim_set(oidc_test_cmd_get(OIDCOAuthTokenExpiryClaim), NULL,
								 OIDC_CLAIM_EXP, "absolute", "optional"));
	r->user = NULL;
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-EXP-3"), OK);
	ck_assert_str_eq(r->user, "alice");
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* 4: a non-positive expiry value: default caching applies */
	resp.body = "{\"sub\":\"alice\",\"exp\":0}";
	r->user = NULL;
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-EXP-4"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* 5: a relative expiry claim is added to the current time */
	ck_assert_ptr_null(oidc_cmd_oauth_token_expiry_claim_set(oidc_test_cmd_get(OIDCOAuthTokenExpiryClaim), NULL,
								 "expires_in", "relative", "optional"));
	resp.body = "{\"sub\":\"alice\",\"expires_in\":300}";
	r->user = NULL;
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-EXP-5"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* introspection-cache negatives: an unparsable cache entry, a stale entry that fails
 * the freshness requirement, and the no-cache mode */
START_TEST(test_oauth_introspection_cache_negatives) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"active\":true,\"sub\":\"alice\"}"};
	oidc_test_http_server_t *srv = NULL;
	apr_time_t future = apr_time_now() + apr_time_from_sec(300);

	/* 1: a cached entry that does not decode falls through to a live introspection */
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(
	    oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, "AT-CACHE-GARBAGE"), "not-json-at-all", future),
	    TRUE);
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-CACHE-GARBAGE"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* 2: a cached entry older than the freshness interval is refreshed */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthTokenIntrospectionInterval);
	ck_assert_ptr_null(oidc_cmd_dir_token_introspection_interval_set(cmd, dir_cfg, "60"));
	char *stale = apr_psprintf(r->pool, "{\"r\":{\"active\":true,\"sub\":\"alice\"},\"t\":%d}",
				   (int)apr_time_sec(apr_time_now()) - 3600);
	r->user = NULL;
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, cfg, "AT-CACHE-STALE"), stale, future),
			 TRUE);
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-CACHE-STALE"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* 3: interval -1 disables the cache in both directions */
	ck_assert_ptr_null(oidc_cmd_dir_token_introspection_interval_set(cmd, dir_cfg, "-1"));
	r->user = NULL;
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-NO-CACHE"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* the "active" claim as a string and as an unusable type */
START_TEST(test_oauth_introspection_active_claim_variants) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json"};
	oidc_test_http_server_t *srv = NULL;

	/* a string "true" is accepted */
	resp.body = "{\"active\":\"true\",\"sub\":\"alice\"}";
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-ACT-1"), OK);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* any other string is rejected */
	resp.body = "{\"active\":\"maybe\",\"sub\":\"alice\"}";
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-ACT-2"), HTTP_UNAUTHORIZED);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* a number is neither boolean nor string */
	resp.body = "{\"active\":42,\"sub\":\"alice\"}";
	srv = oidc_test_http_server_start(r->pool, &resp);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-ACT-3"), HTTP_UNAUTHORIZED);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* an unreachable introspection endpoint yields a 401 */
START_TEST(test_oauth_introspection_endpoint_unreachable) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	e2e_set_introspection_endpoint(cfg, apr_psprintf(r->pool, "http://127.0.0.1:%d/introspect", free_port));

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-DEAD-EP"), HTTP_UNAUTHORIZED);
}
END_TEST

/* a PingFederate-style response nests the claims in an "access_token" object which is
 * enriched with client_id/scope; the authenticated user is set through OIDCAuthNHeader */
START_TEST(test_oauth_introspection_pingfederate_shape) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCAuthNHeader);
	ck_assert_ptr_null(oidc_cmd_dir_authn_header_set(cmd, dir_cfg, "X-Remote-User"));

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"active\":true,\"client_id\":\"rp-1\",\"scope\":\"openid\","
						  "\"access_token\":{\"sub\":\"alice\"}}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-PF"), OK);
	ck_assert_str_eq(r->user, "alice");
	const char *hdr = apr_table_get(r->headers_in, "X-Remote-User");
	ck_assert_ptr_nonnull(hdr);
	ck_assert_str_eq(hdr, "alice");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* a JWT access token whose aud claim is neither a string nor an array is rejected */
START_TEST(test_oauth_check_userid_jwt_aud_wrong_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;

	const char *secret = e2e_setup_jwt_validation(r, cfg);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL, "expected-aud"));

	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, FALSE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + 300));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_integer(42));
	jwt->payload.sub = apr_pstrdup(r->pool, "alice");
	jwt->payload.iat = now;
	jwt->payload.exp = now + 300;
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *access_token = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);

	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, access_token), HTTP_UNAUTHORIZED);
}
END_TEST

/*
 * Tests for the metrics of a request that AuthType oauth20 answers with a 401.
 *
 * An access token that fails validation is rejected in the authentication hook, which ends the
 * request: the authorization hook, where a request that does not meet a Require is counted, never
 * runs for it. A rejected token is therefore counted where it is rejected, in the same counter and
 * with the check that it failed.
 */

/* the start of a sample of the oauth20 error counter in the Prometheus output */
#define E2E_METRICS_OAUTH20_ERROR "oidc_authz_error_oauth20{server_name=\"www.example.com\""

/* collect the "authz" metrics class and flush it often enough for a test to read it back */
static void e2e_metrics_setup(request_rec *r) {
	oidc_test_setenv(r->pool, "OIDC_METRICS_CACHE_STORAGE_INTERVAL", "100");
	ck_assert_ptr_null(oidc_cmd_metrics_hook_data_set(oidc_test_cmd_get(OIDCMetricsData), NULL, "authz"));
	ck_assert_int_eq(oidc_metrics_post_config(r->server), TRUE);
	ck_assert_int_eq(oidc_metrics_child_init(r->server->process->pconf, r->server), APR_SUCCESS);
}

static void e2e_metrics_teardown(request_rec *r) {
	ck_assert_int_eq(oidc_metrics_cleanup(r->server), APR_SUCCESS);
	oidc_test_unsetenv(r->pool, "OIDC_METRICS_CACHE_STORAGE_INTERVAL");
}

/* the Prometheus output, as soon as the flush thread has stored the sample that is waited for: samples
 * are flushed in the order in which they were recorded, so waiting for the last one covers them all */
static const char *e2e_metrics_wait_for(request_rec *r, const char *sample) {
	const char *body = NULL;
	for (int waited = 0; waited <= 5000; waited += 100) {
		r->args = "format=prometheus&reset=false";
		ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
		body = oidc_util_request_state_get(r, "sent_body");
		if ((body != NULL) && (_oidc_strstr(body, sample) != NULL))
			break;
		apr_sleep(apr_time_from_msec(100));
	}
	ck_assert_ptr_nonnull(body);
	return body;
}

/* the oauth20 error counter holds this many requests for a rejected token that failed the given check */
static void e2e_metrics_assert_rejected(const char *body, const char *reason, int count) {
	const char *sample =
	    apr_psprintf(oidc_test_request_get()->pool, E2E_METRICS_OAUTH20_ERROR ",value=\"%s\"} %d\n", reason, count);
	ck_assert_msg(_oidc_strstr(body, sample) != NULL, "no [%s] in: [%s]", sample, body);
}

/* serve one introspection response and present a token that is validated against it */
static int e2e_introspect(request_rec *r, oidc_cfg_t *cfg, const char *response, const char *access_token) {
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = response};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_set_introspection_endpoint(cfg, oidc_test_http_server_url(srv, r->pool));
	int rc = oidc_oauth_check_userid(r, cfg, access_token);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	return rc;
}

/* a JWT access token that is rejected is counted with the check that it failed */
START_TEST(test_oauth_metrics_rejected_jwt) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *secret = e2e_setup_jwt_validation(r, cfg);
	const char *body = NULL;

	e2e_metrics_setup(r);

	/* an expired token, presented twice */
	const char *token = e2e_sign_jwt_access_token_hs256(r, secret, -3600);
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, token), HTTP_UNAUTHORIZED);
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, token), HTTP_UNAUTHORIZED);

	/* a token that is signed with another key, and something that is not a JWT at all */
	token = e2e_sign_jwt_access_token_hs256(r, "fedcba9876543210fedcba9876543210", 300);
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, token), HTTP_UNAUTHORIZED);
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "not-a-jwt"), HTTP_UNAUTHORIZED);

	/* a token that was issued for another resource server */
	ck_assert_ptr_null(oidc_cmd_oauth_verify_aud_values_set(oidc_test_cmd_get(OIDCOAuthVerifyAudience), NULL,
								OIDC_TEST_OAUTH_AUD));
	ck_assert_ptr_null(
	    oidc_cmd_oauth_verify_issuer_set(oidc_test_cmd_get(OIDCOAuthVerifyIssuer), NULL, OIDC_TEST_OAUTH_ISS));
	token = e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string("https://other-api.example.org"),
						 OIDC_TEST_OAUTH_ISS);
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, token), HTTP_UNAUTHORIZED);

	/* a token that is accepted is not counted */
	token = e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string(OIDC_TEST_OAUTH_AUD),
						 OIDC_TEST_OAUTH_ISS);
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, token), OK);

	/* a token that was issued by another issuer */
	token = e2e_sign_jwt_access_token_claims(r, secret, 300, oidc_json_string(OIDC_TEST_OAUTH_AUD),
						 "https://evil-issuer.example.org");
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, token), HTTP_UNAUTHORIZED);

	body = e2e_metrics_wait_for(r, E2E_METRICS_OAUTH20_ERROR ",value=\"iss\"}");
	e2e_metrics_assert_rejected(body, "exp", 2);
	e2e_metrics_assert_rejected(body, "signature", 1);
	e2e_metrics_assert_rejected(body, "parse", 1);
	e2e_metrics_assert_rejected(body, "aud", 1);
	e2e_metrics_assert_rejected(body, "iss", 1);
	/* none of them is counted without a value: that is how a request that does not meet a Require is counted */
	ck_assert_msg(_oidc_strstr(body, E2E_METRICS_OAUTH20_ERROR "}") == NULL, "body: [%s]", body);
	ck_assert_msg(_oidc_strstr(body, E2E_METRICS_OAUTH20_ERROR ",value=\"_\"}") == NULL, "body: [%s]", body);

	e2e_metrics_teardown(r);
}
END_TEST

/* a reference token that is rejected is counted with the check that it failed */
START_TEST(test_oauth_metrics_rejected_reference_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *body = NULL;
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	e2e_metrics_setup(r);

	/* the Authorization Server says that the token is not active */
	ck_assert_int_eq(e2e_introspect(r, cfg, "{\"active\":false}", "AT-M-INACTIVE"), HTTP_UNAUTHORIZED);

	/* the Authorization Server returns an error, or cannot be reached at all */
	ck_assert_int_eq(e2e_introspect(r, cfg, "{\"error\":\"invalid_request\"}", "AT-M-ERROR"), HTTP_UNAUTHORIZED);
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	e2e_set_introspection_endpoint(cfg, apr_psprintf(r->pool, "http://127.0.0.1:%d/introspect", free_port));
	ck_assert_int_eq(oidc_oauth_check_userid(r, cfg, "AT-M-DEAD"), HTTP_UNAUTHORIZED);

	/* the token is active, but lacks the claim that names the user */
	ck_assert_int_eq(e2e_introspect(r, cfg, "{\"active\":true,\"scope\":\"read\"}", "AT-M-NO-USER"),
			 HTTP_UNAUTHORIZED);

	/* a token that is accepted is not counted */
	ck_assert_int_eq(e2e_introspect(r, cfg, "{\"active\":true,\"sub\":\"alice\"}", "AT-M-OK"), OK);

	/* the response has no "active" member, and not the expiry claim that is then required instead */
	ck_assert_ptr_null(oidc_cmd_oauth_token_expiry_claim_set(oidc_test_cmd_get(OIDCOAuthTokenExpiryClaim), NULL,
								 OIDC_CLAIM_EXP, "absolute", "mandatory"));
	ck_assert_int_eq(e2e_introspect(r, cfg, "{\"sub\":\"alice\"}", "AT-M-EXP"), HTTP_UNAUTHORIZED);

	body = e2e_metrics_wait_for(r, E2E_METRICS_OAUTH20_ERROR ",value=\"exp\"}");
	e2e_metrics_assert_rejected(body, "inactive", 1);
	e2e_metrics_assert_rejected(body, "introspection", 2);
	e2e_metrics_assert_rejected(body, "remote_user", 1);
	e2e_metrics_assert_rejected(body, "exp", 1);
	ck_assert_msg(_oidc_strstr(body, E2E_METRICS_OAUTH20_ERROR "}") == NULL, "body: [%s]", body);
	ck_assert_msg(_oidc_strstr(body, E2E_METRICS_OAUTH20_ERROR ",value=\"_\"}") == NULL, "body: [%s]", body);

	e2e_metrics_teardown(r);
}
END_TEST

/* a request with a token that is accepted but does not meet a Require is counted in the authorization hook,
 * without a value: nothing that a check recorded earlier in the request, without rejecting the token, labels it */
START_TEST(test_oauth_metrics_unauthorized) {
	request_rec *r = oidc_test_request_get();
	const char *body = NULL;

	e2e_metrics_setup(r);

	oidc_test_set_auth_type(OIDC_AUTH_TYPE_OPENID_OAUTH20);
	r->user = apr_pstrdup(r->pool, "alice");
	OIDC_METRICS_ERROR_REASON(r, "exp");
	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_DENIED);
	oidc_test_set_auth_type(NULL);

	body = e2e_metrics_wait_for(r, E2E_METRICS_OAUTH20_ERROR);
	ck_assert_msg(_oidc_strstr(body, E2E_METRICS_OAUTH20_ERROR "} 1\n") != NULL, "body: [%s]", body);
	ck_assert_msg(_oidc_strstr(body, E2E_METRICS_OAUTH20_ERROR ",value=") == NULL, "body: [%s]", body);

	e2e_metrics_teardown(r);
}
END_TEST

int main(void) {
	TCase *bearer = tcase_create("bearer");
	tcase_add_checked_fixture(bearer, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(bearer, test_oauth_bearer_from_header);
	tcase_add_test(bearer, test_oauth_bearer_from_header_with_leading_spaces);
	tcase_add_test(bearer, test_oauth_bearer_not_present);
	tcase_add_test(bearer, test_oauth_bearer_wrong_scheme);
	tcase_add_test(bearer, test_oauth_bearer_from_query);
	tcase_add_test(bearer, test_oauth_bearer_from_query_duplicate_rejected);
	tcase_add_test(bearer, test_oauth_bearer_from_post_duplicate_rejected);
	tcase_add_test(bearer, test_oauth_bearer_from_cookie);
	tcase_add_test(bearer, test_oauth_bearer_from_basic_header);
	tcase_add_test(bearer, test_oauth_bearer_from_basic_header_no_colon);
	tcase_add_test(bearer, test_oauth_bearer_from_post);

	TCase *introspect = tcase_create("introspect");
	tcase_add_checked_fixture(introspect, oidc_test_setup, oidc_test_teardown);
	tcase_set_timeout(introspect, 30);
	tcase_add_test(introspect, test_oauth_check_userid_no_token);
	tcase_add_test(introspect, test_oauth_check_userid_options_no_token);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_active);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_client_assertion_aud);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_inactive);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_error_response);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_cached);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_cached_other_endpoint);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_cached_jwt_vhost);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_mandatory_real_expiry);
	tcase_add_test(introspect, test_oauth_check_userid_redirect_uri_jwks);
	tcase_add_test(introspect, test_oauth_check_userid_redirect_uri_remove_at_cache);
	tcase_add_test(introspect, test_oauth_check_userid_subrequest);
	tcase_add_test(introspect, test_oauth_check_userid_metadata_url_failures);
	tcase_add_test(introspect, test_oauth_check_userid_introspection_get_bearer);
	tcase_add_test(introspect, test_oauth_bearer_from_cookie_missing);
	tcase_add_test(introspect, test_oauth_expiry_claim_variants);
	tcase_add_test(introspect, test_oauth_introspection_cache_negatives);
	tcase_add_test(introspect, test_oauth_introspection_active_claim_variants);
	tcase_add_test(introspect, test_oauth_introspection_endpoint_unreachable);
	tcase_add_test(introspect, test_oauth_introspection_pingfederate_shape);
	tcase_add_test(introspect, test_oauth_check_userid_jwt_aud_wrong_type);

	TCase *jwt = tcase_create("jwt");
	tcase_add_checked_fixture(jwt, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_no_keys_configured);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_valid_hs256);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_validation_cached);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_expired);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_bad_signature);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_encrypted_decrypt_shared_keys);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_wrong_audience);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_matching_audience);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_audience_array);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_no_audience_claim);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_audience_cached);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_cached_other_verifier);
	tcase_add_test(jwt, test_oauth_cache_key_public_keys);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_wrong_issuer);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_matching_issuer);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_no_issuer_claim);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_no_exp);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_no_audience_configured);
	tcase_add_test(jwt, test_oauth_check_userid_jwt_real_exp);

	TCase *metadata = tcase_create("metadata");
	tcase_add_checked_fixture(metadata, oidc_test_setup, oidc_test_teardown);
	tcase_set_timeout(metadata, 30);
	tcase_add_test(metadata, test_oauth_metadata_provider_retrieve_success);
	tcase_add_test(metadata, test_oauth_metadata_provider_retrieve_invalid_json);
	tcase_add_test(metadata, test_oauth_check_userid_metadata_url);
	tcase_add_test(metadata, test_oauth_metadata_cache_expiry_seconds);
	tcase_add_test(metadata, test_oauth_metadata_does_not_mutate_shared_config);

	TCase *metrics = tcase_create("metrics");
	tcase_add_checked_fixture(metrics, oidc_test_setup, oidc_test_teardown);
	tcase_set_timeout(metrics, 30);
	tcase_add_test(metrics, test_oauth_metrics_rejected_jwt);
	tcase_add_test(metrics, test_oauth_metrics_rejected_reference_token);
	tcase_add_test(metrics, test_oauth_metrics_unauthorized);

	Suite *s = suite_create("oauth");
	suite_add_tcase(s, bearer);
	suite_add_tcase(s, introspect);
	suite_add_tcase(s, jwt);
	suite_add_tcase(s, metadata);
	suite_add_tcase(s, metrics);

	return oidc_test_suite_run(s);
}
