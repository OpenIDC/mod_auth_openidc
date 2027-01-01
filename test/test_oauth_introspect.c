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

#include "test_oauth.h"

#include "cfg/cfg_int.h"

/*
 * Tests for oidc_oauth_check_userid — drive the introspection path against
 * the loopback HTTP server and cover the inactive-token failure mode; the
 * no-token one is in test_oauth.c.
 */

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

/* a merged vhost config that introspects at url with the given OIDCOAuthSSLValidateServer */
static oidc_cfg_t *e2e_vhost_introspecting(request_rec *r, oidc_cfg_t *base, const char *url, const char *validate) {
	server_rec *s = e2e_vhost_create(r);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_introspection_endpoint_url_set(e2e_vhost_cmd(s, OIDCOAuthIntrospectionEndpoint), NULL, url));
	ck_assert_ptr_null(
	    oidc_cmd_oauth_ssl_validate_server_set(e2e_vhost_cmd(s, OIDCOAuthSSLValidateServer), NULL, validate));
	return e2e_vhost_merge(r, base, s);
}

/*
 * what an authorization server said of a token to a vhost that does not validate that server must not satisfy a
 * vhost on the same cache that does: it asks the server itself, as does any vhost for which the server is
 * validated in another way. Vhosts that validate it in the same way share the answer.
 */
START_TEST(test_oauth_check_userid_introspection_cached_other_validation) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);

	/* the server says that the token is active to the first request, and that it is not to the second */
	int exp_ts = (int)apr_time_sec(apr_time_now()) + 3600;
	const oidc_test_http_response_t resps[] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"active\":true,\"sub\":\"alice\",\"exp\":%d}", exp_ts)},
	    {.status_code = 200, .content_type = "application/json", .body = "{\"active\":false}"},
	};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resps, 2);
	ck_assert_ptr_nonnull(srv);
	const char *url = oidc_test_http_server_url(srv, r->pool);
	oidc_cfg_t *unvalidating = e2e_vhost_introspecting(r, cfg, url, "Off");
	oidc_cfg_t *validating = e2e_vhost_introspecting(r, cfg, url, "On");

	ck_assert_int_eq(oidc_oauth_check_userid(r, unvalidating, "AT-UNVALIDATED-AS"), OK);
	ck_assert_str_eq(r->user, "alice");

	/* another vhost that does not validate the server either goes by that answer: the server would say that
	 * the token is not active */
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, e2e_vhost_introspecting(r, cfg, url, "Off"), "AT-UNVALIDATED-AS"),
			 OK);
	ck_assert_str_eq(r->user, "alice");

	/* the one that validates it does not: it asks the server */
	r->user = NULL;
	ck_assert_int_eq(oidc_oauth_check_userid(r, validating, "AT-UNVALIDATED-AS"), HTTP_UNAUTHORIZED);
	ck_assert_ptr_null(r->user);
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	oidc_test_http_server_stop(srv);

	/* nor does one that validates it against other CA certificates than those of the system */
	char *old_path = validating->ca_bundle_path;
	const char *system_key = oidc_oauth_cache_key(r, validating, "AT-UNVALIDATED-AS");
	validating->ca_bundle_path = apr_pstrdup(r->pool, "/etc/ssl/ca.pem");
	ck_assert_str_ne(oidc_oauth_cache_key(r, validating, "AT-UNVALIDATED-AS"), system_key);
	validating->ca_bundle_path = old_path;

	/* remove the entry: the cache outlives this test */
	ck_assert_int_eq(
	    oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, unvalidating, "AT-UNVALIDATED-AS"), NULL, 0), TRUE);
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

void oidc_test_oauth_introspect(Suite *s) {
	TCase *c = oidc_test_tcase(s, "introspect", 30);
	tcase_add_test(c, test_oauth_check_userid_introspection_active);
	tcase_add_test(c, test_oauth_check_userid_introspection_client_assertion_aud);
	tcase_add_test(c, test_oauth_check_userid_introspection_inactive);
	tcase_add_test(c, test_oauth_check_userid_introspection_error_response);
	tcase_add_test(c, test_oauth_check_userid_introspection_cached);
	tcase_add_test(c, test_oauth_check_userid_introspection_cached_other_endpoint);
	tcase_add_test(c, test_oauth_check_userid_introspection_cached_other_validation);
	tcase_add_test(c, test_oauth_check_userid_introspection_cached_jwt_vhost);
	tcase_add_test(c, test_oauth_check_userid_introspection_mandatory_real_expiry);
	tcase_add_test(c, test_oauth_check_userid_introspection_get_bearer);
	tcase_add_test(c, test_oauth_expiry_claim_variants);
	tcase_add_test(c, test_oauth_introspection_cache_negatives);
	tcase_add_test(c, test_oauth_introspection_active_claim_variants);
	tcase_add_test(c, test_oauth_introspection_endpoint_unreachable);
	tcase_add_test(c, test_oauth_introspection_pingfederate_shape);
}
