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

/* helper: wire the introspection endpoint to point at the test server and disable TLS validation */
void e2e_set_introspection_endpoint(oidc_cfg_t *cfg, const char *url) {
	cmd_parms *cmd_ep = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpoint);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_url_set(cmd_ep, NULL, url));
	cmd_parms *cmd_ssl = oidc_test_cmd_get(OIDCOAuthSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_oauth_ssl_validate_server_set(cmd_ssl, NULL, "Off"));
	(void)cfg;
}

/* build an HS256-signed JWT access token with the raw shared secret as key */
char *e2e_sign_jwt_access_token_hs256(request_rec *r, const char *secret, int exp_offset_secs) {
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
const char *e2e_setup_jwt_validation(request_rec *r, oidc_cfg_t *cfg) {
	const char *secret = "0123456789abcdef0123456789abcdef";
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthVerifySharedKeys);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_shared_keys_set(cmd, NULL, secret));
	oidc_cfg_provider_client_secret_set(r->pool, oidc_cfg_provider_get(cfg), secret);
	apr_table_unset(r->headers_in, OIDC_HTTP_HDR_AUTHORIZATION);
	return secret;
}

/* build an HS256-signed JWT access token with an optional "aud" claim (a string or an array, of which
 * this takes over the caller's reference) and an optional "iss" claim; pass exp_offset_secs == 0 to
 * omit "exp" */
char *e2e_sign_jwt_access_token_claims(request_rec *r, const char *secret, int exp_offset_secs, oidc_json_t *aud,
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

/*
 * Cross-vhost cache binding: a second vhost inherits the test server's cache and crypto passphrase
 * by merging, but configures its own verifier; a validation result cached by one verifier must
 * never satisfy another.
 */

/* create the per-server config of a second vhost on which directives can be set with e2e_vhost_cmd */
server_rec *e2e_vhost_create(request_rec *r) {
	server_rec *s = apr_pmemdup(r->pool, r->server, sizeof(server_rec));
	s->module_config = apr_pcalloc(r->pool, sizeof(void *) * (auth_openidc_module.module_index + 1));
	ap_set_module_config(s->module_config, &auth_openidc_module, oidc_cfg_server_create(r->pool, s));
	return s;
}

cmd_parms *e2e_vhost_cmd(server_rec *s, const char *primitive) {
	cmd_parms *cmd = oidc_test_cmd_get(primitive);
	cmd->server = s;
	return cmd;
}

/* merge the vhost config onto the test server's, as Apache does for a <VirtualHost> */
oidc_cfg_t *e2e_vhost_merge(request_rec *r, oidc_cfg_t *base, server_rec *s) {
	return oidc_cfg_server_merge(r->pool, base, ap_get_module_config(s->module_config, &auth_openidc_module));
}

/*
 * Tests for oidc_oauth_check_userid that do not depend on how a token is validated: a request without a token,
 * a request to the redirect URI and a sub-request.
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

int main(void) {
	Suite *s = suite_create("oauth");

	TCase *c = oidc_test_tcase(s, "oauth", 0);
	tcase_add_test(c, test_oauth_check_userid_no_token);
	tcase_add_test(c, test_oauth_check_userid_options_no_token);
	tcase_add_test(c, test_oauth_check_userid_redirect_uri_jwks);
	tcase_add_test(c, test_oauth_check_userid_redirect_uri_remove_at_cache);
	tcase_add_test(c, test_oauth_check_userid_subrequest);

	oidc_test_oauth_bearer(s);
	oidc_test_oauth_introspect(s);
	oidc_test_oauth_jwt(s);
	oidc_test_oauth_metadata(s);
	oidc_test_oauth_metrics(s);

	return oidc_test_suite_run(s);
}
