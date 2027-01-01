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

#include "test_handle.h"

/* build an HS256-signed id_token signed with the symmetric key derived from the provider's
 * client_secret, with the standard claims that oidc_proto_validate_idtoken requires */
char *e2e_sign_idtoken_hs256(request_rec *r, const char *issuer, const char *client_id, const char *sub,
			     const char *nonce, const char *secret) {
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	ck_assert_ptr_nonnull(jwk);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(pool, "HS256");
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(issuer));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string(client_id));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string(sub));
	oidc_json_object_set_new(jwt->payload.value.json, "nonce", oidc_json_string(nonce));
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_object_set_new(jwt->payload.value.json, "exp", oidc_json_integer(now + 600));
	/* keep payload.iss / .sub / .iat / .exp in sync with the JSON for the validator */
	jwt->payload.iss = apr_pstrdup(pool, issuer);
	jwt->payload.sub = apr_pstrdup(pool, sub);
	jwt->payload.iat = now;
	jwt->payload.exp = now + 600;

	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/* build a state cookie for an implicit/hybrid flow; the extra knobs (prompt,
 * original_method, issuer) parameterize the negative-path variants */
char *e2e_implicit_state_cookie_mode(request_rec *r, oidc_cfg_t *cfg, const char *response_type,
				     const char *response_mode, const char *nonce, const char *prompt,
				     const char *original_method, const char *issuer) {
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, nonce);
	oidc_proto_state_set_state(ps, "s1");
	oidc_proto_state_set_issuer(ps, issuer ? issuer : "https://idp.example.com");
	oidc_proto_state_set_original_url(ps, "https://www.example.com/protected/index.html");
	oidc_proto_state_set_original_method(ps, original_method ? original_method : OIDC_METHOD_GET);
	oidc_proto_state_set_response_type(ps, response_type);
	oidc_proto_state_set_response_mode(ps, response_mode);
	if (prompt)
		oidc_proto_state_set_prompt(ps, prompt);
	oidc_proto_state_set_auth_request_params(ps, "custom=param");
	oidc_proto_state_set_path_scope(ps, "openid profile");
	oidc_proto_state_set_timestamp_now(ps);

	char *fingerprint = oidc_state_browser_fingerprint(r, cfg, nonce);
	char *cookie = oidc_proto_state_to_cookie(r, cfg, ps);
	const char *cookie_name = oidc_state_cookie_name(r, fingerprint);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "foo=bar; %s=%s; baz=zot", cookie_name, cookie));
	oidc_proto_state_destroy(ps);
	return fingerprint;
}

char *e2e_implicit_state_cookie(request_rec *r, oidc_cfg_t *cfg, const char *response_type, const char *nonce,
				const char *prompt, const char *original_method, const char *issuer) {
	return e2e_implicit_state_cookie_mode(r, cfg, response_type, OIDC_PROTO_RESPONSE_MODE_QUERY, nonce, prompt,
					      original_method, issuer);
}

/* point OIDCMetadataDir at a fresh empty temp dir so oidc_discovery_response
 * takes the resolve-issuer (non-static) code path */
void e2e_discovery_set_empty_metadata_dir(request_rec *r) {
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));
}

/* prepare a POST body the way oidc_http_read_post_params expects it */
void e2e_post_body(request_rec *r, const char *body) {
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->args = apr_pstrdup(r->pool, body);
	r->remaining = (apr_size_t)_oidc_strlen(body);
}

/* log "sub" in with an id_token that carries "sid" (none when NULL) and return the stored session */
oidc_session_t *e2e_login_session(request_rec *r, oidc_cfg_t *cfg, oidc_provider_t *provider, const char *sub,
				  const char *sid) {
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->payload.sub = apr_pstrdup(r->pool, sub);
	jwt->payload.exp = apr_time_sec(apr_time_now()) + 3600;
	if (sid != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "sid", oidc_json_string(sid));
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	oidc_auth_response_t response = {
	    .remote_user = sub,
	    .id_token = "idt",
	    .id_token_jwt = jwt,
	    .access_token = "AT",
	    .access_token_type = "Bearer",
	    .expires_in = 600,
	    .scope = "openid",
	    .state = "st",
	    .original_url = "https://www.example.com/protected/",
	};
	ck_assert_int_eq(oidc_response_save_in_session(r, cfg, session, provider, &response), TRUE);
	oidc_jose_jwt_destroy(jwt);
	return session;
}

apr_byte_t e2e_session_cached(request_rec *r, const char *uuid) {
	char *v = NULL;
	oidc_cache_get_session(r, uuid, &v);
	return (v != NULL) ? TRUE : FALSE;
}

/* the Set-Cookie headers of the response that set or clear the session cookie */
int e2e_session_cookies_set(request_rec *r) {
	const char *prefix = apr_psprintf(r->pool, "%s=", oidc_cfg_dir_cookie_get(r));
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	const apr_table_entry_t *elts = (const apr_table_entry_t *)h->elts;
	int n = 0;
	for (int i = 0; i < h->nelts; i++)
		if ((_oidc_strcmp(elts[i].key, "Set-Cookie") == 0) &&
		    (_oidc_strncmp(elts[i].val, prefix, _oidc_strlen(prefix)) == 0))
			n++;
	return n;
}

/* (re-)populate the session fields that oidc_handle_existing_session consumes; the
 * logout/authenticate error actions kill the session so each sub-scenario re-seeds it */
void existing_session_seed(request_rec *r, oidc_session_t *session, apr_byte_t with_issuer) {
	session->remote_user = apr_pstrdup(r->pool, "alice");
	if (with_issuer)
		oidc_session_set_issuer(r, session, "https://idp.example.com");
	/* must match the current host so oidc_session_check_cookie_domain passes */
	oidc_session_set_cookie_domain(r, session, "www.example.com");
	/* keep the session within its maximum duration */
	oidc_session_set_session_expires(r, session, apr_time_now() + apr_time_from_sec(3600));
}

int main(void) {
	Suite *s = suite_create("handle");

	oidc_test_handle_authz(s);
	oidc_test_handle_check_session(s);
	oidc_test_handle_content(s);
	oidc_test_handle_discovery(s);
	oidc_test_handle_dpop(s);
	oidc_test_handle_existing_session(s);
	oidc_test_handle_hooks(s);
	oidc_test_handle_info(s);
	oidc_test_handle_jwks(s);
	oidc_test_handle_logout(s);
	oidc_test_handle_pass(s);
	oidc_test_handle_provider(s);
	oidc_test_handle_redirect_uri(s);
	oidc_test_handle_redirect_url(s);
	oidc_test_handle_refresh(s);
	oidc_test_handle_request(s);
	oidc_test_handle_request_uri(s);
	oidc_test_handle_response(s);
	oidc_test_handle_revoke(s);
	oidc_test_handle_userinfo(s);

	return oidc_test_suite_run(s);
}
