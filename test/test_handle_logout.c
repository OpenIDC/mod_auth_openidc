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

/* handle/logout.c: RP-initiated, front-channel and back-channel logout */

#include "test_handle.h"

/*
 * Tests for handle/logout.c — drive oidc_logout and oidc_logout_request
 * through the local-logout, front-channel and backchannel branches that
 * the existing test_logout_request doesn't reach.
 */

START_TEST(test_handle_logout_op_request_with_id_token_hint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* configure end_session_endpoint + seed the session with an id_token + issuer so
	 * oidc_logout_build_op_request injects id_token_hint into the OP request URL */
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_idtoken(r, session, "stored-id-token-jwt-here");
	oidc_cfg_provider_end_session_endpoint_set(r->pool, provider, "https://idp.example.com/endsession");

	r->args = "logout=https%3A%2F%2Fwww.example.com%2Floggedout";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	/* the resulting URL must contain the end_session_endpoint, the post_logout_redirect_uri
	 * and an id_token_hint that round-trips through oidc_http_url_encode */
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/endsession?") != NULL,
		      "must redirect to the end_session_endpoint");
	ck_assert_msg(_oidc_strstr(loc, "id_token_hint=stored-id-token-jwt-here") != NULL,
		      "must propagate the id_token_hint from the session");
	ck_assert_msg(_oidc_strstr(loc, "post_logout_redirect_uri=https%3A%2F%2Fwww.example.com%2Floggedout") != NULL,
		      "must url-encode and append the post_logout_redirect_uri");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_op_request_no_session_no_extra_params) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* end_session_endpoint configured, session has no idtoken (empty session) and no
	 * logout_request_params on the provider => the redirect URL has only the
	 * post_logout_redirect_uri appended */
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_cfg_provider_end_session_endpoint_set(r->pool, provider, "https://idp.example.com/endsession?fixed=1");

	r->args = "logout=https%3A%2F%2Fwww.example.com%2Floggedout";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	/* end_session_endpoint already contains '?' so the next param must be appended with '&' */
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/endsession?fixed=1&"
					"post_logout_redirect_uri=https%3A%2F%2Fwww.example.com%2Floggedout") != NULL,
		      "Location must preserve existing query and use '&' as the separator: got %s", loc);
	/* no id_token_hint and no logout_request_params should land here */
	ck_assert_msg(_oidc_strstr(loc, "id_token_hint=") == NULL, "no id_token_hint expected");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_local_no_return_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no ?logout= and no end_session_endpoint configured => local-logout HTML response */
	r->args = "";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/*
 * a logout request is handled without a session and removes the session cookie, which for OIDCSessionType
 * "client-cookie" is a chunked one: the counter cookie that such a request sends along must not make it write
 * a Set-Cookie header for each of the chunks that it announces
 */
START_TEST(test_handle_logout_client_cookie_chunk_count_out_of_bounds) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	int set_cookies = 0;

	c->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s_chunks=100", oidc_cfg_dir_cookie_get(r)));
	oidc_session_load(r, &session);
	ck_assert_ptr_null(session->remote_user);

	r->args = "logout=get";
	ck_assert_int_eq(oidc_logout(r, c, session), OK);

	/* the session cookie and its counter are removed, and that is all */
	const apr_array_header_t *h = apr_table_elts(r->err_headers_out);
	const apr_table_entry_t *elts = (const apr_table_entry_t *)h->elts;
	for (int i = 0; i < h->nelts; i++)
		if (_oidc_strcmp(elts[i].key, "Set-Cookie") == 0)
			set_cookies++;
	ck_assert_int_eq(set_cookies, 2);

	c->session_type = OIDC_SESSION_TYPE_SERVER_CACHE;
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_local_with_return_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* return URL pointing to our hostname is accepted by the open-redirect guard */
	r->args = "logout=https%3A%2F%2Fwww.example.com%2Flogged-out";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	ck_assert_table_str(r->headers_out, "Location", "https://www.example.com/logged-out");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_invalid_return_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a return URL on a different host is rejected as a potential open redirect */
	r->args = "logout=https%3A%2F%2Fevil.example.com%2Foops";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_ne(rc, HTTP_MOVED_TEMPORARILY);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_request_no_url_no_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* direct entry: no session, no URL => "Logged Out" HTML page */
	int rc = oidc_logout_request(r, c, session, NULL, FALSE);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_request_frontchannel_get) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* front-channel "get" style: spec-compliant iframe logout; OP supplies sid+iss */
	r->args = "logout=get&sid=session-id&iss=https%3A%2F%2Fidp.example.com";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);
	/* the recommended caching headers must be emitted */
	const char *cc = apr_table_get(r->err_headers_out, "Cache-Control");
	ck_assert_ptr_nonnull(cc);
	ck_assert_msg(_oidc_strstr(cc, "no-cache") != NULL, "front-channel logout must set no-cache");

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_request_frontchannel_img) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* "img" style returns a transparent pixel rather than an HTML body */
	r->args = "logout=img";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/* build a backchannel-logout JWT with the spec-required events claim, HS256-signed
 * with the given symmetric secret (default: NULL events claim is omitted, default:
 * NULL nonce claim is omitted) */
/* the _ex form additionally allows omitting the spec-required "jti" (pass NULL) and "iat"
 * (pass with_iat = FALSE), so the validation of those can be tested; the plain form below
 * keeps the signature its ten callers use */
static char *e2e_sign_backchannel_logout_jwt_ex(request_rec *r, const char *iss, const char *aud, const char *sub,
						const char *jti, apr_byte_t with_events, apr_byte_t with_nonce,
						apr_byte_t with_iat, const char *secret) {
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	ck_assert_ptr_nonnull(jwk);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(pool, "HS256");
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string(iss));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string(aud));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string(sub));
	if (jti != NULL)
		oidc_json_object_set_new(jwt->payload.value.json, "jti", oidc_json_string(jti));
	apr_time_t now = apr_time_sec(apr_time_now());
	if (with_iat)
		oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	if (with_events) {
		oidc_json_t *events = oidc_json_object();
		oidc_json_object_set_new(events, "http://schemas.openid.net/event/backchannel-logout",
					 oidc_json_object());
		oidc_json_object_set_new(jwt->payload.value.json, "events", events);
	}
	if (with_nonce)
		oidc_json_object_set_new(jwt->payload.value.json, "nonce", oidc_json_string("n1"));
	jwt->payload.iss = apr_pstrdup(pool, iss);
	jwt->payload.sub = apr_pstrdup(pool, sub);
	if (with_iat)
		jwt->payload.iat = now;

	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

static char *e2e_sign_backchannel_logout_jwt(request_rec *r, const char *iss, const char *aud, const char *sub,
					     const char *jti, apr_byte_t with_events, apr_byte_t with_nonce,
					     const char *secret) {
	return e2e_sign_backchannel_logout_jwt_ex(r, iss, aud, sub, jti, with_events, with_nonce, TRUE, secret);
}

/* wrap a compact JWT string in a symmetric JWE (A256KW/A256GCM) using a key derived from the secret the
 * same way the module derives its decryption key, so it round-trips through oidc_logout_backchannel_parse_jwt */
static char *e2e_encrypt_symmetric(request_rec *r, const char *plaintext, const char *secret) {
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, oidc_jose_alg2keysize("A256KW"),
							OIDC_JOSE_ALG_SHA256, TRUE, &jwk),
			 TRUE);
	ck_assert_ptr_nonnull(jwk);

	oidc_jwt_t *jwe = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwe->header.alg = apr_pstrdup(pool, "A256KW");
	jwe->header.enc = apr_pstrdup(pool, "A256GCM");
	char *cser = NULL;
	ck_assert_int_eq(oidc_jose_jwe_encrypt(pool, jwe, jwk, plaintext, (int)_oidc_strlen(plaintext), &cser, &err),
			 TRUE);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwe);
	return cser;
}

START_TEST(test_handle_logout_backchannel_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice", "jti-1",
							   TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);
	/* the recommended caching headers should have been emitted */
	const char *cc = apr_table_get(r->err_headers_out, "Cache-Control");
	ck_assert_ptr_nonnull(cc);

	oidc_session_free(r, session);
}
END_TEST

/* a sid/sub index entry can outlive the session entry it points to (superseded login, cache
 * eviction): a back-channel logout for it must still succeed and clear the index, and must not
 * hand an untouched (uninitialized) session struct to oidc_session_extract */
START_TEST(test_handle_logout_backchannel_dangling_sid_index) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* index "alice" to a session uuid that has no entry behind it */
	const char *sid = oidc_response_make_sid_iss_unique(r, "alice", "https://idp.example.com");
	ck_assert_int_eq(oidc_cache_set_sub(r, sid, "no-such-session-uuid", apr_time_now() + apr_time_from_sec(60)),
			 TRUE);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-dangling", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	/* the dangling index entry must be gone */
	char *uuid = NULL;
	oidc_cache_get_sub(r, sid, &uuid);
	ck_assert_ptr_null(uuid);

	oidc_session_free(r, session);
}
END_TEST

/* a logout token missing a claim that OpenID Connect Back-Channel Logout 1.0 section 2.4
 * makes REQUIRED must be rejected: "iat" is what bounds replay, and "jti" is what makes a
 * replay detectable at all */
static void e2e_backchannel_logout_missing_claim(const char *jti, apr_byte_t with_iat) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt_ex(r, "https://idp.example.com", "client_id", "alice", jti,
							      TRUE, FALSE, with_iat, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	ck_assert_int_eq(oidc_logout(r, c, session), HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}

START_TEST(test_handle_logout_backchannel_missing_iat) {
	e2e_backchannel_logout_missing_claim("jti-no-iat", FALSE);
}
END_TEST

START_TEST(test_handle_logout_backchannel_missing_jti) {
	e2e_backchannel_logout_missing_claim(NULL, TRUE);
}
END_TEST

START_TEST(test_handle_logout_backchannel_encrypted) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* Decrypt an HS256 logout token before its provider is known using the client-secret-derived key. */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-enc", TRUE, FALSE, secret);
	char *logout_jwe = e2e_encrypt_symmetric(r, logout_jwt, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwe));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_by_sub) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* create and persist a session indexed by a real "sid" AND (back-channel logout enabled) by "sub" */
	const char *uuid = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, iss);
	oidc_session_set_session_expires(r, session, session->expiry);
	session->sid = oidc_response_make_sid_iss_unique(r, "real-sid", iss);
	session->sub = oidc_response_make_sid_iss_unique(r, "alice-sub", iss);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	/* a back-channel logout token carrying only "sub" must locate the session via the secondary index */
	char *logout_jwt =
	    e2e_sign_backchannel_logout_jwt(r, iss, "client_id", "alice-sub", "jti-by-sub", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	/* the session and BOTH of its cache index entries are now gone */
	char *v = NULL;
	oidc_cache_get_session(r, uuid, &v);
	ck_assert_ptr_null(v);
	oidc_cache_get_sid(r, oidc_response_make_sid_iss_unique(r, "real-sid", iss), &v);
	ck_assert_ptr_null(v);
	oidc_cache_get_sub(r, oidc_response_make_sid_iss_unique(r, "alice-sub", iss), &v);
	ck_assert_ptr_null(v);

	oidc_session_free(r, session);
}
END_TEST

/* an unauthenticated front-channel logout request, i.e. one that carries no session */
static void e2e_frontchannel_logout(request_rec *r, oidc_cfg_t *c, const char *sid, const char *iss) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	r->args = apr_psprintf(r->pool, "logout=get&sid=%s&iss=%s", oidc_http_url_encode(r, sid),
			       oidc_http_url_encode(r, iss));
	ck_assert_int_eq(oidc_logout(r, c, session), OK);
	oidc_session_free(r, session);
}

static int e2e_backchannel_logout(request_rec *r, oidc_cfg_t *c, const char *iss, const char *sub, const char *jti,
				  const char *secret) {
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, iss, "client_id", sub, jti, TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	apr_table_set(r->subprocess_env, "OIDC_REDIRECT_URI_REQUEST", "backchannel");
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	int rc = oidc_logout(r, c, session);
	oidc_session_free(r, session);
	return rc;
}

/*
 * front-channel logout is unauthenticated: naming a user's (often guessable) sub as the "sid" must not
 * terminate that user's session, whether the sub is indexed because back-channel logout is enabled or
 * because the id_token carried no sid
 */
START_TEST(test_handle_logout_frontchannel_cannot_reach_sub_index) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);

	oidc_session_t *carol = e2e_login_session(r, c, provider, "carol@example.com", NULL);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));
	oidc_session_t *alice = e2e_login_session(r, c, provider, "alice@example.com", "alice-sid");
	ck_assert_ptr_nonnull(alice->sub);

	e2e_frontchannel_logout(r, c, "alice@example.com", iss);
	ck_assert_int_eq(e2e_session_cached(r, alice->uuid), TRUE);
	e2e_frontchannel_logout(r, c, "carol@example.com", iss);
	ck_assert_int_eq(e2e_session_cached(r, carol->uuid), TRUE);

	/* the sid itself does terminate the session, and clears its sub index too */
	e2e_frontchannel_logout(r, c, "alice-sid", iss);
	ck_assert_int_eq(e2e_session_cached(r, alice->uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_sub(r, alice->sub, &v);
	ck_assert_ptr_null(v);

	oidc_session_free(r, carol);
	oidc_session_free(r, alice);
}
END_TEST

/* a sub-only back-channel logout token terminates a session whose id_token carried no sid, also
 * without back-channel logout being advertised */
START_TEST(test_handle_logout_backchannel_by_sub_without_sid_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	oidc_session_t *carol = e2e_login_session(r, c, provider, "carol", NULL);
	ck_assert_int_eq(e2e_session_cached(r, carol->uuid), TRUE);

	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "carol", "jti-no-sid-claim", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, carol->uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_sub(r, carol->sub, &v);
	ck_assert_ptr_null(v);

	oidc_session_free(r, carol);
}
END_TEST

/* a session created by an earlier version has its sub index entry in the sid section; a sub-only
 * back-channel logout token must still find it */
START_TEST(test_handle_logout_backchannel_by_sub_legacy_index) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	const char *uuid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
	const char *legacy = oidc_response_make_sid_iss_unique(r, "dave", iss);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "dave");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, iss);
	oidc_session_set_session_expires(r, session, session->expiry);
	session->sid = apr_pstrdup(r->pool, legacy);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "dave", "jti-legacy-index", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_sid(r, legacy, &v);
	ck_assert_ptr_null(v);

	oidc_session_free(r, session);
}
END_TEST

/*
 * the sub index is shared by the sessions of a user and points to the latest one: a logout by the sid of an earlier
 * session must leave it to that one, or a logout token that carries only the sub no longer finds it; and the
 * response to a back-channel logout, which goes to the provider, sets no session cookie (a front-channel one comes
 * from the browser, and clears its cookie)
 */
START_TEST(test_handle_logout_by_sid_keeps_sub_index_of_newer_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *earlier = e2e_login_session(r, c, provider, "erin", "erin-sid-1");
	oidc_session_t *later = e2e_login_session(r, c, provider, "erin", "erin-sid-2");
	char *v = NULL;
	oidc_cache_get_sub(r, later->sub, &v);
	ck_assert_ptr_nonnull(v);
	ck_assert_str_eq(v, later->uuid);

	e2e_frontchannel_logout(r, c, "erin-sid-1", iss);
	ck_assert_int_eq(e2e_session_cached(r, earlier->uuid), FALSE);
	ck_assert_int_eq(e2e_session_cached(r, later->uuid), TRUE);
	v = NULL;
	oidc_cache_get_sub(r, later->sub, &v);
	ck_assert_msg((v != NULL) && (_oidc_strcmp(v, later->uuid) == 0),
		      "the sub index of the later session was removed with the earlier one");

	/* the provider's request carries no cookies of the browser, which the fixture's request has */
	apr_table_unset(r->headers_in, "Cookie");
	apr_table_clear(r->err_headers_out);
	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "erin", "jti-sub-of-later", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, later->uuid), FALSE);
	ck_assert_msg(e2e_session_cookies_set(r) == 0, "a session cookie was set: %s",
		      apr_table_get(r->err_headers_out, "Set-Cookie"));

	oidc_session_free(r, earlier);
	oidc_session_free(r, later);
}
END_TEST

/* a copy of the stored session as a request loads it that is still working with it */
static oidc_session_t *e2e_session_in_flight(request_rec *r, oidc_cfg_t *c, const char *uuid) {
	oidc_session_t *z = apr_pcalloc(r->pool, sizeof(oidc_session_t));
	ck_assert_int_eq(oidc_session_load_cache_by_uuid(r, c, uuid, z), TRUE);
	ck_assert_int_eq(oidc_session_extract(r, z), TRUE);
	return z;
}

/*
 * discussion #1405: a back-channel logout that removes a session while a request on another worker is still
 * working with it, e.g. refreshing its access token, is not undone when that request stores the session; a
 * revocation is not either
 */
START_TEST(test_handle_logout_backchannel_not_undone_by_request_in_flight) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *session = e2e_login_session(r, c, provider, "gina", "gina-sid");
	oidc_session_t *in_flight = e2e_session_in_flight(r, c, session->uuid);
	apr_table_unset(r->headers_in, "Cookie");
	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "gina", "jti-in-flight", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, session->uuid), FALSE);

	oidc_session_set_access_token(r, in_flight, "AT-refreshed");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_msg(e2e_session_cached(r, session->uuid) == FALSE,
		      "the back-channel logout was undone by a request that was using the session");
	oidc_session_free(r, in_flight);
	oidc_session_free(r, session);

	session = e2e_login_session(r, c, provider, "gina", "gina-sid-2");
	in_flight = e2e_session_in_flight(r, c, session->uuid);
	r->args = apr_psprintf(r->pool, "revoke_session=%s", session->uuid);
	ck_assert_int_eq(oidc_revoke_session(r, c), OK);
	oidc_session_set_access_token(r, in_flight, "AT-refreshed");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_msg(e2e_session_cached(r, session->uuid) == FALSE,
		      "the revocation was undone by a request that was using the session");
	oidc_session_free(r, in_flight);
	oidc_session_free(r, session);
}
END_TEST

/*
 * a back-channel logout of a session that has expired by its own account while the cache still has it: it is removed
 * as any other, and the response, which goes to the provider, sets no cookie
 */
START_TEST(test_handle_logout_backchannel_expired_session_sets_no_cookie) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *session = e2e_login_session(r, c, provider, "ivan", "ivan-sid");
	char *s_json = NULL;
	ck_assert_int_eq(oidc_cache_get_session(r, session->uuid, &s_json), TRUE);
	ck_assert_ptr_nonnull(s_json);
	json_error_t err;
	json_t *json = json_loads(s_json, 0, &err);
	ck_assert_ptr_nonnull(json);
	ck_assert_ptr_nonnull(json_object_get(json, "e"));
	ck_assert_int_eq(json_object_set_new(json, "e", json_integer(1)), 0);
	char *s_expired = json_dumps(json, JSON_COMPACT);
	ck_assert_ptr_nonnull(s_expired);
	ck_assert_int_eq(oidc_cache_set_session(r, session->uuid, s_expired, apr_time_now() + apr_time_from_sec(3600)),
			 TRUE);
	free(s_expired);
	json_decref(json);

	apr_table_unset(r->headers_in, "Cookie");
	apr_table_clear(r->err_headers_out);
	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "ivan", "jti-expired", secret), OK);
	ck_assert_int_eq(e2e_session_cached(r, session->uuid), FALSE);
	ck_assert_msg(e2e_session_cookies_set(r) == 0, "a back-channel logout of an expired session set a cookie: %s",
		      apr_table_get(r->err_headers_out, "Set-Cookie"));

	oidc_session_free(r, session);
}
END_TEST

/*
 * a back-channel logout of a session that the cache has lost, e.g. evicted, but that a request is still working with:
 * the index entry says that there was such a session, so it leaves the marker of its removal all the same, and that
 * request does not store it again
 */
START_TEST(test_handle_logout_backchannel_of_evicted_session_not_undone) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *session = e2e_login_session(r, c, provider, "judy", "judy-sid");
	oidc_session_t *in_flight = e2e_session_in_flight(r, c, session->uuid);
	ck_assert_int_eq(oidc_cache_set_session(r, session->uuid, NULL, 0), TRUE);

	apr_table_unset(r->headers_in, "Cookie");
	ck_assert_int_eq(e2e_backchannel_logout(r, c, iss, "judy", "jti-evicted", secret), OK);

	oidc_session_set_access_token(r, in_flight, "AT-refreshed");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_msg(e2e_session_cached(r, session->uuid) == FALSE,
		      "the back-channel logout of an evicted session was undone by a request that was using it");

	oidc_session_free(r, in_flight);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_missing_events_claim) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* JWT signs and verifies, but no events claim => spec violation => BAD_REQUEST */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice", "jti-2",
							   FALSE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_nonce_claim_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* a logout token containing a "nonce" claim is rejected per OIDC backchannel spec */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice", "jti-3",
							   TRUE, TRUE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_no_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* POST to the backchannel endpoint without a logout_token => BAD_REQUEST */
	r->args = "logout=backchannel";
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->remaining = 0;
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_get_method_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* a GET to the backchannel endpoint cannot carry POST parameters => BAD_REQUEST */
	r->args = "logout=backchannel";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_unsigned_rejected) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an alg "none" logout token parses but must be rejected as unsigned */
	const char *logout_jwt = "eyJhbGciOiJub25lIn0."
				 "eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsInN1YiI6ImFsaWNlIn0.";
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_unknown_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	/* metadata-driven multi-provider setup: an unknown issuer does not fall
	 * back to the static provider but fails to resolve */
	c->metadata_dir = apr_pstrdup(r->pool, "/no-such-metadata-dir");

	/* a valid signature but an issuer no provider is configured for */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://unknown.example.org", "client_id", "alice",
							   "jti-unknown-iss", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* a logout token without an "iss" claim, which anyone can send since the provider is looked up before the
 * signature is verified, is refused: with OIDCMetadataDir the lookup dereferenced the missing issuer */
START_TEST(test_handle_logout_backchannel_no_issuer_metadata_dir) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	c->metadata_dir = apr_pstrdup(r->pool, "/no-such-metadata-dir");

	/* {"alg":"HS256"} . {} . <any signature>, and one where "iss" is not a string */
	static const char *const tokens[] = {"eyJhbGciOiJIUzI1NiJ9.e30.AA", "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOjEyM30.AA"};
	for (size_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++) {
		char *body = apr_psprintf(r->pool, "logout_token=%s", tokens[i]);
		e2e_post_body(r, body);
		r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
		r->remaining = (apr_size_t)_oidc_strlen(r->args);
		ck_assert_int_eq(oidc_logout(r, c, session), HTTP_BAD_REQUEST);
	}

	/* the same lookup by any other caller without an issuer finds no provider */
	ck_assert_ptr_null(oidc_provider_for_issuer(r, c, NULL, FALSE));

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_alg_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	/* the provider is pinned to RS256 id_tokens: an HS256 logout token must be refused */
	oidc_cfg_provider_id_token_signed_response_alg_set(r->pool, provider, "RS256");

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-alg-mismatch", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_bad_signature) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_cfg_provider_client_secret_set(r->pool, provider, "the-real-client-secret-0123456789");

	/* signed with a different secret than the provider's client secret */
	char *logout_jwt =
	    e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice", "jti-bad-sig", TRUE,
					    FALSE, "a-completely-different-secret-0123456789");
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_backchannel_no_sub_no_sid) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* verifies fine but carries neither a "sub" nor a "sid" claim */
	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", NULL,
							   "jti-no-sub-sid", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_frontchannel_no_iss_static_provider) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* an Entra-ID-style front-channel logout carrying a sid but no iss: the
	 * statically configured provider is used as a fallback */
	r->args = "logout=get&sid=some-unknown-sid";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_frontchannel_accept_png_pixel) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* "get" style logout with an Accept header preferring image/png yields the
	 * transparent pixel (prepped into request state for the content handler) */
	apr_table_set(r->headers_in, "Accept", "image/png");
	r->args = "logout=get";
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

/*
 * An unauthenticated front-channel logout clears local state without revoking tokens. The later
 * authenticated logout is the positive control for the mock server's single request.
 */
START_TEST(test_handle_logout_frontchannel_by_sid_does_not_revoke) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = oidc_cfg_provider_issuer_get(provider);

	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_revocation_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* Bound the positive-control POST so an unexpected earlier revocation fails quickly. */
	ck_assert_ptr_null(
	    oidc_cmd_http_timeout_long_set(oidc_test_cmd_get(OIDCHTTPTimeoutLong), NULL, "1", "1", "0:500"));

	/* create and persist a session indexed by sid, holding a token that could be revoked */
	const char *uuid = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
	oidc_session_t *stored = NULL;
	oidc_session_load(r, &stored);
	stored->uuid = apr_pstrdup(r->pool, uuid);
	stored->remote_user = apr_pstrdup(r->pool, "alice");
	stored->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, stored, iss);
	oidc_session_set_session_expires(r, stored, stored->expiry);
	oidc_session_set_refresh_token(r, stored, "RT-victim");
	stored->sid = oidc_response_make_sid_iss_unique(r, "fc-sid", iss);
	ck_assert_int_eq(oidc_session_save(r, stored, OIDC_SESSION_SAVE_NEW), TRUE);

	/* the incoming front-channel request itself carries no session */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	r->args = apr_psprintf(r->pool, "logout=get&sid=fc-sid&iss=%s", oidc_http_url_encode(r, iss));
	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, OK);

	/* the stored session is gone */
	char *v = NULL;
	oidc_cache_get_session(r, uuid, &v);
	ck_assert_ptr_null(v);
	oidc_session_free(r, session);

	/* a logout that does carry the session may revoke, and is what the server captures */
	oidc_session_t *owner = NULL;
	oidc_session_load(r, &owner);
	owner->remote_user = apr_pstrdup(r->pool, "bob");
	oidc_session_set_issuer(r, owner, iss);
	oidc_session_set_refresh_token(r, owner, "RT-owner");
	r->args = NULL;
	ck_assert_int_eq(oidc_logout_request(r, c, owner, NULL, TRUE), OK);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_ptr_nonnull(cap);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "token=RT-owner") != NULL,
		      "the authenticated logout must be the one that revokes: got %s", cap->body);
	ck_assert_msg(_oidc_strstr(cap->body, "RT-victim") == NULL,
		      "an unauthenticated front-channel logout must not revoke the session's tokens: got %s",
		      cap->body);

	oidc_test_http_server_stop(srv);
	oidc_session_free(r, owner);
	oidc_session_free(r, stored);
}
END_TEST

/* seed a fresh session that qualifies for the revoke-on-logout branch */
static oidc_session_t *e2e_revocable_session(request_rec *r, const oidc_provider_t *provider) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_refresh_token(r, session, "RT-neg");
	return session;
}

/* token revocation negative paths: no issuer in the session, disabled via env
 * var, a failing token endpoint auth setup and an unreachable endpoint */
START_TEST(test_handle_logout_revoke_tokens_negatives) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;

	/* 1: no issuer in the session so no provider can be resolved */
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_refresh_token(r, session, "RT-neg");
	ck_assert_int_eq(oidc_logout_request(r, c, session, NULL, TRUE), OK);
	oidc_session_free(r, session);

	/* 2: revocation disabled through the environment variable */
	session = e2e_revocable_session(r, provider);
	oidc_cfg_provider_revocation_endpoint_url_set(r->pool, provider, "https://idp.example.com/revoke");
	apr_table_set(r->subprocess_env, "OIDC_DONT_REVOKE_TOKENS_BEFORE_LOGOUT", "1");
	ck_assert_int_eq(oidc_logout_request(r, c, session, NULL, TRUE), OK);
	apr_table_unset(r->subprocess_env, "OIDC_DONT_REVOKE_TOKENS_BEFORE_LOGOUT");
	oidc_session_free(r, session);

	/* 3: a token endpoint auth method that cannot be satisfied (no client keys) */
	session = e2e_revocable_session(r, provider);
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(r->pool, c, provider, "private_key_jwt"));
	ck_assert_int_eq(oidc_logout_request(r, c, session, NULL, TRUE), OK);
	oidc_cfg_provider_token_endpoint_auth_set(r->pool, c, provider, "client_secret_basic");
	oidc_session_free(r, session);

	/* 4: an unreachable revocation endpoint makes the revocation call fail with a warning */
	session = e2e_revocable_session(r, provider);
	int free_port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(free_port, 0);
	oidc_cfg_provider_revocation_endpoint_url_set(r->pool, provider,
						      apr_psprintf(r->pool, "http://127.0.0.1:%d/revoke", free_port));
	ck_assert_int_eq(oidc_logout_request(r, c, session, NULL, TRUE), OK);
	oidc_session_free(r, session);
}
END_TEST

/* an unparsable logout token is rejected outright */
START_TEST(test_handle_logout_backchannel_garbage_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	char *body = "logout_token=this-is-not-a-jwt";
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* replaying the same jti is caught by the replay cache */
START_TEST(test_handle_logout_backchannel_jti_replay) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-replayed", TRUE, FALSE, secret);
	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));

	oidc_session_load(r, &session);
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);
	ck_assert_int_eq(oidc_logout(r, c, session), OK);
	oidc_session_free(r, session);

	/* the exact same token again: the jti is in the replay cache now */
	oidc_session_load(r, &session);
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);
	ck_assert_int_eq(oidc_logout(r, c, session), HTTP_BAD_REQUEST);
	oidc_session_free(r, session);
}
END_TEST

/* a back-channel logout request that repeats the logout_token is rejected, not silently last-wins */
START_TEST(test_handle_logout_backchannel_duplicate_logout_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", "alice",
							   "jti-dup", TRUE, FALSE, secret);
	char *enc = oidc_http_url_encode(r, logout_jwt);
	char *body = apr_psprintf(r->pool, "logout_token=%s&logout_token=%s", enc, enc);
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	ck_assert_int_eq(oidc_logout(r, c, session), HTTP_BAD_REQUEST);
	oidc_session_free(r, session);
}
END_TEST

/* a cache backend that errors only on the jti section, so the surrounding sid/session lookups still
 * work and the fail-open behaviour can be observed in isolation */
static const oidc_cache_t *e2e_jti_passthrough_impl = NULL;
static int e2e_jti_cache_failure_mode = 0; /* 1 = fail the jti-section get, 2 = fail the jti-section set */

static apr_byte_t e2e_jti_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	if ((e2e_jti_cache_failure_mode == 1) && (_oidc_strcmp(section, OIDC_CACHE_SECTION_JTI) == 0)) {
		*value = NULL;
		return FALSE;
	}
	return e2e_jti_passthrough_impl->get(r, section, key, value);
}

static apr_byte_t e2e_jti_cache_set(request_rec *r, const char *section, const char *key, const char *value,
				    apr_time_t expiry) {
	if ((e2e_jti_cache_failure_mode == 2) && (_oidc_strcmp(section, OIDC_CACHE_SECTION_JTI) == 0))
		return FALSE;
	return e2e_jti_passthrough_impl->set(r, section, key, value, expiry);
}

static oidc_cache_t e2e_jti_failure_cache = {"jti-section-failure", 1,	 NULL, NULL, e2e_jti_cache_get,
					     e2e_jti_cache_set,	    NULL};

/* JTI cache errors fail open without preventing back-channel logout from clearing the sid index. */
START_TEST(test_handle_logout_backchannel_jti_cache_errors_fail_open) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_cache_t *old_impl = (oidc_cache_t *)c->cache.impl;
	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	for (int mode = 1; mode <= 2; mode++) {
		const char *sub = apr_psprintf(r->pool, "alice-%d", mode);
		oidc_session_t *session = NULL;
		oidc_session_load(r, &session);

		/* a sub index pointing at a (dangling) session uuid, so the logout has real work to do */
		const char *sid = oidc_response_make_sid_iss_unique(r, sub, "https://idp.example.com");
		ck_assert_int_eq(
		    oidc_cache_set_sub(r, sid, "no-such-session-uuid", apr_time_now() + apr_time_from_sec(60)), TRUE);

		char *logout_jwt = e2e_sign_backchannel_logout_jwt(r, "https://idp.example.com", "client_id", sub,
								   apr_psprintf(r->pool, "jti-cache-error-%d", mode),
								   TRUE, FALSE, secret);
		char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
		e2e_post_body(r, body);
		r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
		r->remaining = (apr_size_t)_oidc_strlen(r->args);

		e2e_jti_passthrough_impl = old_impl;
		e2e_jti_cache_failure_mode = mode;
		c->cache.impl = &e2e_jti_failure_cache;
		ck_assert_int_eq(oidc_logout(r, c, session), OK);
		c->cache.impl = old_impl;
		e2e_jti_cache_failure_mode = 0;

		/* the logout still ran to completion and cleared the sub index */
		char *uuid = NULL;
		oidc_cache_get_sub(r, sid, &uuid);
		ck_assert_ptr_null(uuid);

		oidc_session_free(r, session);
	}
}
END_TEST

/* an events claim without the back-channel logout member object is rejected */
START_TEST(test_handle_logout_backchannel_events_wrong_member) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	const char *secret = "backchannel-logout-shared-secret-XYZ";
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	/* like e2e_sign_backchannel_logout_jwt but with an events object lacking the blogout key */
	apr_pool_t *pool = r->pool;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(pool, "HS256");
	oidc_json_object_set_new(jwt->payload.value.json, "iss", oidc_json_string("https://idp.example.com"));
	oidc_json_object_set_new(jwt->payload.value.json, "aud", oidc_json_string("client_id"));
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	oidc_json_object_set_new(jwt->payload.value.json, "jti", oidc_json_string("jti-wrong-events"));
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_json_object_set_new(jwt->payload.value.json, "iat", oidc_json_integer(now));
	oidc_json_t *events = oidc_json_object();
	oidc_json_object_set_new(events, "http://schemas.openid.net/event/some-other-event", oidc_json_object());
	oidc_json_object_set_new(jwt->payload.value.json, "events", events);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.sub = apr_pstrdup(pool, "alice");
	jwt->payload.iat = now;
	ck_assert_int_eq(oidc_jose_jwt_sign(pool, jwt, jwk, FALSE, &err), TRUE);
	char *logout_jwt = oidc_jose_jwt_serialize(pool, jwt, &err);
	ck_assert_ptr_nonnull(logout_jwt);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);

	char *body = apr_psprintf(r->pool, "logout_token=%s", oidc_http_url_encode(r, logout_jwt));
	e2e_post_body(r, body);
	r->args = apr_pstrcat(r->pool, "logout=backchannel&", body, NULL);
	r->remaining = (apr_size_t)_oidc_strlen(r->args);

	int rc = oidc_logout(r, c, session);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);

	oidc_session_free(r, session);
}
END_TEST

/* refreshing the id_token_hint before logout fails soft when the token endpoint is unusable */
START_TEST(test_handle_logout_op_request_refresh_hint_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_idtoken(r, session, "stored-id-token-jwt-here");
	oidc_cfg_provider_end_session_endpoint_set(r->pool, provider, "https://idp.example.com/endsession");
	apr_table_set(r->subprocess_env, "OIDC_REFRESH_TOKENS_BEFORE_LOGOUT", "1");

	r->args = "logout=https%3A%2F%2Fwww.example.com%2Floggedout";
	int rc = oidc_logout(r, c, session);
	apr_table_unset(r->subprocess_env, "OIDC_REFRESH_TOKENS_BEFORE_LOGOUT");
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	/* the refresh failed (no refresh token, no token endpoint) so no id_token_hint is sent */
	ck_assert_msg(_oidc_strstr(loc, "id_token_hint=") == NULL, "no id_token_hint after failed refresh: got %s",
		      loc);

	oidc_session_free(r, session);
}
END_TEST

/*
 * Additional tests for handle/logout.c — drive oidc_logout_revoke_tokens
 * by configuring a revocation endpoint pointing to the loopback HTTP
 * server and verifying the POST body that lands on the server.
 */

START_TEST(test_handle_logout_revoke_tokens) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_revocation_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* session must have a remote_user (so the revoke branch runs) and an issuer
	 * matching the static provider so oidc_provider_from_session resolves it */
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_refresh_token(r, session, "RT-revoke");

	int rc = oidc_logout_request(r, c, session, NULL, TRUE);
	ck_assert_int_eq(rc, OK);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_ptr_nonnull(cap);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "token=RT-revoke") != NULL,
		      "revocation POST must include the refresh token: got %s", cap->body);
	ck_assert_msg(_oidc_strstr(cap->body, "token_type_hint=refresh_token") != NULL,
		      "revocation POST must hint refresh_token as the token type");

	oidc_test_http_server_stop(srv);
	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_handle_logout_revoke_tokens_no_endpoint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* no revocation_endpoint URL => oidc_logout_revoke_tokens early-returns silently */
	session->remote_user = apr_pstrdup(r->pool, "alice");
	oidc_session_set_issuer(r, session, oidc_cfg_provider_issuer_get(provider));
	oidc_session_set_refresh_token(r, session, "RT-x");

	int rc = oidc_logout_request(r, c, session, NULL, TRUE);
	ck_assert_int_eq(rc, OK);

	oidc_session_free(r, session);
}
END_TEST

void oidc_test_handle_logout(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "logout", 0);
	tcase_add_test(tc, test_handle_logout_local_no_return_url);
	tcase_add_test(tc, test_handle_logout_client_cookie_chunk_count_out_of_bounds);
	tcase_add_test(tc, test_handle_logout_local_with_return_url);
	tcase_add_test(tc, test_handle_logout_invalid_return_url);
	tcase_add_test(tc, test_handle_logout_request_no_url_no_session);
	tcase_add_test(tc, test_handle_logout_request_frontchannel_get);
	tcase_add_test(tc, test_handle_logout_request_frontchannel_img);
	tcase_add_test(tc, test_handle_logout_backchannel_no_token);
	tcase_add_test(tc, test_handle_logout_backchannel_happy_path);
	tcase_add_test(tc, test_handle_logout_backchannel_dangling_sid_index);
	tcase_add_test(tc, test_handle_logout_backchannel_missing_iat);
	tcase_add_test(tc, test_handle_logout_backchannel_missing_jti);
	tcase_add_test(tc, test_handle_logout_backchannel_encrypted);
	tcase_add_test(tc, test_handle_logout_backchannel_by_sub);
	tcase_add_test(tc, test_handle_logout_backchannel_by_sub_without_sid_claim);
	tcase_add_test(tc, test_handle_logout_backchannel_by_sub_legacy_index);
	tcase_add_test(tc, test_handle_logout_frontchannel_cannot_reach_sub_index);
	tcase_add_test(tc, test_handle_logout_by_sid_keeps_sub_index_of_newer_session);
	tcase_add_test(tc, test_handle_logout_backchannel_not_undone_by_request_in_flight);
	tcase_add_test(tc, test_handle_logout_backchannel_expired_session_sets_no_cookie);
	tcase_add_test(tc, test_handle_logout_backchannel_of_evicted_session_not_undone);
	tcase_add_test(tc, test_handle_logout_backchannel_missing_events_claim);
	tcase_add_test(tc, test_handle_logout_backchannel_nonce_claim_rejected);
	tcase_add_test(tc, test_handle_logout_op_request_with_id_token_hint);
	tcase_add_test(tc, test_handle_logout_op_request_no_session_no_extra_params);
	tcase_add_test(tc, test_handle_logout_revoke_tokens);
	tcase_add_test(tc, test_handle_logout_revoke_tokens_no_endpoint);
	tcase_add_test(tc, test_handle_logout_backchannel_get_method_rejected);
	tcase_add_test(tc, test_handle_logout_backchannel_unsigned_rejected);
	tcase_add_test(tc, test_handle_logout_backchannel_unknown_issuer);
	tcase_add_test(tc, test_handle_logout_backchannel_no_issuer_metadata_dir);
	tcase_add_test(tc, test_handle_logout_backchannel_alg_mismatch);
	tcase_add_test(tc, test_handle_logout_backchannel_bad_signature);
	tcase_add_test(tc, test_handle_logout_backchannel_no_sub_no_sid);
	tcase_add_test(tc, test_handle_logout_frontchannel_no_iss_static_provider);
	tcase_add_test(tc, test_handle_logout_frontchannel_accept_png_pixel);
	tcase_add_test(tc, test_handle_logout_frontchannel_by_sid_does_not_revoke);
	tcase_add_test(tc, test_handle_logout_revoke_tokens_negatives);
	tcase_add_test(tc, test_handle_logout_op_request_refresh_hint_fails);
	tcase_add_test(tc, test_handle_logout_backchannel_garbage_token);
	tcase_add_test(tc, test_handle_logout_backchannel_jti_replay);
	tcase_add_test(tc, test_handle_logout_backchannel_duplicate_logout_token);
	tcase_add_test(tc, test_handle_logout_backchannel_jti_cache_errors_fail_open);
	tcase_add_test(tc, test_handle_logout_backchannel_events_wrong_member);
}
