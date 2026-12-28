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
 * DISCLAIMER OF WARRANTIES:
 *
 * THE SOFTWARE PROVIDED HEREUNDER IS PROVIDED ON AN "AS IS" BASIS, WITHOUT
 * ANY WARRANTIES OR REPRESENTATIONS EXPRESS, IMPLIED OR STATUTORY; INCLUDING,
 * WITHOUT LIMITATION, WARRANTIES OF QUALITY, PERFORMANCE, NONINFRINGEMENT,
 * MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE.  NOR ARE THERE ANY
 * WARRANTIES CREATED BY A COURSE OR DEALING, COURSE OF PERFORMANCE OR TRADE
 * USAGE.  FURTHERMORE, THERE ARE NO WARRANTIES THAT THE SOFTWARE WILL MEET
 * YOUR NEEDS OR BE FREE FROM ERRORS, OR THAT THE OPERATION OF THE SOFTWARE
 * WILL BE UNINTERRUPTED.  IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

/* proto/response.c: the authorization response, one handler for each flow */

#include "test_proto.h"

START_TEST(test_proto_response_is_post_and_redirect) {
	request_rec *r = oidc_test_request_get();

	r->method_number = M_POST;
	ck_assert_msg(oidc_proto_response_is_post(r) == TRUE, "POST method must be detected");
	ck_assert_msg(oidc_proto_response_is_redirect(r) == FALSE,
		      "POST method must not be classified as a redirect response");

	r->method_number = M_GET;
	r->args = "state=abc&foo=bar";
	ck_assert_msg(oidc_proto_response_is_redirect(r) == FALSE,
		      "GET without id_token or code must not be a redirect response");
	ck_assert_msg(oidc_proto_response_is_post(r) == FALSE, "GET method must not be detected as POST");

	r->args = "code=abc123&state=xyz";
	ck_assert_msg(oidc_proto_response_is_redirect(r) == TRUE,
		      "GET with code parameter must be classified as a redirect response");

	r->args = "id_token=eyJ.x.y&state=xyz";
	ck_assert_msg(oidc_proto_response_is_redirect(r) == TRUE,
		      "GET with id_token parameter must be classified as a redirect response");
}
END_TEST

/* plain code flow where the token endpoint fails to return an access token:
 * the code-response validation must reject the response */
START_TEST(test_proto_response_code_missing_access_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"id_token\":\"dummy\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-code");
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "query", &jwt), FALSE);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_proto_state_destroy(ps);
}
END_TEST

/*
 * Hybrid/implicit fragment-flow handlers. The id_token must carry a valid
 * nonce plus, depending on the flow, valid c_hash (over the code) and at_hash
 * (over the access token) claims.
 */

/* the left-most half of the SHA-256 hash of a value, base64url-encoded, as
 * used by the c_hash/at_hash id_token claims for an HS256-signed id_token */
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
static char *e2e_hybrid_idtoken(request_rec *r, const char *secret, const char *nonce, const char *code,
				const char *access_token, apr_byte_t sign) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);

	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, sign ? "HS256" : "none");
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

	if (sign)
		ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

static char *e2e_sign_hybrid_idtoken(request_rec *r, const char *secret, const char *nonce, const char *code,
				     const char *access_token) {
	return e2e_hybrid_idtoken(r, secret, nonce, code, access_token, TRUE);
}

/* common setup for the hybrid tests: client secret, PKCE off, unique nonce */
static oidc_proto_state_t *e2e_make_hybrid_proto_state(request_rec *r, oidc_cfg_t *c, const char *response_type,
						       const char *nonce, const char *secret) {
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "none"));
	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_state_set_response_type(ps, response_type);
	oidc_proto_state_set_nonce(ps, nonce);
	return ps;
}

/* "code id_token": the id_token comes from the authorization response (with a
 * valid c_hash) and the access token from the token endpoint */
START_TEST(test_proto_response_code_idtoken_happy) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "hybrid-flow-shared-secret-code-idtoken";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code id_token", "nonce-hybrid-ci", secret);

	/* the token endpoint returns the access token; the id_token it also
	 * returns is dropped with a warning since the flow carries its own */
	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-HYBRID-1\",\"token_type\":\"Bearer\","
						  "\"id_token\":\"dropped\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-hybrid-code");
	apr_table_setn(params, OIDC_PROTO_ID_TOKEN,
		       e2e_sign_hybrid_idtoken(r, secret, "nonce-hybrid-ci", "the-hybrid-code", NULL));
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(oidc_proto_response_code_idtoken(r, c, ps, provider, params, "fragment", &jwt), TRUE);
	ck_assert_ptr_nonnull(jwt);
	ck_assert_str_eq(apr_table_get(params, OIDC_PROTO_ACCESS_TOKEN), "AT-HYBRID-1");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

/* the authorization response parameters of a plain code flow, with an optional "iss" parameter */
static apr_table_t *e2e_code_response_params(request_rec *r, const char *code, const char *iss) {
	apr_table_t *params = apr_table_make(r->pool, 3);
	apr_table_setn(params, OIDC_PROTO_CODE, code);
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");
	if (iss != NULL)
		apr_table_setn(params, OIDC_PROTO_ISS, iss);
	return params;
}

/*
 * RFC 9207: with OIDCProviderResponseRequireIss On, an authorization response without an "iss" parameter is refused
 * before its code is redeemed, i.e. the code is never sent to the token endpoint
 */
START_TEST(test_proto_response_code_iss_required) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "code-flow-shared-secret-require-iss";
	const char *nonce = "nonce-require-iss";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code", nonce, secret);
	ck_assert_ptr_null(oidc_cfg_provider_response_require_iss_set(r->pool, provider, 1));
	ck_assert_int_eq(oidc_proto_profile_response_require_iss_get(provider), 1);

	/* scripted for exactly one token request: the one of the response that carries the "iss" */
	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body =
		apr_psprintf(r->pool, "{\"access_token\":\"AT-ISS-1\",\"token_type\":\"Bearer\",\"id_token\":\"%s\"}",
			     e2e_sign_hybrid_idtoken(r, secret, nonce, NULL, "AT-ISS-1"))};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	/* no "iss": refused without contacting the token endpoint */
	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider,
						  e2e_code_response_params(r, "code-without-iss", NULL), "query", &jwt),
			 FALSE);
	ck_assert_ptr_null(jwt);

	/* with the configured issuer it is accepted, which also proves that the token request above was never made:
	 * the server would otherwise have served its single response already */
	ck_assert_int_eq(oidc_proto_response_code(
			     r, c, ps, provider,
			     e2e_code_response_params(r, "code-with-iss", "https://idp.example.com"), "query", &jwt),
			 TRUE);
	ck_assert_ptr_nonnull(jwt);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	ck_assert_ptr_nonnull(_oidc_strstr(oidc_test_http_server_wait(srv)->body, "code=code-with-iss"));
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

/*
 * an authorization response that does not fit the request is refused before its code is redeemed: the token
 * endpoint is scripted for the one response that fits, which then succeeds
 */
START_TEST(test_proto_response_code_mismatch_refused_before_redeeming) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "code-flow-shared-secret-mismatch";
	const char *nonce = "nonce-mismatch";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code", nonce, secret);
	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body =
		apr_psprintf(r->pool, "{\"access_token\":\"AT-MM-1\",\"token_type\":\"Bearer\",\"id_token\":\"%s\"}",
			     e2e_sign_hybrid_idtoken(r, secret, nonce, NULL, "AT-MM-1"))};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_jwt_t *jwt = NULL;
	apr_table_t *params = NULL;

	/* another issuer (RFC 9207) */
	params = e2e_code_response_params(r, "code-iss", "https://wrong.example.com");
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "query", &jwt), FALSE);
	/* another client */
	params = e2e_code_response_params(r, "code-client-id", NULL);
	apr_table_setn(params, OIDC_PROTO_CLIENT_ID, "another-client");
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "query", &jwt), FALSE);
	/* another response mode */
	params = e2e_code_response_params(r, "code-mode", NULL);
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "fragment", &jwt), FALSE);
	/* no code */
	params = e2e_code_response_params(r, "code-none", NULL);
	apr_table_unset(params, OIDC_PROTO_CODE);
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "query", &jwt), FALSE);
	/* tokens that the code flow does not return from the authorization endpoint */
	params = e2e_code_response_params(r, "code-id-token", NULL);
	apr_table_setn(params, OIDC_PROTO_ID_TOKEN, "an-id-token");
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "query", &jwt), FALSE);
	params = e2e_code_response_params(r, "code-access-token", NULL);
	apr_table_setn(params, OIDC_PROTO_ACCESS_TOKEN, "an-access-token");
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "query", &jwt), FALSE);
	ck_assert_ptr_null(jwt);

	/* the response that fits */
	params = e2e_code_response_params(r, "code-fits", "https://idp.example.com");
	apr_table_setn(params, OIDC_PROTO_CLIENT_ID, oidc_cfg_provider_client_id_get(provider));
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "query", &jwt), TRUE);
	ck_assert_ptr_nonnull(jwt);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	ck_assert_ptr_nonnull(_oidc_strstr(oidc_test_http_server_wait(srv)->body, "code=code-fits"));
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

/* the token request of the code flow carries the grant type, the code, the redirect URI and, with PKCE, the code
 * verifier; the state only with OIDCMetadataDir, where it tells the providers apart */
START_TEST(test_proto_response_code_token_request) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "code-flow-shared-secret-token-request";
	const char *nonce = "nonce-token-request";
	const char *verifier = "the-code-verifier-0123456789-0123456789-0123";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code", nonce, secret);
	ck_assert_ptr_null(oidc_cfg_provider_pkce_set(r->pool, provider, "S256"));
	oidc_proto_state_set_pkce_state(ps, verifier);
	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body =
		apr_psprintf(r->pool, "{\"access_token\":\"AT-TR-1\",\"token_type\":\"Bearer\",\"id_token\":\"%s\"}",
			     e2e_sign_hybrid_idtoken(r, secret, nonce, NULL, "AT-TR-1"))};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(
	    oidc_proto_response_code(r, c, ps, provider, e2e_code_response_params(r, "code-tr", NULL), "query", &jwt),
	    TRUE);

	const char *body = oidc_test_http_server_wait(srv)->body;
	ck_assert_ptr_nonnull(_oidc_strstr(body, "grant_type=authorization_code"));
	ck_assert_ptr_nonnull(_oidc_strstr(body, "code=code-tr"));
	ck_assert_ptr_nonnull(_oidc_strstr(body, "redirect_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F"));
	ck_assert_ptr_nonnull(_oidc_strstr(body, apr_pstrcat(r->pool, "code_verifier=", verifier, NULL)));
	ck_assert_msg(_oidc_strstr(body, "state=") == NULL, "%s", body);

	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

typedef apr_byte_t (*e2e_response_handler_t)(request_rec *, const oidc_cfg_t *, const oidc_proto_state_t *,
					     const oidc_provider_t *, apr_table_t *, const char *, oidc_jwt_t **);

/* the authorization response of a hybrid or implicit flow, with the given id_token in it */
static apr_table_t *e2e_front_channel_params(request_rec *r, apr_byte_t with_code, const char *id_token,
					     apr_byte_t with_access_token, const char *iss) {
	apr_table_t *params = apr_table_make(r->pool, 8);
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");
	if (with_code)
		apr_table_setn(params, OIDC_PROTO_CODE, "the-front-code");
	if (id_token != NULL)
		apr_table_setn(params, OIDC_PROTO_ID_TOKEN, id_token);
	if (with_access_token) {
		apr_table_setn(params, OIDC_PROTO_ACCESS_TOKEN, "FRONT-AT");
		apr_table_setn(params, OIDC_PROTO_TOKEN_TYPE, "Bearer");
	}
	if (iss != NULL)
		apr_table_setn(params, OIDC_PROTO_ISS, iss);
	/* what only the token endpoint returns */
	apr_table_setn(params, OIDC_PROTO_REFRESH_TOKEN, "FRONT-RT");
	return params;
}

/*
 * the authorization response of a hybrid or implicit flow is refused in another response mode, or without "iss"
 * when OIDCProviderResponseRequireIss is On, before its code is redeemed, and when its id_token does not carry
 * the hash of its access token; of the one that fits, what only the token endpoint returns is not taken from it
 */
START_TEST(test_proto_response_front_channel_flows) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *iss = "https://idp.example.com";
	const struct {
		const char *response_type;
		e2e_response_handler_t handler;
		apr_byte_t code;	   /* a code, redeemed at the token endpoint */
		apr_byte_t front_id_token; /* an id_token in the authorization response */
		apr_byte_t front_at;	   /* an access token in the authorization response */
	} flows[] = {
	    {"code id_token", oidc_proto_response_code_idtoken, TRUE, TRUE, FALSE},
	    {"code token", oidc_proto_response_code_token, TRUE, FALSE, TRUE},
	    {"code id_token token", oidc_proto_response_code_idtoken_token, TRUE, TRUE, TRUE},
	    {"id_token token", oidc_proto_response_idtoken_token, FALSE, TRUE, TRUE},
	    {"id_token", oidc_proto_response_idtoken, FALSE, TRUE, FALSE},
	};

	ck_assert_ptr_null(oidc_cfg_provider_response_require_iss_set(r->pool, provider, 1));

	for (size_t i = 0; i < sizeof(flows) / sizeof(flows[0]); i++) {
		const char *rt = flows[i].response_type;
		const char *secret = apr_psprintf(r->pool, "front-channel-flow-secret-%d-0123456789", (int)i);
		const char *nonce = apr_psprintf(r->pool, "nonce-front-%d", (int)i);
		const char *code = flows[i].code ? "the-front-code" : NULL;
		const char *at = flows[i].front_at ? "FRONT-AT" : NULL;
		oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, rt, nonce, secret);
		const char *id_token =
		    flows[i].front_id_token ? e2e_sign_hybrid_idtoken(r, secret, nonce, code, at) : NULL;
		oidc_test_http_server_t *srv = NULL;
		oidc_jwt_t *jwt = NULL;
		/* the server reads it when the token request comes in, after the block that starts the server: it has
		 * to live until the server is stopped at the end of this iteration */
		oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json"};

		/* scripted for one token request: the one of the response that fits */
		if (flows[i].code) {
			resp.body = flows[i].front_id_token
					? "{\"access_token\":\"BACK-AT\",\"token_type\":\"Bearer\"}"
					: apr_psprintf(r->pool,
						       "{\"access_token\":\"BACK-AT\",\"token_type\":\"Bearer\","
						       "\"id_token\":\"%s\"}",
						       e2e_sign_hybrid_idtoken(r, secret, nonce, NULL, "BACK-AT"));
			srv = oidc_test_http_server_start(r->pool, &resp);
			ck_assert_ptr_nonnull(srv);
			oidc_cfg_provider_token_endpoint_url_set(r->pool, provider,
								 oidc_test_http_server_url(srv, r->pool));
			oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
		}

		ck_assert_msg(
		    flows[i].handler(r, c, ps, provider,
				     e2e_front_channel_params(r, flows[i].code, id_token, flows[i].front_at, iss),
				     "query", &jwt) == FALSE,
		    "%s: accepted in the query", rt);
		ck_assert_msg(
		    flows[i].handler(r, c, ps, provider,
				     e2e_front_channel_params(r, flows[i].code, id_token, flows[i].front_at, NULL),
				     "fragment", &jwt) == FALSE,
		    "%s: accepted without iss", rt);

		/* an unsigned id_token, with the hashes of the code and the access token, under a nonce of its own:
		 * the code flow takes one only from the token endpoint */
		if (flows[i].front_id_token) {
			const char *other_nonce = apr_psprintf(r->pool, "nonce-front-unsigned-%d", (int)i);
			oidc_proto_state_t *other = e2e_make_hybrid_proto_state(r, c, rt, other_nonce, secret);
			ck_assert_msg(flows[i].handler(r, c, other, provider,
						       e2e_front_channel_params(
							   r, flows[i].code,
							   e2e_hybrid_idtoken(r, secret, other_nonce, code, at, FALSE),
							   flows[i].front_at, iss),
						       "fragment", &jwt) == FALSE,
				      "%s: accepted an unsigned id_token", rt);
			oidc_proto_state_destroy(other);
			oidc_jose_jwt_destroy(jwt);
			jwt = NULL;
		}

		/* an id_token with the hash of another access token, under a nonce of its own: it is parsed */
		if (flows[i].front_id_token && flows[i].front_at) {
			const char *other_nonce = apr_psprintf(r->pool, "nonce-front-other-%d", (int)i);
			oidc_proto_state_t *other = e2e_make_hybrid_proto_state(r, c, rt, other_nonce, secret);
			ck_assert_msg(
			    flows[i].handler(r, c, other, provider,
					     e2e_front_channel_params(
						 r, flows[i].code,
						 e2e_sign_hybrid_idtoken(r, secret, other_nonce, code, "ANOTHER-AT"),
						 flows[i].front_at, iss),
					     "fragment", &jwt) == FALSE,
			    "%s: accepted with the at_hash of another access token", rt);
			oidc_proto_state_destroy(other);
			/* that one is left to the caller to destroy, as oidc_response_flows does */
			oidc_jose_jwt_destroy(jwt);
			jwt = NULL;
		}

		apr_table_t *params = e2e_front_channel_params(r, flows[i].code, id_token, flows[i].front_at, iss);
		ck_assert_msg(flows[i].handler(r, c, ps, provider, params, "fragment", &jwt) == TRUE, "%s: refused",
			      rt);
		ck_assert_ptr_nonnull(jwt);
		ck_assert_msg(apr_table_get(params, OIDC_PROTO_REFRESH_TOKEN) == NULL,
			      "%s: front-channel refresh token", rt);

		if (srv != NULL) {
			ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
			oidc_test_http_server_stop(srv);
		}
		oidc_jose_jwt_destroy(jwt);
		oidc_proto_state_destroy(ps);
	}
}
END_TEST

/*
 * code flow: the tokens that the token endpoint returns are checked against each other, and what the front channel
 * carries besides the code is not taken: the token endpoint is scripted for the responses in this order
 */
START_TEST(test_proto_response_code_token_response_checked) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "code-flow-shared-secret-token-response-checked";

	/* each attempt has a nonce of its own: a nonce that was seen before is refused as a replay, whatever else
	 * may be wrong with the response; and none that another test uses, since a cache that is not shm keeps
	 * them across tests */
	oidc_test_http_response_t resps[4] = {
	    /* an at_hash of another access token */
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\",\"id_token\":\"%s\"}",
				  e2e_sign_hybrid_idtoken(r, secret, "nonce-tr-1", NULL, "AT-OTHER"))},
	    /* a c_hash of another code */
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"access_token\":\"AT-2\",\"token_type\":\"Bearer\",\"id_token\":\"%s\"}",
				  e2e_sign_hybrid_idtoken(r, secret, "nonce-tr-2", "code-other", "AT-2"))},
	    /* no access token */
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"token_type\":\"Bearer\",\"id_token\":\"%s\"}",
				  e2e_sign_hybrid_idtoken(r, secret, "nonce-tr-3", NULL, NULL))},
	    /* all is well */
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool,
				  "{\"access_token\":\"AT-4\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
				  "\"scope\":\"openid email\",\"id_token\":\"%s\"}",
				  e2e_sign_hybrid_idtoken(r, secret, "nonce-tr-4", "code-4", "AT-4"))}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resps, 4);
	ck_assert_ptr_nonnull(srv);
	oidc_proto_state_t *ps[4];
	for (int i = 0; i < 4; i++)
		ps[i] = e2e_make_hybrid_proto_state(r, c, "code", apr_psprintf(r->pool, "nonce-tr-%d", i + 1), secret);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_jwt_t *jwt = NULL;

	for (int i = 0; i < 3; i++) {
		ck_assert_msg(
		    oidc_proto_response_code(r, c, ps[i], provider,
					     e2e_code_response_params(r, apr_psprintf(r->pool, "code-%d", i + 1), NULL),
					     "query", &jwt) == FALSE,
		    "token response %d was accepted", i + 1);
		ck_assert_ptr_null(jwt);
	}

	/* a refresh token, a scope and an expiry in the front channel are dropped, those of the token endpoint taken */
	apr_table_t *params = e2e_code_response_params(r, "code-4", NULL);
	apr_table_setn(params, OIDC_PROTO_REFRESH_TOKEN, "injected");
	apr_table_setn(params, OIDC_PROTO_SCOPE, "admin");
	apr_table_setn(params, OIDC_PROTO_EXPIRES_IN, "999999");
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps[3], provider, params, "query", &jwt), TRUE);
	ck_assert_ptr_nonnull(jwt);
	ck_assert_str_eq(apr_table_get(params, OIDC_PROTO_ACCESS_TOKEN), "AT-4");
	ck_assert_str_eq(apr_table_get(params, OIDC_PROTO_TOKEN_TYPE), "Bearer");
	ck_assert_str_eq(apr_table_get(params, OIDC_PROTO_EXPIRES_IN), "3600");
	ck_assert_str_eq(apr_table_get(params, OIDC_PROTO_SCOPE), "openid email");
	ck_assert_ptr_null(apr_table_get(params, OIDC_PROTO_REFRESH_TOKEN));

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 4);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	for (int i = 0; i < 4; i++)
		oidc_proto_state_destroy(ps[i]);
}
END_TEST

/* "code id_token": an id_token whose c_hash is not that of the code is refused before the code is redeemed */
START_TEST(test_proto_response_code_idtoken_c_hash_checked) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "hybrid-flow-shared-secret-c-hash-checked";

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-CH\",\"token_type\":\"Bearer\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_proto_state_t *ps1 = e2e_make_hybrid_proto_state(r, c, "code id_token", "nonce-ch-1", secret);
	oidc_proto_state_t *ps2 = e2e_make_hybrid_proto_state(r, c, "code id_token", "nonce-ch-2", secret);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_jwt_t *jwt = NULL;

	apr_table_t *params = e2e_code_response_params(r, "the-code", NULL);
	apr_table_setn(params, OIDC_PROTO_ID_TOKEN,
		       e2e_sign_hybrid_idtoken(r, secret, "nonce-ch-1", "another-code", NULL));
	ck_assert_int_eq(oidc_proto_response_code_idtoken(r, c, ps1, provider, params, "fragment", &jwt), FALSE);
	ck_assert_ptr_null(jwt);

	params = e2e_code_response_params(r, "the-code", NULL);
	apr_table_setn(params, OIDC_PROTO_ID_TOKEN, e2e_sign_hybrid_idtoken(r, secret, "nonce-ch-2", "the-code", NULL));
	ck_assert_int_eq(oidc_proto_response_code_idtoken(r, c, ps2, provider, params, "fragment", &jwt), TRUE);
	ck_assert_ptr_nonnull(jwt);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps1);
	oidc_proto_state_destroy(ps2);
}
END_TEST

/* an unsigned (alg=none) id_token for the hybrid tests, with the c_hash of a code */
static char *e2e_unsigned_idtoken(request_rec *r, const char *nonce, const char *code) {
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "none");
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
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwt_destroy(jwt);
	return cser;
}

/*
 * an unsigned id_token is accepted from the token endpoint in the code flow only (OpenID Connect Core 1.0 section
 * 3.1.3.7 item 6): one in the authorization response of a hybrid flow is refused, before the code is redeemed
 */
START_TEST(test_proto_response_unsigned_idtoken_code_flow_only) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "flow-shared-secret-unsigned-id-token";

	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = apr_psprintf(r->pool, "{\"access_token\":\"AT-UN\",\"token_type\":\"Bearer\",\"id_token\":\"%s\"}",
				 e2e_unsigned_idtoken(r, "nonce-un-code", NULL))};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_proto_state_t *hybrid = e2e_make_hybrid_proto_state(r, c, "code id_token", "nonce-un-hybrid", secret);
	oidc_proto_state_t *code = e2e_make_hybrid_proto_state(r, c, "code", "nonce-un-code", secret);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_jwt_t *jwt = NULL;

	apr_table_t *params = e2e_code_response_params(r, "the-code", NULL);
	apr_table_setn(params, OIDC_PROTO_ID_TOKEN, e2e_unsigned_idtoken(r, "nonce-un-hybrid", "the-code"));
	ck_assert_int_eq(oidc_proto_response_code_idtoken(r, c, hybrid, provider, params, "fragment", &jwt), FALSE);
	ck_assert_ptr_null(jwt);

	ck_assert_int_eq(oidc_proto_response_code(r, c, code, provider, e2e_code_response_params(r, "the-code", NULL),
						  "query", &jwt),
			 TRUE);
	ck_assert_ptr_nonnull(jwt);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(hybrid);
	oidc_proto_state_destroy(code);
}
END_TEST

/* a token endpoint response that returns an access token without a token_type is refused in the code flow */
START_TEST(test_proto_response_code_missing_token_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "code-flow-shared-secret-token-type";
	const char *nonce = "nonce-token-type";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code", nonce, secret);
	const char *id_token = e2e_sign_hybrid_idtoken(r, secret, nonce, NULL, "AT-TT-1");
	oidc_test_http_response_t resp[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"access_token\":\"AT-TT-1\",\"id_token\":\"%s\"}", id_token)},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(
		 r->pool, "{\"access_token\":\"AT-TT-1\",\"token_type\":\"Bearer\",\"id_token\":\"%s\"}", id_token)}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(
	    oidc_proto_response_code(r, c, ps, provider, e2e_code_response_params(r, "code-1", NULL), "query", &jwt),
	    FALSE);
	ck_assert_ptr_null(jwt);

	/* the same response with a token_type is accepted */
	ck_assert_int_eq(
	    oidc_proto_response_code(r, c, ps, provider, e2e_code_response_params(r, "code-2", NULL), "query", &jwt),
	    TRUE);
	ck_assert_ptr_nonnull(jwt);

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

/* an implicit "id_token" response that also carries a "code" parameter is refused */
START_TEST(test_proto_response_idtoken_unexpected_code) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "implicit-flow-shared-secret-code";
	const char *nonce = "nonce-implicit-code";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "id_token", nonce, secret);
	const char *id_token = e2e_sign_hybrid_idtoken(r, secret, nonce, NULL, NULL);

	apr_table_t *params = apr_table_make(r->pool, 3);
	apr_table_setn(params, OIDC_PROTO_ID_TOKEN, id_token);
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");
	apr_table_setn(params, OIDC_PROTO_CODE, "an-unexpected-code");

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(oidc_proto_response_idtoken(r, c, ps, provider, params, "fragment", &jwt), FALSE);
	ck_assert_ptr_null(jwt);

	/* the same response without the code is accepted */
	apr_table_unset(params, OIDC_PROTO_CODE);
	ck_assert_int_eq(oidc_proto_response_idtoken(r, c, ps, provider, params, "fragment", &jwt), TRUE);
	ck_assert_ptr_nonnull(jwt);

	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

/* "code token": the access token from the authorization response and the
 * id_token from the token endpoint; an access token the token endpoint also
 * returns overrides the fragment one (with a warning) */
START_TEST(test_proto_response_code_token_happy) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "hybrid-flow-shared-secret-code-token1";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code token", "nonce-hybrid-ct", secret);

	const char *body =
	    apr_psprintf(r->pool, "{\"id_token\":\"%s\",\"access_token\":\"AT-BACKCHANNEL\",\"token_type\":\"Bearer\"}",
			 e2e_sign_hybrid_idtoken(r, secret, "nonce-hybrid-ct", NULL, NULL));
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = body};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-ct-code");
	apr_table_setn(params, OIDC_PROTO_ACCESS_TOKEN, "AT-FRAGMENT");
	apr_table_setn(params, OIDC_PROTO_TOKEN_TYPE, "Bearer");
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(oidc_proto_response_code_token(r, c, ps, provider, params, "fragment", &jwt), TRUE);
	ck_assert_ptr_nonnull(jwt);
	/* the access token from the token endpoint overrides the fragment one
	 * (see oidc_proto_resolve_code_and_validate_response) */
	ck_assert_str_eq(apr_table_get(params, OIDC_PROTO_ACCESS_TOKEN), "AT-BACKCHANNEL");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

/* "code token" where the token endpoint fails to return the (required)
 * id_token: the code response validation rejects it */
START_TEST(test_proto_response_code_token_missing_id_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "hybrid-flow-shared-secret-code-token2";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code token", "nonce-hybrid-ct2", secret);

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"scope\":\"openid\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-ct2-code");
	apr_table_setn(params, OIDC_PROTO_ACCESS_TOKEN, "AT-FRAGMENT2");
	apr_table_setn(params, OIDC_PROTO_TOKEN_TYPE, "Bearer");
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(oidc_proto_response_code_token(r, c, ps, provider, params, "fragment", &jwt), FALSE);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_proto_state_destroy(ps);
}
END_TEST

/* "code id_token token": id_token and access token from the authorization
 * response (validated via c_hash and at_hash), code resolved at the token
 * endpoint */
START_TEST(test_proto_response_code_idtoken_token_happy) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "hybrid-flow-shared-secret-code-it-tok";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code id_token token", "nonce-hybrid-cit", secret);

	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = "{}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-cit-code");
	apr_table_setn(params, OIDC_PROTO_ACCESS_TOKEN, "AT-CIT");
	apr_table_setn(params, OIDC_PROTO_TOKEN_TYPE, "Bearer");
	apr_table_setn(params, OIDC_PROTO_ID_TOKEN,
		       e2e_sign_hybrid_idtoken(r, secret, "nonce-hybrid-cit", "the-cit-code", "AT-CIT"));
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(oidc_proto_response_code_idtoken_token(r, c, ps, provider, params, "fragment", &jwt), TRUE);
	ck_assert_ptr_nonnull(jwt);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

/* "id_token token": pure implicit flow, no code and no token endpoint call;
 * the access token is validated against the at_hash claim */
START_TEST(test_proto_response_idtoken_token_happy) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "hybrid-flow-shared-secret-idtok-token";

	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "id_token token", "nonce-hybrid-it", secret);

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_ACCESS_TOKEN, "AT-IMPLICIT");
	apr_table_setn(params, OIDC_PROTO_TOKEN_TYPE, "Bearer");
	apr_table_setn(params, OIDC_PROTO_ID_TOKEN,
		       e2e_sign_hybrid_idtoken(r, secret, "nonce-hybrid-it", NULL, "AT-IMPLICIT"));
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");

	oidc_jwt_t *jwt = NULL;
	ck_assert_int_eq(oidc_proto_response_idtoken_token(r, c, ps, provider, params, "fragment", &jwt), TRUE);
	ck_assert_ptr_nonnull(jwt);

	oidc_jose_jwt_destroy(jwt);
	oidc_proto_state_destroy(ps);
}
END_TEST

/* response-type mismatches between what was requested and what came back:
 * a missing access_token for a token-carrying flow and an unexpected
 * access_token for a plain code flow are both rejected up front */
START_TEST(test_proto_response_type_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "hybrid-flow-shared-secret-mismatch01";
	oidc_jwt_t *jwt = NULL;

	/* "code token" requested but no access_token in the response */
	oidc_proto_state_t *ps = e2e_make_hybrid_proto_state(r, c, "code token", "nonce-hybrid-mm1", secret);
	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-mm-code");
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");
	ck_assert_int_eq(oidc_proto_response_code_token(r, c, ps, provider, params, "fragment", &jwt), FALSE);
	oidc_proto_state_destroy(ps);

	/* "code" requested but the response carries an access_token */
	ps = e2e_make_hybrid_proto_state(r, c, "code", "nonce-hybrid-mm2", secret);
	params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-mm2-code");
	apr_table_setn(params, OIDC_PROTO_ACCESS_TOKEN, "AT-UNEXPECTED");
	apr_table_setn(params, OIDC_PROTO_STATE, "s-1");
	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, "query", &jwt), FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_response_code_idtoken_missing_code) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_jwt_t *jwt = NULL;
	apr_table_t *params = apr_table_make(r->pool, 0);

	/* "code id_token" handler requires both code and id_token in params; empty
	 * params trigger validate_response_type's "missing code" branch => FALSE */
	ck_assert_int_eq(
	    oidc_proto_response_code_idtoken(r, c, ps, provider, params, OIDC_PROTO_RESPONSE_MODE_FRAGMENT, &jwt),
	    FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_response_code_token_missing_code) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_jwt_t *jwt = NULL;
	apr_table_t *params = apr_table_make(r->pool, 0);

	ck_assert_int_eq(
	    oidc_proto_response_code_token(r, c, ps, provider, params, OIDC_PROTO_RESPONSE_MODE_FRAGMENT, &jwt), FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_response_code_idtoken_token_missing_params) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_jwt_t *jwt = NULL;
	apr_table_t *params = apr_table_make(r->pool, 0);

	ck_assert_int_eq(
	    oidc_proto_response_code_idtoken_token(r, c, ps, provider, params, OIDC_PROTO_RESPONSE_MODE_FRAGMENT, &jwt),
	    FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_response_idtoken_token_missing_params) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_jwt_t *jwt = NULL;
	apr_table_t *params = apr_table_make(r->pool, 0);

	ck_assert_int_eq(
	    oidc_proto_response_idtoken_token(r, c, ps, provider, params, OIDC_PROTO_RESPONSE_MODE_FRAGMENT, &jwt),
	    FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_response_code_iss_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_jwt_t *jwt = NULL;

	/* iss in the params does not match the configured provider issuer =>
	 * validate_issuer_client_id rejects it before any other check */
	apr_table_t *params = apr_table_make(r->pool, 2);
	apr_table_set(params, OIDC_PROTO_CODE, "the-code");
	apr_table_set(params, OIDC_PROTO_ISS, "https://wrong.example.com");

	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, OIDC_PROTO_RESPONSE_MODE_QUERY, &jwt),
			 FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_response_code_client_id_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_jwt_t *jwt = NULL;

	apr_table_t *params = apr_table_make(r->pool, 2);
	apr_table_set(params, OIDC_PROTO_CODE, "the-code");
	apr_table_set(params, OIDC_PROTO_CLIENT_ID, "wrong-client");

	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, OIDC_PROTO_RESPONSE_MODE_QUERY, &jwt),
			 FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_response_code_response_mode_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_jwt_t *jwt = NULL;

	/* request explicitly asks for response_mode=query but the OP responds
	 * via fragment => validate_response_mode rejects */
	oidc_proto_state_set_response_mode(ps, OIDC_PROTO_RESPONSE_MODE_QUERY);
	apr_table_t *params = apr_table_make(r->pool, 1);
	apr_table_set(params, OIDC_PROTO_CODE, "the-code");

	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, OIDC_PROTO_RESPONSE_MODE_FRAGMENT, &jwt),
			 FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_response_code_unexpected_id_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_jwt_t *jwt = NULL;

	/* "code" response_type must NOT carry an id_token in params — covers the
	 * "response contains an unexpected id_token" branch */
	apr_table_t *params = apr_table_make(r->pool, 2);
	apr_table_set(params, OIDC_PROTO_CODE, "the-code");
	apr_table_set(params, OIDC_PROTO_ID_TOKEN, "unexpected");

	ck_assert_int_eq(oidc_proto_response_code(r, c, ps, provider, params, OIDC_PROTO_RESPONSE_MODE_QUERY, &jwt),
			 FALSE);
	oidc_proto_state_destroy(ps);
}
END_TEST

void oidc_test_proto_response(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "response", 30);
	tcase_add_test(tc, test_proto_response_is_post_and_redirect);
	tcase_add_test(tc, test_proto_response_code_idtoken_missing_code);
	tcase_add_test(tc, test_proto_response_code_token_missing_code);
	tcase_add_test(tc, test_proto_response_code_idtoken_token_missing_params);
	tcase_add_test(tc, test_proto_response_idtoken_token_missing_params);
	tcase_add_test(tc, test_proto_response_code_iss_mismatch);
	tcase_add_test(tc, test_proto_response_code_client_id_mismatch);
	tcase_add_test(tc, test_proto_response_code_response_mode_mismatch);
	tcase_add_test(tc, test_proto_response_code_unexpected_id_token);
	tcase_add_test(tc, test_proto_response_code_missing_access_token);
	tcase_add_test(tc, test_proto_response_code_idtoken_happy);
	tcase_add_test(tc, test_proto_response_code_iss_required);
	tcase_add_test(tc, test_proto_response_code_token_request);
	tcase_add_test(tc, test_proto_response_front_channel_flows);
	tcase_add_test(tc, test_proto_response_code_mismatch_refused_before_redeeming);
	tcase_add_test(tc, test_proto_response_code_token_response_checked);
	tcase_add_test(tc, test_proto_response_code_idtoken_c_hash_checked);
	tcase_add_test(tc, test_proto_response_unsigned_idtoken_code_flow_only);
	tcase_add_test(tc, test_proto_response_code_missing_token_type);
	tcase_add_test(tc, test_proto_response_idtoken_unexpected_code);
	tcase_add_test(tc, test_proto_response_code_token_happy);
	tcase_add_test(tc, test_proto_response_code_token_missing_id_token);
	tcase_add_test(tc, test_proto_response_code_idtoken_token_happy);
	tcase_add_test(tc, test_proto_response_idtoken_token_happy);
	tcase_add_test(tc, test_proto_response_type_mismatch);
}
