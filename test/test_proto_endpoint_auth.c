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

/* proto/endpoint_auth.c: how the client authenticates to an endpoint */

#include "test_proto.h"

START_TEST(test_proto_endpoint_auth_no_client_id) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = apr_table_make(r->pool, 1);
	char *basic = NULL;
	char *bearer = NULL;

	/* no client_id => no auth needed, return TRUE without touching params/strings */
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_CLIENT_SECRET_BASIC,
	    .client_secret = "secret",
	    .audience = test_aud_none,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_ptr_null(basic);
	ck_assert_ptr_null(bearer);
	ck_assert_int_eq(apr_table_elts(params)->nelts, 0);
}
END_TEST

START_TEST(test_proto_endpoint_auth_basic_and_post) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = NULL;
	char *basic = NULL;
	char *bearer = NULL;

	/* client_secret_basic: returns "user:pass" in basic_auth_str */
	params = apr_table_make(r->pool, 1);
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_CLIENT_SECRET_BASIC,
	    .client_id = "myclient",
	    .client_secret = "mysecret",
	    .audience = test_aud_none,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_ptr_nonnull(basic);
	ck_assert_str_eq(basic, "myclient:mysecret");
	ck_assert_ptr_null(bearer);

	/* Without a secret the client is treated as public. */
	basic = NULL;
	auth.client_secret = NULL;
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer),
			 TRUE); /* falls through to "public client" path: no secret + not private_key_jwt */
	ck_assert_ptr_null(basic);
	/* the "public client" path sets client_id on the params */
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_ID, "myclient");

	/* no method configured: client_secret_basic when there is a secret, a public client when there is none */
	basic = NULL;
	params = apr_table_make(r->pool, 1);
	auth.method = NULL;
	auth.client_secret = "mysecret";
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_ptr_nonnull(basic);
	ck_assert_str_eq(basic, "myclient:mysecret");
	ck_assert_table_unset(params, OIDC_PROTO_CLIENT_SECRET);
	basic = NULL;
	auth.client_secret = NULL;
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_ptr_null(basic);
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_ID, "myclient");

	/* client_secret_post: sets client_id and client_secret on the params */
	params = apr_table_make(r->pool, 2);
	auth.method = OIDC_PROTO_CLIENT_SECRET_POST;
	auth.client_secret = "mysecret";
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_ID, "myclient");
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_SECRET, "mysecret");

	/* none: only client_id is set */
	params = apr_table_make(r->pool, 1);
	auth.method = OIDC_PROTO_ENDPOINT_AUTH_NONE;
	auth.client_secret = "ignored";
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_ID, "myclient");
	ck_assert_table_unset(params, OIDC_PROTO_CLIENT_SECRET);
}
END_TEST

START_TEST(test_proto_endpoint_auth_bearer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = apr_table_make(r->pool, 1);
	char *basic = NULL;
	char *bearer = NULL;

	/* bearer_access_token without a token: must fail */
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_BEARER_ACCESS_TOKEN,
	    .client_id = "myclient",
	    .client_secret = "secret",
	    .audience = test_aud_none,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
	ck_assert_ptr_null(bearer);

	/* bearer_access_token with a token: must succeed */
	auth.bearer_access_token = "the-token";
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_ptr_nonnull(bearer);
	ck_assert_str_eq(bearer, "the-token");
}
END_TEST

START_TEST(test_proto_endpoint_auth_mtls) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = NULL;
	char *basic = NULL;
	char *bearer = NULL;

	/* RFC 8705: authentication occurs at the TLS layer: only the client_id goes into the body */
	params = apr_table_make(r->pool, 1);
	oidc_proto_endpoint_auth_t auth = {
	    .method = "tls_client_auth",
	    .client_id = "myclient",
	    .audience = test_aud_none,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_ID, "myclient");
	ck_assert_table_unset(params, OIDC_PROTO_CLIENT_SECRET);
	ck_assert_ptr_null(basic);
	ck_assert_ptr_null(bearer);

	/* a configured client_secret must not leak into the request */
	params = apr_table_make(r->pool, 1);
	auth.method = "self_signed_tls_client_auth";
	auth.client_secret = "mysecret";
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_ID, "myclient");
	ck_assert_table_unset(params, OIDC_PROTO_CLIENT_SECRET);
	ck_assert_ptr_null(basic);
}
END_TEST

START_TEST(test_proto_endpoint_auth_unknown_method) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = apr_table_make(r->pool, 1);
	char *basic = NULL;
	char *bearer = NULL;

	/* unknown method must hit the fall-through error path and return FALSE */
	oidc_proto_endpoint_auth_t auth = {
	    .method = "totally_bogus_method",
	    .client_id = "myclient",
	    .client_secret = "secret",
	    .audience = test_aud_none,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
	/* also with an access token at hand: it is not sent as a bearer credential instead */
	auth.bearer_access_token = "an-access-token";
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
	ck_assert_ptr_null(bearer);
}
END_TEST

START_TEST(test_proto_endpoint_auth_client_secret_jwt) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = apr_table_make(r->pool, 2);
	char *basic = NULL;
	char *bearer = NULL;

	/* client_secret_jwt: HMAC-SHA256 over a JWT signed with the client_secret;
	 * the result is added to params as client_assertion + client_assertion_type */
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_CLIENT_SECRET_JWT,
	    .client_id = "myclient",
	    .client_secret = "mysecretmysecretmysecretmysecret",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	const char *assertion_type = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION_TYPE);
	ck_assert_ptr_nonnull(assertion_type);
	ck_assert_str_eq(assertion_type, OIDC_PROTO_CLIENT_ASSERTION_TYPE_JWT_BEARER);
	const char *assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	/* compact JWS format: <hdr>.<payload>.<sig> */
	const char *dot1 = _oidc_strstr(assertion, ".");
	ck_assert_ptr_nonnull(dot1);
	const char *dot2 = _oidc_strstr(dot1 + 1, ".");
	ck_assert_ptr_nonnull(dot2);
	ck_assert_msg(_oidc_strstr(dot2 + 1, ".") == NULL, "compact JWS must have exactly two dots");

	/* RFC 7523 section 3: the client as its issuer and its subject, valid for a minute from now; signed with the
	 * client secret itself (RFC 7521 section 4.2) */
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;
	ck_assert_msg(oidc_jose_jwt_parse(r->pool, assertion, &jwt, NULL, FALSE, &err) == TRUE, "%s",
		      oidc_jose_e2s(r->pool, err));
	ck_assert_str_eq(jwt->payload.iss, "myclient");
	ck_assert_str_eq(jwt->payload.sub, "myclient");
	double now = (double)apr_time_sec(apr_time_now());
	ck_assert_msg((jwt->payload.iat <= now) && (jwt->payload.iat >= now - 5), "iat %.0f, now %.0f",
		      jwt->payload.iat, now);
	/* exp and iat each read the clock: a second may pass between them */
	ck_assert_msg((jwt->payload.exp - jwt->payload.iat >= 59) && (jwt->payload.exp - jwt->payload.iat <= 60),
		      "exp %.0f, iat %.0f", jwt->payload.exp, jwt->payload.iat);
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, "mysecretmysecretmysecretmysecret", 0, NULL, TRUE, &jwk),
			 TRUE);
	ck_assert_msg(oidc_jose_jwt_verify(r->pool, jwt, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), &err) ==
			  TRUE,
		      "%s", oidc_jose_e2s(r->pool, err));
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* RFC 10070: a client assertion addressed to the issuer identifier is explicitly typed, any other is not */
START_TEST(test_proto_endpoint_auth_client_assertion_typ) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *basic = NULL;
	char *bearer = NULL;
	const char *assertion = NULL;

	/* client_secret_jwt to the token endpoint URL: no "typ", as before */
	apr_table_t *params = apr_table_make(r->pool, 2);
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_CLIENT_SECRET_JWT,
	    .client_id = "myclient",
	    .client_secret = "mysecretmysecretmysecretmysecret",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	ck_assert_ptr_null(oidc_test_jwt_part_str_get(r->pool, assertion, 0, OIDC_CLAIM_TYP));
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 1, OIDC_CLAIM_AUD),
			 "https://idp.example.com/token");

	/* client_secret_jwt to the issuer identifier: typed "client-authentication+jwt" */
	params = apr_table_make(r->pool, 2);
	auth.audience = test_aud_issuer;
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 0, OIDC_CLAIM_TYP),
			 OIDC_PROTO_CLIENT_ASSERTION_JWT_TYP);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 0, "alg"), "HS256");
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 1, OIDC_CLAIM_AUD), "https://idp.example.com");

	/* private_key_jwt to the issuer identifier: typed too, alongside the alg/kid it always carries */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *err = oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", oidc_test_srcdir())));
	ck_assert_msg(err == NULL, "could not load private key: %s", err);
	params = apr_table_make(r->pool, 2);
	auth.method = OIDC_PROTO_PRIVATE_KEY_JWT;
	auth.client_secret = NULL;
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 0, OIDC_CLAIM_TYP),
			 OIDC_PROTO_CLIENT_ASSERTION_JWT_TYP);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 0, "alg"), "RS256");
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 0, "kid"), "rsa-1");
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 1, OIDC_CLAIM_AUD), "https://idp.example.com");
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, assertion, 1, OIDC_CLAIM_ISS), "myclient");
}
END_TEST

START_TEST(test_proto_endpoint_auth_private_key_jwt_no_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = apr_table_make(r->pool, 1);
	char *basic = NULL;
	char *bearer = NULL;

	/* private_key_jwt without any configured private keys must fail; passing
	 * client_secret=NULL also exercises the "no secret + private_key_jwt"
	 * branch that bypasses the public-client short-circuit */
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_PRIVATE_KEY_JWT,
	    .client_id = "myclient",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
	ck_assert_table_unset(params, OIDC_PROTO_CLIENT_ASSERTION);
}
END_TEST

START_TEST(test_proto_endpoint_auth_private_key_jwt_with_rsa_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* load test/private.pem so cfg->private_keys has an RSA key with kid "rsa-1" */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *err = oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir)));
	ck_assert_msg(err == NULL, "could not load private key: %s", err);

	apr_table_t *params = apr_table_make(r->pool, 2);
	char *basic = NULL;
	char *bearer = NULL;

	/* private_key_jwt with no explicit algorithm: default for RSA is RS256;
	 * the JWT must land in the params as client_assertion + assertion_type */
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_PRIVATE_KEY_JWT,
	    .client_id = "myclient",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	const char *assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_ASSERTION_TYPE, OIDC_PROTO_CLIENT_ASSERTION_TYPE_JWT_BEARER);

	/* confirm alg=RS256 + kid=rsa-1 by parsing the header (oidc_jose_jwt_header_peek)
	 * rather than substring-matching the serialized JSON, whose whitespace varies by cjose version */
	char *alg = NULL, *kid = NULL;
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, assertion, &alg, NULL, &kid));
	ck_assert_str_eq(alg, "RS256");
	ck_assert_str_eq(kid, "rsa-1");
	/* a key without a certificate thumbprint adds none */
	oidc_json_t *hdr = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, oidc_jose_jwt_header_peek(r, assertion, NULL, NULL, NULL), &hdr),
			 TRUE);
	ck_assert_ptr_null(oidc_json_object_get(hdr, "x5t"));
	oidc_json_decref(hdr);

	/* a key with one adds it, which Microsoft Entra ID requires */
	oidc_jwk_t *jwk = oidc_jose_jwk_copy(r->pool, APR_ARRAY_IDX(oidc_cfg_private_keys_get(cfg), 0, oidc_jwk_t *));
	jwk->x5t = apr_pstrdup(r->pool, "thumb-1");
	apr_array_header_t *client_keys = apr_array_make(r->pool, 1, sizeof(oidc_jwk_t *));
	APR_ARRAY_PUSH(client_keys, oidc_jwk_t *) = jwk;
	params = apr_table_make(r->pool, 2);
	auth.client_keys = client_keys;
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	ck_assert_int_eq(oidc_json_decode_object(r, oidc_jose_jwt_header_peek(r, assertion, NULL, NULL, NULL), &hdr),
			 TRUE);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(hdr, "x5t")), "thumb-1");
	oidc_json_decref(hdr);
	oidc_jose_jwk_destroy(jwk);

	/* an empty per-provider key list falls back to the global keys */
	params = apr_table_make(r->pool, 2);
	auth.client_keys = apr_array_make(r->pool, 1, sizeof(oidc_jwk_t *));
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	kid = NULL;
	ck_assert_ptr_nonnull(
	    oidc_jose_jwt_header_peek(r, apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION), NULL, NULL, &kid));
	ck_assert_str_eq(kid, "rsa-1");
}
END_TEST

START_TEST(test_proto_endpoint_auth_private_key_jwt_explicit_alg) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* load private.pem as above */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *err = oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir)));
	ck_assert_msg(err == NULL, "could not load private key: %s", err);

	apr_table_t *params = apr_table_make(r->pool, 2);
	char *basic = NULL;
	char *bearer = NULL;

	/* explicit token_endpoint_auth_alg=RS384 must override the key-derived default */
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_PRIVATE_KEY_JWT,
	    .alg = "RS384",
	    .client_id = "myclient",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	const char *assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	char *alg = NULL;
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, assertion, &alg, NULL, NULL));
	ck_assert_str_eq(alg, "RS384");
}
END_TEST

/* a per-client signing key (client_keys) takes precedence over the module-wide configured
 * private keys (oidc_proto_endpoint_auth_pick_signing_key's client_keys != empty branch) */
START_TEST(test_proto_endpoint_auth_private_key_jwt_client_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *dir = oidc_test_srcdir();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	char *priv_path = apr_psprintf(r->pool, "%s/private.pem", dir);
	ck_assert_msg(oidc_jose_jwk_parse_pem_private_key(r->pool, "client-1", priv_path, &jwk, &err) == TRUE,
		      "parse private pem failed");

	apr_array_header_t *client_keys = apr_array_make(r->pool, 1, sizeof(oidc_jwk_t *));
	APR_ARRAY_PUSH(client_keys, oidc_jwk_t *) = jwk;

	apr_table_t *params = apr_table_make(r->pool, 2);
	char *basic = NULL;
	char *bearer = NULL;

	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_PRIVATE_KEY_JWT,
	    .client_id = "myclient",
	    .client_keys = client_keys,
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	const char *assertion = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion);
	char *kid = NULL;
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, assertion, NULL, NULL, &kid));
	ck_assert_str_eq(kid, "client-1");

	oidc_jose_jwk_destroy(jwk);
}
END_TEST

/* an empty (but non-NULL) client_secret bypasses the dispatcher's "no secret configured" short
 * circuit yet still cannot be turned into an HMAC key: cjose_jwk_create_oct_spec rejects the
 * zero-length key, so oidc_proto_endpoint_auth_client_secret_jwt's jwk-creation-failed branch fires */
START_TEST(test_proto_endpoint_auth_client_secret_jwt_empty_secret) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = apr_table_make(r->pool, 2);
	char *basic = NULL;
	char *bearer = NULL;

	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_CLIENT_SECRET_JWT,
	    .client_id = "myclient",
	    .client_secret = "",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
	ck_assert_table_unset(params, OIDC_PROTO_CLIENT_ASSERTION);
}
END_TEST

/* a client_keys entry that isn't RSA/EC (e.g. an OCT key, which oidc_util_key_list_first still
 * matches since it has no "use" set) is picked, but oidc_jose_jwk_default_jws_alg has no default alg
 * for it, so private_key_jwt without an explicit token_endpoint_auth_alg must fail */
START_TEST(test_proto_endpoint_auth_private_key_jwt_unsupported_key_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_jose_error_t err;

	unsigned char key[16];
	for (int i = 0; i < 16; i++)
		key[i] = (unsigned char)(i + 1);
	oidc_jwk_t *sym = oidc_jose_jwk_create_symmetric_key(r->pool, "sym-1", key, 16, TRUE, &err);
	ck_assert_ptr_nonnull(sym);

	apr_array_header_t *client_keys = apr_array_make(r->pool, 1, sizeof(oidc_jwk_t *));
	APR_ARRAY_PUSH(client_keys, oidc_jwk_t *) = sym;

	apr_table_t *params = apr_table_make(r->pool, 1);
	char *basic = NULL;
	char *bearer = NULL;

	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_PRIVATE_KEY_JWT,
	    .client_id = "myclient",
	    .client_keys = client_keys,
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), FALSE);
	ck_assert_table_unset(params, OIDC_PROTO_CLIENT_ASSERTION);

	oidc_jose_jwk_destroy(sym);
}
END_TEST

/* number of entries in a table for a given key, i.e. including duplicates that apr_table_get hides */
static int e2e_table_count(const apr_table_t *table, const char *key) {
	const apr_array_header_t *arr = apr_table_elts(table);
	const apr_table_entry_t *elts = (const apr_table_entry_t *)arr->elts;
	int n = 0;
	for (int i = 0; i < arr->nelts; i++)
		if (_oidc_strnatcasecmp(elts[i].key, key) == 0)
			n++;
	return n;
}

/* calling oidc_proto_endpoint_auth again on the same params table must replace the credentials
 * it added before (never add a 2nd copy) and mint a fresh assertion: this is what allows a retry
 * (the DPoP nonce retry in oidc_proto_token_endpoint_request) to re-authenticate with a new jti */
START_TEST(test_proto_endpoint_auth_idempotent) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *err = oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir));
	ck_assert_msg(err == NULL, "could not load private key: %s", err);

	apr_table_t *params = apr_table_make(r->pool, 2);
	char *basic = NULL;
	char *bearer = NULL;

	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_PRIVATE_KEY_JWT,
	    .client_id = "myclient",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	const char *assertion1 = apr_pstrdup(r->pool, apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION));
	ck_assert_ptr_nonnull(assertion1);

	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	const char *assertion2 = apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION);
	ck_assert_ptr_nonnull(assertion2);

	/* exactly one of each, so the form body cannot carry two assertions */
	ck_assert_int_eq(e2e_table_count(params, OIDC_PROTO_CLIENT_ASSERTION), 1);
	ck_assert_int_eq(e2e_table_count(params, OIDC_PROTO_CLIENT_ASSERTION_TYPE), 1);
	ck_assert_table_str(params, OIDC_PROTO_CLIENT_ASSERTION_TYPE, OIDC_PROTO_CLIENT_ASSERTION_TYPE_JWT_BEARER);

	/* and the replacement is a new assertion with a freshly generated jti */
	ck_assert_str_ne(assertion1, assertion2);
	ck_assert_str_ne(e2e_jwt_jti(r, assertion1), e2e_jwt_jti(r, assertion2));

	/* the same must hold for the client_secret_post credentials */
	auth.method = OIDC_PROTO_CLIENT_SECRET_POST;
	auth.client_secret = "mysecret";
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, cfg, &auth, params, &basic, &bearer), TRUE);
	ck_assert_int_eq(e2e_table_count(params, OIDC_PROTO_CLIENT_ID), 1);
	ck_assert_int_eq(e2e_table_count(params, OIDC_PROTO_CLIENT_SECRET), 1);
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/* a JWT that the module makes carries a jti, which it takes from random bytes: when there are none, no client
 * assertion and no DPoP proof is made, rather than one without the claim by which a server refuses it a second time */
START_TEST(test_proto_fault_jwt_without_jti) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = apr_table_make(r->pool, 2);
	char *basic = NULL;
	char *bearer = NULL;
	char *dpop = NULL;

	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", oidc_test_srcdir()))));

	oidc_test_fault_arm("RAND_bytes", 0, -1);
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_CLIENT_SECRET_JWT,
	    .client_id = "myclient",
	    .client_secret = "mysecretmysecretmysecretmysecret",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 1);
	auth.method = OIDC_PROTO_PRIVATE_KEY_JWT;
	auth.client_secret = NULL;
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 2);
	ck_assert_ptr_null(apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION));
	ck_assert_int_eq(oidc_proto_dpop_create(r, c, "https://idp.example.com/token", "POST", NULL, NULL, &dpop),
			 FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 3);
	ck_assert_ptr_null(dpop);
	oidc_test_fault_clear();

	/* with randomness all three are made */
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_ptr_nonnull(
	    oidc_test_jwt_part_str_get(r->pool, apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION), 1, OIDC_CLAIM_JTI));
	ck_assert_int_eq(oidc_proto_dpop_create(r, c, "https://idp.example.com/token", "POST", NULL, NULL, &dpop),
			 TRUE);
	ck_assert_ptr_nonnull(oidc_test_jwt_part_str_get(r->pool, dpop, 1, OIDC_CLAIM_JTI));
}
END_TEST

/* each call of "name" that a DPoP proof makes fails in turn: no proof is made, until none is left to fail */
static void test_proto_fault_dpop_sweep(request_rec *r, oidc_cfg_t *c, const char *name, const char *access_token) {
	unsigned int skip = 0;
	for (;; skip++) {
		char *dpop = NULL;
		oidc_test_fault_arm(name, skip, 1);
		apr_byte_t rc = oidc_proto_dpop_create(r, c, "https://idp.example.com/token", "POST", access_token,
						       "a-nonce", &dpop);
		unsigned int fired = oidc_test_fault_fired(name);
		oidc_test_fault_clear();
		if (fired == 0) {
			ck_assert_msg(rc == TRUE, "%s: no proof while none of its %u calls failed", name, skip);
			ck_assert_ptr_nonnull(dpop);
			break;
		}
		ck_assert_msg(rc == FALSE, "a proof with call %u of %s failing", skip + 1, name);
		ck_assert_ptr_null(dpop);
	}
	ck_assert_msg(skip > 0, "%s is not called", name);
}

/* the client assertions and the DPoP proof, when a library under the JOSE layer fails */
START_TEST(test_proto_fault_jose) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	apr_table_t *params = apr_table_make(r->pool, 2);
	char *basic = NULL;
	char *bearer = NULL;

	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", oidc_test_srcdir()))));

	/* a client assertion that cannot be serialized: the request does not go out without one */
	const char *names[] = {"cjose_jws_export", "cjose_jwk_create_oct_spec", NULL};
	for (int i = 0; names[i] != NULL; i++) {
		oidc_test_fault_arm(names[i], 0, 1);
		oidc_proto_endpoint_auth_t auth = {
		    .method = OIDC_PROTO_CLIENT_SECRET_JWT,
		    .client_id = "myclient",
		    .client_secret = "mysecretmysecretmysecretmysecret",
		    .audience = test_aud_token,
		};
		ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
		ck_assert_uint_eq(oidc_test_fault_fired(names[i]), 1);
		oidc_test_fault_clear();
		ck_assert_ptr_null(apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION));
	}
	oidc_test_fault_arm("cjose_jws_export", 0, 1);
	oidc_proto_endpoint_auth_t auth = {
	    .method = OIDC_PROTO_PRIVATE_KEY_JWT,
	    .client_id = "myclient",
	    .audience = test_aud_token,
	};
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("cjose_jws_export"), 1);
	oidc_test_fault_clear();
	ck_assert_ptr_null(apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION));
	auth.method = OIDC_PROTO_CLIENT_SECRET_JWT;
	auth.client_secret = "mysecretmysecretmysecretmysecret";
	ck_assert_int_eq(oidc_proto_endpoint_auth(r, c, &auth, params, &basic, &bearer), TRUE);
	ck_assert_ptr_nonnull(apr_table_get(params, OIDC_PROTO_CLIENT_ASSERTION));

	/* the public key in the header of a proof, its signature, and the hash of the access token it is for */
	test_proto_fault_dpop_sweep(r, c, "json_loads", NULL);
	test_proto_fault_dpop_sweep(r, c, "cjose_jws_export", NULL);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	test_proto_fault_dpop_sweep(r, c, "EVP_DigestInit_ex", "an-access-token");

	/* the S256 challenge of PKCE */
	char *state = NULL;
	char *challenge = NULL;
	ck_assert_int_eq(oidc_pkce_s256.state(r, &state), TRUE);
	oidc_test_fault_arm("EVP_DigestInit_ex", 0, 1);
	ck_assert_int_eq(oidc_pkce_s256.challenge(r, state, &challenge), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("EVP_DigestInit_ex"), 1);
	oidc_test_fault_clear();
	ck_assert_int_eq(oidc_pkce_s256.challenge(r, state, &challenge), TRUE);
#endif
}
END_TEST
#endif

void oidc_test_proto_endpoint_auth(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "endpoint_auth", 0);
	tcase_add_test(tc, test_proto_endpoint_auth_no_client_id);
	tcase_add_test(tc, test_proto_endpoint_auth_basic_and_post);
	tcase_add_test(tc, test_proto_endpoint_auth_bearer);
	tcase_add_test(tc, test_proto_endpoint_auth_mtls);
	tcase_add_test(tc, test_proto_endpoint_auth_unknown_method);
	tcase_add_test(tc, test_proto_endpoint_auth_client_secret_jwt);
	tcase_add_test(tc, test_proto_endpoint_auth_client_assertion_typ);
	tcase_add_test(tc, test_proto_endpoint_auth_private_key_jwt_no_keys);
	tcase_add_test(tc, test_proto_endpoint_auth_private_key_jwt_with_rsa_key);
	tcase_add_test(tc, test_proto_endpoint_auth_private_key_jwt_explicit_alg);
	tcase_add_test(tc, test_proto_endpoint_auth_private_key_jwt_client_keys);
	tcase_add_test(tc, test_proto_endpoint_auth_client_secret_jwt_empty_secret);
	tcase_add_test(tc, test_proto_endpoint_auth_private_key_jwt_unsupported_key_type);
	tcase_add_test(tc, test_proto_endpoint_auth_idempotent);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(tc, test_proto_fault_jwt_without_jti);
	tcase_add_test(tc, test_proto_fault_jose);
#endif
}
