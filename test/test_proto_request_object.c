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

/* proto/request_object.c: the request object */

#include "test_proto.h"

START_TEST(test_proto_private_keys_load_from_pem) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* load test/private.pem via the OIDCPrivateKeyFiles cmd setter and verify the
	 * key lands in cfg->private_keys */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *arg = apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir);
	const char *rv = oidc_cmd_private_keys_set(cmd, NULL, apr_pstrdup(r->pool, arg));
	ck_assert_msg(rv == NULL, "could not load private key from %s/private.pem: %s", dir, rv);
	const apr_array_header_t *keys = oidc_cfg_private_keys_get(cfg);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_eq(keys->nelts, 1);
	oidc_jwk_t *jwk = APR_ARRAY_IDX(keys, 0, oidc_jwk_t *);
	ck_assert_ptr_nonnull(jwk);
	ck_assert_str_eq(jwk->kid, "rsa-1");
}
END_TEST

START_TEST(test_proto_request_auth_with_request_object_none) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	/* OIDCRequestObject with sign_alg=none — the request_object becomes an
	 * unsigned (alg=none) JWT and is appended as the "request" parameter on
	 * the authorization request URL */
	oidc_cfg_provider_request_object_set(r->pool, provider, "{\"crypto\":{\"sign_alg\":\"none\"}}");

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-ro-1",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	/* OIDCRequestObject defaults to publishing the request via the redirect_uri
	 * (request_uri=...) rather than embedding the JWT directly (request=...) */
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL,
		      "request_uri= parameter must appear in the authorization URL: %s", loc);
}
END_TEST

START_TEST(test_proto_request_auth_with_request_object_rs256) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	/* load a private key first so the RS256-signed request object can be created */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *arg = apr_psprintf(r->pool, "rsa-sig#%s/private.pem", dir);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(cmd, NULL, apr_pstrdup(r->pool, arg)));

	oidc_cfg_provider_request_object_set(r->pool, provider, "{\"crypto\":{\"sign_alg\":\"RS256\"}}");

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-ro-2",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL, "request_uri= parameter must appear in the URL");
}
END_TEST

/* drive one authorization request with the given OIDCRequestObject config and hand back the
 * Location header it redirected to */
static const char *e2e_request_object_location(request_rec *r, oidc_cfg_t *c, oidc_provider_t *provider,
					       const char *request_object_config, const char *state) {
	oidc_cfg_provider_request_object_set(r->pool, provider, request_object_config);
	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = state,
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	return loc;
}

/* drive one authorization request with the given OIDCRequestObject config, which must be refused: no request is
 * sent, rather than one without its request object and without the parameters that were moved into it */
static void e2e_request_object_refused(request_rec *r, oidc_cfg_t *c, oidc_provider_t *provider,
				       const char *request_object_config, const char *state) {
	oidc_cfg_provider_request_object_set(r->pool, provider, request_object_config);
	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	/* the request_rec is shared by the calls of a test: a redirect of an earlier one is no answer to this one */
	apr_table_unset(r->headers_out, "Location");
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = state,
	    .auth_request_params = "acr_values=urn:mfa",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_msg(rc == HTTP_INTERNAL_SERVER_ERROR, "%s: the request must be refused, got %d", state, rc);
	ck_assert_msg(apr_table_get(r->headers_out, "Location") == NULL, "%s: no request may be sent: %s", state,
		      apr_table_get(r->headers_out, "Location"));
}

/*
 * "request_object_type":"request" embeds the JWT in the authorization request itself instead of
 * publishing it behind a request_uri, and the two ways of getting that setting wrong -- a
 * non-string and an unknown value -- refuse the authorization request rather than guess
 */
START_TEST(test_proto_request_auth_request_object_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *loc = NULL;

	loc = e2e_request_object_location(
	    r, c, provider, "{\"request_object_type\":\"request\",\"crypto\":{\"sign_alg\":\"none\"}}", "state-rot-1");
	ck_assert_msg(_oidc_strstr(loc, "request=") != NULL, "the request object must be embedded: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") == NULL, "it must not also be passed by reference: %s", loc);

	/* explicitly asking for the default is accepted rather than treated as unknown */
	loc = e2e_request_object_location(
	    r, c, provider, "{\"request_object_type\":\"request_uri\",\"crypto\":{\"sign_alg\":\"none\"}}",
	    "state-rot-2");
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL, "request_uri= must appear: %s", loc);

	/* not a string */
	e2e_request_object_refused(r, c, provider, "{\"request_object_type\":42,\"crypto\":{\"sign_alg\":\"none\"}}",
				   "state-rot-3");

	/* a string, but not one of the two accepted values */
	e2e_request_object_refused(r, c, provider,
				   "{\"request_object_type\":\"telepathy\",\"crypto\":{\"sign_alg\":\"none\"}}",
				   "state-rot-4");
}
END_TEST

/*
 * choosing the key to sign the request object with: the symmetric case, and the three ways it can
 * find no key at all. A failure here must refuse the authorization request rather than send it
 * unsigned, or without the request object and the parameters that were to be moved into it.
 */
START_TEST(test_proto_request_auth_request_object_signing_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *loc = NULL;

	/* HS256: signed with a key derived from the client secret, no private key needed */
	oidc_cfg_provider_client_secret_set(r->pool, provider, "jar-signing-shared-secret-0123456789");
	loc = e2e_request_object_location(r, c, provider, "{\"crypto\":{\"sign_alg\":\"HS256\"}}", "state-rosk-1");
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL, "an HS256 request object must be produced: %s", loc);

	/* RS256 with a key list that is present but holds no usable signing key; with the acr_values that were to
	 * go in the request object only, which used to be sent neither in it nor in the request */
	e2e_request_object_refused(
	    r, c, provider, "{\"crypto\":{\"sign_alg\":\"RS256\"},\"copy_and_remove_from_request\":[\"acr_values\"]}",
	    "state-rosk-2");

	/* an algorithm with no key type behind it at all */
	e2e_request_object_refused(r, c, provider, "{\"crypto\":{\"sign_alg\":\"XY123\"}}", "state-rosk-3");

	/* with neither key list configured at all, which is a refusal of its own */
	apr_array_header_t *fixture_keys = (apr_array_header_t *)oidc_cfg_private_keys_get(c);
	c->private_keys = NULL;
	e2e_request_object_refused(r, c, provider, "{\"crypto\":{\"sign_alg\":\"RS256\"}}", "state-rosk-4");
	c->private_keys = fixture_keys;

	/* per-provider client keys are preferred over the global list */
	const char *dir = oidc_test_srcdir();
	ck_assert_ptr_null(oidc_cmd_private_keys_set(oidc_test_cmd_get(OIDCPrivateKeyFiles), NULL,
						     apr_psprintf(r->pool, "rsa-client#%s/private.pem", dir)));
	apr_array_header_t *keys = (apr_array_header_t *)oidc_cfg_private_keys_get(c);
	oidc_cfg_provider_client_keys_set_keys(provider, keys);
	c->private_keys = NULL;
	loc = e2e_request_object_location(r, c, provider, "{\"crypto\":{\"sign_alg\":\"RS256\"}}", "state-rosk-5");
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL,
		      "a per-provider client key must be usable for signing: %s", loc);

	/* hand the list back to the config: cfg and the provider each destroy the list they hold, so
	 * exactly one of them may point at it when the fixture tears down */
	oidc_cfg_provider_client_keys_set_keys(provider, NULL);
	c->private_keys = keys;
}
END_TEST

/*
 * "url" overrides where the published request object is fetched from, for deployments that resolve
 * it somewhere other than the redirect URI
 */
START_TEST(test_proto_request_auth_request_object_url_override) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	const char *loc = e2e_request_object_location(
	    r, c, provider, "{\"url\":\"https://jar.example.com/resolve\",\"crypto\":{\"sign_alg\":\"none\"}}",
	    "state-rourl-1");
	ck_assert_msg(_oidc_strstr(loc, "jar.example.com%2Fresolve") != NULL,
		      "the configured resolver URL must be used instead of the redirect URI: %s", loc);
}
END_TEST

/* the request object is encrypted (sign_alg=none) with a symmetric key derived
 * from the client_secret: covers the OCT branch of the encryption-JWK resolver
 * and the JWE creation itself */
START_TEST(test_proto_request_auth_with_request_object_encrypted_symmetric) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_cfg_provider_client_secret_set(r->pool, provider, "jar-encryption-shared-secret");
	oidc_cfg_provider_request_object_set(r->pool, provider,
					     "{\"crypto\":{\"sign_alg\":\"none\",\"crypt_alg\":\"A128KW\"}}");

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-ro-enc-1",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL,
		      "request_uri= parameter must appear in the authorization URL: %s", loc);
}
END_TEST

/* the request object is encrypted with an RSA key published in the provider's
 * JWKs document: covers oidc_request_uri_encryption_jwk_by_type incl. the
 * use=sig skip, the kty-mismatch skip and the kid-copy into the JWE header */
START_TEST(test_proto_request_auth_with_request_object_encrypted_rsa) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_jose_error_t err;

	/* derive the public encryption JWK from the test RSA private key */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-enc#%s/private.pem", dir)));
	oidc_jwk_t *priv = APR_ARRAY_IDX(oidc_cfg_private_keys_get(c), 0, oidc_jwk_t *);
	char *s_pub = NULL;
	ck_assert_int_eq(oidc_jose_jwk_to_public_json(r->pool, priv, &s_pub, &err), TRUE);
	oidc_json_t *j_pub = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, s_pub, &j_pub), TRUE);
	oidc_json_object_set_new(j_pub, "use", oidc_json_string("enc"));
	oidc_json_object_set_new(j_pub, "kid", oidc_json_string("enc-1"));

	/* serve a JWKs doc with a use=sig decoy and a kty-mismatch (oct) decoy in
	 * front of the usable RSA encryption key */
	const char *jwks_body = apr_psprintf(r->pool,
					     "{\"keys\":[{\"kty\":\"RSA\",\"use\":\"sig\",\"kid\":\"sig-1\"},"
					     "{\"kty\":\"oct\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"},%s]}",
					     oidc_json_encode(r->pool, j_pub, OIDC_JSON_COMPACT));
	oidc_json_decref(j_pub);
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks_body};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	ck_assert_ptr_null(oidc_cfg_provider_jwks_uri_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool)));

	oidc_cfg_provider_request_object_set(r->pool, provider,
					     "{\"crypto\":{\"sign_alg\":\"none\",\"crypt_alg\":\"RSA-OAEP\","
					     "\"crypt_enc\":\"A128CBC-HS256\"}}");

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-ro-enc-2",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL,
		      "request_uri= parameter must appear in the authorization URL: %s", loc);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* the request object that an authorization request carries by value ("request_object_type":"request") */
static const char *e2e_request_object_by_value(request_rec *r, const char *loc) {
	const char *p = _oidc_strstr(loc, "&request=");
	if (p == NULL)
		p = _oidc_strstr(loc, "?request=");
	ck_assert_msg(p != NULL, "no request parameter in %s", loc);
	p += _oidc_strlen("&request=");
	const char *end = _oidc_strstr(p, "&");
	return oidc_http_url_decode(r, end ? apr_pstrmemdup(r->pool, p, end - p) : p);
}

/* the payload of a signed request object, parsed */
static oidc_json_t *e2e_request_object_payload(request_rec *r, const char *jws) {
	const char *first = _oidc_strstr(jws, ".");
	ck_assert_ptr_nonnull(first);
	const char *second = _oidc_strstr(first + 1, ".");
	ck_assert_ptr_nonnull(second);
	char *dec = NULL;
	ck_assert_int_gt(
	    oidc_util_base64url_decode(r->pool, &dec, apr_pstrmemdup(r->pool, first + 1, second - first - 1)), 0);
	oidc_json_t *payload = NULL;
	ck_assert_msg(oidc_json_decode_object(r, dec, &payload) == TRUE, "payload is not JSON: %s", dec);
	return payload;
}

/* the parameters named in "copy_from_request" are copied into the request object, and only those; a signed one
 * carries them as plain JSON */
START_TEST(test_proto_request_object_copies_the_named_parameters) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_cfg_provider_client_secret_set(r->pool, provider, "jar-signing-shared-secret-0123456789");

	const char *loc = e2e_request_object_location(r, c, provider,
						      "{\"request_object_type\":\"request\",\"copy_from_request\":["
						      "\"scope\"],\"crypto\":{\"sign_alg\":\"HS256\"}}",
						      "state-ro-copy");
	oidc_json_t *payload = e2e_request_object_payload(r, e2e_request_object_by_value(r, loc));
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "scope")), "openid");
	ck_assert_ptr_null(oidc_json_object_get(payload, "nonce"));
	ck_assert_ptr_null(oidc_json_object_get(payload, "redirect_uri"));
	oidc_json_decref(payload);
}
END_TEST

/*
 * the request object names the client as its issuer and the provider as its audience, lives for "ttl" seconds (30
 * when not configured), carries the "static" claims and the parameters it is told to copy, is signed with the
 * configured algorithm, and the parameters it is told to remove are left out of the authorization request
 */
START_TEST(test_proto_request_object_claims) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "jar-signing-shared-secret-0123456789";
	oidc_jose_error_t err;
	const struct {
		const char *ttl;
		int lifetime;
	} cases[] = {{",\"ttl\":60", 60}, {"", 30}};
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		oidc_cfg_provider_request_object_set(
		    r->pool, provider,
		    apr_psprintf(r->pool,
				 "{\"request_object_type\":\"request\",\"copy_from_request\":[\"scope\"],"
				 "\"copy_and_remove_from_request\":[\"acr_values\"],\"static\":{\"foo\":\"bar\"}%s,"
				 "\"crypto\":{\"sign_alg\":\"HS256\"}}",
				 cases[i].ttl));
		apr_table_unset(r->headers_out, "Location");
		oidc_proto_auth_request_t request = {
		    .redirect_uri = "https://www.example.com/protected/",
		    .state = apr_psprintf(r->pool, "state-ro-claims-%d", (int)i),
		    .auth_request_params = "acr_values=urn:mfa",
		};
		ck_assert_int_eq(oidc_request_auth(r, c, provider, &request, e2e_make_proto_state(r)),
				 HTTP_MOVED_TEMPORARILY);
		const char *loc = apr_table_get(r->headers_out, "Location");
		ck_assert_ptr_nonnull(loc);
		ck_assert_msg(_oidc_strstr(loc, "scope=openid") != NULL, "a copied parameter stays: %s", loc);
		ck_assert_msg(_oidc_strstr(loc, "acr_values") == NULL, "a removed parameter is gone: %s", loc);

		const char *jws = e2e_request_object_by_value(r, loc);
		oidc_jwt_t *jwt = NULL;
		oidc_jwk_t *jwk = NULL;
		/* the key that the module signs with, with a kid to be listed under */
		ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
		ck_assert_msg(oidc_jose_jwt_parse(r->pool, jws, &jwt, NULL, FALSE, &err) == TRUE, "%s",
			      oidc_jose_e2s(r->pool, err));
		ck_assert_str_eq(jwt->header.alg, "HS256");
		ck_assert_msg(
		    oidc_jose_jwt_verify(r->pool, jwt, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), &err) == TRUE,
		    "%s", oidc_jose_e2s(r->pool, err));
		oidc_jose_jwk_destroy(jwk);
		oidc_jose_jwt_destroy(jwt);

		oidc_json_t *payload = e2e_request_object_payload(r, jws);
		ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "iss")),
				 oidc_cfg_provider_client_id_get(provider));
		ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "aud")),
				 oidc_cfg_provider_issuer_get(provider));
		oidc_json_int_t iat = oidc_json_integer_value(oidc_json_object_get(payload, "iat"));
		oidc_json_int_t now = apr_time_sec(apr_time_now());
		ck_assert_msg((iat <= now) && (iat >= now - 5), "iat %lld, now %lld", (long long)iat, (long long)now);
		ck_assert_msg(oidc_json_integer_value(oidc_json_object_get(payload, "nbf")) == iat, "nbf");
		ck_assert_msg(oidc_json_integer_value(oidc_json_object_get(payload, "exp")) == iat + cases[i].lifetime,
			      "exp %lld, iat %lld",
			      (long long)oidc_json_integer_value(oidc_json_object_get(payload, "exp")), (long long)iat);
		ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "foo")), "bar");
		ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "scope")), "openid");
		ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "acr_values")), "urn:mfa");
		oidc_json_decref(payload);
	}
}
END_TEST

/*
 * an encrypted request object is a nested JWT, encrypted with a key derived from the client secret of the size that
 * its "alg" takes, by default with A128CBC-HS256, and decrypts to the whole of the signed request object
 */
START_TEST(test_proto_request_object_encrypted_symmetric_decrypts) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *secret = "jar-encryption-shared-secret-0123456789";
	static const char *const algs[] = {"A128KW", "A256KW"};
	oidc_jose_error_t err;
	oidc_cfg_provider_client_secret_set(r->pool, provider, secret);

	for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
		const char *loc = e2e_request_object_location(
		    r, c, provider,
		    apr_psprintf(r->pool,
				 "{\"request_object_type\":\"request\",\"crypto\":{\"sign_alg\":\"HS256\","
				 "\"crypt_alg\":\"%s\"}}",
				 algs[i]),
		    apr_psprintf(r->pool, "state-ro-sym-%d", (int)i));
		const char *jwe = e2e_request_object_by_value(r, loc);
		char *alg = NULL, *enc = NULL;
		ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, jwe, &alg, &enc, NULL));
		ck_assert_str_eq(alg, algs[i]);
		ck_assert_str_eq(enc, "A128CBC-HS256");

		oidc_jwk_t *jwk = NULL;
		/* the key that the module encrypts with, with a kid to be listed under */
		ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, oidc_jose_alg2keysize(algs[i]),
								OIDC_JOSE_ALG_SHA256, TRUE, &jwk),
				 TRUE);
		char *plaintext = NULL;
		int plaintext_len = 0;
		ck_assert_msg(oidc_jose_jwe_decrypt(r->pool, jwe, oidc_util_key_symmetric_merge(r->pool, NULL, jwk),
						    &plaintext, &plaintext_len, &err, TRUE) == TRUE,
			      "%s: %s", algs[i], oidc_jose_e2s(r->pool, err));
		oidc_jose_jwk_destroy(jwk);
		ck_assert_int_eq(plaintext_len, (int)_oidc_strlen(plaintext));

		oidc_json_t *payload = e2e_request_object_payload(r, plaintext);
		ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "iss")),
				 oidc_cfg_provider_client_id_get(provider));
		oidc_json_decref(payload);
	}
}
END_TEST

/* a request object is encrypted with the provider's encryption key, not with a signing key listed before it,
 * and names that key */
START_TEST(test_proto_request_object_encrypted_to_the_encryption_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	oidc_jose_error_t err;

	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-enc#%s/private.pem", dir)));
	oidc_jwk_t *priv = APR_ARRAY_IDX(oidc_cfg_private_keys_get(c), 0, oidc_jwk_t *);
	char *s_pub = NULL;
	ck_assert_int_eq(oidc_jose_jwk_to_public_json(r->pool, priv, &s_pub, &err), TRUE);
	oidc_json_t *j_sig = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, s_pub, &j_sig), TRUE);
	oidc_json_object_set_new(j_sig, "use", oidc_json_string("sig"));
	oidc_json_object_set_new(j_sig, "kid", oidc_json_string("sig-1"));
	oidc_json_t *j_enc = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, s_pub, &j_enc), TRUE);
	oidc_json_object_set_new(j_enc, "use", oidc_json_string("enc"));
	oidc_json_object_set_new(j_enc, "kid", oidc_json_string("enc-1"));
	const char *jwks_body =
	    apr_psprintf(r->pool, "{\"keys\":[%s,%s]}", oidc_json_encode(r->pool, j_sig, OIDC_JSON_COMPACT),
			 oidc_json_encode(r->pool, j_enc, OIDC_JSON_COMPACT));
	oidc_json_decref(j_sig);
	oidc_json_decref(j_enc);
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks_body};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	ck_assert_ptr_null(oidc_cfg_provider_jwks_uri_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool)));

	const char *loc =
	    e2e_request_object_location(r, c, provider,
					"{\"request_object_type\":\"request\",\"crypto\":{\"sign_alg\":\"none\","
					"\"crypt_alg\":\"RSA-OAEP\",\"crypt_enc\":\"A128CBC-HS256\"}}",
					"state-ro-enc-kid");
	char *kid = NULL;
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, e2e_request_object_by_value(r, loc), NULL, NULL, &kid));
	ck_assert_ptr_nonnull(kid);
	ck_assert_str_eq(kid, "enc-1");

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* the public JWK of the test RSA key, for encryption, as the provider's JWKS lists it */
static const char *e2e_rsa_enc_jwk(request_rec *r, oidc_cfg_t *c) {
	oidc_jose_error_t err;
	const char *dir = oidc_test_srcdir();
	ck_assert_ptr_null(oidc_cmd_private_keys_set(oidc_test_cmd_get(OIDCPrivateKeyFiles), NULL,
						     apr_psprintf(r->pool, "rsa-enc#%s/private.pem", dir)));
	char *s_pub = NULL;
	ck_assert_int_eq(oidc_jose_jwk_to_public_json(
			     r->pool, APR_ARRAY_IDX(oidc_cfg_private_keys_get(c), 0, oidc_jwk_t *), &s_pub, &err),
			 TRUE);
	oidc_json_t *j_enc = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, s_pub, &j_enc), TRUE);
	oidc_json_object_set_new(j_enc, "use", oidc_json_string("enc"));
	oidc_json_object_set_new(j_enc, "kid", oidc_json_string("enc-only"));
	const char *s = oidc_json_encode(r->pool, j_enc, OIDC_JSON_COMPACT);
	oidc_json_decref(j_enc);
	return s;
}

/*
 * the key that a request object is encrypted to is found when it is the only one that the provider publishes; a
 * cached JWKS without a "keys" array, which a fetch would never have stored, refuses the authorization request
 */
START_TEST(test_proto_request_object_encryption_jwks) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *config =
	    "{\"request_object_type\":\"request\",\"crypto\":{\"sign_alg\":\"none\",\"crypt_alg\":\"RSA-OAEP\"}}";

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = apr_psprintf(r->pool, "{\"keys\":[%s]}", e2e_rsa_enc_jwk(r, c))};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	ck_assert_ptr_null(oidc_cfg_provider_jwks_uri_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool)));
	char *kid = NULL;
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(
	    r, e2e_request_object_by_value(r, e2e_request_object_location(r, c, provider, config, "state-ro-jwks-1")),
	    NULL, NULL, &kid));
	ck_assert_str_eq(kid, "enc-only");
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* the forced fetch fails, and the cache holds a JWKS without keys for that URL */
	oidc_test_http_response_t fail = {.status_code = 500, .content_type = "text/plain", .body = "down"};
	srv = oidc_test_http_server_start(r->pool, &fail);
	ck_assert_ptr_nonnull(srv);
	const char *url = oidc_test_http_server_url(srv, r->pool);
	ck_assert_ptr_null(oidc_cfg_provider_jwks_uri_set(r->pool, provider, url));
	ck_assert_int_eq(oidc_cache_set_jwks(r, url, "{\"keys\":{}}", apr_time_now() + apr_time_from_sec(60)), TRUE);
	e2e_request_object_refused(r, c, provider, config, "state-ro-jwks-2");
	oidc_test_http_server_stop(srv);
}
END_TEST

/* an unsupported crypt_alg maps to no key type: request object creation fails
 * and the authorization request is refused */
START_TEST(test_proto_request_auth_with_request_object_encrypt_bad_alg) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	e2e_request_object_refused(r, c, provider, "{\"crypto\":{\"sign_alg\":\"none\",\"crypt_alg\":\"BOGUS\"}}",
				   "state-ro-enc-3");
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/* a request object that cannot be made, or published, refuses the authorization request */
START_TEST(test_proto_fault_request_object) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *by_reference = "{\"crypto\":{\"sign_alg\":\"none\"}}";
	const char *by_value_unsigned = "{\"request_object_type\":\"request\",\"crypto\":{\"sign_alg\":\"none\"}}";
	const char *by_value_signed = "{\"request_object_type\":\"request\",\"crypto\":{\"sign_alg\":\"HS256\"}}";
	const char *by_value_encrypted =
	    "{\"request_object_type\":\"request\",\"crypto\":{\"sign_alg\":\"none\",\"crypt_alg\":\"A128KW\"}}";
	oidc_cfg_provider_client_secret_set(r->pool, provider, "jar-signing-shared-secret-0123456789");

	/* no random bytes for the reference under which it is published */
	oidc_test_fault_arm("RAND_bytes", 0, 1);
	e2e_request_object_refused(r, c, provider, by_reference, "state-rof-1");
	ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 1);
	oidc_test_fault_clear();

	/* it cannot be stored under that reference: the provider would find nothing behind it; the store is made to
	 * fail through the lock of the shm cache, which another cache backend does not take */
	if (oidc_test_cache_is_shm() == TRUE) {
		oidc_test_fault_arm("apr_global_mutex_lock", 0, 1);
		e2e_request_object_refused(r, c, provider, by_reference, "state-rof-2");
		ck_assert_uint_eq(oidc_test_fault_fired("apr_global_mutex_lock"), 1);
		oidc_test_fault_clear();
	}

	/* it cannot be serialized, unsigned or signed; nor encrypted then, which used to go on with nothing to
	 * encrypt */
	oidc_test_fault_arm("cjose_base64url_encode", 0, -1);
	e2e_request_object_refused(r, c, provider, by_value_unsigned, "state-rof-3");
	ck_assert_uint_gt(oidc_test_fault_fired("cjose_base64url_encode"), 0);
	oidc_test_fault_clear();
	oidc_test_fault_arm("cjose_base64url_encode", 0, 1);
	e2e_request_object_refused(r, c, provider, by_value_encrypted, "state-rof-3e");
	ck_assert_uint_eq(oidc_test_fault_fired("cjose_base64url_encode"), 1);
	oidc_test_fault_clear();
	oidc_test_fault_arm("cjose_jws_export", 0, 1);
	e2e_request_object_refused(r, c, provider, by_value_signed, "state-rof-4");
	ck_assert_uint_eq(oidc_test_fault_fired("cjose_jws_export"), 1);
	oidc_test_fault_clear();

	/* and each of them is sent when nothing fails */
	const char *loc = e2e_request_object_location(r, c, provider, by_reference, "state-rof-5");
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL, "request_uri= must appear: %s", loc);
	loc = e2e_request_object_location(r, c, provider, by_value_unsigned, "state-rof-6");
	ck_assert_msg(_oidc_strstr(loc, "&request=") != NULL, "request= must appear: %s", loc);
	loc = e2e_request_object_location(r, c, provider, by_value_signed, "state-rof-7");
	ck_assert_msg(_oidc_strstr(loc, "&request=") != NULL, "request= must appear: %s", loc);
	loc = e2e_request_object_location(r, c, provider, by_value_encrypted, "state-rof-8");
	ck_assert_msg(_oidc_strstr(loc, "&request=") != NULL, "request= must appear: %s", loc);
}
END_TEST
#endif

START_TEST(test_proto_request_auth_with_copy_and_remove_from_request) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	/* same shape as the request_object_rs256 test but with copy_and_remove_from_request
	 * including "state" — this exercises oidc_request_uri_delete_from_request */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-sig#%s/private.pem", dir))));

	oidc_cfg_provider_request_object_set(
	    r->pool, provider, "{\"crypto\":{\"sign_alg\":\"RS256\"},\"copy_and_remove_from_request\":[\"state\"]}");

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-to-strip",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "request_uri=") != NULL, "request_uri= parameter must appear in the URL");
	/* state was marked copy_and_remove => it must have been stripped from the redirect */
	ck_assert_msg(_oidc_strstr(loc, "state=") == NULL, "state= must have been removed from the URL, got: %s", loc);
}
END_TEST

/* run an authorization request with an embedded (request=) unsigned (alg=none) request object
 * that copies the custom "client_ref=1234" parameter and the spec-defined "state=98765"
 * parameter via copy_from_request, then extract the request object from the authorization URL
 * and return its decoded JSON payload */
static oidc_json_t *e2e_request_object_copy_params_payload(request_rec *r) {
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_cfg_provider_request_object_set(r->pool, provider,
					     "{\"crypto\":{\"sign_alg\":\"none\"},\"request_object_type\":\"request\","
					     "\"copy_from_request\":[\"client_ref\",\"state\"]}");

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "98765",
	    .auth_request_params = "client_ref=1234",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);

	/* pull the embedded request object out of the request= parameter */
	const char *jwt = _oidc_strstr(loc, "&request=");
	ck_assert_msg(jwt != NULL, "request= parameter must appear in the authorization URL: %s", loc);
	jwt += _oidc_strlen("&request=");
	const char *amp = _oidc_strstr(jwt, "&");
	if (amp != NULL)
		jwt = apr_pstrmemdup(r->pool, jwt, amp - jwt);

	/* decode the payload section of the (unsigned) compact JWT */
	const char *dot1 = _oidc_strstr(jwt, ".");
	ck_assert_ptr_nonnull(dot1);
	const char *dot2 = _oidc_strstr(dot1 + 1, ".");
	ck_assert_ptr_nonnull(dot2);
	char *s_payload = NULL;
	ck_assert_int_gt(
	    oidc_util_base64url_decode(r->pool, &s_payload, apr_pstrmemdup(r->pool, dot1 + 1, dot2 - (dot1 + 1))), 0);

	oidc_json_t *payload = json_loads(s_payload, 0, NULL);
	ck_assert_ptr_nonnull(payload);
	return payload;
}

START_TEST(test_proto_request_auth_request_object_copy_param_types) {
	request_rec *r = oidc_test_request_get();

	oidc_json_t *payload = e2e_request_object_copy_params_payload(r);

	/* a custom parameter value that parses as JSON is interpreted as its JSON type */
	oidc_json_t *v = oidc_json_object_get(payload, "client_ref");
	ck_assert_ptr_nonnull(v);
	ck_assert_msg(oidc_json_is_integer(v), "copied request parameter must be a JSON integer, got JSON type %d",
		      oidc_json_typeof(v));
	ck_assert_int_eq((int)oidc_json_integer_value(v), 1234);

	/* parameters defined as strings in the OpenID Connect specification (such as "state")
	 * must be copied verbatim as JSON strings, never as another JSON type */
	v = oidc_json_object_get(payload, "state");
	ck_assert_ptr_nonnull(v);
	ck_assert_msg(oidc_json_is_string(v), "copied state parameter must be a JSON string, got JSON type %d",
		      oidc_json_typeof(v));
	ck_assert_str_eq(oidc_json_string_value(v), "98765");

	oidc_json_decref(payload);
}
END_TEST

void oidc_test_proto_request_object(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "request_object", 30);
	tcase_add_test(tc, test_proto_private_keys_load_from_pem);
	tcase_add_test(tc, test_proto_request_auth_with_request_object_none);
	tcase_add_test(tc, test_proto_request_auth_with_request_object_rs256);
	tcase_add_test(tc, test_proto_request_auth_request_object_type);
	tcase_add_test(tc, test_proto_request_auth_request_object_signing_keys);
	tcase_add_test(tc, test_proto_request_auth_request_object_url_override);
	tcase_add_test(tc, test_proto_request_auth_with_request_object_encrypted_symmetric);
	tcase_add_test(tc, test_proto_request_auth_with_request_object_encrypted_rsa);
	tcase_add_test(tc, test_proto_request_object_copies_the_named_parameters);
	tcase_add_test(tc, test_proto_request_object_claims);
	tcase_add_test(tc, test_proto_request_object_encrypted_symmetric_decrypts);
	tcase_add_test(tc, test_proto_request_object_encrypted_to_the_encryption_key);
	tcase_add_test(tc, test_proto_request_object_encryption_jwks);
	tcase_add_test(tc, test_proto_request_auth_with_request_object_encrypt_bad_alg);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(tc, test_proto_fault_request_object);
#endif
	tcase_add_test(tc, test_proto_request_auth_with_copy_and_remove_from_request);
	tcase_add_test(tc, test_proto_request_auth_request_object_copy_param_types);
}
