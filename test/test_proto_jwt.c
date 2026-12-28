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

/* proto/jwt.c: validating and verifying a JWT */

#include "test_proto.h"

START_TEST(test_proto_validate_jwt) {
	request_rec *r = oidc_test_request_get();

	oidc_jwt_t *jwt = NULL;
	oidc_jose_error_t err;

	const char *s_secret = "mysecretwithmorethan32characters";
	const char *s_issuer = "https://localhost";
	apr_time_t now = apr_time_sec(apr_time_now());

	const char *s_jwt_header = "{"
				   "\"alg\": \"HS256\""
				   "}";

	const char *s_jwt_payload = "{"
				    "\"nonce\": \"543210,\","
				    "\"iat\": %" APR_TIME_T_FMT ","
				    "\"sub\": \"alice\","
				    "\"iss\": \"%s\","
				    "\"aud\": \"bob\","
				    "\"exp\": %" APR_TIME_T_FMT "}";
	s_jwt_payload = apr_psprintf(r->pool, s_jwt_payload, now, s_issuer, now + 600);

	char *s_jwt_header_encoded = NULL;
	oidc_util_base64url_encode(r, &s_jwt_header_encoded, s_jwt_header, (int)_oidc_strlen(s_jwt_header),
				   OIDC_BASE64URL_PADDING_STRIP);

	char *s_jwt_payload_encoded = NULL;
	oidc_util_base64url_encode(r, &s_jwt_payload_encoded, s_jwt_payload, (int)_oidc_strlen(s_jwt_payload),
				   OIDC_BASE64URL_PADDING_STRIP);

	char *s_jwt_message = apr_psprintf(r->pool, "%s.%s", s_jwt_header_encoded, s_jwt_payload_encoded);

	unsigned int md_len = 0;
	unsigned char md[EVP_MAX_MD_SIZE];
	const EVP_MD *digest = EVP_get_digestbyname("sha256");

	ck_assert_ptr_nonnull(HMAC(digest, (const unsigned char *)s_secret, (int)_oidc_strlen(s_secret),
				   (const unsigned char *)s_jwt_message, _oidc_strlen(s_jwt_message), md, &md_len));

	char *s_jwt_signature_encoded = NULL;
	oidc_util_base64url_encode(r, &s_jwt_signature_encoded, (const char *)md, md_len, OIDC_BASE64URL_PADDING_STRIP);

	char *s_jwt =
	    apr_psprintf(r->pool, "%s.%s.%s", s_jwt_header_encoded, s_jwt_payload_encoded, s_jwt_signature_encoded);

	ck_assert_jwt_parses(r->pool, s_jwt, jwt, NULL, err);

	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, s_secret, 0, NULL, TRUE, &jwk), TRUE);
	ck_assert_ptr_nonnull(jwk);

	ck_assert_int_eq(oidc_jose_jwt_verify(r->pool, jwt, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), &err),
			 TRUE);

	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, s_issuer, TRUE, TRUE, 10), TRUE);

	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

START_TEST(test_proto_jwt_validate_edge_cases) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = r->pool;
	apr_time_t now = apr_time_sec(apr_time_now());
	oidc_jwt_t *jwt = NULL;

	/* missing iss with required iss must fail */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = NULL;
	jwt->payload.iat = now;
	jwt->payload.exp = now + 60;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://expected.example.com", TRUE, TRUE, 10), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* iss mismatch must fail */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://other.example.com");
	jwt->payload.iat = now;
	jwt->payload.exp = now + 60;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://expected.example.com", TRUE, TRUE, 10), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* iss==NULL on input means no issuer check; a valid window passes */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://any.example.com");
	jwt->payload.iat = now;
	jwt->payload.exp = now + 60;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, NULL, TRUE, TRUE, 10), TRUE);
	oidc_jose_jwt_destroy(jwt);

	/* expired JWT must fail */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.iat = now - 7200;
	jwt->payload.exp = now - 3600;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 10), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* missing exp with exp mandatory must fail */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.iat = now;
	jwt->payload.exp = OIDC_JWT_CLAIM_TIME_EMPTY;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 10), FALSE);
	/* same JWT, but with exp not mandatory: passes */
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", FALSE, TRUE, 10), TRUE);
	oidc_jose_jwt_destroy(jwt);

	/* iat in the far future must fail */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.iat = now + 3600;
	jwt->payload.exp = now + 7200;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 10), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* missing iat with iat mandatory must fail */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.iat = OIDC_JWT_CLAIM_TIME_EMPTY;
	jwt->payload.exp = now + 60;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 10), FALSE);
	/* iat not mandatory: passes */
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, FALSE, 10), TRUE);
	oidc_jose_jwt_destroy(jwt);

	/* negative slack disables the iat window check */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.iat = now - 1000000;
	jwt->payload.exp = now + 60;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, -1), TRUE);
	oidc_jose_jwt_destroy(jwt);

	/* a slack of 0 does not: it is the strictest window, not none at all */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.iat = now - 1000000;
	jwt->payload.exp = now + 60;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 0), FALSE);
	jwt->payload.iat = now + 1000000;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 0), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* iat older than the slack window (with a still-valid exp) must fail */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.iat = now - 7200;
	jwt->payload.exp = now + 3600;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 10), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* a JSON NumericDate can exceed every integer type: validation must compare it without an
	 * out-of-range cast, and later conversion sites clamp it through oidc_util_apr_time_from_sec */
	jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->payload.iss = apr_pstrdup(pool, "https://idp.example.com");
	jwt->payload.iat = now;
	jwt->payload.exp = 1e300;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 10), TRUE);
	jwt->payload.exp = -2;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 10), FALSE);
	jwt->payload.exp = 1e300;
	jwt->payload.iat = 1e300;
	ck_assert_int_eq(oidc_proto_jwt_validate(r, jwt, "https://idp.example.com", TRUE, TRUE, 10), FALSE);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/*
 * a signature failure on a JWT without a kid triggers a forced JWKs refresh, but only when the keys
 * came from a JWKs URI in the first place: a symmetric signature never does, so a bad HS256 token from
 * a client must fail without the verifier ever contacting the JWKs URI (it used to, handing the HTTP
 * layer the request -- and with no jwks_uri configured at all, a NULL URL plus a retry back-off)
 */
START_TEST(test_proto_jwt_verify_no_kid_retry_needs_jwks_uri) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;
	oidc_jwks_uri_t jwks_uri;
	_oidc_memset(&jwks_uri, 0, sizeof(jwks_uri));

	/* a mock JWKs endpoint that serves exactly two requests, both of which this test makes itself at the
	 * end: a fetch by the verifier would take the first slot, and its request path would give it away */
	oidc_test_http_response_t resps[2] = {
	    {.status_code = 200, .content_type = "application/json", .body = "{\"keys\":[]}"},
	    {.status_code = 200, .content_type = "application/json", .body = "{\"keys\":[]}"}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resps, 2);
	ck_assert_ptr_nonnull(srv);
	const char *url = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.uri = apr_pstrcat(r->pool, url, "/jwks", NULL);

	/* an HS256 token (no kid) signed with one secret, verified against another */
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, "the-verification-secret-0123456789", 0, NULL, TRUE, &jwk),
			 TRUE);
	char *s = proto_sign_idtoken_hs256(r, "alice", NULL, "a-different-signing-secret-0123456789");
	ck_assert_jwt_parses(r->pool, s, jwt, NULL, err);
	ck_assert_ptr_null(jwt->header.kid);
	ck_assert_int_eq(
	    oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), NULL),
	    FALSE);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_destroy(jwk);

	/* and with no JWKs URI configured at all the failure stands without any fetch attempt either */
	_oidc_memset(&jwks_uri, 0, sizeof(jwks_uri));
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, "the-verification-secret-0123456789", 0, NULL, TRUE, &jwk),
			 TRUE);
	ck_assert_jwt_parses(r->pool, s, jwt, NULL, err);
	ck_assert_int_eq(
	    oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), NULL),
	    FALSE);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_destroy(jwk);

	/* the two requests the mock server serves are these deliberate ones, not a JWKs fetch by the verifier
	 * (which would have taken the first slot and left the second of these refused) */
	/* short timeouts, no retries: if the verifier did use up the slots these must fail fast rather than
	 * hang the test, so that the assertions below are what report it */
	oidc_http_timeout_t to = {.request_timeout = 1, .connect_timeout = 1, .retries = 0, .retry_interval = 0};
	for (int i = 0; i < 2; i++) {
		char *response = NULL;
		long status = 0;
		oidc_http_options_t opts = {.timeout = &to,
					    .proxy = oidc_cfg_outgoing_proxy_get(c),
					    .ssl_validate_server = FALSE,
					    .response_code = &status};
		oidc_http_get(r, apr_pstrcat(r->pool, url, "/not-the-verifier", NULL), NULL, &opts, &response);
	}
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	ck_assert_str_eq(oidc_test_http_server_captured(srv, 0)->path, "/not-the-verifier");
	ck_assert_str_eq(oidc_test_http_server_captured(srv, 1)->path, "/not-the-verifier");
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_proto_jwt_verify_paths) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwt_t *jwt = NULL;
	oidc_jwks_uri_t jwks_uri;
	_oidc_memset(&jwks_uri, 0, sizeof(jwks_uri));

	/* an explicitly configured algorithm must match the JWT header algorithm */
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "HS256");
	ck_assert_int_eq(oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, NULL, "RS256"), FALSE);

	/* without a configured algorithm an unset/none JWT algorithm is refused outright */
	jwt->header.alg = NULL;
	ck_assert_int_eq(oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, NULL, NULL), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* a JWKs URI that cannot be retrieved fails the verification of an asymmetric signature */
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "RS256");
	jwks_uri.uri = "http://127.0.0.1:1/jwks";
	ck_assert_int_eq(oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, NULL, NULL), FALSE);
	oidc_jose_jwt_destroy(jwt);

	/* verify a real HS256 signature against the merged symmetric key, without any JWKs URI
	 * (static keys only) and with a JWKs URI set (skipped for a symmetric signature) */
	const char *secret = "jwt-verify-secret-long-enough-123";
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	char *s = proto_sign_idtoken_hs256(r, "alice", NULL, secret);
	ck_assert_jwt_parses(r->pool, s, jwt, NULL, err);
	_oidc_memset(&jwks_uri, 0, sizeof(jwks_uri));
	ck_assert_int_eq(
	    oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), NULL),
	    TRUE);
	jwks_uri.uri = "https://idp.example.com/jwks";
	ck_assert_int_eq(
	    oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), NULL),
	    TRUE);
	/* ... and with that algorithm configured, but not with another one, although the key would verify it */
	ck_assert_int_eq(
	    oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), "HS256"),
	    TRUE);
	ck_assert_int_eq(
	    oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 1, oidc_util_key_symmetric_merge(r->pool, NULL, jwk), "RS256"),
	    FALSE);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_destroy(jwk);

	/* the first-segment of the compact serialization must be valid base64url */
	ck_assert_ptr_null(oidc_jose_jwt_header_peek(r, "!!!.x.y", NULL, NULL, NULL));

	/* signing with a key that does not match the algorithm fails sign-and-serialize */
	jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "RS256");
	jwk = NULL;
	ck_assert_int_eq(oidc_util_key_symmetric_create(r, secret, 0, NULL, TRUE, &jwk), TRUE);
	char *cser = NULL;
	ck_assert_int_eq(oidc_proto_jwt_sign_and_serialize(r, jwk, jwt, &cser), FALSE);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_destroy(jwk);
}
END_TEST

/* the key -> JWS algorithm rule shared by the DPoP proofs, signed_jwt and the FAPI20 private_key_jwt default */
START_TEST(test_proto_jwt_alg_for_key) {
	request_rec *r = oidc_test_request_get();
	oidc_jose_error_t err;
	oidc_jwk_t *rsa = NULL;
	oidc_jwk_t *ec = NULL;

	ck_assert_msg(oidc_jose_jwk_parse_pem_private_key(r->pool, "rsa-1",
							  apr_psprintf(r->pool, "%s/private.pem", oidc_test_srcdir()),
							  &rsa, &err) == TRUE,
		      "could not load RSA key: %s", oidc_jose_e2s(r->pool, err));
	ck_assert_msg(oidc_jose_jwk_parse_pem_private_key(r->pool, "ec-1",
							  apr_psprintf(r->pool, "%s/ecpriv.key", oidc_test_srcdir()),
							  &ec, &err) == TRUE,
		      "could not load EC key: %s", oidc_jose_e2s(r->pool, err));

	ck_assert_str_eq(oidc_proto_jwt_alg_for_key(rsa, FALSE), "RS256");
	ck_assert_str_eq(oidc_proto_jwt_alg_for_key(rsa, TRUE), "PS256");
	ck_assert_str_eq(oidc_proto_jwt_alg_for_key(ec, FALSE), "ES512");
	ck_assert_str_eq(oidc_proto_jwt_alg_for_key(ec, TRUE), "ES512");
	ck_assert_ptr_null(oidc_proto_jwt_alg_for_key(NULL, TRUE));

	oidc_jose_jwk_destroy(rsa);
	oidc_jose_jwk_destroy(ec);
}
END_TEST

START_TEST(test_proto_jwt_header_peek) {
	request_rec *r = oidc_test_request_get();
	char *alg = NULL;
	char *enc = NULL;
	char *kid = NULL;
	char *hdr = NULL;

	/* a minimal valid JWT-shaped string: only the first segment is decoded */
	/* header: {"alg":"RS256","kid":"1e9gdk7"} */
	const char *jwt = "eyJraWQiOiIxZTlnZGs3IiwiYWxnIjoiUlMyNTYifQ.payload.sig";
	hdr = oidc_jose_jwt_header_peek(r, jwt, &alg, &enc, &kid);
	ck_assert_ptr_nonnull(hdr);
	ck_assert_ptr_nonnull(alg);
	ck_assert_str_eq(alg, "RS256");
	ck_assert_ptr_nonnull(kid);
	ck_assert_str_eq(kid, "1e9gdk7");
	/* enc was not present in the header */
	ck_assert_msg(enc == NULL || enc[0] == '\0', "enc should be empty/absent");

	/* the encryption algorithm of a JWE header, asked for on its own */
	/* header: {"alg":"dir","enc":"A256GCM"} */
	enc = NULL;
	ck_assert_ptr_nonnull(
	    oidc_jose_jwt_header_peek(r, "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..iv.ct.tag", NULL, &enc, NULL));
	ck_assert_ptr_nonnull(enc);
	ck_assert_str_eq(enc, "A256GCM");

	/* NULL input must be tolerated (treated as empty) and return NULL */
	alg = NULL;
	hdr = oidc_jose_jwt_header_peek(r, NULL, &alg, NULL, NULL);
	ck_assert_ptr_null(hdr);

	/* no separator: returns NULL */
	hdr = oidc_jose_jwt_header_peek(r, "not.a.jwt-but-has-dots", &alg, NULL, NULL);
	/* "not.a.jwt-but-has-dots" has dots, but only the first segment is the part before the first dot;
	 * "not" is not a valid base64url-decoded JSON object so alg should not be populated */
	if (hdr != NULL) {
		/* tolerate result depending on base64url-decoding behavior, but alg must not be RS256 here */
		ck_assert_msg(alg == NULL || _oidc_strcmp(alg, "RS256") != 0,
			      "alg must not be RS256 for non-JWT input");
	}

	/* no '.' at all returns NULL */
	hdr = oidc_jose_jwt_header_peek(r, "no-dot-here", NULL, NULL, NULL);
	ck_assert_ptr_null(hdr);
}
END_TEST

/* the public JWK of test/public.pem, optionally with its modulus altered so that it is another RSA key */
static const char *e2e_rsa_public_jwk_json(request_rec *r, apr_byte_t altered) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	char *s_json = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_pem_public_key(
			     r->pool, NULL, apr_psprintf(r->pool, "%s/public.pem", oidc_test_srcdir()), &jwk, &err),
			 TRUE);
	ck_assert_int_eq(oidc_jose_jwk_to_json(r->pool, jwk, &s_json, &err), TRUE);
	oidc_jose_jwk_destroy(jwk);
	if (altered) {
		char *n = strstr(s_json, "\"n\":\"");
		ck_assert_ptr_nonnull(n);
		n += 5 + 16;
		*n = (*n == 'A') ? 'B' : 'A';
	}
	return s_json;
}

/* an RS256 JWT without a kid, signed with the private key of test/private.pem */
static oidc_jwt_t *e2e_rs256_jwt_without_kid(request_rec *r) {
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_pem_private_key(
			     r->pool, NULL, apr_psprintf(r->pool, "%s/private.pem", oidc_test_srcdir()), &jwk, &err),
			 TRUE);
	oidc_jwt_t *jwt = oidc_jose_jwt_new(r->pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(r->pool, "RS256");
	oidc_json_object_set_new(jwt->payload.value.json, "sub", oidc_json_string("alice"));
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, jwk, FALSE, &err), TRUE);
	char *cser = oidc_jose_jwt_serialize(r->pool, jwt, &err);
	ck_assert_ptr_nonnull(cser);
	oidc_jose_jwk_destroy(jwk);
	oidc_jose_jwt_destroy(jwt);

	jwt = NULL;
	ck_assert_jwt_parses(r->pool, cser, jwt, NULL, err);
	ck_assert_ptr_null(jwt->header.kid);
	return jwt;
}

/*
 * key rollover without a kid: when the signature does not verify with any of the cached keys, the verifier
 * refreshes the JWKs from the jwks_uri once and verifies again with the new set
 */
START_TEST(test_proto_jwt_verify_no_kid_rollover_refresh) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* first another RSA key, as before a rollover, then the signing key */
	oidc_test_http_response_t resps[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"keys\":[%s]}", e2e_rsa_public_jwk_json(r, TRUE))},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"keys\":[%s]}", e2e_rsa_public_jwk_json(r, FALSE))}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resps, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 3600;

	oidc_jwt_t *jwt = e2e_rs256_jwt_without_kid(r);
	ck_assert_int_eq(oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 0, NULL, NULL), TRUE);
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);

	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* ... and when the refreshed JWKs do not verify it either, it is refused */
START_TEST(test_proto_jwt_verify_no_kid_refresh_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	oidc_test_http_response_t resps[2] = {
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"keys\":[%s]}", e2e_rsa_public_jwk_json(r, TRUE))},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = apr_psprintf(r->pool, "{\"keys\":[%s]}", e2e_rsa_public_jwk_json(r, TRUE))}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resps, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t jwks_uri = {0};
	jwks_uri.uri = oidc_test_http_server_url(srv, r->pool);
	jwks_uri.refresh_interval = 3600;

	oidc_jwt_t *jwt = e2e_rs256_jwt_without_kid(r);
	ck_assert_int_eq(oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 0, NULL, NULL), FALSE);
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);

	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* without a jwks_uri an asymmetric signature is verified with the statically configured keys alone */
START_TEST(test_proto_jwt_verify_static_keys_without_jwks_uri) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	ck_assert_int_eq(oidc_jose_jwk_parse_pem_public_key(
			     r->pool, NULL, apr_psprintf(r->pool, "%s/public.pem", oidc_test_srcdir()), &jwk, &err),
			 TRUE);
	apr_hash_t *static_keys = apr_hash_make(r->pool);
	apr_hash_set(static_keys, "static", APR_HASH_KEY_STRING, jwk);
	oidc_jwks_uri_t jwks_uri = {0};

	oidc_jwt_t *jwt = e2e_rs256_jwt_without_kid(r);
	ck_assert_int_eq(oidc_proto_jwt_verify(r, c, jwt, &jwks_uri, 0, static_keys, NULL), TRUE);

	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_destroy(jwk);
}
END_TEST

void oidc_test_proto_jwt(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "jwt", 30);
	tcase_add_test(tc, test_proto_validate_jwt);
	tcase_add_test(tc, test_proto_jwt_validate_edge_cases);
	tcase_add_test(tc, test_proto_jwt_verify_paths);
	tcase_add_test(tc, test_proto_jwt_verify_no_kid_retry_needs_jwks_uri);
	tcase_add_test(tc, test_proto_jwt_alg_for_key);
	tcase_add_test(tc, test_proto_jwt_header_peek);
	tcase_add_test(tc, test_proto_jwt_verify_no_kid_rollover_refresh);
	tcase_add_test(tc, test_proto_jwt_verify_no_kid_refresh_fails);
	tcase_add_test(tc, test_proto_jwt_verify_static_keys_without_jwks_uri);
}
