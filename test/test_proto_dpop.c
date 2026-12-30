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

/* proto/dpop.c: DPoP proofs and the nonce of the server */

#include "test_proto.h"

START_TEST(test_proto_dpop_create_without_private_keys) {
	char *dpop = NULL;

	/* the test fixture configures an empty private_keys array, so DPoP proof creation must fail */
	ck_assert_int_eq(
	    oidc_proto_dpop_create(r, cfg, "https://idp.example.com/token", "POST", "some-access-token", NULL, &dpop),
	    FALSE);
	ck_assert_ptr_null(dpop);
}
END_TEST

START_TEST(test_proto_dpop_create_embeds_public_key_only) {
	char *dpop = NULL;

	/* load test/private.pem so DPoP proof creation has an RSA key to sign with */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *kerr = oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir)));
	ck_assert_msg(kerr == NULL, "could not load private key: %s", kerr);

	ck_assert_int_eq(
	    oidc_proto_dpop_create(r, cfg, "https://idp.example.com/token", "POST", "some-access-token", NULL, &dpop),
	    TRUE);
	ck_assert_ptr_nonnull(dpop);
	/* an RSA key signs DPoP proofs with PS256 */
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, dpop, 0, "alg"), "PS256");

	/* decode and JSON-parse the protected header (first compact segment) instead of substring-matching the
	 * serialized JSON, whose whitespace varies by cjose version */
	const char *p = _oidc_strstr(dpop, ".");
	ck_assert_ptr_nonnull((void *)p);
	char *header_b64 = apr_pstrmemdup(r->pool, dpop, _oidc_strlen(dpop) - _oidc_strlen(p));
	char *header_json = NULL;
	ck_assert_int_gt(oidc_util_base64url_decode(r->pool, &header_json, header_b64), 0);
	oidc_json_t *header = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, header_json, &header), TRUE);

	/* the DPoP confirmation header must embed the PUBLIC key only: public params present, private absent */
	oidc_json_t *jwk = oidc_json_object_get(header, OIDC_CLAIM_JWK);
	ck_assert_ptr_nonnull(jwk);
	ck_assert_ptr_nonnull(oidc_json_object_get(jwk, "n")); /* RSA public modulus */
	ck_assert_ptr_nonnull(oidc_json_object_get(jwk, "e")); /* RSA public exponent */
	ck_assert_ptr_null(oidc_json_object_get(jwk, "d"));    /* RSA private exponent must NOT be present */
	ck_assert_ptr_null(oidc_json_object_get(jwk, "p"));
	ck_assert_ptr_null(oidc_json_object_get(jwk, "q"));

	oidc_json_decref(header);
}
END_TEST

/*
 * a DPoP proof signed with an Elliptic Curve key carries the algorithm of the key's curve: ES512 for the P-521 test
 * key, where it used to say ES256 for any curve, and the proof verifies with that key
 */
START_TEST(test_proto_dpop_create_ec_key_alg) {
	oidc_jose_error_t err;
	char *dpop = NULL;

	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *kerr =
	    oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "ec-1#%s/ecpriv.key", oidc_test_srcdir()));
	ck_assert_msg(kerr == NULL, "could not load private key: %s", kerr);

	ck_assert_int_eq(
	    oidc_proto_dpop_create(r, cfg, "https://idp.example.com/token", "POST", "some-access-token", NULL, &dpop),
	    TRUE);
	ck_assert_ptr_nonnull(dpop);
	ck_assert_str_eq(oidc_test_jwt_part_str_get(r->pool, dpop, 0, "alg"), "ES512");

	oidc_jwt_t *jwt = NULL;
	ck_assert_msg(oidc_jose_jwt_parse(r->pool, dpop, &jwt, NULL, FALSE, &err) == TRUE,
		      "oidc_jose_jwt_parse failed: %s", oidc_jose_e2s(r->pool, err));
	oidc_jwk_t *ec = APR_ARRAY_IDX(oidc_cfg_private_keys_get(cfg), 0, oidc_jwk_t *);
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_hash_set(keys, ec->kid, APR_HASH_KEY_STRING, ec);
	ck_assert_msg(oidc_jose_jwt_verify(r->pool, jwt, keys, &err) == TRUE, "oidc_jose_jwt_verify failed: %s",
		      oidc_jose_e2s(r->pool, err));
	oidc_jose_jwt_destroy(jwt);

	/* the startup check derives the same algorithm */
	ck_assert_str_eq(oidc_proto_dpop_signing_alg(cfg), "ES512");
}
END_TEST

START_TEST(test_proto_dpop_use_nonce_no_error_claim) {
	oidc_json_t *result = json_pack("{s:s}", "active", "true");
	char *dpop = NULL;
	ck_assert_int_eq(oidc_proto_dpop_use_nonce(r, cfg, result, NULL, "https://idp.example.com/token", "POST",
						   "access-token", &dpop),
			 FALSE);
	ck_assert_ptr_null(dpop);
	oidc_json_decref(result);
}
END_TEST

START_TEST(test_proto_dpop_use_nonce_wrong_error_value) {
	oidc_json_t *result = json_pack("{s:s}", "error", "invalid_request");
	char *dpop = NULL;
	ck_assert_int_eq(oidc_proto_dpop_use_nonce(r, cfg, result, NULL, "https://idp.example.com/token", "POST",
						   "access-token", &dpop),
			 FALSE);
	ck_assert_ptr_null(dpop);
	oidc_json_decref(result);
}
END_TEST

START_TEST(test_proto_dpop_use_nonce_missing_header) {
	oidc_json_t *result = json_pack("{s:s}", "error", "use_dpop_nonce");
	apr_hash_t *hdrs = apr_hash_make(r->pool); /* no DPoP-Nonce entry */
	char *dpop = NULL;
	ck_assert_int_eq(oidc_proto_dpop_use_nonce(r, cfg, result, hdrs, "https://idp.example.com/token", "POST",
						   "access-token", &dpop),
			 FALSE);
	ck_assert_ptr_null(dpop);

	/* with the nonce, but no key to sign a proof with: no retry */
	apr_hash_set(hdrs, OIDC_HTTP_HDR_DPOP_NONCE, APR_HASH_KEY_STRING, "the-nonce");
	ck_assert_int_eq(oidc_proto_dpop_use_nonce(r, cfg, result, hdrs, "https://idp.example.com/token", "POST",
						   "access-token", &dpop),
			 FALSE);
	ck_assert_ptr_null(dpop);
	oidc_json_decref(result);
}
END_TEST

START_TEST(test_proto_dpop_create_with_rsa_private_key) {
	/* load test/private.pem so cfg->private_keys has an RSA signing key */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	const char *err = oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir)));
	ck_assert_msg(err == NULL, "could not load private key: %s", err);

	/* DPoP proof with access_token + nonce => exercises both optional branches
	 * (ath claim and nonce claim) on top of the happy-path JWT sign+serialize */
	char *dpop = NULL;
	ck_assert_int_eq(oidc_proto_dpop_create(r, cfg, "https://idp.example.com/token", "POST", "the-access-token",
						"the-dpop-nonce", &dpop),
			 TRUE);
	ck_assert_ptr_nonnull(dpop);

	/* the serialized JWT has 3 dot-separated segments */
	const char *first = _oidc_strstr(dpop, ".");
	ck_assert_ptr_nonnull(first);
	const char *second = _oidc_strstr(first + 1, ".");
	ck_assert_ptr_nonnull(second);

	/* decode the header and confirm typ=dpop+jwt; parse it as JSON rather than
	 * substring-matching, since cjose's header serialization (e.g. the whitespace
	 * after the colon) differs across cjose versions */
	char *enc_hdr = apr_pstrmemdup(r->pool, dpop, first - dpop);
	char *dec_hdr = NULL;
	ck_assert_int_gt(oidc_util_base64url_decode(r->pool, &dec_hdr, enc_hdr), 0);
	oidc_json_t *hdr_json = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, dec_hdr, &hdr_json), TRUE);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(hdr_json, "typ")), "dpop+jwt");
	oidc_json_decref(hdr_json);

	/* the proof is bound to the request, to the access token (RFC 9449 section 4.2: "ath" is the base64url
	 * encoded SHA-256 hash of it) and to the nonce that the server provided */
	oidc_json_t *payload = _dpop_payload(r, dpop);
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "htm")), "POST");
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "htu")), "https://idp.example.com/token");
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "ath")),
			 "uby9Z8Gb_H_x4fPjwNzgu794b860ifwPsbwnlfNiCFs");
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(payload, "nonce")), "the-dpop-nonce");
	/* and made now */
	ck_assert_ptr_nonnull(oidc_json_object_get(payload, "iat"));
	oidc_json_int_t iat = oidc_json_integer_value(oidc_json_object_get(payload, "iat"));
	oidc_json_int_t now = (oidc_json_int_t)apr_time_sec(apr_time_now());
	ck_assert_msg((iat <= now) && (iat >= now - 5), "iat %lld, now %lld", (long long)iat, (long long)now);
	oidc_json_decref(payload);
}
END_TEST

START_TEST(test_proto_dpop_create_no_access_token_no_nonce) {
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir))));

	/* no access_token, no nonce => skips both optional claims */
	char *dpop = NULL;
	ck_assert_int_eq(oidc_proto_dpop_create(r, cfg, "https://idp.example.com/token", "POST", NULL, NULL, &dpop),
			 TRUE);
	ck_assert_ptr_nonnull(dpop);
	oidc_json_t *payload = _dpop_payload(r, dpop);
	ck_assert_ptr_null(oidc_json_object_get(payload, "ath"));
	ck_assert_ptr_null(oidc_json_object_get(payload, "nonce"));
	oidc_json_decref(payload);
}
END_TEST

/*
 * the "htu" claim of a proof is the URL of the request without its query and fragment (RFC 9449, section 4.2).
 * It was the URL as it was given, which is with the query for a proof that an application asks for with the
 * URL that it is about to call, and for a provider whose endpoint is configured with one: a server that
 * compares the claim with its own URL, as section 4.3 has it, refuses such a proof.
 */
START_TEST(test_proto_dpop_htu_without_query_and_fragment) {
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(
	    cmd, NULL, apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir))));

	static const struct {
		const char *url;
		const char *htu;
	} urls[] = {
	    {"https://api.example.com/items?filter=mine&page=2", "https://api.example.com/items"},
	    {"https://api.example.com/items#top", "https://api.example.com/items"},
	    {"https://api.example.com/items?filter=mine#top", "https://api.example.com/items"},
	    {"https://api.example.com/items#top?not-a-query", "https://api.example.com/items"},
	    {"https://api.example.com/items?", "https://api.example.com/items"},
	    {"https://api.example.com:8443/a/b%3Fc/", "https://api.example.com:8443/a/b%3Fc/"},
	    {"https://api.example.com/items", "https://api.example.com/items"},
	};

	for (size_t i = 0; i < sizeof(urls) / sizeof(urls[0]); i++) {
		char *dpop = NULL;
		ck_assert_int_eq(oidc_proto_dpop_create(r, cfg, urls[i].url, "GET", "the-access-token", NULL, &dpop),
				 TRUE);
		oidc_json_t *payload = _dpop_payload(r, dpop);
		const char *htu = oidc_json_string_value(oidc_json_object_get(payload, "htu"));
		ck_assert_msg((htu != NULL) && (_oidc_strcmp(htu, urls[i].htu) == 0), "the proof for %s has \"htu\" %s",
			      urls[i].url, htu ? htu : "(none)");
		oidc_json_decref(payload);
	}
}
END_TEST

void oidc_test_proto_dpop(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "dpop", 0);
	tcase_add_test(tc, test_proto_dpop_create_without_private_keys);
	tcase_add_test(tc, test_proto_dpop_create_embeds_public_key_only);
	tcase_add_test(tc, test_proto_dpop_create_ec_key_alg);
	tcase_add_test(tc, test_proto_dpop_use_nonce_no_error_claim);
	tcase_add_test(tc, test_proto_dpop_use_nonce_wrong_error_value);
	tcase_add_test(tc, test_proto_dpop_use_nonce_missing_header);
	tcase_add_test(tc, test_proto_dpop_create_with_rsa_private_key);
	tcase_add_test(tc, test_proto_dpop_create_no_access_token_no_nonce);
	tcase_add_test(tc, test_proto_dpop_htu_without_query_and_fragment);
}
