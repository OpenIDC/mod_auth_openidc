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

/* proto/jwks.c: the keys from a JWKS URI */

#include "test_proto.h"

/*
 * Tests for proto/jwks.c — drive oidc_proto_jwks_uri_keys against the
 * loopback HTTP server, exercising the kid-match, no-kid-include-any
 * and HTTP-failure branches.
 */

/* build a JWT shell with header.alg + header.kid set so oidc_proto_jwks_uri_keys
 * has enough metadata to pick a key from the JWKS response */
static oidc_jwt_t *e2e_make_jwt_for_kid(apr_pool_t *pool, const char *alg, const char *kid) {
	oidc_jwt_t *jwt = oidc_jose_jwt_new(pool, TRUE, TRUE);
	jwt->header.alg = apr_pstrdup(pool, alg);
	if (kid != NULL)
		jwt->header.kid = apr_pstrdup(pool, kid);
	return jwt;
}

START_TEST(test_proto_jwks_uri_keys_kid_match) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	const char *jwks =
	    "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"use\":\"sig\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k1");
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 1);
	ck_assert_ptr_nonnull(apr_hash_get(keys, "k1", APR_HASH_KEY_STRING));

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

/* The second lookup must use the process-local JWK selection cache after the server stops. */
START_TEST(test_proto_jwks_uri_keys_selection_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	const char *jwks =
	    "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"use\":\"sig\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k1");
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;

	/* the forced first pass downloads, selects, and stores the selection */
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 1);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* the second, unforced pass is answered from the selection cache */
	apr_hash_t *cached = apr_hash_make(r->pool);
	force_refresh = FALSE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, cached, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(cached), 1);
	/* a key was found: no refresh was forced */
	ck_assert_int_eq(force_refresh, FALSE);
	/* the cache stores the selection serialized, so what comes back is this request's own copy,
	 * parsed out of it and owned exactly like the first pass's result - destroyed the same way */
	ck_assert_ptr_nonnull(apr_hash_get(cached, "k1", APR_HASH_KEY_STRING));

	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_list_destroy_hash(keys);
	oidc_jose_jwk_list_destroy_hash(cached);
}
END_TEST

START_TEST(test_proto_jwks_uri_keys_no_kid_include_matching_kty) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* one sig-usable oct key plus one enc-usable oct key that must be skipped */
	const char *jwks = "{\"keys\":["
			   "{\"kty\":\"oct\",\"kid\":\"sigkey\",\"use\":\"sig\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"},"
			   "{\"kty\":\"oct\",\"kid\":\"enckey\",\"use\":\"enc\",\"k\":\"EBEPDg0MCwoJCAcGBQQDAgEA\"}"
			   "]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	/* no kid in the JWT => "any sig-usable matching kty" branch */
	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", NULL);
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	/* only the sig-usable key is included */
	ck_assert_int_eq(apr_hash_count(keys), 1);
	ck_assert_ptr_nonnull(apr_hash_get(keys, "sigkey", APR_HASH_KEY_STRING));

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

START_TEST(test_proto_jwks_uri_keys_no_match_after_refresh) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* the JWKS has key kid=k1, but the JWT asks for kid=k2 — no match found.
	 * The function refreshes once and then returns TRUE with an empty result. */
	const char *jwks = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k2");
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 0);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* key rollover: a kid that is not in the cached JWKs makes the next lookup refresh them from the jwks_uri */
START_TEST(test_proto_jwks_uri_keys_rollover_refresh) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	const char *k1 = "{\"kty\":\"oct\",\"kid\":\"k1\",\"use\":\"sig\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}";
	const char *k2 = "{\"kty\":\"oct\",\"kid\":\"k2\",\"use\":\"sig\",\"k\":\"EBEPDg0MCwoJCAcGBQQDAgEA\"}";
	oidc_test_http_response_t resps[2] = {{.status_code = 200,
					       .content_type = "application/json",
					       .body = apr_psprintf(r->pool, "{\"keys\":[%s]}", k1)},
					      {.status_code = 200,
					       .content_type = "application/json",
					       .body = apr_psprintf(r->pool, "{\"keys\":[%s,%s]}", k1, k2)}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resps, 2);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 3600;

	/* the first lookup downloads and caches the JWKs that hold k1 only */
	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k1");
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = FALSE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_ptr_nonnull(apr_hash_get(keys, "k1", APR_HASH_KEY_STRING));
	/* a cold cache is a fresh download, reported as such */
	ck_assert_int_eq(force_refresh, TRUE);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_list_destroy_hash(keys);

	/* in a later request the OP has rolled over to k2, which the cached JWKs do not have: they are refreshed
	 * well before their refresh interval is up, and k2 is found in the new set */
	jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k2");
	keys = apr_hash_make(r->pool);
	force_refresh = FALSE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(force_refresh, TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 1);
	ck_assert_ptr_nonnull(apr_hash_get(keys, "k2", APR_HASH_KEY_STRING));

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

START_TEST(test_proto_jwks_uri_keys_http_failure) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	int port = oidc_test_http_free_port(r->pool);
	ck_assert_int_ne(port, 0);
	oidc_jwks_uri_t uri = {0};
	uri.uri = apr_psprintf(r->pool, "http://127.0.0.1:%d/jwks", port);
	uri.refresh_interval = 60;

	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k1");
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	/* nothing listening => oidc_metadata_jwks_get returns no JSON => FALSE */
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), FALSE);

	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* no kid in the JWT and no "kid" on the matching JWKS entry either: oidc_proto_jwks_key_include_any
 * falls back to indexing the result hash by the entry's ordinal position */
START_TEST(test_proto_jwks_uri_keys_no_kid_no_kid_field) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	const char *jwks = "{\"keys\":[{\"kty\":\"oct\",\"use\":\"sig\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", NULL);
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 1);
	/* indexed by ordinal "0" since neither the JWT nor the JWK entry carries a kid */
	ck_assert_ptr_nonnull(apr_hash_get(keys, "0", APR_HASH_KEY_STRING));

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

/* a "kid" that the provider repeats, or that equals the position that an earlier key without a "kid" was listed
 * under, replaces that key in the list: the key that is replaced is released, which valgrind checks */
START_TEST(test_proto_jwks_uri_keys_repeated_kid) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	const char *jwks = "{\"keys\":["
			   "{\"kty\":\"oct\",\"kid\":\"dup\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"},"
			   "{\"kty\":\"oct\",\"kid\":\"dup\",\"k\":\"EBESExQVFhcYGRobHB0eHw\"},"
			   "{\"kty\":\"oct\",\"k\":\"ICEiIyQlJicoKSorLC0uLw\"},"
			   "{\"kty\":\"oct\",\"kid\":\"1\",\"k\":\"MDEyMzQ1Njc4OTo7PD0-Pw\"}"
			   "]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	/* no "kid" in the JWT: every key of a matching type is a candidate */
	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", NULL);
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 2);
	ck_assert_ptr_nonnull(apr_hash_get(keys, "dup", APR_HASH_KEY_STRING));
	ck_assert_ptr_nonnull(apr_hash_get(keys, "1", APR_HASH_KEY_STRING));

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

/* a JWKS entry that fails to parse (no recognizable "kty") must be skipped rather than aborting
 * the whole lookup; the well-formed sibling entry is still found */
START_TEST(test_proto_jwks_uri_keys_malformed_entry_skipped) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	const char *jwks = "{\"keys\":["
			   "{\"kid\":\"bad1\"},"
			   "{\"kty\":\"oct\",\"kid\":\"k1\",\"use\":\"sig\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}"
			   "]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k1");
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 1);
	ck_assert_ptr_nonnull(apr_hash_get(keys, "k1", APR_HASH_KEY_STRING));

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

/* a JWKS entry whose key type cannot match the JWT's algorithm at all (RS256 => RSA, but the
 * entry is oct) is skipped by the kty guard before the kid is ever compared */
START_TEST(test_proto_jwks_uri_keys_kty_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	const char *jwks =
	    "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"use\":\"sig\",\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	/* alg=RS256 => the JWT wants an RSA key, but the only JWKS entry is oct */
	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "RS256", "k1");
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 0);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* a JWT that carries an x5t thumbprint instead of a kid is matched against the JWKS entries'
 * "x5t" fields once the kid comparison fails to find anything */
START_TEST(test_proto_jwks_uri_keys_x5t_match) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	const char *jwks = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"k1\",\"use\":\"sig\",\"x5t\":\"thumb-1\","
			   "\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}]}";
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;

	/* Match x5t from the protected JWT header when kid is absent. */
	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", NULL);
	jwt->header.x5t = apr_pstrdup(r->pool, "thumb-1");
	oidc_jose_error_t sign_err;
	unsigned char sign_key[32];
	for (int i = 0; i < 32; i++)
		sign_key[i] = (unsigned char)(i + 1);
	oidc_jwk_t *sign_jwk = oidc_jose_jwk_create_symmetric_key(r->pool, NULL, sign_key, 32, FALSE, &sign_err);
	ck_assert_ptr_nonnull(sign_jwk);
	ck_assert_msg(oidc_jose_jwt_sign(r->pool, jwt, sign_jwk, FALSE, &sign_err) == TRUE,
		      "oidc_jose_jwt_sign failed: %s", oidc_jose_e2s(r->pool, sign_err));
	oidc_jose_jwk_destroy(sign_jwk);

	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	ck_assert_int_eq(apr_hash_count(keys), 1);
	ck_assert_ptr_nonnull(apr_hash_get(keys, "thumb-1", APR_HASH_KEY_STRING));

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	/* the "thumb-1" hash key is oidc_proto_jwks_key_apply's x5t pointer, which points into jwt's
	 * own protected header (owned by jwt->cjose_jws) -- the hash must be torn down before the jwt
	 * that backs its key, not after */
	oidc_jose_jwk_list_destroy_hash(keys);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

/* the keys that are selected from a JWKS for a JWT, served for one request */
static apr_hash_t *_jwks_select(request_rec *r, oidc_cfg_t *c, const char *jwks, oidc_jwt_t *jwt) {
	oidc_test_http_response_t resp = {.status_code = 200, .content_type = "application/json", .body = jwks};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_jwks_uri_t uri = {0};
	uri.uri = oidc_test_http_server_url(srv, r->pool);
	uri.refresh_interval = 60;
	apr_hash_t *keys = apr_hash_make(r->pool);
	apr_byte_t force_refresh = TRUE;
	ck_assert_int_eq(oidc_proto_jwks_uri_keys(r, c, jwt, &uri, 0, keys, &force_refresh), TRUE);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
	return keys;
}

/* a JWT that names a key gets that key only: a key of another type is passed over, not the end of the search,
 * and a thumbprint selects a key only when the JWT asks for that thumbprint */
START_TEST(test_proto_jwks_uri_keys_selects_the_named_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	const char *ec = "{\"kty\":\"EC\",\"kid\":\"k1\",\"use\":\"sig\",\"crv\":\"P-256\","
			 "\"x\":\"utP9pLQXjEXTsHtGzYs2ibNoeHMoqWdZ41fxcA1Fkj8\","
			 "\"y\":\"QJrA5iUFoLj472O3ZbwWW0xSar1dQRV9voxvqdhuMK0\"}";
	const char *oct = "{\"kty\":\"oct\",\"kid\":\"k2\",\"use\":\"sig\",\"x5t\":\"thumb-1\","
			  "\"k\":\"AAECAwQFBgcICQoLDA0ODw\"}";
	const char *jwks = apr_psprintf(r->pool, "{\"keys\":[%s,%s]}", ec, oct);

	/* by kid, after a key of another type */
	oidc_jwt_t *jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k2");
	apr_hash_t *keys = _jwks_select(r, c, jwks, jwt);
	ck_assert_int_eq(apr_hash_count(keys), 1);
	ck_assert_ptr_nonnull(apr_hash_get(keys, "k2", APR_HASH_KEY_STRING));
	oidc_jose_jwk_list_destroy_hash(keys);
	oidc_jose_jwt_destroy(jwt);

	/* a kid that is not there: the key with a thumbprint is not taken instead */
	jwt = e2e_make_jwt_for_kid(r->pool, "HS256", "k3");
	keys = _jwks_select(r, c, jwks, jwt);
	ck_assert_int_eq(apr_hash_count(keys), 0);
	oidc_jose_jwt_destroy(jwt);

	/* a thumbprint that is not there */
	jwt = e2e_make_jwt_for_kid(r->pool, "HS256", NULL);
	jwt->header.x5t = apr_pstrdup(r->pool, "thumb-2");
	oidc_jose_error_t err;
	oidc_jwk_t *sign_jwk = oidc_jose_jwk_create_symmetric_key(
	    r->pool, NULL, (const unsigned char *)"0123456789abcdef0123456789abcdef", 32, FALSE, &err);
	ck_assert_ptr_nonnull(sign_jwk);
	ck_assert_int_eq(oidc_jose_jwt_sign(r->pool, jwt, sign_jwk, FALSE, &err), TRUE);
	oidc_jose_jwk_destroy(sign_jwk);
	keys = _jwks_select(r, c, jwks, jwt);
	ck_assert_int_eq(apr_hash_count(keys), 0);
	oidc_jose_jwt_destroy(jwt);
}
END_TEST

void oidc_test_proto_jwks(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "jwks", 30);
	tcase_add_test(tc, test_proto_jwks_uri_keys_kid_match);
	tcase_add_test(tc, test_proto_jwks_uri_keys_selection_cached);
	tcase_add_test(tc, test_proto_jwks_uri_keys_no_kid_include_matching_kty);
	tcase_add_test(tc, test_proto_jwks_uri_keys_no_match_after_refresh);
	tcase_add_test(tc, test_proto_jwks_uri_keys_rollover_refresh);
	tcase_add_test(tc, test_proto_jwks_uri_keys_http_failure);
	tcase_add_test(tc, test_proto_jwks_uri_keys_no_kid_no_kid_field);
	tcase_add_test(tc, test_proto_jwks_uri_keys_repeated_kid);
	tcase_add_test(tc, test_proto_jwks_uri_keys_malformed_entry_skipped);
	tcase_add_test(tc, test_proto_jwks_uri_keys_kty_mismatch);
	tcase_add_test(tc, test_proto_jwks_uri_keys_x5t_match);
	tcase_add_test(tc, test_proto_jwks_uri_keys_selects_the_named_key);
}
