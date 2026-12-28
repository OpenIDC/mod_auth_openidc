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

/* handle/jwks.c: the JWKS that the module publishes */

#include "test_handle.h"

START_TEST(test_handle_jwks_request_empty_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* the fixture has an empty public_keys array => return "{ keys: [] }" with OK */
	int rc = oidc_jwks_request(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_jwks_request_with_public_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* publish one RSA public key (test/public.pem) at the JWKs endpoint so the serialization loop runs */
	const char *dir = oidc_test_srcdir();
	const char *err =
	    oidc_cmd_public_keys_set(oidc_test_cmd_get(OIDCPublicKeyFiles), NULL,
				     apr_pstrdup(r->pool, apr_psprintf(r->pool, "rsa-1#%s/public.pem", dir)));
	ck_assert_msg(err == NULL, "could not load public key: %s", err);
	ck_assert_int_gt(oidc_cfg_public_keys_get(c)->nelts, 0);

	int rc = oidc_jwks_request(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

/* the JWKs endpoint publishes public key material only, also for a key that holds a private part */
START_TEST(test_handle_jwks_request_never_publishes_private_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	oidc_json_t *json = NULL;

	/* OIDCPublicKeyFiles does not accept a private key, so put one in the list of keys directly */
	ck_assert_int_eq(
	    oidc_jose_jwk_parse_pem_private_key(
		r->pool, "rsa-priv", apr_psprintf(r->pool, "%s/private.pem", oidc_test_srcdir()), &jwk, &err),
	    TRUE);
	APR_ARRAY_PUSH(c->public_keys, const oidc_jwk_t *) = jwk;

	ck_assert_int_eq(oidc_jwks_request(r, c), OK);
	ck_assert_int_eq(oidc_json_decode_object(r, oidc_util_request_state_get(r, "sent_body"), &json), TRUE);
	const oidc_json_t *key = oidc_json_array_get(oidc_json_object_get(json, "keys"), 0);
	ck_assert_ptr_nonnull(key);

	/* the public members are there */
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(key, "kty")), "RSA");
	ck_assert_str_eq(oidc_json_string_value(oidc_json_object_get(key, "kid")), "rsa-priv");
	ck_assert_ptr_nonnull(oidc_json_object_get(key, "n"));
	ck_assert_ptr_nonnull(oidc_json_object_get(key, "e"));

	/* the private exponent and the CRT parameters are not */
	static const char *const priv[] = {"d", "p", "q", "dp", "dq", "qi"};
	for (size_t i = 0; i < sizeof(priv) / sizeof(priv[0]); i++)
		ck_assert_msg(oidc_json_object_get(key, priv[i]) == NULL, "private member \"%s\" was published",
			      priv[i]);

	oidc_json_decref(json);
	apr_array_pop(c->public_keys);
	oidc_jose_jwk_destroy(jwk);
}
END_TEST

void oidc_test_handle_jwks(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "jwks", 0);
	tcase_add_test(tc, test_handle_jwks_request_empty_keys);
	tcase_add_test(tc, test_handle_jwks_request_with_public_key);
	tcase_add_test(tc, test_handle_jwks_request_never_publishes_private_key);
}
