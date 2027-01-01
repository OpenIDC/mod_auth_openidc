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

#include "test_util.h"

START_TEST(test_util_jwt) {
	request_rec *r = oidc_test_request_get();
	oidc_crypto_passphrase_t passphrase = {"secret1", NULL};
	const char *str = "{ \"key\": \"value\" }";
	char *cser = NULL;
	char *payload = NULL;

	ck_assert_msg(oidc_cfg_passphrase_derive_keys(&passphrase) == TRUE, "result is not TRUE");

	//	const char *empty = "{}";
	//	ck_assert_msg(oidc_util_jwt_create(r, &passphrase, empty, &cser) == TRUE, "result is not TRUE");
	//	ck_assert_msg(oidc_util_jwt_verify(r, &passphrase, cser, &payload) == TRUE, "result is not TRUE");
	//	ck_assert_str_eq(payload, empty);

	ck_assert_msg(oidc_util_jwt_create(r, &passphrase, str, &cser) == TRUE, "result is not TRUE");
	ck_assert_msg(oidc_util_jwt_verify(r, &passphrase, cser, &payload) == TRUE, "result is not TRUE");
	ck_assert_str_eq(payload, str);

	apr_table_set(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS", "true");
	ck_assert_msg(oidc_util_jwt_create(r, &passphrase, str, &cser) == TRUE, "result is not TRUE");
	ck_assert_msg(oidc_util_jwt_verify(r, &passphrase, cser, &payload) == TRUE, "result is not TRUE");
	ck_assert_str_eq(payload, str);

	/* The setting controls future writes; existing payloads must remain readable after it changes. */
	apr_table_unset(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS");
	ck_assert_msg(oidc_util_jwt_create(r, &passphrase, str, &cser) == TRUE, "compressed create failed");
	apr_table_set(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS", "true");
	ck_assert_msg(oidc_util_jwt_verify(r, &passphrase, cser, &payload) == TRUE,
		      "a compressed payload must still verify after compression is switched off");
	ck_assert_str_eq(payload, str);

	/* and the other way round: written uncompressed, read by a server that compresses */
	ck_assert_msg(oidc_util_jwt_create(r, &passphrase, str, &cser) == TRUE, "uncompressed create failed");
	apr_table_unset(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS");
	ck_assert_msg(oidc_util_jwt_verify(r, &passphrase, cser, &payload) == TRUE,
		      "an uncompressed payload must still verify after compression is switched on");
	ck_assert_str_eq(payload, str);

	passphrase.secret1 = NULL;
	ck_assert_msg(oidc_util_jwt_create(r, &passphrase, str, &cser) == FALSE, "result is not FALSE");
}
END_TEST

/* a cache value is bound to its cache entry and is no cookie; an unbound value predates the binding */
START_TEST(test_util_jwt_bound) {
	request_rec *r = oidc_test_request_get();
	oidc_crypto_passphrase_t passphrase = {"secret1", NULL};
	const char *str = "{ \"key\": \"value\" }";
	char *cser = NULL;
	char *payload = NULL;

	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys(&passphrase), TRUE);

	ck_assert_int_eq(oidc_util_jwt_create_bound(r, &passphrase, str, "s:entry1", &cser), TRUE);
	ck_assert_int_eq(oidc_util_jwt_verify_bound(r, &passphrase, cser, "s:entry1", &payload), TRUE);
	ck_assert_str_eq(payload, str);

	/* moved to another cache entry */
	payload = NULL;
	ck_assert_int_eq(oidc_util_jwt_verify_bound(r, &passphrase, cser, "s:entry2", &payload), FALSE);
	ck_assert_int_eq(oidc_util_jwt_verify_bound(r, &passphrase, cser, "a:entry1", &payload), FALSE);
	/* presented as a session or state cookie */
	ck_assert_int_eq(oidc_util_jwt_verify(r, &passphrase, cser, &payload), FALSE);
	ck_assert_ptr_null(payload);

	/* a cache value written before values were bound is still read */
	ck_assert_int_eq(oidc_util_jwt_create(r, &passphrase, str, &cser), TRUE);
	ck_assert_int_eq(oidc_util_jwt_verify_bound(r, &passphrase, cser, "s:entry1", &payload), TRUE);
	ck_assert_str_eq(payload, str);
}
END_TEST

/* Verify rotation between current and previous OIDCCryptoPassphrase keys selected by kid. */
START_TEST(test_util_jwt_passphrase_rotation) {
	request_rec *r = oidc_test_request_get();
	const char *str = "{ \"key\": \"value\" }";
	char *cser = NULL;
	char *payload = NULL;
	char *kid = NULL;

	/* written before the rotation: one passphrase, so no "kid" to choose by */
	oidc_crypto_passphrase_t old = {"old-secret-0123456789012345678901", NULL};
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys(&old), TRUE);
	ck_assert_int_eq(oidc_util_jwt_create(r, &old, str, &cser), TRUE);
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, cser, NULL, NULL, &kid));
	ck_assert_ptr_null(kid);

	/* after the rotation the old passphrase is the second one, and a payload without a "kid"
	 * is read with it rather than with the new one */
	oidc_crypto_passphrase_t rotated = {"new-secret-0123456789012345678901", "old-secret-0123456789012345678901"};
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys(&rotated), TRUE);
	ck_assert_int_eq(oidc_util_jwt_verify(r, &rotated, cser, &payload), TRUE);
	ck_assert_str_eq(payload, str);

	/* anything written from now on is stamped with a "kid" and read with the new passphrase */
	cser = NULL;
	ck_assert_int_eq(oidc_util_jwt_create(r, &rotated, str, &cser), TRUE);
	kid = NULL;
	ck_assert_ptr_nonnull(oidc_jose_jwt_header_peek(r, cser, NULL, NULL, &kid));
	ck_assert_str_eq(kid, "1");
	payload = NULL;
	ck_assert_int_eq(oidc_util_jwt_verify(r, &rotated, cser, &payload), TRUE);
	ck_assert_str_eq(payload, str);

	/* once the rotation is finished and the old passphrase is dropped, what it wrote is gone --
	 * reported as a failure to read rather than as an empty payload */
	payload = NULL;
	ck_assert_int_eq(oidc_util_jwt_verify(r, &old, cser, &payload), FALSE);
	ck_assert_ptr_null(payload);
}
END_TEST

/*
 * the derived key material is computed once at post-config time; a passphrase that never went
 * through that has to be refused rather than used as if it had a key
 */
START_TEST(test_util_jwt_without_derived_keys) {
	request_rec *r = oidc_test_request_get();
	const char *str = "{ \"key\": \"value\" }";
	char *cser = NULL;
	char *payload = NULL;

	/* a passphrase that was never run through oidc_cfg_passphrase_derive_keys */
	oidc_crypto_passphrase_t raw = {"secret-0123456789012345678901234", NULL};
	ck_assert_int_eq(oidc_util_jwt_create(r, &raw, str, &cser), FALSE);

	/* the same on the read side, against a payload written with proper key material */
	oidc_crypto_passphrase_t good = {"secret-0123456789012345678901234", NULL};
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys(&good), TRUE);
	ck_assert_int_eq(oidc_util_jwt_create(r, &good, str, &cser), TRUE);
	ck_assert_int_eq(oidc_util_jwt_verify(r, &raw, cser, &payload), FALSE);
	ck_assert_ptr_null(payload);

	/* and on the branch a rotation takes: no "kid" in the payload sends the read at the second
	 * passphrase, whose key material is missing here too */
	oidc_crypto_passphrase_t raw_rotated = {"new-secret-0123456789012345678901",
						"old-secret-0123456789012345678901"};
	payload = NULL;
	ck_assert_int_eq(oidc_util_jwt_verify(r, &raw_rotated, cser, &payload), FALSE);
	ck_assert_ptr_null(payload);
}
END_TEST

/*
 * the environment-variable overrides are read off r->subprocess_env, which a request need not
 * have; the default has to hold rather than the lookup crashing
 */
START_TEST(test_util_jwt_without_subprocess_env) {
	request_rec *r = oidc_test_request_get();
	const char *str = "{ \"key\": \"value\" }";
	char *cser = NULL;
	char *payload = NULL;
	apr_table_t *saved = r->subprocess_env;

	oidc_crypto_passphrase_t passphrase = {"secret-0123456789012345678901234", NULL};
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys(&passphrase), TRUE);

	r->subprocess_env = NULL;
	apr_byte_t created = oidc_util_jwt_create(r, &passphrase, str, &cser);
	apr_byte_t verified = created ? oidc_util_jwt_verify(r, &passphrase, cser, &payload) : FALSE;
	r->subprocess_env = saved;

	ck_assert_int_eq(created, TRUE);
	ck_assert_int_eq(verified, TRUE);
	ck_assert_str_eq(payload, str);
}
END_TEST

/* Uncompressed cache values with zlib-like prefixes must survive JWT create/verify. */
START_TEST(test_util_jwt_payload_that_looks_compressed) {
	request_rec *r = oidc_test_request_get();
	oidc_crypto_passphrase_t passphrase = {"secret-0123456789012345678901234", NULL};
	static const char *lookalikes[] = {"x ", "H,", "80", "X(", "h$", "(4"};

	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys(&passphrase), TRUE);

	/* written without compression, which is what leaves the payload bytes on the wire as they are */
	apr_table_set(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS", "true");

	for (unsigned int i = 0; i < sizeof(lookalikes) / sizeof(lookalikes[0]); i++) {
		char *cser = NULL, *payload = NULL;
		const char *str = apr_psprintf(r->pool, "%sthe rest of a perfectly ordinary value", lookalikes[i]);
		ck_assert_int_eq(oidc_util_jwt_create(r, &passphrase, str, &cser), TRUE);
		ck_assert_msg(oidc_util_jwt_verify(r, &passphrase, cser, &payload) == TRUE,
			      "a payload starting with \"%s\" must survive the round trip", lookalikes[i]);
		ck_assert_str_eq(payload, str);
	}

	apr_table_unset(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS");
}
END_TEST

/* the request state lives in the main request: a value set from a subrequest must outlive the subrequest's pool,
 * which ap_destroy_sub_req() destroys while the state is still read by later subrequests and the main request */
START_TEST(test_util_request_state_subrequest_lifetime) {
	request_rec *r = oidc_test_request_get();
	request_rec *sr = apr_pcalloc(r->pool, sizeof(request_rec));
	ck_assert_int_eq(apr_pool_create(&sr->pool, r->pool), APR_SUCCESS);
	sr->main = r;

	const char *value = apr_pstrdup(sr->pool, "1762668000000000");
	oidc_util_request_state_set(sr, "timer", value);
	const char pixel[] = {'G', 'I', 'F', '\0', 'x'};
	oidc_util_request_state_set_bytes(sr, "data", apr_pmemdup(sr->pool, pixel, sizeof(pixel)), sizeof(pixel));
	apr_pool_destroy(sr->pool);

	const char *stored = oidc_util_request_state_get(r, "timer");
	ck_assert_ptr_nonnull(stored);
	ck_assert_ptr_ne(stored, value);
	ck_assert_str_eq(stored, "1762668000000000");
	/* binary data keeps its length, embedded NUL included */
	ck_assert_int_eq(memcmp(oidc_util_request_state_get(r, "data"), pixel, sizeof(pixel)), 0);

	/* NULL still removes an entry */
	oidc_util_request_state_set(r, "timer", NULL);
	ck_assert_ptr_null(oidc_util_request_state_get(r, "timer"));
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/*
 * the encrypted JWT of the state cookie, the client-cookie session and an encrypted cache value, when a library
 * under it fails: each call that can fail fails in turn, and makes the operation fail rather than produce something
 */
static void test_util_fault_jwt_sweep(request_rec *r, const oidc_crypto_passphrase_t *passphrase, const char *name,
				      const char *cser) {
	const char *str = "{ \"key\": \"value\" }";
	char *result = NULL;
	apr_byte_t rv = FALSE;
	int skip = 0;
	for (;; skip++) {
		result = NULL;
		oidc_test_fault_arm(name, skip, 1);
		rv = (cser == NULL) ? oidc_util_jwt_create(r, passphrase, str, &result)
				    : oidc_util_jwt_verify(r, passphrase, cser, &result);
		const unsigned int fired = oidc_test_fault_fired(name);
		oidc_test_fault_clear();
		if (fired == 0)
			break;
		ck_assert_msg(rv == FALSE, "%s with call %d of %s failing succeeded: \"%s\"",
			      (cser == NULL) ? "create" : "verify", skip + 1, name, result ? result : "(null)");
	}
	ck_assert_msg(skip > 0, "%s was not called", name);
	ck_assert_int_eq(rv, TRUE);
	if (cser != NULL)
		ck_assert_str_eq(result, str);
}

START_TEST(test_util_fault_jwt) {
	request_rec *r = oidc_test_request_get();
	oidc_crypto_passphrase_t passphrase = {"secret1", NULL};
	char *cser = NULL;
	const char *create[] = {"cjose_jwk_create_oct_spec",
				"cjose_jwe_encrypt",
				"cjose_jwe_export",
#ifdef USE_ZLIB
				"deflateInit2_",
				"deflate",
#endif
				NULL};
	const char *verify[] = {"cjose_jwk_create_oct_spec", "json_loads",
#ifdef USE_ZLIB
				"inflateInit_", "inflate",
#endif
				NULL};

	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys(&passphrase), TRUE);
	for (int i = 0; create[i] != NULL; i++)
		test_util_fault_jwt_sweep(r, &passphrase, create[i], NULL);

	ck_assert_int_eq(oidc_util_jwt_create(r, &passphrase, "{ \"key\": \"value\" }", &cser), TRUE);
	for (int i = 0; verify[i] != NULL; i++)
		test_util_fault_jwt_sweep(r, &passphrase, verify[i], cser);
}
END_TEST
#endif

void oidc_test_util_jwt(Suite *s) {
	TCase *c = oidc_test_tcase(s, "jwt", 0);
	tcase_add_test(c, test_util_request_state_subrequest_lifetime);
	tcase_add_test(c, test_util_jwt);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(c, test_util_fault_jwt);
#endif
	tcase_add_test(c, test_util_jwt_bound);
	tcase_add_test(c, test_util_jwt_passphrase_rotation);
	tcase_add_test(c, test_util_jwt_without_derived_keys);
	oidc_test_util_key_derivation(c);
	tcase_add_test(c, test_util_jwt_without_subprocess_env);
	tcase_add_test(c, test_util_jwt_payload_that_looks_compressed);
}
