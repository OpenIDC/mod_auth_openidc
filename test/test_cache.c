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

#include "test_cache.h"

START_TEST(test_cache_mutex_and_status2str) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = oidc_test_pool_get();

	/* test oidc_cache_mutex_create/post_config/lock/unlock/destroy */
	oidc_cache_mutex_t *m = oidc_cache_mutex_create(pool, FALSE);
	ck_assert_ptr_nonnull(m);

	ck_assert_int_eq(oidc_cache_mutex_post_config(pool, r->server, m, "test"), TRUE);
	/* lock/unlock should succeed */
	ck_assert_int_eq(oidc_cache_mutex_lock(pool, r->server, m), TRUE);
	ck_assert_int_eq(oidc_cache_mutex_unlock(pool, r->server, m), TRUE);
	/* destroy should succeed */
	ck_assert_int_eq(oidc_cache_mutex_destroy(r->server, m), TRUE);

	/* test oidc_cache_status2str returns a non-empty string */
	char *s = oidc_cache_status2str(pool, APR_EGENERAL);
	ck_assert_ptr_nonnull(s);
	ck_assert_int_ge((int)_oidc_strlen(s), 1);
}
END_TEST

/* there is nothing to destroy of a lock that was never made, which is what the cleanup of a process holds after a
 * start that failed before it got to that lock; at LogLevel trace1, where the lock is described in the log, the
 * lock that is not there was read for that */
START_TEST(test_cache_mutex_destroy_none) {
	request_rec *r = oidc_test_request_get();
	const int level = r->server->log.level;

	ck_assert_int_eq(oidc_cache_mutex_destroy(r->server, NULL), TRUE);
	r->server->log.level = APLOG_TRACE1;
	ck_assert_int_eq(oidc_cache_mutex_destroy(r->server, NULL), TRUE);
	r->server->log.level = level;
}
END_TEST

START_TEST(test_cache_set_get_encrypted_and_expiry) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry;

	/* normal set/get with encryption enabled by default in helper.c */
	expiry = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "k1", "v1", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "v1");

	/* expiry in the past should result in a cache miss and clear *value to NULL */
	expiry = apr_time_now() - apr_time_from_sec(1);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "k_exp", "vx", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "k_exp", &value), TRUE);
	ck_assert_ptr_null(value);
}
END_TEST

START_TEST(test_cache_long_key_and_prefix) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	/* construct a very long key that should be hashed by oidc_cache_get_key */
	size_t long_len = OIDC_CACHE_KEY_SIZE_MAX + 50;
	char *long_key = apr_pcalloc(r->pool, long_len + 1);
	for (size_t i = 0; i < long_len; i++)
		long_key[i] = 'a' + (i % 26);
	long_key[long_len] = '\0';

	/* set/get using long key */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_NONCE, long_key, "lv", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_NONCE, long_key, &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "lv");

	/* test section prefix via subprocess_env */
	apr_table_set(r->subprocess_env, "OIDC_CACHE_PREFIX", "pfx_");
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "k_pref", "vp", expiry), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "k_pref", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "vp");
	/* clear the prefix for other tests */
	apr_table_unset(r->subprocess_env, "OIDC_CACHE_PREFIX");
}
END_TEST

START_TEST(test_cache_mutex_global_and_child_init) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = oidc_test_pool_get();

	/* create a global mutex and run through post_config, lock/unlock, child_init and destroy */
	oidc_cache_mutex_t *m = oidc_cache_mutex_create(pool, TRUE);
	ck_assert_ptr_nonnull(m);

	/* post_config should create the global mutex */
	ck_assert_int_eq(oidc_cache_mutex_post_config(pool, r->server, m, "gtest"), TRUE);

	/* lock/unlock should succeed for global mutex */
	ck_assert_int_eq(oidc_cache_mutex_lock(pool, r->server, m), TRUE);
	ck_assert_int_eq(oidc_cache_mutex_unlock(pool, r->server, m), TRUE);

	/* simulate child init on a new pool */
	apr_pool_t *pchild = NULL;
	apr_pool_create(&pchild, NULL);
	apr_status_t rv = oidc_cache_mutex_child_init(pchild, r->server, m);
	/* child init returns APR_SUCCESS on success */
	ck_assert_int_eq((int)rv, (int)APR_SUCCESS);
	apr_pool_destroy(pchild);

	/* destroy should succeed */
	ck_assert_int_eq(oidc_cache_mutex_destroy(r->server, m), TRUE);
}
END_TEST

START_TEST(test_cache_encrypt_no_secret) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	/* get cfg and temporarily remove the secret to simulate missing passphrase */
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *old_secret = oidc_cfg_crypto_passphrase_secret1_get(cfg);
	cfg->crypto_passphrase.secret1 = NULL;
	cfg->cache.encrypt = 1;

	/* fail when value is too short and compression fails */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "nokey", "v", expiry), FALSE);

	/* fail when encryption is on but no secret is set (long enough value to compress) */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "nokey",
					"vadadfsssssssssssssssssssssssssssssssssssssssssssssssssssssssss", expiry),
			 FALSE);

	/* fail because no secret is set */
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "nokey", &value), FALSE);

	/* restore secret */
	cfg->crypto_passphrase.secret1 = (char *)old_secret;
}
END_TEST

START_TEST(test_cache_status2str_success) {
	apr_pool_t *pool = oidc_test_pool_get();
	char *s = oidc_cache_status2str(pool, APR_SUCCESS);
	ck_assert_ptr_nonnull(s);
	ck_assert_int_ge((int)_oidc_strlen(s), 1);
}
END_TEST

/* the storage key name of an encrypted cache entry, as oidc_cache_get_key() derives it */
static char *test_cache_encrypted_key(request_rec *r, const oidc_cfg_t *cfg, const char *key) {
	char *s_key = NULL;
	ck_assert_int_eq(oidc_jose_hash_string_and_base64url_encode(
			     r, OIDC_JOSE_ALG_SHA256,
			     apr_psprintf(r->pool, "%s:%s", oidc_cfg_crypto_passphrase_secret1_get(cfg), key), &s_key),
			 TRUE);
	return s_key;
}

/* an encrypted value copied to another cache entry, by someone who can write the cache but does not know the
 * passphrase, is not accepted for that entry */
START_TEST(test_cache_encrypted_value_bound_to_entry) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	int old_encrypt = cfg->cache.encrypt;
	char *raw = NULL;
	char *value = NULL;

	cfg->cache.encrypt = 1;
	ck_assert_int_eq(
	    oidc_cache_set(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, "admin-token", "{\"sub\":\"admin\"}", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, "user-token", "{\"sub\":\"user\"}", expiry),
			 TRUE);

	ck_assert_int_eq(cfg->cache.impl->get(r, OIDC_CACHE_SECTION_ACCESS_TOKEN,
					      test_cache_encrypted_key(r, cfg, "admin-token"), &raw),
			 TRUE);
	ck_assert_ptr_nonnull(raw);

	/* overwrite another entry, in the same and in another section, with it */
	ck_assert_int_eq(cfg->cache.impl->set(r, OIDC_CACHE_SECTION_ACCESS_TOKEN,
					      test_cache_encrypted_key(r, cfg, "user-token"), raw, expiry),
			 TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, "user-token", &value), FALSE);
	ck_assert_ptr_null(value);
	ck_assert_int_eq(cfg->cache.impl->set(r, OIDC_CACHE_SECTION_REFRESH_TOKEN,
					      test_cache_encrypted_key(r, cfg, "admin-token"), raw, expiry),
			 TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_REFRESH_TOKEN, "admin-token", &value), FALSE);
	ck_assert_ptr_null(value);

	/* the original entry still reads */
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, "admin-token", &value), TRUE);
	ck_assert_str_eq(value, "{\"sub\":\"admin\"}");

	cfg->cache.encrypt = old_encrypt;
}
END_TEST

START_TEST(test_cache_second_passphrase_retry) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	/* prepare cfg and secrets */
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *old_s1 = oidc_cfg_crypto_passphrase_secret1_get(cfg);
	const char *old_s2 = oidc_cfg_crypto_passphrase_secret2_get(cfg);
	int old_encrypt = cfg->cache.encrypt;

	/* set initial secret and ensure encryption is enabled */
	cfg->crypto_passphrase.secret1 = "oldsecret012345678901234567890"; // 30+ chars
	cfg->crypto_passphrase.secret2 = NULL;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = 1;

	/* store a value with the original secret */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "rot_key", "rot_val", expiry), TRUE);

	/* rotate secrets: new secret becomes secret1, old one moved to secret2 */
	cfg->crypto_passphrase.secret1 = "newsecret01234567890123456789012"; // different
	cfg->crypto_passphrase.secret2 = "oldsecret012345678901234567890";
	oidc_test_crypto_passphrase_rederive(cfg);

	/* attempt to retrieve: oidc_cache_get should first try with secret1 (no match) then with secret2 and succeed */
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "rot_key", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "rot_val");

	/* cleanup: restore cfg values */
	cfg->crypto_passphrase.secret1 = (char *)old_s1;
	cfg->crypto_passphrase.secret2 = (char *)old_s2;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

/* deleting an entry also removes the copy that was stored under the previous passphrase: the lookup falls back
 * to that one, so a session created before the passphrase was rotated would otherwise survive a logout */
START_TEST(test_cache_delete_removes_previous_passphrase_entry) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *old_s1 = oidc_cfg_crypto_passphrase_secret1_get(cfg);
	const char *old_s2 = oidc_cfg_crypto_passphrase_secret2_get(cfg);
	int old_encrypt = cfg->cache.encrypt;

	/* two entries are stored under the passphrase that is about to be replaced */
	cfg->crypto_passphrase.secret1 = "oldsecret012345678901234567890";
	cfg->crypto_passphrase.secret2 = NULL;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = 1;
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "rot_del_1", "session-1", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "rot_del_2", "session-2", expiry), TRUE);

	/* rotate: the new passphrase becomes the first, the old one the second */
	cfg->crypto_passphrase.secret1 = "newsecret01234567890123456789012";
	cfg->crypto_passphrase.secret2 = "oldsecret012345678901234567890";
	oidc_test_crypto_passphrase_rederive(cfg);

	/* the first entry is still only there under the previous passphrase when it is deleted */
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "rot_del_1", &value), TRUE);
	ck_assert_str_eq(value, "session-1");
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "rot_del_1", NULL, 0), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "rot_del_1", &value), TRUE);
	ck_assert_ptr_null(value);

	/* the second one was saved again after the rotation, so that there is a copy under either passphrase */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "rot_del_2", "session-2-updated", expiry), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "rot_del_2", &value), TRUE);
	ck_assert_str_eq(value, "session-2-updated");
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "rot_del_2", NULL, 0), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "rot_del_2", &value), TRUE);
	ck_assert_ptr_null(value);

	cfg->crypto_passphrase.secret1 = (char *)old_s1;
	cfg->crypto_passphrase.secret2 = (char *)old_s2;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

START_TEST(test_cache_secret1_empty_secret2_fallback) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	/* prepare cfg and secrets */
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *old_s1 = oidc_cfg_crypto_passphrase_secret1_get(cfg);
	const char *old_s2 = oidc_cfg_crypto_passphrase_secret2_get(cfg);
	int old_encrypt = cfg->cache.encrypt;

	/* set initial secret and ensure encryption is enabled */
	cfg->crypto_passphrase.secret1 = "origsecret012345678901234567890";
	cfg->crypto_passphrase.secret2 = NULL;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = 1;

	/* store a value with the original secret */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "emptyrot", "val", expiry), TRUE);

	/* now simulate secret1 being empty string and secret2 having the original secret */
	cfg->crypto_passphrase.secret1 = ""; /* empty (non-NULL) */
	cfg->crypto_passphrase.secret2 = "origsecret012345678901234567890";
	oidc_test_crypto_passphrase_rederive(cfg);

	/* retrieval should succeed via fallback to secret2 */
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "emptyrot", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "val");

	/* cleanup */
	cfg->crypto_passphrase.secret1 = (char *)old_s1;
	cfg->crypto_passphrase.secret2 = (char *)old_s2;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

START_TEST(test_cache_backend_true_null_miss) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() - apr_time_from_sec(1); /* already expired */

	/* ensure encryption disabled so backend returns raw section:key semantics */
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	int old_encrypt = cfg->cache.encrypt;
	cfg->cache.encrypt = 0;

	/* set an entry with an expired expiry so backend will return TRUE but value NULL */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_NONCE, "backend_miss", "v", expiry), TRUE);

	/* now get should return TRUE (backend signalled success) but value should be NULL -> cache miss */
	value = NULL; /* initialize to NULL to reflect API semantics */
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_NONCE, "backend_miss", &value), TRUE);
	ck_assert_ptr_null(value);

	/* restore encrypt flag */
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

/* Cover unencrypted cache hits and hashing of long keys. */
START_TEST(test_cache_unencrypted_hit_and_long_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	int old_encrypt = cfg->cache.encrypt;
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	cfg->cache.encrypt = 0;

	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "plain-k", "plain-v", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "plain-k", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "plain-v");

	/* a key too long to be used as it is gets hashed whether or not encryption is on */
	size_t long_len = OIDC_CACHE_KEY_SIZE_MAX + 50;
	char *long_key = apr_pcalloc(r->pool, long_len + 1);
	memset(long_key, 'k', long_len);
	value = NULL;
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_NONCE, long_key, "long-plain-v", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_NONCE, long_key, &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "long-plain-v");

	cfg->cache.encrypt = old_encrypt;
}
END_TEST

/* A previous-passphrase retry error must not be downgraded to a cache miss. */
static int _e2e_flaky_get_calls = 0;

static apr_byte_t e2e_flaky_get(request_rec *r, const char *section, const char *key, char **value) {
	_e2e_flaky_get_calls++;
	if (_e2e_flaky_get_calls == 1) {
		*value = NULL;
		return TRUE;
	}
	return FALSE;
}

static oidc_cache_t e2e_flaky_cache = {"flaky", 1, NULL, NULL, e2e_flaky_get, NULL, NULL};

START_TEST(test_cache_second_passphrase_retry_backend_error) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *old_s1 = oidc_cfg_crypto_passphrase_secret1_get(cfg);
	const char *old_s2 = oidc_cfg_crypto_passphrase_secret2_get(cfg);
	oidc_cache_t *old_impl = (oidc_cache_t *)cfg->cache.impl;
	int old_encrypt = cfg->cache.encrypt;
	char *value = NULL;

	cfg->crypto_passphrase.secret1 = "newsecret01234567890123456789012";
	cfg->crypto_passphrase.secret2 = "oldsecret012345678901234567890";
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = 1;
	cfg->cache.impl = &e2e_flaky_cache;
	_e2e_flaky_get_calls = 0;

	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "rotating", &value), FALSE);
	ck_assert_int_eq(_e2e_flaky_get_calls, 2);
	ck_assert_ptr_null(value);

	cfg->cache.impl = old_impl;
	cfg->cache.encrypt = old_encrypt;
	cfg->crypto_passphrase.secret1 = (char *)old_s1;
	cfg->crypto_passphrase.secret2 = (char *)old_s2;
	oidc_test_crypto_passphrase_rederive(cfg);
}
END_TEST

START_TEST(test_cache_compression_enabled_set_get) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	/* ensure compression is enabled (default) */
	apr_table_unset(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS");

	/* encryption and compression work with the current cfg secret */
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *encoded = NULL;
	ck_assert_int_eq(oidc_util_jwt_create(r, oidc_cfg_crypto_passphrase_get(cfg), "probe", &encoded), TRUE);

	/* normal set/get with compression enabled */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "c_k1", "c_v1", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "c_k1", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "c_v1");
}
END_TEST

START_TEST(test_cache_compression_enabled_second_passphrase) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	/* ensure compression enabled */
	apr_table_unset(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS");

	/* prepare cfg and secrets */
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *old_s1 = oidc_cfg_crypto_passphrase_secret1_get(cfg);
	const char *old_s2 = oidc_cfg_crypto_passphrase_secret2_get(cfg);
	int old_encrypt = cfg->cache.encrypt;

	/* set initial secret and ensure encryption is enabled */
	cfg->crypto_passphrase.secret1 = "cmp_oldsecret012345678901234567";
	cfg->crypto_passphrase.secret2 = NULL;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = 1;

	/* encryption and compression work for this cfg */
	char *encoded = NULL;
	ck_assert_int_eq(oidc_util_jwt_create(r, oidc_cfg_crypto_passphrase_get(cfg), "probe", &encoded), TRUE);

	/* store with initial secret */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "c_rot_key", "c_rot_val", expiry), TRUE);

	/* rotate secrets */
	cfg->crypto_passphrase.secret1 = "cmp_newsecret0123456789012345678";
	cfg->crypto_passphrase.secret2 = "cmp_oldsecret012345678901234567";
	oidc_test_crypto_passphrase_rederive(cfg);

	/* retrieve should succeed via secret2 fallback */
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "c_rot_key", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "c_rot_val");

	/* restore */
	cfg->crypto_passphrase.secret1 = (char *)old_s1;
	cfg->crypto_passphrase.secret2 = (char *)old_s2;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

START_TEST(test_cache_compression_enabled_empty_secret2_fallback) {
	request_rec *r = oidc_test_request_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	/* ensure compression enabled */
	apr_table_unset(r->subprocess_env, "OIDC_JWT_INTERNAL_NO_COMPRESS");

	/* prepare cfg and secrets */
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *old_s1 = oidc_cfg_crypto_passphrase_secret1_get(cfg);
	const char *old_s2 = oidc_cfg_crypto_passphrase_secret2_get(cfg);
	int old_encrypt = cfg->cache.encrypt;

	cfg->crypto_passphrase.secret1 = "cmp_origsecret012345678901234567";
	cfg->crypto_passphrase.secret2 = NULL;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = 1;

	/* encryption and compression work */
	char *encoded2 = NULL;
	ck_assert_int_eq(oidc_util_jwt_create(r, oidc_cfg_crypto_passphrase_get(cfg), "probe", &encoded2), TRUE);

	/* store with original secret */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "c_emptyrot", "c_val", expiry), TRUE);

	/* simulate secret1 empty and secret2 containing original */
	cfg->crypto_passphrase.secret1 = "";
	cfg->crypto_passphrase.secret2 = "cmp_origsecret012345678901234567";
	oidc_test_crypto_passphrase_rederive(cfg);

	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "c_emptyrot", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "c_val");

	/* restore */
	cfg->crypto_passphrase.secret1 = (char *)old_s1;
	cfg->crypto_passphrase.secret2 = (char *)old_s2;
	oidc_test_crypto_passphrase_rederive(cfg);
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

#ifdef OIDC_TEST_FAULTS

/*
 * what the cache does when the system fails it (see fault.h)
 */

/* the locks cannot be set up: no temporary directory for the file of the server-wide one, no semaphores left, or
 * no handing it to the user that the children run as; and no memory for the process-wide one */
START_TEST(test_cache_fault_mutex_setup) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = oidc_test_pool_get();
	static const char *const global[] = {"apr_temp_dir_get", "apr_global_mutex_create",
#ifdef AP_NEED_SET_MUTEX_PERMS
					     "ap_unixd_set_global_mutex_perms"
#endif
	};

	for (size_t i = 0; i < sizeof(global) / sizeof(global[0]); i++) {
		oidc_cache_mutex_t *m = oidc_cache_mutex_create(pool, TRUE);
		oidc_test_fault_arm(global[i], 0, 1);
		ck_assert_msg(oidc_cache_mutex_post_config(pool, r->server, m, "fault") == FALSE,
			      "the server-wide lock was set up although %s failed", global[i]);
		ck_assert_uint_eq(oidc_test_fault_fired(global[i]), 1);
		/* the last step fails with the lock created: that one is there to be destroyed, and gone afterwards;
		 * for the steps before it there is nothing to destroy, which is not a failure */
		const apr_byte_t created = (strcmp(global[i], "ap_unixd_set_global_mutex_perms") == 0);
		ck_assert_msg((m->gmutex != NULL) == (created == TRUE), "%s failed: the lock %s", global[i],
			      created ? "is not there" : "was created");
		ck_assert_int_eq(oidc_cache_mutex_destroy(r->server, m), TRUE);
		ck_assert_ptr_null(m->gmutex);
	}

	oidc_cache_mutex_t *m = oidc_cache_mutex_create(pool, FALSE);
	oidc_test_fault_arm("apr_thread_mutex_create", 0, 1);
	ck_assert_int_eq(oidc_cache_mutex_post_config(pool, r->server, m, "fault"), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_thread_mutex_create"), 1);
}
END_TEST

/* a lock that cannot be taken or released is reported, for both kinds */
START_TEST(test_cache_fault_mutex_lock) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = oidc_test_pool_get();

	for (int global = 0; global <= 1; global++) {
		const char *lock = global ? "apr_global_mutex_lock" : "apr_thread_mutex_lock";
		const char *unlock = global ? "apr_global_mutex_unlock" : "apr_thread_mutex_unlock";
		oidc_cache_mutex_t *m = oidc_cache_mutex_create(pool, (apr_byte_t)global);
		ck_assert_int_eq(oidc_cache_mutex_post_config(pool, r->server, m, "fault"), TRUE);

		oidc_test_fault_arm(lock, 0, 1);
		ck_assert_int_eq(oidc_cache_mutex_lock(pool, r->server, m), FALSE);
		ck_assert_uint_eq(oidc_test_fault_fired(lock), 1);

		ck_assert_int_eq(oidc_cache_mutex_lock(pool, r->server, m), TRUE);
		oidc_test_fault_arm(unlock, 0, 1);
		ck_assert_int_eq(oidc_cache_mutex_unlock(pool, r->server, m), FALSE);
		ck_assert_uint_eq(oidc_test_fault_fired(unlock), 1);

		ck_assert_int_eq(oidc_cache_mutex_destroy(r->server, m), TRUE);
	}
}
END_TEST

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
/* an entry whose key cannot be hashed is neither stored nor found: as a missing key every such key would name the
 * same entry, and one key would find the value stored for another */
START_TEST(test_cache_fault_key_hash) {
	request_rec *r = oidc_test_request_get();
	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	char *value = NULL;

	oidc_test_fault_arm("EVP_DigestInit_ex", 0, -1);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "key-a", "value-a", future), FALSE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "key-b", &value), FALSE);
	ck_assert_ptr_null(value);
	ck_assert_uint_eq(oidc_test_fault_fired("EVP_DigestInit_ex"), 2);
	oidc_test_fault_clear();

	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "key-a", "value-a", future), TRUE);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "key-a", &value), TRUE);
	ck_assert_str_eq(value, "value-a");
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "key-b", &value), TRUE);
	ck_assert_ptr_null(value);
}
END_TEST
#endif
#endif

int main(void) {
	Suite *s = suite_create("cache");

	TCase *core = oidc_test_tcase(s, "core", 0);

	tcase_add_test(core, test_cache_mutex_and_status2str);
	tcase_add_test(core, test_cache_mutex_destroy_none);
	tcase_add_test(core, test_cache_set_get_encrypted_and_expiry);
	tcase_add_test(core, test_cache_long_key_and_prefix);
	tcase_add_test(core, test_cache_mutex_global_and_child_init);
	tcase_add_test(core, test_cache_encrypt_no_secret);
	tcase_add_test(core, test_cache_encrypted_value_bound_to_entry);
	tcase_add_test(core, test_cache_status2str_success);
	tcase_add_test(core, test_cache_second_passphrase_retry);
	tcase_add_test(core, test_cache_delete_removes_previous_passphrase_entry);
	oidc_test_cache_shm(core);
	tcase_add_test(core, test_cache_secret1_empty_secret2_fallback);
	tcase_add_test(core, test_cache_backend_true_null_miss);
	tcase_add_test(core, test_cache_unencrypted_hit_and_long_key);
	tcase_add_test(core, test_cache_second_passphrase_retry_backend_error);
	/* compression-enabled permutations */
	tcase_add_test(core, test_cache_compression_enabled_set_get);
	tcase_add_test(core, test_cache_compression_enabled_second_passphrase);
	tcase_add_test(core, test_cache_compression_enabled_empty_secret2_fallback);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(core, test_cache_fault_mutex_setup);
	tcase_add_test(core, test_cache_fault_mutex_lock);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	tcase_add_test(core, test_cache_fault_key_hash);
#endif
#endif

	oidc_test_cache_file(s);
#ifdef USE_LIBHIREDIS
	oidc_test_cache_redis(s);
#endif
#ifdef USE_MEMCACHE
	oidc_test_cache_memcache(s);
#endif
	return oidc_test_suite_run(s);
}
