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

#include "test_cache.h"

/* fill the shm cache beyond its capacity (500 slots in the test fixture) so the sampled-LRU
 * eviction path runs, then verify recent entries are still served and deletion works */
START_TEST(test_cache_shm_eviction_and_delete) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *value = NULL;
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(3600);
	const int nslots = oidc_cfg_cache_shm_size_max_get(cfg);
	int i = 0;

	/* insert more entries than there are slots: every set must succeed through eviction */
	for (i = 0; i < nslots + 20; i++)
		ck_assert_int_eq(
		    oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "evict-%d", i), "v", expiry),
		    TRUE);

	/* the most recently inserted entry must be present */
	value = NULL;
	ck_assert_int_eq(
	    oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "evict-%d", nslots + 19), &value),
	    TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "v");

	/* overwriting an existing key must not consume a new slot or duplicate the entry */
	ck_assert_int_eq(
	    oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "evict-%d", nslots + 19), "v2", expiry),
	    TRUE);
	value = NULL;
	ck_assert_int_eq(
	    oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "evict-%d", nslots + 19), &value),
	    TRUE);
	ck_assert_str_eq(value, "v2");

	/* deleting an entry (NULL value) must result in a miss afterwards */
	ck_assert_int_eq(
	    oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "evict-%d", nslots + 19), NULL, expiry),
	    TRUE);
	value = NULL;
	ck_assert_int_eq(
	    oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "evict-%d", nslots + 19), &value),
	    TRUE);
	ck_assert_ptr_null(value);

	/* deleting a non-existing key is a no-op that must not clear an unrelated entry */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "evict-does-not-exist", NULL, expiry), TRUE);
}
END_TEST

/* Churn beyond capacity and verify that reused or mislinked slots never cross values between keys. */
START_TEST(test_cache_shm_churn_never_crosses_keys) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const int nslots = oidc_cfg_cache_shm_size_max_get(cfg);
	const int total = nslots * 5;
	const apr_time_t future = apr_time_now() + apr_time_from_sec(3600);
	const apr_time_t past = apr_time_now() - apr_time_from_sec(1);
	int present = 0;
	int i = 0;

	for (i = 0; i < total; i++) {
		const char *key = apr_psprintf(r->pool, "churn-%d", i);
		/* every fifth entry is already expired on arrival, every seventh is deleted again */
		ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, key,
						apr_psprintf(r->pool, "value-for-%d", i),
						((i % 5) == 0) ? past : future),
				 TRUE);
		if ((i % 7) == 0)
			ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, key, NULL, future), TRUE);
	}

	for (i = 0; i < total; i++) {
		char *value = NULL;
		const char *key = apr_psprintf(r->pool, "churn-%d", i);
		ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
		if (value == NULL)
			continue;
		present++;
		/* an expired or deleted entry must never come back, and a live one must be its own */
		ck_assert_msg((i % 5) != 0, "expired entry churn-%d was served: %s", i, value);
		ck_assert_msg((i % 7) != 0, "deleted entry churn-%d was served: %s", i, value);
		ck_assert_str_eq(value, apr_psprintf(r->pool, "value-for-%d", i));
	}

	/* the cache is bounded, so it cannot be holding more than its slot count */
	ck_assert_msg(present <= nslots, "%d entries present in a cache of %d slots", present, nslots);
	/* ... and after that much churn it should not have collapsed to (nearly) nothing either */
	ck_assert_msg(present > 0, "no entry at all survived the churn");
	const char *error = NULL;
	ck_assert_msg(oidc_cache_shm_validate(r, &error) == TRUE, "invalid shm structure: %s",
		      error != NULL ? error : "unknown");
}
END_TEST

/* a key of the given length whose last character tells it from another one of that length */
static char *shm_long_key(apr_pool_t *pool, apr_size_t len, char last) {
	char *key = apr_pcalloc(pool, len + 1);
	for (apr_size_t i = 0; i < len; i++)
		key[i] = (char)('z' - (i % 26));
	key[len - 1] = last;
	return key;
}

/*
 * without encryption a key is used as it is up to the size from which the cache hashes it, and the backend puts
 * the section in front of it: a key of the last two sizes under that limit was too long for an entry then, so it
 * was never stored, and it was written to the error log in full on every lookup. Keys of every size around the
 * limit are stored and found, each under its own name, and none of them is logged.
 */
START_TEST(test_cache_shm_key_sizes_around_the_limit) {
	request_rec *r = oidc_test_request_get();
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	int old_encrypt = cfg->cache.encrypt;
	cfg->cache.encrypt = 0;

	oidc_test_log_errors_start();
	for (apr_size_t len = OIDC_CACHE_KEY_SIZE_MAX - 4; len <= OIDC_CACHE_KEY_SIZE_MAX + 1; len++) {
		const char *key_a = shm_long_key(r->pool, len, 'A');
		const char *key_b = shm_long_key(r->pool, len, 'B');
		const char *value_a = apr_psprintf(r->pool, "a-%d", (int)len);
		const char *value_b = apr_psprintf(r->pool, "b-%d", (int)len);
		char *value = NULL;

		ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_NONCE, key_a, value_a, expiry), TRUE);
		ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_NONCE, key_b, value_b, expiry), TRUE);
		ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_NONCE, key_a, &value), TRUE);
		ck_assert_ptr_nonnull(value);
		ck_assert_str_eq(value, value_a);
		value = NULL;
		ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_NONCE, key_b, &value), TRUE);
		ck_assert_ptr_nonnull(value);
		ck_assert_str_eq(value, value_b);

		/* the same key in another section is another entry */
		value = NULL;
		ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_JTI, key_a, &value), TRUE);
		ck_assert_ptr_null(value);
	}
	ck_assert_str_eq(oidc_test_log_errors_stop(), "");

	cfg->cache.encrypt = old_encrypt;
}
END_TEST

START_TEST(test_cache_shm_hash_size_and_value_boundaries) {
	const apr_uint64_t key[2] = {0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL};
	unsigned char input[15];
	for (apr_size_t i = 0; i < sizeof(input); i++)
		input[i] = (unsigned char)i;
	ck_assert_uint_eq(oidc_cache_shm_siphash(input, 0, key), 0x726fdb47dd0e0e31ULL);
	ck_assert_uint_eq(oidc_cache_shm_siphash(input, sizeof(input), key), 0xa129ca6149be45e5ULL);

	apr_size_t segment_size = 0;
	ck_assert_int_eq(oidc_cache_shm_segment_size(10000, 16928, 16384, &segment_size), TRUE);
	ck_assert_uint_gt(segment_size, (apr_size_t)10000 * 16928);
	ck_assert_int_eq(oidc_cache_shm_segment_size(10000, 16928, 16384, NULL), FALSE);
	ck_assert_int_eq(oidc_cache_shm_segment_size(0, 16928, 1, &segment_size), FALSE);
	ck_assert_int_eq(oidc_cache_shm_segment_size(INT_MAX, INT_MAX, 1U << 30, &segment_size), FALSE);

	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const int old_encrypt = cfg->cache.encrypt;
	cfg->cache.encrypt = 0;
	const apr_ssize_t limit = oidc_cache_shm_value_size_max(oidc_cfg_cache_shm_entry_size_max_get(cfg));
	char *value = apr_palloc(r->pool, (apr_size_t)limit + 1);
	_oidc_memset(value, 'x', (apr_size_t)limit);
	value[limit] = '\0';
	value[limit - 1] = '\0';
	ck_assert_int_eq(
	    oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "boundary-ok", value, apr_time_now() + apr_time_from_sec(60)),
	    TRUE);
	value[limit - 1] = 'x';
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "boundary-too-large", value,
					apr_time_now() + apr_time_from_sec(60)),
			 FALSE);
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

START_TEST(test_cache_shm_delete_missing_from_full_cache_is_noop) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const int old_encrypt = cfg->cache.encrypt;
	const int nslots = oidc_cfg_cache_shm_size_max_get(cfg);
	const apr_time_t expiry = apr_time_now() + apr_time_from_sec(3600);
	cfg->cache.encrypt = 0;

	for (int i = 0; i < nslots; i++)
		ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "full-%d", i),
						apr_psprintf(r->pool, "value-%d", i), expiry),
				 TRUE);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "full-missing", NULL, 0), TRUE);
	for (int i = 0; i < nslots; i++) {
		char *value = NULL;
		ck_assert_int_eq(
		    oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "full-%d", i), &value), TRUE);
		ck_assert_ptr_nonnull(value);
		ck_assert_str_eq(value, apr_psprintf(r->pool, "value-%d", i));
	}
	const char *error = NULL;
	ck_assert_msg(oidc_cache_shm_validate(r, &error) == TRUE, "invalid shm structure: %s",
		      error != NULL ? error : "unknown");
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

/*
 * removing an entry that is not the first one of its bucket list -- by deleting it, or by reading it after it has
 * expired -- must keep the rest of that list intact; the hash key is random, but filling all slots of the (500 slot)
 * test cache puts ~250 entries in a bucket that already holds one, so both kinds of removal hit such entries
 */
START_TEST(test_cache_shm_unlink_from_bucket_list) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const int old_encrypt = cfg->cache.encrypt;
	const int n = oidc_cfg_cache_shm_size_max_get(cfg) / 2;
	const apr_time_t past = apr_time_now() - apr_time_from_sec(1);
	const apr_time_t future = apr_time_now() + apr_time_from_sec(3600);
	char *value = NULL;
	cfg->cache.encrypt = 0;

	/* interleave live and expired entries so that each kind ends up both first and further down a list */
	for (int i = 0; i < n; i++) {
		ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "live-%d", i),
						apr_psprintf(r->pool, "value-%d", i), future),
				 TRUE);
		ck_assert_int_eq(
		    oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "dead-%d", i), "expired", past),
		    TRUE);
	}

	/* reading an expired entry is a miss that frees its slot */
	for (int i = 0; i < n; i++) {
		value = NULL;
		ck_assert_int_eq(
		    oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "dead-%d", i), &value), TRUE);
		ck_assert_ptr_null(value);
	}

	/* delete every other live entry */
	for (int i = 0; i < n; i += 2)
		ck_assert_int_eq(
		    oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "live-%d", i), NULL, future),
		    TRUE);

	const char *error = NULL;
	ck_assert_msg(oidc_cache_shm_validate(r, &error) == TRUE, "invalid shm structure: %s",
		      error != NULL ? error : "unknown");

	/* the deleted entries are gone and every other one is still found, with its own value */
	for (int i = 0; i < n; i++) {
		value = NULL;
		ck_assert_int_eq(
		    oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "live-%d", i), &value), TRUE);
		if (i % 2 == 0) {
			ck_assert_ptr_null(value);
		} else {
			ck_assert_ptr_nonnull(value);
			ck_assert_str_eq(value, apr_psprintf(r->pool, "value-%d", i));
		}
	}

	/* and the freed slots are all usable again */
	for (int i = 0; i < n + n / 2; i++)
		ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "refill-%d", i),
						"refill", future),
				 TRUE);
	ck_assert_msg(oidc_cache_shm_validate(r, &error) == TRUE, "invalid shm structure after refill: %s",
		      error != NULL ? error : "unknown");
	for (int i = 1; i < n; i += 2) {
		value = NULL;
		ck_assert_int_eq(
		    oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "live-%d", i), &value), TRUE);
		ck_assert_ptr_nonnull(value);
		ck_assert_str_eq(value, apr_psprintf(r->pool, "value-%d", i));
	}

	cfg->cache.encrypt = old_encrypt;
}
END_TEST

START_TEST(test_cache_shm_pressure_reclaims_expired_before_live) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const int old_encrypt = cfg->cache.encrypt;
	const int nslots = oidc_cfg_cache_shm_size_max_get(cfg);
	const apr_time_t past = apr_time_now() - apr_time_from_sec(1);
	const apr_time_t future = apr_time_now() + apr_time_from_sec(3600);
	cfg->cache.encrypt = 0;

	for (int i = 0; i < nslots; i++)
		ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "expired-%d", i),
						"expired", past),
				 TRUE);
	for (int i = 0; i < nslots; i++)
		ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION,
						apr_psprintf(r->pool, "replacement-%d", i),
						apr_psprintf(r->pool, "live-%d", i), future),
				 TRUE);
	for (int i = 0; i < nslots; i++) {
		char *value = NULL;
		ck_assert_int_eq(
		    oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, apr_psprintf(r->pool, "replacement-%d", i), &value),
		    TRUE);
		ck_assert_ptr_nonnull(value);
		ck_assert_str_eq(value, apr_psprintf(r->pool, "live-%d", i));
	}
	const char *error = NULL;
	ck_assert_msg(oidc_cache_shm_validate(r, &error) == TRUE, "invalid shm structure: %s",
		      error != NULL ? error : "unknown");
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

typedef struct oidc_cache_shm_thread_ctx_t {
	request_rec *base;
	int id;
	int failures;
} oidc_cache_shm_thread_ctx_t;

static void *APR_THREAD_FUNC oidc_cache_shm_thread(apr_thread_t *thread, void *data) {
	oidc_cache_shm_thread_ctx_t *ctx = data;
	apr_pool_t *pool = NULL;
	if (apr_pool_create(&pool, NULL) != APR_SUCCESS) {
		ctx->failures++;
		return NULL;
	}
	request_rec r = *ctx->base;
	r.pool = pool;
	const apr_time_t expiry = apr_time_now() + apr_time_from_sec(3600);
	for (int i = 0; i < 1000; i++) {
		const char *key = apr_psprintf(pool, "thread-%d-%d", ctx->id, i);
		const char *expected = apr_psprintf(pool, "value-%d-%d", ctx->id, i);
		char *value = NULL;
		if (oidc_cache_set(&r, OIDC_CACHE_SECTION_SESSION, key, expected, expiry) != TRUE) {
			ctx->failures++;
			break;
		}
		if (oidc_cache_get(&r, OIDC_CACHE_SECTION_SESSION, key, &value) != TRUE) {
			ctx->failures++;
			break;
		}
		if ((value != NULL) && (_oidc_strcmp(value, expected) != 0)) {
			ctx->failures++;
			break;
		}
		apr_pool_clear(pool);
	}
	apr_pool_destroy(pool);
	/* on Windows the value apr_thread_join reports only comes through apr_thread_exit */
	apr_thread_exit(thread, APR_SUCCESS);
	return NULL;
}

START_TEST(test_cache_shm_concurrent_shard_churn) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const int old_encrypt = cfg->cache.encrypt;
	cfg->cache.encrypt = 0;

	apr_thread_t *threads[8];
	oidc_cache_shm_thread_ctx_t contexts[8];
	for (int i = 0; i < 8; i++) {
		contexts[i].base = r;
		contexts[i].id = i;
		contexts[i].failures = 0;
		ck_assert_int_eq(apr_thread_create(&threads[i], NULL, oidc_cache_shm_thread, &contexts[i], r->pool),
				 APR_SUCCESS);
	}
	for (int i = 0; i < 8; i++) {
		apr_status_t status = APR_SUCCESS;
		ck_assert_int_eq(apr_thread_join(&status, threads[i]), APR_SUCCESS);
		ck_assert_int_eq(status, APR_SUCCESS);
		ck_assert_int_eq(contexts[i].failures, 0);
	}
	const char *error = NULL;
	ck_assert_msg(oidc_cache_shm_validate(r, &error) == TRUE, "invalid shm structure: %s",
		      error != NULL ? error : "unknown");
	cfg->cache.encrypt = old_encrypt;
}
END_TEST

#if APR_HAS_FORK
START_TEST(test_cache_shm_multiprocess_churn) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const int old_encrypt = cfg->cache.encrypt;
	cfg->cache.encrypt = 0;
	pid_t children[4];

	for (int child = 0; child < 4; child++) {
		children[child] = fork();
		ck_assert_msg(children[child] >= 0, "fork failed");
		if (children[child] != 0)
			continue;
		if (cfg->cache.impl->child_init(r->pool, r->server) != APR_SUCCESS)
			_exit(2);
		const apr_time_t expiry = apr_time_now() + apr_time_from_sec(3600);
		for (int i = 0; i < 1000; i++) {
			const char *key = apr_psprintf(r->pool, "process-%d-%d", child, i);
			const char *expected = apr_psprintf(r->pool, "value-%d-%d", child, i);
			char *value = NULL;
			if (oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, key, expected, expiry) != TRUE)
				_exit(3);
			if (oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, key, &value) != TRUE)
				_exit(4);
			if ((value != NULL) && (_oidc_strcmp(value, expected) != 0))
				_exit(5);
		}
		_exit(0);
	}
	for (int child = 0; child < 4; child++) {
		int status = 0;
		ck_assert_int_eq(waitpid(children[child], &status, 0), children[child]);
		ck_assert_msg(WIFEXITED(status) && (WEXITSTATUS(status) == 0), "child %d failed with status %d", child,
			      status);
	}
	const char *error = NULL;
	ck_assert_msg(oidc_cache_shm_validate(r, &error) == TRUE, "invalid shm structure: %s",
		      error != NULL ? error : "unknown");
	cfg->cache.encrypt = old_encrypt;
}
END_TEST
#endif

#ifdef OIDC_TEST_FAULTS
/* the shared memory cache cannot be set up: no room in /dev/shm, no randomness to key its hash with, or no lock */
START_TEST(test_cache_fault_shm_post_config) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	void *prev = cfg->cache.cfg;
	static const char *const faults[] = {"apr_shm_create", "RAND_bytes", "apr_global_mutex_create"};

	for (size_t i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
		cfg->cache.cfg = NULL;
		oidc_test_fault_arm(faults[i], 0, 1);
		ck_assert_msg(oidc_cache_shm.post_config(r->server->process->pconf, r->server) ==
				  HTTP_INTERNAL_SERVER_ERROR,
			      "the shared memory cache was set up although %s failed", faults[i]);
		ck_assert_uint_eq(oidc_test_fault_fired(faults[i]), 1);
	}

	cfg->cache.cfg = prev;
}
END_TEST

/* the shared memory is not read or written without its lock, and a lock that cannot be released fails what was
 * done under it */
START_TEST(test_cache_fault_shm_lock) {
	request_rec *r = oidc_test_request_get();
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	char *value = NULL;
	const char *error = NULL;

	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "locked", "v1", expiry), TRUE);

	oidc_test_fault_arm("apr_global_mutex_lock", 0, 1);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "locked", &value), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_global_mutex_lock"), 1);
	oidc_test_fault_arm("apr_global_mutex_lock", 0, 1);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "locked", "v2", expiry), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_global_mutex_lock"), 1);
	oidc_test_fault_arm("apr_global_mutex_lock", 0, 1);
	ck_assert_int_eq(oidc_cache_shm_validate(r, &error), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_global_mutex_lock"), 1);

	oidc_test_fault_arm("apr_global_mutex_unlock", 0, 1);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "locked", "v3", expiry), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_global_mutex_unlock"), 1);
	oidc_test_fault_arm("apr_global_mutex_unlock", 0, 1);
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "locked", &value), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_global_mutex_unlock"), 1);
	oidc_test_fault_arm("apr_global_mutex_unlock", 0, 1);
	ck_assert_int_eq(oidc_cache_shm_validate(r, &error), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_global_mutex_unlock"), 1);

	/* and with the lock back the cache is intact */
	ck_assert_int_eq(oidc_cache_shm_validate(r, &error), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "locked", &value), TRUE);
	ck_assert_ptr_nonnull(value);
}
END_TEST
#endif

void oidc_test_cache_shm(TCase *core) {
	tcase_add_test(core, test_cache_shm_eviction_and_delete);
	/*
	 * these assert shm's own structure and bounds (key length, value size, eviction order, the shard layout), which
	 * another backend does not have: register them only when the fixture's cache is shm, and add new ones here
	 */
	if (oidc_test_cache_is_shm() == TRUE) {
		tcase_add_test(core, test_cache_shm_churn_never_crosses_keys);
		tcase_add_test(core, test_cache_shm_key_sizes_around_the_limit);
		tcase_add_test(core, test_cache_shm_hash_size_and_value_boundaries);
		tcase_add_test(core, test_cache_shm_delete_missing_from_full_cache_is_noop);
		tcase_add_test(core, test_cache_shm_pressure_reclaims_expired_before_live);
		tcase_add_test(core, test_cache_shm_unlink_from_bucket_list);
		tcase_add_test(core, test_cache_shm_concurrent_shard_churn);
#if APR_HAS_FORK
		tcase_add_test(core, test_cache_shm_multiprocess_churn);
#endif
	}
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(core, test_cache_fault_shm_post_config);
	if (oidc_test_cache_is_shm() == TRUE)
		tcase_add_test(core, test_cache_fault_shm_lock);
#endif
}
