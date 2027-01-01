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

#include "test_cfg.h"

/*
 * the directives whose values the module registers with the configuration (OIDCCacheType, OIDCMetricsData and the
 * authentication type of OIDCOutgoingProxy) report an error, rather than dereference nothing, when no vocabulary is
 * registered, and work again once it is
 */
START_TEST(test_cfg_vocabulary_missing) {
	oidc_cfg_vocabulary_register(NULL);
	const char *cache = oidc_cmd_cache_type_set(oidc_test_cmd_get(OIDCCacheType), NULL, "shm");
	const char *metrics = oidc_cmd_metrics_hook_data_set(oidc_test_cmd_get(OIDCMetricsData), NULL, "provider");
	const char *proxy = oidc_cmd_outgoing_proxy_set(oidc_test_cmd_get(OIDCOutgoingProxy), NULL,
							"proxy.example.com:3128", NULL, "basic");
	/* restore before asserting, so that a failure does not leak into the next test under CK_FORK=no */
	oidc_vocabulary_register();

	ck_assert_ptr_nonnull(_oidc_strstr(cache, OIDC_CFG_VOCABULARY_MISSING));
	ck_assert_ptr_nonnull(_oidc_strstr(metrics, OIDC_CFG_VOCABULARY_MISSING));
	ck_assert_ptr_nonnull(_oidc_strstr(proxy, OIDC_CFG_VOCABULARY_MISSING));

	ck_assert_ptr_null(oidc_cmd_cache_type_set(oidc_test_cmd_get(OIDCCacheType), NULL, "shm"));
	ck_assert_ptr_null(oidc_cmd_metrics_hook_data_set(oidc_test_cmd_get(OIDCMetricsData), NULL, "provider"));
	ck_assert_ptr_null(oidc_cmd_outgoing_proxy_set(oidc_test_cmd_get(OIDCOutgoingProxy), NULL,
						       "proxy.example.com:3128", NULL, "basic"));
}
END_TEST

/*
 * Tests for the cfg/cache.c directive setters: OIDCCacheType,
 * OIDCCacheShmEntrySizeMax, OIDCCacheDir, OIDCSessionType.
 */

START_TEST(test_cmd_cache_type) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCacheType);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_cache_type_set(cmd, NULL, "shm"));
	ck_assert_ptr_eq(cfg->cache.impl, &oidc_cache_shm);
	ck_assert_ptr_null(oidc_cmd_cache_type_set(cmd, NULL, "file"));
	ck_assert_ptr_eq(cfg->cache.impl, &oidc_cache_file);
#ifdef USE_MEMCACHE
	ck_assert_ptr_null(oidc_cmd_cache_type_set(cmd, NULL, "memcache"));
	ck_assert_ptr_eq(cfg->cache.impl, &oidc_cache_memcache);
#endif
#ifdef USE_LIBHIREDIS
	ck_assert_ptr_null(oidc_cmd_cache_type_set(cmd, NULL, "redis"));
	ck_assert_ptr_eq(cfg->cache.impl, &oidc_cache_redis);
#endif
	/* unknown backend rejected, and the message enumerates what the registry does offer */
	const char *err = oidc_cmd_cache_type_set(cmd, NULL, "totally_bogus_cache");
	ck_assert_ptr_nonnull(err);
	ck_assert_msg(_oidc_strstr(err, "shm") != NULL, "the error must list the registered backends, got: %s", err);

	/* the registry backing the directive: every advertised name resolves to an implementation
	 * whose own name matches, so a backend can never be listed without being reachable */
	const char *const *names = oidc_cache_backend_names(cmd->pool);
	ck_assert_ptr_nonnull(names);
	int n = 0;
	for (n = 0; names[n] != NULL; n++) {
		oidc_cache_t *impl = oidc_cache_backend_get(names[n]);
		ck_assert_msg(impl != NULL, "registry advertises \"%s\" but does not resolve it", names[n]);
		ck_assert_str_eq(impl->name, names[n]);
	}
	/* shm and file are always compiled in, so the registry is never empty */
	ck_assert_int_ge(n, 2);
	ck_assert_ptr_null(oidc_cache_backend_get("totally_bogus_cache"));

	/* restore the shm backend the test fixture expects so the subsequent teardown
	 * (oidc_server_process_cleanup -> cache->destroy) operates on a known-good impl */
	ck_assert_ptr_null(oidc_cmd_cache_type_set(cmd, NULL, "shm"));
}
END_TEST

START_TEST(test_cmd_cache_shm_entry_size_max) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCacheShmEntrySizeMax);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* in-range, multiple of 8 (the minimum is 8 KiB + a small overhead) */
	ck_assert_ptr_null(oidc_cmd_cache_shm_entry_size_max_set(cmd, NULL, "16384"));
	ck_assert_int_eq(cfg->cache.shm_entry_size_max, 16384);
	ck_assert_int_eq(oidc_cfg_cache_shm_entry_size_max_get(cfg), 16384);

	/* in-range but not a multiple of 8 */
	ck_assert_ptr_nonnull(oidc_cmd_cache_shm_entry_size_max_set(cmd, NULL, "16383"));

	/* below the minimum / above the maximum / non-numeric */
	ck_assert_ptr_nonnull(oidc_cmd_cache_shm_entry_size_max_set(cmd, NULL, "16"));
	ck_assert_ptr_nonnull(oidc_cmd_cache_shm_entry_size_max_set(cmd, NULL, "99999999"));
	ck_assert_ptr_nonnull(oidc_cmd_cache_shm_entry_size_max_set(cmd, NULL, "bogus"));
}
END_TEST

START_TEST(test_cmd_cache_dir) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCacheDir);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* the system temp dir exists and is a directory => accepted */
	const char *tmp = NULL;
	ck_assert_int_eq(apr_temp_dir_get(&tmp, oidc_test_pool_get()), APR_SUCCESS);
	ck_assert_ptr_null(oidc_cmd_cache_file_dir_set(cmd, NULL, tmp));
	ck_assert_str_eq(cfg->cache.file_dir, tmp);

	/* a path that does not exist is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_cache_file_dir_set(cmd, NULL, "/nonexistent/path/that/should/not/be/there"));
}
END_TEST

START_TEST(test_cmd_session_type) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCSessionType);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_session_type_set(cmd, NULL, "client-cookie"));
	ck_assert_int_eq(oidc_cfg_session_type_get(cfg), OIDC_SESSION_TYPE_CLIENT_COOKIE);

	ck_assert_ptr_null(oidc_cmd_session_type_set(cmd, NULL, "server-cache"));
	ck_assert_int_eq(oidc_cfg_session_type_get(cfg), OIDC_SESSION_TYPE_SERVER_CACHE);

	/* the "persistent" suffix toggles the persistent-session-cookie flag */
	ck_assert_ptr_null(oidc_cmd_session_type_set(cmd, NULL, "server-cache:persistent"));
	ck_assert_int_eq(oidc_cfg_session_type_get(cfg), OIDC_SESSION_TYPE_SERVER_CACHE);

	/* unknown variant rejected */
	ck_assert_ptr_nonnull(oidc_cmd_session_type_set(cmd, NULL, "soup"));
}
END_TEST

/*
 * Tests for cfg/cache.c uncovered functions.
 */

START_TEST(test_cmd_cache_encrypt) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCacheEncrypt);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_cache_encrypt_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_cfg_cache_encrypt_get(cfg), 1);
	ck_assert_ptr_null(oidc_cmd_cache_encrypt_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_cfg_cache_encrypt_get(cfg), 0);
	ck_assert_ptr_nonnull(oidc_cmd_cache_encrypt_set(cmd, NULL, "maybe"));
}
END_TEST

START_TEST(test_cmd_cache_shm_size_max) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCacheShmMax);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_cache_shm_size_max_set(cmd, NULL, "1024"));
	ck_assert_int_eq(oidc_cfg_cache_shm_size_max_get(cfg), 1024);

	/* below the minimum (128) or above the max */
	ck_assert_ptr_nonnull(oidc_cmd_cache_shm_size_max_set(cmd, NULL, "5"));
}
END_TEST

START_TEST(test_cmd_cache_file_clean_interval) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCacheFileCleanInterval);

	ck_assert_ptr_null(oidc_cmd_cache_file_clean_interval_set(cmd, NULL, "120"));

	/* above the max (7 days in seconds) */
	ck_assert_ptr_nonnull(oidc_cmd_cache_file_clean_interval_set(cmd, NULL, "99999999"));
}
END_TEST

#ifdef USE_MEMCACHE

START_TEST(test_cmd_cache_memcache_settings) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMemCacheServers);

	ck_assert_ptr_null(oidc_cmd_cache_memcache_servers_set(cmd, NULL, "127.0.0.1:11211"));
	ck_assert_str_eq(oidc_cfg_cache_memcache_servers_get(cfg), "127.0.0.1:11211");

	cmd = oidc_test_cmd_get(OIDCMemCacheConnectionsMin);
	ck_assert_ptr_null(oidc_cmd_cache_memcache_min_set(cmd, NULL, "1"));
	ck_assert_int_eq(oidc_cfg_cache_memcache_min_get(cfg), 1);
	ck_assert_ptr_nonnull(oidc_cmd_cache_memcache_min_set(cmd, NULL, "99999"));

	cmd = oidc_test_cmd_get(OIDCMemCacheConnectionsSMax);
	ck_assert_ptr_null(oidc_cmd_cache_memcache_smax_set(cmd, NULL, "10"));
	ck_assert_int_eq(oidc_cfg_cache_memcache_smax_get(cfg), 10);

	cmd = oidc_test_cmd_get(OIDCMemCacheConnectionsHMax);
	ck_assert_ptr_null(oidc_cmd_cache_memcache_hmax_set(cmd, NULL, "20"));
	ck_assert_int_eq(oidc_cfg_cache_memcache_hmax_get(cfg), 20);
}
END_TEST

#endif

#ifdef USE_LIBHIREDIS

START_TEST(test_cmd_cache_redis_settings) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRedisCacheServer);

	ck_assert_ptr_null(oidc_cmd_cache_redis_server_set(cmd, NULL, "127.0.0.1:6379"));
	ck_assert_str_eq(oidc_cfg_cache_redis_server_get(cfg), "127.0.0.1:6379");

	cmd = oidc_test_cmd_get(OIDCRedisCacheUsername);
	ck_assert_ptr_null(oidc_cmd_cache_redis_username_set(cmd, NULL, "redisuser"));
	ck_assert_str_eq(oidc_cfg_cache_redis_username_get(cfg), "redisuser");

	cmd = oidc_test_cmd_get(OIDCRedisCachePassword);
	ck_assert_ptr_null(oidc_cmd_cache_redis_password_set(cmd, NULL, "redispwd"));
	ck_assert_str_eq(oidc_cfg_cache_redis_password_get(cfg), "redispwd");

	cmd = oidc_test_cmd_get(OIDCRedisCacheDatabase);
	ck_assert_ptr_null(oidc_cmd_cache_redis_database_set(cmd, NULL, "2"));
	ck_assert_int_eq(oidc_cfg_cache_redis_database_get(cfg), 2);
	ck_assert_ptr_nonnull(oidc_cmd_cache_redis_database_set(cmd, NULL, "9999"));

	cmd = oidc_test_cmd_get(OIDCRedisCacheConnectTimeout);
	ck_assert_ptr_null(oidc_cmd_cache_redis_connect_timeout_set(cmd, NULL, "10", "60"));
	ck_assert_int_eq(oidc_cfg_cache_redis_connect_timeout_get(cfg), 10);
	ck_assert_int_eq(oidc_cfg_cache_redis_keepalive_get(cfg), 60);

	cmd = oidc_test_cmd_get(OIDCRedisCacheTimeout);
	ck_assert_ptr_null(oidc_cmd_cache_redis_timeout_set(cmd, NULL, "5"));
	ck_assert_int_eq(oidc_cfg_cache_redis_timeout_get(cfg), 5);
}
END_TEST

#endif

START_TEST(test_cfg_cache_merge_server_config) {
	apr_pool_t *pool = oidc_test_pool_get();
	server_rec *s = oidc_test_request_get()->server;

	oidc_cfg_t *base = oidc_cfg_server_create(pool, s);
	oidc_cfg_t *add = oidc_cfg_server_create(pool, s);

	base->cache.shm_size_max = 999;
	add->cache.shm_size_max = 5000;
	add->cache.encrypt = 1;
	base->cache.encrypt = OIDC_CONFIG_POS_INT_UNSET;

	oidc_cfg_t *merged = (oidc_cfg_t *)oidc_cfg_server_merge(pool, base, add);
	ck_assert_ptr_nonnull(merged);
	ck_assert_int_eq(merged->cache.shm_size_max, 5000);
	ck_assert_int_eq(merged->cache.encrypt, 1);

	/* a vhost that leaves the size unset inherits the base value through the merge */
	base = oidc_cfg_server_create(pool, s);
	add = oidc_cfg_server_create(pool, s);
	base->cache.shm_size_max = 999;
	merged = (oidc_cfg_t *)oidc_cfg_server_merge(pool, base, add);
	ck_assert_int_eq(oidc_cfg_cache_shm_size_max_get(merged), 999);

	/* a vhost that explicitly configures the default value (10000) must win over a differing
	 * base value; this used to be dropped when the default doubled as the "unset" sentinel */
	base = oidc_cfg_server_create(pool, s);
	add = oidc_cfg_server_create(pool, s);
	base->cache.shm_size_max = 999;
	add->cache.shm_size_max = 10000;
	merged = (oidc_cfg_t *)oidc_cfg_server_merge(pool, base, add);
	ck_assert_int_eq(oidc_cfg_cache_shm_size_max_get(merged), 10000);
}
END_TEST

void oidc_test_cfg_cache(Suite *s) {
	TCase *cache = oidc_test_tcase(s, "cache", 0);
	tcase_add_test(cache, test_cmd_cache_type);
	tcase_add_test(cache, test_cfg_vocabulary_missing);
	tcase_add_test(cache, test_cmd_cache_shm_entry_size_max);
	tcase_add_test(cache, test_cmd_cache_dir);
	tcase_add_test(cache, test_cmd_session_type);
	tcase_add_test(cache, test_cmd_cache_encrypt);
	tcase_add_test(cache, test_cmd_cache_shm_size_max);
	tcase_add_test(cache, test_cmd_cache_file_clean_interval);
#ifdef USE_MEMCACHE
	tcase_add_test(cache, test_cmd_cache_memcache_settings);
#endif
#ifdef USE_LIBHIREDIS
	tcase_add_test(cache, test_cmd_cache_redis_settings);
#endif
	tcase_add_test(cache, test_cfg_cache_merge_server_config);
}
