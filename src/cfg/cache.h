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
 */

#ifndef _MOD_AUTH_OPENIDC_CFG_CACHE_H_
#define _MOD_AUTH_OPENIDC_CFG_CACHE_H_

#include "cfg/cfg.h"

void oidc_cfg_cache_create_server_config(oidc_cfg_t *cfg);
void oidc_cfg_cache_merge_server_config(oidc_cfg_t *cfg, const oidc_cfg_t *base, const oidc_cfg_t *add);
oidc_cache_t *oidc_cfg_cache_impl_get(const oidc_cfg_t *cfg);
void oidc_cfg_cache_impl_set(oidc_cfg_t *cfg, oidc_cache_t *impl);

/*
 * the interface of a cache backend: the configuration holds the one that OIDCCacheType selects, destroys it with
 * the server configuration and takes the default of OIDCCacheEncrypt from it; cache/ implements it
 */
typedef int (*oidc_cache_post_config_function)(apr_pool_t *pool, server_rec *s);
typedef int (*oidc_cache_child_init_function)(apr_pool_t *p, server_rec *s);
typedef apr_byte_t (*oidc_cache_get_function)(request_rec *r, const char *section, const char *key, char **value);
typedef apr_byte_t (*oidc_cache_set_function)(request_rec *r, const char *section, const char *key, const char *value,
					      apr_time_t expiry);
typedef int (*oidc_cache_destroy_function)(apr_pool_t *pool, server_rec *s);

struct oidc_cache_t {
	const char *name;
	int encrypt_by_default;
	oidc_cache_post_config_function post_config;
	oidc_cache_child_init_function child_init;
	oidc_cache_get_function get;
	oidc_cache_set_function set;
	oidc_cache_destroy_function destroy;
};

/*
 * The directives of the cache: for each the handler that cfg/cmds.c puts in the command table
 * (oidc_cmd_cache_<member>_set) and the getter of its value (oidc_cfg_cache_<member>_get). The
 * bodies of most are generated in cache.c by a line that starts with OIDC_CFG_MEMBER_FUNC and
 * names the member without "cache_"; where there is a default, it is the last argument of that
 * line.
 */

/* OIDCCacheType: the backend, which oidc_cfg_cache_impl_get above returns */
const char *oidc_cmd_cache_type_set(cmd_parms *cmd, void *ptr, const char *arg);

/* OIDCCacheEncrypt */
const char *oidc_cmd_cache_encrypt_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_encrypt_get(const oidc_cfg_t *cfg);

/*
 * shm
 */

/* OIDCCacheShmMax */
const char *oidc_cmd_cache_shm_size_max_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_shm_size_max_get(const oidc_cfg_t *cfg);

/* OIDCCacheShmEntrySizeMax */
const char *oidc_cmd_cache_shm_entry_size_max_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_shm_entry_size_max_get(const oidc_cfg_t *cfg);

/*
 * file
 */

/* OIDCCacheFileCleanInterval */
const char *oidc_cmd_cache_file_clean_interval_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_file_clean_interval_get(const oidc_cfg_t *cfg);

/* OIDCCacheDir: no getter, the file backend reads the member itself */
const char *oidc_cmd_cache_file_dir_set(cmd_parms *cmd, void *ptr, const char *arg);

/*
 * memcache
 */

#ifdef USE_MEMCACHE

/* OIDCMemCacheServers */
const char *oidc_cmd_cache_memcache_servers_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_cache_memcache_servers_get(const oidc_cfg_t *cfg);

/* OIDCMemCacheConnectionsMin */
const char *oidc_cmd_cache_memcache_min_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_memcache_min_get(const oidc_cfg_t *cfg);

/* OIDCMemCacheConnectionsSMax */
const char *oidc_cmd_cache_memcache_smax_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_memcache_smax_get(const oidc_cfg_t *cfg);

/* OIDCMemCacheConnectionsHMax */
const char *oidc_cmd_cache_memcache_hmax_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_memcache_hmax_get(const oidc_cfg_t *cfg);

/* OIDCMemCacheConnectionsTTL */
const char *oidc_cmd_cache_memcache_ttl_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_interval_time_t oidc_cfg_cache_memcache_ttl_get(const oidc_cfg_t *cfg);

/*
 * the OIDCMemCache* directives, expanded into the module command table by cfg/cmds.c; the list
 * lives next to the backend's declarations so adding or changing a directive stays here instead
 * of being interleaved into the shared table
 */
// clang-format off
#define OIDC_CACHE_CMDS_MEMCACHE(CMD)                                                                                  \
	CMD(AP_INIT_TAKE1, OIDCMemCacheServers, cache_memcache_servers,                                                \
	    "Memcache servers used for caching (space separated list of <hostname>[:<port>] tuples)"),                   \
	CMD(AP_INIT_TAKE1, OIDCMemCacheConnectionsMin, cache_memcache_min,                                             \
	    "Minimum number of connections to each Memcache server per process"),                                       \
	CMD(AP_INIT_TAKE1, OIDCMemCacheConnectionsSMax, cache_memcache_smax,                                           \
	    "Soft maximum number of connections to each Memcache server per process"),                                  \
	CMD(AP_INIT_TAKE1, OIDCMemCacheConnectionsHMax, cache_memcache_hmax,                                           \
	    "Hard maximum number of connections to each Memcache server per process"),                                  \
	CMD(AP_INIT_TAKE1, OIDCMemCacheConnectionsTTL, cache_memcache_ttl,                                             \
	    "Maximum time in seconds a connection to a Memcache server can be idle before being closed"),
// clang-format on

#endif // USE_MEMCACHE

/*
 * redis
 */

#ifdef USE_LIBHIREDIS

/* OIDCRedisCacheServer */
const char *oidc_cmd_cache_redis_server_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_cache_redis_server_get(const oidc_cfg_t *cfg);

/* OIDCRedisCacheUsername */
const char *oidc_cmd_cache_redis_username_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_cache_redis_username_get(const oidc_cfg_t *cfg);

/* OIDCRedisCachePassword */
const char *oidc_cmd_cache_redis_password_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_cache_redis_password_get(const oidc_cfg_t *cfg);

/* OIDCRedisCacheDatabase */
const char *oidc_cmd_cache_redis_database_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_redis_database_get(const oidc_cfg_t *cfg);

/* OIDCRedisCacheTimeout */
const char *oidc_cmd_cache_redis_timeout_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cache_redis_timeout_get(const oidc_cfg_t *cfg);

/* OIDCRedisCacheConnectTimeout: the timeout and, optionally, the TCP keepalive interval */
const char *oidc_cmd_cache_redis_connect_timeout_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
int oidc_cfg_cache_redis_connect_timeout_get(const oidc_cfg_t *cfg);
int oidc_cfg_cache_redis_keepalive_get(const oidc_cfg_t *cfg);

/* the OIDCRedisCache* directives; see the memcache list above */
// clang-format off
#define OIDC_CACHE_CMDS_REDIS(CMD)                                                                                     \
	CMD(AP_INIT_TAKE1, OIDCRedisCacheServer, cache_redis_server,                                                   \
	    "Redis server used for caching (<hostname>[:<port>])"),                                                     \
	CMD(AP_INIT_TAKE1, OIDCRedisCacheUsername, cache_redis_username,                                               \
	    "Username for authentication to the Redis server."),                                                        \
	CMD(AP_INIT_TAKE1, OIDCRedisCachePassword, cache_redis_password,                                               \
	    "Password for authentication to the Redis server."),                                                        \
	CMD(AP_INIT_TAKE1, OIDCRedisCacheDatabase, cache_redis_database,                                               \
	    "Database to select on the Redis server."),                                                                 \
	CMD(AP_INIT_TAKE12, OIDCRedisCacheConnectTimeout, cache_redis_connect_timeout,                                 \
	    "Timeout for connecting to the Redis server."),                                                             \
	CMD(AP_INIT_TAKE1, OIDCRedisCacheTimeout, cache_redis_timeout,                                                 \
	    "Timeout waiting for a response of the Redis server."),
// clang-format on

#endif // USE_LIBHIREDIS

#endif // _MOD_AUTH_OPENIDC_CFG_CACHE_H_
