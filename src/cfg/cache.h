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
 */

#ifndef _MOD_AUTH_OPENIDC_CFG_CACHE_H_
#define _MOD_AUTH_OPENIDC_CFG_CACHE_H_

#include "cfg/cfg.h"

void oidc_cfg_cache_create_server_config(oidc_cfg_t *c);
void oidc_cfg_cache_merge_server_config(oidc_cfg_t *c, const oidc_cfg_t *base, const oidc_cfg_t *add);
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

// NB: the OIDC* directive name strings live in cfg/directives.h; the custom
//     set-routine declarations are needed here because cfg/cmds.c references
//     them when building the oidc_cfg_cmds[] command table

OIDC_CFG_MEMBER_FUNCS_DECL(cache_type, int)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_encrypt, int)

/*
 * shm
 */
OIDC_CFG_MEMBER_FUNCS_DECL(cache_shm_size_max, int)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_shm_entry_size_max, int)

/*
 * file
 */

OIDC_CFG_MEMBER_FUNCS_DECL(cache_file_clean_interval, int)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_file_dir, const char *)

/*
 * memcache
 */

#ifdef USE_MEMCACHE

OIDC_CFG_MEMBER_FUNCS_DECL(cache_memcache_servers, const char *)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_memcache_min, int)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_memcache_smax, int)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_memcache_hmax, int)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_memcache_ttl, apr_interval_time_t)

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

OIDC_CFG_MEMBER_FUNCS_DECL(cache_redis_server, const char *)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_redis_username, const char *)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_redis_password, const char *)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_redis_database, int)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_redis_timeout, int)
OIDC_CFG_MEMBER_FUNCS_DECL(cache_redis_connect_timeout, int, const char *)
OIDC_CFG_MEMBER_FUNC_GET_DECL(cache_redis_keepalive, int)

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
