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

#ifdef USE_MEMCACHE
/* Mock add_server to test memcache pool sizing without its eager network connection. */

typedef struct memcache_mock_state_t {
	int add_calls;	       /* number of times the per-server op was invoked */
	apr_uint32_t last_min; /* pool sizes seen by the most recent invocation */
	apr_uint32_t last_smax;
	apr_uint32_t last_hmax;
	apr_interval_time_t last_ttl;
	int fail; /* if non-zero, the add_server op returns HTTP_INTERNAL_SERVER_ERROR */

	/* data-path mock */
	int get_calls;
	int set_calls;
	int delete_calls;
	int status_calls;
	apr_status_t getp_rv;	/* return code for the getp op */
	const char *getp_value; /* value handed back on a getp hit (may be NULL) */
	int getp_len;		/* override the returned length; < 0 means strlen(getp_value) */
	apr_byte_t status_rv;	/* return code for the status op */
	apr_status_t set_rv;	/* return code for the set op */
	apr_status_t delete_rv; /* return code for the delete op */
	const char *last_key;	/* key seen by the most recent data-path op */
	const char *last_value; /* value seen by the most recent set op */
} memcache_mock_state_t;

static memcache_mock_state_t memcache_mock;

static void memcache_mock_reset(void) {
	memset(&memcache_mock, 0, sizeof(memcache_mock));
	memcache_mock.getp_len = -1;
}

/* mock per-server op: records the pool sizes, never connects */
static int memcache_mock_add_server(server_rec *s, apr_pool_t *p, struct oidc_cache_cfg_memcache_t *context,
				    char *split, apr_uint32_t min, apr_uint32_t smax, apr_uint32_t hmax,
				    apr_interval_time_t ttl) {
	(void)s;
	(void)p;
	(void)context;
	(void)split;
	memcache_mock.add_calls++;
	memcache_mock.last_min = min;
	memcache_mock.last_smax = smax;
	memcache_mock.last_hmax = hmax;
	memcache_mock.last_ttl = ttl;
	return memcache_mock.fail ? HTTP_INTERNAL_SERVER_ERROR : OK;
}

/* mock data-path ops: fabricate results without a live memcached */
static apr_status_t memcache_mock_getp(struct oidc_cache_cfg_memcache_t *context, apr_pool_t *p, const char *key,
				       char **baton, apr_size_t *len) {
	(void)context;
	memcache_mock.get_calls++;
	memcache_mock.last_key = key;
	if (memcache_mock.getp_rv == APR_SUCCESS) {
		*baton = memcache_mock.getp_value ? apr_pstrdup(p, memcache_mock.getp_value) : NULL;
		*len = (memcache_mock.getp_len >= 0)
			   ? (apr_size_t)memcache_mock.getp_len
			   : (memcache_mock.getp_value ? strlen(memcache_mock.getp_value) : 0);
	}
	return memcache_mock.getp_rv;
}

static apr_status_t memcache_mock_set(struct oidc_cache_cfg_memcache_t *context, const char *key, char *baton,
				      apr_size_t len, apr_uint32_t timeout) {
	(void)context;
	(void)len;
	(void)timeout;
	memcache_mock.set_calls++;
	memcache_mock.last_key = key;
	memcache_mock.last_value = baton;
	return memcache_mock.set_rv;
}

static apr_status_t memcache_mock_delete(struct oidc_cache_cfg_memcache_t *context, const char *key) {
	(void)context;
	memcache_mock.delete_calls++;
	memcache_mock.last_key = key;
	return memcache_mock.delete_rv;
}

static apr_byte_t memcache_mock_status(const struct oidc_cache_cfg_memcache_t *context) {
	(void)context;
	memcache_mock.status_calls++;
	return memcache_mock.status_rv;
}

static oidc_cache_t *memcache_prev_impl;
static void *memcache_prev_cfg;
static char *memcache_prev_servers;
static int memcache_prev_min;
static int memcache_prev_smax;
static int memcache_prev_hmax;

static void memcache_save(oidc_cfg_t *cfg) {
	memcache_prev_impl = (oidc_cache_t *)cfg->cache.impl;
	memcache_prev_cfg = cfg->cache.cfg;
	memcache_prev_servers = cfg->cache.memcache_servers;
	memcache_prev_min = cfg->cache.memcache_min;
	memcache_prev_smax = cfg->cache.memcache_smax;
	memcache_prev_hmax = cfg->cache.memcache_hmax;
	/* force post_config to run rather than short-circuit on an existing context */
	cfg->cache.cfg = NULL;
	memcache_mock_reset();
}

static void memcache_restore(oidc_cfg_t *cfg) {
	cfg->cache.impl = memcache_prev_impl;
	cfg->cache.cfg = memcache_prev_cfg;
	cfg->cache.memcache_servers = memcache_prev_servers;
	cfg->cache.memcache_min = memcache_prev_min;
	cfg->cache.memcache_smax = memcache_prev_smax;
	cfg->cache.memcache_hmax = memcache_prev_hmax;
}

/*
 * run the offline post_config path: validate + size the pool (no connection), then run the
 * add-server loop with the mock op swapped in so no real server is created
 */
static oidc_cache_cfg_memcache_t *memcache_mock_run(request_rec *r, oidc_cfg_t *cfg) {
	ck_assert_int_eq(oidc_cache_memcache_post_config(r->server->process->pconf, r->server, cfg), OK);
	oidc_cache_cfg_memcache_t *context = (oidc_cache_cfg_memcache_t *)cfg->cache.cfg;
	ck_assert_ptr_nonnull(context);
	context->add_server = memcache_mock_add_server;
	ck_assert_int_eq(
	    oidc_cache_memcache_add_servers(r->server->process->pconf, r->server, cfg, context, context->min), OK);
	return context;
}

/*
 * build a context (no connection) and swap in the data-path mock ops so get/set can be exercised
 * offline against fabricated apr_memcache results
 */
static oidc_cache_cfg_memcache_t *memcache_mock_install(request_rec *r, oidc_cfg_t *cfg) {
	cfg->cache.memcache_servers = "127.0.0.1:11211";
	ck_assert_int_eq(oidc_cache_memcache_post_config(r->server->process->pconf, r->server, cfg), OK);
	oidc_cache_cfg_memcache_t *context = (oidc_cache_cfg_memcache_t *)cfg->cache.cfg;
	ck_assert_ptr_nonnull(context);
	context->getp = memcache_mock_getp;
	context->set = memcache_mock_set;
	context->del = memcache_mock_delete;
	context->status = memcache_mock_status;
	return context;
}

START_TEST(test_cache_memcache_post_config_no_servers) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);

	/* no OIDCMemCacheServers configured => post_config must fail */
	cfg->cache.memcache_servers = NULL;
	ck_assert_int_eq(oidc_cache_memcache_post_config(r->server->process->pconf, r->server, cfg),
			 HTTP_INTERNAL_SERVER_ERROR);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_post_config_single_server) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);

	cfg->cache.memcache_servers = "127.0.0.1:11211";
	memcache_mock_run(r, cfg);
	ck_assert_int_eq(memcache_mock.add_calls, 1);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_post_config_multi_server) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);

	/* two servers exercise the server-counting and add-server loops */
	cfg->cache.memcache_servers = "127.0.0.1:11211 127.0.0.1:11212";
	memcache_mock_run(r, cfg);
	ck_assert_int_eq(memcache_mock.add_calls, 2);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_post_config_pool_clamp) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);

	/* smax > hmax and min > smax exercise both connection-pool clamp branches */
	cfg->cache.memcache_servers = "127.0.0.1:11211";
	cfg->cache.memcache_hmax = 5;
	cfg->cache.memcache_smax = 10;
	cfg->cache.memcache_min = 8;
	oidc_cache_cfg_memcache_t *context = memcache_mock_run(r, cfg);

	/* both branches clamp down to hmax, so min == smax == hmax == 5 */
	ck_assert_int_eq(context->hmax, 5);
	ck_assert_int_eq(context->smax, 5);
	ck_assert_int_eq(context->min, 5);
	ck_assert_int_eq(memcache_mock.add_calls, 1);
	ck_assert_int_eq(memcache_mock.last_hmax, 5);
	ck_assert_int_eq(memcache_mock.last_smax, 5);
	ck_assert_int_eq(memcache_mock.last_min, 5);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_get_hit) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);
	memcache_mock_install(r, cfg);

	memcache_mock.getp_rv = APR_SUCCESS;
	memcache_mock.getp_value = "v1";
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_memcache_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "v1");
	ck_assert_int_eq(memcache_mock.get_calls, 1);
	/* the section/key are combined and hashed into the lookup key */
	char *expected_key = NULL;
	ck_assert_int_eq(
	    oidc_jose_hash_string_and_base64url_encode(r, "sha256", OIDC_CACHE_SECTION_SESSION ":k1", &expected_key),
	    TRUE);
	ck_assert_str_eq(memcache_mock.last_key, expected_key);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_get_miss_alive) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);
	memcache_mock_install(r, cfg);

	/* a genuine miss: not found, but at least one server is alive => OK with NULL value */
	memcache_mock.getp_rv = APR_NOTFOUND;
	memcache_mock.status_rv = TRUE;
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_memcache_get(r, OIDC_CACHE_SECTION_SESSION, "k", &value), TRUE);
	ck_assert_ptr_null(value);
	ck_assert_int_eq(memcache_mock.status_calls, 1);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_get_miss_all_dead) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);
	memcache_mock_install(r, cfg);

	/* not found and all servers dead => treated as an error (FALSE) */
	memcache_mock.getp_rv = APR_NOTFOUND;
	memcache_mock.status_rv = FALSE;
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_memcache_get(r, OIDC_CACHE_SECTION_SESSION, "k", &value), FALSE);
	ck_assert_int_eq(memcache_mock.status_calls, 1);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_get_error) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);
	memcache_mock_install(r, cfg);

	/* a hard error from the server => FALSE */
	memcache_mock.getp_rv = APR_EGENERAL;
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_memcache_get(r, OIDC_CACHE_SECTION_SESSION, "k", &value), FALSE);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_get_len_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);
	memcache_mock_install(r, cfg);

	/* a returned length that disagrees with the string length => FALSE */
	memcache_mock.getp_rv = APR_SUCCESS;
	memcache_mock.getp_value = "hello";
	memcache_mock.getp_len = 3;
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_memcache_get(r, OIDC_CACHE_SECTION_SESSION, "k", &value), FALSE);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_set_value) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);
	memcache_mock_install(r, cfg);

	memcache_mock.set_rv = APR_SUCCESS;
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, "k", "v", apr_time_now()), TRUE);
	ck_assert_int_eq(memcache_mock.set_calls, 1);
	ck_assert_str_eq(memcache_mock.last_value, "v");
	/* the section/key are combined and hashed into the lookup key */
	char *expected_key = NULL;
	ck_assert_int_eq(
	    oidc_jose_hash_string_and_base64url_encode(r, "sha256", OIDC_CACHE_SECTION_SESSION ":k", &expected_key),
	    TRUE);
	ck_assert_str_eq(memcache_mock.last_key, expected_key);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_set_error) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);
	memcache_mock_install(r, cfg);

	memcache_mock.set_rv = APR_EGENERAL;
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, "k", "v", apr_time_now()), FALSE);

	memcache_restore(cfg);
}
END_TEST

START_TEST(test_cache_memcache_set_delete) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);
	memcache_mock_install(r, cfg);

	/* a NULL value clears the entry; APR_NOTFOUND on delete from a server that is alive is success */
	memcache_mock.delete_rv = APR_NOTFOUND;
	memcache_mock.status_rv = TRUE;
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, "k", NULL, 0), TRUE);
	ck_assert_int_eq(memcache_mock.delete_calls, 1);
	ck_assert_int_eq(memcache_mock.status_calls, 1);

	/* the same answer with every server marked dead: nothing was removed, and the caller has to know, since
	 * the entry (a session that is logged out, say) is there again when its server is back */
	memcache_mock.status_rv = FALSE;
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, "k", NULL, 0), FALSE);
	ck_assert_int_eq(memcache_mock.delete_calls, 2);

	/* a successful delete is also success */
	memcache_mock.delete_rv = APR_SUCCESS;
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, "k", NULL, 0), TRUE);

	/* a hard error on delete => FALSE */
	memcache_mock.delete_rv = APR_EGENERAL;
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, "k", NULL, 0), FALSE);

	memcache_restore(cfg);
}
END_TEST

/*
 * OIDCMemCacheConnectionsMin: a child process registers the servers again, with the configured minimum; when it
 * cannot, it keeps the servers as they were registered when the configuration was read
 */
START_TEST(test_cache_memcache_child_init) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg);

	cfg->cache.memcache_servers = "127.0.0.1:11211 127.0.0.1:11212";
	cfg->cache.memcache_hmax = 4;
	cfg->cache.memcache_smax = 4;
	cfg->cache.memcache_min = 0;
	ck_assert_int_eq(oidc_cache_memcache_post_config(r->server->process->pconf, r->server, cfg), OK);
	oidc_cache_cfg_memcache_t *context = (oidc_cache_cfg_memcache_t *)cfg->cache.cfg;
	context->add_server = memcache_mock_add_server;
	const apr_memcache_t *parent = context->cache_memcache;

	/* no minimum: nothing to open, the servers stay as they are */
	ck_assert_int_eq(oidc_cache_memcache.child_init(r->server->process->pconf, r->server), APR_SUCCESS);
	ck_assert_int_eq(memcache_mock.add_calls, 0);
	ck_assert_ptr_eq(context->cache_memcache, parent);

	/* a minimum: both servers again, with it, in a memcache object of this process */
	context->min = 3;
	ck_assert_int_eq(oidc_cache_memcache.child_init(r->server->process->pconf, r->server), APR_SUCCESS);
	ck_assert_int_eq(memcache_mock.add_calls, 2);
	ck_assert_int_eq(memcache_mock.last_min, 3);
	ck_assert_int_eq(memcache_mock.last_smax, 4);
	ck_assert_ptr_ne(context->cache_memcache, parent);

	/* a server that cannot be registered: back to what the parent set up */
	parent = context->cache_memcache;
	memcache_mock.fail = 1;
	ck_assert_int_ne(oidc_cache_memcache.child_init(r->server->process->pconf, r->server), APR_SUCCESS);
	ck_assert_ptr_eq(context->cache_memcache, parent);

	/* no memcache context at all */
	cfg->cache.cfg = NULL;
	ck_assert_int_eq(oidc_cache_memcache.child_init(r->server->process->pconf, r->server), APR_SUCCESS);

	memcache_restore(cfg);
}
END_TEST

/* accept one connection on the listener, waiting no longer than the timeout */
static apr_status_t memcache_listener_accept(apr_socket_t *listener, apr_interval_time_t timeout, apr_pool_t *pool) {
	apr_socket_t *accepted = NULL;
	ck_assert_int_eq(apr_socket_timeout_set(listener, timeout), APR_SUCCESS);
	return apr_socket_accept(&accepted, listener, pool);
}

/*
 * OIDCMemCacheConnectionsMin with the real operations and a listener on the loopback interface in the place of a
 * server: no connection is made when the configuration is read, which is in the parent process, whose sockets
 * every child would share; the child makes them
 */
START_TEST(test_cache_memcache_min_connections_in_child) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_pool_t *pconf = r->server->process->pconf;
	apr_socket_t *listener = NULL;
	apr_sockaddr_t *sa = NULL;
	memcache_save(cfg);

	ck_assert_int_eq(apr_sockaddr_info_get(&sa, "127.0.0.1", APR_INET, 0, 0, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_create(&listener, APR_INET, SOCK_STREAM, APR_PROTO_TCP, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_bind(listener, sa), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_listen(listener, 8), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_addr_get(&sa, APR_LOCAL, listener), APR_SUCCESS);

	cfg->cache.memcache_servers = apr_psprintf(r->pool, "127.0.0.1:%d", (int)sa->port);
	cfg->cache.memcache_hmax = 4;
	cfg->cache.memcache_smax = 4;
	cfg->cache.memcache_min = 2;
	cfg->cache.impl = &oidc_cache_memcache;

	/* the configuration is read: the server is registered, nothing connects */
	ck_assert_int_eq(oidc_cache_memcache.post_config(pconf, r->server), OK);
	ck_assert_int_ne(memcache_listener_accept(listener, 0, r->pool), APR_SUCCESS);

	/* a child starts: the two connections that are kept open */
	ck_assert_int_eq(oidc_cache_memcache.child_init(pconf, r->server), APR_SUCCESS);
	ck_assert_int_eq(memcache_listener_accept(listener, apr_time_from_sec(5), r->pool), APR_SUCCESS);
	ck_assert_int_eq(memcache_listener_accept(listener, apr_time_from_sec(5), r->pool), APR_SUCCESS);
	ck_assert_int_ne(memcache_listener_accept(listener, 0, r->pool), APR_SUCCESS);

	apr_socket_close(listener);
	memcache_restore(cfg);
}
END_TEST

/* Exercise real memcache operations when OIDC_TEST_MEMCACHE_SERVER is configured. */
START_TEST(test_cache_memcache_live_roundtrip) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	memcache_save(cfg); /* saves impl/cfg/servers/pool sizes and nulls cfg->cache.cfg */

	cfg->cache.memcache_servers = apr_pstrdup(r->pool, getenv("OIDC_TEST_MEMCACHE_SERVER"));
	cfg->cache.impl = &oidc_cache_memcache;
	ck_assert_int_eq(oidc_cache_memcache.post_config(r->server->process->pconf, r->server), OK);

	/* a key unique to this run so repeated CI runs against a persistent server don't collide */
	char *key = apr_psprintf(r->pool, "live-%" APR_TIME_T_FMT, apr_time_now());
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	char *value = NULL;

	/* set then get returns the stored value */
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, key, "live-v1", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_memcache_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "live-v1");

	/* overwrite replaces the value */
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, key, "live-v2", expiry), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_memcache_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_str_eq(value, "live-v2");

	/* a NULL value deletes the entry; the next get is a miss (server still alive => TRUE/NULL) */
	ck_assert_int_eq(oidc_cache_memcache_set(r, OIDC_CACHE_SECTION_SESSION, key, NULL, 0), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_memcache_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_ptr_null(value);

	memcache_restore(cfg);
}
END_TEST

/* reset the memcache mock per test; see redis_test_setup for the rationale */
static void memcache_test_setup(void) {
	oidc_test_setup();
	memcache_mock_reset();
}

void oidc_test_cache_memcache(Suite *s) {
	TCase *memcache = tcase_create("memcache");
	tcase_add_checked_fixture(memcache, memcache_test_setup, oidc_test_teardown);
	tcase_add_test(memcache, test_cache_memcache_post_config_no_servers);
	tcase_add_test(memcache, test_cache_memcache_post_config_single_server);
	tcase_add_test(memcache, test_cache_memcache_post_config_multi_server);
	tcase_add_test(memcache, test_cache_memcache_post_config_pool_clamp);
	tcase_add_test(memcache, test_cache_memcache_child_init);
	tcase_add_test(memcache, test_cache_memcache_min_connections_in_child);
	tcase_add_test(memcache, test_cache_memcache_get_hit);
	tcase_add_test(memcache, test_cache_memcache_get_miss_alive);
	tcase_add_test(memcache, test_cache_memcache_get_miss_all_dead);
	tcase_add_test(memcache, test_cache_memcache_get_error);
	tcase_add_test(memcache, test_cache_memcache_get_len_mismatch);
	tcase_add_test(memcache, test_cache_memcache_set_value);
	tcase_add_test(memcache, test_cache_memcache_set_error);
	tcase_add_test(memcache, test_cache_memcache_set_delete);
	suite_add_tcase(s, memcache);

	/* live round-trip against a real memcached, only when a server is configured */
	if (getenv("OIDC_TEST_MEMCACHE_SERVER") != NULL) {
		TCase *memcache_live = tcase_create("memcache-live");
		tcase_add_checked_fixture(memcache_live, memcache_test_setup, oidc_test_teardown);
		tcase_add_test(memcache_live, test_cache_memcache_live_roundtrip);
		suite_add_tcase(s, memcache_live);
	}
}
#endif /* USE_MEMCACHE */
