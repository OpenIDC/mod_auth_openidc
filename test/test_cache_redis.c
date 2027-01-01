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
#include <apr_atomic.h>
#include <apr_poll.h>

#ifdef USE_LIBHIREDIS
/*
 * Offline Redis tests inject connection and command operations. Mock replies use heap allocation
 * because hiredis releases them with freeReplyObject().
 */

typedef struct redis_mock_state_t {
	int connect_calls;
	int command_calls;
	int disconnect_calls;
	int connect_fail_times; /* connect returns APR_EGENERAL this many times, then APR_SUCCESS */
	int error_first_n;	/* command returns an ERROR reply for the first n calls */
	int return_null;	/* command returns a NULL reply */
	int reply_type;		/* type of the success reply (REDIS_REPLY_*) */
	const char *reply_str;	/* string payload of the success reply (may be NULL) */
	int force_len;		/* if >= 0, override reply->len to simulate a length mismatch */
	char *last_format;	/* the format string passed to the most recent command */
} redis_mock_state_t;

static redis_mock_state_t redis_mock;

static void redis_mock_reset(void) {
	memset(&redis_mock, 0, sizeof(redis_mock));
	redis_mock.reply_type = REDIS_REPLY_STRING;
	redis_mock.force_len = -1;
}

static redisReply *redis_mock_make_reply(int type, const char *str, int force_len) {
	redisReply *reply = calloc(1, sizeof(redisReply));
	reply->type = type;
	if (str != NULL) {
		reply->str = strdup(str);
		reply->len = (force_len >= 0) ? (size_t)force_len : strlen(str);
	} else {
		reply->len = (force_len >= 0) ? (size_t)force_len : 0;
	}
	return reply;
}

static apr_status_t redis_mock_connect(request_rec *r, oidc_cache_cfg_redis_t *context) {
	(void)r;
	(void)context;
	redis_mock.connect_calls++;
	if (redis_mock.connect_fail_times > 0) {
		redis_mock.connect_fail_times--;
		return APR_EGENERAL;
	}
	return APR_SUCCESS;
}

static redisReply *redis_mock_command(request_rec *r, oidc_cache_cfg_redis_t *context, char **errstr,
				      const char *format, va_list ap) {
	(void)context;
	(void)ap;
	redis_mock.command_calls++;
	redis_mock.last_format = apr_pstrdup(r->pool, format);
	*errstr = apr_pstrdup(r->pool, "mock");
	if (redis_mock.error_first_n > 0) {
		redis_mock.error_first_n--;
		return redis_mock_make_reply(REDIS_REPLY_ERROR, "mock error", -1);
	}
	if (redis_mock.return_null)
		return NULL;
	return redis_mock_make_reply(redis_mock.reply_type, redis_mock.reply_str, redis_mock.force_len);
}

static apr_status_t redis_mock_disconnect(oidc_cache_cfg_redis_t *context) {
	redis_mock.disconnect_calls++;
	context->rctx = NULL;
	return APR_SUCCESS;
}

static oidc_cache_t *redis_mock_prev_impl;
static void *redis_mock_prev_cfg;

/* swap in the redis backend with a fresh, mutex-initialized context and mock operations */
static oidc_cache_cfg_redis_t *redis_mock_install(request_rec *r) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	redis_mock_prev_impl = (oidc_cache_t *)cfg->cache.impl;
	redis_mock_prev_cfg = cfg->cache.cfg;

	/* a non-NULL server makes oidc_cache_redis_post_config validation pass */
	cfg->cache.redis_server = "localhost:6379";
	cfg->cache.cfg = NULL;

	ck_assert_int_eq(oidc_cache_redis_post_config(r->server->process->pconf, r->server, cfg, "redis"), OK);

	oidc_cache_cfg_redis_t *context = (oidc_cache_cfg_redis_t *)cfg->cache.cfg;
	ck_assert_ptr_nonnull(context);
	/* the host:port parse and operation pointers are wired up by the static post_config_impl;
	 * here we supply them (and mocks) directly */
	context->host_str = "localhost";
	context->port = 6379;
	context->connect = redis_mock_connect;
	context->command = redis_mock_command;
	context->disconnect = redis_mock_disconnect;

	cfg->cache.impl = &oidc_cache_redis;

	/* keep the reconnect retry loop fast and deterministic */
	apr_table_set(r->subprocess_env, "OIDC_REDIS_MAX_TRIES", "2");
	apr_table_set(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL", "1");

	redis_mock_reset();

	return context;
}

static void redis_mock_restore(request_rec *r) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	/* exercise the destroy path: locks, mock disconnect, mutex destroy */
	if ((cfg->cache.impl != NULL) && (cfg->cache.impl->destroy != NULL))
		cfg->cache.impl->destroy(r->server->process->pconf, r->server);
	cfg->cache.impl = redis_mock_prev_impl;
	cfg->cache.cfg = redis_mock_prev_cfg;
	apr_table_unset(r->subprocess_env, "OIDC_REDIS_MAX_TRIES");
	apr_table_unset(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL");
}

/*
 * credentials that an OIDCRedisCacheServer value may carry per server must never reach the log:
 * everything up to the last '@' of each comma-separated tuple is replaced by a placeholder
 */
START_TEST(test_cache_redis_redact) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pool = r->pool;

	ck_assert_ptr_null(oidc_cache_redis_redact(pool, NULL));
	ck_assert_str_eq(oidc_cache_redis_redact(pool, ""), "");

	/* no credentials: passed through unchanged */
	ck_assert_str_eq(oidc_cache_redis_redact(pool, "redis1:6379"), "redis1:6379");
	ck_assert_str_eq(oidc_cache_redis_redact(pool, "redis1:6379,redis2:6380"), "redis1:6379,redis2:6380");

	/* credentials on one or on every tuple */
	ck_assert_str_eq(oidc_cache_redis_redact(pool, "u1:p1@redis1:6379"), "<credentials>@redis1:6379");
	ck_assert_str_eq(oidc_cache_redis_redact(pool, "u1:p1@redis1:6379,redis2:6380"),
			 "<credentials>@redis1:6379,redis2:6380");
	ck_assert_str_eq(oidc_cache_redis_redact(pool, "u1:p1@redis1:6379,u2:p2@redis2:6380"),
			 "<credentials>@redis1:6379,<credentials>@redis2:6380");

	/* a password may itself contain ':' and '@': the last '@' of the tuple delimits it */
	ck_assert_str_eq(oidc_cache_redis_redact(pool, "u:p@ss:w@rd@redis1:6379"), "<credentials>@redis1:6379");

	/* an unparseable value is redacted too: that is exactly when it gets logged */
	ck_assert_str_eq(oidc_cache_redis_redact(pool, "u1:p1@redis1"), "<credentials>@redis1");
}
END_TEST

START_TEST(test_cache_redis_post_config_no_server) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;

	/* no OIDCRedisCacheServer configured => post_config must fail */
	cfg->cache.redis_server = NULL;
	cfg->cache.cfg = NULL;
	ck_assert_int_eq(oidc_cache_redis_post_config(r->server->process->pconf, r->server, cfg, "redis"),
			 HTTP_INTERNAL_SERVER_ERROR);

	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

START_TEST(test_cache_redis_post_config_success) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;

	cfg->cache.redis_server = "localhost:6379";
	cfg->cache.cfg = NULL;
	ck_assert_int_eq(oidc_cache_redis_post_config(r->server->process->pconf, r->server, cfg, "redis"), OK);

	oidc_cache_cfg_redis_t *context = (oidc_cache_cfg_redis_t *)cfg->cache.cfg;
	ck_assert_ptr_nonnull(context);
	ck_assert_ptr_nonnull(context->mutex);
	/* defaults installed by the cfg-create step (no directives set) */
	ck_assert_int_eq(context->database, -1);
	ck_assert_int_eq(context->keepalive, -1);

	/* the public post_config does not wire up the operation pointers, so destroy the
	 * mutex directly rather than via the backend destroy (which would call disconnect) */
	oidc_cache_mutex_destroy(r->server, context->mutex);
	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

/*
 * a server that cannot start with this cache, for a setting that is missing or cannot be parsed, goes on to clean
 * up what it has made, and does not end in a segmentation fault there: the context was put in the configuration
 * before anything of it was set up, with no lock to take and no function to disconnect with, and the cleanup
 * went by the context being there
 */
START_TEST(test_cache_redis_start_fails_and_cleans_up) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pconf = r->server->process->pconf;
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;
	/* no server, a port that is out of range, no host name, and nothing at all */
	static const char *const servers[] = {NULL, "127.0.0.1:77777", ":6379", ""};

	cfg->cache.impl = &oidc_cache_redis;
	for (size_t i = 0; i < sizeof(servers) / sizeof(servers[0]); i++) {
		cfg->cache.cfg = NULL;
		cfg->cache.redis_server = (servers[i] != NULL) ? apr_pstrdup(r->pool, servers[i]) : NULL;
		ck_assert_int_eq(oidc_cache_redis.post_config(pconf, r->server), HTTP_INTERNAL_SERVER_ERROR);
		ck_assert_msg(cfg->cache.cfg == NULL, "a context is left in the configuration for server %s",
			      servers[i] ? servers[i] : "(none)");
		ck_assert_int_eq(oidc_cache_redis.destroy(pconf, r->server), APR_SUCCESS);
	}

	/* the context of a start that got as far as the lock, and no further, is taken down as well */
	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, "localhost:6379");
	ck_assert_int_eq(oidc_cache_redis_post_config(pconf, r->server, cfg, "redis"), OK);
	ck_assert_ptr_nonnull(cfg->cache.cfg);
	ck_assert_int_eq(oidc_cache_redis.destroy(pconf, r->server), APR_SUCCESS);
	ck_assert_ptr_null(cfg->cache.cfg);

	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

#if defined(OIDC_TEST_FAULTS) && APR_HAS_THREADS
/* the same when it is the lock that cannot be made */
START_TEST(test_cache_redis_fault_start_without_lock) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pconf = r->server->process->pconf;
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;

	cfg->cache.impl = &oidc_cache_redis;
	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, "localhost:6379");
	oidc_test_fault_arm("apr_thread_mutex_create", 0, 1);
	ck_assert_int_eq(oidc_cache_redis.post_config(pconf, r->server), HTTP_INTERNAL_SERVER_ERROR);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_thread_mutex_create"), 1);
	ck_assert_ptr_null(cfg->cache.cfg);
	ck_assert_int_eq(oidc_cache_redis.destroy(pconf, r->server), APR_SUCCESS);

	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST
#endif

START_TEST(test_cache_redis_get_hit) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.reply_type = REDIS_REPLY_STRING;
	redis_mock.reply_str = "v1";

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "v1");
	ck_assert_int_eq(redis_mock.command_calls, 1);
	ck_assert_int_eq(strncmp(redis_mock.last_format, "GET ", 4), 0);

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_get_miss) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.reply_type = REDIS_REPLY_NIL;

	char *value = NULL;
	/* a NIL reply is a normal cache miss: TRUE with *value left NULL */
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), TRUE);
	ck_assert_ptr_null(value);

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_get_len_mismatch) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.reply_type = REDIS_REPLY_STRING;
	redis_mock.reply_str = "abc";
	redis_mock.force_len = 2; /* len != strlen("abc") */

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), FALSE);
	ck_assert_ptr_null(value);

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_get_wrong_type) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.reply_type = REDIS_REPLY_INTEGER; /* not a string and not NIL */

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), FALSE);
	ck_assert_ptr_null(value);

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_get_connect_failure) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.connect_fail_times = 5; /* exceeds OIDC_REDIS_MAX_TRIES */

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), FALSE);
	/* connect attempted on every retry; command never reached */
	ck_assert_int_eq(redis_mock.connect_calls, 2);
	ck_assert_int_eq(redis_mock.command_calls, 0);

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_get_error_then_recover) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.error_first_n = 1; /* first command errors, forcing a reconnect+retry */
	redis_mock.reply_type = REDIS_REPLY_STRING;
	redis_mock.reply_str = "ok";

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), TRUE);
	ck_assert_str_eq(value, "ok");
	ck_assert_int_eq(redis_mock.command_calls, 2);
	ck_assert_int_ge(redis_mock.disconnect_calls, 1);

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_get_null_reply) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.return_null = 1; /* command keeps returning NULL */

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "k1", &value), FALSE);
	ck_assert_int_eq(redis_mock.command_calls, 2);

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_set_value) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.reply_type = REDIS_REPLY_STATUS;
	redis_mock.reply_str = "OK";

	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, "k1", "v1", expiry), TRUE);
	ck_assert_int_eq(strncmp(redis_mock.last_format, "SET ", 4), 0);
	ck_assert_ptr_nonnull(strstr(redis_mock.last_format, "EX"));

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_set_delete) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.reply_type = REDIS_REPLY_INTEGER; /* DEL returns the number of keys removed */

	/* a NULL value triggers a DEL */
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, "k1", NULL, 0), TRUE);
	ck_assert_int_eq(strncmp(redis_mock.last_format, "DEL ", 4), 0);

	redis_mock_restore(r);
}
END_TEST

/*
 * an entry whose time is up when it is stored: Redis refuses a SET with an expiry of 0 or less, which was taken
 * for a failure of the server (the command sent a second time, a warning and an error in the log); the entry is
 * removed instead, which is what it is to the next reader in every cache
 */
START_TEST(test_cache_redis_set_expired) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.reply_type = REDIS_REPLY_INTEGER;
	static const int seconds[] = {0, -1, -3600};

	for (size_t i = 0; i < sizeof(seconds) / sizeof(seconds[0]); i++) {
		redis_mock.last_format = NULL;
		redis_mock.command_calls = 0;
		ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, "k1", "v1",
						      apr_time_now() + apr_time_from_sec(seconds[i])),
				 TRUE);
		ck_assert_int_eq(redis_mock.command_calls, 1);
		ck_assert_msg(strncmp(redis_mock.last_format, "DEL ", 4) == 0, "%d seconds left: the command is \"%s\"",
			      seconds[i], redis_mock.last_format);
	}

	/* one second left is stored */
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, "k1", "v1",
					      apr_time_now() + apr_time_from_sec(1) + apr_time_from_msec(500)),
			 TRUE);
	ck_assert_int_eq(strncmp(redis_mock.last_format, "SET ", 4), 0);

	redis_mock_restore(r);
}
END_TEST

#if APR_HAS_THREADS

/*
 * a server that speaks enough of the Redis protocol to answer a SET, for what a real server does not do on
 * request: it is the primary until it is told that another server is, after which the connections that were
 * made to it before that are refused a write as a replica refuses it, and the ones made after it are served
 * (the new primary, behind the same address)
 */
#define REDIS_FAKE_MAX_CLIENTS 8
#define REDIS_FAKE_OK "+OK\r\n"
#define REDIS_FAKE_READONLY "-READONLY You can't write against a read only replica.\r\n"

typedef struct {
	apr_socket_t *sock;
	apr_byte_t old;
} redis_fake_client_t;

typedef struct {
	apr_pool_t *pool;
	apr_socket_t *listener;
	apr_thread_t *thread;
	apr_port_t port;
	apr_uint32_t stop;
	apr_uint32_t replica;
	apr_uint32_t connections;
	apr_uint32_t refused;
	redis_fake_client_t clients[REDIS_FAKE_MAX_CLIENTS];
} redis_fake_t;

static void redis_fake_serve(redis_fake_t *f, apr_pollset_t *pollset, const apr_pollfd_t *ready) {
	apr_pollfd_t pfd = {0};
	char buf[1024];
	apr_size_t len = sizeof(buf);
	pfd.desc_type = APR_POLL_SOCKET;
	pfd.reqevents = APR_POLLIN;

	if (ready->desc.s == f->listener) {
		const apr_uint32_t n = apr_atomic_read32(&f->connections);
		redis_fake_client_t *c = &f->clients[n % REDIS_FAKE_MAX_CLIENTS];
		if (apr_socket_accept(&c->sock, f->listener, f->pool) != APR_SUCCESS)
			return;
		c->old = (apr_atomic_read32(&f->replica) == 0);
		pfd.desc.s = c->sock;
		pfd.client_data = c;
		apr_pollset_add(pollset, &pfd);
		apr_atomic_inc32(&f->connections);
		return;
	}

	redis_fake_client_t *c = ready->client_data;
	if ((apr_socket_recv(c->sock, buf, &len) != APR_SUCCESS) || (len == 0)) {
		pfd.desc.s = c->sock;
		apr_pollset_remove(pollset, &pfd);
		apr_socket_close(c->sock);
		return;
	}
	const apr_byte_t refuse = (c->old == TRUE) && (apr_atomic_read32(&f->replica) != 0);
	const char *reply = refuse ? REDIS_FAKE_READONLY : REDIS_FAKE_OK;
	len = strlen(reply);
	if (refuse)
		apr_atomic_inc32(&f->refused);
	apr_socket_send(c->sock, reply, &len);
}

static void *APR_THREAD_FUNC redis_fake_run(apr_thread_t *thread, void *data) {
	redis_fake_t *f = data;
	apr_pollset_t *pollset = NULL;
	apr_pollfd_t pfd = {0};
	const apr_pollfd_t *ready = NULL;
	apr_int32_t n = 0;

	if (apr_pollset_create(&pollset, REDIS_FAKE_MAX_CLIENTS + 1, f->pool, 0) != APR_SUCCESS)
		return NULL;
	pfd.desc_type = APR_POLL_SOCKET;
	pfd.reqevents = APR_POLLIN;
	pfd.desc.s = f->listener;
	apr_pollset_add(pollset, &pfd);

	while (apr_atomic_read32(&f->stop) == 0) {
		if (apr_pollset_poll(pollset, apr_time_from_msec(20), &n, &ready) != APR_SUCCESS)
			continue;
		for (apr_int32_t i = 0; i < n; i++)
			redis_fake_serve(f, pollset, &ready[i]);
	}
	return NULL;
}

static redis_fake_t *redis_fake_start(apr_pool_t *pool) {
	redis_fake_t *f = apr_pcalloc(pool, sizeof(redis_fake_t));
	apr_sockaddr_t *sa = NULL;
	apr_sockaddr_t *bound = NULL;
	ck_assert_int_eq(apr_pool_create(&f->pool, pool), APR_SUCCESS);
	ck_assert_int_eq(apr_sockaddr_info_get(&sa, "127.0.0.1", APR_INET, 0, 0, f->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_create(&f->listener, sa->family, SOCK_STREAM, APR_PROTO_TCP, f->pool), APR_SUCCESS);
	apr_socket_opt_set(f->listener, APR_SO_REUSEADDR, 1);
	ck_assert_int_eq(apr_socket_bind(f->listener, sa), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_listen(f->listener, REDIS_FAKE_MAX_CLIENTS), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_addr_get(&bound, APR_LOCAL, f->listener), APR_SUCCESS);
	f->port = bound->port;
	ck_assert_int_eq(apr_thread_create(&f->thread, NULL, redis_fake_run, f, f->pool), APR_SUCCESS);
	return f;
}

static void redis_fake_stop(redis_fake_t *f) {
	apr_status_t rv = APR_SUCCESS;
	apr_atomic_set32(&f->stop, 1);
	apr_thread_join(&rv, f->thread);
	apr_socket_close(f->listener);
	apr_pool_destroy(f->pool);
}

/* a request of its own, with a pool whose end hands the connection that it used back */
static request_rec *redis_fake_request(request_rec *r, apr_pool_t **pool) {
	request_rec *rr = NULL;
	ck_assert_int_eq(apr_pool_create(pool, r->pool), APR_SUCCESS);
	rr = apr_pmemdup(*pool, r, sizeof(request_rec));
	rr->pool = *pool;
	return rr;
}

/*
 * the server that the cache is connected to has become a replica, and another one has taken its address: a
 * write is refused with an error reply. That was logged with "disconnecting" and tried again, on the same
 * connection, since each request has a connection of its own that only an error of the connection itself
 * ended; the connection then went back to the others, and every write of this process failed for as long as
 * it had connections left to the old server. The refused connection is now ended, with the idle ones that go
 * to the same server, so that the second attempt is made on a new connection.
 */
START_TEST(test_cache_redis_readonly_reply_reconnects) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pconf = r->server->process->pconf;
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;
	redis_fake_t *fake = redis_fake_start(r->pool);
	const apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	apr_pool_t *p1 = NULL;
	apr_pool_t *p2 = NULL;
	apr_pool_t *p3 = NULL;

	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_psprintf(r->pool, "127.0.0.1:%d", (int)fake->port);
	cfg->cache.impl = &oidc_cache_redis;
	ck_assert_int_eq(oidc_cache_redis.post_config(pconf, r->server), OK);
	ck_assert_int_eq(oidc_cache_redis_child_init(pconf, r->server), APR_SUCCESS);
	oidc_cache_cfg_redis_t *context = (oidc_cache_cfg_redis_t *)cfg->cache.cfg;
	ck_assert_int_eq(context->request_scoped, TRUE);
	apr_table_set(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL", "10");

	/* two requests at the same time, each with its connection to the primary, both idle afterwards */
	request_rec *r1 = redis_fake_request(r, &p1);
	request_rec *r2 = redis_fake_request(r, &p2);
	ck_assert_int_eq(oidc_cache_redis_set(r1, OIDC_CACHE_SECTION_SESSION, "k1", "v1", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_redis_set(r2, OIDC_CACHE_SECTION_SESSION, "k2", "v2", expiry), TRUE);
	apr_pool_destroy(p1);
	apr_pool_destroy(p2);
	ck_assert_int_eq(context->idle_num, 2);
	ck_assert_uint_eq(apr_atomic_read32(&fake->connections), 2);

	/* another server is the primary now: the write is refused once, and then made on a new connection */
	apr_atomic_set32(&fake->replica, 1);
	request_rec *r3 = redis_fake_request(r, &p3);
	ck_assert_int_eq(oidc_cache_redis_set(r3, OIDC_CACHE_SECTION_SESSION, "k3", "v3", expiry), TRUE);
	ck_assert_uint_eq(apr_atomic_read32(&fake->refused), 1);
	ck_assert_uint_eq(apr_atomic_read32(&fake->connections), 3);
	/* the other connection to the old server is gone as well */
	ck_assert_int_eq(context->idle_num, 0);
	apr_pool_destroy(p3);
	ck_assert_int_eq(context->idle_num, 1);

	apr_table_unset(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL");
	oidc_cache_redis.destroy(pconf, r->server);
	redis_fake_stop(fake);
	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

#endif /* APR_HAS_THREADS */

START_TEST(test_cache_redis_set_error) {
	request_rec *r = oidc_test_request_get();
	redis_mock_install(r);
	redis_mock.error_first_n = 5; /* every attempt errors */

	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, "k1", "v1", expiry), FALSE);

	redis_mock_restore(r);
}
END_TEST

START_TEST(test_cache_redis_helpers_short_circuit) {
	request_rec *r = oidc_test_request_get();

	/* keepalive == 0: returns TRUE without touching the (NULL) context */
	ck_assert_int_eq(oidc_cache_redis_set_keepalive(r, NULL, 0), TRUE);
	/* no password: AUTH skipped, returns TRUE */
	ck_assert_int_eq(oidc_cache_redis_set_auth(r, NULL, NULL, NULL), TRUE);
	/* database == -1: SELECT skipped, returns TRUE */
	ck_assert_int_eq(oidc_cache_redis_set_database(r, NULL, -1), TRUE);
	/* disconnect is a safe no-op on a NULL context */
	ck_assert_int_eq((int)oidc_cache_redis_disconnect(NULL), (int)APR_SUCCESS);
}
END_TEST

/*
 * Exercise raw Redis operations against OIDC_TEST_REDIS_SERVER. This test is registered only
 * when that variable is set; wrapper encryption and compression are covered elsewhere.
 */
START_TEST(test_cache_redis_live_roundtrip) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;

	/* wire the real backend ops against the live server (host:port parsed here) */
	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, getenv("OIDC_TEST_REDIS_SERVER"));
	cfg->cache.impl = &oidc_cache_redis;
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);

	/* the per-child initialization sets up the child's view of the global mutex */
	ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);

	/* a key unique to this run so repeated CI runs against a persistent server don't collide */
	char *key = apr_psprintf(r->pool, "live-%" APR_TIME_T_FMT, apr_time_now());
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	char *value = NULL;

	/* a key that was never set is a normal miss: TRUE with *value left NULL */
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_ptr_null(value);

	/* set then get returns the stored value */
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, "live-v1", expiry), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "live-v1");

	/* overwrite replaces the value */
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, "live-v2", expiry), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_str_eq(value, "live-v2");

	/* a NULL value deletes the entry; the next get is a miss */
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, NULL, 0), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_ptr_null(value);

	/* a value whose time is up when it is stored takes the place of the one that is there, as in every
	 * cache: the next get is a miss, and the server is not asked for what it refuses (an expiry of 0) */
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, "live-v3", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, "live-v4", apr_time_now()), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_ptr_null(value);

	/* tear down the live connection + mutex, then restore the fixture's backend */
	oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

/* drive the raw connection helpers (connect/keepalive/AUTH/SELECT) against the live
 * server; these are wired into the (re)connect path but their error and option arms
 * never fire in the plain round-trip above */
START_TEST(test_cache_redis_live_connection_helpers) {
	request_rec *r = oidc_test_request_get();
	char *server = apr_pstrdup(r->pool, getenv("OIDC_TEST_REDIS_SERVER"));
	char *host = server;
	int port = 6379;
	char *p = strrchr(server, ':');
	if (p != NULL) {
		*p = '\0';
		port = atoi(p + 1);
	}
	struct timeval tv = {.tv_sec = 5, .tv_usec = 0};

	/* a connect to a dead port fails and returns NULL */
	ck_assert_ptr_null(oidc_cache_redis_connect_with_timeout(r, "127.0.0.1", 1, tv, tv, "dead"));

	/* connect to the live server */
	redisContext *rctx = oidc_cache_redis_connect_with_timeout(r, host, port, tv, tv, "live");
	ck_assert_ptr_nonnull(rctx);

	/* keepalive: both the default-interval and explicit-interval arms */
	ck_assert_int_eq(oidc_cache_redis_set_keepalive(r, rctx, -1), TRUE);
	ck_assert_int_eq(oidc_cache_redis_set_keepalive(r, rctx, 30), TRUE);

	/* AUTH against a server without authentication configured errors out, with and
	 * without a username; a NULL password skips authentication altogether */
	ck_assert_int_eq(oidc_cache_redis_set_auth(r, rctx, NULL, NULL), TRUE);
	ck_assert_int_eq(oidc_cache_redis_set_auth(r, rctx, NULL, "not-the-password"), FALSE);
	ck_assert_int_eq(oidc_cache_redis_set_auth(r, rctx, "someuser", "not-the-password"), FALSE);

	/* SELECT: the explicit-database arm, the unset (-1) skip and an out-of-range error */
	ck_assert_int_eq(oidc_cache_redis_set_database(r, rctx, -1), TRUE);
	ck_assert_int_eq(oidc_cache_redis_set_database(r, rctx, 2), TRUE);
	ck_assert_int_eq(oidc_cache_redis_set_database(r, rctx, 999999), FALSE);

	redisFree(rctx);
}
END_TEST

/* all the optional OIDCRedisCache* settings propagated into the connection: username +
 * password (the default redis user is "nopass" so any password authenticates), database
 * selection, connect/request timeouts and the keepalive interval */
START_TEST(test_cache_redis_live_config_options) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;

	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, getenv("OIDC_TEST_REDIS_SERVER"));
	cfg->cache.redis_username = apr_pstrdup(r->pool, "default");
	cfg->cache.redis_password = apr_pstrdup(r->pool, "any-password-works-for-nopass");
	cfg->cache.redis_database = 2;
	cfg->cache.redis_connect_timeout = 3;
	cfg->cache.redis_timeout = 3;
	cfg->cache.redis_keepalive = 30;
	cfg->cache.impl = &oidc_cache_redis;
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);
	ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);

	char *key = apr_psprintf(r->pool, "live-opts-%" APR_TIME_T_FMT, apr_time_now());
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, "opts-v1", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "opts-v1");
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, NULL, 0), TRUE);

	oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	cfg->cache.redis_username = NULL;
	cfg->cache.redis_password = NULL;
	cfg->cache.redis_database = OIDC_CONFIG_POS_INT_UNSET;
	cfg->cache.redis_connect_timeout = OIDC_CONFIG_POS_INT_UNSET;
	cfg->cache.redis_timeout = OIDC_CONFIG_POS_INT_UNSET;
	cfg->cache.redis_keepalive = OIDC_CONFIG_POS_INT_UNSET;
	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

/* OIDCRedisCacheServer values that fail to parse, and one without a port */
START_TEST(test_cache_redis_live_server_spec) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;
	cfg->cache.impl = &oidc_cache_redis;

	/* an unparsable address (port out of range) */
	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, "127.0.0.1:77777");
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server),
			 HTTP_INTERNAL_SERVER_ERROR);

	/* a port without a hostname */
	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, ":6379");
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server),
			 HTTP_INTERNAL_SERVER_ERROR);

	/* an empty server value parses but yields no hostname */
	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, "");
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server),
			 HTTP_INTERNAL_SERVER_ERROR);

	/* a database that cannot be selected fails the connection setup */
	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, getenv("OIDC_TEST_REDIS_SERVER"));
	cfg->cache.redis_database = 999999;
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);
	ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);
	apr_table_set(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL", "10");
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "no-such-db-key", &value), FALSE);
	oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	cfg->cache.redis_database = OIDC_CONFIG_POS_INT_UNSET;

	/* a password without a username fails to authenticate against a no-auth server */
	cfg->cache.cfg = NULL;
	cfg->cache.redis_password = apr_pstrdup(r->pool, "password-on-a-passwordless-server");
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);
	ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "no-auth-key", &value), FALSE);
	apr_table_unset(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL");
	oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	cfg->cache.redis_password = NULL;

	/* a bare hostname gets the default port 6379 (which is where the live server is) */
	const char *env_server = getenv("OIDC_TEST_REDIS_SERVER");
	if (_oidc_strstr(env_server, "localhost:6379") == env_server) {
		cfg->cache.cfg = NULL;
		cfg->cache.redis_server = apr_pstrdup(r->pool, "localhost");
		ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);
		ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);
		char *key = apr_psprintf(r->pool, "live-dflt-%" APR_TIME_T_FMT, apr_time_now());
		ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, "dflt-v1",
						      apr_time_now() + apr_time_from_sec(60)),
				 TRUE);
		oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	}

	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

/* the legacy shared-connection model: one connection under the process mutex,
 * reused across calls and torn down via the disconnect hook */
START_TEST(test_cache_redis_live_legacy_shared_connection) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;

	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, getenv("OIDC_TEST_REDIS_SERVER"));
	cfg->cache.impl = &oidc_cache_redis;
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);
	ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);

	oidc_cache_cfg_redis_t *context = (oidc_cache_cfg_redis_t *)cfg->cache.cfg;
	context->request_scoped = FALSE;

	char *key = apr_psprintf(r->pool, "live-legacy-%" APR_TIME_T_FMT, apr_time_now());
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	char *value = NULL;
	/* the first call connects, the second reuses the shared connection */
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, "legacy-v1", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_str_eq(value, "legacy-v1");
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, NULL, 0), TRUE);
	ck_assert_ptr_nonnull(context->rctx);

	/* destroy tears the shared connection down through the disconnect hook */
	oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

/* the request-scoped idle pool: a connection returned at request-pool teardown is
 * picked up by the next request, and destroy releases any connections still idle */
START_TEST(test_cache_redis_live_idle_pool) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;

	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, getenv("OIDC_TEST_REDIS_SERVER"));
	cfg->cache.impl = &oidc_cache_redis;
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);
	ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);

	oidc_cache_cfg_redis_t *context = (oidc_cache_cfg_redis_t *)cfg->cache.cfg;
	char *key = apr_psprintf(r->pool, "live-pool-%" APR_TIME_T_FMT, apr_time_now());
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);

	/* "request" 1: a shallow request copy with its own pool checks a connection out;
	 * destroying the pool returns the healthy connection to the idle pool */
	apr_pool_t *subpool = NULL;
	ck_assert_int_eq(apr_pool_create(&subpool, r->pool), APR_SUCCESS);
	request_rec *r2 = apr_pmemdup(subpool, r, sizeof(request_rec));
	r2->pool = subpool;
	ck_assert_int_eq(oidc_cache_redis_set(r2, OIDC_CACHE_SECTION_SESSION, key, "pool-v1", expiry), TRUE);
	apr_pool_destroy(subpool);
	ck_assert_int_eq(context->idle_num, 1);

	/* "request" 2: the pooled connection is reused rather than a fresh connect */
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
	ck_assert_str_eq(value, "pool-v1");
	ck_assert_int_eq(context->idle_num, 0);
	ck_assert_int_eq(oidc_cache_redis_set(r, OIDC_CACHE_SECTION_SESSION, key, NULL, 0), TRUE);

	/* leave a connection in the idle pool for destroy to release */
	ck_assert_int_eq(apr_pool_create(&subpool, r->pool), APR_SUCCESS);
	request_rec *r3 = apr_pmemdup(subpool, r, sizeof(request_rec));
	r3->pool = subpool;
	char *v3 = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r3, OIDC_CACHE_SECTION_SESSION, key, &v3), TRUE);
	apr_pool_destroy(subpool);
	ck_assert_int_eq(context->idle_num, 1);

	oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

/* a server that accepts connections but never answers: the command times out and the
 * connection is torn down; once the listener is gone the reconnect itself fails */
START_TEST(test_cache_redis_live_half_dead_server) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;

	/* a socket that listens but never accepts/answers */
	apr_socket_t *sock = NULL;
	apr_sockaddr_t *sa = NULL;
	ck_assert_int_eq(apr_sockaddr_info_get(&sa, "127.0.0.1", APR_INET, 0, 0, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_create(&sock, sa->family, SOCK_STREAM, APR_PROTO_TCP, r->pool), APR_SUCCESS);
	apr_socket_opt_set(sock, APR_SO_REUSEADDR, 1);
	ck_assert_int_eq(apr_socket_bind(sock, sa), APR_SUCCESS);
	ck_assert_int_eq(apr_socket_listen(sock, 2), APR_SUCCESS);
	apr_sockaddr_t *bound = NULL;
	ck_assert_int_eq(apr_socket_addr_get(&bound, APR_LOCAL, sock), APR_SUCCESS);

	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_psprintf(r->pool, "127.0.0.1:%d", (int)bound->port);
	cfg->cache.redis_timeout = 1;
	cfg->cache.redis_connect_timeout = 1;
	cfg->cache.impl = &oidc_cache_redis;
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);
	ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);

	/* the command times out on the accepted-but-mute connection (with an internal retry) */
	apr_table_set(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL", "10");
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "half-dead-key", &value), FALSE);

	/* with the listener gone even the (re)connect fails */
	apr_socket_close(sock);
	ck_assert_int_eq(oidc_cache_redis_get(r, OIDC_CACHE_SECTION_SESSION, "half-dead-key", &value), FALSE);
	apr_table_unset(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL");

	oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	cfg->cache.redis_timeout = OIDC_CONFIG_POS_INT_UNSET;
	cfg->cache.redis_connect_timeout = OIDC_CONFIG_POS_INT_UNSET;
	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST

/* Reset static Redis mock state for CK_FORK=no runs. */
static void redis_test_setup(void) {
	oidc_test_setup();
	redis_mock_reset();
}

#ifdef OIDC_TEST_FAULTS
/* point the cache at the live redis server, with fresh connections */
static void redis_live_install(request_rec *r) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cfg->cache.cfg = NULL;
	cfg->cache.redis_server = apr_pstrdup(r->pool, getenv("OIDC_TEST_REDIS_SERVER"));
	cfg->cache.impl = &oidc_cache_redis;
	ck_assert_int_eq(oidc_cache_redis.post_config(r->server->process->pconf, r->server), OK);
	ck_assert_int_eq(oidc_cache_redis_child_init(r->server->process->pconf, r->server), APR_SUCCESS);
}

/* a request of its own, with a pool of its own: a request keeps the connection it checked out until its pool goes */
static request_rec *redis_live_request(request_rec *r, apr_pool_t **subpool) {
	ck_assert_int_eq(apr_pool_create(subpool, r->pool), APR_SUCCESS);
	request_rec *rr = apr_pmemdup(*subpool, r, sizeof(request_rec));
	rr->pool = *subpool;
	return rr;
}

/* a connection on which the keepalive or the timeout cannot be set is dropped and the command retried on a new one;
 * when that fails on every connection, so does the command */
START_TEST(test_cache_redis_live_fault_socket_options) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev_impl = (oidc_cache_t *)cfg->cache.impl;
	void *prev_cfg = cfg->cache.cfg;
	char *prev_server = cfg->cache.redis_server;
	static const char *const options[] = {"redisEnableKeepAlive", "redisSetTimeout"};
	char *key = apr_psprintf(r->pool, "live-fault-%" APR_TIME_T_FMT, apr_time_now());
	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	apr_pool_t *subpool = NULL;
	request_rec *rr = NULL;
	char *value = NULL;

	/* retry at once rather than after the default interval */
	apr_table_set(r->subprocess_env, "OIDC_REDIS_RETRY_INTERVAL", "1");
	redis_live_install(r);

	for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
		rr = redis_live_request(r, &subpool);
		oidc_test_fault_arm(options[i], 0, 1);
		ck_assert_msg(oidc_cache_redis_set(rr, OIDC_CACHE_SECTION_SESSION, key, options[i], expiry) == TRUE,
			      "no retry after %s failed", options[i]);
		ck_assert_uint_eq(oidc_test_fault_fired(options[i]), 1);
		value = NULL;
		ck_assert_int_eq(oidc_cache_redis_get(rr, OIDC_CACHE_SECTION_SESSION, key, &value), TRUE);
		ck_assert_str_eq(value, options[i]);
		apr_pool_destroy(subpool);
		/* the connection that request returned is not one to set options on: let it go */
		oidc_cache_redis.destroy(r->server->process->pconf, r->server);
		redis_live_install(r);

		rr = redis_live_request(r, &subpool);
		oidc_test_fault_arm(options[i], 0, -1);
		ck_assert_msg(oidc_cache_redis_set(rr, OIDC_CACHE_SECTION_SESSION, key, "never", expiry) == FALSE,
			      "stored although %s failed on every connection", options[i]);
		ck_assert_uint_eq(oidc_test_fault_fired(options[i]), 2);
		oidc_test_fault_clear();
		apr_pool_destroy(subpool);
	}

	rr = redis_live_request(r, &subpool);
	ck_assert_int_eq(oidc_cache_redis_set(rr, OIDC_CACHE_SECTION_SESSION, key, NULL, 0), TRUE);
	apr_pool_destroy(subpool);
	oidc_cache_redis.destroy(r->server->process->pconf, r->server);
	cfg->cache.impl = prev_impl;
	cfg->cache.cfg = prev_cfg;
	cfg->cache.redis_server = prev_server;
}
END_TEST
#endif

void oidc_test_cache_redis(Suite *s) {
	TCase *redis = tcase_create("redis");
	tcase_add_checked_fixture(redis, redis_test_setup, oidc_test_teardown);
	tcase_add_test(redis, test_cache_redis_redact);
	tcase_add_test(redis, test_cache_redis_post_config_no_server);
	tcase_add_test(redis, test_cache_redis_post_config_success);
	tcase_add_test(redis, test_cache_redis_start_fails_and_cleans_up);
#if defined(OIDC_TEST_FAULTS) && APR_HAS_THREADS
	tcase_add_test(redis, test_cache_redis_fault_start_without_lock);
#endif
	tcase_add_test(redis, test_cache_redis_get_hit);
	tcase_add_test(redis, test_cache_redis_get_miss);
	tcase_add_test(redis, test_cache_redis_get_len_mismatch);
	tcase_add_test(redis, test_cache_redis_get_wrong_type);
	tcase_add_test(redis, test_cache_redis_get_connect_failure);
	tcase_add_test(redis, test_cache_redis_get_error_then_recover);
	tcase_add_test(redis, test_cache_redis_get_null_reply);
	tcase_add_test(redis, test_cache_redis_set_value);
	tcase_add_test(redis, test_cache_redis_set_delete);
	tcase_add_test(redis, test_cache_redis_set_expired);
#if APR_HAS_THREADS
	tcase_add_test(redis, test_cache_redis_readonly_reply_reconnects);
#endif
	tcase_add_test(redis, test_cache_redis_set_error);
	tcase_add_test(redis, test_cache_redis_helpers_short_circuit);
	suite_add_tcase(s, redis);

	/* live round-trip against a real redis, only when a server is configured */
	if (getenv("OIDC_TEST_REDIS_SERVER") != NULL) {
		TCase *redis_live = oidc_test_tcase(s, "redis-live", 30);
		tcase_add_test(redis_live, test_cache_redis_live_roundtrip);
		tcase_add_test(redis_live, test_cache_redis_live_connection_helpers);
		tcase_add_test(redis_live, test_cache_redis_live_config_options);
		tcase_add_test(redis_live, test_cache_redis_live_server_spec);
		tcase_add_test(redis_live, test_cache_redis_live_legacy_shared_connection);
		tcase_add_test(redis_live, test_cache_redis_live_idle_pool);
		tcase_add_test(redis_live, test_cache_redis_live_half_dead_server);
#ifdef OIDC_TEST_FAULTS
		tcase_add_test(redis_live, test_cache_redis_live_fault_socket_options);
#endif
	}
}
#endif /* USE_LIBHIREDIS */
