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
 * Copyright (C) 2023-2027 ZmartZone Holding BV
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

#include "cache/cache.h"
#include "http/http.h"
#include "metrics/internal.h"
#include "util/url.h"

// clang-format off

// NB: formatting matters for docs script from here until clang-format on

// KEEP THIS: start-of-classes

#define OM_CLASS_AUTH_TYPE     "authtype"       // Request counter, overall and per AuthType: openid-connect, oauth20 and auth-openidc.
#define OM_CLASS_AUTHN         "authn"          // Authentication request creation and response processing.
#define OM_CLASS_AUTHZ         "authz"          // Authorization errors per OIDCUnAutzAction (per Require statement, not overall).
#define OM_CLASS_REQUIRE_CLAIM "require.claim"  // Match/failure count of Require claim directives (per Require statement, not overall).
#define OM_CLASS_CLAIM         "claim"          // Claims per value
#define OM_CLASS_PROVIDER      "provider"       // Requests to the provider [token, userinfo, metadata] endpoints.
#define OM_CLASS_SESSION       "session"        // Existing session processing.
#define OM_CLASS_CACHE         "cache"          // Cache read/write timings and errors.
#define OM_CLASS_LOGOUT        "logout"         // Front- and back-channel logout processing.
#define OM_CLASS_REDIRECT_URI  "redirect_uri"   // Requests to the Redirect URI, per type.
#define OM_CLASS_CONTENT       "content"        // Requests to the content handler, per type of request: info, metrics, jwks, etc.

// KEEP THIS: end-of-classes

// NB: order must match the oidc_metrics_timing_type_t enum type in metrics.h

const oidc_metrics_timing_info_t _oidc_metrics_timings_info[] = {

  // KEEP THIS: start-of-timers

  { OM_CLASS_AUTH_TYPE, "handler", "the overall authn+authz processing time" },

  { OM_CLASS_AUTHN,    "request",  "authentication requests" },
  { OM_CLASS_AUTHN,    "response", "authentication responses" },

  { OM_CLASS_SESSION,  "valid",    "successfully validated existing sessions" },

  { OM_CLASS_PROVIDER, "metadata", "provider discovery document requests" },
  { OM_CLASS_PROVIDER, "token",    "provider token requests" },
  { OM_CLASS_PROVIDER, "refresh",  "provider refresh token requests" },
  { OM_CLASS_PROVIDER, "userinfo", "provider userinfo requests" },
  { OM_CLASS_PROVIDER, "jwks",     "provider JWKs document requests" },
  { OM_CLASS_PROVIDER, "par",      "provider pushed authorization requests" },

  { OM_CLASS_CACHE,    "read",     "cache read requests" },
  { OM_CLASS_CACHE,    "write",    "cache write requests" },

  // KEEP THIS: end-of-timers

};

// NB: order must match the oidc_metrics_counter_type_t enum type in metrics.h

const oidc_metrics_counter_info_t _oidc_metrics_counters_info[] = {
#define OIDC_METRICS_COUNTER_INFO(id, class, name, desc) {class, name, desc},
    OIDC_METRICS_COUNTERS_LIST(OIDC_METRICS_COUNTER_INFO)
#undef OIDC_METRICS_COUNTER_INFO
};

// clang-format on

/* one entry per oidc_metrics_counter_type_t value */
OIDC_STATIC_ASSERT(sizeof(_oidc_metrics_counters_info) / sizeof(oidc_metrics_counter_info_t) == OM_NUMBER_OF_COUNTERS,
		   counters_info_matches_enum);
/* one entry per oidc_metrics_timing_type_t value */
OIDC_STATIC_ASSERT(sizeof(_oidc_metrics_timings_info) / sizeof(oidc_metrics_timing_info_t) == OM_NUMBER_OF_TIMINGS,
		   timings_info_matches_enum);

// flag to record if we are a parent process or a child process
static apr_byte_t _oidc_metrics_is_parent = FALSE;
// mutex to protect the shared memory storage
static oidc_cache_mutex_t *_oidc_metrics_global_mutex = NULL;
// local in-memory cached metrics
static oidc_metrics_t _oidc_metrics = {NULL, NULL, NULL};
// mutex to protect the local metrics hash table
static oidc_cache_mutex_t *_oidc_metrics_process_mutex = NULL;

// clang-format off

const oidc_metrics_bucket_t oidc_metrics_buckets[] = {
	{ "le01", "le=\"0.1\"", "le=\"0.0001\"", 100 },
	{ "le05", "le=\"0.5\"", "le=\"0.0005\"", 500 },
	{ "le1", "le=\"1\"", "le=\"0.001\"", apr_time_from_msec(1) },
	{ "le5", "le=\"5\"", "le=\"0.005\"", apr_time_from_msec(5) },
	{ "le10", "le=\"10\"", "le=\"0.01\"", apr_time_from_msec(10) },
	{ "le50", "le=\"50\"", "le=\"0.05\"", apr_time_from_msec(50) },
	{ "le100", "le=\"100\"", "le=\"0.1\"", apr_time_from_msec(100) },
	{ "le500", "le=\"500\"", "le=\"0.5\"", apr_time_from_msec(500) },
	{ "le1000", "le=\"1000\"", "le=\"1\"", apr_time_from_msec(1000) },
	{ "le5000", "le=\"5000\"", "le=\"5\"", apr_time_from_msec(5000) },
	{ "le10000", "le=\"10000\"", "le=\"10\"", apr_time_from_msec(10000) },
	{ "le30000", "le=\"30000\"", "le=\"30\"", apr_time_from_msec(30000) },
	{ "inf", "le=\"+Inf\"", "le=\"+Inf\"", 0 }
};

// clang-format on

OIDC_STATIC_ASSERT(sizeof(oidc_metrics_buckets) / sizeof(oidc_metrics_buckets[0]) == OIDC_METRICS_BUCKET_NUM,
		   bucket_count_matches_table);

/*
 * forget the local collection pool when it goes away: it is a child of the process pool, and at exit
 * apr_pool_destroy() of the process pool destroys it before pconf (an older sibling) and so before the pconf
 * cleanup that runs oidc_metrics_cleanup(), which must then not destroy it a second time
 */
static apr_status_t oidc_metrics_local_pool_cleanup(void *data) {
	_oidc_metrics.pool = NULL;
	_oidc_metrics.counters = NULL;
	_oidc_metrics.timings = NULL;
	return APR_SUCCESS;
}

/*
 * Reinitialize the per-process collection tables in a dedicated child pool.
 * Clearing this pool after a flush reclaims all nested hashes, keys and values
 * in one operation; the process mutex must be held once request threads exist.
 */
static apr_byte_t oidc_metrics_local_reset(server_rec *s) {
	apr_pool_t *pool = _oidc_metrics.pool;

	if (pool == NULL) {
		if (apr_pool_create(&pool, s->process->pool) != APR_SUCCESS) {
			oidc_serror(s, "apr_pool_create failed: cannot initialize local metrics");
			return FALSE;
		}
	} else {
		/* NB: this runs (and so consumes) oidc_metrics_local_pool_cleanup as well, hence the re-registration */
		apr_pool_clear(pool);
	}
	apr_pool_cleanup_register(pool, NULL, oidc_metrics_local_pool_cleanup, apr_pool_cleanup_null);

	_oidc_metrics.pool = pool;
	_oidc_metrics.counters = apr_hash_make(pool);
	_oidc_metrics.timings = apr_hash_make(pool);
	return TRUE;
}

// context holder for parsing valid classnames
typedef struct oidc_metrics_add_classname_ctx_t {
	apr_pool_t *pool;
	char **valid_names;
} oidc_metrics_add_classname_ctx_t;

/*
 * loop function for parsing valid classnames
 */
static int oidc_metrics_add_classnames(void *rec, const char *key, const char *value) {
	oidc_metrics_add_classname_ctx_t *ctx = (oidc_metrics_add_classname_ctx_t *)rec;
	*ctx->valid_names = apr_psprintf(ctx->pool, "%s%s%s", *ctx->valid_names ? *ctx->valid_names : "",
					 *ctx->valid_names ? " | " : "", value);
	return 1;
}

/*
 * check if the provided value is a valid classname
 */
apr_byte_t oidc_metrics_is_valid_classname(apr_pool_t *pool, const char *name, char **valid_names) {
	int i = 0;
	int n = 0;
	apr_table_t *names = apr_table_make(pool, 1);
	oidc_metrics_add_classname_ctx_t ctx = {pool, valid_names};

	n = sizeof(_oidc_metrics_timings_info) / sizeof(oidc_metrics_timing_info_t);
	for (i = 0; i < n; i++) {
		apr_table_set(names, _oidc_metrics_timings_info[i].class_name,
			      _oidc_metrics_timings_info[i].class_name);
	}
	n = sizeof(_oidc_metrics_counters_info) / sizeof(oidc_metrics_counter_info_t);
	for (i = 0; i < n; i++) {
		// NB: "claim" is the only counter class with a name/value option and is special-cased here (rather
		// than driven from a static list)
		if (_oidc_strcmp(_oidc_metrics_counters_info[i].class_name, "claim") != 0)
			apr_table_set(names, _oidc_metrics_counters_info[i].class_name,
				      _oidc_metrics_counters_info[i].class_name);
	}

	*valid_names = NULL;
	apr_table_do(oidc_metrics_add_classnames, &ctx, names, NULL);
	*valid_names = apr_psprintf(pool, "%s%s%s", *valid_names ? *valid_names : "", *valid_names ? " | " : "",
				    "claim.id_token.* | claim.userinfo.*");

	return apr_table_get(names, name) ? TRUE
					  : ((_oidc_strstr(name, "claim.id_token.") != NULL) ||
					     (_oidc_strstr(name, "claim.userinfo.") != NULL));
}

/*
 * NB: global, yet called for each vhost that has metrics enabled!
 */
apr_byte_t oidc_metrics_post_config(server_rec *s) {

	/* make sure it gets executed exactly once! */
	if (oidc_metrics_storage_initialized())
		return TRUE;
	if (!oidc_metrics_storage_create(s))
		return FALSE;

	/* flag this as the parent, for shared memory cleanup purposes and "multiple child-init calls" detection */
	_oidc_metrics_is_parent = TRUE;

	/* create the pool and hashtables that hold local metrics data */
	if (oidc_metrics_local_reset(s) == FALSE)
		return FALSE;

	/* create and initialize the mutex that guards the shared-memory data */
	_oidc_metrics_global_mutex = oidc_cache_mutex_create(s->process->pool, TRUE);
	if (_oidc_metrics_global_mutex == NULL)
		return FALSE;
	if (oidc_cache_mutex_post_config(s->process->pool, s, _oidc_metrics_global_mutex, "metrics-global") == FALSE)
		return FALSE;

	/* create and initialize the mutex that guards the local metrics tables */
	_oidc_metrics_process_mutex = oidc_cache_mutex_create(s->process->pool, FALSE);
	if (_oidc_metrics_process_mutex == NULL)
		return FALSE;
	if (oidc_cache_mutex_post_config(s->process->pool, s, _oidc_metrics_process_mutex, "metrics-process") == FALSE)
		return FALSE;

	/* NB: no flush thread in the parent: samples are only ever recorded while handling a request, which the parent
	 * does not do; the processes that do (including a -X single process) start one in oidc_metrics_child_init, and
	 * a parent thread would race apr_pool_destroy() of the process pool at shutdown, which happens before the pconf
	 * cleanup that would stop it */

	return TRUE;
}

/*
 * NB: global, yet called for each vhost that has metrics enabled!
 */
apr_status_t oidc_metrics_child_init(apr_pool_t *p, server_rec *s) {

	/* make sure this executes only once per child */
	if (_oidc_metrics_is_parent == FALSE)
		return APR_SUCCESS;

	if (oidc_cache_mutex_child_init(p, s, _oidc_metrics_global_mutex) != APR_SUCCESS)
		return APR_EGENERAL;

	if (oidc_cache_mutex_child_init(p, s, _oidc_metrics_process_mutex) != APR_SUCCESS)
		return APR_EGENERAL;

	/* stop an existing same-process flush thread; discard inherited handles after a fork */
	oidc_metrics_thread_stop(s);
	if (oidc_metrics_local_reset(s) == FALSE)
		return APR_EGENERAL;

	/* create the thread only after all state that it accesses has been initialized */
	if (oidc_metrics_thread_start(p, s) != APR_SUCCESS)
		return APR_EGENERAL;
	/* flag this is a child */
	_oidc_metrics_is_parent = FALSE;

	return APR_SUCCESS;
}

/*
 * NB: global, yet called for each vhost that has metrics enabled!
 */
apr_status_t oidc_metrics_cleanup(server_rec *s) {

	/* make sure it gets executed exactly once! NB: not keyed on the flush thread, which the parent does not run
	 * and a child has already stopped in oidc_metrics_child_cleanup by the time it gets here */
	if (!oidc_metrics_storage_initialized())
		return APR_SUCCESS;
	oidc_metrics_thread_stop(s);
	oidc_metrics_storage_cleanup(_oidc_metrics_is_parent);

	/* delete the process mutex that guards the local metrics data */
	if (oidc_cache_mutex_destroy(s, _oidc_metrics_process_mutex) == FALSE)
		return APR_EGENERAL;
	_oidc_metrics_process_mutex = NULL;

	/* delete the process mutex that guards the global shared memory segment */
	if (oidc_cache_mutex_destroy(s, _oidc_metrics_global_mutex) == FALSE)
		return APR_EGENERAL;
	_oidc_metrics_global_mutex = NULL;

	if (_oidc_metrics.pool != NULL)
		apr_pool_destroy(_oidc_metrics.pool);
	_oidc_metrics.pool = NULL;
	_oidc_metrics.counters = NULL;
	_oidc_metrics.timings = NULL;

	return APR_SUCCESS;
}

/*
 * A missed lock leaves the samples for the next cycle. They are dropped, and counted as a flush error, when the
 * document no longer fits in the shared memory segment. An unlock failure stops the thread.
 */
apr_byte_t oidc_metrics_flush(server_rec *s) {
	if (oidc_cache_mutex_lock(s->process->pool, s, _oidc_metrics_process_mutex) == FALSE)
		return TRUE;
	if (oidc_metrics_storage_flush(s, _oidc_metrics_global_mutex, &_oidc_metrics))
		oidc_metrics_local_reset(s);
	return oidc_cache_mutex_unlock(s->process->pool, s, _oidc_metrics_process_mutex);
}

/*
 * value helper to make sure it is not empty
 */
static inline const char *_metrics_value2key(const char *value) {
	return (value && _oidc_strcmp(value, "") != 0) ? value : OIDC_METRICS_VALUE_DEFAULT;
}

/*
 * convert an enum type value to its corresponding string
 */
static inline char *_oidc_metrics_type_name2key(apr_pool_t *pool, unsigned int type, const char *name) {
	return (name == NULL) ? apr_psprintf(pool, "%u", type) : apr_psprintf(pool, "%u.%s", type, name);
}

/*
 * sampling
 */

/*
 * obtain the local metrics hashtable for the current vhost
 */
static inline apr_hash_t *_oidc_metrics_server_hash(const request_rec *r, apr_hash_t *table) {
	apr_hash_t *server_hash = NULL;
	const char *name = "_default_";

	/* obtain the server name */
	if (r->server->server_hostname)
		name = r->server->server_hostname;

	/* get the entry to the vhost record, or newly create it */
	server_hash = apr_hash_get(table, name, APR_HASH_KEY_STRING);
	if (server_hash == NULL) {
		server_hash = apr_hash_make(_oidc_metrics.pool);
		apr_hash_set(table, name, APR_HASH_KEY_STRING, server_hash);
	}

	return server_hash;
}

/*
 * retrieve or create a local timing for the specified type
 */
static inline oidc_metrics_timing_t *_oidc_metrics_timing_get(request_rec *r, unsigned int type) {
	oidc_metrics_timing_t *result = NULL;
	/* NB: the lookup key is request-scoped; only the copy the hash retains on insert
	 * below is allocated process-wide, since that pool is never cleared */
	const char *key = _oidc_metrics_type_name2key(r->pool, type, NULL);
	apr_hash_t *server_hash = _oidc_metrics_server_hash(r, _oidc_metrics.timings);
	/* get the entry to the specified metric */
	result = apr_hash_get(server_hash, key, APR_HASH_KEY_STRING);
	if (result == NULL) {
		result = apr_pcalloc(_oidc_metrics.pool, sizeof(oidc_metrics_timing_t));
		apr_hash_set(server_hash, apr_pstrdup(_oidc_metrics.pool, key), APR_HASH_KEY_STRING, result);
	}
	return result;
}

/*
 * retrieve or create a counter from a hashtable of values
 */
static inline oidc_metrics_counter_t *_oidc_metrics_counter_value_get(apr_hash_t *table, const char *value) {
	/* get the entry to the specified metric */
	oidc_metrics_counter_t *result = apr_hash_get(table, value, APR_HASH_KEY_STRING);
	if (result == NULL) {
		result = apr_pcalloc(_oidc_metrics.pool, sizeof(oidc_metrics_counter_t));
		apr_hash_set(table, apr_pstrdup(_oidc_metrics.pool, value), APR_HASH_KEY_STRING, result);
	}
	return result;
}

/*
 * retrieve or create a local counter for the specified type and name
 */
static inline apr_hash_t *_oidc_metrics_counter_get(request_rec *r, unsigned int type, const char *name) {
	apr_hash_t *result = NULL;
	/* NB: request-scoped lookup key, process-wide copy only on insert - see above */
	const char *key = _oidc_metrics_type_name2key(r->pool, type, name);
	apr_hash_t *server_hash = _oidc_metrics_server_hash(r, _oidc_metrics.counters);

	/* get the entry to the specified metric */
	result = apr_hash_get(server_hash, key, APR_HASH_KEY_STRING);
	if (result == NULL) {
		result = apr_hash_make(_oidc_metrics.pool);
		apr_hash_set(server_hash, apr_pstrdup(_oidc_metrics.pool, key), APR_HASH_KEY_STRING, result);
	}

	return result;
}

/*
 * add/increase a counter metric in the locally cached data
 */
void oidc_metrics_counter_inc(request_rec *r, oidc_metrics_counter_type_t type, const char *name, const char *value) {
	oidc_metrics_counter_t *counter = NULL;

	/* lock the local metrics cache hashtable */
	if (oidc_cache_mutex_lock(r->pool, r->server, _oidc_metrics_process_mutex) == FALSE)
		return;

	/* obtain or create the entry for the specified key */
	counter = _oidc_metrics_counter_value_get(_oidc_metrics_counter_get(r, type, name), _metrics_value2key(value));

	/* performance */
	if (counter->count <= 0) {
		// new counter was created just now or reset earlier
		counter->count = 1;
	} else {
		// increase after checking possible overflow
		if (oidc_metrics_would_overflow(r->server, counter->count, 1))
			counter->count = 0;
		counter->count++;
	}

	/* unlock the local metrics cache hashtable */
	(void)oidc_cache_mutex_unlock(r->pool, r->server, _oidc_metrics_process_mutex);
}

/*
 * zero out a timings entry (count, sum and all buckets)
 */
static inline void _oidc_metrics_timing_clear(oidc_metrics_timing_t *timing) {
	timing->count = 0;
	timing->sum = 0;
	for (int i = 0; i < OIDC_METRICS_BUCKET_NUM; i++)
		timing->buckets[i] = 0;
}

/*
 * increment every bucket whose threshold covers elapsed (buckets are ordered;
 * threshold == 0 marks the open-ended last bucket)
 */
static inline void _oidc_metrics_timing_buckets_inc(oidc_metrics_timing_t *timing, apr_time_t elapsed) {
	for (int i = 0; i < OIDC_METRICS_BUCKET_NUM; i++) {
		if ((elapsed <= oidc_metrics_buckets[i].threshold) || (oidc_metrics_buckets[i].threshold == 0)) {
			for (int j = i; j < OIDC_METRICS_BUCKET_NUM; j++)
				timing->buckets[j]++;
			break;
		}
	}
}

/*
 * add a metrics timing sample to the locally cached data
 */
void oidc_metrics_timing_add(request_rec *r, oidc_metrics_timing_type_t type, apr_time_t elapsed) {
	oidc_metrics_timing_t *timing = NULL;

	if (elapsed < 0) {
		oidc_warn(r, "discarding metrics timing [%s.%s]: elapsed (%" APR_TIME_T_FMT ") < 0",
			  _oidc_metrics_timings_info[type].class_name, _oidc_metrics_timings_info[type].metric_name,
			  elapsed);
		return;
	}

	/* lock the local metrics cache hashtable */
	if (oidc_cache_mutex_lock(r->pool, r->server, _oidc_metrics_process_mutex) == FALSE)
		return;

	/* obtain or create the entry for the specified key */
	timing = _oidc_metrics_timing_get(r, type);

	/* reset on overflow; a freshly-created entry already has count/sum/buckets at zero */
	if ((timing->count > 0) && oidc_metrics_would_overflow(r->server, timing->sum, elapsed))
		_oidc_metrics_timing_clear(timing);

	_oidc_metrics_timing_buckets_inc(timing, elapsed);
	timing->sum += elapsed;
	timing->count++;

	/* unlock the local metrics cache hashtable */
	(void)oidc_cache_mutex_unlock(r->pool, r->server, _oidc_metrics_process_mutex);
}

/*
 * the moment that a timing starts at, for oidc_metrics_timing_stop: 0 when no metrics are collected, which saves
 * asking for the time
 */
apr_time_t oidc_metrics_timing_start(const oidc_cfg_t *cfg) {
	return (oidc_cfg_metrics_hook_data_get(cfg) != NULL) ? apr_time_now() : 0;
}

/*
 * add the time that passed since start as a sample of a timing, when the class of that timing is collected
 */
void oidc_metrics_timing_stop(request_rec *r, const oidc_cfg_t *cfg, oidc_metrics_timing_type_t type,
			      apr_time_t start) {
	apr_hash_t *classes = oidc_cfg_metrics_hook_data_get(cfg);
	/* no start, no sample: 0 is what oidc_metrics_timing_start gives when nothing is collected, and taken for a
	 * time it would add a sample of the size of the time since 1970 */
	if ((start <= 0) || (classes == NULL))
		return;
	if (apr_hash_get(classes, _oidc_metrics_timings_info[type].class_name, APR_HASH_KEY_STRING) != NULL)
		oidc_metrics_timing_add(r, type, apr_time_now() - start);
}

#define OIDC_METRICS_REQUEST_STATE_TIMER_KEY "oidc-metrics-request-timer"

/*
 * keep the moment that the handling of a request starts at in the state of that request, for a hook that runs later
 */
void oidc_metrics_timing_request_start(request_rec *r, const oidc_cfg_t *cfg) {
	if (oidc_cfg_metrics_hook_data_get(cfg) != NULL)
		oidc_util_request_state_set(r, OIDC_METRICS_REQUEST_STATE_TIMER_KEY,
					    apr_psprintf(r->pool, "%" APR_TIME_T_FMT, apr_time_now()));
}

/*
 * add the time since oidc_metrics_timing_request_start as a sample of a timing
 */
void oidc_metrics_timing_request_stop(request_rec *r, const oidc_cfg_t *cfg, oidc_metrics_timing_type_t type) {
	apr_time_t start = 0;
	if (oidc_cfg_metrics_hook_data_get(cfg) == NULL)
		return;
	start = _oidc_str_to_time(oidc_util_request_state_get(r, OIDC_METRICS_REQUEST_STATE_TIMER_KEY), -1);
	if (start > -1)
		oidc_metrics_timing_stop(r, cfg, type, start);
	else
		oidc_warn(r, "metrics: could not add timing because start timer was not found in request state");
}

/*
 * definitions for handler callbacks
 */

typedef int (*oidc_metrics_handler_function_t)(request_rec *, const char *);

// holder for output function callback context
typedef struct oidc_metrics_handler_t {
	const char *format;
	oidc_metrics_handler_function_t callback;
	int reset;
} oidc_metrics_content_handler_t;

// output handlers
// NB: no format resets the collected metrics by default (json did before 2.4.20.4);
// a caller that wants the pre-2.4.20.4 behavior passes reset=true explicitly
static const oidc_metrics_content_handler_t _oidc_metrics_handlers[] = {
    // first is default
    {"prometheus", oidc_metrics_prometheus_send, 0},
    {"json", oidc_metrics_json_send, 0},
    {"internal", oidc_metrics_json_send_internal, 0},
    {OIDC_METRICS_FORMAT_STATUS, oidc_metrics_status_send, 0},
};

#define OIDC_CONTENT_HANDLER_MAX ((int)(sizeof(_oidc_metrics_handlers) / sizeof(oidc_metrics_content_handler_t)))

#define OIDC_METRICS_RESET_PARAM "reset"

/*
 * see if we are going to reset the cache after this
 */
static int oidc_metric_reset(request_rec *r, int dvalue) {
	char *s_reset = NULL;
	int value = 0;

	oidc_util_url_parameter_get(r, OIDC_METRICS_RESET_PARAM, &s_reset);

	if (s_reset == NULL)
		return dvalue;

	if (_oidc_strnatcasecmp(s_reset, "true") == 0)
		value = 1;
	else if (_oidc_strnatcasecmp(s_reset, "false") == 0)
		value = 0;

	return value;
}

/*
 * find the format handler
 */
static const oidc_metrics_content_handler_t *oidc_metrics_find_handler(request_rec *r) {
	const oidc_metrics_content_handler_t *handler = NULL;
	char *s_format = NULL;

	/* get the specified format */
	oidc_util_url_parameter_get(r, OIDC_METRICS_FORMAT_PARAM, &s_format);

	if (s_format == NULL)
		return &_oidc_metrics_handlers[0];

	for (int i = 0; i < OIDC_CONTENT_HANDLER_MAX; i++) {
		if (_oidc_strcmp(s_format, _oidc_metrics_handlers[i].format) == 0) {
			handler = &_oidc_metrics_handlers[i];
			break;
		}
	}

	if (handler == NULL)
		oidc_warn(r, "could not find a metrics handler for format: %s", s_format);

	return handler;
}

/*
 * return the metrics to the caller and flush the storage
 */
int oidc_metrics_handle_request(request_rec *r) {
	const char *s_json = NULL;
	const oidc_metrics_content_handler_t *handler = NULL;

	/* OIDCMetricsPublish without any OIDCMetricsData: the subsystem, and so its mutex and storage,
	 * was never initialized */
	if (_oidc_metrics_global_mutex == NULL) {
		oidc_error(r, "metrics are published on this path but not collected: set " OIDCMetricsData);
		return HTTP_NOT_FOUND;
	}

	/* get the content handler for the format */
	handler = oidc_metrics_find_handler(r);
	if (handler == NULL)
		return HTTP_NOT_FOUND;

	/* lock the global shared memory */
	if (oidc_cache_mutex_lock(r->pool, r->server, _oidc_metrics_global_mutex) == FALSE)
		return HTTP_INTERNAL_SERVER_ERROR;

	/* retrieve the JSON formatted metrics as a string; NB: on the request pool, since
	 * it is handed to the content handler below, after the mutex has been released */
	s_json = oidc_metrics_storage_get(r->server, r->pool);

	/* now that the metrics have been consumed, clear the shared memory segment */
	if (oidc_metric_reset(r, handler->reset))
		oidc_metrics_storage_reset(r->server, r->pool);

	/* unlock the global shared memory */
	if (oidc_cache_mutex_unlock(r->pool, r->server, _oidc_metrics_global_mutex) == FALSE)
		return HTTP_INTERNAL_SERVER_ERROR;

	/* handle the specified format */
	return handler->callback(r, s_json);
}
