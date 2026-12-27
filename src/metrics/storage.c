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
 * Copyright (C) 2023-2026 ZmartZone Holding BV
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
#include "metrics/internal.h"
#include <apr_atomic.h>
#include <apr_shm.h>

// pointer to the shared memory segment that holds the JSON metrics data
static apr_shm_t *_oidc_metrics_cache = NULL;
// maximum length of the string representation of the global JSON metrics data in shared memory
//   1024 sample size (compact, long keys, large json_int values, no description), timing + counter
//   256 number of individual metrics collected
//     4 number of vhosts supported
#define OIDC_METRICS_CACHE_JSON_MAX_DEFAULT (1024 * 256 * 4)

#define OIDC_METRICS_CACHE_JSON_MAX_ENV_VAR "OIDC_METRICS_CACHE_JSON_MAX"

/*
 * fixed self-health header kept in the shared memory segment in front of the JSON metrics data;
 * 32-bit members only so the apr_atomic_*32 functions cover every supported APR version
 */
typedef struct oidc_metrics_shm_hdr_t {
	// number of flushes/resets that could not be stored because the JSON data outgrew the segment
	apr_uint32_t flush_errors;
	// seconds-since-epoch timestamp of the last completed flush cycle, of whichever server process did it
	apr_uint32_t last_flush;
} oidc_metrics_shm_hdr_t;

#define OIDC_METRICS_SHM_HDR_SIZE (APR_ALIGN_DEFAULT(sizeof(oidc_metrics_shm_hdr_t)))

static inline oidc_metrics_shm_hdr_t *_oidc_metrics_shm_hdr(void) {
	return (oidc_metrics_shm_hdr_t *)apr_shm_baseaddr_get(_oidc_metrics_cache);
}

static inline char *_oidc_metrics_shm_json(void) {
	return ((char *)apr_shm_baseaddr_get(_oidc_metrics_cache)) + OIDC_METRICS_SHM_HDR_SIZE;
}

static apr_size_t _g_oidc_metrics_shm_size = 0;

/*
 * get the maximum size of the serialized JSON metrics data: directive, environment variable or default
 */
static inline apr_size_t _oidc_metrics_shm_size(server_rec *s) {
	if (_g_oidc_metrics_shm_size == 0) {
		const oidc_cfg_t *cfg = ap_get_module_config(s->module_config, &auth_openidc_module);
		int n = oidc_cfg_metrics_cache_json_max_get(cfg);
		if (n == OIDC_CONFIG_POS_INT_UNSET)
			n = oidc_metrics_get_env_int(OIDC_METRICS_CACHE_JSON_MAX_ENV_VAR,
						     OIDC_METRICS_CACHE_JSON_MAX_DEFAULT);
		if ((n < 1) || (n > 1024 * 256 * 4 * 100)) {
			oidc_serror(s, "environment value %s out of bounds, fallback to default",
				    OIDC_METRICS_CACHE_JSON_MAX_ENV_VAR);
			_g_oidc_metrics_shm_size = OIDC_METRICS_CACHE_JSON_MAX_DEFAULT;
		} else {
			_g_oidc_metrics_shm_size = n;
		}
	}
	return _g_oidc_metrics_shm_size;
}

apr_byte_t oidc_metrics_storage_initialized(void) {
	return _oidc_metrics_cache != NULL;
}

apr_byte_t oidc_metrics_storage_create(server_rec *s) {
	/* create the shared memory segment that holds the self-health header plus the
	 * stringified JSON formatted metrics data */
	if (apr_shm_create(&_oidc_metrics_cache, OIDC_METRICS_SHM_HDR_SIZE + _oidc_metrics_shm_size(s), NULL,
			   s->process->pool) != APR_SUCCESS)
		return FALSE;
	if (_oidc_metrics_cache == NULL)
		return FALSE;

	/* initialize the shared memory segment to 0 */
	char *p = apr_shm_baseaddr_get(_oidc_metrics_cache);
	_oidc_memset(p, 0, OIDC_METRICS_SHM_HDR_SIZE + _oidc_metrics_shm_size(s));

	return TRUE;
}

void oidc_metrics_storage_cleanup(apr_byte_t is_parent) {
	/* delete the shared memory segment if we are in the parent process */
	if (is_parent == TRUE)
		apr_shm_destroy(_oidc_metrics_cache);
	_oidc_metrics_cache = NULL;
	/* the cached segment size lives exactly as long as the segment: the next post_config (a graceful
	 * restart, or the next unit test in the same process) sizes a new one from its own configuration */
	_g_oidc_metrics_shm_size = 0;
}

apr_uint32_t oidc_metrics_storage_flush_errors(void) {
	return apr_atomic_read32(&_oidc_metrics_shm_hdr()->flush_errors);
}

apr_uint32_t oidc_metrics_storage_last_flush(void) {
	return apr_atomic_read32(&_oidc_metrics_shm_hdr()->last_flush);
}

/*
 * retrieve the (JSON) serialized (global) metrics data from shared memory
 */
char *oidc_metrics_storage_get(server_rec *s, apr_pool_t *pool) {
	const char *p = _oidc_metrics_shm_json();
	return p && (*p != 0) ? apr_pstrndup(pool, p, _oidc_metrics_shm_size(s)) : NULL;
}

/*
 * store the serialized (global) metrics data in shared memory
 */
static inline void _oidc_metrics_storage_set(server_rec *s, const char *value) {
	char *p = _oidc_metrics_shm_json();
	if (value) {
		apr_size_t n = _oidc_strlen(value) + 1;
		if (n > _oidc_metrics_shm_size(s)) {
			apr_atomic_inc32(&_oidc_metrics_shm_hdr()->flush_errors);
			oidc_serror(s,
				    "json value too large: set or increase " OIDCMetricsCacheJsonMax
				    " (or system environment variable %s) to a value "
				    "larger than %" APR_SIZE_T_FMT,
				    OIDC_METRICS_CACHE_JSON_MAX_ENV_VAR, _oidc_metrics_shm_size(s));
		} else {
			_oidc_memcpy(p, value, n);
		}
	} else {
		*p = 0;
	}
}

/*
 * parse a string into a JSON object in a server_rec context
 */
static oidc_json_t *oidc_metrics_json_parse_s(server_rec *s, apr_pool_t *pool, const char *s_json) {
	char *s_err = NULL;
	oidc_json_t *json = oidc_metrics_json_load(pool, s_json, &s_err);
	if (json == NULL)
		oidc_serror(s, "JSON parsing failed: %s", s_err);
	return json;
}

/*
 * recursively reset all integer leaf values within a JSON object tree to 0
 */
static void oidc_metrics_reset_integer_tree(oidc_json_t *json) {
	void *iter = oidc_json_object_iter(json);
	while (iter) {
		oidc_json_t *value = oidc_json_object_iter_value(iter);
		if (oidc_json_is_integer(value))
			oidc_json_integer_set(value, 0);
		else if (oidc_json_is_object(value))
			oidc_metrics_reset_integer_tree(value);
		iter = oidc_json_object_iter_next(json, iter);
	}
}

/*
 * reset a single timings entry (buckets, sum, count) to 0
 */
static void oidc_metrics_reset_timer(oidc_json_t *j_entry) {
	for (int i = 0; i < OIDC_METRICS_BUCKET_NUM; i++)
		oidc_json_object_set_new(j_entry, oidc_metrics_buckets[i].name, oidc_json_integer(0));
	oidc_json_object_set_new(j_entry, OIDC_METRICS_SUM, oidc_json_integer(0));
	oidc_json_object_set_new(j_entry, OIDC_METRICS_COUNT, oidc_json_integer(0));
}

/*
 * reset all counter and timer entries for a single server in the JSON data
 */
static void oidc_metrics_reset_server(const oidc_json_t *j_server) {
	oidc_json_t *j_entries = NULL;
	void *iter = NULL;

	j_entries = oidc_json_object_get(j_server, OIDC_METRICS_COUNTERS);
	if (j_entries)
		oidc_metrics_reset_integer_tree(j_entries);

	j_entries = oidc_json_object_get(j_server, OIDC_METRICS_TIMINGS);
	iter = oidc_json_object_iter(j_entries);
	while (iter) {
		oidc_metrics_reset_timer(oidc_json_object_iter_value(iter));
		iter = oidc_json_object_iter_next(j_entries, iter);
	}
}

/*
 * reset the serialized (global) metrics data in shared memory
 */
void oidc_metrics_storage_reset(server_rec *s, apr_pool_t *pool) {
	const char *s_json = NULL;
	oidc_json_t *json = NULL;
	void *iter = NULL;

	/* get the global stringified JSON metrics */
	s_json = oidc_metrics_storage_get(s, pool);

	/* parse the metrics string to JSON */
	json = oidc_metrics_json_parse_s(s, pool, s_json);
	if (json == NULL)
		json = oidc_json_object();

	iter = oidc_json_object_iter(json);
	while (iter) {
		oidc_metrics_reset_server(oidc_json_object_iter_value(iter));
		iter = oidc_json_object_iter_next(json, iter);
	}

	/* serialize the metrics data, preserve order is required for Prometheus */
	s_json = oidc_json_encode(pool, json, OIDC_JSON_COMPACT | OIDC_JSON_PRESERVE_ORDER);

	/* free the JSON data */
	oidc_json_decref(json);

	/* store the serialized metrics data in shared memory */
	_oidc_metrics_storage_set(s, s_json);
}

/*
 * create a new timings entry in the collected JSON data
 */
static oidc_json_t *oidc_metrics_timings_new(const oidc_metrics_timing_t *timing) {
	oidc_json_t *entry = oidc_json_object();
	for (int i = 0; i < OIDC_METRICS_BUCKET_NUM; i++)
		oidc_json_object_set_new(entry, oidc_metrics_buckets[i].name, oidc_json_integer(timing->buckets[i]));
	/* the sum is kept in microseconds so the _seconds Prometheus family is exact; the
	 * (documented) json format converts to milliseconds at presentation time */
	oidc_json_object_set_new(entry, OIDC_METRICS_SUM, oidc_json_integer(timing->sum));
	oidc_json_object_set_new(entry, OIDC_METRICS_COUNT, oidc_json_integer(timing->count));
	return entry;
}

/*
 * update an entry in the collected JSON data
 */
static void oidc_metrics_timings_update(server_rec *s, const oidc_json_t *entry, const oidc_metrics_timing_t *timing) {
	oidc_json_t *j_member = NULL;
	oidc_json_int_t n = 0;
	oidc_json_int_t v = 0;

	/* every member gets the same overflow reset as the sum: none is ever close to the maximum unless the shared
	 * memory segment was corrupted, but the addition would then overflow a signed integer */
	for (int i = 0; i < OIDC_METRICS_BUCKET_NUM; i++) {
		j_member = oidc_json_object_get(entry, oidc_metrics_buckets[i].name);
		n = oidc_json_integer_value(j_member);
		if (oidc_metrics_would_overflow(s, n, timing->buckets[i]))
			n = 0;
		oidc_json_integer_set(j_member, n + timing->buckets[i]);
	}

	j_member = oidc_json_object_get(entry, OIDC_METRICS_SUM);
	n = oidc_json_integer_value(j_member);

	/* microseconds, matching oidc_metrics_timings_new */
	v = timing->sum;
	if (oidc_metrics_would_overflow(s, n, v))
		n = 0;

	oidc_json_integer_set(j_member, n + v);

	j_member = oidc_json_object_get(entry, OIDC_METRICS_COUNT);
	n = oidc_json_integer_value(j_member);
	if (oidc_metrics_would_overflow(s, n, timing->count))
		n = 0;
	oidc_json_integer_set(j_member, n + timing->count);
}

/*
 * true when a counter's local values include any other than the default (no value)
 */
static apr_byte_t oidc_metrics_counter_has_values(apr_hash_t *htable) {
	const char *value = NULL;
	for (apr_hash_index_t *hi = apr_hash_first(NULL, htable); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&value, NULL, NULL);
		if (_oidc_strcmp(value, OIDC_METRICS_VALUE_DEFAULT) != 0)
			return TRUE;
	}
	return FALSE;
}

/*
 * create a new counter entry in the collected JSON data: a counter only ever recorded without a value is a plain
 * integer, one recorded with values is an object keyed by value, which keeps any count recorded without a value
 * under the default key; the same counter can be recorded both ways, e.g. a claim that is empty for one user and
 * not for another, or an error counter labeled with a failure reason only when one was recorded
 */
static oidc_json_t *oidc_metrics_counter_new(apr_hash_t *htable) {
	oidc_metrics_counter_t *counter = NULL;
	const char *value = NULL;
	oidc_json_t *j_values = NULL;

	if (oidc_metrics_counter_has_values(htable) == FALSE) {
		counter = apr_hash_get(htable, OIDC_METRICS_VALUE_DEFAULT, APR_HASH_KEY_STRING);
		return oidc_json_integer(counter ? counter->count : 0);
	}

	j_values = oidc_json_object();
	for (apr_hash_index_t *hi = apr_hash_first(NULL, htable); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&value, NULL, (void **)&counter);
		oidc_json_object_set_new(j_values, value, oidc_json_integer(counter->count));
	}
	return j_values;
}

/*
 * update a counter entry in the collected JSON data
 */
static void oidc_metrics_counter_update(server_rec *s, oidc_json_t *j_counter, apr_hash_t *htable) {
	oidc_json_int_t v = 0;
	oidc_metrics_counter_t *counter = NULL;
	char *value = NULL;
	oidc_json_t *j_value = NULL;
	for (apr_hash_index_t *hi = apr_hash_first(NULL, htable); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&value, NULL, (void **)&counter);
		/* the default value is the counter itself only while it is an integer (oidc_metrics_counter_new) */
		if (oidc_json_is_integer(j_counter) && (_oidc_strcmp(value, OIDC_METRICS_VALUE_DEFAULT) == 0)) {
			j_value = j_counter;
		} else {
			j_value = oidc_json_object_get(j_counter, value);
			if (j_value == NULL) {
				oidc_json_object_set_new(j_counter, value, oidc_json_integer(counter->count));
				continue;
			}
		}
		v = oidc_json_integer_value(j_value);
		if (oidc_metrics_would_overflow(s, v, counter->count))
			v = 0;
		oidc_json_integer_set(j_value, v + counter->count);
	}
}

/*
 * get or create the vhost entry in the global metrics
 */
static oidc_json_t *oidc_metrics_server_get(oidc_json_t *json, const char *name) {
	oidc_json_t *j_server = oidc_json_object_get(json, name);
	if (j_server == NULL) {
		j_server = oidc_json_object();
		oidc_json_object_set_new(j_server, OIDC_METRICS_COUNTERS, oidc_json_object());
		oidc_json_object_set_new(j_server, OIDC_METRICS_TIMINGS, oidc_json_object());
		oidc_json_object_set_new(json, name, j_server);
	}
	return j_server;
}

/*
 * update an existing counter under parent[key] or create a new one from counter_hash
 */
static void oidc_metrics_counter_set_or_update(server_rec *s, oidc_json_t *parent, const char *key,
					       apr_hash_t *counter_hash) {
	oidc_json_t *j_counter = oidc_json_object_get(parent, key);
	oidc_json_t *j_values = NULL;

	if (j_counter == NULL) {
		oidc_json_object_set_new(parent, key, oidc_metrics_counter_new(counter_hash));
		return;
	}

	/* a counter so far only recorded without a value now has values too: turn it into an object that keeps the
	 * count so far under the default key */
	if (oidc_json_is_integer(j_counter) && (oidc_metrics_counter_has_values(counter_hash) == TRUE)) {
		j_values = oidc_json_object();
		oidc_json_object_set(j_values, OIDC_METRICS_VALUE_DEFAULT, j_counter);
		oidc_json_object_set_new(parent, key, j_values);
		j_counter = j_values;
	}

	oidc_metrics_counter_update(s, j_counter, counter_hash);
}

/*
 * merge a single local counter entry into the global counters object;
 * keys of the form "class.name" are nested as j_counters[class][name]
 */
static void oidc_metrics_store_counter_entry(server_rec *s, apr_pool_t *pool, oidc_json_t *j_counters, const char *key,
					     apr_hash_t *counter_hash) {
	const char *class_name = apr_pstrdup(pool, key);
	char *name = _oidc_strstr(class_name, ".");
	oidc_json_t *j_names = NULL;

	if (name == NULL) {
		oidc_metrics_counter_set_or_update(s, j_counters, class_name, counter_hash);
		return;
	}

	*name++ = '\0';
	j_names = oidc_json_object_get(j_counters, class_name);
	if (j_names == NULL) {
		j_names = oidc_json_object();
		oidc_json_object_set_new(j_names, name, oidc_metrics_counter_new(counter_hash));
		oidc_json_object_set_new(j_counters, class_name, j_names);
		return;
	}

	oidc_metrics_counter_set_or_update(s, j_names, name, counter_hash);
}

/*
 * merge all locally collected counters into the global JSON
 */
static void oidc_metrics_store_counters(server_rec *s, apr_pool_t *pool, oidc_json_t *json, apr_hash_t *counters) {
	const char *name = NULL;
	const char *key = NULL;
	apr_hash_t *server_hash = NULL;
	apr_hash_t *counter_hash = NULL;
	oidc_json_t *j_counters = NULL;

	for (apr_hash_index_t *hi1 = apr_hash_first(NULL, counters); hi1; hi1 = apr_hash_next(hi1)) {
		apr_hash_this(hi1, (const void **)&name, NULL, (void **)&server_hash);
		j_counters = oidc_json_object_get(oidc_metrics_server_get(json, name), OIDC_METRICS_COUNTERS);
		for (apr_hash_index_t *hi2 = apr_hash_first(NULL, server_hash); hi2; hi2 = apr_hash_next(hi2)) {
			apr_hash_this(hi2, (const void **)&key, NULL, (void **)&counter_hash);
			oidc_metrics_store_counter_entry(s, pool, j_counters, key, counter_hash);
		}
	}
}

/*
 * merge all locally collected timings into the global JSON
 */
static void oidc_metrics_store_timings(server_rec *s, oidc_json_t *json, apr_hash_t *timings) {
	const char *name = NULL;
	const char *key = NULL;
	apr_hash_t *server_hash = NULL;
	oidc_metrics_timing_t *timing = NULL;
	oidc_json_t *j_timings = NULL;
	const oidc_json_t *j_timer = NULL;

	for (apr_hash_index_t *hi1 = apr_hash_first(NULL, timings); hi1; hi1 = apr_hash_next(hi1)) {
		apr_hash_this(hi1, (const void **)&name, NULL, (void **)&server_hash);
		j_timings = oidc_json_object_get(oidc_metrics_server_get(json, name), OIDC_METRICS_TIMINGS);
		for (apr_hash_index_t *hi2 = apr_hash_first(NULL, server_hash); hi2; hi2 = apr_hash_next(hi2)) {
			apr_hash_this(hi2, (const void **)&key, NULL, (void **)&timing);
			j_timer = oidc_json_object_get(j_timings, key);
			if (j_timer != NULL)
				oidc_metrics_timings_update(s, j_timer, timing);
			else
				oidc_json_object_set_new(j_timings, key, oidc_metrics_timings_new(timing));
		}
	}
}

/*
 * flush the locally gathered metrics data into the global data kept in shared memory
 */
static apr_byte_t oidc_metrics_store(server_rec *s, oidc_cache_mutex_t *mutex, const oidc_metrics_t *local) {
	const char *s_json = NULL;
	oidc_json_t *json = NULL;
	apr_pool_t *pool = NULL;

	if ((apr_hash_count(local->counters) == 0) && (apr_hash_count(local->timings) == 0))
		return TRUE;

	/* everything below is scratch: the whole document is read, re-serialized and copied
	 * into shared memory on every flush, so it must not come from the process pool,
	 * which is never cleared for the lifetime of the server */
	if (apr_pool_create(&pool, s->process->pool) != APR_SUCCESS) {
		oidc_serror(s, "apr_pool_create failed: cannot flush metrics");
		return FALSE;
	}

	/* lock the shared memory for other processes */
	if (oidc_cache_mutex_lock(pool, s, mutex) == FALSE) {
		apr_pool_destroy(pool);
		return FALSE;
	}

	/* get the global stringified JSON metrics */
	s_json = oidc_metrics_storage_get(s, pool);

	/* parse the metrics string to JSON */
	json = oidc_metrics_json_parse_s(s, pool, s_json);
	if (json == NULL)
		json = oidc_json_object();

	oidc_metrics_store_counters(s, pool, json, local->counters);
	oidc_metrics_store_timings(s, json, local->timings);

	/* serialize the metrics data, preserve order is required for Prometheus */
	s_json = oidc_json_encode(pool, json, OIDC_JSON_COMPACT | OIDC_JSON_PRESERVE_ORDER);

	/* free the JSON data */
	oidc_json_decref(json);

	/* store the serialized metrics data in shared memory */
	_oidc_metrics_storage_set(s, s_json);

	/* unlock the shared memory for other processes; the transfer already completed, so an unlock
	 * failure (logged by the mutex layer) still reports the data as consumed and a later cycle
	 * cannot double-count it */
	(void)oidc_cache_mutex_unlock(pool, s, mutex);

	apr_pool_destroy(pool);
	return TRUE;
}

apr_byte_t oidc_metrics_storage_flush(server_rec *s, oidc_cache_mutex_t *mutex, const oidc_metrics_t *local) {
	if (!oidc_metrics_store(s, mutex, local))
		return FALSE;
	/* An empty collection also counts as a completed cycle. */
	apr_atomic_set32(&_oidc_metrics_shm_hdr()->last_flush, (apr_uint32_t)apr_time_sec(apr_time_now()));
	return TRUE;
}
