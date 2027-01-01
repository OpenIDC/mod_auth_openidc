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

#ifndef _MOD_AUTH_OPENIDC_METRICS_INTERNAL_H_
#define _MOD_AUTH_OPENIDC_METRICS_INTERNAL_H_

#include "const.h"
#include "json.h"
#include "metrics/metrics.h"
#include "types.h"

typedef struct oidc_metrics_t {
	apr_pool_t *pool;
	apr_hash_t *counters;
	apr_hash_t *timings;
} oidc_metrics_t;

// NB: "label" is the millisecond le= label of the legacy (deprecated) Prometheus families,
//     "label_seconds" the seconds le= label of the idiomatic _seconds families
typedef struct oidc_metrics_bucket_t {
	const char *name;
	const char *label;
	const char *label_seconds;
	apr_time_t threshold;
} oidc_metrics_bucket_t;

extern const oidc_metrics_bucket_t oidc_metrics_buckets[];
#define OIDC_METRICS_BUCKET_NUM 13

// single counter container
typedef struct oidc_metrics_counter_t {
	oidc_json_int_t count;
} oidc_metrics_counter_t;

// single timing stats container
typedef struct oidc_metrics_timing_t {
	oidc_json_int_t buckets[OIDC_METRICS_BUCKET_NUM];
	apr_time_t sum;
	oidc_json_int_t count;
} oidc_metrics_timing_t;

// NB: matters for Prometheus formatting
#define OIDC_METRICS_SUM "sum"
#define OIDC_METRICS_COUNT "count"

#define OIDC_METRICS_TIMINGS "timings"
#define OIDC_METRICS_COUNTERS "counters"

#define OIDC_METRICS_VALUE_DEFAULT "_"

/* The process lock protects the local tables throughout a flush. Storage takes the global lock second. */
apr_byte_t oidc_metrics_flush(server_rec *s);
apr_status_t oidc_metrics_thread_start(apr_pool_t *pool, server_rec *s);
void oidc_metrics_thread_stop(server_rec *s);

apr_byte_t oidc_metrics_storage_initialized(void);
apr_byte_t oidc_metrics_storage_create(server_rec *s);
void oidc_metrics_storage_cleanup(apr_byte_t is_parent);
apr_byte_t oidc_metrics_storage_flush(server_rec *s, oidc_cache_mutex_t *mutex, const oidc_metrics_t *local);
apr_uint32_t oidc_metrics_storage_flush_errors(void);
apr_uint32_t oidc_metrics_storage_last_flush(void);

/* Both require the global lock. The snapshot belongs to pool and survives unlocking. */
char *oidc_metrics_storage_get(server_rec *s, apr_pool_t *pool);
void oidc_metrics_storage_reset(server_rec *s, apr_pool_t *pool);

/* Both parsers return a new reference, including for an empty snapshot. */
oidc_json_t *oidc_metrics_json_load(apr_pool_t *pool, const char *s_json, char **s_err);
oidc_json_t *oidc_metrics_json_parse_r(request_rec *r, const char *s_json);
int oidc_metrics_json_send(request_rec *r, const char *s_json);
int oidc_metrics_json_send_internal(request_rec *r, const char *s_json);
int oidc_metrics_status_send(request_rec *r, const char *s_json);
int oidc_metrics_prometheus_send(request_rec *r, const char *s_json);

/*
 * retrieve environment variable integer with default setting
 */
static inline int oidc_metrics_get_env_int(const char *name, int dval) {
	return _oidc_str_to_int(getenv(name), dval);
}

/*
 * convert a Jansson number to a string: apr_psprintf does not understand OIDC_JSON_INT_FORMAT
 * ("%lld"), APR spells a 64-bit integer as APR_INT64_T_FMT, and oidc_json_int_t is at most 64
 * bits wide
 */
static inline char *oidc_metrics_int_to_string(apr_pool_t *pool, oidc_json_int_t n) {
	return apr_psprintf(pool, "%" APR_INT64_T_FMT, (apr_int64_t)n);
}

#define OIDC_METRICS_INT_MAX OIDC_JSON_INT_MAX

/*
 * check Jansson specific integer/long number overrun; add is never negative, and a negative cur (which only a
 * corrupted shared memory segment can hold) cannot overflow by adding it, while MAX - cur itself would
 */
static inline int oidc_metrics_would_overflow(server_rec *s, oidc_json_int_t cur, oidc_json_int_t add) {
	if ((cur > 0) && (add > (OIDC_METRICS_INT_MAX - cur))) {
		oidc_swarn(s,
			   "reset metrics since the size (%s) of the integer value would be larger than the "
			   "JSON/libjansson maximum "
			   "(%s)",
			   oidc_metrics_int_to_string(s->process->pool, add),
			   oidc_metrics_int_to_string(s->process->pool, OIDC_METRICS_INT_MAX));
		return 1;
	}
	return 0;
}

/*
 * look up the info table entry for the enum type in a "<type>[.<name>]" key: the keys come out of the
 * JSON in the shared memory segment that this module writes itself, but a corrupted or stale segment
 * (or a key that does not parse) must not turn into an out-of-bounds index into the info tables, so
 * the type is checked against the table size right where it indexes it; NULL for a key that does not
 * name a type this build knows, which the callers skip
 */
static inline const oidc_metrics_counter_info_t *oidc_metrics_counter_info(const char *key) {
	unsigned int type = 0;
	if ((key == NULL) || (sscanf(key, "%u", &type) != 1) || (type >= OM_NUMBER_OF_COUNTERS))
		return NULL;
	return &_oidc_metrics_counters_info[type];
}

static inline const oidc_metrics_timing_info_t *oidc_metrics_timing_info(const char *key) {
	unsigned int type = 0;
	if ((key == NULL) || (sscanf(key, "%u", &type) != 1) || (type >= OM_NUMBER_OF_TIMINGS))
		return NULL;
	return &_oidc_metrics_timings_info[type];
}

/*
 * the "class.metric" name of a counter, from its info table entry
 */
static inline char *oidc_metrics_counter_name(apr_pool_t *pool, const oidc_metrics_counter_info_t *info) {
	return apr_psprintf(pool, "%s.%s", info->class_name, info->metric_name);
}

/*
 * the "class.metric" name of a timing, from its info table entry
 */
static inline char *oidc_metrics_timing_name(apr_pool_t *pool, const oidc_metrics_timing_info_t *info) {
	return apr_psprintf(pool, "%s.%s", info->class_name, info->metric_name);
}

#endif
