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

#include "http/http.h"
#include "metrics/internal.h"
#include <apr_lib.h>

/*
 * return the bucket table entry for a JSON bucket key
 */
static const oidc_metrics_bucket_t *oidc_metrics_prometheus_bucket_get(const char *json_name) {
	for (int i = 0; i < OIDC_METRICS_BUCKET_NUM; i++)
		if (_oidc_strcmp(oidc_metrics_buckets[i].name, json_name) == 0)
			return &oidc_metrics_buckets[i];
	return NULL;
}

#define OIDC_METRICS_PROMETHEUS_PREFIX "oidc"

/*
 * normalize a metric name to something that Prometheus accepts
 */
static const char *oidc_metric_prometheus_normalize_name(apr_pool_t *pool, const char *name) {
	char *label = apr_psprintf(pool, "%s", name);
	for (size_t i = 0; i < _oidc_strlen(label); i++)
		if (apr_isalnum(label[i]) == 0)
			label[i] = '_';
	return apr_psprintf(pool, "%s_%s", OIDC_METRICS_PROMETHEUS_PREFIX, label);
}

/* Escape a Prometheus text-format label value: backslash, quote and LF are special. */
static const char *oidc_metrics_prometheus_escape_label(apr_pool_t *pool, const char *value) {
	apr_size_t len = _oidc_strlen(value);
	char *result = apr_palloc(pool, (len * 2) + 1);
	char *dst = result;

	for (const char *src = value; *src != '\0'; src++) {
		switch (*src) {
		case '\\':
		case '"':
			*dst++ = '\\';
			*dst++ = *src;
			break;
		case '\n':
			*dst++ = '\\';
			*dst++ = 'n';
			break;
		default:
			*dst++ = *src;
			break;
		}
	}
	*dst = '\0';
	return result;
}

#define OIDC_METRICS_PROMETHEUS_CONTENT_TYPE "text/plain; version=0.0.4"

#define OIDC_METRICS_PROMETHEUS_SERVER "server_name"
#define OIDC_METRICS_PROMETHEUS_BUCKET "bucket"
#define OIDC_METRICS_PROMETHEUS_VALUE "value"
#define OIDC_METRICS_PROMETHEUS_NAME "name"

// loop context for Prometheus output: the output lines, joined once at the end; appending every line to the text
// accumulated so far would copy all of it again for each line, i.e. take time and memory quadratic in the number of
// lines, which grows with every distinct label value recorded
typedef struct oidc_metric_prometheus_callback_ctx_t {
	apr_array_header_t *lines;
	apr_pool_t *pool;
} oidc_metric_prometheus_callback_ctx_t;

/*
 * append per-(name, value) label-pair lines for a single key under a server's counter
 */
static void oidc_metrics_prometheus_counter_named(apr_pool_t *pool, apr_array_header_t *lines, const char *s_start,
						  const char *s_key, oidc_json_t *j_value) {
	void *iter = oidc_json_object_iter(j_value);
	while (iter) {
		const char *s_value = oidc_json_object_iter_key(iter);
		APR_ARRAY_PUSH(lines, const char *) = apr_psprintf(
		    pool, "%s,%s=\"%s\",%s=\"%s\"} %s\n", s_start, OIDC_METRICS_PROMETHEUS_NAME,
		    oidc_metrics_prometheus_escape_label(pool, s_key), OIDC_METRICS_PROMETHEUS_VALUE,
		    oidc_metrics_prometheus_escape_label(pool, s_value),
		    oidc_metrics_int_to_string(pool, oidc_json_integer_value(oidc_json_object_iter_value(iter))));
		iter = oidc_json_object_iter_next(j_value, iter);
	}
}

/*
 * append per-key lines for one server's counter dict; integer entries are value-labeled, sub-dict
 * entries are delegated to oidc_metrics_prometheus_counter_named for name+value labeling
 */
static void oidc_metrics_prometheus_counter_keyed(apr_pool_t *pool, apr_array_header_t *lines, const char *s_start,
						  oidc_json_t *j_counter) {
	void *iter = oidc_json_object_iter(j_counter);
	while (iter) {
		const char *s_key = oidc_json_object_iter_key(iter);
		oidc_json_t *j_value = oidc_json_object_iter_value(iter);
		if (oidc_json_is_integer(j_value))
			APR_ARRAY_PUSH(lines, const char *) =
			    apr_psprintf(pool, "%s,%s=\"%s\"} %s\n", s_start, OIDC_METRICS_PROMETHEUS_VALUE,
					 oidc_metrics_prometheus_escape_label(pool, s_key),
					 oidc_metrics_int_to_string(pool, oidc_json_integer_value(j_value)));
		else
			oidc_metrics_prometheus_counter_named(pool, lines, s_start, s_key, j_value);
		iter = oidc_json_object_iter_next(j_counter, iter);
	}
}

/*
 * loop function for converting counter metrics to Prometheus output
 */
static int oidc_metrics_prometheus_counters(oidc_metric_prometheus_callback_ctx_t *ctx, const char *key,
					    oidc_json_t *value) {
	oidc_json_t *o_counter = value;
	const oidc_metrics_counter_info_t *info = oidc_metrics_counter_info(key);
	const char *s_label = NULL;

	/* NB: this callback owns the per-type object that oidc_metrics_prometheus_convert created, even one it skips */
	if (info == NULL) {
		oidc_json_decref(o_counter);
		return 1;
	}

	s_label = oidc_metric_prometheus_normalize_name(ctx->pool, oidc_metrics_counter_name(ctx->pool, info));
	APR_ARRAY_PUSH(ctx->lines, const char *) =
	    apr_psprintf(ctx->pool, "# HELP %s The number of %s.\n# TYPE %s counter\n", s_label, info->desc, s_label);

	void *iter = oidc_json_object_iter(o_counter);
	while (iter) {
		const char *s_server = oidc_json_object_iter_key(iter);
		oidc_json_t *j_counter = oidc_json_object_iter_value(iter);
		const char *s_start = apr_psprintf(ctx->pool, "%s{%s=\"%s\"", s_label, OIDC_METRICS_PROMETHEUS_SERVER,
						   oidc_metrics_prometheus_escape_label(ctx->pool, s_server));
		if (oidc_json_is_integer(j_counter))
			APR_ARRAY_PUSH(ctx->lines, const char *) =
			    apr_psprintf(ctx->pool, "%s} %s\n", s_start,
					 oidc_metrics_int_to_string(ctx->pool, oidc_json_integer_value(j_counter)));
		else
			oidc_metrics_prometheus_counter_keyed(ctx->pool, ctx->lines, s_start, j_counter);
		iter = oidc_json_object_iter_next(o_counter, iter);
	}
	APR_ARRAY_PUSH(ctx->lines, const char *) = "\n";
	oidc_json_decref(o_counter);
	return 1;
}

/*
 * loop function for converting timing metrics to Prometheus output
 */

static int oidc_metrics_prometheus_timings(oidc_metric_prometheus_callback_ctx_t *ctx, const char *key,
					   oidc_json_t *value) {
	const char *s_server = NULL;
	const char *s_key = NULL;
	const oidc_metrics_bucket_t *bucket = NULL;
	oidc_json_t *j_timing = NULL;
	const oidc_json_t *j_member = NULL;
	oidc_json_t *o_timer = value;
	oidc_json_int_t v = 0;
	const oidc_metrics_timing_info_t *info = oidc_metrics_timing_info(key);
	const char *s_label = NULL;
	apr_array_header_t *s_text = NULL;
	apr_array_header_t *s_secs = NULL;

	/* NB: owns the per-type object, as in oidc_metrics_prometheus_counters */
	if (info == NULL) {
		oidc_json_decref(o_timer);
		return 1;
	}

	s_label = oidc_metric_prometheus_normalize_name(ctx->pool, oidc_metrics_timing_name(ctx->pool, info));
	/* the unsuffixed millisecond family is deprecated as of 2.4.20.4 in favor of the
	 * Prometheus-idiomatic _seconds family emitted alongside it below, and will be
	 * removed in a future release */
	s_text = apr_array_make(ctx->pool, 16, sizeof(const char *));
	s_secs = apr_array_make(ctx->pool, 16, sizeof(const char *));
	APR_ARRAY_PUSH(s_text, const char *) = apr_psprintf(
	    ctx->pool, "# HELP %s A histogram of %s.\n# TYPE %s histogram\n", s_label, info->desc, s_label);
	APR_ARRAY_PUSH(s_secs, const char *) =
	    apr_psprintf(ctx->pool, "# HELP %s_seconds A histogram of %s in seconds.\n# TYPE %s_seconds histogram\n",
			 s_label, info->desc, s_label);

	void *iter1 = oidc_json_object_iter(o_timer);
	while (iter1) {
		s_server = oidc_json_object_iter_key(iter1);
		const char *s_server_escaped = oidc_metrics_prometheus_escape_label(ctx->pool, s_server);
		j_timing = oidc_json_object_iter_value(iter1);
		void *iter3 = oidc_json_object_iter(j_timing);
		while (iter3) {
			s_key = oidc_json_object_iter_key(iter3);
			j_member = oidc_json_object_iter_value(iter3);
			v = oidc_json_integer_value(j_member);
			bucket = oidc_metrics_prometheus_bucket_get(s_key);
			if (bucket != NULL) {
				APR_ARRAY_PUSH(s_text, const char *) = apr_psprintf(
				    ctx->pool, "%s_%s{%s,%s=\"%s\"} %s\n", s_label, OIDC_METRICS_PROMETHEUS_BUCKET,
				    bucket->label, OIDC_METRICS_PROMETHEUS_SERVER, s_server_escaped,
				    oidc_metrics_int_to_string(ctx->pool, v));
				APR_ARRAY_PUSH(s_secs, const char *) =
				    apr_psprintf(ctx->pool, "%s_seconds_%s{%s,%s=\"%s\"} %s\n", s_label,
						 OIDC_METRICS_PROMETHEUS_BUCKET, bucket->label_seconds,
						 OIDC_METRICS_PROMETHEUS_SERVER, s_server_escaped,
						 oidc_metrics_int_to_string(ctx->pool, v));
			} else if (_oidc_strcmp(s_key, OIDC_METRICS_SUM) == 0) {
				/* the sum is kept in microseconds in shared memory: truncate to
				 * milliseconds for the legacy family, exact seconds for _seconds */
				APR_ARRAY_PUSH(s_text, const char *) = apr_psprintf(
				    ctx->pool, "%s_%s{%s=\"%s\"} %s\n", s_label, s_key, OIDC_METRICS_PROMETHEUS_SERVER,
				    s_server_escaped, oidc_metrics_int_to_string(ctx->pool, v / 1000));
				APR_ARRAY_PUSH(s_secs, const char *) = apr_psprintf(
				    ctx->pool, "%s_seconds_%s{%s=\"%s\"} %.6f\n", s_label, s_key,
				    OIDC_METRICS_PROMETHEUS_SERVER, s_server_escaped, (double)v / 1000000.0);
			} else {
				APR_ARRAY_PUSH(s_text, const char *) = apr_psprintf(
				    ctx->pool, "%s_%s{%s=\"%s\"} %s\n", s_label, s_key, OIDC_METRICS_PROMETHEUS_SERVER,
				    s_server_escaped, oidc_metrics_int_to_string(ctx->pool, v));
				APR_ARRAY_PUSH(s_secs, const char *) =
				    apr_psprintf(ctx->pool, "%s_seconds_%s{%s=\"%s\"} %s\n", s_label, s_key,
						 OIDC_METRICS_PROMETHEUS_SERVER, s_server_escaped,
						 oidc_metrics_int_to_string(ctx->pool, v));
			}
			iter3 = oidc_json_object_iter_next(j_timing, iter3);
		}
		iter1 = oidc_json_object_iter_next(o_timer, iter1);
	}
	apr_array_cat(ctx->lines, s_text);
	APR_ARRAY_PUSH(ctx->lines, const char *) = "\n";
	apr_array_cat(ctx->lines, s_secs);
	APR_ARRAY_PUSH(ctx->lines, const char *) = "\n";
	oidc_json_decref(o_timer);
	return 1;
}

/*
 * take a list of metrics from a server indexed list and add it to a type indexed list
 */
static void oidc_metrics_prometheus_convert(apr_hash_t *hash, const char *server, oidc_json_t *list) {
	const char *type = NULL;
	oidc_json_t *src = NULL;
	oidc_json_t *dst = NULL;
	void *iter = oidc_json_object_iter(list);
	while (iter) {
		type = oidc_json_object_iter_key(iter);
		src = oidc_json_object_iter_value(iter);
		dst = (oidc_json_t *)apr_hash_get(hash, type, APR_HASH_KEY_STRING);
		if (dst) {
			oidc_json_object_set(dst, server, src);
		} else {
			dst = oidc_json_object();
			oidc_json_object_set(dst, server, src);
			apr_hash_set(hash, type, APR_HASH_KEY_STRING, dst);
		}
		iter = oidc_json_object_iter_next(list, iter);
	}
}

/*
 * generate output in Prometheus formatting
 */
int oidc_metrics_prometheus_send(request_rec *r, const char *s_json) {
	oidc_json_t *json = NULL;
	const oidc_json_t *j_server = NULL;
	const char *s_server = NULL;
	apr_hash_t *t_counters = apr_hash_make(r->pool);
	apr_hash_t *t_timings = apr_hash_make(r->pool);
	apr_hash_index_t *hi = NULL;
	const char *name = NULL;
	void *value = NULL;

	/* start the output with the build info and the metrics subsystem's own health */
	const char *s_self = apr_psprintf(
	    r->pool,
	    "# HELP %s_build_info A metric with a constant '1' value labeled by the module build version.\n"
	    "# TYPE %s_build_info gauge\n"
	    "%s_build_info{version=\"%s\"} 1\n\n"
	    "# HELP %s_metrics_flush_errors The number of metrics flushes dropped because the JSON data outgrew the "
	    "shared memory segment.\n"
	    "# TYPE %s_metrics_flush_errors counter\n"
	    "%s_metrics_flush_errors %u\n\n"
	    "# HELP %s_metrics_last_flush_timestamp_seconds The Unix time of the last completed metrics flush cycle of "
	    "any server process.\n"
	    "# TYPE %s_metrics_last_flush_timestamp_seconds gauge\n"
	    "%s_metrics_last_flush_timestamp_seconds %u\n\n",
	    OIDC_METRICS_PROMETHEUS_PREFIX, OIDC_METRICS_PROMETHEUS_PREFIX, OIDC_METRICS_PROMETHEUS_PREFIX,
	    oidc_metrics_prometheus_escape_label(r->pool, NAMEVERSION), OIDC_METRICS_PROMETHEUS_PREFIX,
	    OIDC_METRICS_PROMETHEUS_PREFIX, OIDC_METRICS_PROMETHEUS_PREFIX, oidc_metrics_storage_flush_errors(),
	    OIDC_METRICS_PROMETHEUS_PREFIX, OIDC_METRICS_PROMETHEUS_PREFIX, OIDC_METRICS_PROMETHEUS_PREFIX,
	    oidc_metrics_storage_last_flush());

	oidc_metric_prometheus_callback_ctx_t ctx = {apr_array_make(r->pool, 64, sizeof(const char *)), r->pool};
	APR_ARRAY_PUSH(ctx.lines, const char *) = s_self;
	void *iter = NULL;

	/* parse the metrics string to JSON; when that fails, which is logged, what does not come from it is still sent
	 */
	json = oidc_metrics_json_parse_r(r, s_json);
	iter = (json != NULL) ? oidc_json_object_iter(json) : NULL;
	while (iter) {
		s_server = oidc_json_object_iter_key(iter);
		j_server = oidc_json_object_iter_value(iter);
		oidc_metrics_prometheus_convert(t_counters, s_server,
						oidc_json_object_get(j_server, OIDC_METRICS_COUNTERS));
		oidc_metrics_prometheus_convert(t_timings, s_server,
						oidc_json_object_get(j_server, OIDC_METRICS_TIMINGS));
		iter = oidc_json_object_iter_next(json, iter);
	}

	for (hi = apr_hash_first(r->pool, t_counters); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&name, NULL, &value);
		oidc_metrics_prometheus_counters(&ctx, name, value);
	}

	for (hi = apr_hash_first(r->pool, t_timings); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&name, NULL, &value);
		oidc_metrics_prometheus_timings(&ctx, name, value);
	}

	if (json != NULL)
		oidc_json_decref(json);

	const char *s_result = apr_array_pstrcat(r->pool, ctx.lines, 0);
	return oidc_http_send(r, s_result, _oidc_strlen(s_result), OIDC_METRICS_PROMETHEUS_CONTENT_TYPE, OK);
}
