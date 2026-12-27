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

#define OIDC_METRICS_JSON_CLASS_NAME "class"
#define OIDC_METRICS_JSON_METRIC_NAME "name"
#define OIDC_METRICS_JSON_DESC "desc"

/*
 * parse a string into a JSON object
 */
oidc_json_t *oidc_metrics_json_load(apr_pool_t *pool, const char *s_json, char **s_err) {
	oidc_json_t *json = NULL;
	if (s_json == NULL)
		s_json = "{}";
	oidc_json_parse(pool, s_json, 0, &json, s_err);
	return json;
}

/*
 * parse a string into a JSON object in the request_rec context
 */
oidc_json_t *oidc_metrics_json_parse_r(request_rec *r, const char *s_json) {
	char *s_err = NULL;
	oidc_json_t *json = oidc_metrics_json_load(r->pool, s_json, &s_err);
	if (json == NULL)
		oidc_error(r, "JSON parsing failed: %s", s_err);
	return json;
}

static void oidc_metrics_json_describe(oidc_json_t *entry, const char *class_name, const char *metric_name,
				       const char *desc) {
	oidc_json_object_set_new(entry, OIDC_METRICS_JSON_CLASS_NAME, oidc_json_string(class_name));
	oidc_json_object_set_new(entry, OIDC_METRICS_JSON_METRIC_NAME, oidc_json_string(metric_name));
	oidc_json_object_set_new(entry, OIDC_METRICS_JSON_DESC, oidc_json_string(desc));
}

static oidc_json_t *oidc_metrics_json_counters(apr_pool_t *pool, oidc_json_t *counters) {
	oidc_json_t *result = oidc_json_object();
	for (void *iter = oidc_json_object_iter(counters); iter; iter = oidc_json_object_iter_next(counters, iter)) {
		const oidc_metrics_counter_info_t *info = oidc_metrics_counter_info(oidc_json_object_iter_key(iter));
		if (info == NULL)
			continue;

		oidc_json_t *value = oidc_json_object_iter_value(iter);
		oidc_json_t *entry = oidc_json_object();
		if (oidc_json_is_integer(value))
			oidc_json_object_set(entry, OIDC_METRICS_COUNT, value);
		else
			oidc_json_object_set_new(entry, "values", oidc_json_deep_copy(value));
		oidc_metrics_json_describe(entry, info->class_name, info->metric_name, info->desc);
		oidc_json_object_set_new(result, oidc_metrics_counter_name(pool, info), entry);
	}
	return result;
}

static oidc_json_t *oidc_metrics_json_timings(apr_pool_t *pool, oidc_json_t *timings) {
	oidc_json_t *result = oidc_json_object();
	for (void *iter = oidc_json_object_iter(timings); iter; iter = oidc_json_object_iter_next(timings, iter)) {
		const oidc_metrics_timing_info_t *info = oidc_metrics_timing_info(oidc_json_object_iter_key(iter));
		if (info == NULL)
			continue;

		const oidc_json_t *value = oidc_json_object_iter_value(iter);
		oidc_json_t *entry = oidc_json_deep_copy(value);
		/* Shared memory stores microseconds. The JSON format reports milliseconds. */
		oidc_json_int_t sum = oidc_json_integer_value(oidc_json_object_get(value, OIDC_METRICS_SUM));
		oidc_json_object_set_new(entry, OIDC_METRICS_SUM, oidc_json_integer(sum / 1000));
		oidc_metrics_json_describe(entry, info->class_name, info->metric_name, info->desc);
		oidc_json_object_set_new(result, oidc_metrics_timing_name(pool, info), entry);
	}
	return result;
}

int oidc_metrics_json_send(request_rec *r, const char *s_json) {
	oidc_json_t *snapshot = oidc_metrics_json_parse_r(r, s_json);
	if (snapshot == NULL)
		return oidc_http_send(r, s_json, _oidc_strlen(s_json), OIDC_HTTP_CONTENT_TYPE_JSON, OK);

	oidc_json_t *result = oidc_json_object();
	for (void *iter = oidc_json_object_iter(snapshot); iter; iter = oidc_json_object_iter_next(snapshot, iter)) {
		const oidc_json_t *server = oidc_json_object_iter_value(iter);
		oidc_json_t *counters = oidc_json_object_get(server, OIDC_METRICS_COUNTERS);
		oidc_json_t *timings = oidc_json_object_get(server, OIDC_METRICS_TIMINGS);
		oidc_json_t *entry = oidc_json_object();
		oidc_json_object_set_new(entry, OIDC_METRICS_COUNTERS, oidc_metrics_json_counters(r->pool, counters));
		oidc_json_object_set_new(entry, OIDC_METRICS_TIMINGS, oidc_metrics_json_timings(r->pool, timings));
		oidc_json_object_set_new(result, oidc_json_object_iter_key(iter), entry);
	}

	const char *body = oidc_json_encode(r->pool, result, OIDC_JSON_COMPACT | OIDC_JSON_PRESERVE_ORDER);
	oidc_json_decref(result);
	oidc_json_decref(snapshot);
	return oidc_http_send(r, body, _oidc_strlen(body), OIDC_HTTP_CONTENT_TYPE_JSON, OK);
}

/*
 * dump the internal shared memory segment
 */
int oidc_metrics_json_send_internal(request_rec *r, const char *s_json) {
	if (s_json == NULL)
		return HTTP_NOT_FOUND;
	return oidc_http_send(r, s_json, _oidc_strlen(s_json), OIDC_HTTP_CONTENT_TYPE_JSON, OK);
}
