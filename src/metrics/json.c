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

/*
 * JSON with extended descriptions/names
 */
int oidc_metrics_json_send(request_rec *r, const char *s_json) {

	oidc_json_t *json = NULL;
	const oidc_json_t *j_server = NULL;
	oidc_json_t *j_timings = NULL;
	oidc_json_t *j_counters = NULL;
	const oidc_json_t *j_timing = NULL;
	oidc_json_t *j_counter = NULL;
	oidc_json_t *o_json = NULL;
	oidc_json_t *o_server = NULL;
	oidc_json_t *o_counters = NULL;
	oidc_json_t *o_counter = NULL;
	oidc_json_t *o_timings = NULL;
	oidc_json_t *o_timing = NULL;
	const char *s_server = NULL;
	const oidc_metrics_counter_info_t *c_info = NULL;
	const oidc_metrics_timing_info_t *t_info = NULL;
	void *i1 = NULL;
	void *i2 = NULL;

	/* parse the metrics string to JSON */
	json = oidc_metrics_json_parse_r(r, s_json);
	if (json == NULL)
		goto end;

	o_json = oidc_json_object();

	i1 = oidc_json_object_iter(json);
	while (i1) {
		s_server = oidc_json_object_iter_key(i1);
		j_server = oidc_json_object_iter_value(i1);

		o_server = oidc_json_object();
		oidc_json_object_set_new(o_json, s_server, o_server);

		j_counters = oidc_json_object_get(j_server, OIDC_METRICS_COUNTERS);
		o_counters = oidc_json_object();
		oidc_json_object_set_new(o_server, OIDC_METRICS_COUNTERS, o_counters);

		i2 = oidc_json_object_iter(j_counters);
		while (i2) {
			c_info = oidc_metrics_counter_info(oidc_json_object_iter_key(i2));
			if (c_info == NULL) {
				/* not a counter this build knows: skip it rather than index past the info table */
				i2 = oidc_json_object_iter_next(j_counters, i2);
				continue;
			}
			j_counter = oidc_json_object_iter_value(i2);
			o_counter = oidc_json_object();
			if (oidc_json_is_integer(j_counter))
				oidc_json_object_set(o_counter, "count", j_counter);
			else
				oidc_json_object_set_new(o_counter, "values", oidc_json_deep_copy(j_counter));
			oidc_json_object_set_new(o_counter, OIDC_METRICS_JSON_CLASS_NAME,
						 oidc_json_string(c_info->class_name));
			oidc_json_object_set_new(o_counter, OIDC_METRICS_JSON_METRIC_NAME,
						 oidc_json_string(c_info->metric_name));
			oidc_json_object_set_new(o_counter, OIDC_METRICS_JSON_DESC, oidc_json_string(c_info->desc));
			oidc_json_object_set_new(o_counters, oidc_metrics_counter_name(r->pool, c_info), o_counter);
			i2 = oidc_json_object_iter_next(j_counters, i2);
		}

		j_timings = oidc_json_object_get(j_server, OIDC_METRICS_TIMINGS);
		o_timings = oidc_json_object();
		oidc_json_object_set_new(o_server, OIDC_METRICS_TIMINGS, o_timings);

		i2 = oidc_json_object_iter(j_timings);
		while (i2) {
			t_info = oidc_metrics_timing_info(oidc_json_object_iter_key(i2));
			if (t_info == NULL) {
				i2 = oidc_json_object_iter_next(j_timings, i2);
				continue;
			}
			j_timing = oidc_json_object_iter_value(i2);

			o_timing = oidc_json_deep_copy(j_timing);
			/* the shm sum is kept in microseconds; this format documents milliseconds */
			oidc_json_object_set_new(
			    o_timing, OIDC_METRICS_SUM,
			    oidc_json_integer(
				oidc_json_integer_value(oidc_json_object_get(j_timing, OIDC_METRICS_SUM)) / 1000));
			oidc_json_object_set_new(o_timing, OIDC_METRICS_JSON_CLASS_NAME,
						 oidc_json_string(t_info->class_name));
			oidc_json_object_set_new(o_timing, OIDC_METRICS_JSON_METRIC_NAME,
						 oidc_json_string(t_info->metric_name));
			oidc_json_object_set_new(o_timing, OIDC_METRICS_JSON_DESC, oidc_json_string(t_info->desc));

			oidc_json_object_set_new(o_timings, oidc_metrics_timing_name(r->pool, t_info), o_timing);

			i2 = oidc_json_object_iter_next(j_timings, i2);
		}
		i1 = oidc_json_object_iter_next(json, i1);
	}

	s_json = oidc_json_encode(r->pool, o_json, OIDC_JSON_COMPACT | OIDC_JSON_PRESERVE_ORDER);

	oidc_json_decref(o_json);
	oidc_json_decref(json);

end:

	/* return the data to the caller */
	return oidc_http_send(r, s_json, _oidc_strlen(s_json), OIDC_HTTP_CONTENT_TYPE_JSON, OK);
}

/*
 * dump the internal shared memory segment
 */
int oidc_metrics_json_send_internal(request_rec *r, const char *s_json) {
	if (s_json == NULL)
		return HTTP_NOT_FOUND;
	return oidc_http_send(r, s_json, _oidc_strlen(s_json), OIDC_HTTP_CONTENT_TYPE_JSON, OK);
}
