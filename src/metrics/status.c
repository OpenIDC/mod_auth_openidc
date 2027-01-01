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

#include "http/http.h"
#include "metrics/internal.h"
#include "util/url.h"

#define OIDC_METRICS_SERVER_PARAM "server_name"
#define OIDC_METRICS_NAME_PARAM "name"
#define OIDC_METRICS_VALUE_PARAM "value"

/*
 * find the counter entry in j_counters whose type matches "class.metric" (s_metric_param)
 */
static oidc_json_t *oidc_metrics_status_find_counter(request_rec *r, oidc_json_t *j_counters,
						     const char *s_metric_param) {
	const oidc_metrics_counter_info_t *info = NULL;
	void *iter = oidc_json_object_iter(j_counters);
	while (iter) {
		info = oidc_metrics_counter_info(oidc_json_object_iter_key(iter));
		if ((info != NULL) && (_oidc_strcmp(oidc_metrics_counter_name(r->pool, info), s_metric_param) == 0))
			return oidc_json_object_iter_value(iter);
		iter = oidc_json_object_iter_next(j_counters, iter);
	}
	return NULL;
}

/*
 * extract the requested integer value out of a counter entry:
 *   - integer entry: the counter itself
 *   - object entry with value-only selector: j_counter[value]
 *   - object entry with name+value selectors: j_counter[name][value]
 *   - object entry without a value selector: the count that was recorded without a value, if any, so
 *     that a counter keeps answering for it once it is also recorded with values
 */
static oidc_json_t *oidc_metrics_status_select_value(oidc_json_t *j_counter, const char *s_name_param,
						     const char *s_value_param) {
	const oidc_json_t *j_values = NULL;
	if (oidc_json_is_integer(j_counter))
		return j_counter;
	if (s_value_param == NULL)
		s_value_param = OIDC_METRICS_VALUE_DEFAULT;
	if (s_name_param == NULL)
		return oidc_json_object_get(j_counter, s_value_param);
	j_values = oidc_json_object_get(j_counter, s_name_param);
	if (j_values == NULL)
		return NULL;
	return oidc_json_object_get(j_values, s_value_param);
}

/*
 * return status updates
 */
int oidc_metrics_status_send(request_rec *r, const char *s_json) {
	const char *msg = "OK\n";
	char *s_metric_param = NULL;
	char *s_server_param = NULL;
	char *s_name_param = NULL;
	char *s_value_param = NULL;
	oidc_json_t *json = NULL;
	const oidc_json_t *j_server = NULL;
	oidc_json_t *j_counters = NULL;
	oidc_json_t *j_counter = NULL;
	const oidc_json_t *j_value = NULL;

	oidc_util_url_parameter_get(r, OIDC_METRICS_SERVER_PARAM, &s_server_param);
	oidc_util_url_parameter_get(r, OIDC_METRICS_COUNTER_PARAM, &s_metric_param);
	oidc_util_url_parameter_get(r, OIDC_METRICS_NAME_PARAM, &s_name_param);
	oidc_util_url_parameter_get(r, OIDC_METRICS_VALUE_PARAM, &s_value_param);

	if (s_server_param == NULL)
		s_server_param = "localhost";

	json = oidc_metrics_json_parse_r(r, s_json);
	if (json == NULL)
		goto end;

	j_server = oidc_json_object_get(json, s_server_param);
	if (j_server == NULL)
		goto end;

	j_counters = oidc_json_object_get(j_server, OIDC_METRICS_COUNTERS);
	if (j_counters == NULL)
		goto end;

	j_counter = oidc_metrics_status_find_counter(r, j_counters, s_metric_param);
	if (j_counter == NULL)
		goto end;

	j_value = oidc_metrics_status_select_value(j_counter, s_name_param, s_value_param);
	if (j_value)
		msg = apr_psprintf(r->pool, "OK: %s\n",
				   oidc_metrics_int_to_string(r->pool, oidc_json_integer_value(j_value)));

end:

	if (json)
		oidc_json_decref(json);

	return oidc_http_send(r, msg, _oidc_strlen(msg), "text/plain", OK);
}
