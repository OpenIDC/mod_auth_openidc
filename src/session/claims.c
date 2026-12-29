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
 * Copyright (C) 2013-2017 Ping Identity Corporation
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

#include "metrics/metrics.h"
#include "session/internal.h"
#include "util/expr.h"
#include "util/jq.h"

/* key for storing the userinfo claims in the session context */
#define OIDC_SESSION_KEY_USERINFO_CLAIMS "uic"
/* key for storing the id_token claims in the session context */
#define OIDC_SESSION_KEY_IDTOKEN_CLAIMS "idc"

/*
 * get a json object from the session based on the name from a name/value pair
 */
static oidc_json_t *oidc_session_json_get(request_rec *r, const oidc_session_t *session, const char *key) {
	return oidc_json_object_get(session->state, key);
}

#define OIDC_SESSION_WARN_CLAIM_SIZE (1024 * 8)
#define OIDC_SESSION_WARN_CLAIM_SIZE_VAR "OIDC_SESSION_WARN_CLAIM_SIZE"

/*
 * read the warning threshold for the (encoded) size of a single session claim from the environment
 */
static int oidc_session_warn_claim_size_get(request_rec *r) {
	const char *str = NULL;

	if (r->subprocess_env == NULL)
		return OIDC_SESSION_WARN_CLAIM_SIZE;

	str = apr_table_get(r->subprocess_env, OIDC_SESSION_WARN_CLAIM_SIZE_VAR);
	if (str == NULL)
		return OIDC_SESSION_WARN_CLAIM_SIZE;

	int warn_claim_size = _oidc_str_to_int(str, OIDC_SESSION_WARN_CLAIM_SIZE);
	oidc_debug(r, "warn_claim_size set to %d in environment variable %s", warn_claim_size,
		   OIDC_SESSION_WARN_CLAIM_SIZE_VAR);
	return warn_claim_size;
}

/*
 * check whether a single claim passes the configured black/white list filters; session_key names where the claim
 * is from, for the log
 */
apr_byte_t oidc_session_claim_is_allowed(request_rec *r, const oidc_cfg_t *cfg, const char *session_key,
					 const char *name) {
	if ((oidc_cfg_black_listed_claims_get(cfg) != NULL) &&
	    (apr_hash_get(oidc_cfg_black_listed_claims_get(cfg), name, APR_HASH_KEY_STRING) != NULL)) {
		oidc_debug(r, "removing blacklisted claim [%s]: '%s'", session_key, name);
		return FALSE;
	}

	if ((oidc_cfg_white_listed_claims_get(cfg) != NULL) &&
	    (apr_hash_get(oidc_cfg_white_listed_claims_get(cfg), name, APR_HASH_KEY_STRING) == NULL)) {
		oidc_debug(r, "removing non-whitelisted claim [%s]: '%s'", session_key, name);
		return FALSE;
	}

	return TRUE;
}

/*
 * record a single allowed claim into the destination object, increment metrics and warn on oversized values
 */
static void oidc_session_filtered_claim_record(request_rec *r, const oidc_cfg_t *cfg, const char *session_key,
					       const char *name, oidc_json_t *value, oidc_json_t *dst,
					       int warn_claim_size) {
	const char *str = value ? oidc_json_encode(r->pool, value,
						   OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT | OIDC_JSON_ENCODE_ANY)
				: "";

	if ((int)_oidc_strlen(str) > warn_claim_size)
		oidc_warn(r,
			  "(encoded) value size of [%s] claim \"%s\" is larger than %d; consider "
			  "blacklisting it in OIDCBlackListedClaims "
			  "or increase the warning limit with environment variable %s",
			  session_key, name, warn_claim_size, OIDC_SESSION_WARN_CLAIM_SIZE_VAR);

	oidc_json_object_set(dst, name, value);

	const char *metric_value = oidc_json_is_string(value) ? oidc_json_string_value(value) : str;
	if (_oidc_strcmp(session_key, OIDC_SESSION_KEY_USERINFO_CLAIMS) == 0) {
		OIDC_METRICS_COUNTER_INC_NAME_VALUE(r, cfg, OM_CLAIM_USER_INFO, name, metric_value);
	} else {
		OIDC_METRICS_COUNTER_INC_NAME_VALUE(r, cfg, OM_CLAIM_ID_TOKEN, name, metric_value);
	}
}

#ifdef USE_LIBJQ
/*
 * apply the configured JQ filter to the collected claims; replaces *dst with the filtered object on success
 */
static void oidc_session_jq_filter_apply(request_rec *r, const oidc_cfg_t *cfg, const char *session_key,
					 oidc_json_t **dst) {
	const oidc_apr_expr_t *filter = oidc_cfg_filter_claims_expr_get(cfg);
	const char *s_filter = oidc_util_expr_exec(r, filter, OIDC_APR_EXPR_RESULT_STRING);

	if (filter == NULL)
		return;

	const char *filtered_claims = oidc_util_jq_filter(r, *dst, s_filter);
	oidc_json_decref(*dst);
	*dst = NULL;
	if (oidc_json_decode_object(r, filtered_claims, dst) == FALSE)
		oidc_error(r, "JQ filtering of claims for [%s] resulted in invalid JSON object, filter='%s'",
			   session_key, s_filter);
}
#endif

/*
 * Filter ID token or UserInfo claims into a new JSON object so the original claims remain available to the caller.
 */
static void oidc_session_set_filtered_claims(request_rec *r, oidc_session_t *session, const char *session_key,
					     oidc_json_t *claims) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	oidc_json_t *dst = NULL;
	void *iter = NULL;
	int warn_claim_size = oidc_session_warn_claim_size_get(r);

	// avoid gcc 14 warning: '%s' directive argument is null [-Wformat-overflow=]
	if (session_key == NULL)
		session_key = "";

	if (claims != NULL) {
		dst = oidc_json_object();
		iter = oidc_json_object_iter(claims);
	}

	// NB: need this loop for all claims for the metrics
	while (iter) {
		const char *name = oidc_json_object_iter_key(iter);
		oidc_json_t *value = oidc_json_object_iter_value(iter);

		if (oidc_session_claim_is_allowed(r, cfg, session_key, name) == TRUE)
			oidc_session_filtered_claim_record(r, cfg, session_key, name, value, dst, warn_claim_size);

		iter = oidc_json_object_iter_next(claims, iter);
	}

#ifdef USE_LIBJQ
	oidc_session_jq_filter_apply(r, cfg, session_key, &dst);
#endif

	oidc_session_json_set(r, session, session_key, dst);
}

/*
 * userinfo claims
 */
void oidc_session_set_userinfo_claims(request_rec *r, oidc_session_t *session, oidc_json_t *claims_json) {
	oidc_session_set_filtered_claims(r, session, OIDC_SESSION_KEY_USERINFO_CLAIMS, claims_json);
}

oidc_json_t *oidc_session_get_userinfo_claims(request_rec *r, const oidc_session_t *session) {
	return oidc_session_json_get(r, session, OIDC_SESSION_KEY_USERINFO_CLAIMS);
}

/*
 * id_token claims
 */
void oidc_session_set_idtoken_claims(request_rec *r, oidc_session_t *session, oidc_json_t *idtoken_claims) {
	if (apr_table_get(r->subprocess_env, "OIDC_DONT_STORE_ID_TOKEN_CLAIMS_IN_SESSION") == NULL)
		oidc_session_set_filtered_claims(r, session, OIDC_SESSION_KEY_IDTOKEN_CLAIMS, idtoken_claims);
}

oidc_json_t *oidc_session_get_idtoken_claims(request_rec *r, const oidc_session_t *session) {
	return oidc_session_json_get(r, session, OIDC_SESSION_KEY_IDTOKEN_CLAIMS);
}
