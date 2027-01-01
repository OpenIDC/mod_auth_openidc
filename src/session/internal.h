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

#ifndef _MOD_AUTH_OPENIDC_SESSION_INTERNAL_H_
#define _MOD_AUTH_OPENIDC_SESSION_INTERNAL_H_

#include "session/session.h"
#include "util/util.h"

apr_byte_t oidc_session_cache_load(request_rec *r, oidc_session_t *session);
/* A skipped update succeeds with *left_out set so the caller leaves all cookies alone. */
apr_byte_t oidc_session_cache_save(request_rec *r, oidc_session_t *session, oidc_session_save_t first_time,
				   apr_byte_t mark, apr_byte_t *left_out);
apr_byte_t oidc_session_cache_remove(request_rec *r, const oidc_session_t *session, apr_byte_t mark);
apr_byte_t oidc_session_cache_removed(request_rec *r, const oidc_session_t *session);

const char *oidc_session_cookie_samesite(const request_rec *r, const oidc_cfg_t *cfg, oidc_session_save_t first_time);
apr_byte_t oidc_session_cookie_load(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session);
apr_byte_t oidc_session_cookie_save(request_rec *r, const oidc_session_t *session, oidc_session_save_t first_time);

void oidc_session_payload_prepare(request_rec *r, oidc_session_t *session);
apr_byte_t oidc_session_payload_extract(request_rec *r, oidc_session_t *session);
/* Client cookies carry encrypted JWTs. Cache backends handle their own encryption. */
apr_byte_t oidc_session_payload_encode(request_rec *r, const oidc_cfg_t *cfg, const oidc_session_t *session,
				       char **s_value, apr_byte_t encrypt);
apr_byte_t oidc_session_payload_decode(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
				       const char *s_json, apr_byte_t encrypt);

/* Payload keys also used by the cache to verify the ID and maintain logout indexes. */
#define OIDC_SESSION_SESSION_ID "i"
#define OIDC_SESSION_SUB_KEY "sub"
#define OIDC_SESSION_SID_KEY "sid"

/* Copy the string into the request pool so it survives changes to the session. */
static inline void oidc_session_get(request_rec *r, const oidc_session_t *session, const char *key, char **value) {
	oidc_json_object_get_string(r->pool, session->state, key, value, NULL);
}

/* Consume the reference to value. NULL removes the field without creating an empty session. */
static inline void oidc_session_json_set(request_rec *r, oidc_session_t *session, const char *key, oidc_json_t *value) {
	if (value) {
		if (session->state == NULL)
			session->state = oidc_json_object();
		oidc_json_object_set_new(session->state, key, value);
	} else if (session->state != NULL) {
		oidc_json_object_del(session->state, key);
	}
}

static inline void oidc_session_set(request_rec *r, oidc_session_t *session, const char *key, const char *value) {
	oidc_session_json_set(r, session, key, value ? oidc_json_string(value) : NULL);
}

/*
 * retrieve a timestamp from the session state
 */
static inline apr_time_t oidc_session_get_key2timestamp(request_rec *r, const oidc_session_t *session,
							const char *key) {
	oidc_json_int_t value = -1;
	oidc_json_object_get_int64(session->state, key, &value, -1);
	/* saturate rather than wrap, guarding a tampered client-cookie session with an oversized value */
	return (value > -1) ? oidc_util_apr_time_from_sec((double)value) : -1;
}

/*
 * store an integer value into the session state
 */
static inline void oidc_session_set_int(request_rec *r, oidc_session_t *session, const char *key, int v) {
	if (session->state == NULL)
		session->state = oidc_json_object();
	oidc_json_object_set_new(session->state, key, oidc_json_integer(v));
}

/*
 * store a timestamp value into the session state
 */
static inline void oidc_session_set_timestamp(request_rec *r, oidc_session_t *session, const char *key,
					      const apr_time_t timestamp) {
	if (timestamp <= -1)
		return;
	if (session->state == NULL)
		session->state = oidc_json_object();
	/* store the full seconds value as a 64-bit JSON integer: the previous (int) cast wrapped any
	 * timestamp past January 2038 into a negative, i.e. already-expired, value */
	oidc_json_object_set_new(session->state, key, oidc_json_integer(apr_time_sec(timestamp)));
}

#endif /* _MOD_AUTH_OPENIDC_SESSION_INTERNAL_H_ */
