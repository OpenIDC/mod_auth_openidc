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

#include "cfg/dir.h"
#include "http/http.h"
#include "jose/jose.h"
#include "metrics/metrics.h"
#include "session/internal.h"
#include "util/util.h"

#define OIDC_SESSION_ID_LEN 20

/*
 * generate a unique identifier for a session
 */
void oidc_session_id_new(request_rec *r, oidc_session_t *session) {
	session->uuid = oidc_util_rand_hex_str(r, r->pool, OIDC_SESSION_ID_LEN);
}

/*
 * clear contents of a session
 */
static void oidc_session_clear(request_rec *r, oidc_session_t *session) {
	session->remote_user = NULL;
	// NB: don't clear sid or uuid
	session->expiry = 0;
	session->loaded = 0;
	if (session->state) {
		oidc_json_decref(session->state);
		session->state = NULL;
	}
}

/*
 * Replace the presented session on login. Reusing its id or contents would allow a planted
 * server-cache cookie to survive authentication; client-cookie sessions are re-keyed for
 * consistent behavior.
 */
void oidc_session_reset(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session) {
	/*
	 * the previous session goes as in a logout: with the index entries that point to it and, when it was in the
	 * cache, the marker that keeps a request that is still using it from storing it again and setting its cookie
	 */
	if ((oidc_cfg_session_type_get(cfg) == OIDC_SESSION_TYPE_SERVER_CACHE) && (session->uuid != NULL))
		oidc_session_cache_remove(r, session, (session->state != NULL));
	oidc_session_clear(r, session);
	/* these two index the session for back-channel logout and belong to the previous occupant */
	session->sid = NULL;
	session->sub = NULL;
	oidc_session_id_new(r, session);
}

#define OIDC_SESSION_ID_LOG_VAR "OIDC_SESSION_ID"
#define OIDC_SESSION_ID_FINGERPRINT_LEN 16

/*
 * non-reversible fingerprint of a session identifier, for the OIDC_SESSION_ID export and for log
 * lines: with server-side caching the identifier is the session cookie value itself, so the raw
 * value must never reach a log where it could be replayed as that cookie; the first 16 characters
 * (96 bits) of the base64url-encoded SHA-256 hash correlate just as well
 */
const char *oidc_session_id_fingerprint(request_rec *r, const char *uuid) {
	char *hash = NULL;
	if (uuid == NULL)
		return NULL;
	if ((oidc_jose_hash_string_and_base64url_encode(r, OIDC_JOSE_ALG_SHA256, uuid, &hash) == FALSE) ||
	    (hash == NULL))
		/* never fall back to the identifier itself */
		return "***";
	return apr_pstrndup(r->pool, hash, OIDC_SESSION_ID_FINGERPRINT_LEN);
}

/*
 * export a fingerprint of the session identifier into the request notes and environment so log
 * lines can be correlated per session with ErrorLogFormat %{OIDC_SESSION_ID}n and LogFormat
 * %{OIDC_SESSION_ID}e
 */
static void oidc_session_id_export(request_rec *r, const oidc_session_t *session) {
	const char *fingerprint = oidc_session_id_fingerprint(r, session->uuid);
	if (fingerprint == NULL)
		return;
	if (r->notes != NULL)
		apr_table_set(r->notes, OIDC_SESSION_ID_LOG_VAR, fingerprint);
	if (r->subprocess_env != NULL)
		apr_table_set(r->subprocess_env, OIDC_SESSION_ID_LOG_VAR, fingerprint);
}

static apr_byte_t oidc_session_end(request_rec *r, oidc_session_t *session, apr_byte_t mark);

/*
 * load a session from the cache/cookie
 */
apr_byte_t oidc_session_load(request_rec *r, oidc_session_t **result) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	apr_byte_t rc = FALSE;
	apr_byte_t is_copy = FALSE;

	/* allocate space for the session object and fill it */
	oidc_session_t *session = (*result = apr_pcalloc(r->pool, sizeof(oidc_session_t)));
	oidc_session_clear(r, session);
	oidc_session_id_new(r, session);
	session->sid = NULL;
	session->sub = NULL;
	session->loaded = apr_time_now();

	if (oidc_cfg_session_type_get(cfg) == OIDC_SESSION_TYPE_SERVER_CACHE)
		/* load the session from the cache */
		rc = oidc_session_cache_load(r, session);

	/* if we get here we configured client-cookie or retrieving from the cache failed */
	if ((oidc_cfg_session_type_get(cfg) == OIDC_SESSION_TYPE_CLIENT_COOKIE) ||
	    ((rc == FALSE) && oidc_cfg_session_cache_fallback_to_cookie_get(cfg))) {
		/* load the session from a self-contained cookie */
		rc = oidc_session_cookie_load(r, cfg, session);
		is_copy = (oidc_cfg_session_type_get(cfg) == OIDC_SESSION_TYPE_SERVER_CACHE);
	}

	if (rc == TRUE)
		rc = oidc_session_extract(r, session);

	/*
	 * the copy in a cookie of a session that belongs in the cache, from when the cache did not take it: a logout
	 * or a revocation that did not come from this browser could not reach it, and left a marker in the cache
	 * instead. The session ends here then, as one that has expired does.
	 */
	if ((rc == TRUE) && (is_copy == TRUE) && (oidc_session_cache_removed(r, session) == TRUE)) {
		oidc_warn(r, "session %s in the cookie was removed, e.g. by a logout: it is not used",
			  oidc_session_id_fingerprint(r, session->uuid));
		oidc_session_end(r, session, FALSE);
		rc = FALSE;
	}

	if (rc == TRUE)
		oidc_session_id_export(r, session);

	oidc_http_hdr_set_trace_parent(r, cfg, session->uuid);

	return rc;
}

/*
 * save a session to cache/cookie; mark is for the removal of one without contents, see oidc_session_cache_remove
 */
static apr_byte_t oidc_session_store(request_rec *r, oidc_session_t *session, oidc_session_save_t first_time,
				     apr_byte_t mark) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	apr_byte_t rc = FALSE;
	apr_byte_t left_out = FALSE;

	/*
	 * the identifier is a random value, and it is missing when none could be generated: a session without one
	 * is not stored anywhere, since it would be stored under the text that a missing value prints as, in the
	 * cache and in the cookie, where any browser that presents that text finds it
	 */
	if ((session->state != NULL) && (session->uuid == NULL)) {
		oidc_error(r, "the session has no identifier: it is not saved");
		return FALSE;
	}

	if (session->state != NULL)
		oidc_session_payload_prepare(r, session);

	if (oidc_cfg_session_type_get(cfg) == OIDC_SESSION_TYPE_SERVER_CACHE) {
		/* store the session in the cache */
		rc = oidc_session_cache_save(r, session, first_time, mark, &left_out);
		/* an update that is left out leaves the cookies as they are too: no fallback, no chunks cleared */
		if (left_out == TRUE)
			return TRUE;
	}

	/* if we get here we configured client-cookie or saving in the cache failed */
	if ((oidc_cfg_session_type_get(cfg) == OIDC_SESSION_TYPE_CLIENT_COOKIE) ||
	    ((rc == FALSE) && oidc_cfg_session_cache_fallback_to_cookie_get(cfg))) {
		/* a session that is being removed is not stored in a cookie, wherever it could not be removed from */
		if ((oidc_cfg_session_type_get(cfg) != OIDC_SESSION_TYPE_CLIENT_COOKIE) && (session->state != NULL))
			OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_FALLBACK_COOKIE);
		/* store the session in a self-contained cookie */
		rc = oidc_session_cookie_save(r, session, first_time);
	} else if (oidc_cfg_session_cache_fallback_to_cookie_get(cfg)) {
		/*
		 * the session is in the cache now, or removed from it: do not leave the browser the copy that it
		 * may hold in the cookie, in chunks, from when the cache did not take the session; a request that
		 * finds no cache entry falls back to that copy, so a session would outlive its logout
		 */
		oidc_http_cookie_chunked_clear(r, oidc_cfg_dir_cookie_get(r), OIDC_HTTP_COOKIE_SAMESITE_NONE(cfg, r));
	}

	if (rc == TRUE)
		oidc_session_id_export(r, session);

	return rc;
}

/*
 * save a session to cache/cookie; one without contents is removed, as the session that it once was may be, without the
 * marker of its removal, which is for a session that is ended on purpose: see oidc_session_kill
 */
apr_byte_t oidc_session_save(request_rec *r, oidc_session_t *session, oidc_session_save_t first_time) {
	return oidc_session_store(r, session, first_time, FALSE);
}

/*
 * free resources allocated for a session
 */
apr_byte_t oidc_session_free(request_rec *r, oidc_session_t *session) {
	oidc_session_clear(r, session);
	return TRUE;
}

/*
 * end a session: remove it from the cache, or from the cookie that holds it; mark as in oidc_session_cache_remove
 */
static apr_byte_t oidc_session_end(request_rec *r, oidc_session_t *session, apr_byte_t mark) {
	r->user = NULL;
	if (session->state) {
		oidc_json_decref(session->state);
		session->state = NULL;
	}
	oidc_session_store(r, session, OIDC_SESSION_SAVE_UPDATE, mark);
	return oidc_session_free(r, session);
}

apr_byte_t oidc_session_extract(request_rec *r, oidc_session_t *session) {
	if (session->state == NULL)
		return FALSE;
	if (oidc_session_payload_extract(r, session) == TRUE)
		return TRUE;

	/* Discard invalid or expired state without a removal marker. A cookie's own ID has
	 * not been read yet, so marking it would create a new cache entry on every request. */
	oidc_session_end(r, session, FALSE);
	return FALSE;
}

/*
 * terminate a session, e.g. in a logout: one that this request loaded was there, so it leaves the marker that keeps
 * another request that is using it from storing it again
 */
apr_byte_t oidc_session_kill(request_rec *r, oidc_session_t *session) {
	return oidc_session_end(r, session, (session->state != NULL));
}

/*
 * log message about max session duration
 */
void oidc_session_log_expires(request_rec *r, const char *msg, apr_time_t session_expires) {
	char buf[APR_RFC822_DATE_LEN + 1];
	apr_rfc822_date(buf, session_expires);
	oidc_debug(r, "%s: %s (in %" APR_TIME_T_FMT " secs from now)", msg, buf,
		   apr_time_sec(session_expires - apr_time_now()));
}
