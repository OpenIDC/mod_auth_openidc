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

#include "cache/cache.h"
#include "cfg/dir.h"
#include "http/http.h"
#include "session/internal.h"

/*
 * How long the marker that a removed session leaves in the cache lasts (seconds): longer than a request takes from
 * loading a session to storing it again, which the wait for another request's refresh (5s) and the timeouts of the
 * calls to the provider that it makes on the way bound (with the defaults up to four of 2 x 40s: a refresh, the
 * userinfo request, and both again when the latter fails). A request that does take longer, e.g. with longer timeouts
 * configured, cannot tell whether the session was removed in that time: it leaves its update out, the margin being
 * for the clocks of the servers that share a cache.
 */
#define OIDC_SESSION_REMOVED_TTL 600
#define OIDC_SESSION_REMOVED_MARGIN 60

/*
 * A session is removed from the cache, by a logout, a revocation or a new login, while another request may be working
 * with a copy of it that it loaded before, and that request stores its copy when it is done with it, e.g. after
 * refreshing the access token: the session would be back, under the id that the browser still presents. So a removal
 * leaves a marker under the id of the session before it removes anything, and an update of a session looks for that
 * marker twice. Before it writes anything: a removal that is over by then, which is the usual case, leaves the cache
 * as it is. And again after its last write, since the removal may have come in between: it then takes back what it
 * wrote. Whichever order the cache operations of the two requests take, the session ends up removed: what an update
 * writes before the marker is there, the removal removes after it, and for what it writes later it finds the marker.
 *
 * A marker is left only for a session that was there: one that the request that ends it loaded, or that an index
 * entry in the cache points to. A session that a request merely names, as the revocation endpoint lets anyone do,
 * leaves none, and neither does one that is found expired when it is loaded: requests cannot fill the cache with
 * markers, and a marker takes the place of a session that is gone.
 *
 * What this does not close is narrow: the index entries and the session cookie are written without a way to make
 * that conditional, so that a new login with the same sid or sub that completes between two cache operations of a
 * stale update can lose an index entry to it, until its own next update writes it again.
 *
 * With OIDCSessionCacheFallbackToCookie the marker has a second task. A session that the cache did not take is in a
 * cookie, and a removal that does not come from its browser (a back-channel logout, a revocation) cannot reach that
 * copy: the marker is what tells a request that presents the copy that the session is gone, see
 * oidc_session_cache_removed. The copy is good for as long as the inactivity timeout after it was written, which a
 * request that was using the session may have done just after the removal, so the marker lasts that much longer.
 */
static void oidc_session_cache_mark_removed(request_rec *r, const char *uuid) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	const apr_time_t now = apr_time_now();
	apr_time_t ttl = apr_time_from_sec(OIDC_SESSION_REMOVED_TTL);
	if (oidc_cfg_session_cache_fallback_to_cookie_get(cfg))
		ttl += apr_time_from_sec(oidc_cfg_session_inactivity_timeout_get(cfg));
	oidc_cache_set_session_removed(r, uuid, apr_psprintf(r->pool, "removed at %" APR_TIME_T_FMT, apr_time_sec(now)),
				       now + ttl);
}

static apr_byte_t oidc_session_cache_marked_removed(request_rec *r, const char *uuid) {
	char *value = NULL;
	oidc_cache_get_session_removed(r, uuid, &value);
	return (value != NULL);
}

/*
 * whether a session that did not come from the cache was removed from it, for the copy of a session that a browser
 * presents in a cookie; a cache that cannot be asked says nothing, as it did when the copy was made
 */
apr_byte_t oidc_session_cache_removed(request_rec *r, const oidc_session_t *session) {
	return (session->uuid != NULL) && (oidc_session_cache_marked_removed(r, session->uuid) == TRUE);
}

/*
 * remove an index entry of a session, i.e. a sid or sub entry that points to it, and not one that points to another
 * session by now: the sub index is shared by the sessions of a user, and a new login in the same session at the
 * provider takes over the sid index entry; an entry that cannot be read is removed
 */
void oidc_session_cache_index_remove(request_rec *r, const char *section, const char *key, const char *uuid) {
	char *value = NULL;
	if ((oidc_cache_get(r, section, key, &value) == FALSE) || ((value != NULL) && (_oidc_strcmp(value, uuid) == 0)))
		oidc_cache_set(r, section, key, NULL, 0);
}

/*
 * remove a session from the cache, with the sid/sub index entries that point to it; mark is TRUE for a session that
 * was in the cache, which leaves the marker that keeps a request that still has it from storing it again; the session
 * goes before its index entries, so that it is there for another request no longer than it has to be; FALSE when it
 * could not be removed, in which case its index entries stay, for a logout by sid or sub to find it again
 */
apr_byte_t oidc_session_cache_remove(request_rec *r, const oidc_session_t *session, apr_byte_t mark) {
	if (mark == TRUE)
		oidc_session_cache_mark_removed(r, session->uuid);
	if (oidc_cache_set_session(r, session->uuid, NULL, 0) == FALSE)
		return FALSE;
	if (session->sid != NULL)
		oidc_session_cache_index_remove(r, OIDC_CACHE_SECTION_SID, session->sid, session->uuid);
	if (session->sub != NULL)
		oidc_session_cache_index_remove(r, OIDC_CACHE_SECTION_SUB, session->sub, session->uuid);
	return TRUE;
}

/*
 * whether an update of a session is to be left out: the session was removed while this request was using it, or the
 * request has been using it for longer than the marker of a removal lasts, so that it cannot tell. The request goes
 * on, since it was authenticated before the removal, but the session is not there for the next one. Nothing is
 * written then, no cookie either: the browser may have the cookies of a new login by now, and a stale one finds
 * nothing on the next request.
 */
static apr_byte_t oidc_session_cache_update_left_out(request_rec *r, const oidc_session_t *session) {
	if ((session->loaded > 0) && (apr_time_now() - session->loaded >
				      apr_time_from_sec(OIDC_SESSION_REMOVED_TTL - OIDC_SESSION_REMOVED_MARGIN))) {
		oidc_warn(r,
			  "session %s was loaded more than %d seconds ago: it is not stored, since it may have been "
			  "removed in that time",
			  oidc_session_id_fingerprint(r, session->uuid),
			  OIDC_SESSION_REMOVED_TTL - OIDC_SESSION_REMOVED_MARGIN);
		return TRUE;
	}
	if (oidc_session_cache_marked_removed(r, session->uuid) == TRUE) {
		oidc_info(r,
			  "session %s was removed, e.g. by a logout, while this request was using it: it is not stored "
			  "again",
			  oidc_session_id_fingerprint(r, session->uuid));
		return TRUE;
	}
	return FALSE;
}

/*
 * the same for a removal that came while this request was writing: what it wrote is taken back
 */
static apr_byte_t oidc_session_cache_update_taken_back(request_rec *r, const oidc_session_t *session) {
	if (oidc_session_cache_marked_removed(r, session->uuid) == FALSE)
		return FALSE;
	oidc_info(r, "session %s was removed, e.g. by a logout, while this request was storing it: it is removed again",
		  oidc_session_id_fingerprint(r, session->uuid));
	if (oidc_session_cache_remove(r, session, FALSE) == FALSE)
		oidc_error(r, "session %s could not be removed again: it is in the cache until it expires",
			   oidc_session_id_fingerprint(r, session->uuid));
	return TRUE;
}

/*
 * load the session from the session cache, indexed by its uuid session id
 */
apr_byte_t oidc_session_load_cache_by_uuid(request_rec *r, const oidc_cfg_t *cfg, const char *uuid,
					   oidc_session_t *session) {
	char *stored_uuid = NULL;
	char *s_json = NULL;
	apr_byte_t rc = FALSE;

	rc = oidc_cache_get_session(r, uuid, &s_json);

	if ((rc == TRUE) && (s_json != NULL)) {
		rc = oidc_session_payload_decode(r, cfg, session, s_json, FALSE);
		if (rc == TRUE) {
			session->uuid = apr_pstrdup(r->pool, uuid);
			session->loaded = apr_time_now();

			/* compare the session id in the cache value so it allows  us to detect cache corruption */
			oidc_session_get(r, session, OIDC_SESSION_SESSION_ID, &stored_uuid);
			if ((stored_uuid == NULL) || (_oidc_strcmp(stored_uuid, uuid) != 0)) {
				oidc_error(r,
					   "cache corruption detected: stored session id (%s) is not equal to "
					   "requested session id (%s)",
					   oidc_session_id_fingerprint(r, stored_uuid),
					   oidc_session_id_fingerprint(r, uuid));

				/* delete the cache entry */
				oidc_cache_set_session(r, session->uuid, NULL, 0);
				/* clear the session */
				oidc_session_free(r, session);

				rc = FALSE;
			}
		}
	}

	return rc;
}

/*
 * load the session from the cache using the cookie as the index
 */
apr_byte_t oidc_session_cache_load(request_rec *r, oidc_session_t *session) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	apr_byte_t rc = FALSE;

	/* get the cookie that should be our uuid/key */
	const char *uuid = oidc_http_cookie_get(r, oidc_cfg_dir_cookie_get(r));

	/* get the string-encoded session from the cache based on the key; decryption is based on the cache backend
	 * config */
	if (uuid != NULL) {

		rc = oidc_session_load_cache_by_uuid(r, cfg, uuid, session);

		/* cache backend experienced an error while attempting lookup */
		if (rc == FALSE) {
			oidc_error(r, "cache backend failure for key %s", oidc_session_id_fingerprint(r, uuid));
			return FALSE;
		}

		/* cache backend does not contain an entry for the given key */
		if (session->state == NULL) {

			/*
			 * With OIDCSessionCacheFallbackToCookie this may be a complete session, not a cache key.
			 * Preserve it and report failure so oidc_session_load() can try the cookie fallback.
			 */
			if (oidc_cfg_session_cache_fallback_to_cookie_get(cfg))
				return FALSE;

			/* delete the session cookie */
			oidc_http_cookie_set(r, oidc_cfg_dir_cookie_get(r), "", 0,
					     OIDC_HTTP_COOKIE_SAMESITE_NONE(cfg, r));
		}
	}

	return rc;
}

/*
 * save the session to the cache using a cookie for the index
 */
apr_byte_t oidc_session_cache_save(request_rec *r, oidc_session_t *session, oidc_session_save_t first_time,
				   apr_byte_t mark, apr_byte_t *left_out) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	apr_byte_t rc = TRUE;

	if (session->state != NULL) {

		if (session->sid != NULL)
			oidc_session_set(r, session, OIDC_SESSION_SID_KEY, session->sid);
		if (session->sub != NULL)
			oidc_session_set(r, session, OIDC_SESSION_SUB_KEY, session->sub);

		/* the string-encoded session; encryption depends on cache backend settings */
		char *s_value = NULL;
		if (oidc_session_payload_encode(r, cfg, session, &s_value, FALSE) == FALSE)
			return FALSE;

		/* removed while this request was using it: nothing is written; see oidc_session_cache_mark_removed; the
		 * session is encoded before this and not after, so that nothing stands between this look and the writes
		 */
		if ((first_time == OIDC_SESSION_SAVE_UPDATE) &&
		    (oidc_session_cache_update_left_out(r, session) == TRUE)) {
			*left_out = TRUE;
			return TRUE;
		}

		/* the index entries for a back-channel logout, "sub"-based in a cache section of its own so that no sid
		 * can address it */
		if (session->sid != NULL)
			oidc_cache_set_sid(r, session->sid, session->uuid, session->expiry);
		if (session->sub != NULL)
			oidc_cache_set_sub(r, session->sub, session->uuid, session->expiry);

		rc = oidc_cache_set_session(r, session->uuid, s_value, session->expiry);

		/* removed while this request was writing: after the last write, so that none of them is left behind;
		 * also when the session could not be stored, which must not put it in a cookie instead */
		if ((first_time == OIDC_SESSION_SAVE_UPDATE) &&
		    (oidc_session_cache_update_taken_back(r, session) == TRUE)) {
			*left_out = TRUE;
			return TRUE;
		}

		if (rc == TRUE)
			/* set the uuid in the cookie */
			oidc_http_cookie_set(r, oidc_cfg_dir_cookie_get(r), session->uuid,
					     oidc_cfg_persistent_session_cookie_get(cfg) ? session->expiry
											 : OIDC_HTTP_COOKIE_NO_EXPIRES,
					     oidc_session_cookie_samesite(r, cfg, first_time));

	} else {

		/* clear the cookie */
		oidc_http_cookie_set(r, oidc_cfg_dir_cookie_get(r), "", 0, OIDC_HTTP_COOKIE_SAMESITE_NONE(cfg, r));

		rc = oidc_session_cache_remove(r, session, mark);
	}

	return rc;
}

/*
 * terminate a session for another party than its browser, e.g. the provider in a back-channel logout or the caller
 * of a revocation: remove it from the cache with its index entries, as oidc_session_kill does, but leave the cookies
 * alone, since the response goes to that party; z holds the id of the session and, when it could be loaded, its
 * contents, which hold the index entries when it was not extracted; known is TRUE when the id comes from the cache
 * itself, i.e. from an index entry, so that there was such a session also when it can no longer be loaded, and FALSE
 * when a request names it, for which only a session that can be loaded leaves the marker of its removal
 */
apr_byte_t oidc_session_kill_cached(request_rec *r, oidc_session_t *session, apr_byte_t known) {
	if (session->state != NULL) {
		if (session->sid == NULL)
			oidc_session_get(r, session, OIDC_SESSION_SID_KEY, &session->sid);
		if (session->sub == NULL)
			oidc_session_get(r, session, OIDC_SESSION_SUB_KEY, &session->sub);
	}
	const apr_byte_t rc = oidc_session_cache_remove(r, session, (known == TRUE) || (session->state != NULL));
	oidc_session_free(r, session);
	return rc;
}
