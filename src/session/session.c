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

#include "session/session.h"
#include "cache/cache.h"
#include "cfg/dir.h"
#include "http/http.h"
#include "jose/jose.h"
#include "metrics/metrics.h"
#include "util/expr.h"
#include "util/jq.h"
#include "util/jwt.h"
#include "util/url.h"
#include "util/util.h"

/* the name of the remote-user attribute in the session  */
#define OIDC_SESSION_REMOTE_USER_KEY "r"
/* the name of the session expiry attribute in the session */
#define OIDC_SESSION_EXPIRY_KEY "e"
/* the name of the session identifier in the session */
#define OIDC_SESSION_SESSION_ID "i"
/* the name of the sub attribute in the session */
#define OIDC_SESSION_SUB_KEY "sub"
/* the name of the sid attribute in the session */
#define OIDC_SESSION_SID_KEY "sid"
/* key for storing the userinfo claims in the session context */
#define OIDC_SESSION_KEY_USERINFO_CLAIMS "uic"
/* key for storing the id_token claims in the session context */
#define OIDC_SESSION_KEY_IDTOKEN_CLAIMS "idc"
/* the name of the payload format version attribute in the session */
#define OIDC_SESSION_FORMAT_VERSION_KEY "v"

/*
 * Bump only when older readers cannot safely interpret the payload. Adding keys is compatible
 * because readers ignore unknown keys. A missing version means the original, version-1 layout.
 */
#define OIDC_SESSION_FORMAT_VERSION 1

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
 * encode/serialize the session object/data into a string, possibly a serialized encrypted JWT when encryption is
 * requested
 */
static apr_byte_t oidc_session_encode(request_rec *r, const oidc_cfg_t *c, const oidc_session_t *z, char **s_value,
				      apr_byte_t encrypt) {

	if (encrypt == FALSE) {
		*s_value = oidc_json_encode(r->pool, z->state, OIDC_JSON_COMPACT);
		return (*s_value != NULL);
	} else if (oidc_cfg_crypto_passphrase_secret1_get(c) == NULL) {
		oidc_error(r, "cannot encrypt session state because " OIDCCryptoPassphrase " is not set");
		return FALSE;
	}

	if (oidc_util_jwt_create(r, oidc_cfg_crypto_passphrase_get(c),
				 oidc_json_encode(r->pool, z->state, OIDC_JSON_COMPACT), s_value) == FALSE)
		return FALSE;

	return TRUE;
}

/* Reject payloads from newer layouts so the caller re-authenticates instead of misreading them. */
static apr_byte_t oidc_session_version_supported(request_rec *r, oidc_session_t *z) {
	int version = 0;
	/* absent: written before the field existed, i.e. the original layout */
	oidc_json_object_get_int(z->state, OIDC_SESSION_FORMAT_VERSION_KEY, &version, 1);
	if (version > OIDC_SESSION_FORMAT_VERSION) {
		oidc_warn(r,
			  "discarding a session in payload format version %d: this module writes and understands "
			  "up to version %d, so it was written by a newer mod_auth_openidc sharing this cache",
			  version, OIDC_SESSION_FORMAT_VERSION);
		/* the rejected object is refcounted, not pool-owned: drop it here, because the
		 * callers treat FALSE as "no session" and a fallback load
		 * (OIDCSessionCacheFallbackToCookie) overwrites the pointer and leaks it */
		oidc_json_decref(z->state);
		z->state = NULL;
		return FALSE;
	}
	return TRUE;
}

/*
 * parse a session object from the provided string, which may be an encrypted JWT is encryption is on
 */
static apr_byte_t oidc_session_decode(request_rec *r, const oidc_cfg_t *c, oidc_session_t *z, const char *s_json,
				      apr_byte_t encrypt) {
	char *s_payload = NULL;

	if (encrypt == FALSE) {
		if (oidc_json_decode_object(r, s_json, &z->state) == FALSE)
			return FALSE;
		return oidc_session_version_supported(r, z);
	} else if (oidc_cfg_crypto_passphrase_secret1_get(c) == NULL) {
		oidc_error(r, "cannot decrypt session state because " OIDCCryptoPassphrase " is not set");
		return FALSE;
	}

	if (oidc_util_jwt_verify(r, oidc_cfg_crypto_passphrase_get(c), s_json, &s_payload) == FALSE) {
		oidc_error(r, "could not verify secure JWT: cache value possibly corrupted");
		return FALSE;
	}

	if (oidc_json_decode_object(r, s_payload, &z->state) == FALSE)
		return FALSE;

	return oidc_session_version_supported(r, z);
}

#define OIDC_SESSION_ID_LEN 20

/*
 * generate a unique identifier for a session
 */
void oidc_session_id_new(request_rec *r, oidc_session_t *z) {
	z->uuid = oidc_util_rand_hex_str(r, r->pool, OIDC_SESSION_ID_LEN);
}

/*
 * clear contents of a session
 */
static void oidc_session_clear(request_rec *r, oidc_session_t *z) {
	z->remote_user = NULL;
	// NB: don't clear sid or uuid
	z->expiry = 0;
	z->loaded = 0;
	if (z->state) {
		oidc_json_decref(z->state);
		z->state = NULL;
	}
}

static apr_byte_t oidc_session_end(request_rec *r, oidc_session_t *z, apr_byte_t mark);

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
 */
static void oidc_session_cache_mark_removed(request_rec *r, const char *uuid) {
	const apr_time_t now = apr_time_now();
	oidc_cache_set_session_removed(r, uuid, apr_psprintf(r->pool, "removed at %" APR_TIME_T_FMT, apr_time_sec(now)),
				       now + apr_time_from_sec(OIDC_SESSION_REMOVED_TTL));
}

static apr_byte_t oidc_session_cache_marked_removed(request_rec *r, const char *uuid) {
	char *value = NULL;
	oidc_cache_get_session_removed(r, uuid, &value);
	return (value != NULL);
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
 * goes before its index entries, so that it is there for another request no longer than it has to be
 */
static apr_byte_t oidc_session_cache_remove(request_rec *r, const oidc_session_t *z, apr_byte_t mark) {
	if (mark == TRUE)
		oidc_session_cache_mark_removed(r, z->uuid);
	const apr_byte_t rc = oidc_cache_set_session(r, z->uuid, NULL, 0);
	if (z->sid != NULL)
		oidc_session_cache_index_remove(r, OIDC_CACHE_SECTION_SID, z->sid, z->uuid);
	if (z->sub != NULL)
		oidc_session_cache_index_remove(r, OIDC_CACHE_SECTION_SUB, z->sub, z->uuid);
	return rc;
}

/*
 * whether an update of a session is to be left out: the session was removed while this request was using it, or the
 * request has been using it for longer than the marker of a removal lasts, so that it cannot tell. The request goes
 * on, since it was authenticated before the removal, but the session is not there for the next one. Nothing is
 * written then, no cookie either: the browser may have the cookies of a new login by now, and a stale one finds
 * nothing on the next request.
 */
static apr_byte_t oidc_session_cache_update_left_out(request_rec *r, const oidc_session_t *z) {
	if ((z->loaded > 0) &&
	    (apr_time_now() - z->loaded > apr_time_from_sec(OIDC_SESSION_REMOVED_TTL - OIDC_SESSION_REMOVED_MARGIN))) {
		oidc_warn(r,
			  "session %s was loaded more than %d seconds ago: it is not stored, since it may have been "
			  "removed in that time",
			  oidc_session_id_fingerprint(r, z->uuid),
			  OIDC_SESSION_REMOVED_TTL - OIDC_SESSION_REMOVED_MARGIN);
		return TRUE;
	}
	if (oidc_session_cache_marked_removed(r, z->uuid) == TRUE) {
		oidc_info(r,
			  "session %s was removed, e.g. by a logout, while this request was using it: it is not stored "
			  "again",
			  oidc_session_id_fingerprint(r, z->uuid));
		return TRUE;
	}
	return FALSE;
}

/*
 * the same for a removal that came while this request was writing: what it wrote is taken back
 */
static apr_byte_t oidc_session_cache_update_taken_back(request_rec *r, const oidc_session_t *z) {
	if (oidc_session_cache_marked_removed(r, z->uuid) == FALSE)
		return FALSE;
	oidc_info(r, "session %s was removed, e.g. by a logout, while this request was storing it: it is removed again",
		  oidc_session_id_fingerprint(r, z->uuid));
	if (oidc_session_cache_remove(r, z, FALSE) == FALSE)
		oidc_error(r, "session %s could not be removed again: it is in the cache until it expires",
			   oidc_session_id_fingerprint(r, z->uuid));
	return TRUE;
}

/*
 * Replace the presented session on login. Reusing its id or contents would allow a planted
 * server-cache cookie to survive authentication; client-cookie sessions are re-keyed for
 * consistent behavior.
 */
void oidc_session_reset(request_rec *r, const oidc_cfg_t *c, oidc_session_t *z) {
	/*
	 * the previous session goes as in a logout: with the index entries that point to it and, when it was in the
	 * cache, the marker that keeps a request that is still using it from storing it again and setting its cookie
	 */
	if ((oidc_cfg_session_type_get(c) == OIDC_SESSION_TYPE_SERVER_CACHE) && (z->uuid != NULL))
		oidc_session_cache_remove(r, z, (z->state != NULL));
	oidc_session_clear(r, z);
	/* these two index the session for back-channel logout and belong to the previous occupant */
	z->sid = NULL;
	z->sub = NULL;
	oidc_session_id_new(r, z);
}

/*
 * get a value from the session based on the name from a name/value pair
 */
static apr_byte_t oidc_session_get(request_rec *r, const oidc_session_t *z, const char *key, char **value) {

	/* just return the value for the key */
	oidc_json_object_get_string(r->pool, z->state, key, value, NULL);

	return TRUE;
}

/*
 * set a name/value key pair in the session
 */
static apr_byte_t oidc_session_json_set(request_rec *r, oidc_session_t *z, const char *key, oidc_json_t *value) {

	/* only set it if non-NULL, otherwise delete the entry */
	if (value) {
		if (z->state == NULL)
			z->state = oidc_json_object();
		oidc_json_object_set_new(z->state, key, value);
	} else if (z->state != NULL) {
		oidc_json_object_del(z->state, key);
	}

	return TRUE;
}

/*
 * get a json object from the session based on the name from a name/value pair
 */
static oidc_json_t *oidc_session_json_get(request_rec *r, const oidc_session_t *z, const char *key) {
	return oidc_json_object_get(z->state, key);
}

/*
 * set a name/string key pair in the session
 */
static apr_byte_t oidc_session_set(request_rec *r, oidc_session_t *z, const char *key, const char *value) {
	return oidc_session_json_set(r, z, key, value ? oidc_json_string(value) : NULL);
}

/*
 * load the session from the session cache, indexed by its uuid session id
 */
apr_byte_t oidc_session_load_cache_by_uuid(request_rec *r, const oidc_cfg_t *c, const char *uuid, oidc_session_t *z) {
	char *stored_uuid = NULL;
	char *s_json = NULL;
	apr_byte_t rc = FALSE;

	rc = oidc_cache_get_session(r, uuid, &s_json);

	if ((rc == TRUE) && (s_json != NULL)) {
		rc = oidc_session_decode(r, c, z, s_json, FALSE);
		if (rc == TRUE) {
			z->uuid = apr_pstrdup(r->pool, uuid);
			z->loaded = apr_time_now();

			/* compare the session id in the cache value so it allows  us to detect cache corruption */
			oidc_session_get(r, z, OIDC_SESSION_SESSION_ID, &stored_uuid);
			if ((stored_uuid == NULL) || (_oidc_strcmp(stored_uuid, uuid) != 0)) {
				oidc_error(r,
					   "cache corruption detected: stored session id (%s) is not equal to "
					   "requested session id (%s)",
					   oidc_session_id_fingerprint(r, stored_uuid),
					   oidc_session_id_fingerprint(r, uuid));

				/* delete the cache entry */
				oidc_cache_set_session(r, z->uuid, NULL, 0);
				/* clear the session */
				oidc_session_clear(r, z);

				rc = FALSE;
			}
		}
	}

	return rc;
}

/*
 * load the session from the cache using the cookie as the index
 */
static apr_byte_t oidc_session_load_cache(request_rec *r, oidc_session_t *z) {
	const oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	apr_byte_t rc = FALSE;

	/* get the cookie that should be our uuid/key */
	const char *uuid = oidc_http_cookie_get(r, oidc_cfg_dir_cookie_get(r));

	/* get the string-encoded session from the cache based on the key; decryption is based on the cache backend
	 * config */
	if (uuid != NULL) {

		rc = oidc_session_load_cache_by_uuid(r, c, uuid, z);

		/* cache backend experienced an error while attempting lookup */
		if (rc == FALSE) {
			oidc_error(r, "cache backend failure for key %s", oidc_session_id_fingerprint(r, uuid));
			return FALSE;
		}

		/* cache backend does not contain an entry for the given key */
		if (z->state == NULL) {

			/*
			 * With OIDCSessionCacheFallbackToCookie this may be a complete session, not a cache key.
			 * Preserve it and report failure so oidc_session_load() can try the cookie fallback.
			 */
			if (oidc_cfg_session_cache_fallback_to_cookie_get(c))
				return FALSE;

			/* delete the session cookie */
			oidc_http_cookie_set(r, oidc_cfg_dir_cookie_get(r), "", 0,
					     OIDC_HTTP_COOKIE_SAMESITE_NONE(c, r));
		}
	}

	return rc;
}

static const char *oidc_session_cookie_samesite(const request_rec *r, const struct oidc_cfg_t *c, int first_time) {
	const char *rv = NULL;
	switch (oidc_cfg_cookie_same_site_session_get(c)) {
	case OIDC_SAMESITE_COOKIE_STRICT:
		rv = first_time ? OIDC_HTTP_COOKIE_SAMESITE_LAX : OIDC_HTTP_COOKIE_SAMESITE_STRICT;
		break;
	case OIDC_SAMESITE_COOKIE_LAX:
		rv = OIDC_HTTP_COOKIE_SAMESITE_LAX;
		break;
	case OIDC_SAMESITE_COOKIE_NONE:
		rv = OIDC_HTTP_COOKIE_SAMESITE_NONE(c, r);
		break;
	case OIDC_SAMESITE_COOKIE_DISABLED:
		break;
	default:
		break;
	}
	return rv;
}

/*
 * save the session to the cache using a cookie for the index
 */
static apr_byte_t oidc_session_save_cache(request_rec *r, oidc_session_t *z, oidc_session_save_t first_time,
					  apr_byte_t mark, apr_byte_t *left_out) {
	const oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	apr_byte_t rc = TRUE;

	if (z->state != NULL) {

		if (z->sid != NULL)
			oidc_session_set(r, z, OIDC_SESSION_SID_KEY, z->sid);
		if (z->sub != NULL)
			oidc_session_set(r, z, OIDC_SESSION_SUB_KEY, z->sub);

		/* the string-encoded session; encryption depends on cache backend settings */
		char *s_value = NULL;
		if (oidc_session_encode(r, c, z, &s_value, FALSE) == FALSE)
			return FALSE;

		/* removed while this request was using it: nothing is written; see oidc_session_cache_mark_removed; the
		 * session is encoded before this and not after, so that nothing stands between this look and the writes
		 */
		if ((first_time == OIDC_SESSION_SAVE_UPDATE) && (oidc_session_cache_update_left_out(r, z) == TRUE)) {
			*left_out = TRUE;
			return TRUE;
		}

		/* the index entries for a back-channel logout, "sub"-based in a cache section of its own so that no sid
		 * can address it */
		if (z->sid != NULL)
			oidc_cache_set_sid(r, z->sid, z->uuid, z->expiry);
		if (z->sub != NULL)
			oidc_cache_set_sub(r, z->sub, z->uuid, z->expiry);

		rc = oidc_cache_set_session(r, z->uuid, s_value, z->expiry);

		/* removed while this request was writing: after the last write, so that none of them is left behind;
		 * also when the session could not be stored, which must not put it in a cookie instead */
		if ((first_time == OIDC_SESSION_SAVE_UPDATE) && (oidc_session_cache_update_taken_back(r, z) == TRUE)) {
			*left_out = TRUE;
			return TRUE;
		}

		if (rc == TRUE)
			/* set the uuid in the cookie */
			oidc_http_cookie_set(r, oidc_cfg_dir_cookie_get(r), z->uuid,
					     oidc_cfg_persistent_session_cookie_get(c) ? z->expiry : -1,
					     oidc_session_cookie_samesite(r, c, first_time));

	} else {

		/* clear the cookie */
		oidc_http_cookie_set(r, oidc_cfg_dir_cookie_get(r), "", 0, OIDC_HTTP_COOKIE_SAMESITE_NONE(c, r));

		rc = oidc_session_cache_remove(r, z, mark);
	}

	return rc;
}

/*
 * load the session from a self-contained client-side cookie
 */
static apr_byte_t oidc_session_load_cookie(request_rec *r, const oidc_cfg_t *c, oidc_session_t *z) {
	const char *cookieValue =
	    oidc_http_cookie_chunked_get(r, oidc_cfg_dir_cookie_get(r), oidc_cfg_session_cookie_chunk_size_get(c));

	if (cookieValue == NULL)
		return TRUE;

	if (oidc_session_decode(r, c, z, cookieValue, TRUE) == FALSE)
		return FALSE;

	return TRUE;
}

/*
 * store the session in a self-contained client-side-only cookie storage
 */
static apr_byte_t oidc_session_save_cookie(request_rec *r, const oidc_session_t *z, oidc_session_save_t first_time) {
	const oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	char *cookieValue = "";
	if ((z->state != NULL) && (oidc_session_encode(r, c, z, &cookieValue, TRUE) == FALSE))
		return FALSE;

	/* Reject sessions that exceed the cookie-chunk limit to avoid an authentication loop. */
	return oidc_http_cookie_chunked_set(
	    r, oidc_cfg_dir_cookie_get(r), cookieValue, oidc_cfg_persistent_session_cookie_get(c) ? z->expiry : -1,
	    oidc_cfg_session_cookie_chunk_size_get(c),
	    (z->state == NULL) ? OIDC_HTTP_COOKIE_SAMESITE_NONE(c, r) : oidc_session_cookie_samesite(r, c, first_time));
}

/*
 * retrieve an integer from the session state
 */
static inline int oidc_session_get_int(request_rec *r, const oidc_session_t *z, const char *key, int def_val) {
	int v;
	oidc_json_object_get_int(z->state, key, &v, def_val);
	return v;
}

/*
 * retrieve a timestamp from the session state
 */
static inline apr_time_t oidc_session_get_key2timestamp(request_rec *r, const oidc_session_t *z, const char *key) {
	oidc_json_int_t value = -1;
	oidc_json_object_get_int64(z->state, key, &value, -1);
	/* saturate rather than wrap, guarding a tampered client-cookie session with an oversized value */
	return (value > -1) ? oidc_util_apr_time_from_sec((double)value) : -1;
}

/*
 * parse data from the session state into the session struct members
 */
apr_byte_t oidc_session_extract(request_rec *r, oidc_session_t *z) {
	apr_byte_t rc = FALSE;
	const oidc_json_t *json = NULL;

	if (z->state == NULL)
		goto out;

	/* sanity check also taking into account OIDC_DONT_STORE_ID_TOKEN_CLAIMS_IN_SESSION=true */
	json = oidc_session_json_get(r, z, OIDC_SESSION_KEY_IDTOKEN_CLAIMS);
	if ((json != NULL) && (!oidc_json_is_object(json))) {

		oidc_error(r, "session is corrupted/incompatible: id_token claims is not a JSON object");
		oidc_session_end(r, z, FALSE);

		goto out;
	}

	/* check whether it has expired */
	z->expiry = oidc_session_get_key2timestamp(r, z, OIDC_SESSION_EXPIRY_KEY);
	if (apr_time_now() > z->expiry) {

		/*
		 * ended without the marker of a removal: whoever loads the session finds the expiry again, and for a
		 * session that comes from a cookie its own id is not read yet, so that the marker would be a new
		 * cache entry for every request that presents an expired cookie
		 */
		oidc_warn(r, "session restored from cache has expired");
		oidc_session_end(r, z, FALSE);

		goto out;
	}

	oidc_session_get(r, z, OIDC_SESSION_REMOTE_USER_KEY, &z->remote_user);
	oidc_session_get(r, z, OIDC_SESSION_SID_KEY, &z->sid);
	oidc_session_get(r, z, OIDC_SESSION_SUB_KEY, &z->sub);
	oidc_session_get(r, z, OIDC_SESSION_SESSION_ID, &z->uuid);

	rc = TRUE;

out:

	return rc;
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
static void oidc_session_id_export(request_rec *r, const oidc_session_t *z) {
	const char *fingerprint = oidc_session_id_fingerprint(r, z->uuid);
	if (fingerprint == NULL)
		return;
	if (r->notes != NULL)
		apr_table_set(r->notes, OIDC_SESSION_ID_LOG_VAR, fingerprint);
	if (r->subprocess_env != NULL)
		apr_table_set(r->subprocess_env, OIDC_SESSION_ID_LOG_VAR, fingerprint);
}

/*
 * load a session from the cache/cookie
 */
apr_byte_t oidc_session_load(request_rec *r, oidc_session_t **zz) {
	const oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	apr_byte_t rc = FALSE;

	/* allocate space for the session object and fill it */
	oidc_session_t *z = (*zz = apr_pcalloc(r->pool, sizeof(oidc_session_t)));
	oidc_session_clear(r, z);
	oidc_session_id_new(r, z);
	z->sid = NULL;
	z->sub = NULL;
	z->loaded = apr_time_now();

	if (oidc_cfg_session_type_get(c) == OIDC_SESSION_TYPE_SERVER_CACHE)
		/* load the session from the cache */
		rc = oidc_session_load_cache(r, z);

	/* if we get here we configured client-cookie or retrieving from the cache failed */
	if ((oidc_cfg_session_type_get(c) == OIDC_SESSION_TYPE_CLIENT_COOKIE) ||
	    ((rc == FALSE) && oidc_cfg_session_cache_fallback_to_cookie_get(c)))
		/* load the session from a self-contained cookie */
		rc = oidc_session_load_cookie(r, c, z);

	if (rc == TRUE) {
		rc = oidc_session_extract(r, z);
		if (rc == TRUE)
			oidc_session_id_export(r, z);
	}

	oidc_http_hdr_set_trace_parent(r, c, z->uuid);

	return rc;
}

/*
 * store an integer value into the session state
 */
static void oidc_session_set_int(request_rec *r, oidc_session_t *z, const char *key, int v) {
	if (z->state == NULL)
		z->state = oidc_json_object();
	oidc_json_object_set_new(z->state, key, oidc_json_integer(v));
}

/*
 * store a timestamp value into the session state
 */
static void oidc_session_set_timestamp(request_rec *r, oidc_session_t *z, const char *key, const apr_time_t timestamp) {
	if (timestamp <= -1)
		return;
	if (z->state == NULL)
		z->state = oidc_json_object();
	/* store the full seconds value as a 64-bit JSON integer: the previous (int) cast wrapped any
	 * timestamp past January 2038 into a negative, i.e. already-expired, value */
	oidc_json_object_set_new(z->state, key, oidc_json_integer(apr_time_sec(timestamp)));
}

/*
 * save a session to cache/cookie; mark is for the removal of one without contents, see oidc_session_cache_remove
 */
static apr_byte_t oidc_session_store(request_rec *r, oidc_session_t *z, oidc_session_save_t first_time,
				     apr_byte_t mark) {
	const oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	apr_byte_t rc = FALSE;
	apr_byte_t left_out = FALSE;

	/*
	 * the identifier is a random value, and it is missing when none could be generated: a session without one
	 * is not stored anywhere, since it would be stored under the text that a missing value prints as, in the
	 * cache and in the cookie, where any browser that presents that text finds it
	 */
	if ((z->state != NULL) && (z->uuid == NULL)) {
		oidc_error(r, "the session has no identifier: it is not saved");
		return FALSE;
	}

	if (z->state != NULL) {
		oidc_session_set_int(r, z, OIDC_SESSION_FORMAT_VERSION_KEY, OIDC_SESSION_FORMAT_VERSION);
		oidc_session_set(r, z, OIDC_SESSION_REMOTE_USER_KEY, z->remote_user);
		oidc_session_set_timestamp(r, z, OIDC_SESSION_EXPIRY_KEY, z->expiry);
		oidc_session_set(r, z, OIDC_SESSION_SESSION_ID, z->uuid);
	}

	if (oidc_cfg_session_type_get(c) == OIDC_SESSION_TYPE_SERVER_CACHE) {
		/* store the session in the cache */
		rc = oidc_session_save_cache(r, z, first_time, mark, &left_out);
		/* an update that is left out leaves the cookies as they are too: no fallback, no chunks cleared */
		if (left_out == TRUE)
			return TRUE;
	}

	/* if we get here we configured client-cookie or saving in the cache failed */
	if ((oidc_cfg_session_type_get(c) == OIDC_SESSION_TYPE_CLIENT_COOKIE) ||
	    ((rc == FALSE) && oidc_cfg_session_cache_fallback_to_cookie_get(c))) {
		/* a session that is being removed is not stored in a cookie, wherever it could not be removed from */
		if ((oidc_cfg_session_type_get(c) != OIDC_SESSION_TYPE_CLIENT_COOKIE) && (z->state != NULL))
			OIDC_METRICS_COUNTER_INC(r, c, OM_SESSION_FALLBACK_COOKIE);
		/* store the session in a self-contained cookie */
		rc = oidc_session_save_cookie(r, z, first_time);
	} else if (oidc_cfg_session_cache_fallback_to_cookie_get(c)) {
		/*
		 * the session is in the cache now, or removed from it: do not leave the browser the copy that it
		 * may hold in the cookie, in chunks, from when the cache did not take the session; a request that
		 * finds no cache entry falls back to that copy, so a session would outlive its logout
		 */
		oidc_http_cookie_chunked_clear(r, oidc_cfg_dir_cookie_get(r), OIDC_HTTP_COOKIE_SAMESITE_NONE(c, r));
	}

	if (rc == TRUE)
		oidc_session_id_export(r, z);

	return rc;
}

/*
 * save a session to cache/cookie; one without contents is removed, as the session that it once was may be, without the
 * marker of its removal, which is for a session that is ended on purpose: see oidc_session_kill
 */
apr_byte_t oidc_session_save(request_rec *r, oidc_session_t *z, oidc_session_save_t first_time) {
	return oidc_session_store(r, z, first_time, FALSE);
}

/*
 * free resources allocated for a session
 */
apr_byte_t oidc_session_free(request_rec *r, oidc_session_t *z) {
	oidc_session_clear(r, z);
	return TRUE;
}

/*
 * end a session: remove it from the cache, or from the cookie that holds it; mark as in oidc_session_cache_remove
 */
static apr_byte_t oidc_session_end(request_rec *r, oidc_session_t *z, apr_byte_t mark) {
	r->user = NULL;
	if (z->state) {
		oidc_json_decref(z->state);
		z->state = NULL;
	}
	oidc_session_store(r, z, OIDC_SESSION_SAVE_UPDATE, mark);
	return oidc_session_free(r, z);
}

/*
 * terminate a session, e.g. in a logout: one that this request loaded was there, so it leaves the marker that keeps
 * another request that is using it from storing it again
 */
apr_byte_t oidc_session_kill(request_rec *r, oidc_session_t *z) {
	return oidc_session_end(r, z, (z->state != NULL));
}

/*
 * terminate a session for another party than its browser, e.g. the provider in a back-channel logout or the caller
 * of a revocation: remove it from the cache with its index entries, as oidc_session_kill does, but leave the cookies
 * alone, since the response goes to that party; z holds the id of the session and, when it could be loaded, its
 * contents, which hold the index entries when it was not extracted; known is TRUE when the id comes from the cache
 * itself, i.e. from an index entry, so that there was such a session also when it can no longer be loaded, and FALSE
 * when a request names it, for which only a session that can be loaded leaves the marker of its removal
 */
apr_byte_t oidc_session_kill_cached(request_rec *r, oidc_session_t *z, apr_byte_t known) {
	if (z->state != NULL) {
		if (z->sid == NULL)
			oidc_session_get(r, z, OIDC_SESSION_SID_KEY, &z->sid);
		if (z->sub == NULL)
			oidc_session_get(r, z, OIDC_SESSION_SUB_KEY, &z->sub);
	}
	const apr_byte_t rc = oidc_session_cache_remove(r, z, (known == TRUE) || (z->state != NULL));
	oidc_session_free(r, z);
	return rc;
}

/*
 * session object keys
 */
/* key for storing the userinfo JWT in the session context */
#define OIDC_SESSION_KEY_USERINFO_JWT "uij"
/* key for storing the raw id_token in the session context */
#define OIDC_SESSION_KEY_IDTOKEN "idt"
/* key for storing the access_token in the session context */
#define OIDC_SESSION_KEY_ACCESSTOKEN "at"
/* key for storing the access_token type in the session context */
#define OIDC_SESSION_KEY_ACCESSTOKEN_TYPE "att"
/* key for storing the access_token expiry in the session context */
#define OIDC_SESSION_KEY_ACCESSTOKEN_EXPIRES "ate"
/* key for storing the refresh_token in the session context */
#define OIDC_SESSION_KEY_REFRESH_TOKEN "rt"
/* key for storing maximum session duration in the session context */
#define OIDC_SESSION_KEY_SESSION_EXPIRES "se"
/* key for storing the cookie domain in the session context */
#define OIDC_SESSION_KEY_COOKIE_DOMAIN "cd"
/* key for storing last user info refresh timestamp in the session context */
#define OIDC_SESSION_KEY_USERINFO_LAST_REFRESH "uilr"
/* key for storing last access token refresh timestamp in the session context */
#define OIDC_SESSION_KEY_ACCESS_TOKEN_LAST_REFRESH "atlr"
/* key for storing request state */
#define OIDC_SESSION_KEY_REQUEST_STATE "rs"
/* key for storing the original URL */
#define OIDC_SESSION_KEY_ORIGINAL_URL "ou"
/* key for storing the session_state in the session context */
#define OIDC_SESSION_KEY_SESSION_STATE "ss"
/* key for storing the issuer in the session context */
#define OIDC_SESSION_KEY_ISSUER "iss"
/* key for storing the provider specific user info refresh interval */
#define OIDC_SESSION_KEY_USERINFO_REFRESH_INTERVAL "uir"
/* key for storing whether this is a newly created session or not */
#define OIDC_SESSION_KEY_SESSION_IS_NEW "sn"
/* key for storing the scope in the session context */
#define OIDC_SESSION_KEY_SCOPE "scp"

#define OIDC_SESSION_KEY_PATH_AUTH_REQUEST_PARAMS "parp"

#define OIDC_SESSION_KEY_PATH_SCOPE "psc"

/*
 * helper functions
 */
static const char *oidc_session_get_key2string(request_rec *r, const oidc_session_t *z, const char *key) {
	char *s_value = NULL;
	oidc_session_get(r, z, key, &s_value);
	return s_value;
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
 * check whether a single claim passes the configured black/white list filters
 */
static apr_byte_t oidc_session_claim_is_allowed(request_rec *r, const oidc_cfg_t *c, const char *session_key,
						const char *name) {
	if ((oidc_cfg_black_listed_claims_get(c) != NULL) &&
	    (apr_hash_get(oidc_cfg_black_listed_claims_get(c), name, APR_HASH_KEY_STRING) != NULL)) {
		oidc_debug(r, "removing blacklisted claim [%s]: '%s'", session_key, name);
		return FALSE;
	}

	if ((oidc_cfg_white_listed_claims_get(c) != NULL) &&
	    (apr_hash_get(oidc_cfg_white_listed_claims_get(c), name, APR_HASH_KEY_STRING) == NULL)) {
		oidc_debug(r, "removing non-whitelisted claim [%s]: '%s'", session_key, name);
		return FALSE;
	}

	return TRUE;
}

/*
 * record a single allowed claim into the destination object, increment metrics and warn on oversized values
 */
static void oidc_session_filtered_claim_record(request_rec *r, const oidc_cfg_t *c, const char *session_key,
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
		OIDC_METRICS_COUNTER_INC_NAME_VALUE(r, c, OM_CLAIM_USER_INFO, name, metric_value);
	} else {
		OIDC_METRICS_COUNTER_INC_NAME_VALUE(r, c, OM_CLAIM_ID_TOKEN, name, metric_value);
	}
}

#ifdef USE_LIBJQ
/*
 * apply the configured JQ filter to the collected claims; replaces *dst with the filtered object on success
 */
static void oidc_session_jq_filter_apply(request_rec *r, const oidc_cfg_t *c, const char *session_key,
					 oidc_json_t **dst) {
	const oidc_apr_expr_t *filter = oidc_cfg_filter_claims_expr_get(c);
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
 * apply whitelisting/blacklisting and a JQ filter  to the provided (serialized JSON) claims
 * session_key may refer to id_token claims or userinfo claims
 */
static void oidc_session_set_filtered_claims(request_rec *r, oidc_session_t *z, const char *session_key,
					     oidc_json_t *claims) {
	const oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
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

		if (oidc_session_claim_is_allowed(r, c, session_key, name) == TRUE)
			oidc_session_filtered_claim_record(r, c, session_key, name, value, dst, warn_claim_size);

		iter = oidc_json_object_iter_next(claims, iter);
	}

#ifdef USE_LIBJQ
	oidc_session_jq_filter_apply(r, c, session_key, &dst);
#endif

	oidc_session_json_set(r, z, session_key, dst);
}

/*
 * userinfo claims
 */
void oidc_session_set_userinfo_claims(request_rec *r, oidc_session_t *z, oidc_json_t *claims_json) {
	oidc_session_set_filtered_claims(r, z, OIDC_SESSION_KEY_USERINFO_CLAIMS, claims_json);
}

oidc_json_t *oidc_session_get_userinfo_claims(request_rec *r, const oidc_session_t *z) {
	return oidc_session_json_get(r, z, OIDC_SESSION_KEY_USERINFO_CLAIMS);
}

void oidc_session_set_userinfo_jwt(request_rec *r, oidc_session_t *z, const char *s_userinfo_jwt) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_USERINFO_JWT, s_userinfo_jwt);
}

const char *oidc_session_get_userinfo_jwt(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_USERINFO_JWT);
}

/*
 * id_token claims
 */
void oidc_session_set_idtoken_claims(request_rec *r, oidc_session_t *z, oidc_json_t *idtoken_claims) {
	if (apr_table_get(r->subprocess_env, "OIDC_DONT_STORE_ID_TOKEN_CLAIMS_IN_SESSION") == NULL)
		oidc_session_set_filtered_claims(r, z, OIDC_SESSION_KEY_IDTOKEN_CLAIMS, idtoken_claims);
}

oidc_json_t *oidc_session_get_idtoken_claims(request_rec *r, const oidc_session_t *z) {
	return oidc_session_json_get(r, z, OIDC_SESSION_KEY_IDTOKEN_CLAIMS);
}

/*
 * compact serialized id_token
 */
void oidc_session_set_idtoken(request_rec *r, oidc_session_t *z, const char *s_id_token) {
	oidc_debug(r, "storing id_token in the session");
	oidc_session_set(r, z, OIDC_SESSION_KEY_IDTOKEN, s_id_token);
}

const char *oidc_session_get_idtoken(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_IDTOKEN);
}

/*
 * access token
 */
void oidc_session_set_access_token(request_rec *r, oidc_session_t *z, const char *access_token) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_ACCESSTOKEN, access_token);
}

const char *oidc_session_get_access_token(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_ACCESSTOKEN);
}

/*
 * access token type
 */
void oidc_session_set_access_token_type(request_rec *r, oidc_session_t *z, const char *token_type) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_ACCESSTOKEN_TYPE, token_type);
}

const char *oidc_session_get_access_token_type(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_ACCESSTOKEN_TYPE);
}

/*
 * access token expires
 */
void oidc_session_set_access_token_expires(request_rec *r, oidc_session_t *z, const int expires_in) {
	if (expires_in > -1) {
		oidc_debug(r, "storing access token expires_in in the session: %d", expires_in);
		oidc_session_set_timestamp(r, z, OIDC_SESSION_KEY_ACCESSTOKEN_EXPIRES,
					   apr_time_now() + apr_time_from_sec(expires_in));
	}
}

apr_time_t oidc_session_get_access_token_expires(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2timestamp(r, z, OIDC_SESSION_KEY_ACCESSTOKEN_EXPIRES);
}

const char *oidc_session_get_access_token_expires2str(request_rec *r, const oidc_session_t *z) {
	apr_time_t expires = oidc_session_get_access_token_expires(r, z);
	return (expires > -1) ? apr_psprintf(r->pool, "%" APR_TIME_T_FMT, apr_time_sec(expires)) : NULL;
}

/*
 * refresh token
 */
void oidc_session_set_refresh_token(request_rec *r, oidc_session_t *z, const char *refresh_token) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_REFRESH_TOKEN, refresh_token);
}

const char *oidc_session_get_refresh_token(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_REFRESH_TOKEN);
}

/*
 * session expires
 */
void oidc_session_set_session_expires(request_rec *r, oidc_session_t *z, const apr_time_t expires) {
	oidc_session_set_timestamp(r, z, OIDC_SESSION_KEY_SESSION_EXPIRES, expires);
}

apr_time_t oidc_session_get_session_expires(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2timestamp(r, z, OIDC_SESSION_KEY_SESSION_EXPIRES);
}

/*
 * cookie domain
 */
void oidc_session_set_cookie_domain(request_rec *r, oidc_session_t *z, const char *cookie_domain) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_COOKIE_DOMAIN, cookie_domain);
}

const char *oidc_session_get_cookie_domain(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_COOKIE_DOMAIN);
}

/*
 * userinfo last refresh
 */

void oidc_session_set_userinfo_refresh_interval(request_rec *r, oidc_session_t *z, const int interval) {
	oidc_session_set_int(r, z, OIDC_SESSION_KEY_USERINFO_REFRESH_INTERVAL, interval);
}

int oidc_session_get_userinfo_refresh_interval(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_int(r, z, OIDC_SESSION_KEY_USERINFO_REFRESH_INTERVAL, -1);
}

void oidc_session_reset_userinfo_last_refresh(request_rec *r, oidc_session_t *z) {
	oidc_session_set_timestamp(r, z, OIDC_SESSION_KEY_USERINFO_LAST_REFRESH, apr_time_now());
}

apr_time_t oidc_session_get_userinfo_last_refresh(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2timestamp(r, z, OIDC_SESSION_KEY_USERINFO_LAST_REFRESH);
}

/*
 * access_token last refresh
 */
void oidc_session_set_access_token_last_refresh(request_rec *r, oidc_session_t *z, apr_time_t ts) {
	oidc_session_set_timestamp(r, z, OIDC_SESSION_KEY_ACCESS_TOKEN_LAST_REFRESH, ts);
}

apr_time_t oidc_session_get_access_token_last_refresh(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2timestamp(r, z, OIDC_SESSION_KEY_ACCESS_TOKEN_LAST_REFRESH);
}

/*
 * request state
 */
void oidc_session_set_request_state(request_rec *r, oidc_session_t *z, const char *request_state) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_REQUEST_STATE, request_state);
}

const char *oidc_session_get_request_state(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_REQUEST_STATE);
}

/*
 * original url
 */
void oidc_session_set_original_url(request_rec *r, oidc_session_t *z, const char *original_url) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_ORIGINAL_URL, original_url);
}

const char *oidc_session_get_original_url(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_ORIGINAL_URL);
}

/*
 * session state
 */
void oidc_session_set_session_state(request_rec *r, oidc_session_t *z, const char *session_state) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_SESSION_STATE, session_state);
}

const char *oidc_session_get_session_state(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_SESSION_STATE);
}

/*
 * issuer
 */
void oidc_session_set_issuer(request_rec *r, oidc_session_t *z, const char *issuer) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_ISSUER, issuer);
}

const char *oidc_session_get_issuer(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_ISSUER);
}

/*
 * new session
 */
void oidc_session_set_session_new(request_rec *r, oidc_session_t *z, const int is_new) {
	if (z->state == NULL)
		z->state = oidc_json_object();
	if (is_new)
		oidc_json_object_set_new(z->state, OIDC_SESSION_KEY_SESSION_IS_NEW, oidc_json_integer(1));
	else
		oidc_json_object_del(z->state, OIDC_SESSION_KEY_SESSION_IS_NEW);
}

int oidc_session_get_session_new(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_int(r, z, OIDC_SESSION_KEY_SESSION_IS_NEW, 0);
}

/*
 * scope
 */
void oidc_session_set_scope(request_rec *r, oidc_session_t *z, const char *scope) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_SCOPE, scope);
}

const char *oidc_session_get_scope(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_SCOPE);
}

void oidc_session_set_path_auth_request_params(request_rec *r, oidc_session_t *z, const char *auth_request_params) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_PATH_AUTH_REQUEST_PARAMS, auth_request_params);
}

const char *oidc_session_get_path_auth_request_params(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_PATH_AUTH_REQUEST_PARAMS);
}

void oidc_session_set_path_scope(request_rec *r, oidc_session_t *z, const char *path_scope) {
	oidc_session_set(r, z, OIDC_SESSION_KEY_PATH_SCOPE, path_scope);
}

const char *oidc_session_get_path_scope(request_rec *r, const oidc_session_t *z) {
	return oidc_session_get_key2string(r, z, OIDC_SESSION_KEY_PATH_SCOPE);
}

/* Reject session cookies issued for another host sharing the cache or encryption key. */
apr_byte_t oidc_session_check_cookie_domain(request_rec *r, const oidc_cfg_t *cfg, const oidc_session_t *session) {
	const char *c_cookie_domain = oidc_cfg_cookie_domain_get(cfg)
					  ? oidc_cfg_cookie_domain_get(cfg)
					  : oidc_util_url_cur_host(r, oidc_cfg_x_forwarded_headers_get(cfg));
	const char *s_cookie_domain = oidc_session_get_cookie_domain(r, session);
	if ((s_cookie_domain == NULL) || (_oidc_strcasecmp(c_cookie_domain, s_cookie_domain) != 0)) {
		oidc_warn(r,
			  "aborting: detected attempt to play cookie against a different domain/host than issued for! "
			  "(issued=%s, current=%s)",
			  s_cookie_domain, c_cookie_domain);
		return FALSE;
	}

	return TRUE;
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
