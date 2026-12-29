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

#ifndef _MOD_AUTH_OPENIDC_SESSION_H_
#define _MOD_AUTH_OPENIDC_SESSION_H_

#include "cfg/cfg.h"
#include "json.h"
#include <apr_time.h>

typedef struct {
	char *uuid;	    /* unique id */
	char *remote_user;  /* user who owns this particular session */
	oidc_json_t *state; /* the state for this session, encoded in a JSON object */
	apr_time_t expiry;  /* if > 0, the time of expiry of this session */
	char *sid;
	char *sub;	   /* Logout index for providers supporting back-channel logout or ID tokens without sid. */
	apr_time_t loaded; /* if > 0, when it was loaded: an update of a copy that is too old by then is left out */
} oidc_session_t;

/* Even a cache miss returns a session in r->pool. Call oidc_session_free when finished to release
 * the JSON state, including any state added to a new session. */
apr_byte_t oidc_session_load(request_rec *r, oidc_session_t **result);
typedef enum {
	OIDC_SESSION_SAVE_UPDATE = 0, /* update an existing session */
	OIDC_SESSION_SAVE_NEW = 1,    /* save a newly created session for the first time */
} oidc_session_save_t;

/* Save or update the session, removing it if it has no state. TRUE includes an update deliberately
 * skipped because the session was removed or the copy is too old. FALSE if storage failed. */
apr_byte_t oidc_session_save(request_rec *r, oidc_session_t *session, oidc_session_save_t first_time);
/* End the session: clear r->user, release the state and remove the session from the cache or from
 * its cookie, marking the removal of one that had state. Always returns TRUE, even if persistent
 * removal failed. */
apr_byte_t oidc_session_kill(request_rec *r, oidc_session_t *session);
/* Remove the cache entry and release the state without changing the browser cookie. Pass known
 * when the session is known to exist even without loaded state, so removal is marked. Returns the
 * result of deleting the session entry. */
apr_byte_t oidc_session_kill_cached(request_rec *r, oidc_session_t *session, apr_byte_t known);
/* Remove the logout index entry if it still points at uuid or the lookup failed. */
void oidc_session_cache_index_remove(request_rec *r, const char *section, const char *key, const char *uuid);
/* Release the JSON state without changing storage. The session itself belongs to r->pool. Returns TRUE. */
apr_byte_t oidc_session_free(request_rec *r, oidc_session_t *session);
/* Populate the session fields from its state. FALSE for absent, invalid or expired state. Invalid
 * or expired state also ends the session as oidc_session_kill does, without marking the removal:
 * a caller that only wants to read a session that may have expired must not extract it. */
apr_byte_t oidc_session_extract(request_rec *r, oidc_session_t *session);
/* Load into an empty session. TRUE includes a cache miss (state remains NULL). FALSE on a cache
 * error, an undecodable entry or a mismatched id. Call oidc_session_extract to check expiry. */
apr_byte_t oidc_session_load_cache_by_uuid(request_rec *r, const oidc_cfg_t *cfg, const char *uuid,
					   oidc_session_t *session);
/* Replace uuid with a fresh identifier in r->pool, or NULL if generation failed. */
void oidc_session_id_new(request_rec *r, oidc_session_t *session);
/* Safe for logs. NULL for a missing id, "***" on hashing failure, otherwise a fingerprint in r->pool. */
const char *oidc_session_id_fingerprint(request_rec *r, const char *uuid);
/* start a brand new session for a newly authenticated user: drop the entry the browser's
 * cookie pointed at, discard its contents and issue a new session id */
void oidc_session_reset(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session);

void oidc_session_set_userinfo_jwt(request_rec *r, oidc_session_t *session, const char *userinfo_jwt);
const char *oidc_session_get_userinfo_jwt(request_rec *r, const oidc_session_t *session);
/* Claims setters borrow their input and store filtered claims. Both getters return references
 * borrowed from the session until those claims are replaced or the session is reset or freed. */
/* whether OIDCBlackListedClaims and OIDCWhiteListedClaims let a claim through */
apr_byte_t oidc_session_claim_is_allowed(request_rec *r, const oidc_cfg_t *cfg, const char *session_key,
					 const char *name);
void oidc_session_set_userinfo_claims(request_rec *r, oidc_session_t *session, oidc_json_t *userinfo_claims);
oidc_json_t *oidc_session_get_userinfo_claims(request_rec *r, const oidc_session_t *session);
void oidc_session_set_idtoken_claims(request_rec *r, oidc_session_t *session, oidc_json_t *idtoken_claims);
oidc_json_t *oidc_session_get_idtoken_claims(request_rec *r, const oidc_session_t *session);
void oidc_session_set_idtoken(request_rec *r, oidc_session_t *session, const char *s_id_token);
const char *oidc_session_get_idtoken(request_rec *r, const oidc_session_t *session);
void oidc_session_set_access_token(request_rec *r, oidc_session_t *session, const char *access_token);
const char *oidc_session_get_access_token(request_rec *r, const oidc_session_t *session);
void oidc_session_set_access_token_type(request_rec *r, oidc_session_t *session, const char *token_type);
const char *oidc_session_get_access_token_type(request_rec *r, const oidc_session_t *session);
/* Set the expiry relative to now in seconds. A negative expires_in leaves it unchanged.
 * The getters return an absolute APR time (-1 if unset) or its decimal representation in seconds
 * (NULL if unset). */
void oidc_session_set_access_token_expires(request_rec *r, oidc_session_t *session, const int expires_in);
apr_time_t oidc_session_get_access_token_expires(request_rec *r, const oidc_session_t *session);
const char *oidc_session_get_access_token_expires2str(request_rec *r, const oidc_session_t *session);
void oidc_session_set_refresh_token(request_rec *r, oidc_session_t *session, const char *refresh_token);
const char *oidc_session_get_refresh_token(request_rec *r, const oidc_session_t *session);
void oidc_session_set_session_expires(request_rec *r, oidc_session_t *session, const apr_time_t expires);
apr_time_t oidc_session_get_session_expires(request_rec *r, const oidc_session_t *session);
void oidc_session_set_cookie_domain(request_rec *r, oidc_session_t *session, const char *cookie_domain);
const char *oidc_session_get_cookie_domain(request_rec *r, const oidc_session_t *session);
apr_byte_t oidc_session_check_cookie_domain(request_rec *r, const oidc_cfg_t *cfg, const oidc_session_t *session);
void oidc_session_log_expires(request_rec *r, const char *msg, apr_time_t session_expires);
void oidc_session_reset_userinfo_last_refresh(request_rec *r, oidc_session_t *session);
void oidc_session_set_userinfo_refresh_interval(request_rec *r, oidc_session_t *session, const int interval);
int oidc_session_get_userinfo_refresh_interval(request_rec *r, const oidc_session_t *session);
apr_time_t oidc_session_get_userinfo_last_refresh(request_rec *r, const oidc_session_t *session);
void oidc_session_set_access_token_last_refresh(request_rec *r, oidc_session_t *session, apr_time_t ts);
apr_time_t oidc_session_get_access_token_last_refresh(request_rec *r, const oidc_session_t *session);
void oidc_session_set_request_state(request_rec *r, oidc_session_t *session, const char *request_state);
const char *oidc_session_get_request_state(request_rec *r, const oidc_session_t *session);
void oidc_session_set_original_url(request_rec *r, oidc_session_t *session, const char *original_url);
const char *oidc_session_get_original_url(request_rec *r, const oidc_session_t *session);
void oidc_session_set_session_state(request_rec *r, oidc_session_t *session, const char *session_state);
const char *oidc_session_get_session_state(request_rec *r, const oidc_session_t *session);
void oidc_session_set_issuer(request_rec *r, oidc_session_t *session, const char *issuer);
const char *oidc_session_get_issuer(request_rec *r, const oidc_session_t *session);
void oidc_session_set_session_new(request_rec *r, oidc_session_t *session, const int is_new);
int oidc_session_get_session_new(request_rec *r, const oidc_session_t *session);
const char *oidc_session_get_scope(request_rec *r, const oidc_session_t *session);
void oidc_session_set_scope(request_rec *r, oidc_session_t *session, const char *scope);
void oidc_session_set_path_auth_request_params(request_rec *r, oidc_session_t *session,
					       const char *auth_request_params);
const char *oidc_session_get_path_auth_request_params(request_rec *r, const oidc_session_t *session);
void oidc_session_set_path_scope(request_rec *r, oidc_session_t *session, const char *path_scope);
const char *oidc_session_get_path_scope(request_rec *r, const oidc_session_t *session);

#endif /* _MOD_AUTH_OPENIDC_SESSION_H_ */
