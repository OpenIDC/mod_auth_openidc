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

#include "session/internal.h"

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
 * retrieve an integer from the session state
 */
static inline int oidc_session_get_int(request_rec *r, const oidc_session_t *session, const char *key, int def_val) {
	int v;
	oidc_json_object_get_int(session->state, key, &v, def_val);
	return v;
}

/*
 * helper functions
 */
static const char *oidc_session_get_key2string(request_rec *r, const oidc_session_t *session, const char *key) {
	char *s_value = NULL;
	oidc_session_get(r, session, key, &s_value);
	return s_value;
}

void oidc_session_set_userinfo_jwt(request_rec *r, oidc_session_t *session, const char *s_userinfo_jwt) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_USERINFO_JWT, s_userinfo_jwt);
}

const char *oidc_session_get_userinfo_jwt(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_USERINFO_JWT);
}

/*
 * compact serialized id_token
 */
void oidc_session_set_idtoken(request_rec *r, oidc_session_t *session, const char *s_id_token) {
	oidc_debug(r, "storing id_token in the session");
	oidc_session_set(r, session, OIDC_SESSION_KEY_IDTOKEN, s_id_token);
}

const char *oidc_session_get_idtoken(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_IDTOKEN);
}

/*
 * access token
 */
void oidc_session_set_access_token(request_rec *r, oidc_session_t *session, const char *access_token) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_ACCESSTOKEN, access_token);
}

const char *oidc_session_get_access_token(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_ACCESSTOKEN);
}

/*
 * access token type
 */
void oidc_session_set_access_token_type(request_rec *r, oidc_session_t *session, const char *token_type) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_ACCESSTOKEN_TYPE, token_type);
}

const char *oidc_session_get_access_token_type(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_ACCESSTOKEN_TYPE);
}

/*
 * access token expires
 */
void oidc_session_set_access_token_expires(request_rec *r, oidc_session_t *session, const int expires_in) {
	if (expires_in > -1) {
		oidc_debug(r, "storing access token expires_in in the session: %d", expires_in);
		oidc_session_set_timestamp(r, session, OIDC_SESSION_KEY_ACCESSTOKEN_EXPIRES,
					   apr_time_now() + apr_time_from_sec(expires_in));
	}
}

apr_time_t oidc_session_get_access_token_expires(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2timestamp(r, session, OIDC_SESSION_KEY_ACCESSTOKEN_EXPIRES);
}

const char *oidc_session_get_access_token_expires2str(request_rec *r, const oidc_session_t *session) {
	apr_time_t expires = oidc_session_get_access_token_expires(r, session);
	return (expires > -1) ? apr_psprintf(r->pool, "%" APR_TIME_T_FMT, apr_time_sec(expires)) : NULL;
}

/*
 * refresh token
 */
void oidc_session_set_refresh_token(request_rec *r, oidc_session_t *session, const char *refresh_token) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_REFRESH_TOKEN, refresh_token);
}

const char *oidc_session_get_refresh_token(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_REFRESH_TOKEN);
}

/*
 * session expires
 */
void oidc_session_set_session_expires(request_rec *r, oidc_session_t *session, const apr_time_t expires) {
	oidc_session_set_timestamp(r, session, OIDC_SESSION_KEY_SESSION_EXPIRES, expires);
}

apr_time_t oidc_session_get_session_expires(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2timestamp(r, session, OIDC_SESSION_KEY_SESSION_EXPIRES);
}

/*
 * cookie domain
 */
void oidc_session_set_cookie_domain(request_rec *r, oidc_session_t *session, const char *cookie_domain) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_COOKIE_DOMAIN, cookie_domain);
}

const char *oidc_session_get_cookie_domain(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_COOKIE_DOMAIN);
}

/*
 * userinfo last refresh
 */

void oidc_session_set_userinfo_refresh_interval(request_rec *r, oidc_session_t *session, const int interval) {
	oidc_session_set_int(r, session, OIDC_SESSION_KEY_USERINFO_REFRESH_INTERVAL, interval);
}

int oidc_session_get_userinfo_refresh_interval(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_int(r, session, OIDC_SESSION_KEY_USERINFO_REFRESH_INTERVAL, -1);
}

void oidc_session_reset_userinfo_last_refresh(request_rec *r, oidc_session_t *session) {
	oidc_session_set_timestamp(r, session, OIDC_SESSION_KEY_USERINFO_LAST_REFRESH, apr_time_now());
}

apr_time_t oidc_session_get_userinfo_last_refresh(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2timestamp(r, session, OIDC_SESSION_KEY_USERINFO_LAST_REFRESH);
}

/*
 * access_token last refresh
 */
void oidc_session_set_access_token_last_refresh(request_rec *r, oidc_session_t *session, apr_time_t ts) {
	oidc_session_set_timestamp(r, session, OIDC_SESSION_KEY_ACCESS_TOKEN_LAST_REFRESH, ts);
}

apr_time_t oidc_session_get_access_token_last_refresh(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2timestamp(r, session, OIDC_SESSION_KEY_ACCESS_TOKEN_LAST_REFRESH);
}

/*
 * request state
 */
void oidc_session_set_request_state(request_rec *r, oidc_session_t *session, const char *request_state) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_REQUEST_STATE, request_state);
}

const char *oidc_session_get_request_state(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_REQUEST_STATE);
}

/*
 * original url
 */
void oidc_session_set_original_url(request_rec *r, oidc_session_t *session, const char *original_url) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_ORIGINAL_URL, original_url);
}

const char *oidc_session_get_original_url(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_ORIGINAL_URL);
}

/*
 * session state
 */
void oidc_session_set_session_state(request_rec *r, oidc_session_t *session, const char *session_state) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_SESSION_STATE, session_state);
}

const char *oidc_session_get_session_state(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_SESSION_STATE);
}

/*
 * issuer
 */
void oidc_session_set_issuer(request_rec *r, oidc_session_t *session, const char *issuer) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_ISSUER, issuer);
}

const char *oidc_session_get_issuer(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_ISSUER);
}

/*
 * new session
 */
void oidc_session_set_session_new(request_rec *r, oidc_session_t *session, const int is_new) {
	if (session->state == NULL)
		session->state = oidc_json_object();
	if (is_new)
		oidc_json_object_set_new(session->state, OIDC_SESSION_KEY_SESSION_IS_NEW, oidc_json_integer(1));
	else
		oidc_json_object_del(session->state, OIDC_SESSION_KEY_SESSION_IS_NEW);
}

int oidc_session_get_session_new(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_int(r, session, OIDC_SESSION_KEY_SESSION_IS_NEW, 0);
}

/*
 * scope
 */
void oidc_session_set_scope(request_rec *r, oidc_session_t *session, const char *scope) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_SCOPE, scope);
}

const char *oidc_session_get_scope(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_SCOPE);
}

void oidc_session_set_path_auth_request_params(request_rec *r, oidc_session_t *session,
					       const char *auth_request_params) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_PATH_AUTH_REQUEST_PARAMS, auth_request_params);
}

const char *oidc_session_get_path_auth_request_params(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_PATH_AUTH_REQUEST_PARAMS);
}

void oidc_session_set_path_scope(request_rec *r, oidc_session_t *session, const char *path_scope) {
	oidc_session_set(r, session, OIDC_SESSION_KEY_PATH_SCOPE, path_scope);
}

const char *oidc_session_get_path_scope(request_rec *r, const oidc_session_t *session) {
	return oidc_session_get_key2string(r, session, OIDC_SESSION_KEY_PATH_SCOPE);
}
