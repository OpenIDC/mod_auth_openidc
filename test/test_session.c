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

/*
 * Tests for session/ — save/load roundtrips with the server-side cache, the session id, the format version,
 * the access-token / userinfo last-refresh timestamps and a getter/setter roundtrip, and the helpers that the
 * other files of the session tests use. The self-contained client-cookie backend, the fallback to a cookie, the
 * removal of a session and the claims are in test_session_<topic>.c.
 */

#include "test_session.h"

/* copy every Set-Cookie written during a save into the request Cookie header so
 * the next load reads it back — bridges err_headers_out -> headers_in and works
 * regardless of how many chunks the (potentially chunked) session cookie spans */
void replay_set_cookies(request_rec *r) {
	const apr_array_header_t *arr = apr_table_elts(r->err_headers_out);
	char *cookie = NULL;
	for (int i = 0; i < arr->nelts; i++) {
		const apr_table_entry_t *e = &((const apr_table_entry_t *)arr->elts)[i];
		if ((e->key == NULL) || (_oidc_strcmp(e->key, "Set-Cookie") != 0))
			continue;
		/* keep only the "name=value" part, dropping the cookie attributes */
		char *nv = apr_pstrdup(r->pool, e->val);
		char *semi = strchr(nv, ';');
		if (semi != NULL)
			*semi = '\0';
		cookie = (cookie == NULL) ? nv : apr_psprintf(r->pool, "%s; %s", cookie, nv);
	}
	apr_table_unset(r->err_headers_out, "Set-Cookie");
	if (cookie != NULL)
		apr_table_set(r->headers_in, "Cookie", cookie);
}

START_TEST(test_session_cache_roundtrip) {
	request_rec *r = oidc_test_request_get();

	/* default OIDCSessionType is server-cache: persist under a known uuid, then
	 * inject the matching session cookie so the reload resolves it from the shm
	 * cache */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	const char *uuid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "alice@idp.example.com");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	oidc_session_set_access_token(r, session, "AT-cache");
	/* a post-2038 expiry must round-trip intact (regression for the old 32-bit narrowing) */
	apr_time_t after_2038 = apr_time_from_sec((apr_time_t)INT_MAX + 86400);
	oidc_session_set_session_expires(r, session, after_2038);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));

	oidc_session_t *z2 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z2), TRUE);
	ck_assert_str_eq(z2->remote_user, "alice@idp.example.com");
	ck_assert_str_eq(oidc_session_get_issuer(r, z2), "https://idp.example.com");
	ck_assert_str_eq(oidc_session_get_access_token(r, z2), "AT-cache");
	ck_assert(oidc_session_get_session_expires(r, z2) == after_2038);

	oidc_session_free(r, session);
	oidc_session_free(r, z2);
}
END_TEST

/* the exported/logged session identifier is a non-reversible fingerprint, never the identifier
 * itself: with server-side caching the identifier is the session cookie value */
START_TEST(test_session_id_fingerprint) {
	request_rec *r = oidc_test_request_get();
	const char *uuid = "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface";

	ck_assert_ptr_null(oidc_session_id_fingerprint(r, NULL));

	const char *fp = oidc_session_id_fingerprint(r, uuid);
	ck_assert_ptr_nonnull(fp);
	ck_assert_uint_eq(strlen(fp), 16);
	/* neither the identifier nor any part of it */
	ck_assert_str_ne(fp, uuid);
	ck_assert_ptr_null(strstr(uuid, fp));
	/* base64url alphabet only, so it is safe in any log format */
	ck_assert_uint_eq(strspn(fp, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"), 16);
	/* deterministic, so the lines of one session correlate */
	ck_assert_str_eq(fp, oidc_session_id_fingerprint(r, uuid));
	/* and distinct for a different identifier */
	ck_assert_str_ne(
	    fp, oidc_session_id_fingerprint(r, "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacf"));
}
END_TEST

/* a successful save and load export the fingerprint of the session identifier into the
 * request notes and environment for log correlation */
START_TEST(test_session_id_exported_for_log_correlation) {
	request_rec *r = oidc_test_request_get();

	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	/* no session was loaded: nothing may be exported yet */
	ck_assert_ptr_null(apr_table_get(r->notes, "OIDC_SESSION_ID"));

	const char *uuid = "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface";
	const char *fp = oidc_session_id_fingerprint(r, uuid);
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "alice@idp.example.com");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	/* the save exported the (new) session's fingerprint, not its identifier */
	const char *s_notes = apr_table_get(r->notes, "OIDC_SESSION_ID");
	ck_assert_ptr_nonnull(s_notes);
	ck_assert_str_eq(s_notes, fp);
	ck_assert_str_ne(s_notes, uuid);
	const char *s_env = apr_table_get(r->subprocess_env, "OIDC_SESSION_ID");
	ck_assert_ptr_nonnull(s_env);
	ck_assert_str_eq(s_env, fp);

	/* clear and reload: the load exports it again */
	apr_table_unset(r->notes, "OIDC_SESSION_ID");
	apr_table_unset(r->subprocess_env, "OIDC_SESSION_ID");
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	oidc_session_t *z2 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z2), TRUE);
	s_notes = apr_table_get(r->notes, "OIDC_SESSION_ID");
	ck_assert_ptr_nonnull(s_notes);
	ck_assert_str_eq(s_notes, fp);
	s_env = apr_table_get(r->subprocess_env, "OIDC_SESSION_ID");
	ck_assert_ptr_nonnull(s_env);
	ck_assert_str_eq(s_env, fp);

	oidc_session_free(r, session);
	oidc_session_free(r, z2);
}
END_TEST

START_TEST(test_session_reset_starts_a_new_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* stand in for the session the browser's cookie pointed at: a known id, with contents
	 * and the back-channel logout indexes belonging to whoever created it */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	const char *planted = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
	session->uuid = apr_pstrdup(r->pool, planted);
	session->sid = apr_pstrdup(r->pool, "sid-of-previous-occupant");
	session->sub = apr_pstrdup(r->pool, "sub-of-previous-occupant");
	session->remote_user = apr_pstrdup(r->pool, "mallory@idp.example.com");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_refresh_token(r, session, "RT-planted");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	/* the cache entry exists under the planted id */
	char *s_json = NULL;
	ck_assert_int_eq(oidc_cache_get_session(r, planted, &s_json), TRUE);
	ck_assert_ptr_nonnull(s_json);
	char *index = NULL;
	oidc_cache_get_sid(r, "sid-of-previous-occupant", &index);
	ck_assert_ptr_nonnull(index);

	oidc_session_reset(r, cfg, session);

	/* a login must not adopt the presented id, nor anything it was carrying */
	ck_assert_ptr_nonnull(session->uuid);
	ck_assert_msg(_oidc_strcmp(session->uuid, planted) != 0, "the session must be re-keyed on login");
	ck_assert_ptr_null(session->sid);
	ck_assert_ptr_null(session->sub);
	ck_assert_ptr_null(session->remote_user);
	ck_assert_ptr_null(oidc_session_get_refresh_token(r, session));

	/* and the entry the presented id pointed at is gone, so it is no longer a live handle */
	s_json = NULL;
	oidc_cache_get_session(r, planted, &s_json);
	ck_assert_ptr_null(s_json);

	/* with the index entries that pointed to it, which the new login does not replace when it is another user's */
	index = NULL;
	oidc_cache_get_sid(r, "sid-of-previous-occupant", &index);
	ck_assert_ptr_null(index);
	oidc_cache_get_sub(r, "sub-of-previous-occupant", &index);
	ck_assert_ptr_null(index);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_session_last_refresh_timestamps) {
	request_rec *r = oidc_test_request_get();

	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* access-token last-refresh roundtrips at second granularity */
	apr_time_t ts = apr_time_now();
	oidc_session_set_access_token_last_refresh(r, session, ts);
	ck_assert_int_eq((int)apr_time_sec(oidc_session_get_access_token_last_refresh(r, session)),
			 (int)apr_time_sec(ts));

	/* reset_userinfo_last_refresh stamps "now"; assert via ck_assert() so the 64-bit apr_time_t
	 * is compared natively. old libcheck (RHEL/Rocky 7, check < 0.10.0) truncates ck_assert_int_*
	 * operands to 32-bit int, which mangles the microsecond timestamp into a (often negative) value */
	oidc_session_reset_userinfo_last_refresh(r, session);
	ck_assert(oidc_session_get_userinfo_last_refresh(r, session) > 0);

	/* an access token without an expiry has none to pass on; one with an expiry passes on when, in seconds */
	ck_assert_ptr_null(oidc_session_get_access_token_expires2str(r, session));
	oidc_session_set_access_token_expires(r, session, -1);
	ck_assert_ptr_null(oidc_session_get_access_token_expires2str(r, session));
	const apr_time_t before = apr_time_sec(apr_time_now());
	oidc_session_set_access_token_expires(r, session, 3600);
	/* the clock is read again rather than given a second: a builder under load holds a test up for longer */
	const apr_time_t after = apr_time_sec(apr_time_now());
	const char *expires = oidc_session_get_access_token_expires2str(r, session);
	ck_assert_ptr_nonnull(expires);
	const apr_int64_t at = apr_atoi64(expires);
	ck_assert_msg((at >= before + 3600) && (at <= after + 3600),
		      "expires %s, set between %" APR_TIME_T_FMT " and %" APR_TIME_T_FMT, expires, before, after);

	oidc_session_free(r, session);
}
END_TEST

START_TEST(test_session_getter_setter_roundtrip) {
	request_rec *r = oidc_test_request_get();

	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	oidc_session_set_issuer(r, session, "https://op.example.org");
	oidc_session_set_access_token(r, session, "AT");
	oidc_session_set_access_token_type(r, session, "Bearer");
	oidc_session_set_refresh_token(r, session, "RT");
	oidc_session_set_scope(r, session, "openid profile");
	oidc_session_set_session_state(r, session, "sstate");
	oidc_session_set_original_url(r, session, "https://www.example.com/protected/");
	oidc_session_set_path_auth_request_params(r, session, "prompt=consent");
	oidc_session_set_path_scope(r, session, "openid profile email");

	ck_assert_str_eq(oidc_session_get_issuer(r, session), "https://op.example.org");
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT");
	ck_assert_str_eq(oidc_session_get_access_token_type(r, session), "Bearer");
	ck_assert_str_eq(oidc_session_get_refresh_token(r, session), "RT");
	ck_assert_str_eq(oidc_session_get_scope(r, session), "openid profile");
	ck_assert_str_eq(oidc_session_get_session_state(r, session), "sstate");
	ck_assert_str_eq(oidc_session_get_original_url(r, session), "https://www.example.com/protected/");
	ck_assert_str_eq(oidc_session_get_path_auth_request_params(r, session), "prompt=consent");
	ck_assert_str_eq(oidc_session_get_path_scope(r, session), "openid profile email");
	/* an unset value reads back as NULL (drives the fallback in the session-management "check" handler) */
	oidc_session_set_path_scope(r, session, NULL);
	ck_assert_ptr_null(oidc_session_get_path_scope(r, session));

	oidc_session_free(r, session);
}
END_TEST

/* the value of the response's Set-Cookie for the named cookie, or NULL */
const char *e2e_set_cookie_value(request_rec *r, const char *name) {
	const char *prefix = apr_pstrcat(r->pool, name, "=", NULL);
	const apr_array_header_t *arr = apr_table_elts(r->err_headers_out);
	for (int i = 0; i < arr->nelts; i++) {
		const apr_table_entry_t *e = &((const apr_table_entry_t *)arr->elts)[i];
		if ((e->key == NULL) || (_oidc_strcmp(e->key, "Set-Cookie") != 0) ||
		    (_oidc_strncmp(e->val, prefix, _oidc_strlen(prefix)) != 0))
			continue;
		char *value = apr_pstrdup(r->pool, e->val + _oidc_strlen(prefix));
		char *semi = strchr(value, ';');
		if (semi != NULL)
			*semi = '\0';
		return value;
	}
	return NULL;
}

/* what a browser makes of a response: a cookie that is set replaces the one it has by that name, one that is set to
 * nothing is dropped, and the others stay; the result is the Cookie header of the next request */
void e2e_browser_cookies(request_rec *r) {
	apr_table_t *jar = apr_table_make(r->pool, 8);
	const char *sent = apr_table_get(r->headers_in, "Cookie");
	char *last = NULL;
	for (char *tok = apr_strtok(apr_pstrdup(r->pool, sent ? sent : ""), ";", &last); tok != NULL;
	     tok = apr_strtok(NULL, ";", &last)) {
		while (*tok == ' ')
			tok++;
		char *eq = strchr(tok, '=');
		if (eq == NULL)
			continue;
		*eq = '\0';
		apr_table_set(jar, tok, eq + 1);
	}

	const apr_array_header_t *arr = apr_table_elts(r->err_headers_out);
	for (int i = 0; i < arr->nelts; i++) {
		const apr_table_entry_t *e = &((const apr_table_entry_t *)arr->elts)[i];
		if ((e->key == NULL) || (_oidc_strcmp(e->key, "Set-Cookie") != 0))
			continue;
		char *nv = apr_pstrdup(r->pool, e->val);
		char *semi = strchr(nv, ';');
		if (semi != NULL)
			*semi = '\0';
		char *eq = strchr(nv, '=');
		if (eq == NULL)
			continue;
		*eq = '\0';
		if (eq[1] == '\0')
			apr_table_unset(jar, nv);
		else
			apr_table_set(jar, nv, eq + 1);
	}
	apr_table_unset(r->err_headers_out, "Set-Cookie");

	char *cookie = NULL;
	arr = apr_table_elts(jar);
	for (int i = 0; i < arr->nelts; i++) {
		const apr_table_entry_t *e = &((const apr_table_entry_t *)arr->elts)[i];
		cookie = apr_psprintf(r->pool, "%s%s%s=%s", cookie ? cookie : "", cookie ? "; " : "", e->key, e->val);
	}
	if (cookie != NULL)
		apr_table_set(r->headers_in, "Cookie", cookie);
	else
		apr_table_unset(r->headers_in, "Cookie");
}

/* the session cookies that the browser holds: the one by the name itself, its chunks and their counter */
const char *e2e_browser_session_cookies(request_rec *r) {
	const char *name = oidc_cfg_dir_cookie_get(r);
	const char *sent = apr_table_get(r->headers_in, "Cookie");
	const char *found = NULL;
	char *last = NULL;
	for (char *tok = apr_strtok(apr_pstrdup(r->pool, sent ? sent : ""), ";", &last); tok != NULL;
	     tok = apr_strtok(NULL, ";", &last)) {
		while (*tok == ' ')
			tok++;
		if (_oidc_strncmp(tok, name, _oidc_strlen(name)) == 0)
			found = apr_psprintf(r->pool, "%s%s%s", found ? found : "", found ? "; " : "", tok);
	}
	return found;
}

/* a cache that takes nothing and holds nothing */
static apr_byte_t e2e_refusing_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	*value = NULL;
	return TRUE;
}

static apr_byte_t e2e_refusing_cache_set(request_rec *r, const char *section, const char *key, const char *value,
					 apr_time_t expiry) {
	return FALSE;
}

oidc_cache_t e2e_refusing_cache = {"refusing", 1, NULL, NULL, e2e_refusing_cache_get, e2e_refusing_cache_set, NULL};

/* corrupted cache entries: a non-object id_token claims value, an expired
 * session, and a session id mismatch */
START_TEST(test_session_cache_corruption) {
	request_rec *r = oidc_test_request_get();
	const char *uuid = "cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe";
	apr_time_t future = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_t *session = NULL;

	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));

	/* 1: id_token claims is a string rather than an object */
	char *s_json = apr_psprintf(r->pool, "{\"i\":\"%s\",\"e\":%d,\"r\":\"alice\",\"idc\":\"corrupt\"}", uuid,
				    (int)apr_time_sec(future));
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, s_json, future), TRUE);
	ck_assert_int_eq(oidc_session_load(r, &session), FALSE);
	oidc_session_free(r, session);

	/* 2: the session has expired */
	s_json = apr_psprintf(r->pool, "{\"i\":\"%s\",\"e\":%d,\"r\":\"alice\"}", uuid,
			      (int)apr_time_sec(apr_time_now() - apr_time_from_sec(60)));
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, s_json, future), TRUE);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	ck_assert_int_eq(oidc_session_load(r, &session), FALSE);
	oidc_session_free(r, session);

	/* 3: the stored session id differs from the cache key */
	s_json =
	    apr_psprintf(r->pool, "{\"i\":\"some-other-uuid\",\"e\":%d,\"r\":\"alice\"}", (int)apr_time_sec(future));
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, s_json, future), TRUE);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	ck_assert_int_eq(oidc_session_load(r, &session), FALSE);
	oidc_session_free(r, session);
}
END_TEST

/*
 * the payload format version: a session written before the field existed still loads, one written
 * by a newer module is discarded rather than read with the wrong meaning attached to its keys, and
 * what this module writes carries the version it claims to write
 */
START_TEST(test_session_format_version) {
	request_rec *r = oidc_test_request_get();
	const char *uuid = "beefbeefbeefbeefbeefbeefbeefbeefbeefbeefbeefbeefbeefbeefbeefbeef";
	apr_time_t future = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_t *session = NULL;
	char *s_json = NULL;

	/* 1: no version at all - the layout written before the field existed - still loads */
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	s_json = apr_psprintf(r->pool, "{\"i\":\"%s\",\"e\":%d,\"r\":\"alice\"}", uuid, (int)apr_time_sec(future));
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, s_json, future), TRUE);
	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	ck_assert_str_eq(session->remote_user, "alice");
	oidc_session_free(r, session);

	/* 2: the version this module writes loads too */
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	s_json =
	    apr_psprintf(r->pool, "{\"v\":1,\"i\":\"%s\",\"e\":%d,\"r\":\"alice\"}", uuid, (int)apr_time_sec(future));
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, s_json, future), TRUE);
	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	oidc_session_free(r, session);

	/* 3: a version from the future is rejected, so the user re-authenticates here; the rejected
	 * (refcounted) object must not be left on the struct, where a fallback cookie load would
	 * overwrite the pointer and leak it */
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	s_json =
	    apr_psprintf(r->pool, "{\"v\":99,\"i\":\"%s\",\"e\":%d,\"r\":\"alice\"}", uuid, (int)apr_time_sec(future));
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, s_json, future), TRUE);
	ck_assert_int_eq(oidc_session_load(r, &session), FALSE);
	ck_assert_ptr_null(session->state);
	oidc_session_free(r, session);

	/* 4: what save() writes carries the version, so another server can apply the checks above.
	 * Drop the cookie first so this starts from a genuinely new session rather than depending on
	 * the load above having rejected one. */
	apr_table_unset(r->headers_in, "Cookie");
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "bob");
	session->expiry = future;
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	s_json = NULL;
	oidc_cache_get_session(r, session->uuid, &s_json);
	ck_assert_ptr_nonnull(s_json);
	ck_assert_msg(_oidc_strstr(s_json, "\"v\":1") != NULL, "the saved payload must carry the format version: %s",
		      s_json);
	oidc_session_free(r, session);
}
END_TEST

/* a session round-trips through the cache backend: load it back by uuid, mutate it, and load it
 * again; a state-less save then clears the sid/sub logout indexes */
START_TEST(test_session_load_mutate_reload) {
	request_rec *r = oidc_test_request_get();
	const char *uuid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->uuid = apr_pstrdup(r->pool, uuid);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, session);

	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	oidc_session_t *z2 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z2), TRUE);
	ck_assert_str_eq(oidc_session_get_issuer(r, z2), "https://idp.example.com");
	oidc_session_set_issuer(r, z2, "https://other.example.org");
	ck_assert_str_eq(oidc_session_get_issuer(r, z2), "https://other.example.org");
	oidc_session_free(r, z2);

	/* a second load still yields the document as it was stored */
	oidc_session_t *z3 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z3), TRUE);
	ck_assert_str_eq(oidc_session_get_issuer(r, z3), "https://idp.example.com");
	oidc_session_free(r, z3);

	/* saving a state-less session with sid/sub indexes clears those cache entries;
	 * load it from a cookie-less request so its state is naturally empty */
	apr_table_unset(r->headers_in, "Cookie");
	oidc_session_t *z4 = NULL;
	oidc_session_load(r, &z4);
	ck_assert_ptr_null(z4->state);
	z4->uuid = apr_pstrdup(r->pool, uuid);
	z4->sid = apr_pstrdup(r->pool, "kill-sid");
	z4->sub = apr_pstrdup(r->pool, "kill-sub");
	ck_assert_int_eq(oidc_session_save(r, z4, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, z4);
}
END_TEST

/* Removing an older session must preserve a sub index that now points to a newer session. */
START_TEST(test_session_sub_index_survives_older_session_kill) {
	request_rec *r = oidc_test_request_get();
	const char *uuid1 = "1111111111111111111111111111111111111111111111111111111111111111";
	const char *uuid2 = "2222222222222222222222222222222222222222222222222222222222222222";
	const char *sub = "alice@https://idp.example.com";
	char *sub_uuid = NULL;

	/* login on device A, then on device B: the shared slot ends up pointing at B */
	oidc_session_t *z1 = NULL;
	oidc_session_load(r, &z1);
	z1->uuid = apr_pstrdup(r->pool, uuid1);
	z1->remote_user = apr_pstrdup(r->pool, "alice");
	z1->sub = apr_pstrdup(r->pool, sub);
	z1->sid = apr_pstrdup(r->pool, "sid-device-a");
	z1->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, z1, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, z1, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, z1);

	oidc_session_t *z2 = NULL;
	oidc_session_load(r, &z2);
	z2->uuid = apr_pstrdup(r->pool, uuid2);
	z2->remote_user = apr_pstrdup(r->pool, "alice");
	z2->sub = apr_pstrdup(r->pool, sub);
	z2->sid = apr_pstrdup(r->pool, "sid-device-b");
	z2->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, z2, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, z2, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, z2);

	ck_assert_int_eq(oidc_cache_get_sub(r, sub, &sub_uuid), TRUE);
	ck_assert_str_eq(sub_uuid, uuid2);

	/* device A's session is killed (logout or expiry): B's index entry must survive */
	oidc_session_t *z3 = NULL;
	oidc_session_load(r, &z3);
	ck_assert_ptr_null(z3->state);
	z3->uuid = apr_pstrdup(r->pool, uuid1);
	z3->sub = apr_pstrdup(r->pool, sub);
	z3->sid = apr_pstrdup(r->pool, "sid-device-a");
	char *sid_uuid = NULL;
	ck_assert_int_eq(oidc_cache_get_sid(r, z3->sid, &sid_uuid), TRUE);
	ck_assert_ptr_nonnull(sid_uuid);
	ck_assert_str_eq(sid_uuid, uuid1);
	ck_assert_int_eq(oidc_session_save(r, z3, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, z3);

	sub_uuid = NULL;
	ck_assert_int_eq(oidc_cache_get_sub(r, sub, &sub_uuid), TRUE);
	ck_assert_ptr_nonnull(sub_uuid);
	ck_assert_str_eq(sub_uuid, uuid2);

	/* its sid is its own, so that index entry goes with it, and B's stays */
	sid_uuid = NULL;
	oidc_cache_get_sid(r, "sid-device-a", &sid_uuid);
	ck_assert_ptr_null(sid_uuid);
	ck_assert_int_eq(oidc_cache_get_sid(r, "sid-device-b", &sid_uuid), TRUE);
	ck_assert_ptr_nonnull(sid_uuid);
	ck_assert_str_eq(sid_uuid, uuid2);

	/* killing the session the slot points at does clear it */
	oidc_session_t *z4 = NULL;
	oidc_session_load(r, &z4);
	ck_assert_ptr_null(z4->state);
	z4->uuid = apr_pstrdup(r->pool, uuid2);
	z4->sub = apr_pstrdup(r->pool, sub);
	ck_assert_int_eq(oidc_session_save(r, z4, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, z4);

	sub_uuid = NULL;
	oidc_cache_get_sub(r, sub, &sub_uuid);
	ck_assert_ptr_null(sub_uuid);
}
END_TEST

/* setting the session-new marker on a freshly cleared session allocates its state */
START_TEST(test_session_set_new_on_empty_state) {
	request_rec *r = oidc_test_request_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	ck_assert_ptr_null(session->state);
	oidc_session_set_session_new(r, session, 1);
	ck_assert_int_eq(oidc_session_get_session_new(r, session), 1);
	oidc_session_set_session_new(r, session, 0);
	ck_assert_int_eq(oidc_session_get_session_new(r, session), 0);
	oidc_session_free(r, session);
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/* give the session something to store and save it: what a login does after it has the user; the cookies that the
 * load set (the fixture's request presents a session cookie that is in no cache, which the load deletes) go first */
static apr_byte_t test_session_fault_save(request_rec *r, oidc_session_t *session) {
	apr_table_unset(r->err_headers_out, "Set-Cookie");
	apr_table_unset(r->headers_out, "Set-Cookie");
	session->remote_user = apr_pstrdup(r->pool, "eve");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	return oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW);
}

/* nothing that a browser could present for a session that has none */
static void test_session_fault_assert_not_stored(request_rec *r) {
	char *s_json = NULL;
	ck_assert_ptr_null(apr_table_get(r->err_headers_out, "Set-Cookie"));
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Set-Cookie"));
	oidc_cache_get_session(r, "(null)", &s_json);
	ck_assert_ptr_null(s_json);
}

/* a session takes its identifier from random bytes: when there are none, the session is not saved, in the cache nor
 * in a cookie, also not where the cache would otherwise fall back to the cookie */
START_TEST(test_session_fault_save_without_an_id) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_session_t *session = NULL;

	for (int fallback = 0; fallback <= 1; fallback++) {
		cfg->session_cache_fallback_to_cookie = fallback;

		/* a request without a session: the one it starts with gets its identifier when it is loaded */
		oidc_test_fault_arm("RAND_bytes", 0, -1);
		oidc_session_load(r, &session);
		ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 1);
		oidc_test_fault_clear();
		ck_assert_ptr_null(session->uuid);
		ck_assert_int_eq(test_session_fault_save(r, session), FALSE);
		test_session_fault_assert_not_stored(r);
		oidc_session_free(r, session);

		/* a login replaces the session that the browser presented by a new one */
		oidc_session_load(r, &session);
		ck_assert_ptr_nonnull(session->uuid);
		oidc_test_fault_arm("RAND_bytes", 0, -1);
		oidc_session_reset(r, cfg, session);
		ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 1);
		oidc_test_fault_clear();
		ck_assert_ptr_null(session->uuid);
		ck_assert_int_eq(test_session_fault_save(r, session), FALSE);
		test_session_fault_assert_not_stored(r);
		oidc_session_free(r, session);
	}
}
END_TEST
#endif

int main(void) {
	Suite *s = suite_create("session");

	TCase *c = oidc_test_tcase(s, "session", 0);
	tcase_add_test(c, test_session_cache_roundtrip);
	tcase_add_test(c, test_session_id_fingerprint);
	tcase_add_test(c, test_session_id_exported_for_log_correlation);
	tcase_add_test(c, test_session_reset_starts_a_new_session);
	tcase_add_test(c, test_session_last_refresh_timestamps);
	tcase_add_test(c, test_session_getter_setter_roundtrip);
	tcase_add_test(c, test_session_cache_corruption);
	tcase_add_test(c, test_session_format_version);
	tcase_add_test(c, test_session_load_mutate_reload);
	tcase_add_test(c, test_session_sub_index_survives_older_session_kill);
	tcase_add_test(c, test_session_set_new_on_empty_state);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(c, test_session_fault_save_without_an_id);
#endif

	oidc_test_session_cookie(s);
	oidc_test_session_fallback(s);
	oidc_test_session_removal(s);
	oidc_test_session_claims(s);

	return oidc_test_suite_run(s);
}
