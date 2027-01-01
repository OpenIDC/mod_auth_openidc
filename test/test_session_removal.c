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

#include "test_session.h"

/*
 * store a session, indexed by sid and sub, and present it in the request Cookie header; under the id that it is given
 * when it is made, so that nothing that an earlier run left in a cache that keeps its entries is found for it
 */
static const char *e2e_stored_session(request_rec *r, const char *sid, const char *sub) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	const char *uuid = apr_pstrdup(r->pool, session->uuid);
	session->remote_user = apr_pstrdup(r->pool, "erin");
	session->sid = apr_pstrdup(r->pool, sid);
	session->sub = apr_pstrdup(r->pool, sub);
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, session);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));
	apr_table_clear(r->err_headers_out);
	return uuid;
}

static apr_byte_t e2e_session_stored(request_rec *r, const char *uuid) {
	char *value = NULL;
	oidc_cache_get_session(r, uuid, &value);
	return (value != NULL);
}

/*
 * a session that is removed, e.g. by a logout, while another request is using a copy of it that it loaded before, is
 * not stored again when that request is done with it, e.g. after refreshing the access token; nor are its index
 * entries, and that request sets no cookie for it; an update before the removal is stored as ever
 */
START_TEST(test_session_update_after_removal_not_stored) {
	request_rec *r = oidc_test_request_get();
	const char *sid = "sid-removed-in-flight";
	const char *sub = "erin-in-flight@https://idp.example.com";
	const char *uuid = e2e_stored_session(r, sid, sub);

	oidc_session_t *in_flight = NULL;
	ck_assert_int_eq(oidc_session_load(r, &in_flight), TRUE);
	oidc_session_t *logout = NULL;
	ck_assert_int_eq(oidc_session_load(r, &logout), TRUE);

	oidc_session_set_access_token(r, in_flight, "AT-before");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_int_eq(e2e_session_stored(r, uuid), TRUE);
	ck_assert_str_eq(e2e_set_cookie_value(r, oidc_cfg_dir_cookie_get(r)), uuid);

	oidc_session_kill(r, logout);
	ck_assert_int_eq(e2e_session_stored(r, uuid), FALSE);
	apr_table_clear(r->err_headers_out);

	oidc_session_set_access_token(r, in_flight, "AT-after");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_msg(e2e_session_stored(r, uuid) == FALSE, "the removed session was stored again");
	char *v = NULL;
	oidc_cache_get_sid(r, sid, &v);
	ck_assert_ptr_null(v);
	oidc_cache_get_sub(r, sub, &v);
	ck_assert_ptr_null(v);
	ck_assert_ptr_null(e2e_set_cookie_value(r, oidc_cfg_dir_cookie_get(r)));

	oidc_session_free(r, in_flight);
}
END_TEST

/*
 * a cache that passes everything on to the configured one, and that has a session removed right after the first read
 * that it is armed for: a removal that comes in between the reads and the writes of another request
 */
static oidc_cache_t e2e_racing_cache;

static oidc_cache_t *e2e_racing_cache_impl = NULL;

static oidc_session_t *e2e_racing_cache_removes = NULL;

static apr_byte_t e2e_racing_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	const apr_byte_t rc = e2e_racing_cache_impl->get(r, section, key, value);
	if (e2e_racing_cache_removes != NULL) {
		oidc_session_t *session = e2e_racing_cache_removes;
		e2e_racing_cache_removes = NULL;
		/* as a back-channel logout does, so that the cookies that the update sets are its own */
		ck_assert_int_eq(oidc_session_kill_cached(r, session, FALSE), TRUE);
	}
	return rc;
}

/* it also counts the markers of a removal that are written, and can be one that takes no session, as when a session
 * is too large for it */
static int e2e_racing_cache_markers = 0;

static apr_byte_t e2e_racing_cache_takes_sessions = TRUE;

static apr_byte_t e2e_racing_cache_section_is(const char *section, const char *name) {
	const size_t n = _oidc_strlen(section);
	const size_t m = _oidc_strlen(name);
	return ((n >= m) && (_oidc_strcmp(section + n - m, name) == 0)) ? TRUE : FALSE;
}

static apr_byte_t e2e_racing_cache_set(request_rec *r, const char *section, const char *key, const char *value,
				       apr_time_t expiry) {
	if (value != NULL) {
		if (e2e_racing_cache_section_is(section, OIDC_CACHE_SECTION_SESSION_REMOVED) == TRUE)
			e2e_racing_cache_markers++;
		if ((e2e_racing_cache_takes_sessions == FALSE) &&
		    (e2e_racing_cache_section_is(section, OIDC_CACHE_SECTION_SESSION) == TRUE))
			return FALSE;
	}
	return e2e_racing_cache_impl->set(r, section, key, value, expiry);
}

static oidc_cache_t *e2e_racing_cache_install(oidc_cfg_t *cfg, oidc_session_t *removes, apr_byte_t takes_sessions) {
	oidc_cache_t *impl = cfg->cache.impl;
	e2e_racing_cache = *impl;
	e2e_racing_cache.get = e2e_racing_cache_get;
	e2e_racing_cache.set = e2e_racing_cache_set;
	e2e_racing_cache_impl = impl;
	e2e_racing_cache_removes = removes;
	e2e_racing_cache_markers = 0;
	e2e_racing_cache_takes_sessions = takes_sessions;
	cfg->cache.impl = &e2e_racing_cache;
	return impl;
}

/*
 * a session that is removed after an update has looked for the marker of a removal and before it writes: the update
 * looks again after its last write, and takes back the session and the index entries that it wrote, which would
 * otherwise be all that a back-channel logout has to find the session by; it sets no cookie either
 */
START_TEST(test_session_update_during_removal_takes_back_what_it_wrote) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *sid = "sid-removed-while-writing";
	const char *sub = "erin-while-writing@https://idp.example.com";
	const char *uuid = e2e_stored_session(r, sid, sub);

	oidc_session_t *in_flight = NULL;
	ck_assert_int_eq(oidc_session_load(r, &in_flight), TRUE);
	oidc_session_t *logout = NULL;
	ck_assert_int_eq(oidc_session_load(r, &logout), TRUE);
	apr_table_clear(r->err_headers_out);

	oidc_cache_t *impl = e2e_racing_cache_install(cfg, logout, TRUE);
	oidc_session_set_access_token(r, in_flight, "AT-after");
	const apr_byte_t rc = oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE);
	cfg->cache.impl = impl;

	ck_assert_int_eq(rc, TRUE);
	ck_assert_msg(e2e_racing_cache_removes == NULL, "the update read nothing from the cache before it wrote");
	ck_assert_msg(e2e_session_stored(r, uuid) == FALSE, "the session that was removed during the update is stored");
	char *v = NULL;
	oidc_cache_get_sid(r, sid, &v);
	ck_assert_ptr_null(v);
	oidc_cache_get_sub(r, sub, &v);
	ck_assert_ptr_null(v);
	ck_assert_ptr_null(e2e_set_cookie_value(r, oidc_cfg_dir_cookie_get(r)));

	oidc_session_free(r, in_flight);
}
END_TEST

/*
 * a request that has been using a session for longer than the marker of a removal lasts, less a margin (540 seconds),
 * cannot tell whether the session was removed in that time: its update is left out, and what the cache has stays as
 * it is; one that has had it for a little less is stored
 */
START_TEST(test_session_update_of_old_copy_left_out) {
	request_rec *r = oidc_test_request_get();
	e2e_stored_session(r, "sid-old-copy", "erin-old-copy@https://idp.example.com");

	oidc_session_t *session = NULL;
	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	/* not ck_assert_int_gt: check 0.9.9 compares as int, and half of all timestamps are negative as one */
	ck_assert_msg(session->loaded > 0, "the session was loaded at %" APR_TIME_T_FMT, session->loaded);
	session->loaded = apr_time_now() - apr_time_from_sec(550);
	oidc_session_set_access_token(r, session, "AT-late");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_ptr_null(apr_table_get(r->err_headers_out, "Set-Cookie"));
	oidc_session_free(r, session);

	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	ck_assert_ptr_null(oidc_session_get_access_token(r, session));

	session->loaded = apr_time_now() - apr_time_from_sec(530);
	oidc_session_set_access_token(r, session, "AT-in-time");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_UPDATE), TRUE);
	oidc_session_free(r, session);
	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	ck_assert_str_eq(oidc_session_get_access_token(r, session), "AT-in-time");

	oidc_session_kill(r, session);
}
END_TEST

/*
 * with OIDCSessionCacheFallbackToCookie a session that the cache does not take is in the cookie: after a logout,
 * another request that was using it does not put it back there
 */
START_TEST(test_session_update_after_removal_not_stored_in_cookie) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_session_t *session = NULL;

	cfg->session_cache_fallback_to_cookie = 1;
	cfg->session_cookie_chunk_size = 256;
	oidc_cache_t *impl = e2e_racing_cache_install(cfg, NULL, FALSE);

	apr_table_unset(r->headers_in, "Cookie");
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "dave");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	/* with a token that does not compress, so that the session takes a few cookies of the smallest size */
	char *token = NULL;
	ck_assert_int_eq(oidc_util_rand_str(r, &token, 1024), TRUE);
	oidc_session_set_refresh_token(r, session, token);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	ck_assert_ptr_nonnull(e2e_set_cookie_value(r, apr_psprintf(r->pool, "%s_chunks", oidc_cfg_dir_cookie_get(r))));
	oidc_session_free(r, session);
	e2e_browser_cookies(r);
	ck_assert_ptr_nonnull(e2e_browser_session_cookies(r));

	oidc_session_t *in_flight = NULL;
	ck_assert_int_eq(oidc_session_load(r, &in_flight), TRUE);
	oidc_session_t *logout = NULL;
	ck_assert_int_eq(oidc_session_load(r, &logout), TRUE);
	apr_table_clear(r->err_headers_out);

	/* the logout clears the cookies in its own response */
	oidc_session_kill(r, logout);
	ck_assert_ptr_nonnull(apr_table_get(r->err_headers_out, "Set-Cookie"));
	apr_table_clear(r->err_headers_out);

	/* the other request was sent with them, and its response leaves the cookies of the browser alone: they may be
	 * those of a new login by the time it arrives */
	oidc_session_set_access_token(r, in_flight, "AT-after");
	const apr_byte_t rc = oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE);
	cfg->cache.impl = impl;
	ck_assert_int_eq(rc, TRUE);
	ck_assert_msg(apr_table_get(r->err_headers_out, "Set-Cookie") == NULL,
		      "the request that was using the session set a cookie after the logout: %s",
		      apr_table_get(r->err_headers_out, "Set-Cookie"));

	oidc_session_free(r, in_flight);
}
END_TEST

/* the configured cache, which notes how long the marker of a removal is to last */
static oidc_cache_t *e2e_noting_cache_real = NULL;
static int e2e_noting_cache_marker_ttl = 0;

static apr_byte_t e2e_noting_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	return e2e_noting_cache_real->get(r, section, key, value);
}

static apr_byte_t e2e_noting_cache_set(request_rec *r, const char *section, const char *key, const char *value,
				       apr_time_t expiry) {
	if ((value != NULL) && (_oidc_strcmp(section, OIDC_CACHE_SECTION_SESSION_REMOVED) == 0))
		e2e_noting_cache_marker_ttl = (int)apr_time_sec(expiry - apr_time_now());
	return e2e_noting_cache_real->set(r, section, key, value, expiry);
}

static oidc_cache_t e2e_noting_cache = {"noting", 1, NULL, NULL, e2e_noting_cache_get, e2e_noting_cache_set, NULL};

/*
 * with OIDCSessionCacheFallbackToCookie a session that the cache did not take is in a cookie, where a logout that
 * the provider sends cannot reach it: the removal leaves its marker, and the request that presents the copy finds
 * the session gone and its cookies cleared. The marker lasts as long as such a copy can: the inactivity timeout
 * longer than without the fallback.
 */
START_TEST(test_session_cookie_copy_of_removed_session_not_used) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *impl = cfg->cache.impl;
	oidc_session_t *session = NULL;
	oidc_session_t gone;

	cfg->session_cache_fallback_to_cookie = 1;
	cfg->session_cookie_chunk_size = 256;
	cfg->session_inactivity_timeout = 7200;

	/* the cache is down when the user logs in: the session goes to the browser */
	cfg->cache.impl = &e2e_refusing_cache;
	apr_table_unset(r->headers_in, "Cookie");
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "dave");
	session->expiry = apr_time_now() + apr_time_from_sec(7200);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	char *token = NULL;
	ck_assert_int_eq(oidc_util_rand_str(r, &token, 1024), TRUE);
	oidc_session_set_access_token(r, session, token);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	const char *uuid = apr_pstrdup(r->pool, session->uuid);
	oidc_session_free(r, session);
	e2e_browser_cookies(r);
	ck_assert_ptr_nonnull(e2e_browser_session_cookies(r));

	/* the cache is back, and the copy is a session */
	e2e_noting_cache_real = impl;
	e2e_noting_cache_marker_ttl = 0;
	cfg->cache.impl = &e2e_noting_cache;
	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	ck_assert_str_eq(session->remote_user, "dave");
	ck_assert_str_eq(session->uuid, uuid);
	oidc_session_free(r, session);

	/* the provider ends the session, by its id, as a back-channel logout does with what the index gives it */
	_oidc_memset(&gone, 0, sizeof(gone));
	gone.uuid = apr_pstrdup(r->pool, uuid);
	ck_assert_int_eq(oidc_session_kill_cached(r, &gone, TRUE), TRUE);
	ck_assert_int_ge(e2e_noting_cache_marker_ttl, 600 + 7200 - 5);
	ck_assert_int_le(e2e_noting_cache_marker_ttl, 600 + 7200);

	/* the browser still has the copy: it is no session any more, and the response takes the cookies away */
	apr_table_clear(r->err_headers_out);
	ck_assert_int_eq(oidc_session_load(r, &session), FALSE);
	ck_assert_ptr_null(session->remote_user);
	oidc_session_free(r, session);
	e2e_browser_cookies(r);
	ck_assert_ptr_null(e2e_browser_session_cookies(r));

	/* without the fallback there is no copy to outlive, and the marker is as short as it was */
	cfg->session_cache_fallback_to_cookie = 0;
	_oidc_memset(&gone, 0, sizeof(gone));
	gone.uuid = apr_pstrdup(r->pool, "another-session-uuid");
	ck_assert_int_eq(oidc_session_kill_cached(r, &gone, TRUE), TRUE);
	ck_assert_int_ge(e2e_noting_cache_marker_ttl, 600 - 5);
	ck_assert_int_le(e2e_noting_cache_marker_ttl, 600);

	cfg->cache.impl = impl;
}
END_TEST

/*
 * a session that is found expired when it is loaded ends without the marker of a removal: for one that comes from a
 * cookie, as with OIDCSessionCacheFallbackToCookie, that was a new cache entry for every request that presents the
 * expired cookie, under the id that the request was given before the session's own was read
 */
START_TEST(test_session_expired_cookie_session_leaves_no_marker) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *impl = cfg->cache.impl;
	oidc_session_t *session = NULL;

	cfg->session_cache_fallback_to_cookie = 1;
	cfg->session_cookie_chunk_size = 256;

	/* the cache is down when the user logs in, so the session goes into the cookie; it has expired since */
	cfg->cache.impl = &e2e_refusing_cache;
	apr_table_unset(r->headers_in, "Cookie");
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "dave");
	session->expiry = apr_time_now() - apr_time_from_sec(60);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, session);
	e2e_browser_cookies(r);
	ck_assert_ptr_nonnull(e2e_browser_session_cookies(r));
	cfg->cache.impl = impl;

	/* presented twice, by a client that keeps it whatever the response says */
	impl = e2e_racing_cache_install(cfg, NULL, TRUE);
	for (int i = 0; i < 2; i++) {
		ck_assert_int_eq(oidc_session_load(r, &session), FALSE);
		oidc_session_free(r, session);
		apr_table_clear(r->err_headers_out);
	}
	cfg->cache.impl = impl;
	ck_assert_int_eq(e2e_racing_cache_markers, 0);
}
END_TEST

/*
 * a new login in the browser removes the session it presented: a request that is still using that session does not
 * store it again, nor set its cookie, which would replace the cookie of the new session in the browser
 */
START_TEST(test_session_update_after_new_login_not_stored) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *sid = "sid-before-new-login";
	const char *sub = "erin-new-login@https://idp.example.com";
	const char *uuid = e2e_stored_session(r, sid, sub);

	oidc_session_t *in_flight = NULL;
	ck_assert_int_eq(oidc_session_load(r, &in_flight), TRUE);
	oidc_session_t *login = NULL;
	ck_assert_int_eq(oidc_session_load(r, &login), TRUE);

	oidc_session_reset(r, cfg, login);
	ck_assert_int_eq(e2e_session_stored(r, uuid), FALSE);

	/* the new login is in the same session at the provider, so it has the same sid and sub */
	login->remote_user = apr_pstrdup(r->pool, "erin");
	login->sid = apr_pstrdup(r->pool, sid);
	login->sub = apr_pstrdup(r->pool, sub);
	login->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, login, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, login, OIDC_SESSION_SAVE_NEW), TRUE);
	apr_table_clear(r->err_headers_out);

	oidc_session_set_access_token(r, in_flight, "AT-after");
	ck_assert_int_eq(oidc_session_save(r, in_flight, OIDC_SESSION_SAVE_UPDATE), TRUE);
	ck_assert_msg(e2e_session_stored(r, uuid) == FALSE, "the previous session was stored again");
	ck_assert_ptr_null(e2e_set_cookie_value(r, oidc_cfg_dir_cookie_get(r)));

	/* and the new session keeps what locates it for a back-channel logout */
	ck_assert_int_eq(e2e_session_stored(r, login->uuid), TRUE);
	char *v = NULL;
	oidc_cache_get_sid(r, sid, &v);
	ck_assert_ptr_nonnull(v);
	ck_assert_str_eq(v, login->uuid);
	v = NULL;
	oidc_cache_get_sub(r, sub, &v);
	ck_assert_ptr_nonnull(v);
	ck_assert_str_eq(v, login->uuid);

	oidc_session_free(r, in_flight);
	oidc_session_kill(r, login);
}
END_TEST

/*
 * only a session that was in the cache leaves the marker of its removal: a request without one, e.g. a logout of a
 * browser that is not logged in, must not be able to fill the cache with them
 */
START_TEST(test_session_removal_marks_only_a_stored_session) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *v = NULL;

	apr_table_unset(r->headers_in, "Cookie");
	oidc_session_t *none = NULL;
	oidc_session_load(r, &none);
	ck_assert_ptr_null(none->state);
	const char *never_stored = apr_pstrdup(r->pool, none->uuid);
	oidc_session_kill(r, none);
	oidc_cache_get_session_removed(r, never_stored, &v);
	ck_assert_ptr_null(v);

	/* nor does a cookie that names a session that is not there */
	oidc_session_t *bogus = NULL;
	oidc_session_load(r, &bogus);
	const char *bogus_uuid = apr_pstrdup(r->pool, bogus->uuid);
	oidc_session_free(r, bogus);
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), bogus_uuid));
	oidc_session_load(r, &bogus);
	ck_assert_ptr_null(bogus->state);
	oidc_session_kill(r, bogus);
	oidc_cache_get_session_removed(r, bogus_uuid, &v);
	ck_assert_ptr_null(v);
	apr_table_unset(r->headers_in, "Cookie");

	oidc_session_t *fresh = NULL;
	oidc_session_load(r, &fresh);
	const char *fresh_uuid = apr_pstrdup(r->pool, fresh->uuid);
	oidc_session_reset(r, cfg, fresh);
	oidc_cache_get_session_removed(r, fresh_uuid, &v);
	ck_assert_ptr_null(v);
	oidc_session_free(r, fresh);

	const char *uuid = e2e_stored_session(r, "sid-marked", "erin-marked@https://idp.example.com");
	oidc_session_t *session = NULL;
	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	oidc_session_kill(r, session);
	oidc_cache_get_session_removed(r, uuid, &v);
	ck_assert_ptr_nonnull(v);
}
END_TEST

void oidc_test_session_removal(Suite *s) {
	TCase *c = oidc_test_tcase(s, "removal", 0);
	tcase_add_test(c, test_session_update_after_removal_not_stored);
	tcase_add_test(c, test_session_update_during_removal_takes_back_what_it_wrote);
	tcase_add_test(c, test_session_update_of_old_copy_left_out);
	tcase_add_test(c, test_session_update_after_removal_not_stored_in_cookie);
	tcase_add_test(c, test_session_cookie_copy_of_removed_session_not_used);
	tcase_add_test(c, test_session_expired_cookie_session_leaves_no_marker);
	tcase_add_test(c, test_session_update_after_new_login_not_stored);
	tcase_add_test(c, test_session_removal_marks_only_a_stored_session);
}
