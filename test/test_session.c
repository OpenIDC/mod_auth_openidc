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
 * Tests for session/ — save/load roundtrips for both the server-cache and the
 * (otherwise uncovered) self-contained client-cookie storage backends, plus the
 * access-token / userinfo last-refresh timestamps and a getter/setter roundtrip.
 */

#include "cache/cache.h"
#include "cfg/cfg_int.h"
#include "cfg/dir.h"
#include "check_util.h"
#include "jose/jose.h"
#include "session/session.h"
#include "util.h"
#include "util/util.h"
#include <jansson.h> /* json_pack for claim fixtures */

#ifdef OIDC_TEST_FAULTS
#include "fault.h"
#endif

/* copy every Set-Cookie written during a save into the request Cookie header so
 * the next load reads it back — bridges err_headers_out -> headers_in and works
 * regardless of how many chunks the (potentially chunked) session cookie spans */
static void replay_set_cookies(request_rec *r) {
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

START_TEST(test_session_cookie_roundtrip) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* switch to the self-contained client-cookie backend: the session contents
	 * are encrypted into the cookie itself, exercising oidc_session_cookie_save
	 * and oidc_session_cookie_load */
	cfg->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;

	cfg->cookie_same_site_session = OIDC_SAMESITE_COOKIE_STRICT;

	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "bob@idp.example.com");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	oidc_session_set_access_token(r, session, "AT-cookie");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	/* the cookie follows OIDCCookieSameSite as a server-cache session cookie does: Lax right after login */
	const char *set_cookie = apr_table_get(r->err_headers_out, "Set-Cookie");
	ck_assert_ptr_nonnull(set_cookie);
	ck_assert_msg(_oidc_strstr(set_cookie, "SameSite=Lax") != NULL, "first-time save uses Lax: %s", set_cookie);

	replay_set_cookies(r);

	oidc_session_t *z2 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z2), TRUE);
	ck_assert_str_eq(z2->remote_user, "bob@idp.example.com");
	ck_assert_str_eq(oidc_session_get_issuer(r, z2), "https://idp.example.com");
	ck_assert_str_eq(oidc_session_get_access_token(r, z2), "AT-cookie");

	oidc_session_free(r, session);
	oidc_session_free(r, z2);
}
END_TEST

/* A process-local parsed-session cache must not bypass per-vhost client-cookie authentication. */
START_TEST(test_session_cookie_not_shared_across_vhosts) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	cfg->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;

	/* vhost A mints a session and hands out the cookie */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "carol@idp.example.com");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_access_token(r, session, "AT-vhost-a");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	replay_set_cookies(r);

	/* vhost A reads it back, which is what populates the process-local cache */
	oidc_session_t *z2 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z2), TRUE);
	ck_assert_str_eq(z2->remote_user, "carol@idp.example.com");

	/* a second vhost in the same process, with its own OIDCCryptoPassphrase */
	oidc_cfg_t *other = oidc_cfg_server_create(r->server->process->pconf, r->server);
	other->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;
	other->cache.impl = cfg->cache.impl;
	other->cache.cfg = cfg->cache.cfg;
	other->crypto_passphrase.secret1 = "abcdefghijklmnopqrstuvwxyz012345";
	oidc_test_crypto_passphrase_rederive(other);
	ap_set_module_config(r->server->module_config, &auth_openidc_module, other);

	/* replaying vhost A's cookie at vhost B must not resolve to A's session: B cannot decrypt it,
	 * and the cache must not answer on its behalf */
	oidc_session_t *z3 = NULL;
	apr_byte_t rc = oidc_session_load(r, &z3);
	ck_assert_msg((rc == FALSE) || (z3->remote_user == NULL),
		      "a session cookie minted by another virtual host was accepted (remote_user=%s)",
		      (z3 != NULL) && (z3->remote_user != NULL) ? z3->remote_user : "(null)");

	/* and vhost A still resolves its own cookie afterwards */
	ap_set_module_config(r->server->module_config, &auth_openidc_module, cfg);
	oidc_session_t *z4 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z4), TRUE);
	ck_assert_str_eq(z4->remote_user, "carol@idp.example.com");

	oidc_session_free(r, session);
	oidc_session_free(r, z2);
	oidc_session_free(r, z3);
	oidc_session_free(r, z4);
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

/* client-cookie sessions cannot be encrypted or decrypted without a crypto passphrase */
START_TEST(test_session_cookie_no_crypto_passphrase) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cfg->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;
	cfg->crypto_passphrase.secret1 = NULL;

	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "alice");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), FALSE);
	oidc_session_free(r, session);

	/* an (opaque) session cookie cannot be decrypted either */
	apr_table_set(r->headers_in, "Cookie",
		      apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), "an-opaque-value"));
	oidc_session_t *z2 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z2), FALSE);
	oidc_session_free(r, z2);
}
END_TEST

/* the session cookie SameSite attribute follows OIDCCookieSameSite */
START_TEST(test_session_cookie_samesite_variants) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* Strict: a first-time save still uses Lax (post-redirect cookie delivery) */
	cfg->cookie_same_site_session = OIDC_SAMESITE_COOKIE_STRICT;
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->uuid = apr_pstrdup(r->pool, "aaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccddddaaaabbbbccccdddd");
	session->remote_user = apr_pstrdup(r->pool, "alice");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	const apr_array_header_t *arr = apr_table_elts(r->err_headers_out);
	int found_lax = 0, found_strict = 0, found_none = 0;
	for (int i = 0; i < arr->nelts; i++) {
		const apr_table_entry_t *e = &((const apr_table_entry_t *)arr->elts)[i];
		if ((e->val != NULL) && (_oidc_strstr(e->val, session->uuid) != NULL)) {
			if (_oidc_strstr(e->val, "SameSite=Lax"))
				found_lax = 1;
			if (_oidc_strstr(e->val, "SameSite=Strict"))
				found_strict = 1;
		}
	}
	ck_assert_msg(found_lax && !found_strict, "first-time save with Strict configured uses Lax");

	/* a non-first-time save uses Strict */
	apr_table_unset(r->err_headers_out, "Set-Cookie");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_UPDATE), TRUE);
	arr = apr_table_elts(r->err_headers_out);
	for (int i = 0; i < arr->nelts; i++) {
		const apr_table_entry_t *e = &((const apr_table_entry_t *)arr->elts)[i];
		if ((e->val != NULL) && (_oidc_strstr(e->val, session->uuid) != NULL) &&
		    (_oidc_strstr(e->val, "SameSite=Strict")))
			found_strict = 1;
	}
	ck_assert_msg(found_strict, "non-first-time save with Strict configured uses Strict");

	/* None (on a secure request) */
	cfg->cookie_same_site_session = OIDC_SAMESITE_COOKIE_NONE;
	apr_table_unset(r->err_headers_out, "Set-Cookie");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	arr = apr_table_elts(r->err_headers_out);
	for (int i = 0; i < arr->nelts; i++) {
		const apr_table_entry_t *e = &((const apr_table_entry_t *)arr->elts)[i];
		if ((e->val != NULL) && (_oidc_strstr(e->val, session->uuid) != NULL) &&
		    (_oidc_strstr(e->val, "SameSite=None")))
			found_none = 1;
	}
	ck_assert_msg(found_none, "save with None configured uses SameSite=None");

	oidc_session_free(r, session);
}
END_TEST

/* with OIDCSessionCacheFallbackToCookie, a session value read from an encrypted cache, by someone who can read
 * the cache but does not know the passphrase, is not accepted as a self-contained session cookie */
START_TEST(test_session_load_cache_value_as_cookie) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cfg->session_cache_fallback_to_cookie = 1;
	cfg->cache.encrypt = 1;

	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "victim");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);

	char *s_key = NULL;
	ck_assert_int_eq(oidc_jose_hash_string_and_base64url_encode(
			     r, OIDC_JOSE_ALG_SHA256,
			     apr_psprintf(r->pool, "%s:%s", oidc_cfg_crypto_passphrase_secret1_get(cfg), session->uuid),
			     &s_key),
			 TRUE);
	char *value = NULL;
	ck_assert_int_eq(cfg->cache.impl->get(r, OIDC_CACHE_SECTION_SESSION, s_key, &value), TRUE);
	ck_assert_ptr_nonnull(value);

	/* the value misses the cache as a key and is then tried as a self-contained session */
	apr_table_unset(r->err_headers_out, "Set-Cookie");
	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), value));
	oidc_session_t *z2 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z2), FALSE);
	ck_assert_ptr_null(z2->remote_user);

	oidc_session_free(r, session);
	oidc_session_free(r, z2);
}
END_TEST

/* with OIDCSessionCacheFallbackToCookie a cookie that misses the cache is
 * treated as a (potential) self-contained session instead of being deleted */
START_TEST(test_session_load_cache_fallback_to_cookie) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cfg->session_cache_fallback_to_cookie = 1;

	apr_table_set(r->headers_in, "Cookie",
		      apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), "not-in-the-cache"));
	oidc_session_t *session = NULL;
	/* the cache misses, the fallback tries the cookie itself, which is not a valid session either */
	ck_assert_int_eq(oidc_session_load(r, &session), FALSE);
	oidc_session_free(r, session);

	/* a genuine cookie-fallback session: save one in client-cookie mode, replay it,
	 * then load it back in server-cache mode with the fallback enabled */
	cfg->session_type = OIDC_SESSION_TYPE_CLIENT_COOKIE;
	oidc_session_t *z2 = NULL;
	oidc_session_load(r, &z2);
	z2->remote_user = apr_pstrdup(r->pool, "carol");
	z2->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, z2, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, z2, OIDC_SESSION_SAVE_NEW), TRUE);
	replay_set_cookies(r);
	cfg->session_type = OIDC_SESSION_TYPE_SERVER_CACHE;
	oidc_session_t *z3 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z3), TRUE);
	ck_assert_str_eq(z3->remote_user, "carol");
	oidc_session_free(r, z2);
	oidc_session_free(r, z3);

	/* the fallback is only that: a session that is in the cache loads from the cache */
	oidc_session_t *z4 = NULL;
	apr_table_unset(r->headers_in, "Cookie");
	oidc_session_load(r, &z4);
	z4->remote_user = apr_pstrdup(r->pool, "dave");
	z4->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, z4, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, z4, OIDC_SESSION_SAVE_NEW), TRUE);
	replay_set_cookies(r);
	oidc_session_t *z5 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z5), TRUE);
	ck_assert_str_eq(z5->remote_user, "dave");
	oidc_session_free(r, z4);
	oidc_session_free(r, z5);
}
END_TEST

/* without OIDCSessionCacheFallbackToCookie a cookie that misses the cache is deleted, so that the browser stops
 * sending it */
START_TEST(test_session_load_cache_miss_deletes_cookie) {
	request_rec *r = oidc_test_request_get();
	const char *name = oidc_cfg_dir_cookie_get(r);

	apr_table_set(r->headers_in, "Cookie", apr_psprintf(r->pool, "%s=%s", name, "not-in-the-cache"));
	apr_table_unset(r->err_headers_out, "Set-Cookie");
	oidc_session_t *session = NULL;
	ck_assert_int_eq(oidc_session_load(r, &session), FALSE);
	ck_assert_ptr_null(session->remote_user);
	const char *set_cookie = apr_table_get(r->err_headers_out, "Set-Cookie");
	ck_assert_ptr_nonnull(set_cookie);
	ck_assert_msg(_oidc_strstr(set_cookie, apr_psprintf(r->pool, "%s=;", name)) == set_cookie,
		      "the session cookie is deleted: %s", set_cookie);
	oidc_session_free(r, session);
}
END_TEST

/*
 * a session for a server-side cache that does not fit in the cache: the random (so incompressible) ~32 KB claim
 * below exceeds the ~16 KB shm slot of the test fixture after compression, but fits in a chunked session cookie
 */
static oidc_session_t *e2e_session_too_large_for_cache(request_rec *r) {
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "dave");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	char *big = NULL;
	ck_assert_int_eq(oidc_util_rand_str(r, &big, 24 * 1024), TRUE);
	oidc_session_set_issuer(r, session, big);
	return session;
}

/* the value of the response's Set-Cookie for the named cookie, or NULL */
static const char *e2e_set_cookie_value(request_rec *r, const char *name) {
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

/* with OIDCSessionCacheFallbackToCookie, a session that the cache cannot store is saved in a session cookie instead */
START_TEST(test_session_save_cache_fallback_to_cookie) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	ck_assert_int_eq(oidc_cfg_session_type_get(cfg), OIDC_SESSION_TYPE_SERVER_CACHE);

	/* without the fallback the save fails */
	cfg->session_cache_fallback_to_cookie = 0;
	oidc_session_t *session = e2e_session_too_large_for_cache(r);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), FALSE);
	oidc_session_free(r, session);
	apr_table_unset(r->err_headers_out, "Set-Cookie");

	/* with the fallback it is saved as a chunked, self-contained session cookie */
	cfg->session_cache_fallback_to_cookie = 1;
	session = e2e_session_too_large_for_cache(r);
	const char *issuer = oidc_session_get_issuer(r, session);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	const char *chunks = e2e_set_cookie_value(r, apr_psprintf(r->pool, "%s_chunks", oidc_cfg_dir_cookie_get(r)));
	ck_assert_ptr_nonnull(chunks);
	ck_assert_int_gt(_oidc_str_to_int(chunks, 0), 1);
	replay_set_cookies(r);

	/* which is read back as such, still in server-cache mode */
	oidc_session_t *z2 = NULL;
	ck_assert_int_eq(oidc_session_load(r, &z2), TRUE);
	ck_assert_str_eq(z2->remote_user, "dave");
	ck_assert_str_eq(oidc_session_get_issuer(r, z2), issuer);

	oidc_session_free(r, session);
	oidc_session_free(r, z2);
}
END_TEST

/* what a browser makes of a response: a cookie that is set replaces the one it has by that name, one that is set to
 * nothing is dropped, and the others stay; the result is the Cookie header of the next request */
static void e2e_browser_cookies(request_rec *r) {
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
static const char *e2e_browser_session_cookies(request_rec *r) {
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

/* a session that went into the cookie because the cache did not take it, ends when it is killed: also when the
 * cache has nothing to delete, which is no failure, so that nothing else is tried */
START_TEST(test_session_kill_removes_cookie_fallback) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_session_t *session = NULL;

	cfg->session_cache_fallback_to_cookie = 1;
	session = e2e_session_too_large_for_cache(r);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	oidc_session_free(r, session);
	e2e_browser_cookies(r);

	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	ck_assert_str_eq(session->remote_user, "dave");

	/* a logout */
	oidc_session_kill(r, session);
	e2e_browser_cookies(r);
	ck_assert_ptr_null(e2e_browser_session_cookies(r));

	oidc_session_load(r, &session);
	ck_assert_ptr_null(session->remote_user);
	oidc_session_free(r, session);
}
END_TEST

/* a cache that takes nothing and holds nothing */
static apr_byte_t e2e_refusing_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	*value = NULL;
	return TRUE;
}

static apr_byte_t e2e_refusing_cache_set(request_rec *r, const char *section, const char *key, const char *value,
					 apr_time_t expiry) {
	return FALSE;
}

static oidc_cache_t e2e_refusing_cache = {"refusing", 1, NULL, NULL, e2e_refusing_cache_get, e2e_refusing_cache_set,
					  NULL};

/* a session that went into the cookie while the cache was down, moves to the cache when that takes it again, and
 * the copy in the cookie goes: left with the browser, it would bring the session back after the cache entry is
 * removed without the browser, as a backchannel logout and a revoke_session request do */
START_TEST(test_session_failback_removes_cookie_copy) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *impl = cfg->cache.impl;
	oidc_session_t *session = NULL;

	cfg->session_cache_fallback_to_cookie = 1;
	cfg->session_cookie_chunk_size = 256;

	/* the cache is down when the user logs in */
	cfg->cache.impl = &e2e_refusing_cache;
	oidc_session_load(r, &session);
	session->remote_user = apr_pstrdup(r->pool, "dave");
	session->expiry = apr_time_now() + apr_time_from_sec(3600);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	/* with a token that does not compress, so that the session takes a few cookies of the smallest size */
	char *token = NULL;
	ck_assert_int_eq(oidc_util_rand_str(r, &token, 1024), TRUE);
	oidc_session_set_access_token(r, session, token);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	ck_assert_ptr_nonnull(e2e_set_cookie_value(r, apr_psprintf(r->pool, "%s_chunks", oidc_cfg_dir_cookie_get(r))));
	oidc_session_free(r, session);
	e2e_browser_cookies(r);

	/* and up again when the session is next saved */
	cfg->cache.impl = impl;
	ck_assert_int_eq(oidc_session_load(r, &session), TRUE);
	ck_assert_str_eq(session->remote_user, "dave");
	const char *uuid = apr_pstrdup(r->pool, session->uuid);
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_UPDATE), TRUE);
	oidc_session_free(r, session);
	e2e_browser_cookies(r);

	/* the browser now has the key of the cache entry, and nothing else */
	ck_assert_str_eq(e2e_browser_session_cookies(r),
			 apr_psprintf(r->pool, "%s=%s", oidc_cfg_dir_cookie_get(r), uuid));

	/* so that the session is gone when the cache entry is */
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, NULL, 0), TRUE);
	oidc_session_load(r, &session);
	ck_assert_ptr_null(session->remote_user);
	oidc_session_free(r, session);
}
END_TEST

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

/* claim black/whitelisting and the claim-size warning threshold */
START_TEST(test_session_claim_filtering) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* blacklist filters out the named claim */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCBlackListedClaims);
	ck_assert_ptr_null(oidc_cmd_black_listed_claims_set(cmd, NULL, "secret"));
	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "secret", "hide-me");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(oidc_json_object_get(stored, "sub"));
	ck_assert_ptr_null(oidc_json_object_get(stored, "secret"));
	oidc_json_decref(claims);
	cfg->black_listed_claims = NULL;

	/* whitelist keeps only the named claim */
	cmd = oidc_test_cmd_get(OIDCWhiteListedClaims);
	ck_assert_ptr_null(oidc_cmd_white_listed_claims_set(cmd, NULL, "sub"));
	claims = json_pack("{s:s,s:s}", "sub", "alice", "extra", "drop-me");
	oidc_session_set_userinfo_claims(r, session, claims);
	stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(oidc_json_object_get(stored, "sub"));
	ck_assert_ptr_null(oidc_json_object_get(stored, "extra"));
	oidc_json_decref(claims);
	cfg->white_listed_claims = NULL;

	/* a claim larger than the (env-var-lowered) threshold triggers the size warning */
	apr_table_set(r->subprocess_env, "OIDC_SESSION_WARN_CLAIM_SIZE", "8");
	claims = json_pack("{s:s}", "big", "a-claim-value-larger-than-eight-bytes");
	oidc_session_set_userinfo_claims(r, session, claims);
	stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(oidc_json_object_get(stored, "big"));
	apr_table_unset(r->subprocess_env, "OIDC_SESSION_WARN_CLAIM_SIZE");
	oidc_json_decref(claims);

	oidc_session_free(r, session);
}
END_TEST

#ifdef USE_LIBJQ
/* OIDCFilterClaimsExpr JQ-filters the claims before they are stored in the session */
START_TEST(test_session_claim_jq_filter) {
	request_rec *r = oidc_test_request_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCFilterClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_filter_claims_expr_set(cmd, NULL, "{sub: .sub}"));

	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "secret", "hide-me");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_ptr_nonnull(oidc_json_object_get(stored, "sub"));
	ck_assert_ptr_null(oidc_json_object_get(stored, "secret"));
	oidc_json_decref(claims);

	/* a filter that does not yield a JSON object drops the claims with an error */
	cmd = oidc_test_cmd_get(OIDCFilterClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_filter_claims_expr_set(cmd, NULL, ".sub"));
	claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);
	ck_assert_ptr_null(oidc_session_get_userinfo_claims(r, session));
	oidc_json_decref(claims);

	oidc_session_free(r, session);
}
END_TEST
#endif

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

	TCase *c = tcase_create("session");
	tcase_add_checked_fixture(c, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(c, test_session_cache_roundtrip);
	tcase_add_test(c, test_session_id_fingerprint);
	tcase_add_test(c, test_session_id_exported_for_log_correlation);
	tcase_add_test(c, test_session_reset_starts_a_new_session);
	tcase_add_test(c, test_session_cookie_roundtrip);
	tcase_add_test(c, test_session_cookie_not_shared_across_vhosts);
	tcase_add_test(c, test_session_last_refresh_timestamps);
	tcase_add_test(c, test_session_getter_setter_roundtrip);
	tcase_add_test(c, test_session_cookie_no_crypto_passphrase);
	tcase_add_test(c, test_session_cookie_samesite_variants);
	tcase_add_test(c, test_session_load_cache_fallback_to_cookie);
	tcase_add_test(c, test_session_load_cache_miss_deletes_cookie);
	/* needs a cache that cannot store the session, which shm is through its value-size bound */
	if (oidc_test_cache_is_shm() == TRUE) {
		tcase_add_test(c, test_session_save_cache_fallback_to_cookie);
		tcase_add_test(c, test_session_kill_removes_cookie_fallback);
	}
	tcase_add_test(c, test_session_failback_removes_cookie_copy);
	tcase_add_test(c, test_session_load_cache_value_as_cookie);
	tcase_add_test(c, test_session_cache_corruption);
	tcase_add_test(c, test_session_format_version);
	tcase_add_test(c, test_session_load_mutate_reload);
	tcase_add_test(c, test_session_sub_index_survives_older_session_kill);
	tcase_add_test(c, test_session_update_after_removal_not_stored);
	tcase_add_test(c, test_session_update_during_removal_takes_back_what_it_wrote);
	tcase_add_test(c, test_session_update_of_old_copy_left_out);
	tcase_add_test(c, test_session_update_after_removal_not_stored_in_cookie);
	tcase_add_test(c, test_session_expired_cookie_session_leaves_no_marker);
	tcase_add_test(c, test_session_update_after_new_login_not_stored);
	tcase_add_test(c, test_session_removal_marks_only_a_stored_session);
	tcase_add_test(c, test_session_claim_filtering);
#ifdef USE_LIBJQ
	tcase_add_test(c, test_session_claim_jq_filter);
#endif
	tcase_add_test(c, test_session_set_new_on_empty_state);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(c, test_session_fault_save_without_an_id);
#endif
	suite_add_tcase(s, c);

	return oidc_test_suite_run(s);
}
