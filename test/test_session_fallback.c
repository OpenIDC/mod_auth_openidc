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

void oidc_test_session_fallback(Suite *s) {
	TCase *c = oidc_test_tcase(s, "fallback", 0);
	tcase_add_test(c, test_session_load_cache_fallback_to_cookie);
	tcase_add_test(c, test_session_load_cache_miss_deletes_cookie);
	/* needs a cache that cannot store the session, which shm is through its value-size bound */
	if (oidc_test_cache_is_shm() == TRUE) {
		tcase_add_test(c, test_session_save_cache_fallback_to_cookie);
		tcase_add_test(c, test_session_kill_removes_cookie_fallback);
	}
	tcase_add_test(c, test_session_failback_removes_cookie_copy);
	tcase_add_test(c, test_session_load_cache_value_as_cookie);
}
