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

#include "test_session.h"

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

void oidc_test_session_cookie(Suite *s) {
	TCase *c = oidc_test_tcase(s, "cookie", 0);
	tcase_add_test(c, test_session_cookie_roundtrip);
	tcase_add_test(c, test_session_cookie_not_shared_across_vhosts);
	tcase_add_test(c, test_session_cookie_no_crypto_passphrase);
	tcase_add_test(c, test_session_cookie_samesite_variants);
}
