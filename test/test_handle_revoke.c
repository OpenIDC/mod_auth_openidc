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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

/* handle/revoke.c: revoking a session and removing an access token from the cache */

#include "test_handle.h"

/*
 * Tests for handle/revoke.c — oidc_revoke_session and oidc_revoke_at_cache_remove.
 */

START_TEST(test_handle_revoke_session_no_id) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* no ?revoke_session= => BAD_REQUEST */
	r->args = "";
	int rc = oidc_revoke_session(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_revoke_session_server_cache) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* test fixture uses server-cache session type; cache_set with NULL value returns TRUE => OK */
	r->args = "revoke_session=session-uuid-1";
	int rc = oidc_revoke_session(r, c);
	ck_assert_int_eq(rc, OK);
	ck_assert_str_eq(r->user, "");
}
END_TEST

/* a cache that cannot delete: what the file cache reports for an entry that the server may not remove, and
 * memcache and Redis for a server that is down */
static apr_byte_t e2e_no_delete_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	*value = NULL;
	return TRUE;
}

static apr_byte_t e2e_no_delete_cache_set(request_rec *r, const char *section, const char *key, const char *value,
					  apr_time_t expiry) {
	return (value != NULL);
}

static oidc_cache_t e2e_no_delete_cache = {"no-delete", 1, NULL, NULL, e2e_no_delete_cache_get, e2e_no_delete_cache_set,
					   NULL};

/* a session that could not be removed from the cache is not reported as revoked */
START_TEST(test_handle_revoke_session_delete_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_cache_t *old_impl = (oidc_cache_t *)c->cache.impl;

	r->args = "revoke_session=session-uuid-1";
	c->cache.impl = &e2e_no_delete_cache;
	int rc = oidc_revoke_session(r, c);
	c->cache.impl = old_impl;
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

START_TEST(test_handle_revoke_at_cache_remove_no_token) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* no ?remove_at_cache= value => BAD_REQUEST (same as revoke_session with no id) */
	r->args = "";
	int rc = oidc_revoke_at_cache_remove(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_revoke_at_cache_remove_not_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	r->args = "remove_at_cache=AT-not-in-cache";
	oidc_test_log_errors_start();
	int rc = oidc_revoke_at_cache_remove(r, c);
	const char *errors = oidc_test_log_errors_stop();
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);

	/* the access token, which may well be a valid one that just is not cached, is not written to the error log */
	ck_assert_msg(_oidc_strstr(errors, "no cached access token found") != NULL, "logged: %s", errors);
	ck_assert_msg(_oidc_strstr(errors, "AT-not-in-cache") == NULL, "logged: %s", errors);
}
END_TEST

START_TEST(test_handle_revoke_at_cache_remove_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* prime the AT cache then remove */
	oidc_cache_set_access_token(r, oidc_oauth_cache_key(r, c, "AT-cached"), "{\"sub\":\"alice\"}",
				    apr_time_now() + apr_time_from_sec(3600));
	r->args = "remove_at_cache=AT-cached";
	int rc = oidc_revoke_at_cache_remove(r, c);
	ck_assert_int_eq(rc, OK);
}
END_TEST

/* with OIDCOAuthServerMetadataURL the validation result is cached under a key that binds the introspection
 * endpoint from the metadata, which the removal must compute the same way */
START_TEST(test_handle_revoke_at_cache_remove_metadata_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	const char *md_url = "https://idp.example.com/.well-known/oauth-authorization-server";
	char *value = NULL;

	ck_assert_ptr_null(
	    oidc_cmd_oauth_metadata_url_set(oidc_test_cmd_get(OIDCOAuthServerMetadataURL), NULL, md_url));
	oidc_cache_set_oauth_provider(r, md_url,
				      "{\"issuer\":\"https://idp.example.com\",\"introspection_endpoint\":"
				      "\"https://idp.example.com/introspect\"}",
				      apr_time_now() + apr_time_from_sec(3600));

	const char *key = oidc_oauth_cache_key_resolved(r, c, "AT-md");
	ck_assert_ptr_nonnull(key);
	ck_assert_str_ne(key, oidc_oauth_cache_key(r, c, "AT-md"));
	oidc_cache_set_access_token(r, key, "{\"sub\":\"alice\"}", apr_time_now() + apr_time_from_sec(3600));

	r->args = "remove_at_cache=AT-md";
	ck_assert_int_eq(oidc_revoke_at_cache_remove(r, c), OK);
	oidc_cache_get_access_token(r, key, &value);
	ck_assert_ptr_null(value);
}
END_TEST

/* a revoked session takes its sid and sub index entries with it, as in a logout, and the response, which goes to the
 * caller of the revocation, sets no session cookie */
START_TEST(test_handle_revoke_session_removes_index_entries) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	ck_assert_ptr_null(oidc_cfg_provider_backchannel_logout_supported_set(r->pool, provider, 1));

	oidc_session_t *session = e2e_login_session(r, c, provider, "frank", "frank-sid");
	ck_assert_ptr_nonnull(session->sid);
	ck_assert_ptr_nonnull(session->sub);

	apr_table_clear(r->err_headers_out);
	r->args = apr_psprintf(r->pool, "revoke_session=%s", session->uuid);
	ck_assert_int_eq(oidc_revoke_session(r, c), OK);
	ck_assert_str_eq(r->user, "");
	ck_assert_int_eq(e2e_session_cached(r, session->uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_sid(r, session->sid, &v);
	ck_assert_ptr_null(v);
	oidc_cache_get_sub(r, session->sub, &v);
	ck_assert_ptr_null(v);
	ck_assert_int_eq(e2e_session_cookies_set(r), 0);

	oidc_session_free(r, session);
}
END_TEST

/*
 * a revocation of a session that is in the cache but cannot be read leaves the marker of its removal, as one that can
 * be read does: a request that is using it has a copy from when it could
 */
START_TEST(test_handle_revoke_session_unreadable_leaves_marker) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	const apr_time_t future = apr_time_now() + apr_time_from_sec(3600);

	oidc_session_t *z = NULL;
	oidc_session_load(r, &z);
	const char *uuid = apr_pstrdup(r->pool, z->uuid);
	oidc_session_free(r, z);

	/* an entry that is not the session that its key says it is */
	const char *s_json =
	    apr_psprintf(r->pool, "{\"i\":\"some-other-id\",\"e\":%d,\"r\":\"kate\"}", (int)apr_time_sec(future));
	ck_assert_int_eq(oidc_cache_set_session(r, uuid, s_json, future), TRUE);

	r->args = apr_psprintf(r->pool, "revoke_session=%s", uuid);
	ck_assert_int_eq(oidc_revoke_session(r, c), OK);
	ck_assert_int_eq(e2e_session_cached(r, uuid), FALSE);
	char *v = NULL;
	oidc_cache_get_session_removed(r, uuid, &v);
	ck_assert_ptr_nonnull(v);
}
END_TEST

/* the revocation endpoint is not authenticated: a request for a session that is not there leaves nothing behind */
START_TEST(test_handle_revoke_session_unknown_leaves_no_marker) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	const char *uuid = "6666666666666666666666666666666666666666666666666666666666666666";

	r->args = apr_psprintf(r->pool, "revoke_session=%s", uuid);
	ck_assert_int_eq(oidc_revoke_session(r, c), OK);
	char *v = NULL;
	oidc_cache_get_session_removed(r, uuid, &v);
	ck_assert_ptr_null(v);
}
END_TEST

void oidc_test_handle_revoke(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "revoke", 0);
	tcase_add_test(tc, test_handle_revoke_session_no_id);
	tcase_add_test(tc, test_handle_revoke_session_server_cache);
	tcase_add_test(tc, test_handle_revoke_session_delete_fails);
	tcase_add_test(tc, test_handle_revoke_session_removes_index_entries);
	tcase_add_test(tc, test_handle_revoke_session_unknown_leaves_no_marker);
	tcase_add_test(tc, test_handle_revoke_session_unreadable_leaves_marker);
	tcase_add_test(tc, test_handle_revoke_at_cache_remove_no_token);
	tcase_add_test(tc, test_handle_revoke_at_cache_remove_not_cached);
	tcase_add_test(tc, test_handle_revoke_at_cache_remove_cached);
	tcase_add_test(tc, test_handle_revoke_at_cache_remove_metadata_url);
}
