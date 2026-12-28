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

/* handle/request_uri.c: the request object that the module serves by reference */

#include "test_handle.h"

/*
 * Tests for handle/request_uri.c — the request-object-by-reference
 * endpoint that the OP fetches when the RP advertises a request_uri
 * during the authorization request.
 */

START_TEST(test_handle_request_uri_missing_param) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* call without a request_uri= parameter => BAD_REQUEST */
	r->args = "";
	int rc = oidc_request_uri(r, c);
	ck_assert_int_eq(rc, HTTP_BAD_REQUEST);
}
END_TEST

START_TEST(test_handle_request_uri_not_cached) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* parameter present but the referenced ID is not in the request-uri cache => NOT_FOUND */
	r->args = "request_uri=missing-ref";
	int rc = oidc_request_uri(r, c);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);
}
END_TEST

START_TEST(test_handle_request_uri_happy_path) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	/* prime the request-uri cache with a JWT-shaped payload then serve it back */
	const char *ref = "abc123";
	const char *jwt = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJjbGllbnQifQ.";
	oidc_cache_set_request_uri(r, ref, jwt, apr_time_now() + apr_time_from_sec(60));

	r->args = apr_psprintf(r->pool, "request_uri=%s", ref);
	int rc = oidc_request_uri(r, c);
	ck_assert_int_eq(rc, OK);
	/* oidc_http_content_prep stamps r->user="" and stores the body + content-type
	 * in the request state for the content handler to flush */
	ck_assert_ptr_nonnull(r->user);
	ck_assert_str_eq(r->user, "");
	ck_assert_str_eq(oidc_util_request_state_get(r, "data"), jwt);
	ck_assert_str_eq(oidc_util_request_state_get(r, "content_type"), OIDC_HTTP_CONTENT_TYPE_JWT);
	/* the cache entry is consumed in a single shot — a follow-up call must 404 */
	char *check = NULL;
	oidc_cache_get_request_uri(r, ref, &check);
	ck_assert_ptr_null(check);
}
END_TEST

void oidc_test_handle_request_uri(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "request_uri", 0);
	tcase_add_test(tc, test_handle_request_uri_missing_param);
	tcase_add_test(tc, test_handle_request_uri_not_cached);
	tcase_add_test(tc, test_handle_request_uri_happy_path);
}
