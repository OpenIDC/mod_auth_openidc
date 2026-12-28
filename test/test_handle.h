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

#ifndef _MOD_AUTH_OPENIDC_TEST_HANDLE_H_
#define _MOD_AUTH_OPENIDC_TEST_HANDLE_H_

/*
 * What the files of the handle tests have in common. There is one file for each source file or
 * topic, test_handle_<topic>.c, each with a function that adds its tests to the suite as one test
 * case; test_handle.c has main and what more than one of them uses.
 */

#include <stdarg.h>

#include "cache/cache.h"
#include "cfg/cfg_int.h"
#include "cfg/dir.h"
#include "cfg/oauth.h"
#include "check_util.h"
#include "handle/handle.h"
#include "handle/oauth.h"
#include "http/http.h"
#include "http_server.h"
#include "mod_auth_openidc.h"
#include "proto/proto.h"
#include "session/session.h"
#include "state/state.h"
#include "util.h"
#ifdef OIDC_TEST_FAULTS
#include "fault.h"
/* the version of OpenSSL, which the wrappers of fault.c are there for */
#include <openssl/opensslv.h>
#endif
#include "util/html.h"
#include "util/key.h"
#include "util/request_state.h"
#include "util/url.h"
#include "util/util.h"
#include <jansson.h> /* this test builds JSON fixtures with the backend API directly (no longer pulled in via jose/jose.h) */

/* the top-level dispatch entry for OIDCRedirectURI requests lives in
 * mod_auth_openidc.c and has no public header — declare it here so the
 * dispatch tests can exercise the routing decisions directly */
extern int oidc_redirect_uri_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);

/* build an HS256-signed id_token signed with the symmetric key derived from the provider's
 * client_secret, with the standard claims that oidc_proto_validate_idtoken requires */
char *e2e_sign_idtoken_hs256(request_rec *r, const char *issuer, const char *client_id, const char *sub,
			     const char *nonce, const char *secret);

/* build a state cookie for an implicit/hybrid flow; the extra knobs (prompt,
 * original_method, issuer) parameterize the negative-path variants */
char *e2e_implicit_state_cookie_mode(request_rec *r, oidc_cfg_t *cfg, const char *response_type,
				     const char *response_mode, const char *nonce, const char *prompt,
				     const char *original_method, const char *issuer);

char *e2e_implicit_state_cookie(request_rec *r, oidc_cfg_t *cfg, const char *response_type, const char *nonce,
				const char *prompt, const char *original_method, const char *issuer);

/* point OIDCMetadataDir at a fresh empty temp dir so oidc_discovery_response
 * takes the resolve-issuer (non-static) code path */
void e2e_discovery_set_empty_metadata_dir(request_rec *r);

/* prepare a POST body the way oidc_http_read_post_params expects it */
void e2e_post_body(request_rec *r, const char *body);

/* log "sub" in with an id_token that carries "sid" (none when NULL) and return the stored session */
oidc_session_t *e2e_login_session(request_rec *r, oidc_cfg_t *cfg, oidc_provider_t *provider, const char *sub,
				  const char *sid);

apr_byte_t e2e_session_cached(request_rec *r, const char *uuid);

/* the Set-Cookie headers of the response that set or clear the session cookie */
int e2e_session_cookies_set(request_rec *r);

/* (re-)populate the session fields that oidc_handle_existing_session consumes; the
 * logout/authenticate error actions kill the session so each sub-scenario re-seeds it */
void existing_session_seed(request_rec *r, oidc_session_t *session, apr_byte_t with_issuer);

/* the test cases, one for each file */
void oidc_test_handle_authz(Suite *s);
void oidc_test_handle_check_session(Suite *s);
void oidc_test_handle_content(Suite *s);
void oidc_test_handle_discovery(Suite *s);
void oidc_test_handle_dispatch(Suite *s);
void oidc_test_handle_dpop(Suite *s);
void oidc_test_handle_existing_session(Suite *s);
void oidc_test_handle_hooks(Suite *s);
void oidc_test_handle_info(Suite *s);
void oidc_test_handle_jwks(Suite *s);
void oidc_test_handle_logout(Suite *s);
void oidc_test_handle_pass(Suite *s);
void oidc_test_handle_provider(Suite *s);
void oidc_test_handle_redirect_url(Suite *s);
void oidc_test_handle_refresh(Suite *s);
void oidc_test_handle_request(Suite *s);
void oidc_test_handle_request_uri(Suite *s);
void oidc_test_handle_response(Suite *s);
void oidc_test_handle_revoke(Suite *s);
void oidc_test_handle_userinfo(Suite *s);

#endif /* _MOD_AUTH_OPENIDC_TEST_HANDLE_H_ */
