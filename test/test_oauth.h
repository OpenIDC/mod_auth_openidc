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

#ifndef _MOD_AUTH_OPENIDC_TEST_OAUTH_H_
#define _MOD_AUTH_OPENIDC_TEST_OAUTH_H_

/*
 * What the files of the oauth tests have in common. test_oauth.c has main, the helpers that more than one file
 * uses and the tests of a request that are not of one topic; test_oauth_<topic>.c has the tests of one topic, with
 * a function that adds them to the suite as one test case.
 */

#include "cache/cache.h"
#include "cfg/dir.h"
#include "cfg/oauth.h"
#include "check_util.h"
#include "handle/handle.h"
#include "handle/oauth.h"
#include "http_server.h"
#include "metrics/metrics.h"
#include "util.h"
#include "util/key.h"
#include "util/request_state.h"

/* the audience and the issuer that a test configures for the resource server and puts in a token */
#define OIDC_TEST_OAUTH_AUD "https://my-api.example.org"
#define OIDC_TEST_OAUTH_ISS "https://issuer.example.org"

/* helper: wire the introspection endpoint to point at the test server and disable TLS validation */
void e2e_set_introspection_endpoint(oidc_cfg_t *cfg, const char *url);
/* build an HS256-signed JWT access token with the raw shared secret as key */
char *e2e_sign_jwt_access_token_hs256(request_rec *r, const char *secret, int exp_offset_secs);
/* configure the shared verification secret and the client_secret the JWT
 * validation path derives its decryption key candidate from */
const char *e2e_setup_jwt_validation(request_rec *r, oidc_cfg_t *cfg);
/* build an HS256-signed JWT access token with an optional "aud" claim (a string or an array, of which
 * this takes over the caller's reference) and an optional "iss" claim; pass exp_offset_secs == 0 to
 * omit "exp" */
char *e2e_sign_jwt_access_token_claims(request_rec *r, const char *secret, int exp_offset_secs, oidc_json_t *aud,
				       const char *iss);
/* create the per-server config of a second vhost on which directives can be set with e2e_vhost_cmd */
server_rec *e2e_vhost_create(request_rec *r);
cmd_parms *e2e_vhost_cmd(server_rec *s, const char *primitive);
/* merge the vhost config onto the test server's, as Apache does for a <VirtualHost> */
oidc_cfg_t *e2e_vhost_merge(request_rec *r, oidc_cfg_t *base, server_rec *s);

/* the test cases, one for each file */
void oidc_test_oauth_bearer(Suite *s);
void oidc_test_oauth_introspect(Suite *s);
void oidc_test_oauth_jwt(Suite *s);
void oidc_test_oauth_metadata(Suite *s);
void oidc_test_oauth_metrics(Suite *s);

#endif /* _MOD_AUTH_OPENIDC_TEST_OAUTH_H_ */
