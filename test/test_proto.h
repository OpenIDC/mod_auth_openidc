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
 *
 **************************************************************************/

#ifndef _MOD_AUTH_OPENIDC_TEST_PROTO_H_
#define _MOD_AUTH_OPENIDC_TEST_PROTO_H_

/*
 * What the files of the proto tests have in common. There is one file for each source file or
 * topic, test_proto_<topic>.c, each with a function that adds its tests to the suite as one test
 * case; test_proto.c has main and what more than one of them uses.
 */

#include <limits.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include "cache/cache.h"
#include "cfg/cfg_int.h"
#include "check_util.h"
#include "handle/handle.h"
#include "http/http.h"
#include "http_server.h"
#include "proto/proto.h"
#include "util.h"
#include "util/key.h"
#include "util/util.h"
#include <jansson.h> /* this test builds JSON fixtures with the backend API directly (no longer pulled in via jose/jose.h) */

#ifdef OIDC_TEST_FAULTS
#include "fault.h"
/* the version of OpenSSL, which the wrappers of fault.c are there for */
#include <openssl/opensslv.h>
#endif

/* client assertion audiences passed to oidc_proto_endpoint_auth */
static const oidc_proto_endpoint_auth_aud_t test_aud_none = {NULL, FALSE};
static const oidc_proto_endpoint_auth_aud_t test_aud_token = {"https://idp.example.com/token", FALSE};
static const oidc_proto_endpoint_auth_aud_t test_aud_issuer = {"https://idp.example.com", TRUE};

/* extract the jti claim from the payload of a compact-serialized JWT */
const char *e2e_jwt_jti(request_rec *r, const char *s_jwt);

/* build an HS256-signed id_token for the fixture provider (issuer https://idp.example.com,
 * client_id "client_id"); sub and nonce may be NULL to omit those claims for the error paths */
char *proto_sign_idtoken_hs256(request_rec *r, const char *sub, const char *nonce, const char *secret);

oidc_proto_state_t *e2e_make_proto_state(request_rec *r);

/* the payload of a DPoP proof, parsed */
oidc_json_t *_dpop_payload(request_rec *r, const char *dpop);

/* the test cases, one for each file */
void oidc_test_proto_core(Suite *s);
void oidc_test_proto_discovery(Suite *s);
void oidc_test_proto_dpop(Suite *s);
void oidc_test_proto_endpoint_auth(Suite *s);
void oidc_test_proto_idtoken(Suite *s);
void oidc_test_proto_jwks(Suite *s);
void oidc_test_proto_jwt(Suite *s);
void oidc_test_proto_pkce(Suite *s);
void oidc_test_proto_profile(Suite *s);
void oidc_test_proto_request(Suite *s);
void oidc_test_proto_request_object(Suite *s);
void oidc_test_proto_response(Suite *s);
void oidc_test_proto_state(Suite *s);
void oidc_test_proto_token(Suite *s);
void oidc_test_proto_userinfo(Suite *s);

#endif /* _MOD_AUTH_OPENIDC_TEST_PROTO_H_ */
