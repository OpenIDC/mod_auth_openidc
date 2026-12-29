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

#ifndef _MOD_AUTH_OPENIDC_TEST_METADATA_H_
#define _MOD_AUTH_OPENIDC_TEST_METADATA_H_

#include "cache/cache.h"
#include "cfg/cfg_int.h"
#include "cfg/oauth.h"
#include "cfg/provider.h"
#include "check_util.h"
#include "http_server.h"
#include "metadata/internal.h"
#include "metadata/metadata.h"
#include "proto/proto.h"
#include "util.h"
#include "util/key.h"

#include <apr_file_io.h>
#include <apr_strings.h>
#include <jansson.h> /* this test builds JSON fixtures with the backend API directly (no longer pulled in via jose/jose.h) */

/*
 * Minimum-viable OpenID Connect provider metadata JSON, used by the
 * is_valid / parse / retrieve tests in this suite.
 */
#define VALID_METADATA_JSON                                                                                            \
	"{"                                                                                                            \
	"\"issuer\":\"https://idp.example.com\","                                                                      \
	"\"authorization_endpoint\":\"https://idp.example.com/authorize\","                                            \
	"\"token_endpoint\":\"https://idp.example.com/token\","                                                        \
	"\"userinfo_endpoint\":\"https://idp.example.com/userinfo\","                                                  \
	"\"jwks_uri\":\"https://idp.example.com/jwks\","                                                               \
	"\"response_types_supported\":[\"code\",\"id_token\",\"id_token token\"],"                                     \
	"\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\"]"                   \
	"}"

#define OIDC_TEST_METADATA_PKEY_MTLS                                                                                   \
	"{"                                                                                                            \
	"\"issuer\":\"https://idp.example.com\","                                                                      \
	"\"authorization_endpoint\":\"https://idp.example.com/authorize\","                                            \
	"\"token_endpoint\":\"https://idp.example.com/token\","                                                        \
	"\"registration_endpoint\":\"https://idp.example.com/register\","                                              \
	"\"userinfo_endpoint\":\"https://idp.example.com/userinfo\","                                                  \
	"\"mtls_endpoint_aliases\":{"                                                                                  \
	"\"token_endpoint\":\"https://mtls.idp.example.com/token\","                                                   \
	"\"registration_endpoint\":\"https://mtls.idp.example.com/register\","                                         \
	"\"userinfo_endpoint\":\"https://mtls.idp.example.com/userinfo\","                                             \
	"\"pushed_authorization_request_endpoint\":\"https://mtls.idp.example.com/par\""                               \
	"},"                                                                                                           \
	"\"jwks_uri\":\"https://idp.example.com/jwks\","                                                               \
	"\"response_types_supported\":[\"code\"],"                                                                     \
	"\"authorization_response_iss_parameter_supported\":true,"                                                     \
	"\"code_challenge_methods_supported\":[\"S256\"],"                                                             \
	"\"id_token_signing_alg_values_supported\":[\"PS256\"],"                                                       \
	"\"tls_client_certificate_bound_access_tokens\":true,"                                                         \
	"\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"],"                                             \
	"\"pushed_authorization_request_endpoint\":\"https://idp.example.com/par\","                                   \
	"\"require_pushed_authorization_requests\":true,"                                                              \
	"\"token_endpoint_auth_signing_alg_values_supported\":[\"PS256\",\"ES256\"]"                                   \
	"}"

void oidc_test_metadata_provider(Suite *s);
void oidc_test_metadata_oauth(TCase *parse);
void oidc_test_metadata_retrieve(Suite *s);
void oidc_test_metadata_jwks(TCase *retrieve);
void oidc_test_metadata_conf(Suite *s);
void oidc_test_metadata_disk(Suite *s);

#endif /* _MOD_AUTH_OPENIDC_TEST_METADATA_H_ */
