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

#ifndef _MOD_AUTH_OPENIDC_CFG_OAUTH_H_
#define _MOD_AUTH_OPENIDC_CFG_OAUTH_H_

#include "cfg/cfg.h"

typedef enum {
	OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_RELATIVE = 1,
	OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_ABSOLUTE = 2
} oidc_oauth_introspection_token_expiry_claim_format_t;

typedef enum {
	OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_MANDATORY = 1,
	OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_OPTIONAL = 2
} oidc_oauth_introspection_token_expiry_claim_required_t;

typedef enum {
	OIDC_INTROSPECTION_METHOD_GET = 1,
	OIDC_INTROSPECTION_METHOD_POST = 2
} oidc_oauth_introspection_endpoint_method_t;

/*
 * The directives of the OAuth 2.0 resource server: for each the handler that cfg/cmds.c puts in
 * the command table (oidc_cmd_oauth_<member>_set) and the getter of its value
 * (oidc_cfg_oauth_<member>_get). The three that the authorization server metadata can set as well
 * have a setter (oidc_cfg_oauth_<member>_set: NULL, or the reason that the value is refused). The
 * bodies of most are generated in oauth.c by a line that starts with OIDC_OAUTH_MEMBER_FUNC and
 * names the member; where there is a default, it is the last argument of that line.
 */

/* OIDCOAuthSSLValidateServer */
const char *oidc_cmd_oauth_ssl_validate_server_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_oauth_ssl_validate_server_get(const oidc_cfg_t *cfg);

/* OIDCOAuthServerMetadataURL */
const char *oidc_cmd_oauth_metadata_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_metadata_url_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionEndpoint */
const char *oidc_cmd_oauth_introspection_endpoint_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_url_set(apr_pool_t *pool, oidc_cfg_t *cfg, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_url_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionEndpointParams */
const char *oidc_cmd_oauth_introspection_endpoint_params_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_params_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionEndpointAuth: the method and, after a colon, the algorithm of a signed assertion */
const char *oidc_cmd_oauth_introspection_endpoint_auth_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_auth_set(apr_pool_t *pool, oidc_cfg_t *cfg, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_auth_get(const oidc_cfg_t *cfg);
const char *oidc_cfg_oauth_introspection_endpoint_auth_alg_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionEndpointAuthAud */
const char *oidc_cmd_oauth_introspection_endpoint_auth_aud_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_auth_aud_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionEndpointMethod */
const char *oidc_cmd_oauth_introspection_endpoint_method_set(cmd_parms *cmd, void *ptr, const char *arg);
oidc_oauth_introspection_endpoint_method_t oidc_cfg_oauth_introspection_endpoint_method_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionTokenParamName */
const char *oidc_cmd_oauth_introspection_token_param_name_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_token_param_name_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionEndpointCert */
const char *oidc_cmd_oauth_introspection_endpoint_tls_client_cert_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_tls_client_cert_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionEndpointKey */
const char *oidc_cmd_oauth_introspection_endpoint_tls_client_key_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_tls_client_key_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionEndpointKeyPassword */
const char *oidc_cmd_oauth_introspection_endpoint_tls_client_key_pwd_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_endpoint_tls_client_key_pwd_get(const oidc_cfg_t *cfg);

/* OIDCOAuthClientID */
const char *oidc_cmd_oauth_client_id_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_client_id_get(const oidc_cfg_t *cfg);

/* OIDCOAuthClientSecret */
const char *oidc_cmd_oauth_client_secret_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_client_secret_get(const oidc_cfg_t *cfg);

/* OIDCOAuthVerifyJwksUri */
const char *oidc_cmd_oauth_verify_jwks_uri_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_verify_jwks_uri_set(apr_pool_t *pool, oidc_cfg_t *cfg, const char *arg);
const char *oidc_cfg_oauth_verify_jwks_uri_get(const oidc_cfg_t *cfg);

/* OIDCOAuthVerifySharedKeys */
const char *oidc_cmd_oauth_verify_shared_keys_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_hash_t *oidc_cfg_oauth_verify_shared_keys_get(const oidc_cfg_t *cfg);

/* OIDCOAuthDecryptSharedKeys */
const char *oidc_cmd_oauth_decrypt_shared_keys_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_hash_t *oidc_cfg_oauth_decrypt_shared_keys_get(const oidc_cfg_t *cfg);

/* OIDCOAuthVerifyCertFiles */
const char *oidc_cmd_oauth_verify_public_keys_set(cmd_parms *cmd, void *ptr, const char *arg);
const apr_array_header_t *oidc_cfg_oauth_verify_public_keys_get(const oidc_cfg_t *cfg);

/* OIDCOAuthVerifyAudience */
const char *oidc_cmd_oauth_verify_aud_values_set(cmd_parms *cmd, void *ptr, const char *arg);
const apr_array_header_t *oidc_cfg_oauth_verify_aud_values_get(const oidc_cfg_t *cfg);

/* OIDCOAuthVerifyIssuer */
const char *oidc_cmd_oauth_verify_issuer_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_verify_issuer_get(const oidc_cfg_t *cfg);

/* OIDCOAuthIntrospectionClientAuthBearerToken */
const char *oidc_cmd_oauth_introspection_client_auth_bearer_token_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_oauth_introspection_client_auth_bearer_token_get(const oidc_cfg_t *cfg);

/* OIDCOAuthRemoteUserClaim */
const char *oidc_cmd_oauth_remote_user_claim_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2,
						 const char *arg3);
oidc_remote_user_claim_t *oidc_cfg_oauth_remote_user_claim_get(const oidc_cfg_t *cfg);
const char *oidc_cfg_oauth_remote_user_claim_name_get(const oidc_cfg_t *cfg);

/* OIDCOAuthTokenExpiryClaim: the name of the claim, its format and whether it is required */
const char *oidc_cmd_oauth_token_expiry_claim_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2,
						  const char *arg3);
const char *oidc_cfg_oauth_introspection_token_expiry_claim_name_get(const oidc_cfg_t *cfg);
oidc_oauth_introspection_token_expiry_claim_format_t
oidc_cfg_oauth_introspection_token_expiry_claim_format_get(const oidc_cfg_t *cfg);
oidc_oauth_introspection_token_expiry_claim_required_t
oidc_cfg_oauth_introspection_token_expiry_claim_required_get(const oidc_cfg_t *cfg);

typedef struct oidc_oauth_t oidc_oauth_t;

oidc_oauth_t *oidc_cfg_oauth_create(apr_pool_t *pool);
oidc_oauth_t *oidc_cfg_oauth_shallow_copy(apr_pool_t *pool, const oidc_oauth_t *src);
void oidc_cfg_oauth_merge(apr_pool_t *pool, oidc_oauth_t *dst, const oidc_oauth_t *base, const oidc_oauth_t *add);
void oidc_cfg_oauth_destroy(oidc_oauth_t *o);

#endif // _MOD_AUTH_OPENIDC_CFG_OAUTH_H_
