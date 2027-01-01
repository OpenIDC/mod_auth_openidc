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

#ifndef _MOD_AUTH_OPENIDC_CFG_PROVIDER_H_
#define _MOD_AUTH_OPENIDC_CFG_PROVIDER_H_

#include "cfg/cfg.h"
#include "json.h"

#define OIDC_ENDPOINT_AUTH_CLIENT_SECRET_BASIC "client_secret_basic"
#define OIDC_ENDPOINT_AUTH_CLIENT_SECRET_POST "client_secret_post"
#define OIDC_ENDPOINT_AUTH_CLIENT_SECRET_JWT "client_secret_jwt"
#define OIDC_ENDPOINT_AUTH_PRIVATE_KEY_JWT "private_key_jwt"
#define OIDC_ENDPOINT_AUTH_BEARER_ACCESS_TOKEN "bearer_access_token"
#define OIDC_ENDPOINT_AUTH_NONE "none"
/* RFC 8705 mutual-TLS client authentication methods */
#define OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH "tls_client_auth"
#define OIDC_ENDPOINT_AUTH_SELF_SIGNED_TLS_CLIENT_AUTH "self_signed_tls_client_auth"

/* HTTP methods to send authentication requests */
typedef enum {
	OIDC_AUTH_REQUEST_METHOD_GET = 1,
	OIDC_AUTH_REQUEST_METHOD_POST = 2,
	OIDC_AUTH_REQUEST_METHOD_PAR = 3,
} oidc_auth_request_method_t;

/* methods to send an access token in a userinfo request */
typedef enum {
	OIDC_USER_INFO_TOKEN_METHOD_HEADER = 1,
	OIDC_USER_INFO_TOKEN_METHOD_POST = 2,
} oidc_userinfo_token_method_t;

typedef enum {
	OIDC_DPOP_MODE_OFF = 1,
	OIDC_DPOP_MODE_OPTIONAL = 2,
	OIDC_DPOP_MODE_REQUIRED = 3,
} oidc_dpop_mode_t;

/*
 * RFC 8705 certificate-bound token mode. OFF requires mTLS authentication, AUTO also accepts an
 * advertised provider capability, and ON treats any configured certificate as sufficient.
 */
typedef enum {
	OIDC_CERT_BOUND_TOKENS_OFF = 1,
	OIDC_CERT_BOUND_TOKENS_AUTO = 2,
	OIDC_CERT_BOUND_TOKENS_ON = 3,
} oidc_cert_bound_tokens_t;

typedef struct oidc_jwks_uri_t {
	const char *uri;
	int refresh_interval;
	const char *signed_uri;
	apr_array_header_t *jwk_list;
} oidc_jwks_uri_t;

typedef enum {
	OIDC_PROFILE_OIDC10 = 1,
	OIDC_PROFILE_FAPI20 = 2,
} oidc_profile_t;

/* the "aud" value of a client_secret_jwt/private_key_jwt client assertion */
typedef enum {
	/* the token endpoint URL, or the revocation endpoint URL when revoking tokens: the pre-RFC 10070 behaviour */
	OIDC_ENDPOINT_AUTH_AUD_LEGACY = 1,
	/* the token endpoint URL for every endpoint */
	OIDC_ENDPOINT_AUTH_AUD_TOKEN = 2,
	/* RFC 10070: the issuer identifier, for every endpoint */
	OIDC_ENDPOINT_AUTH_AUD_ISSUER = 3,
} oidc_endpoint_auth_aud_t;

/*
 * The directives of the provider: for each the handler that cfg/cmds.c puts in the command table
 * (oidc_cmd_provider_<member>_set), the setter that the handler and the provider and client
 * metadata apply a value with (oidc_cfg_provider_<member>_set: NULL, or the reason that the value
 * is refused) and the getter (oidc_cfg_provider_<member>_get). The bodies of most are generated in
 * provider.c by a line that starts with OIDC_PROVIDER_ and names the member; where there is a
 * default, it is the last argument of that line.
 *
 * A member without a directive is set from the metadata only. The handler that is generated for
 * it all the same is in no command table.
 */

/* OIDCProviderMetadataURL */
const char *oidc_cmd_provider_metadata_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_metadata_url_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_metadata_url_get(const oidc_provider_t *provider);

/* OIDCProviderIssuer */
const char *oidc_cmd_provider_issuer_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_issuer_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_issuer_get(const oidc_provider_t *provider);

/* OIDCProviderAuthorizationEndpoint */
const char *oidc_cmd_provider_authorization_endpoint_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_authorization_endpoint_url_set(apr_pool_t *pool, oidc_provider_t *provider,
							     const char *arg);
const char *oidc_cfg_provider_authorization_endpoint_url_get(const oidc_provider_t *provider);

/* OIDCProviderTokenEndpoint */
const char *oidc_cmd_provider_token_endpoint_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_token_endpoint_url_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_token_endpoint_url_get(const oidc_provider_t *provider);

/* OIDCProviderTokenEndpointParams */
const char *oidc_cmd_provider_token_endpoint_params_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_token_endpoint_params_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_token_endpoint_params_get(const oidc_provider_t *provider);

/* OIDCProviderUserInfoEndpoint */
const char *oidc_cmd_provider_userinfo_endpoint_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_userinfo_endpoint_url_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_userinfo_endpoint_url_get(const oidc_provider_t *provider);

/* OIDCProviderRevocationEndpoint */
const char *oidc_cmd_provider_revocation_endpoint_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_revocation_endpoint_url_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_revocation_endpoint_url_get(const oidc_provider_t *provider);

/* no directive: "registration_endpoint" in the provider metadata */
const char *oidc_cmd_provider_registration_endpoint_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_registration_endpoint_url_set(apr_pool_t *pool, oidc_provider_t *provider,
							    const char *arg);
const char *oidc_cfg_provider_registration_endpoint_url_get(const oidc_provider_t *provider);

/* OIDCProviderPushedAuthorizationRequestEndpoint */
const char *oidc_cmd_provider_pushed_authorization_request_endpoint_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_pushed_authorization_request_endpoint_url_set(apr_pool_t *pool, oidc_provider_t *provider,
									    const char *arg);
const char *oidc_cfg_provider_pushed_authorization_request_endpoint_url_get(const oidc_provider_t *provider);

/* OIDCProviderCheckSessionIFrame */
const char *oidc_cmd_provider_check_session_iframe_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_check_session_iframe_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_check_session_iframe_get(const oidc_provider_t *provider);

/* OIDCProviderEndSessionEndpoint */
const char *oidc_cmd_provider_end_session_endpoint_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_end_session_endpoint_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_end_session_endpoint_get(const oidc_provider_t *provider);

/* OIDCClientID */
const char *oidc_cmd_provider_client_id_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_client_id_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_client_id_get(const oidc_provider_t *provider);

/* OIDCClientSecret */
const char *oidc_cmd_provider_client_secret_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_client_secret_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_client_secret_get(const oidc_provider_t *provider);

/* OIDCClientTokenEndpointKey */
const char *oidc_cmd_provider_token_endpoint_tls_client_key_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_token_endpoint_tls_client_key_set(apr_pool_t *pool, oidc_provider_t *provider,
								const char *arg);
const char *oidc_cfg_provider_token_endpoint_tls_client_key_get(const oidc_provider_t *provider);

/* OIDCClientTokenEndpointKeyPassword */
const char *oidc_cmd_provider_token_endpoint_tls_client_key_pwd_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_token_endpoint_tls_client_key_pwd_set(apr_pool_t *pool, oidc_provider_t *provider,
								    const char *arg);
const char *oidc_cfg_provider_token_endpoint_tls_client_key_pwd_get(const oidc_provider_t *provider);

/* OIDCClientTokenEndpointCert */
const char *oidc_cmd_provider_token_endpoint_tls_client_cert_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_token_endpoint_tls_client_cert_set(apr_pool_t *pool, oidc_provider_t *provider,
								 const char *arg);
const char *oidc_cfg_provider_token_endpoint_tls_client_cert_get(const oidc_provider_t *provider);

/* OIDCClientName */
const char *oidc_cmd_provider_client_name_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_client_name_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_client_name_get(const oidc_provider_t *provider);

/* OIDCClientContact */
const char *oidc_cmd_provider_client_contact_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_client_contact_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_client_contact_get(const oidc_provider_t *provider);

/* no directive: "registration_token" in the .conf file of the provider */
const char *oidc_cmd_provider_registration_token_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_registration_token_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_registration_token_get(const oidc_provider_t *provider);

/* OIDCProviderRegistrationEndpointJson */
const char *oidc_cmd_provider_registration_endpoint_json_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_registration_endpoint_json_set(apr_pool_t *pool, oidc_provider_t *provider,
							     const char *arg);
const char *oidc_cfg_provider_registration_endpoint_json_get(const oidc_provider_t *provider);

/* OIDCScope */
const char *oidc_cmd_provider_scope_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_scope_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_scope_get(const oidc_provider_t *provider);

/* OIDCResponseType */
const char *oidc_cmd_provider_response_type_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_response_type_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_response_type_get(const oidc_provider_t *provider);

apr_byte_t oidc_cfg_provider_response_type_is_set(const oidc_provider_t *provider);

/* OIDCResponseMode */
const char *oidc_cmd_provider_response_mode_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_response_mode_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_response_mode_get(const oidc_provider_t *provider);

/* OIDCAuthRequestParams */
const char *oidc_cmd_provider_auth_request_params_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_auth_request_params_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_auth_request_params_get(const oidc_provider_t *provider);

/* OIDCLogoutRequestParams */
const char *oidc_cmd_provider_logout_request_params_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_logout_request_params_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_logout_request_params_get(const oidc_provider_t *provider);

/* OIDCClientJwksUri */
const char *oidc_cmd_provider_client_jwks_uri_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_client_jwks_uri_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_client_jwks_uri_get(const oidc_provider_t *provider);

/* OIDCIDTokenSignedResponseAlg */
const char *oidc_cmd_provider_id_token_signed_response_alg_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_id_token_signed_response_alg_set(apr_pool_t *pool, oidc_provider_t *provider,
							       const char *arg);
const char *oidc_cfg_provider_id_token_signed_response_alg_get(const oidc_provider_t *provider);

/* OIDCIDTokenEncryptedResponseAlg */
const char *oidc_cmd_provider_id_token_encrypted_response_alg_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_id_token_encrypted_response_alg_set(apr_pool_t *pool, oidc_provider_t *provider,
								  const char *arg);
const char *oidc_cfg_provider_id_token_encrypted_response_alg_get(const oidc_provider_t *provider);

/* OIDCIDTokenEncryptedResponseEnc */
const char *oidc_cmd_provider_id_token_encrypted_response_enc_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_id_token_encrypted_response_enc_set(apr_pool_t *pool, oidc_provider_t *provider,
								  const char *arg);
const char *oidc_cfg_provider_id_token_encrypted_response_enc_get(const oidc_provider_t *provider);

/* OIDCUserInfoSignedResponseAlg */
const char *oidc_cmd_provider_userinfo_signed_response_alg_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_userinfo_signed_response_alg_set(apr_pool_t *pool, oidc_provider_t *provider,
							       const char *arg);
const char *oidc_cfg_provider_userinfo_signed_response_alg_get(const oidc_provider_t *provider);

/* OIDCUserInfoEncryptedResponseAlg */
const char *oidc_cmd_provider_userinfo_encrypted_response_alg_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_userinfo_encrypted_response_alg_set(apr_pool_t *pool, oidc_provider_t *provider,
								  const char *arg);
const char *oidc_cfg_provider_userinfo_encrypted_response_alg_get(const oidc_provider_t *provider);

/* OIDCUserInfoEncryptedResponseEnc */
const char *oidc_cmd_provider_userinfo_encrypted_response_enc_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_userinfo_encrypted_response_enc_set(apr_pool_t *pool, oidc_provider_t *provider,
								  const char *arg);
const char *oidc_cfg_provider_userinfo_encrypted_response_enc_get(const oidc_provider_t *provider);

/* OIDCRequestObject */
const char *oidc_cmd_provider_request_object_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_request_object_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_request_object_get(const oidc_provider_t *provider);

/* OIDCIDTokenAudValues */
const char *oidc_cmd_provider_id_token_aud_values_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_id_token_aud_values_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const apr_array_header_t *oidc_cfg_provider_id_token_aud_values_get(const oidc_provider_t *provider);
void oidc_cfg_provider_id_token_aud_values_set_str_list(oidc_provider_t *provider, apr_array_header_t *arg);

/* OIDCProviderVerifyCertFiles */
const char *oidc_cmd_provider_verify_public_keys_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_verify_public_keys_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const apr_array_header_t *oidc_cfg_provider_verify_public_keys_get(const oidc_provider_t *provider);
void oidc_cfg_provider_verify_public_keys_set_keys(oidc_provider_t *provider, apr_array_header_t *arg);

/* no directive: "keys" in the .conf file of the provider */
const char *oidc_cmd_provider_client_keys_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_client_keys_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const apr_array_header_t *oidc_cfg_provider_client_keys_get(const oidc_provider_t *provider);
void oidc_cfg_provider_client_keys_set_keys(oidc_provider_t *provider, apr_array_header_t *arg);

/* OIDCJWKSRefreshInterval */
const char *oidc_cmd_provider_jwks_uri_refresh_interval_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_jwks_uri_refresh_interval_set(apr_pool_t *pool, oidc_provider_t *provider, int arg);
int oidc_cfg_provider_jwks_uri_refresh_interval_get(const oidc_provider_t *provider);

int oidc_cfg_jwks_uri_refresh_interval_get(const oidc_jwks_uri_t *jwks_uri);

/* OIDCProviderBackChannelLogoutSupported */
const char *oidc_cmd_provider_backchannel_logout_supported_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_backchannel_logout_supported_set(apr_pool_t *pool, oidc_provider_t *provider, int arg);
int oidc_cfg_provider_backchannel_logout_supported_get(const oidc_provider_t *provider);

/* OIDCSSLValidateServer */
const char *oidc_cmd_provider_ssl_validate_server_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_ssl_validate_server_set(apr_pool_t *pool, oidc_provider_t *provider, int arg);
int oidc_cfg_provider_ssl_validate_server_get(const oidc_provider_t *provider);

/* OIDCValidateIssuer */
const char *oidc_cmd_provider_validate_issuer_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_validate_issuer_set(apr_pool_t *pool, oidc_provider_t *provider, int arg);
int oidc_cfg_provider_validate_issuer_get(const oidc_provider_t *provider);

/* OIDCIDTokenIatSlack */
const char *oidc_cmd_provider_idtoken_iat_slack_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_idtoken_iat_slack_set(apr_pool_t *pool, oidc_provider_t *provider, int arg);
int oidc_cfg_provider_idtoken_iat_slack_get(const oidc_provider_t *provider);

/* OIDCSessionMaxDuration */
const char *oidc_cmd_provider_session_max_duration_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_session_max_duration_set(apr_pool_t *pool, oidc_provider_t *provider, int arg);
int oidc_cfg_provider_session_max_duration_get(const oidc_provider_t *provider);

/* no directive: "response_require_iss" in the .conf file of the provider */
const char *oidc_cmd_provider_response_require_iss_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_response_require_iss_set(apr_pool_t *pool, oidc_provider_t *provider, int arg);
int oidc_cfg_provider_response_require_iss_get(const oidc_provider_t *provider);

/* OIDCUserInfoRefreshInterval */
const char *oidc_cmd_provider_userinfo_refresh_interval_set(cmd_parms *cmd, void *ptr, const char *arg1,
							    const char *arg2);
const char *oidc_cfg_provider_userinfo_refresh_interval_set(apr_pool_t *pool, oidc_provider_t *provider, int arg);
int oidc_cfg_provider_userinfo_refresh_interval_get(const oidc_provider_t *provider);

/* OIDCDPoPMode */
const char *oidc_cmd_provider_dpop_mode_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
const char *oidc_cfg_provider_dpop_mode_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
oidc_dpop_mode_t oidc_cfg_provider_dpop_mode_get(const oidc_provider_t *provider);

void oidc_cfg_provider_dpop_mode_int_set(oidc_provider_t *provider, oidc_dpop_mode_t arg);

/* OIDCCertBoundAccessTokens */
const char *oidc_cmd_provider_cert_bound_tokens_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_cert_bound_tokens_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
oidc_cert_bound_tokens_t oidc_cfg_provider_cert_bound_tokens_get(const oidc_provider_t *provider);
void oidc_cfg_provider_cert_bound_tokens_int_set(oidc_provider_t *provider, oidc_cert_bound_tokens_t arg);

/* no directive: set from "dpop_signing_alg_values_supported" in the provider metadata */
void oidc_cfg_provider_dpop_supported_int_set(oidc_provider_t *provider, int arg);
int oidc_cfg_provider_dpop_supported_get(const oidc_provider_t *provider);

/* OIDCUserInfoTokenMethod */
const char *oidc_cmd_provider_userinfo_token_method_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_userinfo_token_method_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
oidc_userinfo_token_method_t oidc_cfg_provider_userinfo_token_method_get(const oidc_provider_t *provider);
void oidc_cfg_provider_userinfo_token_method_int_set(oidc_provider_t *provider, oidc_userinfo_token_method_t arg);

/* OIDCProviderAuthRequestMethod */
const char *oidc_cmd_provider_auth_request_method_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_auth_request_method_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
oidc_auth_request_method_t oidc_cfg_provider_auth_request_method_get(const oidc_provider_t *provider);
void oidc_cfg_provider_auth_request_method_int_set(oidc_provider_t *provider, oidc_auth_request_method_t arg);

/* OIDCProfile */
const char *oidc_cmd_provider_profile_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_profile_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
oidc_profile_t oidc_cfg_provider_profile_get(const oidc_provider_t *provider);
void oidc_cfg_provider_profile_int_set(oidc_provider_t *provider, oidc_profile_t arg);

/* OIDCProviderTokenEndpointAuthAud */
const char *oidc_cmd_provider_token_endpoint_auth_aud_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_token_endpoint_auth_aud_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
oidc_endpoint_auth_aud_t oidc_cfg_provider_token_endpoint_auth_aud_get(const oidc_provider_t *provider);
void oidc_cfg_provider_token_endpoint_auth_aud_int_set(oidc_provider_t *provider, oidc_endpoint_auth_aud_t arg);

/* OIDCPKCEMethod: the name of the method, one of the OIDC_PKCE_METHOD_* values */
const char *oidc_cmd_provider_pkce_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_pkce_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_pkce_get(const oidc_provider_t *provider);

/* OIDCProviderJwksUri */
const char *oidc_cmd_provider_jwks_uri_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_jwks_uri_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg);
const oidc_jwks_uri_t *oidc_cfg_provider_jwks_uri_get(const oidc_provider_t *provider);
const char *oidc_cfg_provider_jwks_uri_uri_get(const oidc_provider_t *provider);

/* OIDCProviderSignedJwksUri: the URI and the key or keys that verify what it returns */
const char *oidc_cmd_provider_signed_jwks_uri_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
const char *oidc_cfg_provider_signed_jwks_uri_set(apr_pool_t *pool, oidc_provider_t *provider, const char *arg1,
						  const char *arg2);
const char *oidc_cfg_provider_signed_jwks_uri_get(const oidc_provider_t *provider);
const char *oidc_cfg_provider_signed_jwks_uri_keys_set(apr_pool_t *pool, oidc_provider_t *provider,
						       const oidc_json_t *arg1, apr_array_header_t *arg2);
apr_array_header_t *oidc_cfg_provider_signed_jwks_uri_keys_get(const oidc_provider_t *provider);

/* OIDCProviderTokenEndpointAuth: the method and, after a colon, the algorithm of a signed assertion */
const char *oidc_cmd_provider_token_endpoint_auth_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_provider_token_endpoint_auth_set(apr_pool_t *pool, const oidc_cfg_t *cfg,
						      oidc_provider_t *provider, const char *arg);
const char *oidc_cfg_provider_token_endpoint_auth_get(const oidc_provider_t *provider);
const char *oidc_cfg_provider_token_endpoint_auth_alg_get(const oidc_provider_t *provider);

/* OIDCProviderMetadataRefreshInterval: server-wide, not a member of the provider */
const char *oidc_cmd_provider_metadata_refresh_interval_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_provider_metadata_refresh_interval_get(const oidc_cfg_t *cfg);

/* the provider that the configuration of a server holds: the configuration's, not the caller's to release */
oidc_provider_t *oidc_cfg_provider_get(oidc_cfg_t *cfg);
/* a provider in pool with nothing set, and a copy in pool of one that there is: its keys are copies too, which
 * oidc_cfg_provider_destroy releases */
oidc_provider_t *oidc_cfg_provider_create(apr_pool_t *pool);
oidc_provider_t *oidc_cfg_provider_copy(apr_pool_t *pool, const oidc_provider_t *src);
/* set dst to the settings of add where it has them and of base where it does not; dst gets copies of the keys */
void oidc_cfg_provider_merge(apr_pool_t *pool, oidc_provider_t *dst, const oidc_provider_t *base,
			     const oidc_provider_t *add);
/* release the keys of a provider, which are not memory of its pool; NULL is fine */
void oidc_cfg_provider_destroy(oidc_provider_t *provider);

#endif // _MOD_AUTH_OPENIDC_CFG_PROVIDER_H_
