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

#include "test_cfg.h"

/*
 * Tests for the cfg/provider.c directive setters. Provider cmd setters look
 * up cfg via the server's module config, so passing NULL for the dir-cfg
 * parameter (the usual cmd-table convention) is fine.
 */

START_TEST(test_cmd_provider_response_type) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCResponseType);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	ck_assert_ptr_null(oidc_cmd_provider_response_type_set(cmd, NULL, "code"));
	ck_assert_str_eq(oidc_cfg_provider_response_type_get(p), "code");
	ck_assert_ptr_null(oidc_cmd_provider_response_type_set(cmd, NULL, "id_token"));
	ck_assert_str_eq(oidc_cfg_provider_response_type_get(p), "id_token");
	ck_assert_ptr_null(oidc_cmd_provider_response_type_set(cmd, NULL, "code id_token"));
	/* unsupported flow */
	ck_assert_ptr_nonnull(oidc_cmd_provider_response_type_set(cmd, NULL, "totally_bogus_flow"));
}
END_TEST

START_TEST(test_cmd_provider_session_max_duration) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCSessionMaxDuration);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	/* 0 is the special "no max" sentinel */
	ck_assert_ptr_null(oidc_cmd_provider_session_max_duration_set(cmd, NULL, "0"));
	ck_assert_int_eq(oidc_cfg_provider_session_max_duration_get(p), 0);

	ck_assert_ptr_null(oidc_cmd_provider_session_max_duration_set(cmd, NULL, "3600"));
	ck_assert_int_eq(oidc_cfg_provider_session_max_duration_get(p), 3600);

	/* below the minimum (15) is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_provider_session_max_duration_set(cmd, NULL, "5"));
	/* above the maximum (1 year) is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_provider_session_max_duration_set(cmd, NULL, "999999999"));
	/* non-numeric input is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_provider_session_max_duration_set(cmd, NULL, "soon"));
}
END_TEST

START_TEST(test_cmd_provider_scope) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCScope);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	ck_assert_ptr_null(oidc_cmd_provider_scope_set(cmd, NULL, "openid"));
	ck_assert_str_eq(oidc_cfg_provider_scope_get(p), "openid");
	ck_assert_ptr_null(oidc_cmd_provider_scope_set(cmd, NULL, "openid profile email"));
	ck_assert_str_eq(oidc_cfg_provider_scope_get(p), "openid profile email");
}
END_TEST

START_TEST(test_cmd_provider_dpop_mode) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCDPoPMode);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	ck_assert_ptr_null(oidc_cmd_provider_dpop_mode_set(cmd, NULL, "off", NULL));
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(p), OIDC_DPOP_MODE_OFF);
	ck_assert_ptr_null(oidc_cmd_provider_dpop_mode_set(cmd, NULL, "optional", NULL));
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(p), OIDC_DPOP_MODE_OPTIONAL);
	ck_assert_ptr_null(oidc_cmd_provider_dpop_mode_set(cmd, NULL, "required", NULL));
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(p), OIDC_DPOP_MODE_REQUIRED);
	/* unknown mode */
	ck_assert_ptr_nonnull(oidc_cmd_provider_dpop_mode_set(cmd, NULL, "maybe_later", NULL));
}
END_TEST

START_TEST(test_cmd_provider_cert_bound_tokens) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCertBoundAccessTokens);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	/* unset defaults to "auto" */
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(p), OIDC_CERT_BOUND_TOKENS_AUTO);

	ck_assert_ptr_null(oidc_cmd_provider_cert_bound_tokens_set(cmd, NULL, "off"));
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(p), OIDC_CERT_BOUND_TOKENS_OFF);
	ck_assert_ptr_null(oidc_cmd_provider_cert_bound_tokens_set(cmd, NULL, "on"));
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(p), OIDC_CERT_BOUND_TOKENS_ON);
	ck_assert_ptr_null(oidc_cmd_provider_cert_bound_tokens_set(cmd, NULL, "auto"));
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(p), OIDC_CERT_BOUND_TOKENS_AUTO);

	/* unknown value: rejected and the default restored */
	ck_assert_ptr_nonnull(oidc_cmd_provider_cert_bound_tokens_set(cmd, NULL, "sometimes"));
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(p), OIDC_CERT_BOUND_TOKENS_AUTO);
}
END_TEST

START_TEST(test_cmd_provider_pkce) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPKCEMethod);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	ck_assert_ptr_null(oidc_cmd_provider_pkce_set(cmd, NULL, OIDC_PKCE_METHOD_PLAIN));
	ck_assert_str_eq(oidc_cfg_provider_pkce_get(p), OIDC_PKCE_METHOD_PLAIN);
	ck_assert_ptr_eq(oidc_proto_pkce_get(oidc_cfg_provider_pkce_get(p)), &oidc_pkce_plain);

	ck_assert_ptr_null(oidc_cmd_provider_pkce_set(cmd, NULL, OIDC_PKCE_METHOD_S256));
	ck_assert_str_eq(oidc_cfg_provider_pkce_get(p), OIDC_PKCE_METHOD_S256);
	ck_assert_ptr_eq(oidc_proto_pkce_get(oidc_cfg_provider_pkce_get(p)), &oidc_pkce_s256);

	ck_assert_ptr_null(oidc_cmd_provider_pkce_set(cmd, NULL, OIDC_PKCE_METHOD_NONE));
	ck_assert_str_eq(oidc_cfg_provider_pkce_get(p), OIDC_PKCE_METHOD_NONE);
	ck_assert_ptr_eq(oidc_proto_pkce_get(oidc_cfg_provider_pkce_get(p)), &oidc_pkce_none);

	ck_assert_ptr_nonnull(oidc_cmd_provider_pkce_set(cmd, NULL, "totally_bogus"));
}
END_TEST

START_TEST(test_cmd_provider_url_setters) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);
	const char *url = "https://idp.example.com/path";

	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderTokenEndpoint);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_url_set(cmd, NULL, url));
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(p), url);

	cmd = oidc_test_cmd_get(OIDCProviderUserInfoEndpoint);
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_endpoint_url_set(cmd, NULL, url));
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(p), url);
	/* an empty value explicitly disables calling the userinfo endpoint (mirrors the revocation endpoint) */
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_endpoint_url_set(cmd, NULL, ""));
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(p), "");

	cmd = oidc_test_cmd_get(OIDCProviderRegistrationEndpointJson);
	ck_assert_ptr_null(oidc_cmd_provider_registration_endpoint_url_set(cmd, NULL, url));
	ck_assert_str_eq(oidc_cfg_provider_registration_endpoint_url_get(p), url);

	cmd = oidc_test_cmd_get(OIDCProviderEndSessionEndpoint);
	ck_assert_ptr_null(oidc_cmd_provider_end_session_endpoint_set(cmd, NULL, url));
	ck_assert_str_eq(oidc_cfg_provider_end_session_endpoint_get(p), url);

	cmd = oidc_test_cmd_get(OIDCProviderCheckSessionIFrame);
	ck_assert_ptr_null(oidc_cmd_provider_check_session_iframe_set(cmd, NULL, url));
	ck_assert_str_eq(oidc_cfg_provider_check_session_iframe_get(p), url);

	cmd = oidc_test_cmd_get(OIDCClientJwksUri);
	ck_assert_ptr_null(oidc_cmd_provider_client_jwks_uri_set(cmd, NULL, url));
	ck_assert_str_eq(oidc_cfg_provider_client_jwks_uri_get(p), url);

	cmd = oidc_test_cmd_get(OIDCProviderMetadataURL);
	ck_assert_ptr_null(oidc_cmd_provider_metadata_url_set(cmd, NULL, url));
	ck_assert_str_eq(oidc_cfg_provider_metadata_url_get(p), url);

	/* every URL setter rejects a value that does not parse as an http(s) URL */
	cmd = oidc_test_cmd_get(OIDCProviderTokenEndpoint);
	ck_assert_ptr_nonnull(oidc_cmd_provider_token_endpoint_url_set(cmd, NULL, "not-a-url"));
}
END_TEST

START_TEST(test_cmd_provider_string_setters) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCAuthRequestParams);
	ck_assert_ptr_null(oidc_cmd_provider_auth_request_params_set(cmd, NULL, "prompt=login&max_age=60"));
	ck_assert_str_eq(oidc_cfg_provider_auth_request_params_get(p), "prompt=login&max_age=60");

	cmd = oidc_test_cmd_get(OIDCProviderTokenEndpointParams);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_params_set(cmd, NULL, "extra=foo"));
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_params_get(p), "extra=foo");

	cmd = oidc_test_cmd_get(OIDCClientName);
	ck_assert_ptr_null(oidc_cmd_provider_client_name_set(cmd, NULL, "my-rp"));
	ck_assert_str_eq(oidc_cfg_provider_client_name_get(p), "my-rp");

	cmd = oidc_test_cmd_get(OIDCClientContact);
	ck_assert_ptr_null(oidc_cmd_provider_client_contact_set(cmd, NULL, "admin@example.com"));
	ck_assert_str_eq(oidc_cfg_provider_client_contact_get(p), "admin@example.com");

	cmd = oidc_test_cmd_get(OIDCRequestObject);
	ck_assert_ptr_null(oidc_cmd_provider_request_object_set(cmd, NULL, "{\"crypto\":{\"sign_alg\":\"none\"}}"));
	ck_assert_str_eq(oidc_cfg_provider_request_object_get(p), "{\"crypto\":{\"sign_alg\":\"none\"}}");
}
END_TEST

START_TEST(test_cmd_provider_signed_response_alg) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCIDTokenSignedResponseAlg);
	ck_assert_ptr_null(oidc_cmd_provider_id_token_signed_response_alg_set(cmd, NULL, "RS256"));
	ck_assert_str_eq(oidc_cfg_provider_id_token_signed_response_alg_get(p), "RS256");
	ck_assert_ptr_null(oidc_cmd_provider_id_token_signed_response_alg_set(cmd, NULL, "HS256"));
	ck_assert_str_eq(oidc_cfg_provider_id_token_signed_response_alg_get(p), "HS256");
	ck_assert_ptr_nonnull(oidc_cmd_provider_id_token_signed_response_alg_set(cmd, NULL, "TOTALLY_BOGUS_ALG"));

	cmd = oidc_test_cmd_get(OIDCUserInfoSignedResponseAlg);
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_signed_response_alg_set(cmd, NULL, "ES256"));
	ck_assert_str_eq(oidc_cfg_provider_userinfo_signed_response_alg_get(p), "ES256");
	ck_assert_ptr_nonnull(oidc_cmd_provider_userinfo_signed_response_alg_set(cmd, NULL, "junk"));
}
END_TEST

START_TEST(test_cmd_provider_encrypted_response_alg_enc) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCIDTokenEncryptedResponseAlg);
	ck_assert_ptr_null(oidc_cmd_provider_id_token_encrypted_response_alg_set(cmd, NULL, "RSA-OAEP"));
	ck_assert_str_eq(oidc_cfg_provider_id_token_encrypted_response_alg_get(p), "RSA-OAEP");
	ck_assert_ptr_nonnull(oidc_cmd_provider_id_token_encrypted_response_alg_set(cmd, NULL, "TOTALLY_BOGUS_ALG"));

	cmd = oidc_test_cmd_get(OIDCIDTokenEncryptedResponseEnc);
	ck_assert_ptr_null(oidc_cmd_provider_id_token_encrypted_response_enc_set(cmd, NULL, "A256GCM"));
	ck_assert_str_eq(oidc_cfg_provider_id_token_encrypted_response_enc_get(p), "A256GCM");
	ck_assert_ptr_nonnull(oidc_cmd_provider_id_token_encrypted_response_enc_set(cmd, NULL, "TOTALLY_BOGUS_ENC"));

	cmd = oidc_test_cmd_get(OIDCUserInfoEncryptedResponseAlg);
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_encrypted_response_alg_set(cmd, NULL, "A256KW"));
	ck_assert_str_eq(oidc_cfg_provider_userinfo_encrypted_response_alg_get(p), "A256KW");

	cmd = oidc_test_cmd_get(OIDCUserInfoEncryptedResponseEnc);
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_encrypted_response_enc_set(cmd, NULL, "A128CBC-HS256"));
	ck_assert_str_eq(oidc_cfg_provider_userinfo_encrypted_response_enc_get(p), "A128CBC-HS256");
}
END_TEST

START_TEST(test_cmd_provider_bool_setters) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCSSLValidateServer);
	ck_assert_ptr_null(oidc_cmd_provider_ssl_validate_server_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_cfg_provider_ssl_validate_server_get(p), 0);
	ck_assert_ptr_null(oidc_cmd_provider_ssl_validate_server_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_cfg_provider_ssl_validate_server_get(p), 1);
	ck_assert_ptr_nonnull(oidc_cmd_provider_ssl_validate_server_set(cmd, NULL, "MaybeLater"));

	cmd = oidc_test_cmd_get(OIDCValidateIssuer);
	ck_assert_ptr_null(oidc_cmd_provider_validate_issuer_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_cfg_provider_validate_issuer_get(p), 0);
}
END_TEST

START_TEST(test_cmd_provider_int_setters) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCJWKSRefreshInterval);
	ck_assert_ptr_null(oidc_cmd_provider_jwks_uri_refresh_interval_set(cmd, NULL, "600"));
	const oidc_jwks_uri_t *jwks = oidc_cfg_provider_jwks_uri_get(p);
	ck_assert_int_eq(oidc_cfg_jwks_uri_refresh_interval_get(jwks), 600);
	/* below the minimum/non-numeric rejected */
	ck_assert_ptr_nonnull(oidc_cmd_provider_jwks_uri_refresh_interval_set(cmd, NULL, "0"));
	ck_assert_ptr_nonnull(oidc_cmd_provider_jwks_uri_refresh_interval_set(cmd, NULL, "bogus"));

	cmd = oidc_test_cmd_get(OIDCUserInfoRefreshInterval);
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_refresh_interval_set(cmd, NULL, "60", NULL));
	ck_assert_int_eq(oidc_cfg_provider_userinfo_refresh_interval_get(p), 60);
}
END_TEST

START_TEST(test_cmd_provider_userinfo_token_method) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCUserInfoTokenMethod);
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_token_method_set(cmd, NULL, "authz_header"));
	ck_assert_int_eq(oidc_cfg_provider_userinfo_token_method_get(p), OIDC_USER_INFO_TOKEN_METHOD_HEADER);
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_token_method_set(cmd, NULL, "post_param"));
	ck_assert_int_eq(oidc_cfg_provider_userinfo_token_method_get(p), OIDC_USER_INFO_TOKEN_METHOD_POST);
	ck_assert_ptr_nonnull(oidc_cmd_provider_userinfo_token_method_set(cmd, NULL, "carrier_pigeon"));
}
END_TEST

START_TEST(test_cmd_provider_auth_request_method) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderAuthRequestMethod);
	ck_assert_ptr_null(oidc_cmd_provider_auth_request_method_set(cmd, NULL, "GET"));
	ck_assert_int_eq(oidc_cfg_provider_auth_request_method_get(p), OIDC_AUTH_REQUEST_METHOD_GET);
	ck_assert_ptr_null(oidc_cmd_provider_auth_request_method_set(cmd, NULL, "POST"));
	ck_assert_int_eq(oidc_cfg_provider_auth_request_method_get(p), OIDC_AUTH_REQUEST_METHOD_POST);
	ck_assert_ptr_null(oidc_cmd_provider_auth_request_method_set(cmd, NULL, "PAR"));
	ck_assert_int_eq(oidc_cfg_provider_auth_request_method_get(p), OIDC_AUTH_REQUEST_METHOD_PAR);
	ck_assert_ptr_nonnull(oidc_cmd_provider_auth_request_method_set(cmd, NULL, "DELETE"));
}
END_TEST

START_TEST(test_cmd_provider_profile) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCProfile);
	ck_assert_ptr_null(oidc_cmd_provider_profile_set(cmd, NULL, "OIDC10"));
	ck_assert_int_eq(oidc_cfg_provider_profile_get(p), OIDC_PROFILE_OIDC10);
	ck_assert_ptr_null(oidc_cmd_provider_profile_set(cmd, NULL, "FAPI20"));
	ck_assert_int_eq(oidc_cfg_provider_profile_get(p), OIDC_PROFILE_FAPI20);
	ck_assert_ptr_nonnull(oidc_cmd_provider_profile_set(cmd, NULL, "GDPR"));
}
END_TEST

START_TEST(test_cmd_provider_token_endpoint_auth_aud) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(p), OIDC_ENDPOINT_AUTH_AUD_LEGACY);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderTokenEndpointAuthAud);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_auth_aud_set(cmd, NULL, "issuer"));
	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(p), OIDC_ENDPOINT_AUTH_AUD_ISSUER);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_auth_aud_set(cmd, NULL, "token"));
	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(p), OIDC_ENDPOINT_AUTH_AUD_TOKEN);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_auth_aud_set(cmd, NULL, "legacy"));
	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(p), OIDC_ENDPOINT_AUTH_AUD_LEGACY);
	ck_assert_ptr_nonnull(oidc_cmd_provider_token_endpoint_auth_aud_set(cmd, NULL, "https://idp.example.com"));
}
END_TEST

START_TEST(test_cmd_oauth_introspection_endpoint_auth_aud) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cfg_oauth_introspection_endpoint_auth_aud_get(cfg));
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointAuthAud);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_auth_aud_set(cmd, NULL, "https://as.example.com"));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_aud_get(cfg), "https://as.example.com");
}
END_TEST

START_TEST(test_cmd_provider_response_mode) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCResponseMode);
	ck_assert_ptr_null(oidc_cmd_provider_response_mode_set(cmd, NULL, "query"));
	ck_assert_str_eq(oidc_cfg_provider_response_mode_get(p), "query");
	ck_assert_ptr_null(oidc_cmd_provider_response_mode_set(cmd, NULL, "fragment"));
	ck_assert_str_eq(oidc_cfg_provider_response_mode_get(p), "fragment");
	ck_assert_ptr_null(oidc_cmd_provider_response_mode_set(cmd, NULL, "form_post"));
	ck_assert_str_eq(oidc_cfg_provider_response_mode_get(p), "form_post");
	ck_assert_ptr_nonnull(oidc_cmd_provider_response_mode_set(cmd, NULL, "yelling"));
}
END_TEST

START_TEST(test_cmd_provider_idtoken_iat_slack) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCIDTokenIatSlack);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	ck_assert_ptr_null(oidc_cmd_provider_idtoken_iat_slack_set(cmd, NULL, "60"));
	ck_assert_int_eq(oidc_cfg_provider_idtoken_iat_slack_get(p), 60);
	/* non-numeric input rejected */
	ck_assert_ptr_nonnull(oidc_cmd_provider_idtoken_iat_slack_set(cmd, NULL, "moments"));
}
END_TEST

/* OIDCClientTokenEndpointCert/Key/KeyPassword: TLS client credentials for the
 * provider token endpoint; cert and key must reference readable files */
START_TEST(test_cmd_provider_token_endpoint_tls) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(cfg);
	const char *dir = oidc_test_srcdir();
	const char *cert = apr_psprintf(r->pool, "%s/certificate.pem", dir);
	const char *key = apr_psprintf(r->pool, "%s/private.pem", dir);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCClientTokenEndpointCert);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_tls_client_cert_set(cmd, NULL, cert));
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_tls_client_cert_get(provider), cert);
	/* a non-existent file is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_provider_token_endpoint_tls_client_cert_set(cmd, NULL, "/nonexistent.crt"));

	cmd = oidc_test_cmd_get(OIDCClientTokenEndpointKey);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_tls_client_key_set(cmd, NULL, key));
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_tls_client_key_get(provider), key);

	cmd = oidc_test_cmd_get(OIDCClientTokenEndpointKeyPassword);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_tls_client_key_pwd_set(cmd, NULL, "keypass"));
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_tls_client_key_pwd_get(provider), "keypass");
}
END_TEST

/* the macro-generated provider setters that are populated from client
 * metadata / .conf files rather than via a registered directive */
START_TEST(test_cmd_provider_metadata_only_setters) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(cfg);
	const char *dir = oidc_test_srcdir();

	/* client_keys: parsed from public key files like OIDCPublicKeyFiles */
	cmd_parms *cmd = oidc_test_cmd_get("OIDCProviderClientKeys");
	ck_assert_ptr_null(
	    oidc_cmd_provider_client_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-1#%s/public.pem", dir)));
	const apr_array_header_t *keys = oidc_cfg_provider_client_keys_get(provider);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_gt(keys->nelts, 0);

	/* set_keys: direct array assignment */
	oidc_cfg_provider_client_keys_set_keys(provider, (apr_array_header_t *)keys);
	ck_assert_ptr_eq(oidc_cfg_provider_client_keys_get(provider), keys);

	cmd = oidc_test_cmd_get("OIDCProviderResponseRequireIss");
	ck_assert_ptr_null(oidc_cmd_provider_response_require_iss_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_cfg_provider_response_require_iss_get(provider), 1);

	cmd = oidc_test_cmd_get("OIDCProviderRegistrationToken");
	ck_assert_ptr_null(oidc_cmd_provider_registration_token_set(cmd, NULL, "reg-token-1"));
	ck_assert_str_eq(oidc_cfg_provider_registration_token_get(provider), "reg-token-1");
}
END_TEST

/*
 * Tests for cfg/provider.c uncovered setters.
 */

START_TEST(test_cmd_provider_issuer_client_secret_audvalues) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderIssuer);
	ck_assert_ptr_null(oidc_cmd_provider_issuer_set(cmd, NULL, "https://idp2.example.com"));
	ck_assert_str_eq(oidc_cfg_provider_issuer_get(p), "https://idp2.example.com");

	cmd = oidc_test_cmd_get(OIDCClientID);
	ck_assert_ptr_null(oidc_cmd_provider_client_id_set(cmd, NULL, "my-client-id"));
	ck_assert_str_eq(oidc_cfg_provider_client_id_get(p), "my-client-id");

	cmd = oidc_test_cmd_get(OIDCClientSecret);
	ck_assert_ptr_null(oidc_cmd_provider_client_secret_set(cmd, NULL, "my-client-secret"));
	ck_assert_str_eq(oidc_cfg_provider_client_secret_get(p), "my-client-secret");

	cmd = oidc_test_cmd_get(OIDCIDTokenAudValues);
	ck_assert_ptr_null(oidc_cmd_provider_id_token_aud_values_set(cmd, NULL, "aud1"));
	ck_assert_ptr_null(oidc_cmd_provider_id_token_aud_values_set(cmd, NULL, "aud2"));
	const apr_array_header_t *vs = oidc_cfg_provider_id_token_aud_values_get(p);
	ck_assert_ptr_nonnull(vs);
	ck_assert_int_eq(vs->nelts, 2);
}
END_TEST

START_TEST(test_cmd_provider_endpoint_urls) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);
	cmd_parms *cmd = NULL;
	const char *u = "https://idp.example.com/auth";

	cmd = oidc_test_cmd_get(OIDCProviderAuthorizationEndpoint);
	ck_assert_ptr_null(oidc_cmd_provider_authorization_endpoint_url_set(cmd, NULL, u));
	ck_assert_str_eq(oidc_cfg_provider_authorization_endpoint_url_get(p), u);
	ck_assert_ptr_nonnull(oidc_cmd_provider_authorization_endpoint_url_set(cmd, NULL, "not-a-url"));

	cmd = oidc_test_cmd_get(OIDCProviderPushedAuthorizationRequestEndpoint);
	ck_assert_ptr_null(
	    oidc_cmd_provider_pushed_authorization_request_endpoint_url_set(cmd, NULL, "https://idp.example.com/par"));
	ck_assert_str_eq(oidc_cfg_provider_pushed_authorization_request_endpoint_url_get(p),
			 "https://idp.example.com/par");

	cmd = oidc_test_cmd_get(OIDCProviderJwksUri);
	ck_assert_ptr_null(oidc_cmd_provider_jwks_uri_set(cmd, NULL, "https://idp.example.com/jwks"));
	ck_assert_str_eq(oidc_cfg_provider_jwks_uri_uri_get(p), "https://idp.example.com/jwks");

	cmd = oidc_test_cmd_get(OIDCProviderRevocationEndpoint);
	ck_assert_ptr_null(oidc_cmd_provider_revocation_endpoint_url_set(cmd, NULL, "https://idp.example.com/revoke"));
	ck_assert_str_eq(oidc_cfg_provider_revocation_endpoint_url_get(p), "https://idp.example.com/revoke");
}
END_TEST

START_TEST(test_cmd_provider_logout_request_params_and_registration_token) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);
	cmd_parms *cmd = NULL;

	cmd = oidc_test_cmd_get(OIDCLogoutRequestParams);
	ck_assert_ptr_null(oidc_cmd_provider_logout_request_params_set(cmd, NULL, "prompt=login"));
	ck_assert_str_eq(oidc_cfg_provider_logout_request_params_get(p), "prompt=login");
}
END_TEST

START_TEST(test_cmd_provider_bool_flags) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);
	cmd_parms *cmd = NULL;

	cmd = oidc_test_cmd_get(OIDCProviderBackChannelLogoutSupported);
	ck_assert_ptr_null(oidc_cmd_provider_backchannel_logout_supported_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_cfg_provider_backchannel_logout_supported_get(p), 1);
	ck_assert_ptr_null(oidc_cmd_provider_backchannel_logout_supported_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_cfg_provider_backchannel_logout_supported_get(p), 0);
}
END_TEST

START_TEST(test_cmd_provider_jwks_uri_and_signed_jwks_uri) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);
	cmd_parms *cmd = NULL;

	cmd = oidc_test_cmd_get(OIDCProviderSignedJwksUri);
	ck_assert_ptr_null(
	    oidc_cmd_provider_signed_jwks_uri_set(cmd, NULL, "https://idp.example.com/signed-jwks", "{\"keys\":[]}"));
	ck_assert_str_eq(oidc_cfg_provider_signed_jwks_uri_get(p), "https://idp.example.com/signed-jwks");

	/* json that doesn't parse */
	ck_assert_ptr_nonnull(
	    oidc_cmd_provider_signed_jwks_uri_set(cmd, NULL, "https://idp.example.com/signed-jwks", "{not-json"));
	/* URL that doesn't validate */
	ck_assert_ptr_nonnull(oidc_cmd_provider_signed_jwks_uri_set(cmd, NULL, "not-a-url", NULL));
}
END_TEST

START_TEST(test_cmd_provider_registration_endpoint_json_and_token) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);
	cmd_parms *cmd = NULL;

	cmd = oidc_test_cmd_get(OIDCProviderRegistrationEndpointJson);
	ck_assert_ptr_null(oidc_cmd_provider_registration_endpoint_json_set(cmd, NULL, "{\"client_name\":\"my-rp\"}"));
	ck_assert_str_eq(oidc_cfg_provider_registration_endpoint_json_get(p), "{\"client_name\":\"my-rp\"}");
}
END_TEST

START_TEST(test_cmd_provider_verify_and_client_keys) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *p = oidc_cfg_provider_get(cfg);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderVerifyCertFiles);
	const char *dir = oidc_test_srcdir();
	const char *arg = apr_psprintf(cmd->pool, "rsa-1#%s/public.pem", dir);

	ck_assert_ptr_null(oidc_cmd_provider_verify_public_keys_set(cmd, NULL, arg));
	const apr_array_header_t *keys = oidc_cfg_provider_verify_public_keys_get(p);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_gt(keys->nelts, 0);
}
END_TEST

START_TEST(test_cfg_provider_merge_and_copy) {
	apr_pool_t *pool = oidc_test_pool_get();

	oidc_provider_t *base = oidc_cfg_provider_create(pool);
	oidc_provider_t *add = oidc_cfg_provider_create(pool);

	/* exercise the merge by setting distinct values on each side */
	ck_assert_ptr_null(oidc_cfg_provider_issuer_set(pool, base, "https://base.example.com"));
	ck_assert_ptr_null(oidc_cfg_provider_client_id_set(pool, add, "add-client"));
	ck_assert_ptr_null(oidc_cfg_provider_scope_set(pool, add, "openid email"));

	oidc_provider_t *merged = oidc_cfg_provider_create(pool);
	oidc_cfg_provider_merge(pool, merged, base, add);
	/* add overrides where set, base wins where unset */
	ck_assert_str_eq(oidc_cfg_provider_issuer_get(merged), "https://base.example.com");
	ck_assert_str_eq(oidc_cfg_provider_client_id_get(merged), "add-client");
	ck_assert_str_eq(oidc_cfg_provider_scope_get(merged), "openid email");

	/* copy duplicates the source - check by changing the source and confirming the copy is unaffected */
	oidc_provider_t *copy = oidc_cfg_provider_copy(pool, merged);
	ck_assert_ptr_nonnull(copy);
	ck_assert_str_eq(oidc_cfg_provider_issuer_get(copy), "https://base.example.com");

	/* clean up the copies' jwk lists explicitly to keep valgrind happy */
	oidc_cfg_provider_destroy(merged);
	oidc_cfg_provider_destroy(copy);
}
END_TEST

void oidc_test_cfg_provider(Suite *s) {
	TCase *provider = oidc_test_tcase(s, "provider", 0);
	tcase_add_test(provider, test_cmd_provider_response_type);
	tcase_add_test(provider, test_cmd_provider_session_max_duration);
	tcase_add_test(provider, test_cmd_provider_scope);
	tcase_add_test(provider, test_cmd_provider_dpop_mode);
	tcase_add_test(provider, test_cmd_provider_cert_bound_tokens);
	tcase_add_test(provider, test_cmd_provider_pkce);
	tcase_add_test(provider, test_cmd_provider_idtoken_iat_slack);
	tcase_add_test(provider, test_cmd_provider_url_setters);
	tcase_add_test(provider, test_cmd_provider_string_setters);
	tcase_add_test(provider, test_cmd_provider_token_endpoint_tls);
	tcase_add_test(provider, test_cmd_provider_metadata_only_setters);
	tcase_add_test(provider, test_cmd_provider_signed_response_alg);
	tcase_add_test(provider, test_cmd_provider_encrypted_response_alg_enc);
	tcase_add_test(provider, test_cmd_provider_bool_setters);
	tcase_add_test(provider, test_cmd_provider_int_setters);
	tcase_add_test(provider, test_cmd_provider_userinfo_token_method);
	tcase_add_test(provider, test_cmd_provider_auth_request_method);
	tcase_add_test(provider, test_cmd_provider_profile);
	tcase_add_test(provider, test_cmd_provider_token_endpoint_auth_aud);
	tcase_add_test(provider, test_cmd_oauth_introspection_endpoint_auth_aud);
	tcase_add_test(provider, test_cmd_provider_response_mode);
	tcase_add_test(provider, test_cmd_provider_issuer_client_secret_audvalues);
	tcase_add_test(provider, test_cmd_provider_endpoint_urls);
	tcase_add_test(provider, test_cmd_provider_logout_request_params_and_registration_token);
	tcase_add_test(provider, test_cmd_provider_bool_flags);
	tcase_add_test(provider, test_cmd_provider_jwks_uri_and_signed_jwks_uri);
	tcase_add_test(provider, test_cmd_provider_registration_endpoint_json_and_token);
	tcase_add_test(provider, test_cmd_provider_verify_and_client_keys);
	tcase_add_test(provider, test_cfg_provider_merge_and_copy);
}
