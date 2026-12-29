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

/* OIDCOAuthIntrospectionEndpointCert/Key/KeyPassword: TLS client credentials
 * for the AS introspection endpoint */
START_TEST(test_cmd_oauth_introspection_endpoint_tls) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();
	const char *cert = apr_psprintf(r->pool, "%s/certificate.pem", dir);
	const char *key = apr_psprintf(r->pool, "%s/private.pem", dir);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointCert);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_tls_client_cert_set(cmd, NULL, cert));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_tls_client_cert_get(cfg), cert);

	cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointKey);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_tls_client_key_set(cmd, NULL, key));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_tls_client_key_get(cfg), key);

	cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointKeyPassword);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_tls_client_key_pwd_set(cmd, NULL, "rspass"));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_tls_client_key_pwd_get(cfg), "rspass");
}
END_TEST

/*
 * Tests for cfg/oauth.c uncovered setters.
 */

START_TEST(test_cmd_oauth_url_and_client) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthServerMetadataURL);

	ck_assert_ptr_null(oidc_cmd_oauth_metadata_url_set(cmd, NULL, "https://op.example.com/.well-known/oauth"));
	ck_assert_str_eq(oidc_cfg_oauth_metadata_url_get(cfg), "https://op.example.com/.well-known/oauth");
	ck_assert_ptr_nonnull(oidc_cmd_oauth_metadata_url_set(cmd, NULL, "not-a-url"));

	cmd = oidc_test_cmd_get(OIDCOAuthClientID);
	ck_assert_ptr_null(oidc_cmd_oauth_client_id_set(cmd, NULL, "my-client"));
	ck_assert_str_eq(oidc_cfg_oauth_client_id_get(cfg), "my-client");

	cmd = oidc_test_cmd_get(OIDCOAuthClientSecret);
	ck_assert_ptr_null(oidc_cmd_oauth_client_secret_set(cmd, NULL, "supersecret"));
	ck_assert_str_eq(oidc_cfg_oauth_client_secret_get(cfg), "supersecret");

	cmd = oidc_test_cmd_get(OIDCOAuthVerifyJwksUri);
	ck_assert_ptr_null(oidc_cmd_oauth_verify_jwks_uri_set(cmd, NULL, "https://op.example.com/jwks"));
	ck_assert_str_eq(oidc_cfg_oauth_verify_jwks_uri_get(cfg), "https://op.example.com/jwks");
	ck_assert_ptr_nonnull(oidc_cmd_oauth_verify_jwks_uri_set(cmd, NULL, "not-a-url"));
}
END_TEST

START_TEST(test_cmd_oauth_introspection_settings) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointParams);

	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_params_set(cmd, NULL, "scope=openid"));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_params_get(cfg), "scope=openid");

	cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionTokenParamName);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_token_param_name_set(cmd, NULL, "access_token"));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_token_param_name_get(cfg), "access_token");

	cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointAuth);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_auth_set(cmd, NULL, "client_secret_basic"));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_get(cfg), "client_secret_basic");
	ck_assert_ptr_nonnull(oidc_cmd_oauth_introspection_endpoint_auth_set(cmd, NULL, "totally_bogus_method"));

	cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointMethod);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_method_set(cmd, NULL, "GET"));
	ck_assert_int_eq(oidc_cfg_oauth_introspection_endpoint_method_get(cfg), OIDC_INTROSPECTION_METHOD_GET);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_method_set(cmd, NULL, "POST"));
	ck_assert_int_eq(oidc_cfg_oauth_introspection_endpoint_method_get(cfg), OIDC_INTROSPECTION_METHOD_POST);
	ck_assert_ptr_nonnull(oidc_cmd_oauth_introspection_endpoint_method_set(cmd, NULL, "DELETE"));

	cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionClientAuthBearerToken);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_client_auth_bearer_token_set(cmd, NULL, "my-bearer-token"));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_client_auth_bearer_token_get(cfg), "my-bearer-token");
}
END_TEST

START_TEST(test_cmd_oauth_token_expiry_claim) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthTokenExpiryClaim);

	ck_assert_ptr_null(oidc_cmd_oauth_token_expiry_claim_set(cmd, NULL, "exp", "absolute", "mandatory"));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_token_expiry_claim_name_get(cfg), "exp");
	ck_assert_int_eq(oidc_cfg_oauth_introspection_token_expiry_claim_format_get(cfg),
			 OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_ABSOLUTE);
	ck_assert_int_eq(oidc_cfg_oauth_introspection_token_expiry_claim_required_get(cfg),
			 OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_MANDATORY);

	ck_assert_ptr_null(oidc_cmd_oauth_token_expiry_claim_set(cmd, NULL, "expires_in", "relative", "optional"));
	ck_assert_int_eq(oidc_cfg_oauth_introspection_token_expiry_claim_format_get(cfg),
			 OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_RELATIVE);
	ck_assert_int_eq(oidc_cfg_oauth_introspection_token_expiry_claim_required_get(cfg),
			 OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_OPTIONAL);

	ck_assert_ptr_nonnull(oidc_cmd_oauth_token_expiry_claim_set(cmd, NULL, "exp", "carrier_pigeon", NULL));
	ck_assert_ptr_nonnull(oidc_cmd_oauth_token_expiry_claim_set(cmd, NULL, "exp", "relative", "carrier_pigeon"));
}
END_TEST

START_TEST(test_cmd_oauth_remote_user_claim) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthRemoteUserClaim);

	ck_assert_ptr_null(oidc_cmd_oauth_remote_user_claim_set(cmd, NULL, "username", NULL, NULL));
	const oidc_remote_user_claim_t *c = oidc_cfg_oauth_remote_user_claim_get(cfg);
	ck_assert_str_eq(c->claim_name, "username");
}
END_TEST

START_TEST(test_cmd_oauth_verify_public_keys) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthVerifyCertFiles);
	const char *dir = oidc_test_srcdir();
	const char *arg = apr_psprintf(cmd->pool, "rsa-1#%s/public.pem", dir);

	ck_assert_ptr_null(oidc_cmd_oauth_verify_public_keys_set(cmd, NULL, arg));
	const apr_array_header_t *keys = oidc_cfg_oauth_verify_public_keys_get(cfg);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_gt(keys->nelts, 0);
}
END_TEST

START_TEST(test_cfg_oauth_merge) {
	apr_pool_t *pool = oidc_test_pool_get();
	server_rec *s = oidc_test_request_get()->server;

	oidc_cfg_t *base = oidc_cfg_server_create(pool, s);
	oidc_cfg_t *add = oidc_cfg_server_create(pool, s);

	/* drive the merge via the public setters - one only on base, one only on add */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthClientID);
	/* manually wire base/add into the cmd's server module config so the setter
	 * resolves cfg correctly for each call */
	ap_set_module_config(s->module_config, &auth_openidc_module, base);
	ck_assert_ptr_null(oidc_cmd_oauth_client_id_set(cmd, NULL, "base_client"));
	ap_set_module_config(s->module_config, &auth_openidc_module, add);
	ck_assert_ptr_null(oidc_cmd_oauth_client_id_set(cmd, NULL, "add_client"));

	cmd = oidc_test_cmd_get(OIDCOAuthClientSecret);
	ck_assert_ptr_null(oidc_cmd_oauth_client_secret_set(cmd, NULL, "add_secret"));

	oidc_cfg_t *merged = (oidc_cfg_t *)oidc_cfg_server_merge(pool, base, add);
	ck_assert_ptr_nonnull(merged);
	ck_assert_str_eq(oidc_cfg_oauth_client_id_get(merged), "add_client");
	ck_assert_str_eq(oidc_cfg_oauth_client_secret_get(merged), "add_secret");

	/* restore the original cfg so test teardown sees the same fixture */
	ap_set_module_config(s->module_config, &auth_openidc_module, oidc_test_cfg_get());
}
END_TEST

/* apply the introspection auth, token expiry claim and remote user claim directives to `cfg` (NULL: leave unset) */
static void test_cfg_oauth_merge_set(server_rec *s, oidc_cfg_t *cfg, const char *auth, const char *expiry_claim,
				     const char *expiry_format, const char *expiry_required, const char *claim,
				     const char *reg_exp, const char *replace) {
	ap_set_module_config(s->module_config, &auth_openidc_module, cfg);
	const char *rv = NULL;
	if (auth != NULL) {
		rv = oidc_cmd_oauth_introspection_endpoint_auth_set(
		    oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointAuth), NULL, auth);
		ck_assert_msg(rv == NULL, "%s: %s", OIDCOAuthIntrospectionEndpointAuth, rv);
	}
	if (expiry_claim != NULL) {
		rv = oidc_cmd_oauth_token_expiry_claim_set(oidc_test_cmd_get(OIDCOAuthTokenExpiryClaim), NULL,
							   expiry_claim, expiry_format, expiry_required);
		ck_assert_msg(rv == NULL, "%s: %s", OIDCOAuthTokenExpiryClaim, rv);
	}
	if (claim != NULL) {
		rv = oidc_cmd_oauth_remote_user_claim_set(oidc_test_cmd_get(OIDCOAuthRemoteUserClaim), NULL, claim,
							  reg_exp, replace);
		ck_assert_msg(rv == NULL, "%s: %s", OIDCOAuthRemoteUserClaim, rv);
	}
}

/*
 * the introspection auth method and its algorithm, the token expiry claim with its format and requirement, and the
 * remote user claim with its expression each merge as a unit: a vhost that leaves the setting unset inherits all of
 * it, and one that sets it takes none of the base server's parts
 */
START_TEST(test_cfg_oauth_merge_units) {
	apr_pool_t *pool = oidc_test_pool_get();
	server_rec *s = oidc_test_request_get()->server;
	oidc_cfg_t *base = oidc_cfg_server_create(pool, s);
	/* an algorithm can only be given for private_key_jwt, which requires private keys */
	base->private_keys = oidc_test_cfg_get()->private_keys;
	test_cfg_oauth_merge_set(s, base, "private_key_jwt:PS256", "exp", "absolute", "optional", "username",
				 "^(.*)@example.com$", "$1");

	/* inherit */
	oidc_cfg_t *add = oidc_cfg_server_create(pool, s);
	const oidc_cfg_t *merged = oidc_cfg_server_merge(pool, base, add);
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_get(merged), "private_key_jwt");
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_alg_get(merged), "PS256");
	ck_assert_str_eq(oidc_cfg_oauth_introspection_token_expiry_claim_name_get(merged), "exp");
	ck_assert_int_eq(oidc_cfg_oauth_introspection_token_expiry_claim_format_get(merged),
			 OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_ABSOLUTE);
	ck_assert_int_eq(oidc_cfg_oauth_introspection_token_expiry_claim_required_get(merged),
			 OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_OPTIONAL);
	const oidc_remote_user_claim_t *claim = oidc_cfg_oauth_remote_user_claim_get(merged);
	ck_assert_str_eq(claim->claim_name, "username");
	ck_assert_str_eq(claim->reg_exp, "^(.*)@example.com$");
	ck_assert_str_eq(claim->replace, "$1");

	/* override */
	add = oidc_cfg_server_create(pool, s);
	test_cfg_oauth_merge_set(s, add, "client_secret_basic", "expires_in", NULL, NULL, "sub", NULL, NULL);
	merged = oidc_cfg_server_merge(pool, base, add);
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_get(merged), "client_secret_basic");
	ck_assert_ptr_null(oidc_cfg_oauth_introspection_endpoint_auth_alg_get(merged));
	ck_assert_str_eq(oidc_cfg_oauth_introspection_token_expiry_claim_name_get(merged), "expires_in");
	ck_assert_int_eq(oidc_cfg_oauth_introspection_token_expiry_claim_format_get(merged),
			 OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_RELATIVE);
	ck_assert_int_eq(oidc_cfg_oauth_introspection_token_expiry_claim_required_get(merged),
			 OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_MANDATORY);
	claim = oidc_cfg_oauth_remote_user_claim_get(merged);
	ck_assert_str_eq(claim->claim_name, "sub");
	ck_assert_ptr_null(claim->reg_exp);
	ck_assert_ptr_null(claim->replace);

	/* restore the original cfg so test teardown sees the same fixture */
	ap_set_module_config(s->module_config, &auth_openidc_module, oidc_test_cfg_get());
}
END_TEST

void oidc_test_cfg_oauth(Suite *s) {
	TCase *oauth = oidc_test_tcase(s, "oauth", 0);
	tcase_add_test(oauth, test_cmd_oauth_url_and_client);
	tcase_add_test(oauth, test_cmd_oauth_introspection_settings);
	tcase_add_test(oauth, test_cmd_oauth_introspection_endpoint_tls);
	tcase_add_test(oauth, test_cmd_oauth_token_expiry_claim);
	tcase_add_test(oauth, test_cmd_oauth_remote_user_claim);
	tcase_add_test(oauth, test_cmd_oauth_verify_public_keys);
	tcase_add_test(oauth, test_cfg_oauth_merge);
	tcase_add_test(oauth, test_cfg_oauth_merge_units);
}
