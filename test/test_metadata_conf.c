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

#include "test_metadata.h"

/*
 * Tests for oidc_metadata_conf_parse — exercise the static conf_parse_* helpers
 * by driving them through the public wrapper.
 */

START_TEST(test_metadata_conf_parse_string_fields) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	/* the tls_client_cert/key setters access(2)-check the path, so point them at real fixtures */
	const char *dir = oidc_test_srcdir();
	const char *cert_path = apr_psprintf(r->pool, "%s/certificate.pem", dir);
	const char *key_path = apr_psprintf(r->pool, "%s/ecpriv.key", dir);

	const char *conf_json = apr_psprintf(r->pool,
					     "{"
					     "\"profile\":\"OIDC10\","
					     "\"client_jwks_uri\":\"https://rp.example.com/jwks\","
					     "\"id_token_signed_response_alg\":\"RS256\","
					     "\"id_token_encrypted_response_alg\":\"RSA-OAEP\","
					     "\"id_token_encrypted_response_enc\":\"A256GCM\","
					     "\"userinfo_signed_response_alg\":\"RS256\","
					     "\"userinfo_encrypted_response_alg\":\"RSA-OAEP\","
					     "\"userinfo_encrypted_response_enc\":\"A128CBC-HS256\","
					     "\"scope\":\"openid profile email\","
					     "\"auth_request_params\":\"prompt=consent\","
					     "\"logout_request_params\":\"foo=bar\","
					     "\"token_endpoint_params\":\"baz=qux\","
					     "\"response_mode\":\"form_post\","
					     "\"pkce_method\":\"S256\","
					     "\"response_type\":\"code\","
					     "\"client_name\":\"Test RP\","
					     "\"client_contact\":\"ops@example.com\","
					     "\"registration_token\":\"reg.tok.en\","
					     "\"registration_endpoint_json\":\"{\\\"custom\\\":\\\"x\\\"}\","
					     "\"token_endpoint_auth\":\"client_secret_post\","
					     "\"token_endpoint_tls_client_cert\":\"%s\","
					     "\"token_endpoint_tls_client_key\":\"%s\","
					     "\"token_endpoint_tls_client_key_pwd\":\"sekret\""
					     "}",
					     cert_path, key_path);

	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, conf_json, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);

	/* keys */
	ck_assert_str_eq(oidc_cfg_provider_client_jwks_uri_get(provider), "https://rp.example.com/jwks");
	/* id_token */
	ck_assert_str_eq(oidc_cfg_provider_id_token_signed_response_alg_get(provider), "RS256");
	ck_assert_str_eq(oidc_cfg_provider_id_token_encrypted_response_alg_get(provider), "RSA-OAEP");
	ck_assert_str_eq(oidc_cfg_provider_id_token_encrypted_response_enc_get(provider), "A256GCM");
	/* userinfo */
	ck_assert_str_eq(oidc_cfg_provider_userinfo_signed_response_alg_get(provider), "RS256");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_encrypted_response_alg_get(provider), "RSA-OAEP");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_encrypted_response_enc_get(provider), "A128CBC-HS256");
	/* request params */
	ck_assert_str_eq(oidc_cfg_provider_scope_get(provider), "openid profile email");
	ck_assert_str_eq(oidc_cfg_provider_auth_request_params_get(provider), "prompt=consent");
	ck_assert_str_eq(oidc_cfg_provider_logout_request_params_get(provider), "foo=bar");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_params_get(provider), "baz=qux");
	/* response */
	ck_assert_str_eq(oidc_cfg_provider_response_mode_get(provider), "form_post");
	ck_assert_str_eq(oidc_cfg_provider_response_type_get(provider), "code");
	/* client */
	ck_assert_str_eq(oidc_cfg_provider_client_name_get(provider), "Test RP");
	ck_assert_str_eq(oidc_cfg_provider_client_contact_get(provider), "ops@example.com");
	ck_assert_str_eq(oidc_cfg_provider_registration_token_get(provider), "reg.tok.en");
	ck_assert_str_eq(oidc_cfg_provider_registration_endpoint_json_get(provider), "{\"custom\":\"x\"}");
	/* tls client */
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_tls_client_cert_get(provider), cert_path);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_tls_client_key_get(provider), key_path);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_tls_client_key_pwd_get(provider), "sekret");

	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_conf_parse_token_endpoint_auth_alg_inherited) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* the fixture cfg has a (non-NULL) private_keys array, so private_key_jwt with an algorithm validates;
	 * configure the global (primary) provider with a method + algorithm */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(r->pool, cfg, oidc_cfg_provider_get(cfg),
								     "private_key_jwt:RS256"));
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(oidc_cfg_provider_get(cfg)), "private_key_jwt");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_alg_get(oidc_cfg_provider_get(cfg)), "RS256");

	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	/* a .conf that does NOT set token_endpoint_auth must inherit BOTH the method and its algorithm from the
	 * global config, not just the method */
	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, "{\"issuer\":\"https://op.example.com\"}", &j), TRUE);
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(provider), "private_key_jwt");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_alg_get(provider), "RS256");
	oidc_json_decref(j);

	/* an explicit token_endpoint_auth in the .conf overrides and does NOT inherit the global algorithm */
	oidc_provider_t *provider2 = oidc_cfg_provider_create(r->pool);
	oidc_json_t *j2 = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, "{\"token_endpoint_auth\":\"client_secret_basic\"}", &j2), TRUE);
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j2, provider2), TRUE);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(provider2), "client_secret_basic");
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_alg_get(provider2));
	oidc_json_decref(j2);
}
END_TEST

START_TEST(test_metadata_conf_parse_int_fields) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	/* mix of JSON booleans and integers — both must be honoured */
	const char *conf_json = "{"
				"\"ssl_validate_server\":false,"
				"\"validate_issuer\":false,"
				"\"jwks_refresh_interval\":7200,"
				"\"idtoken_iat_slack\":42,"
				"\"session_max_duration\":3600,"
				"\"userinfo_refresh_interval\":300,"
				"\"response_require_iss\":true"
				"}";

	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, conf_json, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);

	ck_assert_int_eq(oidc_cfg_provider_ssl_validate_server_get(provider), FALSE);
	ck_assert_int_eq(oidc_cfg_provider_validate_issuer_get(provider), FALSE);
	ck_assert_int_eq(oidc_cfg_provider_jwks_uri_refresh_interval_get(provider), 7200);
	ck_assert_int_eq(oidc_cfg_provider_idtoken_iat_slack_get(provider), 42);
	ck_assert_int_eq(oidc_cfg_provider_session_max_duration_get(provider), 3600);
	ck_assert_int_eq(oidc_cfg_provider_userinfo_refresh_interval_get(provider), 300);
	ck_assert_int_eq(oidc_cfg_provider_response_require_iss_get(provider), TRUE);

	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_conf_parse_id_token_aud_values) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_json_t *j = json_pack("{s:[s,s]}", "id_token_aud_values", "aud-one", "aud-two");
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);

	const apr_array_header_t *auds = oidc_cfg_provider_id_token_aud_values_get(provider);
	ck_assert_ptr_nonnull(auds);
	ck_assert_int_eq(auds->nelts, 2);
	ck_assert_str_eq(APR_ARRAY_IDX(auds, 0, const char *), "aud-one");
	ck_assert_str_eq(APR_ARRAY_IDX(auds, 1, const char *), "aud-two");

	oidc_json_decref(j);

	/* non-string array elements must be skipped, not pushed as NULL entries */
	oidc_provider_t *provider2 = oidc_cfg_provider_create(r->pool);
	oidc_json_t *j2 = json_pack("{s:[i,s,i]}", "id_token_aud_values", 1, "aud-real", 3);
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j2, provider2), TRUE);
	const apr_array_header_t *auds2 = oidc_cfg_provider_id_token_aud_values_get(provider2);
	ck_assert_ptr_nonnull(auds2);
	ck_assert_int_eq(auds2->nelts, 1);
	ck_assert_str_eq(APR_ARRAY_IDX(auds2, 0, const char *), "aud-real");
	oidc_json_decref(j2);
}
END_TEST

/*
 * OIDCProfile FAPI20 for the server, with a metadata directory: the server has no client id, each provider has
 * its own in its .client file, and the audience that the profile wants in an ID token is the client id of the
 * provider that issued it. A provider was given the list that the profile makes for the server, which has the
 * client id in it that the server does not have, so that no ID token passed.
 */
START_TEST(test_metadata_conf_parse_fapi20_id_token_aud_default) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *server = oidc_cfg_provider_get(cfg);
	const oidc_profile_t profile = oidc_cfg_provider_profile_get(server);
	const char *client_id = server->client_id;
	apr_array_header_t *aud_values = server->id_token_aud_values;
	oidc_jwt_payload_t p = {0};

	oidc_cfg_provider_profile_int_set(server, OIDC_PROFILE_FAPI20);
	server->client_id = NULL;
	server->id_token_aud_values = NULL;

	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	ck_assert_ptr_null(oidc_cfg_provider_client_id_set(r->pool, provider, "client-at-this-op"));
	oidc_json_t *j = json_object();
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	oidc_json_decref(j);

	/* the provider has the profile of the server and no list of its own: the profile makes one of its client id */
	ck_assert_int_eq(oidc_cfg_provider_profile_get(provider), OIDC_PROFILE_FAPI20);
	ck_assert_ptr_null(oidc_cfg_provider_id_token_aud_values_get(provider));
	const apr_array_header_t *auds = oidc_proto_profile_id_token_aud_values_get(r->pool, provider);
	ck_assert_ptr_nonnull(auds);
	ck_assert_int_eq(auds->nelts, 1);
	ck_assert_str_eq(APR_ARRAY_IDX(auds, 0, const char *), "client-at-this-op");

	/* an ID token for the client at this provider passes, one for another client does not */
	p.value.json = json_pack("{s:s}", "aud", "client-at-this-op");
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, provider, &p), TRUE);
	oidc_json_decref(p.value.json);
	p.value.json = json_pack("{s:s}", "aud", "another-client");
	ck_assert_int_eq(oidc_proto_idtoken_validate_aud_and_azp(r, provider, &p), FALSE);
	oidc_json_decref(p.value.json);

	/* a list that the server sets is the default for the provider, as it was */
	ck_assert_ptr_null(oidc_cfg_provider_id_token_aud_values_set(r->pool, server, "@"));
	ck_assert_ptr_null(oidc_cfg_provider_id_token_aud_values_set(r->pool, server, "an-api"));
	provider = oidc_cfg_provider_create(r->pool);
	j = json_object();
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	oidc_json_decref(j);
	auds = oidc_cfg_provider_id_token_aud_values_get(provider);
	ck_assert_ptr_nonnull(auds);
	ck_assert_int_eq(auds->nelts, 2);
	ck_assert_str_eq(APR_ARRAY_IDX(auds, 0, const char *), "@");
	ck_assert_str_eq(APR_ARRAY_IDX(auds, 1, const char *), "an-api");

	oidc_cfg_provider_profile_int_set(server, profile);
	server->client_id = (char *)client_id;
	server->id_token_aud_values = aud_values;
}
END_TEST

/* Request-pool cleanup must release heap-backed inline .conf keys. */
START_TEST(test_metadata_conf_parse_inline_keys_no_leak) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\","
						 "\"x\":\"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4\","
						 "\"y\":\"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM\","
						 "\"kid\":\"ectest\"}]}",
						 &j),
			 TRUE);
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);

	const apr_array_header_t *keys = oidc_cfg_provider_client_keys_get(provider);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_eq(keys->nelts, 1);

	oidc_json_decref(j);
}
END_TEST

/* an inline .conf "signed_jwks_uri_key" is parsed into an owned key set that must be released with the
 * request pool (verified under valgrind), the same as the inline "keys" above */
START_TEST(test_metadata_conf_parse_signed_jwks_key_no_leak) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{\"signed_jwks_uri_key\":{\"kty\":\"EC\",\"crv\":\"P-256\","
						 "\"x\":\"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4\","
						 "\"y\":\"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM\","
						 "\"kid\":\"ec1\"}}",
						 &j),
			 TRUE);
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);

	const apr_array_header_t *keys = oidc_cfg_provider_signed_jwks_uri_keys_get(provider);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_eq(keys->nelts, 1);

	oidc_json_decref(j);
}
END_TEST

/*
 * a provider of the metadata directory that does not set its own DPoP mode or request method has the global
 * OIDCDPoPMode and OIDCProviderAuthRequestMethod, as the documentation of both says ("can be overridden on a
 * per-OP basis in the .conf file"): it had the defaults, i.e. no DPoP and a GET, whatever was configured
 */
START_TEST(test_metadata_conf_inherits_dpop_and_auth_request_method) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *global = oidc_cfg_provider_get(cfg);
	const oidc_dpop_mode_t dpop_mode = oidc_cfg_provider_dpop_mode_get(global);
	const oidc_auth_request_method_t method = oidc_cfg_provider_auth_request_method_get(global);

	oidc_cfg_provider_dpop_mode_int_set(global, OIDC_DPOP_MODE_REQUIRED);
	oidc_cfg_provider_auth_request_method_int_set(global, OIDC_AUTH_REQUEST_METHOD_PAR);

	/* nothing in the .conf file: the global values */
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	oidc_json_t *j = json_pack("{}");
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);
	ck_assert_int_eq(oidc_proto_profile_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);
	ck_assert_int_eq(oidc_cfg_provider_auth_request_method_get(provider), OIDC_AUTH_REQUEST_METHOD_PAR);
	ck_assert_int_eq(oidc_proto_profile_auth_request_method_get(provider), OIDC_AUTH_REQUEST_METHOD_PAR);

	/* the keys of the .conf file override them */
	provider = oidc_cfg_provider_create(r->pool);
	j = json_pack("{s:s,s:s}", "dpop_mode", "off", "auth_request_method", "GET");
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(provider), OIDC_DPOP_MODE_OFF);
	ck_assert_int_eq(oidc_cfg_provider_auth_request_method_get(provider), OIDC_AUTH_REQUEST_METHOD_GET);

	/* and without global values a provider has the defaults, as before */
	oidc_cfg_provider_dpop_mode_int_set(global, dpop_mode);
	oidc_cfg_provider_auth_request_method_int_set(global, method);
	provider = oidc_cfg_provider_create(r->pool);
	j = json_pack("{}");
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	oidc_json_decref(j);
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(provider), OIDC_DPOP_MODE_OFF);
	ck_assert_int_eq(oidc_cfg_provider_auth_request_method_get(provider), OIDC_AUTH_REQUEST_METHOD_GET);
}
END_TEST

START_TEST(test_metadata_conf_parse_dpop_and_auth_request_method) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_json_t *j = json_pack("{s:s,s:s}", "dpop_mode", "required", "auth_request_method", "POST");
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);

	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(provider), OIDC_DPOP_MODE_REQUIRED);
	ck_assert_int_eq(oidc_cfg_provider_auth_request_method_get(provider), OIDC_AUTH_REQUEST_METHOD_POST);

	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_conf_parse_userinfo_token_method) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_json_t *j = json_pack("{s:s}", "userinfo_token_method", "post_param");
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);

	ck_assert_int_eq(oidc_cfg_provider_userinfo_token_method_get(provider), OIDC_USER_INFO_TOKEN_METHOD_POST);

	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_conf_parse_token_endpoint_auth_aud) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* the per-OP key overrides the (default) global setting */
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	oidc_json_t *j = json_pack("{s:s}", "token_endpoint_auth_aud", "issuer");
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(provider), OIDC_ENDPOINT_AUTH_AUD_ISSUER);
	oidc_json_decref(j);

	/* an absent key inherits the global OIDCProviderTokenEndpointAuthAud */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderTokenEndpointAuthAud);
	ck_assert_ptr_null(oidc_cmd_provider_token_endpoint_auth_aud_set(cmd, NULL, "token"));
	provider = oidc_cfg_provider_create(r->pool);
	j = json_object();
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(provider), OIDC_ENDPOINT_AUTH_AUD_TOKEN);
	oidc_json_decref(j);

	/* an invalid value is logged and falls back to the default */
	provider = oidc_cfg_provider_create(r->pool);
	j = json_pack("{s:s}", "token_endpoint_auth_aud", "bogus");
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	ck_assert_int_eq(oidc_cfg_provider_token_endpoint_auth_aud_get(provider), OIDC_ENDPOINT_AUTH_AUD_LEGACY);
	oidc_json_decref(j);
}
END_TEST

/*
 * an invalid value in a provider's .conf file does not fail the provider: it is reported, the setting keeps its
 * default, and the rest of the file still applies
 */
START_TEST(test_metadata_conf_parse_invalid_values) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const oidc_provider_t *unset = oidc_cfg_provider_create(r->pool);
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{\"profile\":\"bogus\","
						 "\"signed_jwks_uri_key\":\"bogus\","
						 "\"userinfo_token_method\":\"bogus\","
						 "\"token_endpoint_auth\":\"bogus\","
						 "\"dpop_mode\":\"bogus\","
						 "\"cert_bound_tokens\":\"bogus\","
						 "\"auth_request_method\":\"bogus\","
						 "\"pkce_method\":\"bogus\","
						 "\"jwks_refresh_interval\":-5,"
						 "\"scope\":\"openid email\"}",
						 &j),
			 TRUE);
	/* as in oidc_metadata_get: cert_bound_tokens is applied before the provider metadata is parsed only */
	oidc_test_log_errors_start();
	oidc_metadata_conf_parse_pre_provider(r, cfg, j, provider);
	ck_assert_int_eq(oidc_metadata_conf_parse(r, cfg, j, provider), TRUE);
	const char *errors = oidc_test_log_errors_stop();
	oidc_json_decref(j);

	/* each one is reported */
	const char *setters[] = {"profile",
				 "signed_jwks_uri_keys",
				 "userinfo_token_method",
				 "token_endpoint_auth",
				 "dpop_mode",
				 "cert_bound_tokens",
				 "auth_request_method",
				 "pkce",
				 "jwks_uri_refresh_interval"};
	for (int i = 0; i < (int)(sizeof(setters) / sizeof(setters[0])); i++)
		ck_assert_msg(_oidc_strstr(errors, apr_psprintf(r->pool, "oidc_cfg_provider_%s_set: ", setters[i])) !=
				  NULL,
			      "the invalid \"%s\" was not reported, errors: %s", setters[i], errors);

	/* and left at its default */
	ck_assert_int_eq(oidc_cfg_provider_profile_get(provider), oidc_cfg_provider_profile_get(unset));
	ck_assert_int_eq(oidc_cfg_provider_userinfo_token_method_get(provider),
			 oidc_cfg_provider_userinfo_token_method_get(unset));
	ck_assert_ptr_eq(oidc_cfg_provider_token_endpoint_auth_get(provider),
			 oidc_cfg_provider_token_endpoint_auth_get(unset));
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(provider), oidc_cfg_provider_dpop_mode_get(unset));
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(provider),
			 oidc_cfg_provider_cert_bound_tokens_get(unset));
	ck_assert_int_eq(oidc_cfg_provider_auth_request_method_get(provider),
			 oidc_cfg_provider_auth_request_method_get(unset));
	ck_assert_str_eq(oidc_cfg_provider_pkce_get(provider), oidc_cfg_provider_pkce_get(unset));
	ck_assert_int_eq(oidc_cfg_provider_jwks_uri_refresh_interval_get(provider),
			 oidc_cfg_provider_jwks_uri_refresh_interval_get(unset));

	/* while the valid one next to them applies */
	ck_assert_str_eq(oidc_cfg_provider_scope_get(provider), "openid email");
}
END_TEST

void oidc_test_metadata_conf(Suite *s) {
	TCase *conf = oidc_test_tcase(s, "conf", 0);
	tcase_add_test(conf, test_metadata_conf_parse_string_fields);
	tcase_add_test(conf, test_metadata_conf_parse_token_endpoint_auth_alg_inherited);
	tcase_add_test(conf, test_metadata_conf_parse_int_fields);
	tcase_add_test(conf, test_metadata_conf_parse_id_token_aud_values);
	tcase_add_test(conf, test_metadata_conf_parse_fapi20_id_token_aud_default);
	tcase_add_test(conf, test_metadata_conf_parse_inline_keys_no_leak);
	tcase_add_test(conf, test_metadata_conf_parse_signed_jwks_key_no_leak);
	tcase_add_test(conf, test_metadata_conf_inherits_dpop_and_auth_request_method);
	tcase_add_test(conf, test_metadata_conf_parse_dpop_and_auth_request_method);
	tcase_add_test(conf, test_metadata_conf_parse_userinfo_token_method);
	tcase_add_test(conf, test_metadata_conf_parse_token_endpoint_auth_aud);
	tcase_add_test(conf, test_metadata_conf_parse_invalid_values);
}
