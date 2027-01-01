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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

#include "test_metadata.h"

/*
 * Tests for oidc_metadata_oauth_provider_parse — populates cfg->oauth from
 * an AS metadata document.
 */

START_TEST(test_metadata_oauth_provider_parse) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_json_t *j = json_pack("{s:s,s:s,s:s}", "issuer", "https://as.example.com", "introspection_endpoint",
				   "https://as.example.com/introspect", "jwks_uri", "https://as.example.com/jwks");
	ck_assert_int_eq(oidc_metadata_oauth_provider_parse(r, cfg, j), TRUE);

	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_url_get(cfg), "https://as.example.com/introspect");
	ck_assert_str_eq(oidc_cfg_oauth_verify_jwks_uri_get(cfg), "https://as.example.com/jwks");

	oidc_json_decref(j);
}
END_TEST

/* a malformed introspection_endpoint / jwks_uri (wrong URL scheme) is rejected by the setter and
 * only logged, not fatal: the overall parse still succeeds and the rejected fields are left unset */
START_TEST(test_metadata_oauth_provider_parse_invalid_urls) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_json_t *j = json_pack("{s:s,s:s,s:s}", "issuer", "https://as.example.com", "introspection_endpoint",
				   "ftp://as.example.com/introspect", "jwks_uri", "not-a-url");
	ck_assert_int_eq(oidc_metadata_oauth_provider_parse(r, cfg, j), TRUE);

	ck_assert_ptr_null(oidc_cfg_oauth_introspection_endpoint_url_get(cfg));
	ck_assert_ptr_null(oidc_cfg_oauth_verify_jwks_uri_get(cfg));

	oidc_json_decref(j);
}
END_TEST

/* introspection_endpoint_auth_methods_supported that names only unrecognized methods leaves
 * oidc_metadata_endpoint_auth_select unable to pick one, which is fatal for the whole parse */
START_TEST(test_metadata_oauth_provider_parse_no_supported_auth_method) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_json_t *j = json_pack("{s:s,s:s,s:[s]}", "issuer", "https://as.example.com", "introspection_endpoint",
				   "https://as.example.com/introspect", "introspection_endpoint_auth_methods_supported",
				   "telepathy_auth");
	ck_assert_int_eq(oidc_metadata_oauth_provider_parse(r, cfg, j), FALSE);

	oidc_json_decref(j);
}
END_TEST

/* under mutual-TLS client auth, a malformed "mtls_endpoint_aliases" introspection_endpoint is
 * rejected by the setter and only logged: the mTLS URL is simply left unset (there is no
 * conventional introspection_endpoint here to fall back to) */
START_TEST(test_metadata_oauth_provider_parse_mtls_invalid_alias_url) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();

	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointCert);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_tls_client_cert_set(
	    cmd, NULL, apr_psprintf(r->pool, "%s/certificate.pem", dir)));

	oidc_json_t *j = json_pack("{s:s,s:[s],s:{s:s}}", "issuer", "https://as.example.com",
				   "introspection_endpoint_auth_methods_supported", "tls_client_auth",
				   "mtls_endpoint_aliases", "introspection_endpoint", "not-a-url");
	ck_assert_int_eq(oidc_metadata_oauth_provider_parse(r, cfg, j), TRUE);
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_get(cfg), "tls_client_auth");
	ck_assert_ptr_null(oidc_cfg_oauth_introspection_endpoint_url_get(cfg));

	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_oauth_provider_parse_mtls) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();

	oidc_json_t *j =
	    json_pack("{s:s,s:s,s:[s,s],s:{s:s}}", "issuer", "https://as.example.com", "introspection_endpoint",
		      "https://as.example.com/introspect", "introspection_endpoint_auth_methods_supported",
		      "client_secret_basic", "tls_client_auth", "mtls_endpoint_aliases", "introspection_endpoint",
		      "https://mtls.as.example.com/introspect");

	/* without an introspection TLS client certificate: the client_secret_basic preference wins
	 * and the conventional introspection endpoint is used */
	ck_assert_int_eq(oidc_metadata_oauth_provider_parse(r, cfg, j), TRUE);
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_get(cfg), "client_secret_basic");
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_url_get(cfg), "https://as.example.com/introspect");

	/* with a certificate and no client secret: tls_client_auth is selected and the mTLS alias endpoint
	 * applied */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointCert);
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_tls_client_cert_set(
	    cmd, NULL, apr_psprintf(r->pool, "%s/certificate.pem", dir)));
	ck_assert_int_eq(oidc_metadata_oauth_provider_parse(r, cfg, j), TRUE);
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_get(cfg), "tls_client_auth");
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_url_get(cfg), "https://mtls.as.example.com/introspect");

	/* with both a certificate *and* a client secret: the certificate is only for RFC 8705 section 3
	 * token binding, so client_secret_basic remains preferred (backwards compatible) and the
	 * conventional introspection endpoint is kept */
	cmd = oidc_test_cmd_get(OIDCOAuthClientSecret);
	ck_assert_ptr_null(oidc_cmd_oauth_client_secret_set(cmd, NULL, "secret"));
	ck_assert_int_eq(oidc_metadata_oauth_provider_parse(r, cfg, j), TRUE);
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_get(cfg), "client_secret_basic");
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_url_get(cfg), "https://as.example.com/introspect");

	/* ... unless the AS advertises certificate-bound access tokens: the certificate is then taken to
	 * be there for section 3 binding and the mTLS alias endpoint is used with client_secret_basic
	 * authentication too (OIDCCertBoundAccessTokens defaults to "auto") */
	oidc_json_object_set_new(j, "tls_client_certificate_bound_access_tokens", oidc_json_boolean(1));
	ck_assert_int_eq(oidc_metadata_oauth_provider_parse(r, cfg, j), TRUE);
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_auth_get(cfg), "client_secret_basic");
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_url_get(cfg), "https://mtls.as.example.com/introspect");

	oidc_json_decref(j);
}
END_TEST

void oidc_test_metadata_oauth(TCase *parse) {
	tcase_add_test(parse, test_metadata_oauth_provider_parse);
	tcase_add_test(parse, test_metadata_oauth_provider_parse_invalid_urls);
	tcase_add_test(parse, test_metadata_oauth_provider_parse_no_supported_auth_method);
	tcase_add_test(parse, test_metadata_oauth_provider_parse_mtls_invalid_alias_url);
	tcase_add_test(parse, test_metadata_oauth_provider_parse_mtls);
}
