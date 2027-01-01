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

/* handle/discovery.c: provider discovery and the response to it */

#include "test_handle.h"

#include "metadata/metadata.h"

/*
 * Tests for handle/discovery.c — cover the is_discovery_response classifier
 * and the request-side branches that don't require a configured metadata
 * directory or upstream OP.
 */

START_TEST(test_handle_is_discovery_response) {
	/* the default args have neither iss nor disc_user => FALSE */
	ck_assert_int_eq(oidc_discovery_is_response(r), FALSE);

	/* iss parameter present => TRUE */
	r->args = "iss=https%3A%2F%2Fidp.example.com";
	ck_assert_int_eq(oidc_discovery_is_response(r), TRUE);

	/* disc_user parameter present => TRUE */
	r->args = "disc_user=alice%40example.com";
	ck_assert_int_eq(oidc_discovery_is_response(r), TRUE);
}
END_TEST

START_TEST(test_handle_discovery_request_external_url) {
	/* configure an external discovery handler via the dir cmd */
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCDiscoverURL);
	ck_assert_ptr_null(oidc_cmd_dir_discover_url_set(cmd, dir_cfg, "https://disco.example.com/select"));

	int rc = oidc_discovery_request(r, cfg);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://disco.example.com/select?") != NULL,
		      "should redirect to the configured discovery handler");
	/* the target_link_uri/return-to and the callback (redirect_uri) must be present */
	ck_assert_msg(_oidc_strstr(loc, "target_link_uri=") != NULL, "redirect carries target_link_uri");
	ck_assert_msg(_oidc_strstr(loc, "oidc_callback=") != NULL, "redirect carries the callback URI");
}
END_TEST

START_TEST(test_handle_discovery_response_static_provider_redirects) {
	/* iss matches the static provider's issuer and target_link_uri is on our host;
	 * no OIDCMetadataDir is configured so this falls into oidc_discovery_response_static,
	 * which dispatches to oidc_request_authenticate_user -> 302 to the authorization_endpoint */
	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2Fwhatever";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/authorize") != NULL,
		      "redirect must hit the static authorization_endpoint");
}
END_TEST

START_TEST(test_handle_discovery_response_3rd_party_ignores_scopes_and_params) {
	/* Third-party SSO without CSRF proof must ignore Discovery-only request parameters. */
	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2Fwhatever"
		  "&scopes=adminscope"
		  "&auth_request_params=acr_values%3Dweak";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "adminscope") == NULL, "attacker-chosen scope must not reach the OP");
	ck_assert_msg(_oidc_strstr(loc, "acr_values") == NULL,
		      "attacker-chosen authorization request parameter must not reach the OP");
	/* nor may it make the browser POST to the target_link_uri after login */
	ck_assert_ptr_null(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY_CSRF));
}
END_TEST

START_TEST(test_handle_discovery_response_issuer_input_trimmed) {
	/* stray whitespace around the user-typed iss value is trimmed before the issuer
	 * match, so the padded value still selects the static provider (it would return
	 * HTTP_INTERNAL_SERVER_ERROR on an issuer mismatch without the trim) */
	r->args = "iss=%20%09https%3A%2F%2Fidp.example.com%20"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2Fwhatever";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/authorize") != NULL,
		      "redirect must hit the static authorization_endpoint");
}
END_TEST

START_TEST(test_handle_discovery_response_static_provider_iss_mismatch) {
	/* a different iss than the configured static provider's => INTERNAL_SERVER_ERROR */
	r->args = "iss=https%3A%2F%2Fother.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

START_TEST(test_handle_discovery_response_target_link_uri_open_redirect) {
	/* iss is valid but target_link_uri points to a different host => open-redirect rejected */
	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fevil.example.com%2Foops";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

/* a user identifier entered on the discovery page that cannot be resolved via
 * URL-based (webfinger) discovery produces a 404 error page; the https://
 * normalization prefix is applied first */
START_TEST(test_handle_discovery_response_user_discovery_fails) {
	e2e_discovery_set_empty_metadata_dir(r);

	/* 127.0.0.1:1 => https://127.0.0.1:1 => connection refused */
	r->args = "disc_user=127.0.0.1%3A1"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);
}
END_TEST

/* an account-shaped issuer value (containing "@") triggers account-based
 * (webfinger) discovery; an unresolvable domain produces a 404 error page */
START_TEST(test_handle_discovery_response_account_discovery_fails) {
	e2e_discovery_set_empty_metadata_dir(r);

	r->args = "iss=jane%40127.0.0.1%3A1"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);
}
END_TEST

/* Reject a disallowed discovery host before attempting its WebFinger request. */
START_TEST(test_handle_discovery_response_url_based_issuer_not_allowed) {
	e2e_discovery_set_empty_metadata_dir(r);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCDiscoverIssuersAllowed);
	ck_assert_ptr_null(oidc_cmd_discover_issuers_allowed_set(cmd, NULL, "^https://other\\.example\\.com$"));

	r->args = "disc_user=127.0.0.1%3A1"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_discovery_response_account_based_issuer_not_allowed) {
	e2e_discovery_set_empty_metadata_dir(r);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCDiscoverIssuersAllowed);
	ck_assert_ptr_null(oidc_cmd_discover_issuers_allowed_set(cmd, NULL, "^https://other\\.example\\.com$"));

	r->args = "iss=jane%40127.0.0.1%3A1"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_discovery_request_with_metadata_dir) {
	/* point OIDCMetadataDir at a fresh temp dir with one provider entry, then
	 * exercise the form-generation branch of oidc_discovery_request */
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));

	/* write minimum-viable provider + client metadata under the temp dir */
	const char *provider_json = "{\"issuer\":\"https://idp.example.com\","
				    "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
				    "\"token_endpoint\":\"https://idp.example.com/token\","
				    "\"jwks_uri\":\"https://idp.example.com/jwks\","
				    "\"response_types_supported\":[\"code\"],"
				    "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}";
	apr_file_t *f = NULL;
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.provider", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	apr_size_t len = (apr_size_t)_oidc_strlen(provider_json);
	apr_file_write(f, provider_json, &len);
	apr_file_close(f);

	const char *client_json = "{\"client_id\":\"rp-test\",\"client_secret\":\"sekret\"}";
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.client", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	len = (apr_size_t)_oidc_strlen(client_json);
	apr_file_write(f, client_json, &len);
	apr_file_close(f);

	int rc = oidc_discovery_request(r, cfg);
	ck_assert_int_eq(rc, OK);
}
END_TEST

START_TEST(test_handle_discovery_response_no_target_link_uri_no_sso_url) {
	/* iss is set so it looks like a discovery response, but there's no target_link_uri
	 * and no OIDCDefaultURL configured => INTERNAL_SERVER_ERROR */
	r->args = "iss=https%3A%2F%2Fidp.example.com";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/* helper: populate a temp OIDCMetadataDir with provider + client metadata */
static void e2e_write_metadata_dir(request_rec *r, const char *jwks_uri) {
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco2");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco2");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));

	const char *provider_json = apr_psprintf(r->pool,
						 "{\"issuer\":\"https://idp.example.com\","
						 "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
						 "\"token_endpoint\":\"https://idp.example.com/token\","
						 "\"jwks_uri\":\"%s\","
						 "\"response_types_supported\":[\"code\"],"
						 "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}",
						 jwks_uri);
	apr_file_t *f = NULL;
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.provider", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	apr_size_t len = (apr_size_t)_oidc_strlen(provider_json);
	apr_file_write(f, provider_json, &len);
	apr_file_close(f);

	const char *client_json = "{\"client_id\":\"rp-test\",\"client_secret\":\"sekret\"}";
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.client", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	len = (apr_size_t)_oidc_strlen(client_json);
	apr_file_write(f, client_json, &len);
	apr_file_close(f);
}

/* a discovery request without an OIDCMetadataDir (used to segfault in apr_dir_open)
 * or with one that cannot be listed has no providers to offer */
START_TEST(test_handle_discovery_request_no_providers) {
	cfg->metadata_dir = NULL;
	ck_assert_int_eq(oidc_discovery_request(r, cfg), HTTP_UNAUTHORIZED);

	cfg->metadata_dir = apr_pstrdup(r->pool, "/no-such-metadata-dir");
	ck_assert_int_eq(oidc_discovery_request(r, cfg), HTTP_UNAUTHORIZED);
}
END_TEST

/* per-path scope/auth-request-params show up in the discovery page form, the provider
 * links and the external discovery redirect; the CSRF cookie honors SameSite=None */
START_TEST(test_handle_discovery_request_path_params) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	e2e_write_metadata_dir(r, "https://idp.example.com/jwks");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPathScope);
	ck_assert_ptr_null(oidc_cmd_dir_path_scope_set(cmd, dir_cfg, "openid profile"));
	cmd = oidc_test_cmd_get(OIDCPathAuthRequestParams);
	ck_assert_ptr_null(oidc_cmd_dir_path_auth_request_params_set(cmd, dir_cfg, "prompt=consent"));
	cfg->cookie_same_site_discovery_csrf = OIDC_SAMESITE_COOKIE_NONE;

	/* the internal discovery page with the per-path values in links and form */
	ck_assert_int_eq(oidc_discovery_request(r, cfg), OK);

	/* the external discovery page with the per-path values as query parameters */
	cmd = oidc_test_cmd_get(OIDCDiscoverURL);
	ck_assert_ptr_null(oidc_cmd_dir_discover_url_set(cmd, dir_cfg, "https://disco.example.com/select"));
	int rc = oidc_discovery_request(r, cfg);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_ptr_nonnull(_oidc_strstr(loc, "scopes="));
	ck_assert_ptr_nonnull(_oidc_strstr(loc, "auth_request_params="));
}
END_TEST

/* target_link_uri validation: unparsable URLs, a cookie-domain mismatch and
 * cookie-path mismatches */
START_TEST(test_handle_discovery_response_target_link_uri_negatives) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	/* 1: a target_link_uri without a hostname */
	r->args = "iss=https%3A%2F%2Fidp.example.com&target_link_uri=not-a-url";
	ck_assert_int_eq(oidc_discovery_response(r, cfg), HTTP_UNAUTHORIZED);

	/* 2: a cookie domain that does not cover the target_link_uri host */
	cfg->cookie_domain = apr_pstrdup(r->pool, "other.example.net");
	r->args = "iss=https%3A%2F%2Fidp.example.com&"
		  "target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F";
	ck_assert_int_eq(oidc_discovery_response(r, cfg), HTTP_UNAUTHORIZED);
	cfg->cookie_domain = NULL;

	/* 3: a cookie path that is not a prefix of the target_link_uri path */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookiePath);
	ck_assert_ptr_null(oidc_cmd_dir_cookie_path_set(cmd, dir_cfg, "/app"));
	r->args = "iss=https%3A%2F%2Fidp.example.com&"
		  "target_link_uri=https%3A%2F%2Fwww.example.com%2Fother%2F";
	ck_assert_int_eq(oidc_discovery_response(r, cfg), HTTP_UNAUTHORIZED);

	/* 4: a prefix that does not end on a path-segment boundary */
	r->args = "iss=https%3A%2F%2Fidp.example.com&"
		  "target_link_uri=https%3A%2F%2Fwww.example.com%2Fappx";
	ck_assert_int_eq(oidc_discovery_response(r, cfg), HTTP_UNAUTHORIZED);
}
END_TEST

/* a user-initiated discovery response with a valid CSRF cookie/parameter pair, a
 * trailing-slash issuer and a metadata-dir provider proceeds to authentication;
 * an invalid pair is treated as third-party initiated SSO */
START_TEST(test_handle_discovery_response_csrf_and_authenticate) {
	e2e_write_metadata_dir(r, "https://idp.example.com/jwks");
	cfg->default_sso_url = apr_pstrdup(r->pool, "/landing");

	/* a matching CSRF cookie/query pair; the issuer carries a trailing slash and no
	 * target_link_uri is provided so the default SSO URL applies */
	apr_table_set(r->headers_in, "Cookie", "x_csrf=csrf-token-123");
	r->args = "iss=https%3A%2F%2Fidp.example.com%2F&x_csrf=csrf-token-123";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_ptr_nonnull(_oidc_strstr(loc, "https://idp.example.com/authorize"));
	/* ...and records that it passed, so a preserved POST may be restored after login */
	ck_assert_ptr_nonnull(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY_CSRF));

	/* a mismatching pair fails the CSRF check (third-party initiated SSO, no dynamic
	 * registration) but still resolves the (statically registered) provider */
	apr_table_set(r->headers_in, "Cookie", "x_csrf=csrf-token-123");
	apr_table_unset(r->headers_out, "Location");
	r->args = "iss=https%3A%2F%2Fidp.example.com&x_csrf=some-other-value";
	rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
}
END_TEST

/* the test-jwks-uri short-circuit fetches the provider JWKs and returns OK */
START_TEST(test_handle_discovery_response_test_jwks_uri) {
	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"keys\":[]}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	e2e_write_metadata_dir(r, oidc_test_http_server_url(srv, r->pool));
	cfg->default_sso_url = apr_pstrdup(r->pool, "/landing");

	r->args = "iss=https%3A%2F%2Fidp.example.com&test-jwks-uri=1";
	r->user = NULL;
	apr_table_set(r->headers_in, "OIDC_CLAIM_sub", "of-the-client");
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, OK);
	/* let through with a user, an empty one: httpd makes a 500 of a request that is let through without */
	ck_assert_msg(r->user != NULL, "the request is let through without a user");
	ck_assert_str_eq(r->user, "");
	ck_assert_ptr_null(apr_table_get(r->headers_in, "OIDC_CLAIM_sub"));

	/* a fetch for its own sake, which anyone can ask for: it does not use up the one fetch in an interval that
	 * is made for a signing key that is not in the cache */
	oidc_provider_t *provider = NULL;
	ck_assert_int_eq(oidc_metadata_get(r, cfg, "https://idp.example.com", &provider, FALSE), TRUE);
	ck_assert_int_eq(
	    oidc_metadata_jwks_forced_refresh_throttled(r, cfg, oidc_cfg_provider_jwks_uri_get(provider),
							oidc_cfg_provider_ssl_validate_server_get(provider)),
	    FALSE);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * Additional test for handle/discovery.c — the metadata-dir + test-config
 * branch of oidc_discovery_response_authenticate which is otherwise
 * unreached.
 */

START_TEST(test_handle_discovery_response_test_config_short_circuit) {
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));

	const char *provider_json = "{\"issuer\":\"https://idp.example.com\","
				    "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
				    "\"token_endpoint\":\"https://idp.example.com/token\","
				    "\"jwks_uri\":\"https://idp.example.com/jwks\","
				    "\"response_types_supported\":[\"code\"],"
				    "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}";
	apr_file_t *f = NULL;
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.provider", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	apr_size_t len = (apr_size_t)_oidc_strlen(provider_json);
	apr_file_write(f, provider_json, &len);
	apr_file_close(f);
	const char *client_json = "{\"client_id\":\"rp-test\",\"client_secret\":\"sekret\"}";
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.client", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	len = (apr_size_t)_oidc_strlen(client_json);
	apr_file_write(f, client_json, &len);
	apr_file_close(f);

	/* iss + target_link_uri on our host + test-config => the authenticate branch
	 * resolves the issuer from the metadata dir and short-circuits to OK */
	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F"
		  "&test-config=1";
	r->user = NULL;
	apr_table_set(r->headers_in, "OIDC_CLAIM_sub", "of-the-client");
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, OK);
	/* let through with a user, an empty one: httpd makes a 500 of a request that is let through without */
	ck_assert_msg(r->user != NULL, "the request is let through without a user");
	ck_assert_str_eq(r->user, "");
	ck_assert_ptr_null(apr_table_get(r->headers_in, "OIDC_CLAIM_sub"));
}
END_TEST

/*
 * OIDCDiscoverIssuersAllowed bounds which issuers a Discovery response may
 * resolve to; verify it rejects a non-matching issuer and still allows a
 * matching one, using the same metadata-dir/test-config setup as above.
 */
static void oidc_test_discovery_write_metadata_dir(request_rec *r, const char *tmpl) {
	const char *provider_json = "{\"issuer\":\"https://idp.example.com\","
				    "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
				    "\"token_endpoint\":\"https://idp.example.com/token\","
				    "\"jwks_uri\":\"https://idp.example.com/jwks\","
				    "\"response_types_supported\":[\"code\"],"
				    "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\"]}";
	apr_file_t *f = NULL;
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.provider", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	apr_size_t len = (apr_size_t)_oidc_strlen(provider_json);
	apr_file_write(f, provider_json, &len);
	apr_file_close(f);
	const char *client_json = "{\"client_id\":\"rp-test\",\"client_secret\":\"sekret\"}";
	ck_assert_int_eq(apr_file_open(&f, apr_psprintf(r->pool, "%s/idp.example.com.client", tmpl),
				       APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	len = (apr_size_t)_oidc_strlen(client_json);
	apr_file_write(f, client_json, &len);
	apr_file_close(f);
}

START_TEST(test_handle_discovery_response_issuer_not_allowed) {
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));
	oidc_test_discovery_write_metadata_dir(r, tmpl);

	cmd = oidc_test_cmd_get(OIDCDiscoverIssuersAllowed);
	ck_assert_ptr_null(oidc_cmd_discover_issuers_allowed_set(cmd, NULL, "^https://other\\.example\\.com$"));

	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F"
		  "&test-config=1";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, HTTP_UNAUTHORIZED);
}
END_TEST

START_TEST(test_handle_discovery_response_issuer_allowed) {
	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-disco");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-disco");
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetadataDir);
	ck_assert_ptr_null(oidc_cmd_metadata_dir_set(cmd, NULL, tmpl));
	oidc_test_discovery_write_metadata_dir(r, tmpl);

	cmd = oidc_test_cmd_get(OIDCDiscoverIssuersAllowed);
	ck_assert_ptr_null(oidc_cmd_discover_issuers_allowed_set(cmd, NULL, "^https://idp\\.example\\.com$"));

	r->args = "iss=https%3A%2F%2Fidp.example.com"
		  "&target_link_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F"
		  "&test-config=1";
	int rc = oidc_discovery_response(r, cfg);
	ck_assert_int_eq(rc, OK);
}
END_TEST

void oidc_test_handle_discovery(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "discovery", 0);
	tcase_add_test(tc, test_handle_is_discovery_response);
	tcase_add_test(tc, test_handle_discovery_request_external_url);
	tcase_add_test(tc, test_handle_discovery_response_no_target_link_uri_no_sso_url);
	tcase_add_test(tc, test_handle_discovery_response_static_provider_redirects);
	tcase_add_test(tc, test_handle_discovery_response_issuer_input_trimmed);
	tcase_add_test(tc, test_handle_discovery_response_3rd_party_ignores_scopes_and_params);
	tcase_add_test(tc, test_handle_discovery_response_static_provider_iss_mismatch);
	tcase_add_test(tc, test_handle_discovery_response_target_link_uri_open_redirect);
	tcase_add_test(tc, test_handle_discovery_response_user_discovery_fails);
	tcase_add_test(tc, test_handle_discovery_response_account_discovery_fails);
	tcase_add_test(tc, test_handle_discovery_response_url_based_issuer_not_allowed);
	tcase_add_test(tc, test_handle_discovery_response_account_based_issuer_not_allowed);
	tcase_add_test(tc, test_handle_discovery_request_with_metadata_dir);
	tcase_add_test(tc, test_handle_discovery_response_test_config_short_circuit);
	tcase_add_test(tc, test_handle_discovery_response_issuer_not_allowed);
	tcase_add_test(tc, test_handle_discovery_response_issuer_allowed);
	tcase_add_test(tc, test_handle_discovery_request_no_providers);
	tcase_add_test(tc, test_handle_discovery_request_path_params);
	tcase_add_test(tc, test_handle_discovery_response_target_link_uri_negatives);
	tcase_add_test(tc, test_handle_discovery_response_csrf_and_authenticate);
	tcase_add_test(tc, test_handle_discovery_response_test_jwks_uri);
}
