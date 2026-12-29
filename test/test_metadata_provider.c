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
 * Tests for oidc_metadata_provider_is_valid — pure JSON validation, no HTTP.
 */

START_TEST(test_metadata_is_valid_happy) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, VALID_METADATA_JSON, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_is_valid(r, cfg, j, "https://idp.example.com"), TRUE);
	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_is_valid_missing_issuer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	/* the "issuer" claim is required */
	oidc_json_t *j = json_pack("{s:s}", "authorization_endpoint", "https://idp.example.com/authorize");
	ck_assert_int_eq(oidc_metadata_provider_is_valid(r, cfg, j, "https://idp.example.com"), FALSE);
	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_is_valid_issuer_mismatch) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, VALID_METADATA_JSON, &j), TRUE);
	/* asking for a different issuer than the one in the document => FALSE */
	ck_assert_int_eq(oidc_metadata_provider_is_valid(r, cfg, j, "https://other.example.com"), FALSE);
	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_is_valid_missing_authz_endpoint) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	/* authorization_endpoint is required */
	oidc_json_t *j = json_pack("{s:s}", "issuer", "https://idp.example.com");
	ck_assert_int_eq(oidc_metadata_provider_is_valid(r, cfg, j, "https://idp.example.com"), FALSE);
	oidc_json_decref(j);
}
END_TEST

/*
 * A provider advertising only capabilities this module does not implement has to be refused at
 * validation time, not discovered halfway through an authentication request. One valid document
 * mutated one array at a time, so each refusal is checked in isolation.
 */
START_TEST(test_metadata_is_valid_rejects_unsupported_capabilities) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	static const struct {
		const char *key;
		const char *unsupported;
	} cases[] = {
	    {"response_types_supported", "unsupported_flow"},
	    {"response_modes_supported", "carrier_pigeon"},
	    {"token_endpoint_auth_methods_supported", "secret_handshake"},
	};

	for (unsigned int i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		oidc_json_t *j = NULL;
		ck_assert_int_eq(oidc_json_decode_object(r, VALID_METADATA_JSON, &j), TRUE);
		ck_assert_int_eq(json_object_set_new(j, cases[i].key, json_pack("[s]", cases[i].unsupported)), 0);
		ck_assert_msg(oidc_metadata_provider_is_valid(r, cfg, j, "https://idp.example.com") == FALSE,
			      "a provider advertising only \"%s\" for \"%s\" must be refused", cases[i].unsupported,
			      cases[i].key);
		oidc_json_decref(j);
	}
}
END_TEST

/*
 * Tests for oidc_metadata_provider_parse — parses a JSON metadata object
 * into an oidc_provider_t. Existing values are NOT overridden.
 */

START_TEST(test_metadata_parse_populates_empty_provider) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, VALID_METADATA_JSON, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);

	ck_assert_str_eq(oidc_cfg_provider_issuer_get(provider), "https://idp.example.com");
	ck_assert_str_eq(oidc_cfg_provider_authorization_endpoint_url_get(provider),
			 "https://idp.example.com/authorize");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider), "https://idp.example.com/userinfo");
	ck_assert_str_eq(oidc_cfg_provider_jwks_uri_uri_get(provider), "https://idp.example.com/jwks");

	oidc_json_decref(j);
}
END_TEST

START_TEST(test_metadata_parse_preserves_existing_values) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	/* preset values: the parser must NOT override these */
	oidc_cfg_provider_issuer_set(r->pool, provider, "https://configured.example.com");
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, "https://configured.example.com/token");

	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, VALID_METADATA_JSON, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);

	ck_assert_str_eq(oidc_cfg_provider_issuer_get(provider), "https://configured.example.com");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://configured.example.com/token");
	/* unset values are taken from the metadata */
	ck_assert_str_eq(oidc_cfg_provider_authorization_endpoint_url_get(provider),
			 "https://idp.example.com/authorize");

	oidc_json_decref(j);
}
END_TEST

/*
 * the parse also has to settle on a token endpoint authentication method, and a provider offering
 * only one this deployment cannot use has to fail the parse rather than fall through to a default
 * that the OP will then reject
 */
START_TEST(test_metadata_parse_no_usable_token_endpoint_auth) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	/* mutual-TLS client authentication only, with no client certificate configured */
	const char *metadata = "{\"issuer\":\"https://idp.example.com\","
			       "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
			       "\"token_endpoint\":\"https://idp.example.com/token\","
			       "\"token_endpoint_auth_methods_supported\":[\"tls_client_auth\"]}";
	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, metadata, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), FALSE);
	oidc_json_decref(j);
}
END_TEST

/*
 * RFC 8705: an mTLS method is only auto-selected from token_endpoint_auth_methods_supported
 * when a TLS client certificate is configured; in that case the mtls_endpoint_aliases
 * override the conventional endpoint URLs.
 */
START_TEST(test_metadata_parse_mtls_endpoint_aliases) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	const char *dir = oidc_test_srcdir();

	const char *metadata =
	    "{"
	    "\"issuer\":\"https://idp.example.com\","
	    "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
	    "\"token_endpoint\":\"https://idp.example.com/token\","
	    "\"userinfo_endpoint\":\"https://idp.example.com/userinfo\","
	    "\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"tls_client_auth\"],"
	    "\"mtls_endpoint_aliases\":{"
	    "\"token_endpoint\":\"https://mtls.idp.example.com/token\","
	    "\"userinfo_endpoint\":\"https://mtls.idp.example.com/userinfo\""
	    "}"
	    "}";

	oidc_json_t *j = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r, metadata, &j), TRUE);

	/* without a TLS client certificate configured: no mTLS auto-selection, aliases not applied */
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(provider), "client_secret_basic");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider), "https://idp.example.com/userinfo");

	/* with a (globally configured) TLS client certificate and no client secret: tls_client_auth is
	 * preferred over the client_secret_basic default and the mtls_endpoint_aliases are applied */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(
	    r->pool, oidc_cfg_provider_get(cfg), apr_psprintf(r->pool, "%s/certificate.pem", dir)));
	provider = oidc_cfg_provider_create(r->pool);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(provider), "tls_client_auth");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://mtls.idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider),
			 "https://mtls.idp.example.com/userinfo");

	/* with both a TLS client certificate *and* a client secret configured: the certificate is only
	 * for RFC 8705 section 3 token binding, so client_secret_basic remains preferred (backwards
	 * compatible) and the conventional endpoint URLs are kept */
	oidc_cfg_provider_client_secret_set(r->pool, oidc_cfg_provider_get(cfg), "secret");
	provider = oidc_cfg_provider_create(r->pool);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(provider), "client_secret_basic");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider), "https://idp.example.com/userinfo");

	oidc_json_decref(j);
}
END_TEST

/* Missing mTLS aliases may fall back; invalid aliases must not lose certificate binding. */
START_TEST(test_metadata_parse_mtls_endpoint_aliases_invalid) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	const char *dir = oidc_test_srcdir();
	oidc_json_t *j = NULL;

	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(
	    r->pool, oidc_cfg_provider_get(cfg), apr_psprintf(r->pool, "%s/certificate.pem", dir)));

	/* an alias entry that is not a valid URL fails the parse rather than silently downgrading */
	const char *bad = "{"
			  "\"issuer\":\"https://idp.example.com\","
			  "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
			  "\"token_endpoint\":\"https://idp.example.com/token\","
			  "\"token_endpoint_auth_methods_supported\":[\"tls_client_auth\"],"
			  "\"mtls_endpoint_aliases\":{\"token_endpoint\":\"not a url\"}"
			  "}";
	ck_assert_int_eq(oidc_json_decode_object(r, bad, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), FALSE);
	oidc_json_decref(j);

	/* an endpoint the aliases simply do not list still falls back to the conventional one */
	const char *partial = "{"
			      "\"issuer\":\"https://idp.example.com\","
			      "\"authorization_endpoint\":\"https://idp.example.com/authorize\","
			      "\"token_endpoint\":\"https://idp.example.com/token\","
			      "\"userinfo_endpoint\":\"https://idp.example.com/userinfo\","
			      "\"token_endpoint_auth_methods_supported\":[\"tls_client_auth\"],"
			      "\"mtls_endpoint_aliases\":{\"token_endpoint\":\"https://mtls.idp.example.com/token\"}"
			      "}";
	j = NULL;
	provider = oidc_cfg_provider_create(r->pool);
	ck_assert_int_eq(oidc_json_decode_object(r, partial, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://mtls.idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider), "https://idp.example.com/userinfo");
	oidc_json_decref(j);
}
END_TEST

/* Cover certificate-only RFC 8705 binding under each OIDCCertBoundAccessTokens mode. */

#define OIDC_TEST_METADATA_CERT_BOUND(advertised)                                                                      \
	"{"                                                                                                            \
	"\"issuer\":\"https://idp.example.com\","                                                                      \
	"\"authorization_endpoint\":\"https://idp.example.com/authorize\","                                            \
	"\"token_endpoint\":\"https://idp.example.com/token\","                                                        \
	"\"userinfo_endpoint\":\"https://idp.example.com/userinfo\","                                                  \
	"\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"tls_client_auth\"],"                     \
	"\"tls_client_certificate_bound_access_tokens\":" advertised ","                                               \
	"\"mtls_endpoint_aliases\":{"                                                                                  \
	"\"token_endpoint\":\"https://mtls.idp.example.com/token\","                                                   \
	"\"userinfo_endpoint\":\"https://mtls.idp.example.com/userinfo\""                                              \
	"}"                                                                                                            \
	"}"

/* a client secret plus a certificate: client_secret_basic authentication with the certificate for binding only */
static oidc_provider_t *oidc_test_metadata_cert_bound_parse(request_rec *r, oidc_cfg_t *cfg, const char *metadata) {
	const char *dir = oidc_test_srcdir();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	oidc_json_t *j = NULL;

	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(
	    r->pool, oidc_cfg_provider_get(cfg), apr_psprintf(r->pool, "%s/certificate.pem", dir)));
	oidc_cfg_provider_client_secret_set(r->pool, oidc_cfg_provider_get(cfg), "secret");

	ck_assert_int_eq(oidc_json_decode_object(r, metadata, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);
	oidc_json_decref(j);

	/* the certificate must not have changed the authentication method */
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(provider), "client_secret_basic");

	return provider;
}

START_TEST(test_metadata_parse_cert_bound_tokens_advertised) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* "auto" (the default) + the OP advertising support: the mtls_endpoint_aliases are applied */
	oidc_provider_t *provider = oidc_test_metadata_cert_bound_parse(r, cfg, OIDC_TEST_METADATA_CERT_BOUND("true"));

	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://mtls.idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider),
			 "https://mtls.idp.example.com/userinfo");
	/* the decision is recorded so that client registration asks for binding as well */
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(provider), OIDC_CERT_BOUND_TOKENS_ON);
}
END_TEST

START_TEST(test_metadata_parse_cert_bound_tokens_not_advertised) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* "auto" + an OP that does not advertise support: the conventional endpoints are kept */
	oidc_provider_t *provider = oidc_test_metadata_cert_bound_parse(r, cfg, OIDC_TEST_METADATA_CERT_BOUND("false"));

	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider), "https://idp.example.com/userinfo");
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(provider), OIDC_CERT_BOUND_TOKENS_OFF);
}
END_TEST

START_TEST(test_metadata_parse_cert_bound_tokens_off) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* "off": never inferred from the certificate, not even for an OP that advertises support */
	ck_assert_ptr_null(oidc_cfg_provider_cert_bound_tokens_set(r->pool, oidc_cfg_provider_get(cfg), "off"));
	oidc_provider_t *provider = oidc_test_metadata_cert_bound_parse(r, cfg, OIDC_TEST_METADATA_CERT_BOUND("true"));

	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider), "https://idp.example.com/userinfo");
}
END_TEST

START_TEST(test_metadata_parse_cert_bound_tokens_on) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* "on": the certificate itself is the signal, regardless of what the OP advertises */
	ck_assert_ptr_null(oidc_cfg_provider_cert_bound_tokens_set(r->pool, oidc_cfg_provider_get(cfg), "on"));
	oidc_provider_t *provider = oidc_test_metadata_cert_bound_parse(r, cfg, OIDC_TEST_METADATA_CERT_BOUND("false"));

	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://mtls.idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider),
			 "https://mtls.idp.example.com/userinfo");
}
END_TEST

START_TEST(test_metadata_parse_mtls_explicit_endpoint_wins) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	oidc_json_t *j = NULL;

	/* mutual-TLS client authentication, i.e. the aliases apply */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(
	    r->pool, oidc_cfg_provider_get(cfg), apr_psprintf(r->pool, "%s/certificate.pem", dir)));
	/* ... but this endpoint was configured explicitly, which takes precedence over the alias */
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, "https://configured.example.com/token");

	ck_assert_int_eq(oidc_json_decode_object(r, OIDC_TEST_METADATA_CERT_BOUND("true"), &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);
	oidc_json_decref(j);

	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(provider), "tls_client_auth");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://configured.example.com/token");
	/* the endpoints that were not configured explicitly do take the alias */
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider),
			 "https://mtls.idp.example.com/userinfo");
}
END_TEST

/* Apply all advertised mTLS aliases when private_key_jwt authentication uses separate token binding. */
START_TEST(test_metadata_parse_mtls_aliases_private_key_jwt) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	oidc_json_t *j = NULL;

	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(
	    r->pool, oidc_cfg_provider_get(cfg), apr_psprintf(r->pool, "%s/certificate.pem", dir)));

	ck_assert_int_eq(oidc_json_decode_object(r, OIDC_TEST_METADATA_PKEY_MTLS, &j), TRUE);
	ck_assert_int_eq(oidc_metadata_provider_parse(r, cfg, j, provider), TRUE);
	oidc_json_decref(j);

	/* the certificate must not turn this in to mutual-TLS client authentication */
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(provider), "private_key_jwt");
	ck_assert_int_eq(oidc_cfg_provider_cert_bound_tokens_get(provider), OIDC_CERT_BOUND_TOKENS_ON);

	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_url_get(provider), "https://mtls.idp.example.com/token");
	ck_assert_str_eq(oidc_cfg_provider_userinfo_endpoint_url_get(provider),
			 "https://mtls.idp.example.com/userinfo");
	ck_assert_str_eq(oidc_cfg_provider_pushed_authorization_request_endpoint_url_get(provider),
			 "https://mtls.idp.example.com/par");
	ck_assert_str_eq(oidc_cfg_provider_registration_endpoint_url_get(provider),
			 "https://mtls.idp.example.com/register");
	ck_assert_str_eq(oidc_cfg_provider_authorization_endpoint_url_get(provider),
			 "https://idp.example.com/authorize");
}
END_TEST

/* an OP that, like Keycloak, advertises every client authentication method, the client secret based ones first */
#define OIDC_TEST_METADATA_ALL_AUTH_METHODS                                                                            \
	"{"                                                                                                            \
	"\"issuer\":\"https://idp.example.com\","                                                                      \
	"\"authorization_endpoint\":\"https://idp.example.com/authorize\","                                            \
	"\"token_endpoint\":\"https://idp.example.com/token\","                                                        \
	"\"token_endpoint_auth_methods_supported\":[\"client_secret_basic\",\"client_secret_post\","                   \
	"\"client_secret_jwt\",\"tls_client_auth\",\"private_key_jwt\"]"                                               \
	"}"

/* parse the metadata for a fresh provider under a profile, with an optional client secret and certificate */
static apr_byte_t oidc_test_metadata_auth_parse(request_rec *r, oidc_cfg_t *cfg, const char *metadata,
						oidc_profile_t profile, const char *secret, apr_byte_t cert,
						const char **auth) {
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	oidc_json_t *j = NULL;
	apr_byte_t rv = FALSE;

	oidc_cfg_provider_profile_int_set(provider, profile);
	if (secret != NULL)
		oidc_cfg_provider_client_secret_set(r->pool, provider, secret);
	if (cert == TRUE)
		ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(
		    r->pool, provider, apr_psprintf(r->pool, "%s/certificate.pem", oidc_test_srcdir())));

	ck_assert_int_eq(oidc_json_decode_object(r, metadata, &j), TRUE);
	rv = oidc_metadata_provider_parse(r, cfg, j, provider);
	oidc_json_decref(j);
	*auth = oidc_cfg_provider_token_endpoint_auth_get(provider);
	return rv;
}

/*
 * OIDCProfile FAPI20 selects private_key_jwt or mutual-TLS from the advertised methods, where OIDC10 prefers
 * client_secret_basic (even without a client secret, which then sends no client authentication at all)
 */
START_TEST(test_metadata_parse_fapi20_token_endpoint_auth) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *auth = NULL;

	/* NB: the fixture's (empty) private_keys array makes private_key_jwt usable */
	ck_assert_ptr_nonnull(cfg->private_keys);

	/* OIDC10, a signing key but no client secret: client_secret_basic all the same */
	ck_assert_int_eq(oidc_test_metadata_auth_parse(r, cfg, OIDC_TEST_METADATA_ALL_AUTH_METHODS, OIDC_PROFILE_OIDC10,
						       NULL, FALSE, &auth),
			 TRUE);
	ck_assert_str_eq(auth, "client_secret_basic");

	/* FAPI20: private_key_jwt */
	ck_assert_int_eq(oidc_test_metadata_auth_parse(r, cfg, OIDC_TEST_METADATA_ALL_AUTH_METHODS, OIDC_PROFILE_FAPI20,
						       NULL, FALSE, &auth),
			 TRUE);
	ck_assert_str_eq(auth, "private_key_jwt");

	/* ... also when a client secret is configured */
	ck_assert_int_eq(oidc_test_metadata_auth_parse(r, cfg, OIDC_TEST_METADATA_ALL_AUTH_METHODS, OIDC_PROFILE_FAPI20,
						       "secret", FALSE, &auth),
			 TRUE);
	ck_assert_str_eq(auth, "private_key_jwt");

	/* ... and next to the secret a certificate, which then binds the tokens */
	ck_assert_int_eq(oidc_test_metadata_auth_parse(r, cfg, OIDC_TEST_METADATA_ALL_AUTH_METHODS, OIDC_PROFILE_FAPI20,
						       "secret", TRUE, &auth),
			 TRUE);
	ck_assert_str_eq(auth, "private_key_jwt");

	/* a certificate without a client secret keeps meaning mutual-TLS, as it does under OIDC10 */
	ck_assert_int_eq(oidc_test_metadata_auth_parse(r, cfg, OIDC_TEST_METADATA_ALL_AUTH_METHODS, OIDC_PROFILE_FAPI20,
						       NULL, TRUE, &auth),
			 TRUE);
	ck_assert_str_eq(auth, "tls_client_auth");

	/* without a signing key, a certificate next to a client secret means mutual-TLS as well */
	cfg->private_keys = NULL;
	ck_assert_int_eq(oidc_test_metadata_auth_parse(r, cfg, OIDC_TEST_METADATA_ALL_AUTH_METHODS, OIDC_PROFILE_FAPI20,
						       "secret", TRUE, &auth),
			 TRUE);
	ck_assert_str_eq(auth, "tls_client_auth");
	/* ... where OIDC10 keeps client_secret_basic */
	ck_assert_int_eq(oidc_test_metadata_auth_parse(r, cfg, OIDC_TEST_METADATA_ALL_AUTH_METHODS, OIDC_PROFILE_OIDC10,
						       "secret", TRUE, &auth),
			 TRUE);
	ck_assert_str_eq(auth, "client_secret_basic");

	/* a client secret alone leaves FAPI20 nothing to select: fail the parse rather than fall back */
	ck_assert_int_eq(oidc_test_metadata_auth_parse(r, cfg, OIDC_TEST_METADATA_ALL_AUTH_METHODS, OIDC_PROFILE_FAPI20,
						       "secret", FALSE, &auth),
			 FALSE);
	ck_assert_ptr_null(auth);

	/* as does an OP that advertises client secret based methods only, whatever the credentials */
	cfg->private_keys = apr_array_make(r->pool, 1, sizeof(oidc_jwk_t *));
	ck_assert_int_eq(
	    oidc_test_metadata_auth_parse(r, cfg, VALID_METADATA_JSON, OIDC_PROFILE_FAPI20, "secret", TRUE, &auth),
	    FALSE);
}
END_TEST

void oidc_test_metadata_provider(Suite *s) {
	TCase *validate = oidc_test_tcase(s, "validate", 0);
	tcase_add_test(validate, test_metadata_is_valid_happy);
	tcase_add_test(validate, test_metadata_is_valid_missing_issuer);
	tcase_add_test(validate, test_metadata_is_valid_issuer_mismatch);
	tcase_add_test(validate, test_metadata_is_valid_missing_authz_endpoint);
	tcase_add_test(validate, test_metadata_is_valid_rejects_unsupported_capabilities);

	TCase *parse = oidc_test_tcase(s, "parse", 0);
	tcase_add_test(parse, test_metadata_parse_populates_empty_provider);
	tcase_add_test(parse, test_metadata_parse_preserves_existing_values);
	tcase_add_test(parse, test_metadata_parse_no_usable_token_endpoint_auth);
	tcase_add_test(parse, test_metadata_parse_mtls_endpoint_aliases);
	tcase_add_test(parse, test_metadata_parse_mtls_endpoint_aliases_invalid);
	tcase_add_test(parse, test_metadata_parse_cert_bound_tokens_advertised);
	tcase_add_test(parse, test_metadata_parse_cert_bound_tokens_not_advertised);
	tcase_add_test(parse, test_metadata_parse_cert_bound_tokens_off);
	tcase_add_test(parse, test_metadata_parse_cert_bound_tokens_on);
	tcase_add_test(parse, test_metadata_parse_mtls_explicit_endpoint_wins);
	tcase_add_test(parse, test_metadata_parse_mtls_aliases_private_key_jwt);
	tcase_add_test(parse, test_metadata_parse_fapi20_token_endpoint_auth);
	oidc_test_metadata_oauth(parse);
}
