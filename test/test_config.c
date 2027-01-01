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

/*
 * Tests for the server-lifetime half of mod_auth_openidc.c: the post_config hook and the
 * configuration completeness checks it runs over the server_rec chain.
 *
 * Those functions are static, so they are driven the way httpd drives them: the module's
 * register_hooks is called, the ap_hook_* stubs in stub.c record the function pointers, and the
 * tests call the recorded post_config against server_recs carrying deliberately broken configs.
 * That also exercises oidc_register_hooks itself.
 *
 * NB: post_config deliberately does nothing in the pass at startup that only checks the configuration
 *     (AP_SQ_MS_CREATE_PRE_CONFIG), so the tests here call it as httpd starts, in that pass and then in
 *     the real one, and assert on the second; the ap_state_query stub reports the pass.
 */

#include "cfg/cfg_int.h"
#include "cfg/check.h"
#include "check_util.h"
#include "http/http.h"
#include "util.h"
#include "util/request_state.h"
#include <mod_auth.h>

#ifdef OIDC_TEST_FAULTS
#include "fault.h"
#endif

/* one passphrase for all of them: oidc_config_ensure_crypto_passphrase runs a ~210,000-iteration
 * PBKDF2 per distinct secret, and its kdf_cache only spans a single post_config pass */
#define OIDC_TEST_PASSPHRASE "12345678901234567890123456789012"

/*
 * a bare server_rec sharing the fixture's process_rec, carrying a fresh (empty) module config
 */
static server_rec *oidc_test_server_create(apr_pool_t *pool, const server_rec *base) {
	server_rec *s = apr_pcalloc(pool, sizeof(server_rec));
	s->log.level = base->log.level;
	s->process = base->process;
	s->server_hostname = "www.example.com";
	s->module_config = apr_pcalloc(pool, sizeof(void *) * 1);
	oidc_cfg_t *cfg = oidc_cfg_server_create(pool, s);
	ap_set_module_config(s->module_config, &auth_openidc_module, cfg);
	cfg->crypto_passphrase.secret1 = OIDC_TEST_PASSPHRASE;
	return s;
}

static oidc_cfg_t *oidc_test_server_cfg(const server_rec *s) {
	return (oidc_cfg_t *)ap_get_module_config(s->module_config, &auth_openidc_module);
}

/* a cmd_parms aimed at one of the server_recs above, for the directive handlers that take one */
static cmd_parms *oidc_test_server_cmd(apr_pool_t *pool, server_rec *s, const char *primitive) {
	cmd_parms *cmd = apr_pcalloc(pool, sizeof(cmd_parms));
	cmd->server = s;
	cmd->pool = pool;
	cmd->temp_pool = pool;
	cmd->directive = apr_pcalloc(pool, sizeof(ap_directive_t));
	cmd->directive->directive = primitive;
	return cmd;
}

/*
 * a server_rec that would pass the OpenID Connect RP checks: the minimum of a statically
 * configured provider plus a redirect URI
 */
static server_rec *oidc_test_server_create_openidc(apr_pool_t *pool, const server_rec *base) {
	server_rec *s = oidc_test_server_create(pool, base);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);
	oidc_cfg_provider_issuer_set(pool, oidc_cfg_provider_get(cfg), "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(pool, oidc_cfg_provider_get(cfg),
							 "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(pool, oidc_cfg_provider_get(cfg), "client_id");
	cfg->redirect_uri = "https://www.example.com/protected/";
	return s;
}

/*
 * run the recorded post_config hook the way httpd does when it starts, i.e. twice, and return what
 * the second (real) pass reports
 */
static int oidc_test_post_config(apr_pool_t *pool, server_rec *s) {
	oidc_test_hook_post_config_fn post_config = NULL;
	auth_openidc_module.register_hooks(pool);
	post_config = oidc_test_hook_post_config_get();
	ck_assert_ptr_nonnull(post_config);
	/* the first pass only checks the configuration */
	oidc_test_main_state_set(AP_SQ_MS_CREATE_PRE_CONFIG);
	ck_assert_int_eq(post_config(pool, pool, pool, s), OK);
	oidc_test_main_state_set(AP_SQ_MS_CREATE_CONFIG);
	return post_config(pool, pool, pool, s);
}

START_TEST(test_config_post_config_ok) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);

	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

START_TEST(test_config_post_config_skips_pre_config) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	oidc_test_hook_post_config_fn post_config = NULL;

	auth_openidc_module.register_hooks(pool);
	post_config = oidc_test_hook_post_config_get();
	ck_assert_ptr_nonnull(post_config);

	/* the config is incomplete, but the pass that only checks the configuration short-circuits before
	 * checking anything */
	oidc_cfg_provider_issuer_set(pool, oidc_cfg_provider_get(oidc_test_server_cfg(s)), "https://idp.example.com");
	oidc_test_main_state_set(AP_SQ_MS_CREATE_PRE_CONFIG);
	ck_assert_int_eq(post_config(pool, pool, pool, s), OK);
	/* ... and the real one does not */
	oidc_test_main_state_set(AP_SQ_MS_CREATE_CONFIG);
	ck_assert_int_eq(post_config(pool, pool, pool, s), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/*
 * a module that the server did not have when it started, loaded by a (graceful) restart: httpd runs
 * the hook once on a restart, so its first call has to do the work, or child_init finds no cache
 * backend and every child process crashes (#1404)
 */
START_TEST(test_config_post_config_loaded_by_restart) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	oidc_test_hook_post_config_fn post_config = NULL;
	oidc_test_hook_child_init_fn child_init = NULL;

	auth_openidc_module.register_hooks(pool);
	post_config = oidc_test_hook_post_config_get();
	ck_assert_ptr_nonnull(post_config);

	oidc_test_main_state_set(AP_SQ_MS_CREATE_CONFIG);
	ck_assert_int_eq(post_config(pool, pool, pool, s), OK);
	ck_assert_ptr_nonnull(oidc_test_server_cfg(s)->cache.impl);

	child_init = oidc_test_hook_child_init_get();
	ck_assert_ptr_nonnull(child_init);
	child_init(pool, s);
}
END_TEST

/*
 * a server with no OIDC and no OAuth settings at all is left alone: neither role's completeness
 * check applies, so an unconfigured vhost still starts
 */
START_TEST(test_config_post_config_unconfigured_server) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);

	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/* an unset crypto passphrase is auto-generated for a server that is the only one in play */
START_TEST(test_config_crypto_passphrase_autogenerated) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	cfg->crypto_passphrase.secret1 = NULL;
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
	ck_assert_ptr_nonnull(oidc_cfg_crypto_passphrase_secret1_get(cfg));
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/* a start-up that cannot have the random values that it needs does not start: the passphrase that it generates for
 * an unset OIDCCryptoPassphrase among them, which used to leave it unset without a word */
START_TEST(test_config_fault_start_without_randomness) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	apr_byte_t named = FALSE;
	unsigned int skip = 0;

	for (;; skip++) {
		/* a server of its own every round, so that each makes the same calls: a cache that was set up before
		 * would need no random value the second time */
		server_rec *s = oidc_test_server_create_openidc(pool, r->server);
		oidc_cfg_t *cfg = oidc_test_server_cfg(s);
		cfg->crypto_passphrase.secret1 = NULL;
		oidc_test_fault_arm("RAND_bytes", skip, 1);
		oidc_test_log_errors_start();
		int rc = oidc_test_post_config(pool, s);
		const char *errors = oidc_test_log_errors_stop();
		if (oidc_test_fault_fired("RAND_bytes") == 0) {
			/* every random value has failed once: with randomness the server starts */
			ck_assert_int_eq(rc, OK);
			ck_assert_ptr_nonnull(oidc_cfg_crypto_passphrase_secret1_get(cfg));
			break;
		}
		ck_assert_msg(rc != OK, "random value %u failed, the start-up returned OK", skip);
		if ((errors != NULL) && (_oidc_strstr(errors, OIDCCryptoPassphrase) != NULL))
			named = TRUE;
	}
	ck_assert_msg(named == TRUE, "no failure named " OIDCCryptoPassphrase);
	/* the last round did not get to its fault: not left armed for the teardown */
	oidc_test_fault_clear();
}
END_TEST
#endif

/* run the startup check of the configuration with OpenSSL in FIPS mode and return the errors that it logs, or
 * NULL when the mode cannot be switched on with this OpenSSL */
static const char *oidc_test_fips_check_vhosts(int *rc) {
	request_rec *r = oidc_test_request_get();
	const int prev = oidc_test_fips_set(1);
	if (prev < 0)
		return NULL;
	oidc_test_log_errors_start();
	*rc = oidc_cfg_check_vhosts(r->pool, r->server);
	const char *errors = oidc_test_log_errors_stop();
	oidc_test_fips_set(prev);
	return errors;
}

#define ck_assert_config_fips_refused(expected)                                                                        \
	do {                                                                                                           \
		int _rc = OK;                                                                                          \
		const char *_errors = oidc_test_fips_check_vhosts(&_rc);                                               \
		if (_errors != NULL) {                                                                                 \
			ck_assert_int_eq(_rc, HTTP_INTERNAL_SERVER_ERROR);                                             \
			ck_assert_msg(_oidc_strstr(_errors, (expected)) != NULL, "logged: %s", _errors);               \
		}                                                                                                      \
	} while (0)

/* in FIPS mode a passphrase that is too short to derive a key from is refused at startup, the previous one too */
START_TEST(test_config_check_fips_passphrase) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	int rc = OK;

	/* what the tests run with is fine: nothing is refused for being too short */
	const char *errors = oidc_test_fips_check_vhosts(&rc);
	if (errors != NULL)
		ck_assert_msg(_oidc_strstr(errors, "cannot be used") == NULL, "logged: %s", errors);

	cfg->crypto_passphrase.secret2 = "1234567";
	ck_assert_config_fips_refused(
	    "'" OIDCCryptoPassphrase "' cannot be used: a passphrase of 7 characters is shorter "
	    "than the 8 characters that deriving a key takes when OpenSSL operates in FIPS mode");

	cfg->crypto_passphrase.secret2 = NULL;
	cfg->crypto_passphrase.secret1 = "short";
	ck_assert_config_fips_refused("'" OIDCCryptoPassphrase "' cannot be used: a passphrase of 5 characters");
}
END_TEST

START_TEST(test_config_openidc_missing_redirect_uri) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);

	oidc_test_server_cfg(s)->redirect_uri = NULL;
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

START_TEST(test_config_openidc_missing_client_id) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);

	oidc_cfg_provider_client_id_set(pool, oidc_cfg_provider_get(oidc_test_server_cfg(s)), NULL);
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

START_TEST(test_config_openidc_missing_authorization_endpoint) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	/* a statically configured provider needs its authorization endpoint; build one without it
	 * rather than clearing it, since the setters reject a NULL value */
	oidc_cfg_provider_issuer_set(pool, oidc_cfg_provider_get(cfg), "https://idp.example.com");
	oidc_cfg_provider_client_id_set(pool, oidc_cfg_provider_get(cfg), "client_id");
	cfg->redirect_uri = "https://www.example.com/protected/";
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/* OIDCMetadataDir and OIDCProviderMetadataURL are mutually exclusive */
START_TEST(test_config_openidc_metadata_dir_and_url) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	cfg->metadata_dir = "/tmp";
	oidc_cfg_provider_metadata_url_set(pool, oidc_cfg_provider_get(cfg), "https://idp.example.com/.well-known");
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/* with only OIDCMetadataDir the per-provider settings are not required */
START_TEST(test_config_openidc_metadata_dir_only) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	cfg->metadata_dir = "/tmp";
	cfg->redirect_uri = "https://www.example.com/protected/";
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/* a non-https OIDCProviderMetadataURL and a non-https OIDCRedirectURI are warnings, not errors */
START_TEST(test_config_openidc_insecure_urls_warn_only) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	oidc_cfg_provider_metadata_url_set(pool, oidc_cfg_provider_get(cfg), "http://idp.example.com/.well-known");
	oidc_cfg_provider_client_id_set(pool, oidc_cfg_provider_get(cfg), "client_id");
	cfg->redirect_uri = "http://www.example.com/protected/";
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/* a relative OIDCRedirectURI combined with OIDCCookieDomain warns but starts */
START_TEST(test_config_openidc_relative_redirect_uri_with_cookie_domain) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	cfg->redirect_uri = "/protected/";
	cfg->cookie_domain = "example.com";
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/* an OIDCCookieDomain that does not match the redirect URI host would break cookies: an error */
START_TEST(test_config_openidc_cookie_domain_mismatch) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	cfg->cookie_domain = "elsewhere.example.org";
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);

	/* the matching one is accepted */
	cfg->cookie_domain = "example.com";
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/* DPoP needs a signing key; without one the server refuses to start */
START_TEST(test_config_openidc_dpop_without_signing_key) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	oidc_cfg_provider_dpop_mode_int_set(oidc_cfg_provider_get(cfg), OIDC_DPOP_MODE_REQUIRED);
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/*
 * OIDCProfile FAPI20 permits private_key_jwt and mutual-TLS client authentication only: no usable method is an
 * error, a configured one that FAPI 2.0 does not permit only a warning
 */
START_TEST(test_config_openidc_fapi20_endpoint_auth) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);
	oidc_provider_t *provider = oidc_cfg_provider_get(oidc_test_server_cfg(s));

	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);

	/* neither a signing key nor a TLS client certificate: no client secret fallback, refuse to start */
	oidc_cfg_provider_client_secret_set(pool, provider, "secret");
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);

	/* a TLS client certificate is enough: mutual-TLS client authentication, and the tokens bound to it */
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_tls_client_cert_set(
	    pool, provider, apr_psprintf(pool, "%s/certificate.pem", oidc_test_srcdir())));
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);

	/* an explicitly configured client secret based method is warned about but used */
	ck_assert_ptr_null(
	    oidc_cfg_provider_token_endpoint_auth_set(pool, oidc_test_server_cfg(s), provider, "client_secret_basic"));
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/*
 * a private_key_jwt signing algorithm that FAPI 2.0 does not permit, configured or implied by an Elliptic Curve key
 * on another curve than P-256, is warned about at startup but does not stop the server
 */
START_TEST(test_config_openidc_fapi20_endpoint_auth_alg) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);
	oidc_provider_t *provider = oidc_cfg_provider_get(cfg);

	oidc_cfg_provider_profile_int_set(provider, OIDC_PROFILE_FAPI20);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(oidc_test_server_cmd(pool, s, OIDCPrivateKeyFiles), NULL,
						     apr_psprintf(pool, "%s/ecpriv.key", oidc_test_srcdir())));
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);

	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(pool, cfg, provider, "private_key_jwt:RS256"));
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/*
 * the OAuth 2.0 Resource Server checks; the role is only checked at all once one of its
 * directives is set
 */
START_TEST(test_config_oauth_no_verification_method) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	/* a client_id alone puts the RS role in scope but leaves it without any way to verify */
	ck_assert_ptr_null(
	    oidc_cmd_oauth_client_id_set(oidc_test_server_cmd(pool, s, OIDCOAuthClientID), NULL, "rs_client_id"));
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);
	(void)cfg;
}
END_TEST

START_TEST(test_config_oauth_metadata_url_insecure_warns) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	ck_assert_ptr_null(
	    oidc_cmd_oauth_metadata_url_set(oidc_test_server_cmd(pool, s, OIDCOAuthServerMetadataURL), NULL,
					    "http://as.example.com/.well-known/oauth-authorization-server"));
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/* local JWT validation without OIDCOAuthVerifyAudience warns but starts */
START_TEST(test_config_oauth_local_validation_without_audience) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	ck_assert_ptr_null(oidc_cfg_oauth_verify_jwks_uri_set(pool, cfg, "https://as.example.com/jwks"));
	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);
}
END_TEST

/* introspection and local validation are mutually exclusive */
START_TEST(test_config_oauth_introspection_and_local_validation) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);
	oidc_cfg_t *cfg = oidc_test_server_cfg(s);

	ck_assert_ptr_null(
	    oidc_cfg_oauth_introspection_endpoint_url_set(pool, cfg, "https://as.example.com/introspect"));
	ck_assert_ptr_null(oidc_cfg_oauth_verify_jwks_uri_set(pool, cfg, "https://as.example.com/jwks"));
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);

	/* introspection on its own is fine; a fresh server, since the setters reject a NULL value */
	server_rec *s2 = oidc_test_server_create(pool, r->server);
	ck_assert_ptr_null(oidc_cfg_oauth_introspection_endpoint_url_set(pool, oidc_test_server_cfg(s2),
									 "https://as.example.com/introspect"));
	ck_assert_int_eq(oidc_test_post_config(pool, s2), OK);
}
END_TEST

/*
 * the merged-vhost path: with at least one merged config in the chain every merged server is
 * checked in full, while the (never-merged) base server only has its passphrase settled
 */
START_TEST(test_config_merged_vhosts) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *base = oidc_test_server_create(pool, r->server);
	server_rec *vhost = oidc_test_server_create_openidc(pool, r->server);

	/* the base server is deliberately left without a passphrase of its own: a vhost sets one */
	oidc_test_server_cfg(base)->crypto_passphrase.secret1 = NULL;
	oidc_test_server_cfg(vhost)->merged = TRUE;
	base->next = vhost;

	ck_assert_int_eq(oidc_test_post_config(pool, base), OK);
	/* the base keeps starting up without one rather than silently gaining a generated one */
	ck_assert_ptr_null(oidc_cfg_crypto_passphrase_secret1_get(oidc_test_server_cfg(base)));
	ck_assert_ptr_nonnull(oidc_cfg_crypto_passphrase_secret1_get(oidc_test_server_cfg(vhost)));
}
END_TEST

/*
 * a vhost that sets OIDCRedirectURI itself but configures no provider anywhere means to be an RP
 * and is not one: refused at startup rather than failing every authentication at request time
 */
START_TEST(test_config_openidc_own_redirect_uri_without_provider) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create(pool, r->server);

	ck_assert_ptr_null(oidc_cmd_redirect_uri_set(oidc_test_server_cmd(pool, s, OIDCRedirectURI), NULL,
						     "https://www.example.com/protected/"));
	ck_assert_int_eq(oidc_test_post_config(pool, s), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/* An inherited redirect URI must not make an unrelated vhost require a complete RP configuration. */
START_TEST(test_config_openidc_inherited_redirect_uri_without_provider) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *base = oidc_test_server_create(pool, r->server);
	server_rec *vhost = oidc_test_server_create(pool, r->server);
	oidc_cfg_t *merged = NULL;

	/* the redirect URI is set on the base server only ... */
	ck_assert_ptr_null(oidc_cmd_redirect_uri_set(oidc_test_server_cmd(pool, base, OIDCRedirectURI), NULL,
						     "https://www.example.com/protected/"));

	/* ... and reaches the vhost the way httpd gets it there */
	merged = oidc_cfg_server_merge(pool, oidc_test_server_cfg(base), oidc_test_server_cfg(vhost));
	ap_set_module_config(vhost->module_config, &auth_openidc_module, merged);
	ck_assert_str_eq(oidc_cfg_redirect_uri_get(merged), "https://www.example.com/protected/");
	ck_assert_int_eq(oidc_cfg_redirect_uri_inherited_get(merged), 1);
	base->next = vhost;

	ck_assert_int_eq(oidc_test_post_config(pool, base), OK);
}
END_TEST

/*
 * a directive that takes more than one argument, or a value with options, replaces the one that a virtual host
 * inherits as a whole: what the virtual host leaves out of it is at its default, not at what the server set
 */
START_TEST(test_config_merged_vhost_directive_as_a_whole) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *base = oidc_test_server_create(pool, r->server);
	server_rec *vhost = oidc_test_server_create(pool, r->server);
	const oidc_cfg_t *m = NULL;

	ck_assert_ptr_null(oidc_cmd_session_type_set(oidc_test_server_cmd(pool, base, OIDCSessionType), NULL,
						     "server-cache:persistent"));
	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(oidc_test_server_cmd(pool, base, OIDCCookieSameSite),
								 NULL, "Lax", "None", "None"));
	ck_assert_ptr_null(oidc_cmd_max_number_of_state_cookies_set(
	    oidc_test_server_cmd(pool, base, OIDCStateMaxNumberOfCookies), NULL, "5", "true"));
	ck_assert_ptr_null(
	    oidc_cmd_provider_dpop_mode_set(oidc_test_server_cmd(pool, base, OIDCDPoPMode), NULL, "optional", "on"));
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_refresh_interval_set(
	    oidc_test_server_cmd(pool, base, OIDCUserInfoRefreshInterval), NULL, "60", "logout_on_error"));

	/* a virtual host that sets none of them inherits each of them with everything in it */
	m = oidc_cfg_server_merge(pool, oidc_test_server_cfg(base), oidc_test_server_cfg(vhost));
	ck_assert_int_eq(oidc_cfg_session_type_get(m), OIDC_SESSION_TYPE_SERVER_CACHE);
	ck_assert_int_eq(oidc_cfg_persistent_session_cookie_get(m), 1);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(m), OIDC_SAMESITE_COOKIE_LAX);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(m), OIDC_SAMESITE_COOKIE_NONE);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(m), OIDC_SAMESITE_COOKIE_NONE);
	ck_assert_int_eq(oidc_cfg_max_number_of_state_cookies_get(m), 5);
	ck_assert_int_eq(oidc_cfg_delete_oldest_state_cookies_get(m), 1);
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(oidc_cfg_provider_get((oidc_cfg_t *)m)),
			 OIDC_DPOP_MODE_OPTIONAL);
	ck_assert_int_eq(oidc_cfg_dpop_api_enabled_get(m), 1);
	ck_assert_int_eq(oidc_cfg_provider_userinfo_refresh_interval_get(oidc_cfg_provider_get((oidc_cfg_t *)m)), 60);
	ck_assert_int_eq(oidc_cfg_action_on_userinfo_error_get(m), OIDC_ON_ERROR_LOGOUT);

	/* a virtual host that sets each of them with its first argument, or without an option */
	ck_assert_ptr_null(
	    oidc_cmd_session_type_set(oidc_test_server_cmd(pool, vhost, OIDCSessionType), NULL, "client-cookie"));
	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(oidc_test_server_cmd(pool, vhost, OIDCCookieSameSite),
								 NULL, "Strict", NULL, NULL));
	ck_assert_ptr_null(oidc_cmd_max_number_of_state_cookies_set(
	    oidc_test_server_cmd(pool, vhost, OIDCStateMaxNumberOfCookies), NULL, "3", NULL));
	ck_assert_ptr_null(
	    oidc_cmd_provider_dpop_mode_set(oidc_test_server_cmd(pool, vhost, OIDCDPoPMode), NULL, "required", NULL));
	ck_assert_ptr_null(oidc_cmd_provider_userinfo_refresh_interval_set(
	    oidc_test_server_cmd(pool, vhost, OIDCUserInfoRefreshInterval), NULL, "30", NULL));
	m = oidc_cfg_server_merge(pool, oidc_test_server_cfg(base), oidc_test_server_cfg(vhost));

	/* a session cookie that is not persistent */
	ck_assert_int_eq(oidc_cfg_session_type_get(m), OIDC_SESSION_TYPE_CLIENT_COOKIE);
	ck_assert_int_eq(oidc_cfg_persistent_session_cookie_get(m), 0);
	/* the state cookie and the discovery CSRF cookie as a virtual host with this directive has them by itself,
	 * which is not the None of the server */
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(m), OIDC_SAMESITE_COOKIE_STRICT);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(m),
			 oidc_cfg_cookie_same_site_state_get(oidc_test_server_cfg(vhost)));
	ck_assert_int_ne(oidc_cfg_cookie_same_site_state_get(m), OIDC_SAMESITE_COOKIE_NONE);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(m),
			 oidc_cfg_cookie_same_site_discovery_csrf_get(oidc_test_server_cfg(vhost)));
	ck_assert_int_ne(oidc_cfg_cookie_same_site_discovery_csrf_get(m), OIDC_SAMESITE_COOKIE_NONE);
	/* the oldest state cookies are not deleted */
	ck_assert_int_eq(oidc_cfg_max_number_of_state_cookies_get(m), 3);
	ck_assert_int_eq(oidc_cfg_delete_oldest_state_cookies_get(m), 0);
	/* no API for DPoP proofs */
	ck_assert_int_eq(oidc_cfg_provider_dpop_mode_get(oidc_cfg_provider_get((oidc_cfg_t *)m)),
			 OIDC_DPOP_MODE_REQUIRED);
	ck_assert_int_eq(oidc_cfg_dpop_api_enabled_get(m), 0);
	/* the default action when the claims cannot be refreshed */
	ck_assert_int_eq(oidc_cfg_provider_userinfo_refresh_interval_get(oidc_cfg_provider_get((oidc_cfg_t *)m)), 30);
	ck_assert_int_eq(oidc_cfg_action_on_userinfo_error_get(m), OIDC_ON_ERROR_502);
}
END_TEST

/* a vhost that overrides the inherited OIDCRedirectURI is back to meaning it */
START_TEST(test_config_openidc_overridden_redirect_uri_without_provider) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *base = oidc_test_server_create(pool, r->server);
	server_rec *vhost = oidc_test_server_create(pool, r->server);
	oidc_cfg_t *merged = NULL;

	ck_assert_ptr_null(oidc_cmd_redirect_uri_set(oidc_test_server_cmd(pool, base, OIDCRedirectURI), NULL,
						     "https://www.example.com/protected/"));
	ck_assert_ptr_null(oidc_cmd_redirect_uri_set(oidc_test_server_cmd(pool, vhost, OIDCRedirectURI), NULL,
						     "https://vhost.example.com/protected/"));

	merged = oidc_cfg_server_merge(pool, oidc_test_server_cfg(base), oidc_test_server_cfg(vhost));
	ap_set_module_config(vhost->module_config, &auth_openidc_module, merged);
	ck_assert_int_eq(oidc_cfg_redirect_uri_inherited_get(merged), 0);
	base->next = vhost;

	ck_assert_int_eq(oidc_test_post_config(pool, base), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/* a broken merged vhost fails the whole startup, not just its own config */
START_TEST(test_config_merged_vhosts_one_broken) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *base = oidc_test_server_create(pool, r->server);
	server_rec *vhost = oidc_test_server_create_openidc(pool, r->server);

	oidc_test_server_cfg(vhost)->merged = TRUE;
	oidc_test_server_cfg(vhost)->redirect_uri = NULL;
	base->next = vhost;

	ck_assert_int_eq(oidc_test_post_config(pool, base), HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

/* the child_init hook is registered and runs against a configured server */
START_TEST(test_config_child_init) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	server_rec *s = oidc_test_server_create_openidc(pool, r->server);
	oidc_test_hook_child_init_fn child_init = NULL;

	ck_assert_int_eq(oidc_test_post_config(pool, s), OK);

	child_init = oidc_test_hook_child_init_get();
	ck_assert_ptr_nonnull(child_init);
	child_init(pool, s);
}
END_TEST

/*
 * the input filter that replays the POST parameters preserved across an authentication round trip:
 * oidc_filter_in_insert_filter decides whether to insert it, oidc_filter_in_filter appends the
 * captured parameters to the request body when it sees the end of the stream
 */

/* the filter is only inserted for a request that actually has preserved POST parameters */
START_TEST(test_config_insert_filter) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	oidc_test_hook_insert_filter_fn insert_filter = NULL;
	apr_table_t *params = NULL;

	auth_openidc_module.register_hooks(pool);
	insert_filter = oidc_test_hook_insert_filter_get();
	ck_assert_ptr_nonnull(insert_filter);

	/* nothing preserved: no filter */
	oidc_test_added_input_filter_reset();
	insert_filter(r);
	ck_assert_ptr_null(oidc_test_added_input_filter_get());

	/* with preserved parameters the filter goes in */
	params = apr_table_make(r->pool, 1);
	apr_table_set(params, "foo", "bar");
	apr_pool_userdata_set(params, OIDC_USERDATA_POST_PARAMS_KEY, NULL, r->pool);
	insert_filter(r);
	ck_assert_ptr_nonnull(oidc_test_added_input_filter_get());

	/* ... but never for a sub-request */
	oidc_test_added_input_filter_reset();
	r->main = r;
	insert_filter(r);
	ck_assert_ptr_null(oidc_test_added_input_filter_get());
	r->main = NULL;

	/* ... nor when the module is not enabled for the request at all */
	oidc_test_set_auth_type("none");
	insert_filter(r);
	ck_assert_ptr_null(oidc_test_added_input_filter_get());
	oidc_test_set_auth_type(NULL);
}
END_TEST

/* the filter appends the preserved parameters to the body and fixes up Content-Length */
START_TEST(test_config_input_filter_appends_post_params) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	oidc_test_input_filter_fn filter = NULL;
	apr_table_t *params = apr_table_make(r->pool, 1);
	ap_filter_t f;
	apr_bucket_brigade *bb = NULL;
	char *body = NULL;
	apr_size_t len = 0;

	auth_openidc_module.register_hooks(pool);
	filter = oidc_test_input_filter_get();
	ck_assert_ptr_nonnull(filter);

	apr_table_set(params, "foo", "bar");
	apr_pool_userdata_set(params, OIDC_USERDATA_POST_PARAMS_KEY, NULL, r->pool);
	oidc_http_hdr_in_set(r, OIDC_HTTP_HDR_CONTENT_LENGTH, "3");

	_oidc_memset(&f, 0, sizeof(f));
	f.r = r;
	bb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
	oidc_test_brigade_prime("a=b", APR_SUCCESS);

	ck_assert_int_eq(filter(&f, bb, AP_MODE_READBYTES, APR_BLOCK_READ, 8192), APR_SUCCESS);

	ck_assert_int_eq(apr_brigade_pflatten(bb, &body, &len, r->pool), APR_SUCCESS);
	ck_assert_str_eq(apr_pstrmemdup(r->pool, body, len), "a=b&foo=bar");
	/* the recomputed Content-Length covers the original body plus what was appended */
	ck_assert_str_eq(oidc_http_hdr_in_content_length_get(r), "11");

	/* the preserved parameters are consumed, so a second pass appends nothing */
	ck_assert_ptr_null(oidc_test_added_input_filter_get());
}
END_TEST

/* an error from the next filter in the chain is passed straight back */
START_TEST(test_config_input_filter_propagates_error) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	oidc_test_input_filter_fn filter = NULL;
	ap_filter_t f;
	apr_bucket_brigade *bb = NULL;

	auth_openidc_module.register_hooks(pool);
	filter = oidc_test_input_filter_get();
	ck_assert_ptr_nonnull(filter);

	_oidc_memset(&f, 0, sizeof(f));
	f.r = r;
	bb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
	oidc_test_brigade_prime(NULL, APR_EGENERAL);

	ck_assert_int_eq(filter(&f, bb, AP_MODE_READBYTES, APR_BLOCK_READ, 8192), APR_EGENERAL);
}
END_TEST

/* AP_MODE_EATCRLF returns immediately, without touching the brigade */
START_TEST(test_config_input_filter_eatcrlf) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	oidc_test_input_filter_fn filter = NULL;
	ap_filter_t f;
	apr_bucket_brigade *bb = NULL;

	auth_openidc_module.register_hooks(pool);
	filter = oidc_test_input_filter_get();
	ck_assert_ptr_nonnull(filter);

	_oidc_memset(&f, 0, sizeof(f));
	f.r = r;
	bb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
	oidc_test_brigade_prime(NULL, APR_SUCCESS);

	ck_assert_int_eq(filter(&f, bb, AP_MODE_EATCRLF, APR_BLOCK_READ, 8192), APR_SUCCESS);
	ck_assert(APR_BRIGADE_EMPTY(bb));
}
END_TEST

/*
 * the "Require claim ..." line is parsed once at config time into an ap_expr; a syntactically
 * invalid expression is reported back to httpd as a configuration error
 */
START_TEST(test_config_parse_require_line) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	const authz_provider *provider = NULL;
	const void *parsed = NULL;
	cmd_parms *cmd = NULL;

	auth_openidc_module.register_hooks(pool);
	provider = (const authz_provider *)oidc_test_authz_provider_get();
	ck_assert_ptr_nonnull(provider);
	ck_assert_ptr_nonnull(provider->parse_require_line);

	cmd = oidc_test_server_cmd(pool, r->server, "Require");
	ck_assert_ptr_null(provider->parse_require_line(cmd, "sub:someone", &parsed));
	ck_assert_ptr_nonnull(parsed);

	/* the stubbed ap_expr parser rejects "#" */
	parsed = NULL;
	ck_assert_ptr_nonnull(provider->parse_require_line(cmd, "#", &parsed));
}
END_TEST

/* run the startup check with one OIDCRedirectURLsAllowed expression and return what it logs at warning level */
static const char *oidc_test_redirect_urls_allowed_warnings(const char *regexp) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRedirectURLsAllowed);
	cfg->redirect_urls_allowed = NULL;
	ck_assert_ptr_null(oidc_cmd_redirect_urls_allowed_set(cmd, NULL, regexp));
	oidc_test_log_start(APLOG_WARNING);
	const int rc = oidc_cfg_check_vhosts(r->pool, r->server);
	const char *logged = oidc_test_log_errors_stop();
	/* never more than a warning */
	ck_assert_msg(rc == OK, "\"%s\" was refused", regexp);
	return logged ? logged : "";
}

/* an OIDCRedirectURLsAllowed expression that may allow any host is warned about at startup */
START_TEST(test_config_redirect_urls_allowed_loose) {
	static const struct {
		const char *regexp;
		const char *expected;
	} loose[] = {
	    {".*", "any host"},
	    {"^https://", "any host"},
	    {"^/", "any host"},
	    {"^https?://.*", "any host"},
	    {"^http://.*", "wildcard"},
	    {"^http://", "does not mark the end"},
	    {"app\\.example\\.com", "does not start with"},
	    {"https://app\\.example\\.com/", "does not start with"},
	    {"(?i)https://app\\.example\\.com/", "does not start with"},
	    {"^https://app\\.example\\.com", "does not mark the end"},
	    {"^https:\\/\\/app\\.example\\.com", "does not mark the end"},
	    {"^https://app\\.example\\.com/?", "does not mark the end"},
	    {"^https://app\\.example\\.com/*", "does not mark the end"},
	    {"^https://app\\.example\\.com/{0,1}", "does not mark the end"},
	    {"^https://app\\.example\\.com\\", "does not mark the end"},
	    {"^https://www\\.example\\.com(/.*)?", "does not mark the end"},
	    {"^https://www\\.example\\.com(?:/.*)*", "does not mark the end"},
	    {"^https://www\\.example\\.com((/|$).*){0,1}", "does not mark the end"},
	    {"^https://www\\.example\\.com((/[)]*)?x)", "does not mark the end"},
	    {"^https://www\\.example\\.com([/?#].*)?", "does not mark the end"},
	    {"^https://www\\.example\\.com[/?#]?", "does not mark the end"},
	    {"^https://www\\.example\\.com[/.]", "does not mark the end"},
	    {"^https://[^/?#]+/logout", "any host"},
	    {"^https://[a-z.]{1,99}/logout", "any host"},
	    {"^https://(\\w+\\.)+\\w+/logout", "any host"},
	    {"^https://.*\\.example\\.com/", "wildcard"},
	    {"^https://.+\\.example\\.com/", "wildcard"},
	    {"^https://.{1,9}\\.example\\.com/", "wildcard"},
	    {"^https://\\S+\\.example\\.com/", "wildcard"},
	    {"^https://[^.]+\\.example\\.com/", "wildcard"},
	    {"^https://[^/]+\\.example\\.com/", "wildcard"},
	};
	for (size_t i = 0; i < sizeof(loose) / sizeof(loose[0]); i++) {
		const char *logged = oidc_test_redirect_urls_allowed_warnings(loose[i].regexp);
		ck_assert_msg(_oidc_strstr(logged, OIDCRedirectURLsAllowed) != NULL, "no warning for \"%s\"",
			      loose[i].regexp);
		ck_assert_msg(_oidc_strstr(logged, loose[i].expected) != NULL, "\"%s\" logged: %s", loose[i].regexp,
			      logged);
	}
}
END_TEST

/* there is no warning about the expressions that mark where the hostname ends, those of auth_openidc.conf included */
START_TEST(test_config_redirect_urls_allowed_strict) {
	static const char *const strict[] = {
	    "^https://www\\.example\\.com/",
	    "^https://(\\w+)\\.example\\.org/",
	    "^https://example\\.net/app/",
	    "^https://www\\.example\\.com/logout$",
	    "^https://www\\.example\\.com[/?#]",
	    "^https://www\\.example\\.com[\\/]logout",
	    "^https://www\\.example\\.com(/.*)?$",
	    "^https://www\\.example\\.com((/.*)?$)",
	    "^https://www\\.example\\.com(:[0-9]{1,5})?(/|$)",
	    "^https://([^/?#]*\\.)?example\\.com(/|$)",
	    "^https://[^]/?#]*\\.example\\.com/",
	    "^https://[a-z0-9.-]+\\.example\\.com$",
	    "^https://app\\.example\\.com\\z",
	    "^https:\\/\\/app\\.example\\.com(:\\d+)?\\/.*",
	    "\\Ahttps://app\\.example\\.com/",
	    "(?i)^https://app\\.example\\.com/",
	    "(?:^https://a\\.example\\.com/|^https://b\\.example\\.com/)",
	    "^/([^/]|$)",
	    "^/app/",
	    NULL,
	};
	for (int i = 0; strict[i] != NULL; i++) {
		const char *logged = oidc_test_redirect_urls_allowed_warnings(strict[i]);
		ck_assert_msg(_oidc_strstr(logged, OIDCRedirectURLsAllowed) == NULL, "\"%s\" logged: %s", strict[i],
			      logged);
	}
}
END_TEST

int main(void) {
	TCase *c = tcase_create("config");
	tcase_add_checked_fixture(c, oidc_test_setup, oidc_test_teardown);
	tcase_set_timeout(c, 60);

	tcase_add_test(c, test_config_post_config_ok);
	tcase_add_test(c, test_config_post_config_skips_pre_config);
	tcase_add_test(c, test_config_post_config_loaded_by_restart);
	tcase_add_test(c, test_config_post_config_unconfigured_server);
	tcase_add_test(c, test_config_crypto_passphrase_autogenerated);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(c, test_config_fault_start_without_randomness);
#endif
	tcase_add_test(c, test_config_check_fips_passphrase);
	tcase_add_test(c, test_config_openidc_missing_redirect_uri);
	tcase_add_test(c, test_config_openidc_missing_client_id);
	tcase_add_test(c, test_config_openidc_missing_authorization_endpoint);
	tcase_add_test(c, test_config_openidc_metadata_dir_and_url);
	tcase_add_test(c, test_config_openidc_metadata_dir_only);
	tcase_add_test(c, test_config_openidc_insecure_urls_warn_only);
	tcase_add_test(c, test_config_openidc_relative_redirect_uri_with_cookie_domain);
	tcase_add_test(c, test_config_openidc_cookie_domain_mismatch);
	tcase_add_test(c, test_config_openidc_dpop_without_signing_key);
	tcase_add_test(c, test_config_openidc_fapi20_endpoint_auth);
	tcase_add_test(c, test_config_openidc_fapi20_endpoint_auth_alg);
	tcase_add_test(c, test_config_oauth_no_verification_method);
	tcase_add_test(c, test_config_oauth_metadata_url_insecure_warns);
	tcase_add_test(c, test_config_oauth_local_validation_without_audience);
	tcase_add_test(c, test_config_oauth_introspection_and_local_validation);
	tcase_add_test(c, test_config_openidc_own_redirect_uri_without_provider);
	tcase_add_test(c, test_config_openidc_inherited_redirect_uri_without_provider);
	tcase_add_test(c, test_config_merged_vhost_directive_as_a_whole);
	tcase_add_test(c, test_config_openidc_overridden_redirect_uri_without_provider);
	tcase_add_test(c, test_config_merged_vhosts);
	tcase_add_test(c, test_config_merged_vhosts_one_broken);
	tcase_add_test(c, test_config_redirect_urls_allowed_loose);
	tcase_add_test(c, test_config_redirect_urls_allowed_strict);
	tcase_add_test(c, test_config_child_init);
	tcase_add_test(c, test_config_insert_filter);
	tcase_add_test(c, test_config_input_filter_appends_post_params);
	tcase_add_test(c, test_config_input_filter_propagates_error);
	tcase_add_test(c, test_config_input_filter_eatcrlf);
	tcase_add_test(c, test_config_parse_require_line);

	Suite *s = suite_create("config");
	suite_add_tcase(s, c);

	return oidc_test_suite_run(s);
}
