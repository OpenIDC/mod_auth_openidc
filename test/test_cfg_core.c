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
 *
 **************************************************************************/

#include "test_cfg.h"

START_TEST(test_cmd_provider_token_endpoint_auth_set) {
	void *ptr = NULL;
	const char *arg = NULL;
	const char *rv = NULL;
	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderTokenEndpointAuth);

	arg = "private_key_jwt";
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, ptr, arg);
	ck_assert_msg(rv == NULL, "failed: %s", rv);

	arg = "private_key_jws";
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, ptr, arg);
	ck_assert_msg(rv != NULL, "should have failed");

	arg = "private_key_jwt:RS256";
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, ptr, arg);
	ck_assert_msg(rv == NULL, "failed: %s", rv);

	arg = "private_key_jwt:RA256";
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, ptr, arg);
	ck_assert_msg(rv != NULL, "should have failed");

	/* the RFC 8705 mutual-TLS methods are always accepted when configured explicitly */
	arg = "tls_client_auth";
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, ptr, arg);
	ck_assert_msg(rv == NULL, "failed: %s", rv);

	arg = "self_signed_tls_client_auth";
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, ptr, arg);
	ck_assert_msg(rv == NULL, "failed: %s", rv);
}
END_TEST

START_TEST(test_cmd_provider_token_endpoint_auth_no_private_keys) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderTokenEndpointAuth);
	const char *rv = NULL;

	/* without OIDCPrivateKeyFiles configured, the private-key-based endpoint auth
	 * methods must be rejected while the shared-secret ones remain valid */
	cfg->private_keys = NULL;
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, NULL, "private_key_jwt");
	ck_assert_msg(rv != NULL, "private_key_jwt must be invalid without private keys");
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, NULL, "client_secret_basic");
	ck_assert_msg(rv == NULL, "client_secret_basic failed: %s", rv);
	rv = oidc_cmd_provider_token_endpoint_auth_set(cmd, NULL, "tls_client_auth");
	ck_assert_msg(rv == NULL, "tls_client_auth failed: %s", rv);
}
END_TEST

/* the token_endpoint_auth "method[:alg]" pair must merge as a unit across a vhost: a vhost that
 * re-sets the method resets the algorithm rather than inheriting the base server's algorithm */
START_TEST(test_cfg_provider_merge_endpoint_auth_pair) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_provider_t *base = oidc_cfg_provider_create(pool);
	ck_assert_ptr_null((void *)oidc_cfg_provider_token_endpoint_auth_set(pool, cfg, base, "private_key_jwt:PS512"));

	oidc_provider_t *add = oidc_cfg_provider_create(pool);
	ck_assert_ptr_null((void *)oidc_cfg_provider_token_endpoint_auth_set(pool, cfg, add, "private_key_jwt"));

	oidc_provider_t *dst = oidc_cfg_provider_create(pool);
	oidc_cfg_provider_merge(pool, dst, base, add);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(dst), "private_key_jwt");
	/* the vhost set the method without an alg, so the alg must reset -- not inherit PS512 from base */
	ck_assert_ptr_null((void *)oidc_cfg_provider_token_endpoint_auth_alg_get(dst));

	/* when the vhost does not set the method at all, both method and alg still inherit from base */
	oidc_provider_t *add2 = oidc_cfg_provider_create(pool);
	oidc_provider_t *dst2 = oidc_cfg_provider_create(pool);
	oidc_cfg_provider_merge(pool, dst2, base, add2);
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_get(dst2), "private_key_jwt");
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_auth_alg_get(dst2), "PS512");
}
END_TEST

#ifdef USE_MEMCACHE

START_TEST(test_cfg_cache_connections_ttl) {
	const char *rv = NULL;
	void *ptr = NULL;
	const char *arg = NULL;
	apr_interval_time_t ttl = 0;
	oidc_cfg_t *cfg = NULL;

	cfg = oidc_test_cfg_get();
	ck_assert_msg(cfg->cache.memcache_ttl == OIDC_CONFIG_POS_TIMEOUT_UNSET,
		      "default not set to OIDC_CONFIG_POS_TIMEOUT_UNSET: %d", (int)cfg->cache.memcache_ttl);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCMemCacheConnectionsTTL);

	ttl = oidc_cfg_cache_memcache_ttl_get(cfg);
	ck_assert_msg(ttl == apr_time_from_sec(60), "default not set to 60s: %d", (int)ttl);

	arg = "bogus";
	rv = oidc_cmd_cache_memcache_ttl_set(cmd, ptr, arg);
	ck_assert_msg(rv != NULL, "set to \"bogus\" did not fail");

	arg = "-2";
	rv = oidc_cmd_cache_memcache_ttl_set(cmd, ptr, arg);
	ck_assert_msg(rv != NULL, "set to \"-2\" did not fail");

	arg = "120";
	rv = oidc_cmd_cache_memcache_ttl_set(cmd, ptr, arg);
	ck_assert_msg(rv == NULL, "set to 120 failed");

	arg = "4294";
	rv = oidc_cmd_cache_memcache_ttl_set(cmd, ptr, arg);
	ck_assert_msg(rv == NULL, "set to 4294 failed");

	/* 4294s = 4.294e9 us exceeds INT_MAX: a stray (int) cast would truncate it to a negative value */
	ttl = oidc_cfg_cache_memcache_ttl_get(cfg);
	ck_assert_msg(ttl == apr_time_from_sec(4294), "4294s stored truncated: %" APR_TIME_T_FMT, ttl);

	arg = "4295";
	rv = oidc_cmd_cache_memcache_ttl_set(cmd, ptr, arg);
	ck_assert_msg(rv != NULL, "set to 4295 did not fail");

#if AP_MODULE_MAGIC_AT_LEAST(20080920, 2)
	arg = "180s";
#else
	arg = "180";
#endif
	rv = oidc_cmd_cache_memcache_ttl_set(cmd, ptr, arg);
	ck_assert_msg(rv == NULL, "set to %s failed", arg);

	ttl = oidc_cfg_cache_memcache_ttl_get(cfg);
	ck_assert_msg(ttl == apr_time_from_sec(180), "get 180 failed: %d", (int)ttl);
}
END_TEST

#endif

START_TEST(test_cmd_cookie_same_site) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookieSameSite);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	// default is Lax
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(cfg), OIDC_SAMESITE_COOKIE_LAX);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(cfg), OIDC_SAMESITE_COOKIE_LAX);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(cfg), OIDC_SAMESITE_COOKIE_LAX);

	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "Lax", NULL, NULL));
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(cfg), OIDC_SAMESITE_COOKIE_LAX);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(cfg), OIDC_SAMESITE_COOKIE_LAX);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(cfg), OIDC_SAMESITE_COOKIE_LAX);

	// state and csrf cookies should inherit from session cookie */
	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "Strict", NULL, NULL));
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(cfg), OIDC_SAMESITE_COOKIE_STRICT);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(cfg), OIDC_SAMESITE_COOKIE_STRICT);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(cfg), OIDC_SAMESITE_COOKIE_STRICT);

	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "None", NULL, NULL));
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(cfg), OIDC_SAMESITE_COOKIE_NONE);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(cfg), OIDC_SAMESITE_COOKIE_NONE);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(cfg), OIDC_SAMESITE_COOKIE_NONE);

	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "Disabled", NULL, NULL));
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(cfg), OIDC_SAMESITE_COOKIE_DISABLED);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(cfg), OIDC_SAMESITE_COOKIE_DISABLED);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(cfg), OIDC_SAMESITE_COOKIE_DISABLED);

	ck_assert_ptr_nonnull(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "InvalidValue", NULL, NULL));
	ck_assert_ptr_nonnull(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "Strict", "On", NULL));
	ck_assert_ptr_nonnull(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "Strict", "Lax", "Off"));

	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "Strict", "None", NULL));
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(cfg), OIDC_SAMESITE_COOKIE_STRICT);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(cfg), OIDC_SAMESITE_COOKIE_NONE);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(cfg), OIDC_SAMESITE_COOKIE_STRICT);

	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "Strict", "None", "Lax"));
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(cfg), OIDC_SAMESITE_COOKIE_STRICT);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(cfg), OIDC_SAMESITE_COOKIE_NONE);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(cfg), OIDC_SAMESITE_COOKIE_LAX);

	ck_assert_ptr_null(oidc_cmd_cookie_same_site_session_set(cmd, NULL, "Lax", "Lax", "None"));
	ck_assert_int_eq(oidc_cfg_cookie_same_site_session_get(cfg), OIDC_SAMESITE_COOKIE_LAX);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_state_get(cfg), OIDC_SAMESITE_COOKIE_LAX);
	ck_assert_int_eq(oidc_cfg_cookie_same_site_discovery_csrf_get(cfg), OIDC_SAMESITE_COOKIE_NONE);
}
END_TEST

START_TEST(test_cmd_oauth_verify_shared_keys) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthVerifySharedKeys);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_hash_t *keys = NULL;
	oidc_jwk_t *jwk = NULL;
	apr_hash_index_t *hi = NULL;

	keys = oidc_cfg_oauth_verify_shared_keys_get(cfg);
	ck_assert_ptr_null(keys);

	ck_assert_ptr_null(oidc_cmd_oauth_verify_shared_keys_set(cmd, NULL, "mysecret"));
	keys = oidc_cfg_oauth_verify_shared_keys_get(cfg);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_eq(apr_hash_count(keys), 1);
	hi = apr_hash_first(cmd->pool, keys);
	apr_hash_this(hi, NULL, NULL, (void **)&jwk);
	ck_assert_ptr_nonnull(jwk);
	ck_assert_int_eq(jwk->kty, OIDC_JOSE_JWK_KTY_OCT);
	ck_assert_ptr_null(jwk->use);

	ck_assert_ptr_null(oidc_cmd_oauth_verify_shared_keys_set(cmd, NULL, "enc:mykid#mysecret2"));
	keys = oidc_cfg_oauth_verify_shared_keys_get(cfg);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_eq(apr_hash_count(keys), 2);
	jwk = apr_hash_get(keys, "mykid", APR_HASH_KEY_STRING);
	ck_assert_ptr_nonnull(jwk);
	ck_assert_int_eq(jwk->kty, OIDC_JOSE_JWK_KTY_OCT);
	ck_assert_str_eq(jwk->use, "enc");
	ck_assert_str_eq(jwk->kid, "mykid");

	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

START_TEST(test_cmd_oauth_decrypt_shared_keys) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthDecryptSharedKeys);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_hash_t *keys = NULL;
	oidc_jwk_t *jwk = NULL;
	apr_hash_index_t *hi = NULL;

	keys = oidc_cfg_oauth_decrypt_shared_keys_get(cfg);
	ck_assert_ptr_null(keys);

	ck_assert_ptr_null(oidc_cmd_oauth_decrypt_shared_keys_set(cmd, NULL, "mysecret"));
	keys = oidc_cfg_oauth_decrypt_shared_keys_get(cfg);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_eq(apr_hash_count(keys), 1);
	hi = apr_hash_first(cmd->pool, keys);
	apr_hash_this(hi, NULL, NULL, (void **)&jwk);
	ck_assert_ptr_nonnull(jwk);
	ck_assert_int_eq(jwk->kty, OIDC_JOSE_JWK_KTY_OCT);
	ck_assert_ptr_null(jwk->use);

	ck_assert_ptr_null(oidc_cmd_oauth_decrypt_shared_keys_set(cmd, NULL, "enc:mykid#mysecret2"));
	keys = oidc_cfg_oauth_decrypt_shared_keys_get(cfg);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_eq(apr_hash_count(keys), 2);
	jwk = apr_hash_get(keys, "mykid", APR_HASH_KEY_STRING);
	ck_assert_ptr_nonnull(jwk);
	ck_assert_int_eq(jwk->kty, OIDC_JOSE_JWK_KTY_OCT);
	ck_assert_str_eq(jwk->use, "enc");
	ck_assert_str_eq(jwk->kid, "mykid");

	oidc_jose_jwk_list_destroy_hash(keys);
}
END_TEST

/*
 * Tests for cfg/cfg.c directive setters.
 */

START_TEST(test_cmd_crypto_passphrase) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCryptoPassphrase);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_crypto_passphrase_set(cmd, NULL, "secret1value", NULL));
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret1_get(cfg), "secret1value");

	ck_assert_ptr_null(oidc_cmd_crypto_passphrase_set(cmd, NULL, "new1", "new2"));
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret1_get(cfg), "new1");
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret2_get(cfg), "new2");

	/* the setter writes into cfg via the secret1_set helper too */
	oidc_cfg_crypto_passphrase_secret1_set(cfg, "manually-set");
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret1_get(cfg), "manually-set");
}
END_TEST

/* Cover every exec: passphrase outcome without silently leaving the secret unset. */
START_TEST(test_cmd_crypto_passphrase_exec) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCryptoPassphrase);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *rv = NULL;

	/* the command produced a passphrase: it is what ends up in the config */
	oidc_test_exec_line_prime("s3cret-from-exec");
	ck_assert_ptr_null(oidc_cmd_crypto_passphrase_set(cmd, NULL, "exec:/bin/echo s3cret-from-exec", NULL));
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret1_get(cfg), "s3cret-from-exec");

	/* the second passphrase goes through the same parse */
	oidc_test_exec_line_prime("second-from-exec");
	ck_assert_ptr_null(oidc_cmd_crypto_passphrase_set(cmd, NULL, "plain1", "exec:/bin/echo second-from-exec"));
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret1_get(cfg), "plain1");
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret2_get(cfg), "second-from-exec");

	/* the command ran but printed nothing: a common mistake (a shell pipeline that needs
	 * "bash -c") that must not pass for an empty passphrase */
	oidc_test_exec_line_prime("");
	rv = oidc_cmd_crypto_passphrase_set(cmd, NULL, "exec:/bin/true", NULL);
	ck_assert_ptr_nonnull(rv);
	ck_assert_ptr_nonnull(_oidc_strstr(rv, "empty"));

	/* the command could not be run at all */
	oidc_test_exec_line_prime(NULL);
	rv = oidc_cmd_crypto_passphrase_set(cmd, NULL, "exec:/no/such/command", NULL);
	ck_assert_ptr_nonnull(rv);
	ck_assert_ptr_nonnull(_oidc_strstr(rv, "Unable to get passphrase"));

	/* NB: there is no case here for the "Unable to parse exec arguments" leg -- APR's
	 * apr_tokenize_to_argv accepts everything a configuration file can put in front of it,
	 * unbalanced quotes and trailing backslashes included, and returns APR_SUCCESS */

	/* "exec:" with nothing but whitespace after it tokenizes to an empty argument list */
	rv = oidc_cmd_crypto_passphrase_set(cmd, NULL, "exec:     ", NULL);
	ck_assert_ptr_nonnull(rv);
	ck_assert_ptr_nonnull(_oidc_strstr(rv, "Invalid exec location"));

	/* an "exec:" too short to carry a command is not treated as one: it is the literal
	 * passphrase, which is what keeps a passphrase that happens to start with "exec:" working */
	ck_assert_ptr_null(oidc_cmd_crypto_passphrase_set(cmd, NULL, "exec:", NULL));
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret1_get(cfg), "exec:");
}
END_TEST

/* exec: for the provider passphrase directives; the setters store the value as is */
START_TEST(test_cmd_provider_passphrase_exec) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(cfg);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCClientSecret);
	const char *rv = NULL;

	oidc_test_exec_line_prime("secret-from-exec");
	ck_assert_ptr_null(oidc_cmd_provider_client_secret_set(cmd, NULL, "exec:/bin/echo secret-from-exec"));
	ck_assert_str_eq(oidc_cfg_provider_client_secret_get(provider), "secret-from-exec");

	cmd = oidc_test_cmd_get(OIDCClientTokenEndpointKeyPassword);
	oidc_test_exec_line_prime("keypwd-from-exec");
	ck_assert_ptr_null(
	    oidc_cmd_provider_token_endpoint_tls_client_key_pwd_set(cmd, NULL, "exec:/bin/echo keypwd-from-exec"));
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_tls_client_key_pwd_get(provider), "keypwd-from-exec");

	/* a failing command is reported for the directive */
	oidc_test_exec_line_prime(NULL);
	rv = oidc_cmd_provider_token_endpoint_tls_client_key_pwd_set(cmd, NULL, "exec:/no/such/command");
	ck_assert_ptr_nonnull(rv);
	ck_assert_ptr_nonnull(_oidc_strstr(rv, "Unable to get passphrase"));

	/* the setters store the value as is */
	oidc_test_exec_line_prime("value-from-exec");
	ck_assert_ptr_null(oidc_cfg_provider_client_secret_set(cmd->pool, provider, "exec:/bin/echo value"));
	ck_assert_str_eq(oidc_cfg_provider_client_secret_get(provider), "exec:/bin/echo value");
	ck_assert_ptr_null(
	    oidc_cfg_provider_token_endpoint_tls_client_key_pwd_set(cmd->pool, provider, "exec:/bin/echo value"));
	ck_assert_str_eq(oidc_cfg_provider_token_endpoint_tls_client_key_pwd_get(provider), "exec:/bin/echo value");
	oidc_test_exec_line_prime(NULL);
}
END_TEST

START_TEST(test_cmd_outgoing_proxy) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOutgoingProxy);

	ck_assert_ptr_null(oidc_cmd_outgoing_proxy_set(cmd, NULL, "proxy.example.com:3128", NULL, NULL));
	ck_assert_ptr_null(oidc_cmd_outgoing_proxy_set(cmd, NULL, "proxy.example.com:3128", "user:pwd", "basic"));
	/* unknown auth scheme rejected */
	ck_assert_ptr_nonnull(oidc_cmd_outgoing_proxy_set(cmd, NULL, "proxy.example.com:3128", "user:pwd", "carrier"));
}
END_TEST

START_TEST(test_cmd_cookie_domain) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookieDomain);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(cmd, NULL, "example.com"));
	ck_assert_str_eq(oidc_cfg_cookie_domain_get(cfg), "example.com");

	ck_assert_ptr_null(oidc_cmd_cookie_domain_set(cmd, NULL, "sub-domain.example.com"));
	ck_assert_str_eq(oidc_cfg_cookie_domain_get(cfg), "sub-domain.example.com");

	/* characters outside [A-Za-z0-9.-] are rejected */
	ck_assert_ptr_nonnull(oidc_cmd_cookie_domain_set(cmd, NULL, "not_a_valid_domain"));
	ck_assert_ptr_nonnull(oidc_cmd_cookie_domain_set(cmd, NULL, "evil.example.com/path"));
}
END_TEST

START_TEST(test_cmd_session_inactivity_timeout) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCSessionInactivityTimeout);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_session_inactivity_timeout_set(cmd, NULL, "600"));
	ck_assert_int_eq(oidc_cfg_session_inactivity_timeout_get(cfg), 600);

	/* below the minimum (10) is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_session_inactivity_timeout_set(cmd, NULL, "5"));
	ck_assert_ptr_nonnull(oidc_cmd_session_inactivity_timeout_set(cmd, NULL, "bogus"));
}
END_TEST

START_TEST(test_cmd_public_keys) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPublicKeyFiles);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();

	const char *arg = apr_psprintf(cmd->pool, "rsa-1#%s/public.pem", dir);
	ck_assert_ptr_null(oidc_cmd_public_keys_set(cmd, NULL, arg));
	const apr_array_header_t *keys = oidc_cfg_public_keys_get(cfg);
	ck_assert_ptr_nonnull(keys);
	ck_assert_int_gt(keys->nelts, 0);

	/* non-existent file path is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_public_keys_set(cmd, NULL, "k1#/nonexistent.pem"));
}
END_TEST

START_TEST(test_cmd_remote_user_claim) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRemoteUserClaim);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_remote_user_claim_set(cmd, NULL, "email", NULL, NULL));
	const oidc_remote_user_claim_t *c = oidc_cfg_remote_user_claim_get(cfg);
	ck_assert_str_eq(c->claim_name, "email");

	ck_assert_ptr_null(oidc_cmd_remote_user_claim_set(cmd, NULL, "preferred_username", "^([^@]+)@.*$", "\\1"));
	c = oidc_cfg_remote_user_claim_get(cfg);
	ck_assert_str_eq(c->claim_name, "preferred_username");
	ck_assert_str_eq(c->reg_exp, "^([^@]+)@.*$");
	ck_assert_str_eq(c->replace, "\\1");

	/* default falls through to "sub@" before any setter is called - rely on the getter */
	ck_assert_ptr_nonnull(oidc_cfg_remote_user_claim_name_get(cfg));
}
END_TEST

START_TEST(test_cmd_claim_prefix) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCClaimPrefix);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_claim_prefix_set(cmd, NULL, "MY_CLAIM_"));
	ck_assert_str_eq(oidc_cfg_claim_prefix_get(cfg), "MY_CLAIM_");

	/* the empty form configures an empty prefix */
	ck_assert_ptr_null(oidc_cmd_claim_prefix_set(cmd, NULL, ""));
	ck_assert_str_eq(oidc_cfg_claim_prefix_get(cfg), "");
}
END_TEST

START_TEST(test_cmd_max_number_of_state_cookies) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCStateMaxNumberOfCookies);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_max_number_of_state_cookies_set(cmd, NULL, "10", NULL));
	ck_assert_int_eq(oidc_cfg_max_number_of_state_cookies_get(cfg), 10);

	/* the 2nd argument toggles the delete-oldest flag */
	ck_assert_ptr_null(oidc_cmd_max_number_of_state_cookies_set(cmd, NULL, "5", "On"));
	ck_assert_int_eq(oidc_cfg_delete_oldest_state_cookies_get(cfg), 1);

	/* above the maximum (255) is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_max_number_of_state_cookies_set(cmd, NULL, "999", NULL));
	/* boolean arg2 invalid */
	ck_assert_ptr_nonnull(oidc_cmd_max_number_of_state_cookies_set(cmd, NULL, "10", "Maybe"));
}
END_TEST

START_TEST(test_cmd_x_forwarded_headers) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCXForwardedHeaders);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_x_forwarded_headers_set(cmd, NULL, "X-Forwarded-Host"));
	ck_assert_int_eq(oidc_cfg_x_forwarded_headers_get(cfg) & OIDC_HDR_X_FORWARDED_HOST, OIDC_HDR_X_FORWARDED_HOST);

	/* "none" leaves only HDR_NONE */
	ck_assert_ptr_null(oidc_cmd_x_forwarded_headers_set(cmd, NULL, "none"));
	/* unknown header name rejected */
	ck_assert_ptr_nonnull(oidc_cmd_x_forwarded_headers_set(cmd, NULL, "X-Bogus-Header"));
}
END_TEST

START_TEST(test_cmd_state_input_headers) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCStateInputHeaders);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_state_input_headers_set(cmd, NULL, "none"));
	ck_assert_int_eq(oidc_cfg_state_input_headers_get(cfg), OIDC_STATE_INPUT_HEADERS_NONE);
	ck_assert_ptr_null(oidc_cmd_state_input_headers_set(cmd, NULL, "user-agent"));
	ck_assert_int_eq(oidc_cfg_state_input_headers_get(cfg), OIDC_STATE_INPUT_HEADERS_USER_AGENT);
	ck_assert_ptr_null(oidc_cmd_state_input_headers_set(cmd, NULL, "x-forwarded-for"));
	ck_assert_int_eq(oidc_cfg_state_input_headers_get(cfg), OIDC_STATE_INPUT_HEADERS_X_FORWARDED_FOR);
	ck_assert_ptr_null(oidc_cmd_state_input_headers_set(cmd, NULL, "both"));
	ck_assert_int_eq(oidc_cfg_state_input_headers_get(cfg),
			 OIDC_STATE_INPUT_HEADERS_USER_AGENT | OIDC_STATE_INPUT_HEADERS_X_FORWARDED_FOR);
	ck_assert_ptr_nonnull(oidc_cmd_state_input_headers_set(cmd, NULL, "smoke-signal"));
}
END_TEST

START_TEST(test_cmd_post_preserve_templates) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPreservePostTemplates);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();
	const char *tmp = oidc_test_mkdtemp(cmd->pool, "oidc-test-cfg-templates");
	ck_assert_ptr_nonnull(tmp);

	const char *preserve = apr_psprintf(cmd->pool, "%s/post_preserve.template", dir);
	const char *restore = apr_psprintf(cmd->pool, "%s/post_restore.template", dir);
	ck_assert_ptr_null(oidc_cmd_post_preserve_templates_set(cmd, NULL, preserve, restore));
	ck_assert_str_eq(oidc_cfg_post_preserve_template_get(cfg), preserve);
	ck_assert_str_eq(oidc_cfg_post_restore_template_get(cfg), restore);

	/* the files are read with the directive, into the configuration that it is in */
	ck_assert_ptr_nonnull(oidc_cfg_post_preserve_template_contents_get(cfg));
	ck_assert_int_eq(_oidc_strlen(oidc_cfg_post_preserve_template_contents_get(cfg)), 489);
	ck_assert_ptr_nonnull(_oidc_strstr(oidc_cfg_post_preserve_template_contents_get(cfg), "Preserving..."));
	ck_assert_ptr_nonnull(oidc_cfg_post_restore_template_contents_get(cfg));
	ck_assert_int_eq(_oidc_strlen(oidc_cfg_post_restore_template_contents_get(cfg)), 1156);
	ck_assert_ptr_nonnull(_oidc_strstr(oidc_cfg_post_restore_template_contents_get(cfg), "Restoring..."));

	/* a file that is not there, as the first and as the second one */
	ck_assert_ptr_nonnull(oidc_cmd_post_preserve_templates_set(cmd, NULL, "/nonexistent.html", restore));
	ck_assert_ptr_nonnull(oidc_cmd_post_preserve_templates_set(cmd, NULL, preserve, "/nonexistent.html"));

	/* one that can be opened and not read, a directory: the server does not start with it, where a request
	 * found out before */
	ck_assert_ptr_nonnull(oidc_cmd_post_preserve_templates_set(cmd, NULL, preserve, tmp));
}
END_TEST

START_TEST(test_cmd_ca_bundle_path) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCABundlePath);
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *dir = oidc_test_srcdir();

	const char *path = apr_psprintf(cmd->pool, "%s/certificate.pem", dir);
	ck_assert_ptr_null(oidc_cmd_ca_bundle_path_set(cmd, NULL, path));
	ck_assert_str_eq(oidc_cfg_ca_bundle_path_get(cfg), path);

	ck_assert_ptr_nonnull(oidc_cmd_ca_bundle_path_set(cmd, NULL, "/nonexistent/ca-bundle.pem"));
}
END_TEST

START_TEST(test_cmd_cookie_http_only) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCCookieHTTPOnly);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_cookie_http_only_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_cfg_cookie_http_only_get(cfg), 0);
	ck_assert_ptr_null(oidc_cmd_cookie_http_only_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_cfg_cookie_http_only_get(cfg), 1);
	ck_assert_ptr_nonnull(oidc_cmd_cookie_http_only_set(cmd, NULL, "MaybeLater"));
}
END_TEST

START_TEST(test_cmd_debug_mask_secrets) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCDebugMaskSecrets);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	/* masking is the default, so an unset config must report On */
	ck_assert_int_eq(oidc_cfg_debug_mask_secrets_get(cfg), 1);
	ck_assert_ptr_null(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_cfg_debug_mask_secrets_get(cfg), 0);
	ck_assert_ptr_null(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_cfg_debug_mask_secrets_get(cfg), 1);
	ck_assert_ptr_nonnull(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "Sometimes"));
}
END_TEST

START_TEST(test_cmd_session_cache_fallback_to_cookie) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCSessionCacheFallbackToCookie);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_session_cache_fallback_to_cookie_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_cfg_session_cache_fallback_to_cookie_get(cfg), 1);
	ck_assert_ptr_null(oidc_cmd_session_cache_fallback_to_cookie_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_cfg_session_cache_fallback_to_cookie_get(cfg), 0);
}
END_TEST

START_TEST(test_cmd_claim_delimiter) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCClaimDelimiter);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_claim_delimiter_set(cmd, NULL, ";"));
	ck_assert_str_eq(oidc_cfg_claim_delimiter_get(cfg), ";");
}
END_TEST

START_TEST(test_cmd_metrics_path) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCMetricsPublish);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_metrics_path_set(cmd, NULL, "/metrics"));
	ck_assert_str_eq(oidc_cfg_metrics_path_get(cfg), "/metrics");
}
END_TEST

START_TEST(test_cmd_logout_x_frame_options) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCLogoutXFrameOptions);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_logout_x_frame_options_set(cmd, NULL, "SAMEORIGIN"));
	ck_assert_str_eq(oidc_cfg_logout_x_frame_options_get(cfg), "SAMEORIGIN");
}
END_TEST

START_TEST(test_cmd_state_timeout) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCStateTimeout);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_state_timeout_set(cmd, NULL, "120"));
	ck_assert_int_eq(oidc_cfg_state_timeout_get(cfg), 120);
	ck_assert_ptr_nonnull(oidc_cmd_state_timeout_set(cmd, NULL, "0"));
}
END_TEST

START_TEST(test_cmd_session_cookie_chunk_size) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCSessionCookieChunkSize);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_session_cookie_chunk_size_set(cmd, NULL, "2048"));
	ck_assert_int_eq(oidc_cfg_session_cookie_chunk_size_get(cfg), 2048);
	/* below the 256 minimum / above the 64KiB maximum */
	ck_assert_ptr_nonnull(oidc_cmd_session_cookie_chunk_size_set(cmd, NULL, "10"));
	ck_assert_ptr_nonnull(oidc_cmd_session_cookie_chunk_size_set(cmd, NULL, "99999999"));
	/* 0 is exempt from the range: it is how the documentation says to disable chunking,
	 * and oidc_http_cookie_chunked_set() honours it */
	ck_assert_ptr_null(oidc_cmd_session_cookie_chunk_size_set(cmd, NULL, "0"));
	ck_assert_int_eq(oidc_cfg_session_cookie_chunk_size_get(cfg), 0);
	/* restore, so a later test in this tcase does not inherit "no chunking" */
	ck_assert_ptr_null(oidc_cmd_session_cookie_chunk_size_set(cmd, NULL, "2048"));
}
END_TEST

START_TEST(test_cmd_provider_metadata_refresh_interval) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCProviderMetadataRefreshInterval);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_provider_metadata_refresh_interval_set(cmd, NULL, "300"));
	ck_assert_int_eq(oidc_cfg_provider_metadata_refresh_interval_get(cfg), 300);

	/* below the minimum (30) is rejected */
	ck_assert_ptr_nonnull(oidc_cmd_provider_metadata_refresh_interval_set(cmd, NULL, "10"));
}
END_TEST

START_TEST(test_cmd_white_black_redirect_url_hashes) {
	cmd_parms *cmd = oidc_test_cmd_get(OIDCWhiteListedClaims);
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_ptr_null(oidc_cmd_white_listed_claims_set(cmd, NULL, "preferred_username"));
	ck_assert_int_eq(apr_hash_count(oidc_cfg_white_listed_claims_get(cfg)), 1);

	cmd = oidc_test_cmd_get(OIDCBlackListedClaims);
	ck_assert_ptr_null(oidc_cmd_black_listed_claims_set(cmd, NULL, "secret_claim"));
	ck_assert_int_eq(apr_hash_count(oidc_cfg_black_listed_claims_get(cfg)), 1);

	cmd = oidc_test_cmd_get(OIDCRedirectURLsAllowed);
	ck_assert_ptr_null(oidc_cmd_redirect_urls_allowed_set(cmd, NULL, "https://app.example.com/"));
	ck_assert_int_eq(apr_hash_count(oidc_cfg_redirect_urls_allowed_get(cfg)), 1);
}
END_TEST

START_TEST(test_cmd_redirect_and_slo_urls) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = NULL;

	cmd = oidc_test_cmd_get(OIDCRedirectURI);
	ck_assert_ptr_null(oidc_cmd_redirect_uri_set(cmd, NULL, "/protected/redirect"));
	ck_assert_str_eq(oidc_cfg_redirect_uri_get(cfg), "/protected/redirect");
	ck_assert_ptr_null(oidc_cmd_redirect_uri_set(cmd, NULL, "https://app.example.com/redirect"));
	ck_assert_str_eq(oidc_cfg_redirect_uri_get(cfg), "https://app.example.com/redirect");
	ck_assert_ptr_nonnull(oidc_cmd_redirect_uri_set(cmd, NULL, "not a url"));

	cmd = oidc_test_cmd_get(OIDCDefaultLoggedOutURL);
	ck_assert_ptr_null(oidc_cmd_default_slo_url_set(cmd, NULL, "/loggedout"));
	ck_assert_str_eq(oidc_cfg_default_slo_url_get(cfg), "/loggedout");
}
END_TEST

START_TEST(test_cmd_http_timeout_long_short) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCHTTPTimeoutLong);

	ck_assert_ptr_null(oidc_cmd_http_timeout_long_set(cmd, NULL, "45", "15", "3:200"));
	const oidc_http_timeout_t *t = oidc_cfg_http_timeout_long_get(cfg);
	ck_assert_int_eq(t->request_timeout, 45);
	ck_assert_int_eq(t->connect_timeout, 15);
	ck_assert_int_eq(t->retries, 3);
	ck_assert_int_eq(t->retry_interval, 200);

	cmd = oidc_test_cmd_get(OIDCHTTPTimeoutShort);
	ck_assert_ptr_null(oidc_cmd_http_timeout_short_set(cmd, NULL, "10", "3", "2:150"));
	t = oidc_cfg_http_timeout_short_get(cfg);
	ck_assert_int_eq(t->request_timeout, 10);
	ck_assert_int_eq(t->connect_timeout, 3);
	ck_assert_int_eq(t->retries, 2);
	ck_assert_int_eq(t->retry_interval, 150);
}
END_TEST

START_TEST(test_cfg_server_merge_and_merged_get) {
	apr_pool_t *pool = oidc_test_pool_get();
	server_rec *s = oidc_test_request_get()->server;

	oidc_cfg_t *base = oidc_cfg_server_create(pool, s);
	oidc_cfg_t *add = oidc_cfg_server_create(pool, s);

	/* set distinct, deliberately-merge-resolvable values */
	base->redirect_uri = "https://www.example.com/redirect-base";
	add->redirect_uri = NULL;
	add->cookie_domain = "add.example.com";
	add->state_timeout = 120;

	ck_assert_int_eq(oidc_cfg_merged_get(base), FALSE);

	oidc_cfg_t *merged = (oidc_cfg_t *)oidc_cfg_server_merge(pool, base, add);
	ck_assert_ptr_nonnull(merged);
	/* merged carries the "merged" flag */
	ck_assert_int_eq(oidc_cfg_merged_get(merged), TRUE);
	/* the base wins where add is unset */
	ck_assert_str_eq(merged->redirect_uri, "https://www.example.com/redirect-base");
	/* the add wins where base is unset */
	ck_assert_str_eq(merged->cookie_domain, "add.example.com");
	ck_assert_int_eq(merged->state_timeout, 120);

	/* clean up the merged config (registers its own pool cleanup, no other action needed) */
}
END_TEST

/*
 * Every member that a merge takes from one of the member lists in cfg/cfg_int.h: the value set in
 * "add" (the vhost or the nested location) wins, and an unset one falls back to "base". The fill
 * and check functions expand the lists themselves, so a member added to a list is checked here
 * without this test having to name it.
 *
 * A member that is declared beside its list is merged by hand, and named here by hand: these tests
 * do not see one that is left out here. test/check_directives.sh does, at least when the merge
 * function does not name it either.
 */

/* a value of its own for every member: a fresh allocation for a pointer, which a merge copies
 * without looking at it, and a number that is not the "unset" one for an integer */
#define TST_MERGE_SET_PTR(type, name) tst->name = (type)apr_pcalloc(pool, 1);
#define TST_MERGE_SET_INT(name) tst->name = v;
#define TST_MERGE_SET_TYPED_INT(type, name) tst->name = (type)v;
#define TST_MERGE_SET_TIMEOUT(name) tst->name = apr_time_from_sec(v);
/* for these -1 is a configured value ("off"), which has to win over a base that is on */
#define TST_MERGE_SET_INT_OFF(name) tst->name = (v == TST_MERGE_ADD) ? -1 : v;

#define TST_MERGE_CHECK(name) ck_assert_msg(m->name == w->name, "%s: " #name " was not taken from %s", what, side);
#define TST_MERGE_CHECK_PTR(type, name) TST_MERGE_CHECK(name)
#define TST_MERGE_CHECK_TYPED_INT(type, name) TST_MERGE_CHECK(name)

#define TST_MERGE_BASE 101
#define TST_MERGE_ADD 202

/* a list of one key, whose kid tells which configuration it was set in: a merge copies a key list, and the
 * cleanup of a configuration releases its keys, so that these have to be real ones */
static apr_array_header_t *test_cfg_merge_keys(apr_pool_t *pool, int v) {
	oidc_jose_error_t err;
	apr_array_header_t *keys = apr_array_make(pool, 1, sizeof(oidc_jwk_t *));
	oidc_jwk_t *jwk = oidc_jose_jwk_create_symmetric_key(pool, apr_psprintf(pool, "kid-%d", v),
							     (const unsigned char *)"0123456789abcdef", 16, TRUE, &err);
	ck_assert_ptr_nonnull(jwk);
	ck_assert_ptr_nonnull(jwk->kid);
	APR_ARRAY_PUSH(keys, oidc_jwk_t *) = jwk;
	return keys;
}

/* the key of the configuration that wins, in a list of the merged configuration's own */
#define TST_MERGE_CHECK_KEYS(name)                                                                                     \
	ck_assert_msg((m->name != NULL) && (m->name != w->name) && (m->name->nelts == 1) &&                            \
			  (_oidc_strcmp(APR_ARRAY_IDX(m->name, 0, const oidc_jwk_t *)->kid,                            \
					APR_ARRAY_IDX(w->name, 0, const oidc_jwk_t *)->kid) == 0),                     \
		      "%s: " #name " was not copied from %s", what, side);

static void test_cfg_merge_fill_server(apr_pool_t *pool, oidc_cfg_t *tst, int v) {
	OIDC_SVR_CFG_SIMPLE_MEMBERS(TST_MERGE_SET_PTR, TST_MERGE_SET_INT)
	/* the members merged by hand beside the list, with the same helper */
	tst->info_hook_data = apr_pcalloc(pool, 1);
	tst->metrics_hook_data = apr_pcalloc(pool, 1);
	tst->black_listed_claims = apr_pcalloc(pool, 1);
	tst->white_listed_claims = apr_pcalloc(pool, 1);
	tst->filter_claims_expr = apr_pcalloc(pool, 1);
	tst->redirect_urls_allowed = apr_pcalloc(pool, 1);
	tst->discover_issuers_allowed = apr_pcalloc(pool, 1);
	/* the ones with a helper of their own: a key list is copied, and a setting of more than one member is taken
	 * as a whole from the configuration that sets its first one */
	tst->public_keys = test_cfg_merge_keys(pool, v);
	tst->private_keys = test_cfg_merge_keys(pool, v);
	tst->http_timeout_long.request_timeout = v;
	tst->http_timeout_long.connect_timeout = v + 1;
	tst->http_timeout_long.retries = v + 2;
	tst->http_timeout_long.retry_interval = v + 3;
	tst->http_timeout_short.request_timeout = v + 4;
	tst->http_timeout_short.connect_timeout = v + 5;
	tst->http_timeout_short.retries = v + 6;
	tst->http_timeout_short.retry_interval = v + 7;
	tst->remote_user_claim.claim_name = apr_pcalloc(pool, 1);
	tst->remote_user_claim.reg_exp = apr_pcalloc(pool, 1);
	tst->remote_user_claim.replace = apr_pcalloc(pool, 1);
	tst->outgoing_proxy.host_port = apr_pcalloc(pool, 1);
	tst->outgoing_proxy.username_password = apr_pcalloc(pool, 1);
	tst->outgoing_proxy.auth_type = (unsigned long)v;
}

static void test_cfg_merge_check_server(const oidc_cfg_t *m, const oidc_cfg_t *w, const char *what, const char *side) {
	OIDC_SVR_CFG_SIMPLE_MEMBERS(TST_MERGE_CHECK_PTR, TST_MERGE_CHECK)
	TST_MERGE_CHECK(info_hook_data)
	TST_MERGE_CHECK(metrics_hook_data)
	TST_MERGE_CHECK(black_listed_claims)
	TST_MERGE_CHECK(white_listed_claims)
	TST_MERGE_CHECK(filter_claims_expr)
	TST_MERGE_CHECK(redirect_urls_allowed)
	TST_MERGE_CHECK(discover_issuers_allowed)
	TST_MERGE_CHECK_KEYS(public_keys)
	TST_MERGE_CHECK_KEYS(private_keys)
	TST_MERGE_CHECK(http_timeout_long.request_timeout)
	TST_MERGE_CHECK(http_timeout_long.connect_timeout)
	TST_MERGE_CHECK(http_timeout_long.retries)
	TST_MERGE_CHECK(http_timeout_long.retry_interval)
	TST_MERGE_CHECK(http_timeout_short.request_timeout)
	TST_MERGE_CHECK(http_timeout_short.connect_timeout)
	TST_MERGE_CHECK(http_timeout_short.retries)
	TST_MERGE_CHECK(http_timeout_short.retry_interval)
	TST_MERGE_CHECK(remote_user_claim.claim_name)
	TST_MERGE_CHECK(remote_user_claim.reg_exp)
	TST_MERGE_CHECK(remote_user_claim.replace)
	TST_MERGE_CHECK(outgoing_proxy.host_port)
	TST_MERGE_CHECK(outgoing_proxy.username_password)
	TST_MERGE_CHECK(outgoing_proxy.auth_type)
}

static void test_cfg_merge_fill_cache(apr_pool_t *pool, struct oidc_cfg_cache_t *tst, int v) {
	OIDC_CACHE_CFG_SIMPLE_MEMBERS(TST_MERGE_SET_PTR, TST_MERGE_SET_TYPED_INT, TST_MERGE_SET_TIMEOUT)
	/* the pool cleanup calls its destroy function when there is one */
	tst->impl = apr_pcalloc(pool, sizeof(oidc_cache_t));
}

static void test_cfg_merge_check_cache(const struct oidc_cfg_cache_t *m, const struct oidc_cfg_cache_t *w,
				       const char *what, const char *side) {
	OIDC_CACHE_CFG_SIMPLE_MEMBERS(TST_MERGE_CHECK_PTR, TST_MERGE_CHECK_TYPED_INT, TST_MERGE_CHECK)
	TST_MERGE_CHECK(impl)
}

static void test_cfg_merge_fill_provider(apr_pool_t *pool, oidc_provider_t *tst, int v) {
	OIDC_PROVIDER_CFG_SIMPLE_MEMBERS(TST_MERGE_SET_PTR, TST_MERGE_SET_TYPED_INT)
	tst->jwks_uri.uri = apr_pcalloc(pool, 1);
	tst->jwks_uri.signed_uri = apr_pcalloc(pool, 1);
	tst->jwks_uri.refresh_interval = v;
	tst->jwks_uri.jwk_list = test_cfg_merge_keys(pool, v);
	tst->verify_public_keys = test_cfg_merge_keys(pool, v);
	tst->client_keys = test_cfg_merge_keys(pool, v);
}

static void test_cfg_merge_check_provider(const oidc_provider_t *m, const oidc_provider_t *w, const char *what,
					  const char *side) {
	OIDC_PROVIDER_CFG_SIMPLE_MEMBERS(TST_MERGE_CHECK_PTR, TST_MERGE_CHECK_TYPED_INT)
	TST_MERGE_CHECK(jwks_uri.uri)
	TST_MERGE_CHECK(jwks_uri.signed_uri)
	TST_MERGE_CHECK(jwks_uri.refresh_interval)
	TST_MERGE_CHECK_KEYS(jwks_uri.jwk_list)
	TST_MERGE_CHECK_KEYS(verify_public_keys)
	TST_MERGE_CHECK_KEYS(client_keys)
}

static void test_cfg_merge_fill_oauth(apr_pool_t *pool, oidc_oauth_t *tst, int v) {
	OIDC_OAUTH_CFG_SIMPLE_MEMBERS(TST_MERGE_SET_PTR, TST_MERGE_SET_INT)
	/* the pool cleanup of a server configuration empties these two: they have to be real hashes */
	tst->verify_shared_keys = apr_hash_make(pool);
	tst->decrypt_shared_keys = apr_hash_make(pool);
	/* the members merged by hand beside the list */
	tst->verify_public_keys = test_cfg_merge_keys(pool, v);
	tst->introspection_token_expiry_claim_name = apr_pcalloc(pool, 1);
	tst->introspection_token_expiry_claim_format = (oidc_oauth_introspection_token_expiry_claim_format_t)v;
	tst->introspection_token_expiry_claim_required = (oidc_oauth_introspection_token_expiry_claim_required_t)v;
	tst->remote_user_claim.claim_name = apr_pcalloc(pool, 1);
	tst->remote_user_claim.reg_exp = apr_pcalloc(pool, 1);
	tst->remote_user_claim.replace = apr_pcalloc(pool, 1);
}

static void test_cfg_merge_check_oauth(const oidc_oauth_t *m, const oidc_oauth_t *w, const char *what,
				       const char *side) {
	OIDC_OAUTH_CFG_SIMPLE_MEMBERS(TST_MERGE_CHECK_PTR, TST_MERGE_CHECK)
	TST_MERGE_CHECK_KEYS(verify_public_keys)
	TST_MERGE_CHECK(introspection_token_expiry_claim_name)
	TST_MERGE_CHECK(introspection_token_expiry_claim_format)
	TST_MERGE_CHECK(introspection_token_expiry_claim_required)
	TST_MERGE_CHECK(remote_user_claim.claim_name)
	TST_MERGE_CHECK(remote_user_claim.reg_exp)
	TST_MERGE_CHECK(remote_user_claim.replace)
}

static void test_cfg_merge_fill_dir(apr_pool_t *pool, oidc_dir_cfg_t *tst, int v) {
	OIDC_DIR_CFG_SIMPLE_MEMBERS(TST_MERGE_SET_PTR, TST_MERGE_SET_INT, TST_MERGE_SET_INT_OFF)
	/* merged by hand beside the list: a table counts as set when it has an entry */
	tst->oauth_accept_token_options = apr_hash_make(pool);
	apr_hash_set(tst->oauth_accept_token_options, "option", APR_HASH_KEY_STRING, "value");
}

static void test_cfg_merge_check_dir(const oidc_dir_cfg_t *m, const oidc_dir_cfg_t *w, const char *what,
				     const char *side) {
	OIDC_DIR_CFG_SIMPLE_MEMBERS(TST_MERGE_CHECK_PTR, TST_MERGE_CHECK, TST_MERGE_CHECK)
	TST_MERGE_CHECK(oauth_accept_token_options)
}

static oidc_cfg_t *test_cfg_merge_server_filled(apr_pool_t *pool, server_rec *s, int v) {
	oidc_cfg_t *cfg = oidc_cfg_server_create(pool, s);
	test_cfg_merge_fill_server(pool, cfg, v);
	test_cfg_merge_fill_cache(pool, &cfg->cache, v);
	test_cfg_merge_fill_provider(pool, cfg->provider, v);
	test_cfg_merge_fill_oauth(pool, cfg->oauth, v);
	return cfg;
}

static void test_cfg_merge_check_server_all(const oidc_cfg_t *m, const oidc_cfg_t *w, const char *side) {
	test_cfg_merge_check_server(m, w, "server", side);
	test_cfg_merge_check_cache(&m->cache, &w->cache, "cache", side);
	test_cfg_merge_check_provider(m->provider, w->provider, "provider", side);
	test_cfg_merge_check_oauth(m->oauth, w->oauth, "oauth", side);
}

START_TEST(test_cfg_server_merge_every_member) {
	apr_pool_t *pool = oidc_test_pool_get();
	server_rec *s = oidc_test_request_get()->server;
	oidc_cfg_t *base = test_cfg_merge_server_filled(pool, s, TST_MERGE_BASE);

	/* a vhost that sets everything takes everything from its own configuration */
	oidc_cfg_t *add = test_cfg_merge_server_filled(pool, s, TST_MERGE_ADD);
	test_cfg_merge_check_server_all(oidc_cfg_server_merge(pool, base, add), add, "add");

	/* a vhost that sets nothing inherits everything */
	add = oidc_cfg_server_create(pool, s);
	test_cfg_merge_check_server_all(oidc_cfg_server_merge(pool, base, add), base, "base");
}
END_TEST

START_TEST(test_cfg_dir_merge_every_member) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_dir_cfg_t *base = oidc_cfg_dir_config_create(pool, "/base");
	test_cfg_merge_fill_dir(pool, base, TST_MERGE_BASE);

	/* a location that sets everything takes everything from its own configuration */
	oidc_dir_cfg_t *add = oidc_cfg_dir_config_create(pool, "/base/add");
	test_cfg_merge_fill_dir(pool, add, TST_MERGE_ADD);
	test_cfg_merge_check_dir(oidc_cfg_dir_config_merge(pool, base, add), add, "dir", "add");

	/* a location that sets nothing inherits everything */
	add = oidc_cfg_dir_config_create(pool, "/base/add");
	test_cfg_merge_check_dir(oidc_cfg_dir_config_merge(pool, base, add), base, "dir", "base");
}
END_TEST

START_TEST(test_cfg_oauth_merge_introspection_key_pwd) {
	apr_pool_t *pool = oidc_test_pool_get();
	server_rec *s = oidc_test_request_get()->server;
	cmd_parms *cmd = oidc_test_cmd_get(OIDCOAuthIntrospectionEndpointKeyPassword);

	/* set the introspection TLS client key password on the fixture config (the "base" side) */
	ck_assert_ptr_null(oidc_cmd_oauth_introspection_endpoint_tls_client_key_pwd_set(cmd, NULL, "key-pwd-base"));

	oidc_cfg_t *base = oidc_test_cfg_get();
	oidc_cfg_t *add = oidc_cfg_server_create(pool, s);

	/* a vhost that does not set the password itself must inherit it from the base server config */
	oidc_cfg_t *merged = (oidc_cfg_t *)oidc_cfg_server_merge(pool, base, add);
	ck_assert_ptr_nonnull(merged->oauth);
	ck_assert_str_eq(oidc_cfg_oauth_introspection_endpoint_tls_client_key_pwd_get(merged), "key-pwd-base");
}
END_TEST

/*
 * _oidc_cfg_merge_crypto_passphrase() must carry over the precomputed PBKDF2 key material
 * alongside the secret it belongs to; otherwise a merged config could end up with
 * derived_key{1,2}_set == TRUE paired with a secret it was never derived from
 */
START_TEST(test_cfg_server_merge_crypto_passphrase_derived_keys) {
	apr_pool_t *pool = oidc_test_pool_get();
	server_rec *s = oidc_test_request_get()->server;

	oidc_cfg_t *base = oidc_cfg_server_create(pool, s);
	oidc_cfg_t *add = oidc_cfg_server_create(pool, s);

	base->crypto_passphrase.secret1 = "base-secret-01234567890123456789";
	memset(base->crypto_passphrase.derived_key1, 0xAA, OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN);
	base->crypto_passphrase.derived_key1_set = TRUE;

	/* add has no secret1 of its own: base must win "as a whole", including its derived key */
	oidc_cfg_t *merged = (oidc_cfg_t *)oidc_cfg_server_merge(pool, base, add);
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret1_get(merged), "base-secret-01234567890123456789");
	ck_assert_int_eq(merged->crypto_passphrase.derived_key1_set, TRUE);
	ck_assert_int_eq(memcmp(merged->crypto_passphrase.derived_key1, base->crypto_passphrase.derived_key1,
				OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN),
			 0);

	/* now add configures its own secret1: add must win "as a whole", including its (unset) derived key,
	 * not leak base's stale derived_key1_set/derived_key1 paired with add's different secret */
	add->crypto_passphrase.secret1 = "add-secret-012345678901234567890";
	oidc_cfg_t *merged2 = (oidc_cfg_t *)oidc_cfg_server_merge(pool, base, add);
	ck_assert_str_eq(oidc_cfg_crypto_passphrase_secret1_get(merged2), "add-secret-012345678901234567890");
	ck_assert_int_eq(merged2->crypto_passphrase.derived_key1_set, FALSE);
}
END_TEST

/* Cover memoized KDF misses, hits, distinct secrets, and the no-cache fallback. */
START_TEST(test_cfg_crypto_passphrase_derive_keys_cached) {
	apr_pool_t *pool = oidc_test_pool_get();
	apr_hash_t *kdf_cache = apr_hash_make(pool);
	oidc_crypto_passphrase_t cp_ref, cp_miss, cp_hit, cp_other;

	/* reference: the uncached derivation for secret "s1" */
	_oidc_memset(&cp_ref, 0, sizeof(cp_ref));
	cp_ref.secret1 = "kdf-cache-secret-1";
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys(&cp_ref), TRUE);
	ck_assert_int_eq(cp_ref.derived_key1_set, TRUE);

	/* an empty (non-NULL) secret is "not configured": nothing derived, still successful */
	_oidc_memset(&cp_miss, 0, sizeof(cp_miss));
	cp_miss.secret1 = "";
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys_cached(pool, kdf_cache, &cp_miss), TRUE);
	ck_assert_int_eq(cp_miss.derived_key1_set, FALSE);
	ck_assert_int_eq(apr_hash_count(kdf_cache), 0);

	/* cache miss: derives the same key material as the uncached path and populates the cache */
	_oidc_memset(&cp_miss, 0, sizeof(cp_miss));
	cp_miss.secret1 = "kdf-cache-secret-1";
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys_cached(pool, kdf_cache, &cp_miss), TRUE);
	ck_assert_int_eq(cp_miss.derived_key1_set, TRUE);
	ck_assert_int_eq(memcmp(cp_miss.derived_key1, cp_ref.derived_key1, OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN), 0);
	ck_assert_int_eq(apr_hash_count(kdf_cache), 1);

	/* cache hit: poison the cached entry to prove the hit path copies from the cache
	 * rather than re-deriving; secret2 goes through the same (shared) cache */
	unsigned char *entry = apr_hash_get(kdf_cache, "kdf-cache-secret-1", APR_HASH_KEY_STRING);
	ck_assert_ptr_nonnull(entry);
	_oidc_memset(entry, 0xA5, OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN);
	_oidc_memset(&cp_hit, 0, sizeof(cp_hit));
	cp_hit.secret1 = "kdf-cache-secret-1";
	cp_hit.secret2 = "kdf-cache-secret-1";
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys_cached(pool, kdf_cache, &cp_hit), TRUE);
	ck_assert_int_eq(cp_hit.derived_key1_set, TRUE);
	ck_assert_int_eq(cp_hit.derived_key2_set, TRUE);
	ck_assert_int_eq(cp_hit.derived_key1[0], 0xA5);
	ck_assert_int_eq(memcmp(cp_hit.derived_key2, entry, OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN), 0);
	ck_assert_int_eq(apr_hash_count(kdf_cache), 1);

	/* a distinct secret gets its own entry and different key material */
	_oidc_memset(&cp_other, 0, sizeof(cp_other));
	cp_other.secret1 = "kdf-cache-secret-2";
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys_cached(pool, kdf_cache, &cp_other), TRUE);
	ck_assert_int_eq(apr_hash_count(kdf_cache), 2);
	ck_assert_int_ne(memcmp(cp_other.derived_key1, cp_ref.derived_key1, OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN), 0);

	/* kdf_cache == NULL falls back to plain derivation */
	_oidc_memset(&cp_other, 0, sizeof(cp_other));
	cp_other.secret1 = "kdf-cache-secret-1";
	ck_assert_int_eq(oidc_cfg_passphrase_derive_keys_cached(pool, NULL, &cp_other), TRUE);
	ck_assert_int_eq(memcmp(cp_other.derived_key1, cp_ref.derived_key1, OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN), 0);

	/* the cfg-embedded wrappers cover the same paths for a server config; the fixture cfg
	 * is post-config'd so its keys are already derived - reset before re-deriving */
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cfg_crypto_passphrase_secret1_set(cfg, "kdf-cache-secret-1");
	cfg->crypto_passphrase.derived_key1_set = FALSE;
	ck_assert_int_eq(oidc_cfg_crypto_passphrase_derive_keys_cached(pool, kdf_cache, cfg), TRUE);
	ck_assert_int_eq(cfg->crypto_passphrase.derived_key1[0], 0xA5);
	oidc_cfg_crypto_passphrase_secret1_set(cfg, "kdf-cache-secret-2");
	cfg->crypto_passphrase.derived_key1_set = FALSE;
	ck_assert_int_eq(oidc_cfg_crypto_passphrase_derive_keys(cfg), TRUE);
	ck_assert_int_eq(cfg->crypto_passphrase.derived_key1_set, TRUE);
}
END_TEST

START_TEST(test_cfg_child_init) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	/* simply exercise the child_init path; the shm cache impl has no child_init,
	 * so this primarily covers the function's bookkeeping for the refresh mutex */
	oidc_server_child_init(pool, cfg, oidc_test_request_get()->server);
}
END_TEST

/* Cover endpoint-auth validation with and without mTLS permission and private keys. */
START_TEST(test_cfg_valid_endpoint_auth_function) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_cfg_server_create(pool, r->server);
	oidc_valid_function_t valid = NULL;

	/* a freshly created config has no private keys */
	ck_assert_ptr_null(oidc_cfg_private_keys_get(cfg));

	/* no private key, no mutual-TLS: the shared-secret methods only */
	valid = oidc_cfg_get_valid_endpoint_auth_function(cfg, FALSE);
	ck_assert_ptr_nonnull(valid);
	ck_assert_ptr_null(valid(pool, OIDC_ENDPOINT_AUTH_CLIENT_SECRET_BASIC));
	ck_assert_ptr_null(valid(pool, OIDC_ENDPOINT_AUTH_CLIENT_SECRET_POST));
	ck_assert_ptr_nonnull(valid(pool, OIDC_ENDPOINT_AUTH_PRIVATE_KEY_JWT));
	ck_assert_ptr_nonnull(valid(pool, OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH));

	/* no private key, mutual-TLS allowed: tls_client_auth joins them */
	valid = oidc_cfg_get_valid_endpoint_auth_function(cfg, TRUE);
	ck_assert_ptr_null(valid(pool, OIDC_ENDPOINT_AUTH_CLIENT_SECRET_BASIC));
	ck_assert_ptr_null(valid(pool, OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH));
	ck_assert_ptr_nonnull(valid(pool, OIDC_ENDPOINT_AUTH_PRIVATE_KEY_JWT));

	/* with a private key configured, private_key_jwt becomes valid in both */
	cfg->private_keys = apr_array_make(pool, 1, sizeof(oidc_jwk_t *));
	valid = oidc_cfg_get_valid_endpoint_auth_function(cfg, FALSE);
	ck_assert_ptr_null(valid(pool, OIDC_ENDPOINT_AUTH_PRIVATE_KEY_JWT));
	ck_assert_ptr_nonnull(valid(pool, OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH));
	valid = oidc_cfg_get_valid_endpoint_auth_function(cfg, TRUE);
	ck_assert_ptr_null(valid(pool, OIDC_ENDPOINT_AUTH_PRIVATE_KEY_JWT));
	ck_assert_ptr_null(valid(pool, OIDC_ENDPOINT_AUTH_TLS_CLIENT_AUTH));

	/* an unknown method is rejected whatever the combination */
	ck_assert_ptr_nonnull(valid(pool, "no-such-method"));
}
END_TEST

/* the key-list setters bypass the file parsing that the directive handlers do */
START_TEST(test_cfg_provider_set_keys_direct) {
	apr_pool_t *pool = oidc_test_pool_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(pool);
	apr_array_header_t *keys = apr_array_make(pool, 1, sizeof(oidc_jwk_t *));

	ck_assert_ptr_null(oidc_cfg_provider_verify_public_keys_get(provider));
	oidc_cfg_provider_verify_public_keys_set_keys(provider, keys);
	ck_assert_ptr_eq(oidc_cfg_provider_verify_public_keys_get(provider), keys);

	ck_assert_ptr_null(oidc_cfg_provider_client_keys_get(provider));
	oidc_cfg_provider_client_keys_set_keys(provider, keys);
	ck_assert_ptr_eq(oidc_cfg_provider_client_keys_get(provider), keys);
}
END_TEST

void oidc_test_cfg_core(Suite *s) {
	TCase *core = oidc_test_tcase(s, "core", 0);

	tcase_add_test(core, test_cmd_provider_token_endpoint_auth_set);
	tcase_add_test(core, test_cfg_provider_merge_endpoint_auth_pair);
	tcase_add_test(core, test_cfg_server_merge_every_member);
	tcase_add_test(core, test_cfg_dir_merge_every_member);
	tcase_add_test(core, test_cmd_provider_token_endpoint_auth_no_private_keys);
#ifdef USE_MEMCACHE
	tcase_add_test(core, test_cfg_cache_connections_ttl);
#endif
	tcase_add_test(core, test_cmd_cookie_same_site);
	tcase_add_test(core, test_cmd_oauth_verify_shared_keys);
	tcase_add_test(core, test_cmd_oauth_decrypt_shared_keys);
	tcase_add_test(core, test_cmd_crypto_passphrase);
	tcase_add_test(core, test_cmd_crypto_passphrase_exec);
	tcase_add_test(core, test_cmd_provider_passphrase_exec);
	tcase_add_test(core, test_cmd_outgoing_proxy);
	tcase_add_test(core, test_cmd_cookie_domain);
	tcase_add_test(core, test_cmd_session_inactivity_timeout);
	tcase_add_test(core, test_cmd_public_keys);
	tcase_add_test(core, test_cmd_remote_user_claim);
	tcase_add_test(core, test_cmd_claim_prefix);
	tcase_add_test(core, test_cmd_max_number_of_state_cookies);
	tcase_add_test(core, test_cmd_x_forwarded_headers);
	tcase_add_test(core, test_cmd_state_input_headers);
	tcase_add_test(core, test_cmd_post_preserve_templates);
	tcase_add_test(core, test_cmd_ca_bundle_path);
	tcase_add_test(core, test_cmd_cookie_http_only);
	tcase_add_test(core, test_cmd_debug_mask_secrets);
	tcase_add_test(core, test_cmd_session_cache_fallback_to_cookie);
	tcase_add_test(core, test_cmd_claim_delimiter);
	tcase_add_test(core, test_cmd_metrics_path);
	tcase_add_test(core, test_cmd_logout_x_frame_options);
	tcase_add_test(core, test_cmd_state_timeout);
	tcase_add_test(core, test_cmd_session_cookie_chunk_size);
	tcase_add_test(core, test_cmd_provider_metadata_refresh_interval);
	tcase_add_test(core, test_cmd_white_black_redirect_url_hashes);
	tcase_add_test(core, test_cmd_redirect_and_slo_urls);
	tcase_add_test(core, test_cmd_http_timeout_long_short);
	tcase_add_test(core, test_cfg_server_merge_and_merged_get);
	tcase_add_test(core, test_cfg_oauth_merge_introspection_key_pwd);
	tcase_add_test(core, test_cfg_server_merge_crypto_passphrase_derived_keys);
	tcase_add_test(core, test_cfg_crypto_passphrase_derive_keys_cached);
	tcase_add_test(core, test_cfg_child_init);
	tcase_add_test(core, test_cfg_valid_endpoint_auth_function);
	tcase_add_test(core, test_cfg_provider_set_keys_direct);
}
