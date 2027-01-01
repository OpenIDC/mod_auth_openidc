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

#ifndef _MOD_AUTH_OPENIDC_CFG_CFG_INT_H_
#define _MOD_AUTH_OPENIDC_CFG_CFG_INT_H_

#include "cfg/cfg.h"
#include "cfg/oauth.h"
#include "cfg/provider.h"

#include <apr_hash.h>
#include <apr_tables.h>

/*
 * pick the "add" pointer if non-NULL, otherwise fall back to "base"; the canonical helper for
 * "add wins when set" server/vhost config merging, shared by all merge functions under cfg/
 */
static inline void *_oidc_cfg_merge_ptr(const void *add, const void *base) {
	return (void *)(add != NULL ? add : base);
}

/*
 * pick the "add" int if it was explicitly configured, otherwise fall back to "base"
 */
static inline int _oidc_cfg_merge_pos_int(int add, int base) {
	return add != OIDC_CONFIG_POS_INT_UNSET ? add : base;
}

/*
 * pick the "add" timeout if it was explicitly configured, otherwise fall back to "base"
 */
static inline apr_interval_time_t _oidc_cfg_merge_timeout(apr_interval_time_t add, apr_interval_time_t base) {
	return add != OIDC_CONFIG_POS_TIMEOUT_UNSET ? add : base;
}

/*
 * Generate cache struct members and create/merge logic from these lists. Optional backends add
 * members through guarded sub-macros because macro bodies cannot contain conditionals.
 */
#ifdef USE_MEMCACHE
#define OIDC_CACHE_CFG_MEMCACHE_MEMBERS(PTR, INT, TIMEOUT)                                                             \
	/* cache_type= memcache: list of memcache host/port servers to use */                                          \
	PTR(char *, memcache_servers)                                                                                  \
	/* cache_type= memcache: minimum number of connections to each memcache server per process*/                   \
	INT(int, memcache_min)                                                                                         \
	/* cache_type= memcache: soft maximum number of connections to each memcache server per process */             \
	INT(int, memcache_smax)                                                                                        \
	/* cache_type= memcache: hard maximum number of connections to each memcache server per process */             \
	INT(int, memcache_hmax)                                                                                        \
	/* cache_type= memcache: maximum time in microseconds a connection to a memcache server can be idle before     \
	 * being closed */                                                                                             \
	TIMEOUT(memcache_ttl)
#else
#define OIDC_CACHE_CFG_MEMCACHE_MEMBERS(PTR, INT, TIMEOUT)
#endif

#ifdef USE_LIBHIREDIS
#define OIDC_CACHE_CFG_REDIS_MEMBERS(PTR, INT, TIMEOUT)                                                                \
	/* cache_type= redis: Redis host/port server to use */                                                         \
	PTR(char *, redis_server)                                                                                      \
	PTR(char *, redis_username)                                                                                    \
	PTR(char *, redis_password)                                                                                    \
	INT(int, redis_database)                                                                                       \
	INT(int, redis_connect_timeout)                                                                                \
	INT(int, redis_keepalive)                                                                                      \
	INT(int, redis_timeout)
#else
#define OIDC_CACHE_CFG_REDIS_MEMBERS(PTR, INT, TIMEOUT)
#endif

#define OIDC_CACHE_CFG_SIMPLE_MEMBERS(PTR, INT, TIMEOUT)                                                               \
	/* encrypt the stored values */                                                                                \
	INT(int, encrypt)                                                                                              \
	/* shm: size of the segment (max number of cached entries) and max size in bytes of one entry */               \
	INT(int, shm_size_max)                                                                                         \
	INT(int, shm_entry_size_max)                                                                                   \
	/* file: directory holding the cache files (OS default like "/tmp" if unset) + clean interval */               \
	PTR(char *, file_dir)                                                                                          \
	INT(int, file_clean_interval)                                                                                  \
	OIDC_CACHE_CFG_MEMCACHE_MEMBERS(PTR, INT, TIMEOUT)                                                             \
	OIDC_CACHE_CFG_REDIS_MEMBERS(PTR, INT, TIMEOUT)

#define OIDC_CACHE_M_DECL(type, name) type name;
#define OIDC_CACHE_M_DECL_TIMEOUT(name) apr_interval_time_t name;

struct oidc_cfg_cache_t {

	/* pointer to cache functions */
	oidc_cache_t *impl;

	/* implementation specific config context */
	void *cfg;

	OIDC_CACHE_CFG_SIMPLE_MEMBERS(OIDC_CACHE_M_DECL, OIDC_CACHE_M_DECL, OIDC_CACHE_M_DECL_TIMEOUT)
};

/* Generate declaration, initialization, and merge logic for simple server members. */
#define OIDC_SVR_CFG_SIMPLE_MEMBERS(PTR, INT)                                                                          \
	/* the redirect URI as configured with the OpenID Connect OP's that we talk to */                              \
	PTR(char *, redirect_uri)                                                                                      \
	/* (optional) default URL for 3rd-party initiated SSO */                                                       \
	PTR(char *, default_sso_url)                                                                                   \
	/* (optional) default URL to go to after logout */                                                             \
	PTR(char *, default_slo_url)                                                                                   \
	/* OIDCPreservePostTemplates: the files of the templates to preserve and to restore POST data */               \
	PTR(char *, post_preserve_template)                                                                            \
	PTR(char *, post_restore_template)                                                                             \
	/* and what is in them, read when the directive is and so kept for each (virtual) host */                      \
	PTR(char *, post_preserve_template_contents)                                                                   \
	PTR(char *, post_restore_template_contents)                                                                    \
	/* type of session management/storage */                                                                       \
	INT(session_type)                                                                                              \
	/* whether secrets/tokens are masked in the debug log */                                                       \
	INT(debug_mask_secrets)                                                                                        \
	INT(session_cache_fallback_to_cookie)                                                                          \
	/* session cookie or persistent cookie */                                                                      \
	INT(persistent_session_cookie)                                                                                 \
	/* store the id_token in the session */                                                                        \
	INT(store_id_token)                                                                                            \
	/* session cookie chunk size */                                                                                \
	INT(session_cookie_chunk_size)                                                                                 \
	PTR(char *, cookie_domain)                                                                                     \
	INT(cookie_http_only)                                                                                          \
	/* samesite cookie settings */                                                                                 \
	INT(cookie_same_site_session)                                                                                  \
	INT(cookie_same_site_state)                                                                                    \
	INT(cookie_same_site_discovery_csrf)                                                                           \
	INT(state_timeout)                                                                                             \
	INT(max_number_of_state_cookies)                                                                               \
	INT(delete_oldest_state_cookies)                                                                               \
	INT(state_input_headers)                                                                                       \
	INT(session_inactivity_timeout)                                                                                \
	INT(provider_metadata_refresh_interval)                                                                        \
	PTR(char *, claim_delimiter)                                                                                   \
	PTR(char *, claim_prefix)                                                                                      \
	PTR(char *, ca_bundle_path)                                                                                    \
	PTR(char *, logout_x_frame_options)                                                                            \
	INT(x_forwarded_headers)                                                                                       \
	INT(action_on_userinfo_error)                                                                                  \
	INT(trace_parent)                                                                                              \
	PTR(char *, metrics_path)                                                                                      \
	INT(metrics_cache_storage_interval)                                                                            \
	INT(metrics_cache_json_max)                                                                                    \
	INT(dpop_api_enabled)                                                                                          \
	/* directory that holds the provider & client metadata files */                                                \
	PTR(char *, metadata_dir)

#define OIDC_SVR_M_DECL_PTR(type, name) type name;
#define OIDC_SVR_M_DECL_INT(name) int name;

struct oidc_cfg_t {

	server_rec *svr;

	OIDC_SVR_CFG_SIMPLE_MEMBERS(OIDC_SVR_M_DECL_PTR, OIDC_SVR_M_DECL_INT)
	/* secret key(s) used for encryption */
	oidc_crypto_passphrase_t crypto_passphrase;

	/* pointer to the cache implementation */
	struct oidc_cfg_cache_t cache;
	/* a pointer to the (single) provider that we connect to */
	/* NB: if metadata_dir is set, these settings will function as defaults for the metadata read from there) */
	oidc_provider_t *provider;
	/* a pointer to the oauth server settings */
	oidc_oauth_t *oauth;

	oidc_http_timeout_t http_timeout_long;
	oidc_http_timeout_t http_timeout_short;
	oidc_http_outgoing_proxy_t outgoing_proxy;

	oidc_remote_user_claim_t remote_user_claim;

	/* public keys in JWK format, used by parters for encrypting JWTs sent to us */
	apr_array_header_t *public_keys;
	/* private keys in JWK format used for decrypting encrypted JWTs sent to us */
	apr_array_header_t *private_keys;

	apr_hash_t *black_listed_claims;
	apr_hash_t *white_listed_claims;
	oidc_apr_expr_t *filter_claims_expr;

	apr_hash_t *info_hook_data;
	apr_hash_t *redirect_urls_allowed;
	apr_hash_t *discover_issuers_allowed;

	apr_hash_t *metrics_hook_data;

	/* indicates whether this is a derived config, merged from a base one */
	unsigned int merged;
	/* Distinguish an inherited redirect URI from one that declares RP intent on this vhost. */
	unsigned int redirect_uri_inherited;
};

/*
 * The provider, OAuth and directory members are declared here, beside the server and cache ones,
 * rather than in their own files: test/test_cfg_core.c walks the same lists to check that every member
 * merges, so a member added to a list is checked without the test having to know about it.
 */

/*
 * Generate the declaration, initialization, and merge logic for simple provider members.
 * Members needing grouped or deep-copy handling remain explicit below.
 */
#define OIDC_PROVIDER_CFG_SIMPLE_MEMBERS(PTR, INT)                                                                     \
	PTR(char *, metadata_url)                                                                                      \
	PTR(char *, issuer)                                                                                            \
	PTR(char *, authorization_endpoint_url)                                                                        \
	PTR(char *, token_endpoint_url)                                                                                \
	PTR(char *, token_endpoint_auth)                                                                               \
	PTR(char *, token_endpoint_auth_alg)                                                                           \
	PTR(char *, token_endpoint_params)                                                                             \
	PTR(char *, userinfo_endpoint_url)                                                                             \
	PTR(char *, revocation_endpoint_url)                                                                           \
	PTR(char *, registration_endpoint_url)                                                                         \
	PTR(char *, pushed_authorization_request_endpoint_url)                                                         \
	PTR(char *, check_session_iframe)                                                                              \
	PTR(char *, end_session_endpoint)                                                                              \
	PTR(char *, client_id)                                                                                         \
	PTR(char *, client_secret)                                                                                     \
	PTR(char *, token_endpoint_tls_client_key)                                                                     \
	PTR(char *, token_endpoint_tls_client_key_pwd)                                                                 \
	PTR(char *, token_endpoint_tls_client_cert)                                                                    \
	PTR(char *, client_name)                                                                                       \
	PTR(char *, client_contact)                                                                                    \
	PTR(char *, registration_token)                                                                                \
	PTR(char *, registration_endpoint_json)                                                                        \
	PTR(char *, scope)                                                                                             \
	PTR(char *, response_type)                                                                                     \
	PTR(char *, response_mode)                                                                                     \
	PTR(char *, auth_request_params)                                                                               \
	PTR(char *, logout_request_params)                                                                             \
	PTR(char *, client_jwks_uri)                                                                                   \
	PTR(char *, id_token_signed_response_alg)                                                                      \
	PTR(char *, id_token_encrypted_response_alg)                                                                   \
	PTR(char *, id_token_encrypted_response_enc)                                                                   \
	PTR(char *, userinfo_signed_response_alg)                                                                      \
	PTR(char *, userinfo_encrypted_response_alg)                                                                   \
	PTR(char *, userinfo_encrypted_response_enc)                                                                   \
	PTR(char *, request_object)                                                                                    \
	PTR(const char *, pkce)                                                                                        \
	PTR(apr_array_header_t *, id_token_aud_values)                                                                 \
	INT(int, backchannel_logout_supported)                                                                         \
	INT(int, ssl_validate_server)                                                                                  \
	INT(int, validate_issuer)                                                                                      \
	INT(int, idtoken_iat_slack)                                                                                    \
	INT(int, session_max_duration)                                                                                 \
	INT(oidc_dpop_mode_t, dpop_mode)                                                                               \
	INT(oidc_cert_bound_tokens_t, cert_bound_tokens)                                                               \
	INT(int, dpop_supported)                                                                                       \
	INT(int, userinfo_refresh_interval)                                                                            \
	INT(oidc_userinfo_token_method_t, userinfo_token_method)                                                       \
	INT(oidc_auth_request_method_t, auth_request_method)                                                           \
	INT(oidc_profile_t, profile)                                                                                   \
	INT(oidc_endpoint_auth_aud_t, token_endpoint_auth_aud)                                                         \
	INT(int, response_require_iss)

#define OIDC_PROVIDER_M_DECL(type, name) type name;

struct oidc_provider_t {
	OIDC_PROVIDER_CFG_SIMPLE_MEMBERS(OIDC_PROVIDER_M_DECL, OIDC_PROVIDER_M_DECL)
	/* grouped: uri/signed_uri/refresh_interval merge individually, jwk_list is deep-copied */
	oidc_jwks_uri_t jwks_uri;
	/* deep-copied on merge */
	apr_array_header_t *verify_public_keys;
	apr_array_header_t *client_keys;
};

/*
 * Generate the declaration, initialization, and merge logic for simple OAuth members. Members
 * with special ownership or merge rules remain explicit below.
 */
#define OIDC_OAUTH_CFG_SIMPLE_MEMBERS(PTR, INT)                                                                        \
	PTR(char *, metadata_url)                                                                                      \
	PTR(char *, verify_jwks_uri)                                                                                   \
	PTR(apr_array_header_t *, verify_aud_values)                                                                   \
	PTR(char *, verify_issuer)                                                                                     \
	PTR(apr_hash_t *, verify_shared_keys)                                                                          \
	PTR(apr_hash_t *, decrypt_shared_keys)                                                                         \
	PTR(char *, client_id)                                                                                         \
	PTR(char *, client_secret)                                                                                     \
	PTR(char *, introspection_endpoint_url)                                                                        \
	INT(introspection_endpoint_method)                                                                             \
	PTR(char *, introspection_token_param_name)                                                                    \
	PTR(char *, introspection_endpoint_params)                                                                     \
	PTR(char *, introspection_endpoint_auth)                                                                       \
	PTR(char *, introspection_endpoint_auth_alg)                                                                   \
	PTR(char *, introspection_endpoint_auth_aud)                                                                   \
	PTR(const char *, introspection_client_auth_bearer_token)                                                      \
	PTR(char *, introspection_endpoint_tls_client_key)                                                             \
	PTR(char *, introspection_endpoint_tls_client_key_pwd)                                                         \
	PTR(char *, introspection_endpoint_tls_client_cert)                                                            \
	INT(ssl_validate_server)

#define OIDC_OAUTH_M_DECL_PTR(type, name) type name;
#define OIDC_OAUTH_M_DECL_INT(name) int name;

struct oidc_oauth_t {

	OIDC_OAUTH_CFG_SIMPLE_MEMBERS(OIDC_OAUTH_M_DECL_PTR, OIDC_OAUTH_M_DECL_INT)

	/* special semantics, handled by hand in create/merge: deep-copied on merge */
	apr_array_header_t *verify_public_keys;
	/* grouped: set/merged together with the format/required members below */
	char *introspection_token_expiry_claim_name;
	oidc_oauth_introspection_token_expiry_claim_format_t introspection_token_expiry_claim_format;
	oidc_oauth_introspection_token_expiry_claim_required_t introspection_token_expiry_claim_required;
	/* grouped: claim_name/reg_exp/replace are set/merged together */
	oidc_remote_user_claim_t remote_user_claim;
};

/*
 * "unset" sentinel for the INT_OFF members below: the standard OIDC_CONFIG_POS_INT_UNSET (-1)
 * cannot be used since -1 is a valid configured value for those directives
 */
#define OIDC_DIR_INT_OFF_UNSET -2

/*
 * directory related configuration
 */
/*
 * Generate declaration, initialization, and merge logic for simple directory members;
 * INT_OFF members are integers for which -1 is a valid configured value, e.g. to switch a
 * feature off in a location nested in one that enables it, so they use OIDC_DIR_INT_OFF_UNSET
 */
#define OIDC_DIR_CFG_SIMPLE_MEMBERS(PTR, INT, INT_OFF)                                                                 \
	PTR(char *, discover_url)                                                                                      \
	PTR(char *, cookie_path)                                                                                       \
	PTR(char *, cookie)                                                                                            \
	PTR(char *, authn_header)                                                                                      \
	PTR(char *, unauthz_arg)                                                                                       \
	PTR(apr_array_header_t *, pass_cookies)                                                                        \
	PTR(apr_array_header_t *, strip_cookies)                                                                       \
	PTR(oidc_apr_expr_t *, path_auth_request_expr)                                                                 \
	PTR(oidc_apr_expr_t *, path_scope_expr)                                                                        \
	PTR(oidc_apr_expr_t *, unauth_expression)                                                                      \
	PTR(oidc_apr_expr_t *, userinfo_claims_expr)                                                                   \
	PTR(char *, state_cookie_prefix)                                                                               \
	PTR(apr_array_header_t *, pass_userinfo_as)                                                                    \
	INT(unauth_action)                                                                                             \
	INT(unauthz_action)                                                                                            \
	INT(pass_info_in)                                                                                              \
	INT(pass_info_encoding)                                                                                        \
	INT(oauth_accept_token_in)                                                                                     \
	INT(preserve_post)                                                                                             \
	INT(pass_access_token)                                                                                         \
	INT(pass_refresh_token)                                                                                        \
	INT(action_on_error_refresh)                                                                                   \
	INT(pass_idtoken_as)                                                                                           \
	INT_OFF(oauth_token_introspect_interval)                                                                       \
	INT_OFF(refresh_access_token_before_expiry)                                                                    \
	INT_OFF(refresh_access_token_interval)

#define OIDC_DIR_M_DECL_PTR(type, name) type name;
#define OIDC_DIR_M_DECL_INT(name) int name;
#define OIDC_DIR_M_DECL_INT_OFF(name) int name;

struct oidc_dir_cfg_t {
	OIDC_DIR_CFG_SIMPLE_MEMBERS(OIDC_DIR_M_DECL_PTR, OIDC_DIR_M_DECL_INT, OIDC_DIR_M_DECL_INT_OFF)
	/* special: created as an (empty) hash, merged on entry count */
	apr_hash_t *oauth_accept_token_options;
};

#define OIDC_CONFIG_DIR_RV(cmd, rv)                                                                                    \
	rv != NULL ? apr_psprintf(cmd->pool, "Invalid value for directive '%s': %s", cmd->directive->directive, rv)    \
		   : NULL

/* Generate server accessor bodies declared in cfg.h. */
#define OIDC_CFG_MEMBER_FUNC_GET(member, type)                                                                         \
	type oidc_cfg_##member##_get(const oidc_cfg_t *cfg) {                                                          \
		return cfg->member;                                                                                    \
	}

#define OIDC_CFG_MEMBER_FUNC_SET_STR(member)                                                                           \
	const char *oidc_cmd_##member##_set(cmd_parms *cmd, void *ptr, const char *arg) {                              \
		oidc_cfg_t *cfg =                                                                                      \
		    (oidc_cfg_t *)ap_get_module_config(cmd->server->module_config, &auth_openidc_module);              \
		cfg->member = apr_pstrdup(cmd->pool, arg);                                                             \
		return NULL;                                                                                           \
	}

#define OIDC_CFG_MEMBER_FUNC_SET_VALID(member, fvalid)                                                                 \
	const char *oidc_cmd_##member##_set(cmd_parms *cmd, void *ptr, const char *arg) {                              \
		oidc_cfg_t *cfg =                                                                                      \
		    (oidc_cfg_t *)ap_get_module_config(cmd->server->module_config, &auth_openidc_module);              \
		const char *rv = fvalid(cmd->pool, arg);                                                               \
		if (rv == NULL)                                                                                        \
			cfg->member = apr_pstrdup(cmd->pool, arg);                                                     \
		return OIDC_CONFIG_DIR_RV(cmd, rv);                                                                    \
	}

#define OIDC_CFG_MEMBER_FUNCS_VALID_STR(member, fvalid)                                                                \
	OIDC_CFG_MEMBER_FUNC_SET_VALID(member, fvalid)                                                                 \
                                                                                                                       \
	OIDC_CFG_MEMBER_FUNC_GET(member, const char *)

#define OIDC_CFG_MEMBER_FUNC_TYPE_GET(member, type, def_val)                                                           \
	type oidc_cfg_##member##_get(const oidc_cfg_t *cfg) {                                                          \
		if (cfg->member == OIDC_CONFIG_POS_INT_UNSET)                                                          \
			return def_val;                                                                                \
		return cfg->member;                                                                                    \
	}

#define OIDC_CFG_MEMBER_FUNCS_INT_RANGE(member, fparse, min, max, def_val)                                             \
	const char *oidc_cmd_##member##_set(cmd_parms *cmd, void *ptr, const char *arg) {                              \
		oidc_cfg_t *cfg =                                                                                      \
		    (oidc_cfg_t *)ap_get_module_config(cmd->server->module_config, &auth_openidc_module);              \
		int v = -1;                                                                                            \
		const char *rv = fparse(cmd->pool, arg, &v, min, max);                                                 \
		if (rv == NULL)                                                                                        \
			cfg->member = v;                                                                               \
		return OIDC_CONFIG_DIR_RV(cmd, rv);                                                                    \
	}                                                                                                              \
                                                                                                                       \
	OIDC_CFG_MEMBER_FUNC_TYPE_GET(member, int, def_val)

#define OIDC_CFG_MEMBER_FUNCS_INT(member, min, max, def_val)                                                           \
	OIDC_CFG_MEMBER_FUNCS_INT_RANGE(member, oidc_cfg_parse_int_min_max, min, max, def_val)

#define OIDC_CFG_MEMBER_FUNCS_INT_OR_ZERO(member, min, max, def_val)                                                   \
	OIDC_CFG_MEMBER_FUNCS_INT_RANGE(member, oidc_cfg_parse_int_min_max_or_zero, min, max, def_val)

#define OIDC_CFG_MEMBER_FUNCS_BOOL(member, def_val)                                                                    \
	const char *oidc_cmd_##member##_set(cmd_parms *cmd, void *ptr, const char *arg) {                              \
		oidc_cfg_t *cfg =                                                                                      \
		    (oidc_cfg_t *)ap_get_module_config(cmd->server->module_config, &auth_openidc_module);              \
		int v = -1;                                                                                            \
		const char *rv = oidc_cfg_parse_boolean(cmd->pool, arg, &v);                                           \
		if (rv == NULL)                                                                                        \
			cfg->member = v;                                                                               \
		return OIDC_CONFIG_DIR_RV(cmd, rv);                                                                    \
	}                                                                                                              \
                                                                                                                       \
	OIDC_CFG_MEMBER_FUNC_TYPE_GET(member, int, def_val)

#define OIDC_CFG_MEMBER_FUNCS_STR_DEF(member, def_val)                                                                 \
	OIDC_CFG_MEMBER_FUNC_SET_STR(member)                                                                           \
                                                                                                                       \
	const char *oidc_cfg_##member##_get(const oidc_cfg_t *cfg) {                                                   \
		return (cfg->member != NULL) ? cfg->member : def_val;                                                  \
	}

/* the vocabulary that the module registered, NULL before it did */
const oidc_cfg_vocabulary_t *oidc_cfg_vocabulary_get(void);
/* the error for a directive whose values the module did not register */
#define OIDC_CFG_VOCABULARY_MISSING "the module did not register the values of this directive"

#endif // _MOD_AUTH_OPENIDC_CFG_CFG_INT_H_
