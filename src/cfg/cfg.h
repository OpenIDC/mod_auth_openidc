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

#ifndef _MOD_AUTH_OPENIDC_CFG_CFG_H_
#define _MOD_AUTH_OPENIDC_CFG_CFG_H_

#include "const.h" // for the PACKAGE_* defines
#include <http_config.h>
#include <http_core.h>
#include <httpd.h>

#include "types.h"

/* names of the OIDC* configuration directives */
#include "cfg/directives.h"

#define OIDC_CONFIG_POS_INT_UNSET -1
/* -1 might be used for unlimited timeout */
#define OIDC_CONFIG_POS_TIMEOUT_UNSET ((apr_interval_time_t) - 2)

typedef enum {
	OIDC_STATE_INPUT_HEADERS_NONE = 0,
	OIDC_STATE_INPUT_HEADERS_USER_AGENT = 1,
	OIDC_STATE_INPUT_HEADERS_X_FORWARDED_FOR = 2
} oidc_state_input_hdrs_t;

typedef enum {
	OIDC_HDR_NONE = 0,
	OIDC_HDR_X_FORWARDED_HOST = 1,
	OIDC_HDR_X_FORWARDED_PORT = 2,
	OIDC_HDR_X_FORWARDED_PROTO = 4,
	OIDC_HDR_FORWARDED = 8
} oidc_hdr_x_forwarded_t;

typedef enum {
	OIDC_TRACE_PARENT_OFF = 0,
	OIDC_TRACE_PARENT_PROPAGATE = 1,
	OIDC_TRACE_PARENT_GENERATE = 2
} oidc_trace_parent_t;

typedef enum {
	OIDC_SAMESITE_COOKIE_DISABLED = 0,
	OIDC_SAMESITE_COOKIE_NONE = 1,
	OIDC_SAMESITE_COOKIE_LAX = 2,
	OIDC_SAMESITE_COOKIE_STRICT = 3
} oidc_samesite_cookie_t;

#define OIDC_ERROR_ENVVAR "OIDC_ERROR"
#define OIDC_ERROR_DESC_ENVVAR "OIDC_ERROR_DESC"

#define OIDC_HOOK_INFO_TIMESTAMP "iat"
#define OIDC_HOOK_INFO_ACCESS_TOKEN "access_token"
#define OIDC_HOOK_INFO_ACCESS_TOKEN_TYPE "access_token_type"
#define OIDC_HOOK_INFO_ACCESS_TOKEN_EXP "access_token_expires"
#define OIDC_HOOK_INFO_ID_TOKEN_HINT "id_token_hint"
#define OIDC_HOOK_INFO_ID_TOKEN "id_token"
#define OIDC_HOOK_INFO_USER_INFO "userinfo"
#define OIDC_HOOK_INFO_SESSION "session"
#define OIDC_HOOK_INFO_SESSION_STATE "state"
#define OIDC_HOOK_INFO_SESSION_UUID "uuid"
#define OIDC_HOOK_INFO_SESSION_EXP "exp"
#define OIDC_HOOK_INFO_SESSION_TIMEOUT "timeout"
#define OIDC_HOOK_INFO_SESSION_REMOTE_USER "remote_user"
#define OIDC_HOOK_INFO_REFRESH_TOKEN "refresh_token"

#define OIDC_HTML_ERROR_TEMPLATE_DEPRECATED "deprecated"

typedef struct oidc_apr_expr_t {
	ap_expr_info_t *expr;
	char *str;
} oidc_apr_expr_t;

#define OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN 32

typedef struct oidc_crypto_passphrase_t {
	const char *secret1;
	const char *secret2;
	/* PBKDF2-stretched key material derived from secret{1,2}, computed once at post_config
	 * time (see oidc_cfg_crypto_passphrase_post_config); *_set indicates the corresponding
	 * secret was non-NULL and the derived key is valid to use */
	unsigned char derived_key1[OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN];
	apr_byte_t derived_key1_set;
	unsigned char derived_key2[OIDC_CRYPTO_PASSPHRASE_DERIVED_KEY_LEN];
	apr_byte_t derived_key2_set;
} oidc_crypto_passphrase_t;

typedef struct oidc_remote_user_claim_t {
	const char *claim_name;
	const char *reg_exp;
	const char *replace;
} oidc_remote_user_claim_t;

typedef enum {
	/* pass userinfo as individual claims in headers (default) */
	OIDC_PASS_USERINFO_AS_CLAIMS = 1,
	/* pass userinfo payload as JSON object in header */
	OIDC_PASS_USERINFO_AS_JSON_OBJECT = 2,
	/* pass userinfo as a JWT in header (when returned as a JWT) */
	OIDC_PASS_USERINFO_AS_JWT = 4,
	/* pass as re-signed JWT including id_token claims */
	OIDC_PASS_USERINFO_AS_SIGNED_JWT = 8
} oidc_pass_userinfo_enum_t;

typedef struct oidc_pass_user_info_as_t {
	oidc_pass_userinfo_enum_t type;
	char *name;
} oidc_pass_user_info_as_t;

/* actions to be taken on access token / userinfo refresh error */
typedef enum { OIDC_ON_ERROR_502 = 0, OIDC_ON_ERROR_LOGOUT = 1, OIDC_ON_ERROR_AUTH = 2 } oidc_on_error_action_t;

/* value that indicates to use server-side cache based session tracking */
#define OIDC_SESSION_TYPE_SERVER_CACHE 0
/* value that indicates to use client cookie based session tracking */
#define OIDC_SESSION_TYPE_CLIENT_COOKIE 1

/* the AuthType values that the module handles */
#define OIDC_AUTH_TYPE_OPENID_CONNECT "openid-connect"
#define OIDC_AUTH_TYPE_OPENID_OAUTH20 "oauth20"
#define OIDC_AUTH_TYPE_OPENID_BOTH "auth-openidc"

/* the timeouts and retries of the outgoing HTTP calls of one kind, as configured */
struct oidc_http_timeout_t {
	int request_timeout; // in seconds
	int connect_timeout; // in seconds
	int retries;
	int retry_interval; // in milliseconds
};

/* the proxy for outgoing HTTP calls, as configured; auth_type is the CURLAUTH_* value of the configured name */
struct oidc_http_outgoing_proxy_t {
	const char *host_port;
	const char *username_password;
	unsigned long auth_type;
};

/*
 * the values of a few directives are implemented by the layers above the configuration: the cache backends of
 * OIDCCacheType, the classes of OIDCMetricsData and the proxy authentication types of OIDCOutgoingProxy; the module
 * registers how to look them up when it is loaded, before any directive is read, so that the configuration
 * validates and resolves them without depending on those layers
 */
typedef struct oidc_cfg_vocabulary_t {
	/* the names of the cache backends, NULL-terminated, and the backend of a name */
	const char *const *(*cache_backend_names)(apr_pool_t *pool);
	oidc_cache_t *(*cache_backend_get)(const char *name);
	/* whether a name is a metrics class, with the names of all classes in valid_names when it is not */
	apr_byte_t (*metrics_is_valid_classname)(apr_pool_t *pool, const char *name, char **valid_names);
	/* the names of the proxy authentication types, NULL-terminated, and the type of a name */
	const char *const *(*proxy_auth_options)(void);
	unsigned long (*proxy_s2auth)(const char *name);
} oidc_cfg_vocabulary_t;

void oidc_cfg_vocabulary_register(const oidc_cfg_vocabulary_t *vocabulary);

#define OIDC_CFG_OPTIONS_SIZE(options) ((int)(sizeof(options) / sizeof(oidc_cfg_option_t)))

const char *oidc_cfg_remote_user_claim_name_get(const oidc_cfg_t *cfg);

int oidc_cfg_merged_get(const oidc_cfg_t *cfg);
/* whether OIDCRedirectURI was inherited from the base server instead of set on this server itself */
int oidc_cfg_redirect_uri_inherited_get(const oidc_cfg_t *cfg);

void *oidc_cfg_server_create(apr_pool_t *pool, server_rec *s);
void *oidc_cfg_server_merge(apr_pool_t *pool, void *BASE, void *ADD);
oidc_cfg_t *oidc_cfg_request_view(apr_pool_t *pool, const oidc_cfg_t *cfg);
apr_byte_t oidc_cfg_server_destroy(apr_pool_t *pool, server_rec *s, oidc_cfg_t *cfg);
const char *oidc_cfg_string_list_add(apr_pool_t *pool, apr_array_header_t **list, const char *arg);
const char *oidc_cfg_endpoint_auth_set(apr_pool_t *pool, const oidc_cfg_t *cfg, const char *arg, char **auth,
				       char **alg);
void oidc_cfg_crypto_passphrase_secret1_set(oidc_cfg_t *cfg, const char *secret);
apr_byte_t oidc_cfg_passphrase_derive_keys(oidc_crypto_passphrase_t *cp);
apr_byte_t oidc_cfg_crypto_passphrase_derive_keys(oidc_cfg_t *cfg);
apr_byte_t oidc_cfg_passphrase_derive_keys_cached(apr_pool_t *pool, apr_hash_t *kdf_cache,
						  oidc_crypto_passphrase_t *cp);
apr_byte_t oidc_cfg_crypto_passphrase_derive_keys_cached(apr_pool_t *pool, apr_hash_t *kdf_cache, oidc_cfg_t *cfg);

/*
 * The server-wide directives: for each the handler that cfg/cmds.c puts in the command table
 * (oidc_cmd_<member>_set) and the getter of its value (oidc_cfg_<member>_get). The bodies of most
 * are generated in cfg.c by a line that starts with OIDC_CFG_MEMBER_FUNC and names the member;
 * where there is a default, it is the last argument of that line.
 */

/* OIDCPublicKeyFiles */
const char *oidc_cmd_public_keys_set(cmd_parms *cmd, void *ptr, const char *arg);
const apr_array_header_t *oidc_cfg_public_keys_get(const oidc_cfg_t *cfg);

/* OIDCPrivateKeyFiles */
const char *oidc_cmd_private_keys_set(cmd_parms *cmd, void *ptr, const char *arg);
const apr_array_header_t *oidc_cfg_private_keys_get(const oidc_cfg_t *cfg);

/* OIDCRedirectURI */
const char *oidc_cmd_redirect_uri_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_redirect_uri_get(const oidc_cfg_t *cfg);

/* OIDCDefaultURL */
const char *oidc_cmd_default_sso_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_default_sso_url_get(const oidc_cfg_t *cfg);

/* OIDCDefaultLoggedOutURL */
const char *oidc_cmd_default_slo_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_default_slo_url_get(const oidc_cfg_t *cfg);

/* OIDCCookieDomain */
const char *oidc_cmd_cookie_domain_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_cookie_domain_get(const oidc_cfg_t *cfg);

/* OIDCCookieHTTPOnly */
const char *oidc_cmd_cookie_http_only_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_cookie_http_only_get(const oidc_cfg_t *cfg);

/* OIDCCookieSameSite: for the session cookie, the state cookie and the discovery CSRF cookie */
const char *oidc_cmd_cookie_same_site_session_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2,
						  const char *arg3);
oidc_samesite_cookie_t oidc_cfg_cookie_same_site_session_get(const oidc_cfg_t *cfg);
oidc_samesite_cookie_t oidc_cfg_cookie_same_site_state_get(const oidc_cfg_t *cfg);
oidc_samesite_cookie_t oidc_cfg_cookie_same_site_discovery_csrf_get(const oidc_cfg_t *cfg);

/* OIDCOutgoingProxy */
const char *oidc_cmd_outgoing_proxy_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2,
					const char *arg3);
const oidc_http_outgoing_proxy_t *oidc_cfg_outgoing_proxy_get(const oidc_cfg_t *cfg);

/* OIDCCryptoPassphrase: the passphrase and, optionally, the previous one */
const char *oidc_cmd_crypto_passphrase_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
const oidc_crypto_passphrase_t *oidc_cfg_crypto_passphrase_get(const oidc_cfg_t *cfg);
const char *oidc_cfg_crypto_passphrase_secret1_get(const oidc_cfg_t *cfg);
const char *oidc_cfg_crypto_passphrase_secret2_get(const oidc_cfg_t *cfg);

/* OIDCClaimDelimiter */
const char *oidc_cmd_claim_delimiter_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_claim_delimiter_get(const oidc_cfg_t *cfg);

/* OIDCClaimPrefix */
const char *oidc_cmd_claim_prefix_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_claim_prefix_get(const oidc_cfg_t *cfg);

/* OIDCRemoteUserClaim */
const char *oidc_cmd_remote_user_claim_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2,
					   const char *arg3);
const oidc_remote_user_claim_t *oidc_cfg_remote_user_claim_get(const oidc_cfg_t *cfg);

/* OIDCHTTPTimeoutLong */
const char *oidc_cmd_http_timeout_long_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2,
					   const char *arg3);
const oidc_http_timeout_t *oidc_cfg_http_timeout_long_get(const oidc_cfg_t *cfg);

/* OIDCHTTPTimeoutShort */
const char *oidc_cmd_http_timeout_short_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2,
					    const char *arg3);
const oidc_http_timeout_t *oidc_cfg_http_timeout_short_get(const oidc_cfg_t *cfg);

/* OIDCStateTimeout */
const char *oidc_cmd_state_timeout_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_state_timeout_get(const oidc_cfg_t *cfg);

/* OIDCStateMaxNumberOfCookies: the maximum and whether the oldest are deleted when it is reached */
const char *oidc_cmd_max_number_of_state_cookies_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
int oidc_cfg_max_number_of_state_cookies_get(const oidc_cfg_t *cfg);
int oidc_cfg_delete_oldest_state_cookies_get(const oidc_cfg_t *cfg);

/* OIDCStateInputHeaders */
const char *oidc_cmd_state_input_headers_set(cmd_parms *cmd, void *ptr, const char *arg);
oidc_state_input_hdrs_t oidc_cfg_state_input_headers_get(const oidc_cfg_t *cfg);

/* OIDCSessionInactivityTimeout */
const char *oidc_cmd_session_inactivity_timeout_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_session_inactivity_timeout_get(const oidc_cfg_t *cfg);

/* OIDCSessionType: the type, and whether the cookie is persistent and the id_token is stored */
const char *oidc_cmd_session_type_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_session_type_get(const oidc_cfg_t *cfg);
int oidc_cfg_persistent_session_cookie_get(const oidc_cfg_t *cfg);
int oidc_cfg_store_id_token_get(const oidc_cfg_t *cfg);

/* OIDCSessionCacheFallbackToCookie */
const char *oidc_cmd_session_cache_fallback_to_cookie_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_session_cache_fallback_to_cookie_get(const oidc_cfg_t *cfg);

/* OIDCSessionCookieChunkSize */
const char *oidc_cmd_session_cookie_chunk_size_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_session_cookie_chunk_size_get(const oidc_cfg_t *cfg);

/* OIDCMetadataDir */
const char *oidc_cmd_metadata_dir_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_metadata_dir_get(const oidc_cfg_t *cfg);

/* OIDCPreservePostTemplates: the template that preserves POST data and the one that restores it */
const char *oidc_cmd_post_preserve_templates_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
const char *oidc_cfg_post_preserve_template_get(const oidc_cfg_t *cfg);
const char *oidc_cfg_post_restore_template_get(const oidc_cfg_t *cfg);
const char *oidc_cfg_post_preserve_template_contents_get(const oidc_cfg_t *cfg);
const char *oidc_cfg_post_restore_template_contents_get(const oidc_cfg_t *cfg);

/* OIDCDebugMaskSecrets */
const char *oidc_cmd_debug_mask_secrets_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_debug_mask_secrets_get(const oidc_cfg_t *cfg);

/* OIDCInfoHook */
const char *oidc_cmd_info_hook_data_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_hash_t *oidc_cfg_info_hook_data_get(const oidc_cfg_t *cfg);

/* OIDCMetricsData */
const char *oidc_cmd_metrics_hook_data_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_hash_t *oidc_cfg_metrics_hook_data_get(const oidc_cfg_t *cfg);
void oidc_cfg_metrics_hook_data_clear(oidc_cfg_t *cfg);

/* OIDCMetricsPublish */
const char *oidc_cmd_metrics_path_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_metrics_path_get(const oidc_cfg_t *cfg);

/* OIDCMetricsCacheStorageInterval */
const char *oidc_cmd_metrics_cache_storage_interval_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_metrics_cache_storage_interval_get(const oidc_cfg_t *cfg);

/* OIDCMetricsCacheJsonMax */
const char *oidc_cmd_metrics_cache_json_max_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_metrics_cache_json_max_get(const oidc_cfg_t *cfg);

/* OIDCTraceParent */
const char *oidc_cmd_trace_parent_set(cmd_parms *cmd, void *ptr, const char *arg);
oidc_trace_parent_t oidc_cfg_trace_parent_get(const oidc_cfg_t *cfg);

/* OIDCBlackListedClaims */
const char *oidc_cmd_black_listed_claims_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_hash_t *oidc_cfg_black_listed_claims_get(const oidc_cfg_t *cfg);

/* OIDCWhiteListedClaims */
const char *oidc_cmd_white_listed_claims_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_hash_t *oidc_cfg_white_listed_claims_get(const oidc_cfg_t *cfg);

/* OIDCFilterClaimsExpr: only in a build with jq */
#ifdef USE_LIBJQ
const char *oidc_cmd_filter_claims_expr_set(cmd_parms *cmd, void *ptr, const char *arg);
#endif
oidc_apr_expr_t *oidc_cfg_filter_claims_expr_get(const oidc_cfg_t *cfg);

/* OIDCRedirectURLsAllowed */
const char *oidc_cmd_redirect_urls_allowed_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_hash_t *oidc_cfg_redirect_urls_allowed_get(const oidc_cfg_t *cfg);

/* OIDCDiscoverIssuersAllowed */
const char *oidc_cmd_discover_issuers_allowed_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_hash_t *oidc_cfg_discover_issuers_allowed_get(const oidc_cfg_t *cfg);

/* OIDCCABundlePath */
const char *oidc_cmd_ca_bundle_path_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_ca_bundle_path_get(const oidc_cfg_t *cfg);

/* OIDCLogoutXFrameOptions */
const char *oidc_cmd_logout_x_frame_options_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_logout_x_frame_options_get(const oidc_cfg_t *cfg);

/* OIDCXForwardedHeaders */
const char *oidc_cmd_x_forwarded_headers_set(cmd_parms *cmd, void *ptr, const char *arg);
oidc_hdr_x_forwarded_t oidc_cfg_x_forwarded_headers_get(const oidc_cfg_t *cfg);

/*
 * server-wide values that a directive of the provider sets with its second argument; the handlers
 * are in cfg/provider.h
 */
/* OIDCUserInfoRefreshInterval: what to do when the refresh fails */
oidc_on_error_action_t oidc_cfg_action_on_userinfo_error_get(const oidc_cfg_t *cfg);
/* OIDCDPoPMode: whether the DPoP API is enabled */
int oidc_cfg_dpop_api_enabled_get(const oidc_cfg_t *cfg);

extern const command_rec oidc_cfg_cmds[];

#endif // _MOD_AUTH_OPENIDC_CFG_CFG_H_
