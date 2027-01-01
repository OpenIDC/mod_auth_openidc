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

#ifndef _MOD_AUTH_OPENIDC_CFG_DIR_H_
#define _MOD_AUTH_OPENIDC_CFG_DIR_H_

#include "cfg/cfg.h"

typedef enum {
	/* pass id_token as individual claims in headers (default) */
	OIDC_PASS_IDTOKEN_AS_CLAIMS = 1,
	/* pass id_token payload as JSON object in header */
	OIDC_PASS_IDTOKEN_AS_PAYLOAD = 2,
	/* pass id_token in compact serialized format in header */
	OIDC_PASS_IDTOKEN_AS_SERIALIZED = 4,
	/* do not pass id_token */
	OIDC_PASS_IDTOKEN_OFF = 8
} oidc_pass_idtoken_as_t;

typedef enum {
	/* accept bearer token in header (default) */
	OIDC_OAUTH_ACCEPT_TOKEN_IN_HEADER = 1,
	/* accept bearer token as a post parameter */
	OIDC_OAUTH_ACCEPT_TOKEN_IN_POST = 2,
	/* accept bearer token as a query parameter */
	OIDC_OAUTH_ACCEPT_TOKEN_IN_QUERY = 4,
	/* accept bearer token as a cookie parameter (PingAccess) */
	OIDC_OAUTH_ACCEPT_TOKEN_IN_COOKIE = 8,
	/* accept bearer token as basic auth password (non-oauth clients) */
	OIDC_OAUTH_ACCEPT_TOKEN_IN_BASIC = 16
} oidc_oauth_accept_token_in_t;

typedef enum {
	OIDC_APPINFO_PASS_NONE = 0,
	OIDC_APPINFO_PASS_HEADERS = 1,
	OIDC_APPINFO_PASS_ENVVARS = 2,
} oidc_appinfo_pass_in_t;

typedef enum {
	OIDC_APPINFO_ENCODING_NONE = 0,
	OIDC_APPINFO_ENCODING_BASE64URL = 1,
	OIDC_APPINFO_ENCODING_LATIN1 = 2
} oidc_appinfo_encoding_t;

/* the hash key of the cookie name value in the list of options */
#define OIDC_OAUTH_ACCEPT_TOKEN_IN_OPTION_COOKIE_NAME "cookie-name"

typedef enum {
	OIDC_UNAUTH_AUTHENTICATE = 1,
	OIDC_UNAUTH_PASS = 2,
	OIDC_UNAUTH_RETURN401 = 3,
	OIDC_UNAUTH_RETURN410 = 4,
	OIDC_UNAUTH_RETURN407 = 5
} oidc_unauth_action_t;

typedef enum {
	OIDC_UNAUTHZ_RETURN403 = 1,
	OIDC_UNAUTHZ_RETURN401 = 2,
	OIDC_UNAUTHZ_AUTHENTICATE = 3,
	OIDC_UNAUTHZ_RETURN302 = 4
} oidc_unauthz_action_t;

/*
 * The directives that can be set for a directory or location: for each the handler that
 * cfg/cmds.c puts in the command table (oidc_cmd_dir_<member>_set) and the getter of its value
 * for the directory of a request (oidc_cfg_dir_<member>_get). The bodies of most getters are
 * generated in dir.c by a line that starts with OIDC_CFG_DIR_MEMBER_FUNC and names the member;
 * where there is a default, it is the last argument of that line.
 */

/* OIDCPassUserInfoAs */
const char *oidc_cmd_dir_pass_userinfo_as_set(cmd_parms *cmd, void *ptr, const char *arg);
const apr_array_header_t *oidc_cfg_dir_pass_userinfo_as_get(request_rec *r);

/* OIDCPassIDTokenAs */
const char *oidc_cmd_dir_pass_idtoken_as_set(cmd_parms *cmd, void *ptr, const char *arg);
oidc_pass_idtoken_as_t oidc_cfg_dir_pass_idtoken_as_get(request_rec *r);

/* OIDCPassClaimsAs: where the claims are passed in, and how their values are encoded */
const char *oidc_cmd_dir_pass_claims_as_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
oidc_appinfo_pass_in_t oidc_cfg_dir_pass_info_in_get(request_rec *r);
oidc_appinfo_encoding_t oidc_cfg_dir_pass_info_encoding_get(request_rec *r);

/* OIDCPassAccessToken */
const char *oidc_cmd_dir_pass_access_token_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_byte_t oidc_cfg_dir_pass_access_token_get(request_rec *r);

/* OIDCPassRefreshToken */
const char *oidc_cmd_dir_pass_refresh_token_set(cmd_parms *cmd, void *ptr, const char *arg);
apr_byte_t oidc_cfg_dir_pass_refresh_token_get(request_rec *r);

/* OIDCOAuthAcceptTokenAs: the places a token is accepted in, a bitmask, and the options of a place */
const char *oidc_cmd_dir_accept_oauth_token_in_set(cmd_parms *cmd, void *ptr, const char *arg);
oidc_oauth_accept_token_in_t oidc_cfg_dir_oauth_accept_token_in_get(request_rec *r);
const char *oidc_cfg_dir_accept_token_in_option_get(request_rec *r, const char *key);
const char *oidc_cfg_dir_accept_oauth_token_in2str(apr_pool_t *pool, oidc_oauth_accept_token_in_t v);

/* OIDCOAuthTokenIntrospectionInterval */
/* the interval with which the result of validating an access token is not cached at all */
#define OIDC_TOKEN_INTROSPECTION_INTERVAL_NO_CACHE (-1)
const char *oidc_cmd_dir_token_introspection_interval_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_dir_token_introspection_interval_get(request_rec *r);

/* OIDCPreservePost */
const char *oidc_cmd_dir_preserve_post_set(cmd_parms *cmd, void *ptr, const char *arg);
int oidc_cfg_dir_preserve_post_get(request_rec *r);

/* OIDCUnAuthAction: the action and, optionally, the expression that says when it applies */
const char *oidc_cmd_dir_unauth_action_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
oidc_unauth_action_t oidc_cfg_dir_unauth_action_get(request_rec *r);
apr_byte_t oidc_cfg_dir_unauth_expr_is_set(request_rec *r);

/* OIDCUnAutzAction: the action and, optionally, its argument */
const char *oidc_cmd_dir_unauthz_action_set(cmd_parms *cmd, void *ptr, const char *arg1, const char *arg2);
oidc_unauthz_action_t oidc_cfg_dir_unauthz_action_get(request_rec *r);
const char *oidc_cfg_dir_unauthz_arg_get(request_rec *r);

/* OIDCPathScope */
const char *oidc_cmd_dir_path_scope_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_dir_path_scope_get(request_rec *r);

/* OIDCPathAuthRequestParams */
const char *oidc_cmd_dir_path_auth_request_params_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_dir_path_auth_request_params_get(request_rec *r);

/* OIDCAuthNHeader */
const char *oidc_cmd_dir_authn_header_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_dir_authn_header_get(request_rec *r);

/* OIDCCookiePath */
const char *oidc_cmd_dir_cookie_path_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_dir_cookie_path_get(request_rec *r);

/* OIDCCookie */
const char *oidc_cmd_dir_cookie_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_dir_cookie_get(request_rec *r);

/* OIDCPassCookies */
const char *oidc_cmd_dir_pass_cookies_set(cmd_parms *cmd, void *ptr, const char *arg);
const apr_array_header_t *oidc_cfg_dir_pass_cookies_get(request_rec *r);

/* OIDCStripCookies */
const char *oidc_cmd_dir_strip_cookies_set(cmd_parms *cmd, void *ptr, const char *arg);
const apr_array_header_t *oidc_cfg_dir_strip_cookies_get(request_rec *r);

/* OIDCStateCookiePrefix */
const char *oidc_cmd_dir_state_cookie_prefix_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_dir_state_cookie_prefix_get(request_rec *r);

/* OIDCDiscoverURL */
const char *oidc_cmd_dir_discover_url_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_dir_discover_url_get(request_rec *r);

/* OIDCRefreshAccessTokenBeforeExpiry: the interval and, optionally, what to do when the refresh fails */
const char *oidc_cmd_dir_refresh_access_token_before_expiry_set(cmd_parms *cmd, void *ptr, const char *arg1,
								const char *arg2);
int oidc_cfg_dir_refresh_access_token_before_expiry_get(request_rec *r);
oidc_on_error_action_t oidc_cfg_dir_action_on_error_refresh_get(request_rec *r);

/* OIDCRefreshAccessTokenInterval: the interval and, optionally, what to do when the refresh fails */
const char *oidc_cmd_dir_refresh_access_token_interval_set(cmd_parms *cmd, void *ptr, const char *arg1,
							   const char *arg2);
int oidc_cfg_dir_refresh_access_token_interval_get(request_rec *r);

/* OIDCUserInfoClaimsExpr: only in a build with jq */
#ifdef USE_LIBJQ
const char *oidc_cmd_dir_userinfo_claims_expr_set(cmd_parms *cmd, void *ptr, const char *arg);
const char *oidc_cfg_dir_userinfo_claims_expr_get(request_rec *r);
#endif

typedef struct oidc_dir_cfg_t oidc_dir_cfg_t;

/* the create_dir_config and merge_dir_config of the module: an oidc_dir_cfg_t in pool, the second one with the
 * settings of add where it has them and of base where it does not */
void *oidc_cfg_dir_config_create(apr_pool_t *pool, char *path);
void *oidc_cfg_dir_config_merge(apr_pool_t *pool, void *base, void *add);
/* make the default of OIDCPassUserInfoAs, once in every pass over the configuration: OK, or
 * HTTP_INTERNAL_SERVER_ERROR when it cannot be parsed */
int oidc_cfg_dir_post_config(server_rec *s);

#endif // _MOD_AUTH_OPENIDC_CFG_DIR_H_
