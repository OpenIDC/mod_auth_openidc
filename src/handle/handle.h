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
 */

#ifndef _MOD_AUTH_OPENIDC_HANDLE_H_
#define _MOD_AUTH_OPENIDC_HANDLE_H_

#include "cfg/dir.h"
#include "const.h" // for the PACKAGE_* defines
#include "jose/jose.h"
#include "json.h"
#include "proto/proto.h"
#include "session/session.h"
#include <mod_auth.h>

/* the (global) key for the mod_auth_openidc related state that is stored in the request userdata context */
#define OIDC_USERDATA_SESSION "mod_auth_openidc_session"

/* defines for how long provider metadata will be cached */
#define OIDC_CACHE_PROVIDER_METADATA_EXPIRY_DEFAULT 86400

// authz.c
/* the name of the keyword that follows the Require primitive to indicate claims-based authorization */
#define OIDC_REQUIRE_CLAIM_NAME "claim"
#ifdef USE_LIBJQ
/* the name of the keyword that follows the Require primitive to indicate claims-expression-based authorization */
#define OIDC_REQUIRE_CLAIMS_EXPR_NAME "claims_expr"
#endif
typedef apr_byte_t (*oidc_authz_match_claim_fn_type)(request_rec *, const char *const, oidc_json_t *);
#ifdef USE_LIBJQ
authz_status oidc_authz_24_checker_claims_expr(request_rec *r, const char *require_args,
					       const void *parsed_require_args);
#endif
authz_status oidc_authz_24_checker_claim(request_rec *r, const char *require_args, const void *parsed_require_args);
authz_status oidc_authz_24_worker(request_rec *r, oidc_json_t *claims, const char *require_args,
				  const void *parsed_require_args, oidc_authz_match_claim_fn_type match_claim_fn);

// authz_match.c
apr_byte_t oidc_authz_match_claim(request_rec *r, const char *const attr_spec, oidc_json_t *claims);
#ifdef USE_LIBJQ
apr_byte_t oidc_authz_match_claims_expr(request_rec *r, const char *const attr_spec, oidc_json_t *claims);
#endif

// authz_spec.c
/* a specification in a "Require claim" line */
typedef struct oidc_authz_spec_t {
	/* the expression that yields it, NULL for one that is empty */
	const ap_expr_info_t *expr;
	/* the quote that it was written in, or 0 */
	char quote;
} oidc_authz_spec_t;
/* the parse_require_line of the "Require claim" provider: yields an array of oidc_authz_spec_t in the pool of cmd */
const char *oidc_authz_spec_parse_line(cmd_parms *cmd, const char *require_line, const void **parsed_require_line);
/* the word that a specification stands for in this request, NULL when its expression cannot be evaluated */
const char *oidc_authz_spec_evaluate(request_rec *r, const oidc_authz_spec_t *spec, const char *require_args);

// content.c
int oidc_content_handler(request_rec *r);
apr_byte_t oidc_content_enabled(request_rec *r);
int oidc_content_readiness(request_rec *r);

// discovery.c
int oidc_discovery_request(request_rec *r, oidc_cfg_t *cfg);
apr_byte_t oidc_discovery_is_response(const request_rec *r);
int oidc_discovery_response(request_rec *r, oidc_cfg_t *cfg);

// dpop.c
int oidc_dpop_request(request_rec *r, const oidc_cfg_t *cfg);

// info.c
int oidc_info_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t needs_save);

// jwks.c
int oidc_jwks_request(request_rec *r, const oidc_cfg_t *cfg);

// logout.c
int oidc_logout(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);
int oidc_logout_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, const char *url,
			apr_byte_t revoke_tokens);

// pass.c
void oidc_pass_scrub_headers(request_rec *r);
void oidc_pass_strip_cookies(request_rec *r);
apr_byte_t oidc_pass_app_claims(request_rec *r, const oidc_cfg_t *cfg, oidc_json_t *claims);
void oidc_pass_tokens_to_request_state(request_rec *r, const oidc_session_t *session);
void oidc_pass_session_tokens(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t extend_session,
			      apr_byte_t *needs_save);
apr_byte_t oidc_pass_remote_user(request_rec *r, const char *claim_name, const char *replace, const char *reg_exp,
				 const oidc_json_t *json, char **request_user);

// provider.c
apr_byte_t oidc_provider_static_config(request_rec *r, oidc_cfg_t *cfg, oidc_provider_t **provider);
oidc_provider_t *oidc_provider_for_issuer(request_rec *r, oidc_cfg_t *cfg, const char *issuer,
					  apr_byte_t allow_discovery);
apr_byte_t oidc_provider_from_session(request_rec *r, oidc_cfg_t *cfg, const oidc_session_t *session,
				      oidc_provider_t **provider);

// redirect_url.c
typedef enum {
	OIDC_REDIRECT_URL_ANY_HOST = 0,	 /* allow redirects to other hosts */
	OIDC_REDIRECT_URL_SAME_HOST = 1, /* restrict redirects to the current host */
} oidc_redirect_url_scope_t;
apr_byte_t oidc_redirect_url_validate(request_rec *r, const oidc_cfg_t *cfg, const char *redirect_to_url,
				      oidc_redirect_url_scope_t scope, char **err_str, char **err_desc);

// refresh.c
apr_byte_t oidc_refresh_mutex_post_config(server_rec *s);
void oidc_refresh_mutex_child_init(apr_pool_t *pool, server_rec *s);
void oidc_refresh_mutex_destroy(server_rec *s);
apr_byte_t oidc_refresh_token_grant(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
				    const oidc_provider_t *provider, char **new_access_token,
				    char **new_access_token_type, char **new_id_token);
int oidc_refresh_token_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);
apr_byte_t oidc_refresh_access_token_when_due(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, int ttl_minimum,
					      int interval, apr_byte_t *needs_save);

// request_uri.c
int oidc_request_uri(request_rec *r, oidc_cfg_t *cfg);

// request.c
/* Borrows request and consumes proto_state on every return path. */
int oidc_request_auth(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
		      const oidc_proto_auth_request_t *request, oidc_proto_state_t *proto_state);
/* Borrowed parameters for starting an OpenID Connect authentication request. */
typedef struct oidc_request_authn_t {
	oidc_provider_t *provider;
	const char *original_url;
	const char *login_hint;
	const char *id_token_hint;
	const char *prompt;
	const char *auth_request_params;
	const char *path_scope;
} oidc_request_authn_t;

int oidc_request_authenticate_user(request_rec *r, oidc_cfg_t *cfg, const oidc_request_authn_t *authn);
apr_byte_t oidc_request_check_cookie_domain(request_rec *r, const oidc_cfg_t *cfg, const char *original_url);
const char *oidc_request_original_method(request_rec *r, const oidc_cfg_t *cfg, apr_byte_t handle_discovery_response);
apr_byte_t oidc_request_is_auth_capable(const request_rec *r);
/* what OIDCUnAuthAction says to do with a request that has no authenticated user */
int oidc_handle_unauthenticated_user(request_rec *r, oidc_cfg_t *cfg);

// response.c
apr_byte_t oidc_response_post_preserve_javascript(request_rec *r, const char *location, char **javascript,
						  char **javascript_method);
char *oidc_response_make_sid_iss_unique(request_rec *r, const char *sid, const char *issuer);
int oidc_response_authorization_redirect(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);
int oidc_response_authorization_post(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);

/* Resolved authentication data. Saving borrows all fields, including the parsed ID token and UserInfo claims. */
typedef struct oidc_auth_response_t {
	const char *remote_user;
	const char *id_token;
	const oidc_jwt_t *id_token_jwt;
	oidc_json_t *userinfo_claims;
	const char *userinfo_jwt;
	const char *access_token;
	const char *access_token_type;
	int expires_in;
	const char *refresh_token;
	const char *scope;
	const char *session_state;
	const char *state;
	const char *original_url;
} oidc_auth_response_t;

apr_byte_t oidc_response_save_in_session(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
					 const oidc_provider_t *provider, const oidc_auth_response_t *response);

// revoke.c
int oidc_revoke_session(request_rec *r, const oidc_cfg_t *cfg);
int oidc_revoke_at_cache_remove(request_rec *r, oidc_cfg_t *cfg);

// check_session.c
int oidc_check_session_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);

// userinfo.c
void oidc_userinfo_store_claims(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
				const oidc_provider_t *provider, oidc_json_t *userinfo_claims,
				const char *userinfo_jwt);
apr_byte_t oidc_userinfo_retrieve_claims(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					 const char *access_token, const char *access_token_type,
					 oidc_session_t *session, char *id_token_sub,
					 oidc_proto_userinfo_response_t *userinfo);
apr_byte_t oidc_userinfo_refresh_claims(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session,
					apr_byte_t *needs_save);
void oidc_userinfo_pass_as(request_rec *r, oidc_cfg_t *cfg, const oidc_session_t *session,
			   oidc_appinfo_pass_in_t pass_in, oidc_appinfo_encoding_t encoding);

// existing_session.c
/* check a session that a request came with, refresh what is due and pass its information on to the application;
 * needs_save says whether the session changed and has to be stored */
int oidc_handle_existing_session(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t extend_session,
				 apr_byte_t *needs_save);

// redirect_uri.c
int oidc_redirect_uri_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);

// filter.c
#define OIDC_FILTER_IN_NAME "oidc_filter_in_filter"
void oidc_filter_in_insert_filter(request_rec *r);
apr_status_t oidc_filter_in_filter(ap_filter_t *f, apr_bucket_brigade *brigade, ap_input_mode_t mode,
				   apr_read_type_e block, apr_off_t nbytes);

#endif // _MOD_AUTH_OPENIDC_HANDLE_H_
