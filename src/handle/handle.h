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

/*
 * The handlers of a request, by the source file that has them. One that returns int returns the status that a
 * hook hands back to the server: OK or DECLINED, or an HTTP status such as HTTP_MOVED_TEMPORARILY or
 * HTTP_UNAUTHORIZED, with the response headers set that go with it.
 */

// authz.c
/* the name of the keyword that follows the Require primitive to indicate claims-based authorization */
#define OIDC_REQUIRE_CLAIM_NAME "claim"
#ifdef USE_LIBJQ
/* the name of the keyword that follows the Require primitive to indicate claims-expression-based authorization */
#define OIDC_REQUIRE_CLAIMS_EXPR_NAME "claims_expr"
#endif
typedef apr_byte_t (*oidc_authz_match_claim_fn_type)(request_rec *, const char *const, oidc_json_t *);
/* the check_authorization functions of the "Require claims_expr" and "Require claim" providers */
#ifdef USE_LIBJQ
authz_status oidc_authz_24_checker_claims_expr(request_rec *r, const char *require_args,
					       const void *parsed_require_args);
#endif
authz_status oidc_authz_24_checker_claim(request_rec *r, const char *require_args, const void *parsed_require_args);
/* match claims against a Require line with match_claim_fn: AUTHZ_GRANTED on a match, AUTHZ_DENIED_NO_USER when the
 * request has no user, AUTHZ_DENIED without claims, and without a match, which is counted and kept for the error
 * response. parsed_require_args is what oidc_authz_spec_parse_line made of the line, NULL to take its words as
 * they are. Also called by the tests */
authz_status oidc_authz_24_worker(request_rec *r, oidc_json_t *claims, const char *require_args,
				  const void *parsed_require_args, oidc_authz_match_claim_fn_type match_claim_fn);

// authz_match.c
/* whether the claims meet one specification of a "Require claim" line, and whether the jq expression of a
 * "Require claims_expr" line yields true for them */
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
/* the content handler of the module: sends what an earlier hook left for this phase (a request to the redirect
 * URI, provider discovery, a page or a response kept with the request) and serves the metrics and the readiness
 * probe; DECLINED when the request is not the module's */
int oidc_content_handler(request_rec *r);
/* whether the AuthType of the request is one of the module's */
apr_byte_t oidc_content_enabled(request_rec *r);
/* the readiness probe, "format=status" without a "counter" on the path of the metrics: a few lines of text with
 * OK, or with HTTP_SERVICE_UNAVAILABLE when a value cannot be written to the cache and read back */
int oidc_content_readiness(request_rec *r);

// discovery.c
/* have the user select a provider: on the page of OIDCDiscoverURL, or on one made here from the metadata directory */
int oidc_discovery_request(request_rec *r, oidc_cfg_t *cfg);
/* whether the request has the parameters with which a discovery page, or a login that a third party starts,
 * returns to the redirect URI */
apr_byte_t oidc_discovery_is_response(const request_rec *r);
/* handle such a request: find the provider that it names and start the authentication of the user there */
int oidc_discovery_response(request_rec *r, oidc_cfg_t *cfg);

// dpop.c
/* the DPoP API (OIDCDPoPMode): return a DPoP proof for the URL, method and access token of the request, as JSON.
 * HTTP_BAD_REQUEST when the API is off or the access token or the URL is missing, HTTP_UNAUTHORIZED for a request
 * from another host unless OIDC_DPOP_API_INSECURE is set in its environment */
int oidc_dpop_request(request_rec *r, const oidc_cfg_t *cfg);

// info.c
/* the info hook: return what OIDCInfoHook lists of the session, as JSON or HTML, after a refresh of the access
 * token when the request asks for one. HTTP_UNSUPPORTED_MEDIA_TYPE for another format, HTTP_UNAUTHORIZED without
 * a session, HTTP_NOT_FOUND without OIDCInfoHook. It stores the session itself when the session changed, here or,
 * as needs_save says, at the caller's; a request with extend_session=false leaves the inactivity timeout as it is
 * and the claims of the userinfo endpoint as they are, and stores what did change all the same */
int oidc_info_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t needs_save);

// jwks.c
/* send the public keys of the configuration (OIDCPublicKeyFiles) as a JWKS */
int oidc_jwks_request(request_rec *r, const oidc_cfg_t *cfg);

// logout.c
/* a request to the redirect URI with a "logout" parameter: a front-channel or back-channel logout that the provider
 * starts, or one of the user, which goes on to the end session endpoint of the provider when it has one, with
 * the URL of the parameter (validated first) as the place to return to */
int oidc_logout(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);
/* remove the session, with its cache entry and cookie, and its tokens at the provider when revoke_tokens is set
 * and there is a session; then answer a front-channel logout of the provider, redirect to url, or prepare a
 * "Logged Out" page when url is NULL */
int oidc_logout_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, const char *url,
			apr_byte_t revoke_tokens);

// pass.c
/* take out of the request the headers that the module itself sets for the application, and out of its Cookie
 * header the cookies that OIDCStripCookies names */
void oidc_pass_scrub_headers(request_rec *r);
void oidc_pass_strip_cookies(request_rec *r);
/* pass claims on to the application in headers and environment variables, as configured for the request; TRUE */
apr_byte_t oidc_pass_app_claims(request_rec *r, const oidc_cfg_t *cfg, oidc_json_t *claims);
/* copy the claims of the ID token, the userinfo claims and the scope of the session to the state of the request */
void oidc_pass_tokens_to_request_state(request_rec *r, const oidc_session_t *session);
/* pass the tokens of the session and their expiry on to the application; with extend_session the inactivity
 * timeout of the session is moved on when that is due. *needs_save is set when it was, and for a new session */
void oidc_pass_session_tokens(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t extend_session,
			      apr_byte_t *needs_save);
/* the user name of a request: the string claim claim_name of json; with reg_exp the first group that it matches in
 * the claim or, with replace as well, the claim with what it matches replaced. TRUE with the name in
 * *request_user (r->pool). FALSE, logged: without such a claim, which leaves *request_user as it was, and when
 * the expression fails, which makes it NULL */
apr_byte_t oidc_pass_remote_user(request_rec *r, const char *claim_name, const char *reg_exp, const char *replace,
				 const oidc_json_t *json, char **request_user);

// provider.c
/* the provider of the configuration: the one that it holds or, with OIDCProviderMetadataURL and no metadata
 * directory, a copy in r->pool with the metadata of that URL, from the cache or fetched. FALSE, logged, when that
 * metadata cannot be had */
apr_byte_t oidc_provider_static_config(request_rec *r, oidc_cfg_t *cfg, oidc_provider_t **provider);
/* the provider of an issuer: from the metadata directory when there is one, otherwise the one above. NULL, logged,
 * when there is none: the directory has no metadata for the issuer, also after looking for it at the issuer when
 * allow_discovery is set */
oidc_provider_t *oidc_provider_for_issuer(request_rec *r, oidc_cfg_t *cfg, const char *issuer,
					  apr_byte_t allow_discovery);
/* the provider that a session was made with, by the issuer that it keeps; FALSE, logged, when there is none */
apr_byte_t oidc_provider_from_session(request_rec *r, oidc_cfg_t *cfg, const oidc_session_t *session,
				      oidc_provider_t **provider);

// redirect_url.c
typedef enum {
	OIDC_REDIRECT_URL_ANY_HOST = 0,	 /* allow redirects to other hosts */
	OIDC_REDIRECT_URL_SAME_HOST = 1, /* restrict redirects to the current host */
} oidc_redirect_url_scope_t;
/* whether a URL that came with a request is one that the user may be sent to: an http(s) or relative URL without
 * characters that would split a header, which matches OIDCRedirectURLsAllowed when that is set, and is otherwise
 * on this host when scope is OIDC_REDIRECT_URL_SAME_HOST. FALSE, logged, with a short error and its description
 * in *err_str and *err_desc (r->pool) */
apr_byte_t oidc_redirect_url_validate(request_rec *r, const oidc_cfg_t *cfg, const char *redirect_to_url,
				      oidc_redirect_url_scope_t scope, char **err_str, char **err_desc);

// refresh.c
/* the mutex under which one request at a time refreshes the tokens of a session: made once for the process, set up
 * in each child, and destroyed once */
apr_byte_t oidc_refresh_mutex_post_config(server_rec *s);
void oidc_refresh_mutex_child_init(apr_pool_t *pool, server_rec *s);
void oidc_refresh_mutex_destroy(server_rec *s);
/* get new tokens with the refresh token of the session and put them in the session. TRUE with the new access token
 * and its type in the outputs that are not NULL (r->pool). *new_id_token is set only when the provider also sent
 * an ID token that is valid and is for the user of the session, which is when the session takes its claims:
 * otherwise it is left as it was, so start it at NULL. FALSE, logged, without a refresh token or when the
 * provider gives no tokens: the session then has the tokens that it had */
apr_byte_t oidc_refresh_token_grant(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
				    const oidc_provider_t *provider, char **new_access_token,
				    char **new_access_token_type, char **new_id_token);
/* a request to the redirect URI to refresh the access token that it names, which has to be the one of the session:
 * stores the session with the new tokens and redirects to the URL of the request, with an error_code parameter
 * when the refresh failed. HTTP_INTERNAL_SERVER_ERROR when that URL is missing or not one of this host */
int oidc_refresh_token_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);
/* refresh the access token when it expires within ttl_minimum seconds or was refreshed more than interval seconds
 * ago; a negative value switches that trigger off. TRUE when nothing was due or the refresh worked, which sets
 * *needs_save. FALSE, logged: the refresh failed (*needs_save is then FALSE), the session has no refresh token
 * (also when nothing is due yet), or it has no expiry of the access token and ttl_minimum is the only trigger */
apr_byte_t oidc_refresh_access_token_when_due(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, int ttl_minimum,
					      int interval, apr_byte_t *needs_save);

// request_uri.c
/* serve a request object that an authorization request referred to by its "request_uri", once: HTTP_BAD_REQUEST
 * without a reference, HTTP_NOT_FOUND when it is not, or no longer, in the cache */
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

/* start the authentication of the user at the provider of authn: keeps the state of the request in a cookie and
 * sends the authorization request. Without a provider in authn it is the one of the configuration or, with a
 * metadata directory, the one that the user is to select first: OK, and the content handler sends that page */
int oidc_request_authenticate_user(request_rec *r, oidc_cfg_t *cfg, const oidc_request_authn_t *authn);
/* whether the cookies that are set for original_url will come back with a request to the redirect URI: FALSE,
 * logged, when scheme, host or OIDCCookieDomain rule that out */
apr_byte_t oidc_request_check_cookie_domain(request_rec *r, const oidc_cfg_t *cfg, const char *original_url);
/* the method to return to the original URL with after authentication: OIDC_METHOD_FORM_POST for a form post whose
 * data is preserved (OIDCPreservePost), otherwise OIDC_METHOD_GET. With handle_discovery_response, a discovery
 * response to the redirect URI gets the method that it names: a form post only when it passed the CSRF check */
const char *oidc_request_original_method(request_rec *r, const oidc_cfg_t *cfg, apr_byte_t handle_discovery_response);
/* whether the request is one that a browser can follow to the provider and back: a navigation to a document, not a
 * call of a script (XMLHttpRequest, fetch) */
apr_byte_t oidc_request_is_auth_capable(const request_rec *r);
/* what OIDCUnAuthAction says to do with a request that has no authenticated user */
int oidc_handle_unauthenticated_user(request_rec *r, oidc_cfg_t *cfg);

// response.c
/* for a form post whose data OIDCPreservePost says to keep over an authentication: TRUE when the page that keeps
 * the data in the browser and then goes to location was sent from the configured template, or with the script
 * for such a page in *javascript and the name of its function in *javascript_method (r->pool, each when it is
 * not NULL). FALSE when there is nothing to preserve or the data cannot be read */
apr_byte_t oidc_response_post_preserve_javascript(request_rec *r, const char *location, char **javascript,
						  char **javascript_method);
/* the key under which a session is found by the "sid" of its provider: "<sid>@<issuer>", in r->pool */
char *oidc_response_make_sid_iss_unique(request_rec *r, const char *sid, const char *issuer);
/* an authorization response in the query of a GET, and one that was posted (form_post, or a fragment that the
 * page of the module posted): validate it, start the session and return to the original URL.
 * HTTP_BAD_REQUEST when the parameters cannot be read, an error page when nothing was posted */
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

/* make session the session of an authentication response and store it; FALSE when it could not be stored */
apr_byte_t oidc_response_save_in_session(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
					 const oidc_provider_t *provider, const oidc_auth_response_t *response);

// revoke.c
/* a request to the redirect URI to remove a session by its id, which works with sessions in the server cache
 * only: OK, HTTP_BAD_REQUEST without an id, HTTP_INTERNAL_SERVER_ERROR when it could not be removed */
int oidc_revoke_session(request_rec *r, const oidc_cfg_t *cfg);
/* a request to the redirect URI to forget the cached result of the validation of an access token: OK,
 * HTTP_BAD_REQUEST without a token, HTTP_NOT_FOUND when there was no result to forget */
int oidc_revoke_at_cache_remove(request_rec *r, oidc_cfg_t *cfg);

// check_session.c
/* a request to the redirect URI for OpenID Connect Session Management, by its "session" parameter: one of the two
 * iframes, a check of the session at the provider (an authentication request with prompt=none), or a logout.
 * HTTP_NOT_FOUND without a provider or an iframe of it, HTTP_INTERNAL_SERVER_ERROR for anything else */
int oidc_check_session_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);

// userinfo.c
/* keep the claims of the userinfo endpoint in the session, with the JWT that they came in unless the session is a
 * client cookie; without claims the session has neither afterwards. The claims stay the caller's */
void oidc_userinfo_store_claims(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
				const oidc_provider_t *provider, oidc_json_t *userinfo_claims,
				const char *userinfo_jwt);
/* get the claims from the userinfo endpoint with an access token. With a session: once more with a refreshed access
 * token when the provider answers 401 to the one given, and with the "sub" of its ID token when id_token_sub is
 * NULL. TRUE with userinfo filled, see oidc_proto_userinfo_response_t; FALSE without a userinfo endpoint or an
 * access token and, logged, when the claims could not be had */
apr_byte_t oidc_userinfo_retrieve_claims(request_rec *r, const oidc_cfg_t *cfg, const oidc_provider_t *provider,
					 const char *access_token, const char *access_token_type,
					 oidc_session_t *session, char *id_token_sub,
					 oidc_proto_userinfo_response_t *userinfo);
/* get the claims anew when the refresh interval of the session has passed, and put them in the session: TRUE, also
 * when nothing was due. After a refresh *needs_save says whether it worked: when it did not, FALSE, and the
 * session has no claims in memory. FALSE with *needs_save set when the provider of the session is not found */
apr_byte_t oidc_userinfo_refresh_claims(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session,
					apr_byte_t *needs_save);
/* pass the userinfo claims of the session on to the application as OIDCPassUserInfoAs says */
void oidc_userinfo_pass_as(request_rec *r, oidc_cfg_t *cfg, const oidc_session_t *session,
			   oidc_appinfo_pass_in_t pass_in, oidc_appinfo_encoding_t encoding);

// existing_session.c
/* check a session that a request came with, refresh what is due and pass its information on to the application;
 * needs_save says whether the session changed and has to be stored */
int oidc_handle_existing_session(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, apr_byte_t extend_session,
				 apr_byte_t *needs_save);

// redirect_uri.c
/* a request to the redirect URI: hand it to the handler of what it is for (an authorization response, or the
 * request that its parameter names). HTTP_UNAUTHORIZED without a session for one that needs it, an error page
 * with HTTP_INTERNAL_SERVER_ERROR for a request that is for nothing */
int oidc_redirect_uri_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session);

// filter.c
#define OIDC_FILTER_IN_NAME "oidc_filter_in_filter"
/* the insert_filter hook and the input filter that it adds for a request whose form post the module has read, for
 * the access token in it: the filter appends the other parameters to the body that the application reads */
void oidc_filter_in_insert_filter(request_rec *r);
apr_status_t oidc_filter_in_filter(ap_filter_t *f, apr_bucket_brigade *brigade, ap_input_mode_t mode,
				   apr_read_type_e block, apr_off_t nbytes);

#endif // _MOD_AUTH_OPENIDC_HANDLE_H_
