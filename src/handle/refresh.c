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

#include <limits.h>

#include "cache/cache.h"
#include "handle/handle.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "proto/proto.h"
#include "session/session.h"
#include "util/url.h"
#include "util/util.h"

/*
 * the mutex that serializes refreshing the tokens of a session: a process-wide singleton, created when the
 * configuration of the first virtual host is post-processed
 */
static oidc_cache_mutex_t *_oidc_refresh_mutex = NULL;

apr_byte_t oidc_refresh_mutex_post_config(server_rec *s) {
	if (_oidc_refresh_mutex == NULL) {
		// NB: use the process pool here as the mutex is a process-wide singleton
		_oidc_refresh_mutex = oidc_cache_mutex_create(s->process->pool, TRUE);
		if (oidc_cache_mutex_post_config(s->process->pool, s, _oidc_refresh_mutex, "refresh") != TRUE)
			return FALSE;
	}
	return TRUE;
}

void oidc_refresh_mutex_child_init(apr_pool_t *pool, server_rec *s) {
	if ((_oidc_refresh_mutex != NULL) && (oidc_cache_mutex_child_init(pool, s, _oidc_refresh_mutex) != APR_SUCCESS))
		oidc_serror(s, "oidc_cache_mutex_child_init on refresh mutex failed");
}

void oidc_refresh_mutex_destroy(server_rec *s) {
	if (_oidc_refresh_mutex != NULL) {
		if (oidc_cache_mutex_destroy(s, _oidc_refresh_mutex) != TRUE) {
			oidc_serror(s, "oidc_cache_mutex_destroy on refresh mutex failed");
		}
		// this is a singleton, make sure we call destroy only once
		_oidc_refresh_mutex = NULL;
	}
}

/* JSON object key for the value that holds the refresh token's refresh timestamp */
#define OIDC_REFRESH_TIMESTAMP "ts"

/* Refresh lock lifetime and maximum wait for another caller's result. */
#define OIDC_REFRESH_LOCK_TTL 5

/*
 *  time-to-live (seconds) for the refresh token cache results
 *  during that time other callers trying to execute a refresh grant with the same
 *  refresh token will obtain their results from the cache rather than an actual refresh
 *  request
 */
#define OIDC_REFRESH_CACHE_TTL 30

/* needs to be larger than a few characters for cache compression to work... */
#define OIDC_REFRESH_LOCK_VALUE "needstobelargerthanafewcharacters"

/* needs to be larger than a few characters for cache compression to work... */
#define OIDC_REFRESH_FAILED_LOCK_VALUE "alsoneedstobelargerthanafewcharactersbutdifferent"

/*
 * cache refresh token grant results for a while to avoid (almost) parallel requests
 */
static void oidc_refresh_token_cache_set(request_rec *r, const char *refresh_token,
					 const oidc_proto_token_response_t *tokens, apr_time_t *ts) {
	const char *s_json = NULL;

	/* create the JSON representation of the refresh grant results + timestamp */
	oidc_json_t *json = oidc_json_object();
	if (tokens->access_token)
		oidc_json_object_set_new(json, OIDC_PROTO_ACCESS_TOKEN, oidc_json_string(tokens->access_token));
	if (tokens->token_type)
		oidc_json_object_set_new(json, OIDC_PROTO_TOKEN_TYPE, oidc_json_string(tokens->token_type));
	oidc_json_object_set_new(json, OIDC_PROTO_EXPIRES_IN, oidc_json_integer(tokens->expires_in));
	if (tokens->id_token)
		oidc_json_object_set_new(json, OIDC_PROTO_ID_TOKEN, oidc_json_string(tokens->id_token));
	if (tokens->refresh_token)
		oidc_json_object_set_new(json, OIDC_PROTO_REFRESH_TOKEN, oidc_json_string(tokens->refresh_token));
	if (tokens->scope)
		oidc_json_object_set_new(json, OIDC_PROTO_SCOPE, oidc_json_string(tokens->scope));
	*ts = apr_time_now();
	oidc_json_object_set_new(json, OIDC_REFRESH_TIMESTAMP, oidc_json_integer(apr_time_sec(*ts)));

	/* stringify the JSON object and store it in the cache */
	s_json = oidc_json_encode(r->pool, json, OIDC_JSON_COMPACT);
	oidc_debug(r, "caching refresh_token (%s) grant results for %d seconds: %s",
		   oidc_http_log_mask_value(r, refresh_token), OIDC_REFRESH_CACHE_TTL,
		   oidc_http_log_mask_value(r, s_json));

	oidc_cache_set_refresh_token(r, refresh_token, s_json,
				     apr_time_now() + apr_time_from_sec(OIDC_REFRESH_CACHE_TTL));

	/* cleanup */
	oidc_json_decref(json);
}

/*
 * parse a cached refresh token grant result: the fields of the token response and the refresh timestamp
 */
static apr_byte_t oidc_refresh_token_cache_parse(request_rec *r, const char *s_json,
						 oidc_proto_token_response_t *tokens, apr_time_t *ts) {

	oidc_json_t *json = NULL;
	const oidc_json_t *v = NULL;

	if (oidc_json_decode_object(r, s_json, &json) == FALSE)
		return FALSE;

	/* parse the results from the cache into the output parameters */
	if ((v = oidc_json_object_get(json, OIDC_PROTO_ACCESS_TOKEN)))
		tokens->access_token = apr_pstrdup(r->pool, oidc_json_string_value(v));
	if ((v = oidc_json_object_get(json, OIDC_PROTO_TOKEN_TYPE)))
		tokens->token_type = apr_pstrdup(r->pool, oidc_json_string_value(v));
	if ((v = oidc_json_object_get(json, OIDC_PROTO_EXPIRES_IN))) {
		/* clamp into int range to match the writer-side guard in oidc_proto_token_endpoint_response_parse */
		oidc_json_int_t n = oidc_json_integer_value(v);
		if (n > INT_MAX)
			tokens->expires_in = INT_MAX;
		else if (n < INT_MIN)
			tokens->expires_in = INT_MIN;
		else
			tokens->expires_in = (int)n;
	}
	if ((v = oidc_json_object_get(json, OIDC_PROTO_ID_TOKEN)))
		tokens->id_token = apr_pstrdup(r->pool, oidc_json_string_value(v));
	if ((v = oidc_json_object_get(json, OIDC_PROTO_REFRESH_TOKEN)))
		tokens->refresh_token = apr_pstrdup(r->pool, oidc_json_string_value(v));
	if ((v = oidc_json_object_get(json, OIDC_PROTO_SCOPE)))
		tokens->scope = apr_pstrdup(r->pool, oidc_json_string_value(v));
	if ((v = oidc_json_object_get(json, OIDC_REFRESH_TIMESTAMP)))
		*ts = apr_time_from_sec(oidc_json_integer_value(v));

	/* cleanup */
	oidc_json_decref(json);

	return TRUE;
}

/* what the cache holds for a refresh token, see oidc_refresh_token_cache_get */
typedef enum {
	/* the results of a recent refresh: use those */
	OIDC_REFRESH_CACHE_HIT,
	/* nothing that can be used: the caller refreshes */
	OIDC_REFRESH_CACHE_MISS,
	/* a recent refresh failed: do not try again */
	OIDC_REFRESH_CACHE_FAILED_BEFORE
} oidc_refresh_token_cache_result_t;

/*
 * read what a recent refresh left in the cache for this refresh token, waiting for one that is in progress; called
 * with the refresh mutex held, which is released only while waiting
 */
static oidc_refresh_token_cache_result_t oidc_refresh_token_cache_read(request_rec *r, const char *refresh_token,
								       oidc_proto_token_response_t *tokens,
								       apr_time_t *ts) {

	char *s_json = NULL;

	/* see if this token was already refreshed recently or is being refreshed */
	oidc_cache_get_refresh_token(r, refresh_token, &s_json);

	/*
	 * Poll only until the lock TTL. Release the global mutex while sleeping, then reacquire it
	 * before reading so the final read and lock claim remain atomic.
	 */
	int retries = OIDC_REFRESH_LOCK_TTL * 2;
	while ((retries-- > 0) && (s_json != NULL) && (_oidc_strcmp(s_json, OIDC_REFRESH_LOCK_VALUE) == 0)) {
		oidc_warn(r, "existing refresh in progress, back off for 0.5s before re-trying the cache");
		oidc_cache_mutex_unlock(r->pool, r->server, _oidc_refresh_mutex);
		apr_sleep(apr_time_from_msec(500));
		oidc_cache_mutex_lock(r->pool, r->server, _oidc_refresh_mutex);
		s_json = NULL;
		oidc_cache_get_refresh_token(r, refresh_token, &s_json);
	}

	if (s_json == NULL)
		return OIDC_REFRESH_CACHE_MISS;

	/* check if we have run into an error */
	if (_oidc_strcmp(s_json, OIDC_REFRESH_FAILED_LOCK_VALUE) == 0) {
		oidc_debug(r, "refresh token %s failed to refresh before, do not try to refresh it again but fail",
			   oidc_http_log_mask_value(r, refresh_token));
		return OIDC_REFRESH_CACHE_FAILED_BEFORE;
	}

	/* check if we have run into a timeout */
	if (_oidc_strcmp(s_json, OIDC_REFRESH_LOCK_VALUE) == 0) {
		oidc_warn(r, "timeout waiting for refresh token cache to unlock; attempting our own refresh next "
			     "(in rolling-refresh setups this token may already have been spent by the other caller, "
			     "in which case oidc_refresh_token_grant_obtain_tokens recovers from the cache if our own "
			     "refresh then fails)");
		return OIDC_REFRESH_CACHE_MISS;
	}

	/* we should have valid cache results by now */
	oidc_debug(r, "using cached refresh_token (%s) grant results: %s", oidc_http_log_mask_value(r, refresh_token),
		   oidc_http_log_mask_value(r, s_json));

	if (oidc_refresh_token_cache_parse(r, s_json, tokens, ts) == FALSE)
		return OIDC_REFRESH_CACHE_MISS;

	return OIDC_REFRESH_CACHE_HIT;
}

/*
 * obtain recent refresh token grant results from the cache; on a miss the refresh token is claimed for the caller,
 * so that others wait for the results of the refresh that it does next
 */
static oidc_refresh_token_cache_result_t oidc_refresh_token_cache_get(request_rec *r, const char *refresh_token,
								      oidc_proto_token_response_t *tokens,
								      apr_time_t *ts) {

	oidc_cache_mutex_lock(r->pool, r->server, _oidc_refresh_mutex);

	const oidc_refresh_token_cache_result_t rv = oidc_refresh_token_cache_read(r, refresh_token, tokens, ts);

	if (rv == OIDC_REFRESH_CACHE_MISS) {
		oidc_debug(r, "locking cache and refreshing %s...", oidc_http_log_mask_value(r, refresh_token));

		/* Best-effort cluster lock; refresh_mutex closes the read/set race only on this machine. */
		oidc_cache_set_refresh_token(r, refresh_token, OIDC_REFRESH_LOCK_VALUE,
					     apr_time_now() + apr_time_from_sec(OIDC_REFRESH_LOCK_TTL));
	}

	oidc_cache_mutex_unlock(r->pool, r->server, _oidc_refresh_mutex);

	return rv;
}

/*
 * obtain a fresh set of tokens, either by re-using a recent cache entry or
 * by calling the OP token endpoint with the supplied refresh_token; on a
 * remote refresh failure the refresh_token is locked out of future refresh
 * attempts for OIDC_REFRESH_CACHE_TTL seconds
 */
static apr_byte_t oidc_refresh_token_grant_obtain_tokens(request_rec *r, const oidc_cfg_t *cfg,
							 const oidc_provider_t *provider, const char *refresh_token,
							 oidc_proto_token_response_t *tokens, apr_time_t *ts) {

	/* see if it was refreshed very recently and we can re-use the results from the cache */
	const oidc_refresh_token_cache_result_t cached = oidc_refresh_token_cache_get(r, refresh_token, tokens, ts);
	if (cached == OIDC_REFRESH_CACHE_HIT)
		return TRUE;
	if (cached == OIDC_REFRESH_CACHE_FAILED_BEFORE)
		/* a prior refresh of the access token failed and we won't try the same again */
		return FALSE;

	oidc_debug(r, "refreshing refresh_token: %s", oidc_http_log_mask_value(r, refresh_token));

	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);

	/* refresh the tokens by calling the token endpoint */
	if (oidc_proto_token_refresh_request(r, cfg, provider, refresh_token, tokens) == FALSE) {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_REFRESH_ERROR);
		oidc_error(r, "access_token could not be refreshed");
		/* Another caller may have rotated the token; recheck its cached result before locking it out. */
		char *s_recovered = NULL;
		oidc_cache_get_refresh_token(r, refresh_token, &s_recovered);
		if ((s_recovered != NULL) && (_oidc_strcmp(s_recovered, OIDC_REFRESH_LOCK_VALUE) != 0) &&
		    (_oidc_strcmp(s_recovered, OIDC_REFRESH_FAILED_LOCK_VALUE) != 0) &&
		    (oidc_refresh_token_cache_parse(r, s_recovered, tokens, ts) == TRUE)) {
			oidc_warn(r, "our own refresh grant failed but another caller populated the cache with results "
				     "for the same refresh token; re-using those instead of failing");
			return TRUE;
		}
		/* release the refresh lock and indicate this refresh token should not be refreshed anymore for at least
		 * OIDC_REFRESH_CACHE_TTL seconds */
		oidc_cache_set_refresh_token(r, refresh_token, OIDC_REFRESH_FAILED_LOCK_VALUE,
					     apr_time_now() + apr_time_from_sec(OIDC_REFRESH_CACHE_TTL));
		return FALSE;
	}

	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_REFRESH, timing_start);

	/* cache the results for other callers */
	oidc_refresh_token_cache_set(r, refresh_token, tokens, ts);

	return TRUE;
}

/*
 * OIDC Core 12.2 requires a refreshed ID token to retain the original subject. Skip the check
 * only when the session has no earlier ID-token claims.
 */
static apr_byte_t oidc_refresh_token_grant_id_token_sub_match(request_rec *r, const oidc_session_t *session,
							      const oidc_jwt_t *jwt) {

	const oidc_json_t *claims = oidc_session_get_idtoken_claims(r, session);
	const char *sub =
	    (claims != NULL) ? oidc_json_string_value(oidc_json_object_get(claims, OIDC_CLAIM_SUB)) : NULL;

	if (sub == NULL)
		return TRUE;

	if (_oidc_strcmp(sub, jwt->payload.sub) != 0) {
		oidc_error(r,
			   "the \"%s\" claim (%s) in the refreshed id_token differs from the one established for this "
			   "session (%s): rejecting the refreshed id_token",
			   OIDC_CLAIM_SUB, jwt->payload.sub, sub);
		return FALSE;
	}

	return TRUE;
}

/*
 * apply a refreshed id_token to the session: validate it, store its claims and
 * optionally its serialized form, update the session expiry when no fixed
 * max-duration is configured and return it to the caller
 */
static void oidc_refresh_token_grant_apply_id_token(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
						    const oidc_provider_t *provider, char *s_id_token,
						    char **new_id_token) {

	oidc_jwt_t *id_token_jwt = NULL;

	/*
	 * Validate as a TLS-protected back-channel ID token. Refreshes have no nonce because the nonce
	 * belongs to the original authentication request.
	 */
	if (oidc_proto_idtoken_parse(r, cfg, provider, s_id_token, NULL, &id_token_jwt, TRUE) == FALSE) {
		oidc_warn(r, "refreshed id_token could not be validated, retaining the claims obtained earlier");
		return;
	}

	if (oidc_refresh_token_grant_id_token_sub_match(r, session, id_token_jwt) == FALSE) {
		oidc_jose_jwt_destroy(id_token_jwt);
		return;
	}

	/* only store the serialized representation when configured so */
	if (oidc_cfg_store_id_token_get(cfg))
		oidc_session_set_idtoken(r, session, s_id_token);

	/* store the claims payload in the id_token for later reference */
	oidc_session_set_idtoken_claims(r, session, id_token_jwt->payload.value.json);

	if (oidc_cfg_provider_session_max_duration_get(provider) == 0) {
		/* update the session expiry to match the expiry of the id_token
		 * NB: "exp" is a JSON number, so clamp rather than wrap on a far-future value */
		apr_time_t session_expires = oidc_util_apr_time_from_sec(id_token_jwt->payload.exp);
		oidc_session_set_session_expires(r, session, session_expires);

		/* log message about the updated max session duration */
		oidc_session_log_expires(r, "session max lifetime", session_expires);
	}

	/* see if we need to return it as a parameter */
	if (new_id_token != NULL)
		*new_id_token = s_id_token;

	oidc_jose_jwt_destroy(id_token_jwt);
}

/*
 * store when the refreshed access token expires; must be called before the refresh timestamp is updated.
 *
 * expires_in is optional (RFC 6749 5.1). Without it the new token gets the lifetime of the previous one: the expiry of
 * the previous token would be in the past soon, so that every request refreshes, and without any expiry
 * OIDCRefreshAccessTokenBeforeExpiry fails the request.
 */
static void oidc_refresh_token_grant_set_expires(request_rec *r, oidc_session_t *session, int expires_in) {
	if (expires_in < 0) {
		const apr_time_t t_expires = oidc_session_get_access_token_expires(r, session);
		const apr_time_t t_obtained = oidc_session_get_access_token_last_refresh(r, session);
		if ((t_expires <= 0) || (t_obtained <= 0) || (t_expires < t_obtained))
			return;
		const apr_time_t lifetime = apr_time_sec(t_expires - t_obtained);
		expires_in = (lifetime > INT_MAX) ? INT_MAX : (int)lifetime;
		oidc_debug(r, "no expires_in in the refresh response: using the lifetime of the previous access token");
	}
	oidc_session_set_access_token_expires(r, session, expires_in);
}

/*
 * execute refresh token grant to refresh the existing access token
 */
apr_byte_t oidc_refresh_token_grant(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
				    const oidc_provider_t *provider, char **new_access_token,
				    char **new_access_token_type, char **new_id_token) {

	oidc_proto_token_response_t tokens = {.expires_in = OIDC_PROTO_EXPIRES_IN_UNSET};
	apr_time_t ts = 0;

	oidc_debug(r, "enter");

	/* get the refresh token that was stored in the session */
	const char *refresh_token = oidc_session_get_refresh_token(r, session);
	if (refresh_token == NULL) {
		oidc_warn(r, "refresh token routine called but no refresh_token found in the session");
		return FALSE;
	}

	if (oidc_refresh_token_grant_obtain_tokens(r, cfg, provider, refresh_token, &tokens, &ts) == FALSE)
		return FALSE;

	/* store the new access_token in the session and discard the old one */
	oidc_session_set_access_token(r, session, tokens.access_token);
	oidc_session_set_access_token_type(r, session, tokens.token_type);
	oidc_refresh_token_grant_set_expires(r, session, tokens.expires_in);

	/* reset the access token refresh timestamp */
	oidc_session_set_access_token_last_refresh(r, session, ts);

	/* see if we need to return it as a parameter */
	if (new_access_token != NULL)
		*new_access_token = tokens.access_token;
	if (new_access_token_type != NULL)
		*new_access_token_type = tokens.token_type;

	/* if we have a new refresh token (rolling refresh), store it in the session and overwrite the old one */
	if (tokens.refresh_token != NULL)
		oidc_session_set_refresh_token(r, session, tokens.refresh_token);

	/* see if a new scope was returned from the token endpoint */
	if (tokens.scope != NULL)
		oidc_session_set_scope(r, session, tokens.scope);

	/* if we have a new id_token, store it in the session and update the session max lifetime if required */
	if (tokens.id_token != NULL)
		oidc_refresh_token_grant_apply_id_token(r, cfg, session, provider, tokens.id_token, new_id_token);

	oidc_debug(r, "replaced refresh_token: %s with %s", oidc_http_log_mask_value(r, refresh_token),
		   oidc_http_log_mask_value(r, tokens.refresh_token));

	return TRUE;
}

/*
 * handle refresh token request
 */
int oidc_refresh_token_request(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session) {

	char *return_to = NULL;
	char *r_access_token = NULL;
	const char *error_code = NULL;
	char *error_str = NULL;
	char *error_description = NULL;
	apr_byte_t needs_save = TRUE;
	oidc_provider_t *provider = NULL;

	/* get the command passed to the session management handler */
	oidc_util_url_parameter_get(r, OIDC_REDIRECT_URI_REQUEST_REFRESH, &return_to);
	oidc_util_url_parameter_get(r, OIDC_PROTO_ACCESS_TOKEN, &r_access_token);

	/* check the input parameters */
	if (return_to == NULL) {
		oidc_error(r, "refresh token request handler called with no URL to return to");
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	/* do input validation on the return to parameter value */
	if (oidc_redirect_url_validate(r, cfg, return_to, OIDC_REDIRECT_URL_SAME_HOST, &error_str,
				       &error_description) == FALSE) {
		oidc_error(r, "return_to URL validation failed: %s: %s", error_str, error_description);
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	if (r_access_token == NULL) {
		oidc_error(r, "refresh token request handler called with no access_token parameter");
		error_code = "no_access_token";
		goto end;
	}

	const char *s_access_token = oidc_session_get_access_token(r, session);
	if (s_access_token == NULL) {
		oidc_error(r, "no existing access_token found in the session, nothing to refresh");
		error_code = "no_access_token_exists";
		goto end;
	}

	/* compare the access_token parameter used for XSRF protection */
	if (oidc_util_strcmp_const_time(s_access_token, r_access_token) == FALSE) {
		oidc_error(r, "access_token passed in refresh request does not match the one stored in the session");
		error_code = "no_access_token_match";
		goto end;
	}

	/*
	 * this handler is passed the session as it was loaded from the cookie, so apply what a request to the
	 * application is checked for: the session was created for this host and has not reached its maximum duration
	 */
	if (oidc_session_check_cookie_domain(r, cfg, session) == FALSE) {
		error_code = "cookie_domain_mismatch";
		goto end;
	}

	if (apr_time_now() > oidc_session_get_session_expires(r, session)) {
		oidc_warn(r, "maximum session duration exceeded for user: %s", session->remote_user);
		oidc_session_kill(r, session);
		error_code = "session_expired";
		goto end;
	}

	/* get a handle to the provider configuration */
	if (oidc_provider_from_session(r, cfg, session, &provider) == FALSE) {
		error_code = "session_corruption";
		goto end;
	}

	/* execute the actual refresh grant */
	if (oidc_refresh_token_grant(r, cfg, session, provider, NULL, NULL, NULL) == FALSE) {
		oidc_error(r, "access_token could not be refreshed");
		error_code = "refresh_failed";
		goto end;
	}

	/* pass the tokens to the application, possibly updating the expiry */
	oidc_pass_session_tokens(r, cfg, session, TRUE, &needs_save);

	if (oidc_session_save(r, session, OIDC_SESSION_SAVE_UPDATE) == FALSE) {
		error_code = "error saving session";
		goto end;
	}

end:

	/* pass optional error message to the return URL */
	if (error_code != NULL)
		return_to = apr_psprintf(r->pool, "%s%serror_code=%s", return_to, strchr(return_to, '?') ? "&" : "?",
					 oidc_http_url_encode(r, error_code));

	/* add the redirect location header */
	oidc_http_hdr_out_location_set(r, return_to);

	return HTTP_MOVED_TEMPORARILY;
}

/*
 * see if the access token expires within ttl_minimum seconds; returns FALSE when that cannot be
 * determined while there is no refresh interval to fall back to
 */
static apr_byte_t oidc_refresh_access_token_ttl_due(request_rec *r, const oidc_session_t *session, int ttl_minimum,
						    int interval, apr_byte_t *due) {
	apr_time_t t_expires = -1;

	if (ttl_minimum < 0)
		return TRUE;

	t_expires = oidc_session_get_access_token_expires(r, session);
	if (t_expires <= 0) {
		oidc_warn(
		    r, "no access token expires_in stored in the session (i.e. returned from the OP in the "
		       "authorization response), so the access token cannot be refreshed based on the TTL requirement");
		return (interval >= 0);
	}

	t_expires = t_expires - apr_time_from_sec(ttl_minimum);

	oidc_debug(r, "refresh needed in: %" APR_TIME_T_FMT " seconds", apr_time_sec(t_expires - apr_time_now()));

	if (t_expires <= apr_time_now())
		*due = TRUE;

	return TRUE;
}

/*
 * see if the access token was last refreshed (or obtained) more than interval seconds ago
 */
static apr_byte_t oidc_refresh_access_token_interval_due(request_rec *r, const oidc_session_t *session, int interval) {
	apr_time_t t_next = -1;

	if (interval < 0)
		return FALSE;

	t_next = oidc_session_get_access_token_last_refresh(r, session) + apr_time_from_sec(interval);

	oidc_debug(r, "interval refresh needed in: %" APR_TIME_T_FMT " seconds", apr_time_sec(t_next - apr_time_now()));

	return (t_next <= apr_time_now());
}

/*
 * refresh the access token when it expires within ttl_minimum seconds or when it was last refreshed
 * more than interval seconds ago, whichever comes first; a negative value disables that trigger
 */
apr_byte_t oidc_refresh_access_token_when_due(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session, int ttl_minimum,
					      int interval, apr_byte_t *needs_save) {

	apr_byte_t due = FALSE;
	oidc_provider_t *provider = NULL;

	oidc_debug(r, "ttl_minimum=%d, interval=%d", ttl_minimum, interval);

	if ((ttl_minimum < 0) && (interval < 0))
		return TRUE;

	if (oidc_refresh_access_token_ttl_due(r, session, ttl_minimum, interval, &due) == FALSE)
		return FALSE;

	// NB: this fails early: when no refresh token was returned, an error will be returned on
	//     the first authenticated request, unrelated to the actual access token expiry timestamp
	if (oidc_session_get_refresh_token(r, session) == NULL) {
		oidc_warn(r, "no refresh token stored in the session, so the access token cannot be refreshed based on "
			     "the TTL or interval requirement");
		return FALSE;
	}

	if ((due == FALSE) && (oidc_refresh_access_token_interval_due(r, session, interval) == FALSE))
		return TRUE;

	if (oidc_provider_from_session(r, cfg, session, &provider) == FALSE)
		return FALSE;

	if (oidc_refresh_token_grant(r, cfg, session, provider, NULL, NULL, NULL) == FALSE) {
		oidc_warn(r, "access_token could not be refreshed");
		*needs_save = FALSE;
		return FALSE;
	}

	*needs_save = TRUE;

	return TRUE;
}
