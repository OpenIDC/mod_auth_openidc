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
 * Copyright (C) 2013-2017 Ping Identity Corporation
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
 * Initially based on mod_auth_cas.c:
 * https://github.com/Jasig/mod_auth_cas
 *
 * Other code copied/borrowed/adapted:
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

#include "mod_auth_openidc.h"
#include "cache/cache.h"
#include "cfg/cache.h"
#include "cfg/check.h"
#include "cfg/dir.h"
#include "handle/handle.h"
#include "handle/oauth.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "util/key.h"
#include "util/url.h"
#include "util/util.h"

#define OPENSSL_THREAD_DEFINES
#include <openssl/evp.h>
#include <openssl/opensslconf.h>
#include <openssl/opensslv.h>
#include <openssl/rand.h>
#if (OPENSSL_VERSION_NUMBER < 0x01000000)
#define OPENSSL_NO_THREADID
#endif

#include <apr_portable.h>

/*
 * handle a request to the redirect URI: dispatch, optionally retain the session and free, then return rc
 */
static int oidc_check_userid_openidc_redirect_uri(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session) {
	int rc = oidc_redirect_uri_request(r, cfg, session);

	/* see if the session needs to be retained for the content handler phase */
	oidc_session_t *retain = NULL;
	apr_pool_userdata_get((void **)&retain, OIDC_USERDATA_SESSION, r->pool);
	if (retain == NULL)
		oidc_session_free(r, session);

	return rc;
}

/*
 * handle an existing authenticated session: validate, persist if updated, free and strip cookies
 */
static int oidc_check_userid_openidc_existing_session(request_rec *r, oidc_cfg_t *cfg, oidc_session_t *session) {
	apr_byte_t needs_save = FALSE;
	int rc = oidc_handle_existing_session(r, cfg, session, TRUE, &needs_save);
	if ((rc == OK) && needs_save && (oidc_session_save(r, session, OIDC_SESSION_SAVE_UPDATE) == FALSE)) {
		oidc_warn(r, "error saving session");
		rc = HTTP_INTERNAL_SERVER_ERROR;
	}

	oidc_session_free(r, session);
	oidc_pass_strip_cookies(r);

	return rc;
}

/*
 * main routine: handle OpenID Connect authentication
 */
static int oidc_check_userid_openidc(request_rec *r, oidc_cfg_t *cfg) {

	OIDC_METRICS_TIMING_START(r, cfg);

	if (oidc_util_url_redirect_uri(r, cfg) == NULL) {
		oidc_error(r, "configuration error: the authentication type is set to \"" OIDC_AUTH_TYPE_OPENID_CONNECT
			      "\" but " OIDCRedirectURI " has not been set");
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	/*
	 * NB: do not recycle r->user from r->main/r->prev on sub-requests or internal redirects:
	 * Apache core already does that when the per-directory configuration is identical and only
	 * runs this hook when it differs, in which case this location's authentication must be applied
	 */

	/* load the session from the request state; this will be a new "empty" session if no state exists */
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* see if the initial request is to the redirect URI; this handles potential logout too */
	if (oidc_util_url_matches_redirect_uri(r, cfg) == TRUE)
		return oidc_check_userid_openidc_redirect_uri(r, cfg, session);

	/* initial request to non-redirect URI with an existing session */
	if (session->remote_user != NULL) {
		int rc = oidc_check_userid_openidc_existing_session(r, cfg, session);
		if (rc == OK) {
			OIDC_METRICS_TIMING_ADD(r, cfg, OM_SESSION_VALID);
		} else {
			OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_ERROR_GENERAL);
		}
		return rc;
	}

	oidc_session_free(r, session);

	/* no session and not an authorization or discovery response: default flow for unauthenticated users */
	return oidc_handle_unauthenticated_user(r, cfg);
}

/*
 * main routine: handle "mixed" OIDC/OAuth authentication
 */
static int oidc_check_mixed_userid_oauth(request_rec *r, oidc_cfg_t *cfg) {

	/* get the bearer access token from the Authorization header */
	const char *access_token = NULL;
	if (oidc_oauth_get_bearer_token(r, &access_token) == TRUE) {

		r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_OAUTH20);
		return oidc_oauth_check_userid(r, cfg, access_token);
	}

	if (r->method_number == M_OPTIONS) {
		/* see the identical case in oidc_oauth_check_userid(): a CORS preflight is let
		 * through unauthenticated, so its OIDC_* headers are the client's own */
		oidc_pass_scrub_headers(r);
		r->user = "";
		return OK;
	}

	/* no bearer token found: then treat this as a regular OIDC browser request */
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);
	return oidc_check_userid_openidc(r, cfg);
}

int oidc_fixups(request_rec *r) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	if (oidc_content_enabled(r) == TRUE) {
		OIDC_METRICS_TIMING_REQUEST_ADD(r, cfg, OM_MOD_AUTH_OPENIDC);
		return OK;
	}
	return DECLINED;
}

/*
 * generic Apache authentication hook for this module: dispatches to OpenID Connect or OAuth 2.0 specific routines
 */
int oidc_check_user_id(request_rec *r) {

	oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	int rv = DECLINED;

	OIDC_METRICS_TIMING_REQUEST_START(r, cfg);

	oidc_debug(r, "incoming request: \"%s?%s\", ap_is_initial_req(r)=%d", r->parsed_uri.path,
		   oidc_http_log_redact_body(r, r->args), ap_is_initial_req(r));

	if (oidc_content_enabled(r) == FALSE) {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHTYPE_DECLINED);
		return DECLINED;
	}

	oidc_http_hdr_set_trace_parent(r, cfg, NULL);

	OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHTYPE_MOD_AUTH_OPENIDC);

	if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_CONNECT) == 0) {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHTYPE_OPENID_CONNECT);
		r->ap_auth_type = apr_pstrdup(r->pool, ap_auth_type(r));
		rv = oidc_check_userid_openidc(r, cfg);
	} else if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_OAUTH20) == 0) {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHTYPE_OAUTH20);
		r->ap_auth_type = apr_pstrdup(r->pool, ap_auth_type(r));
		rv = oidc_oauth_check_userid(r, cfg, NULL);
	} else if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_BOTH) == 0) {

		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHTYPE_AUTH_OPENIDC);
		rv = oidc_check_mixed_userid_oauth(r, cfg);
	}

	return rv;
}

/*
 * SSL initialization magic copied from mod_auth_cas
 */
#if ((OPENSSL_VERSION_NUMBER < 0x10100000) && defined(OPENSSL_THREADS) && APR_HAS_THREADS)

static apr_thread_mutex_t **ssl_locks;
static int ssl_num_locks;

static void oidc_ssl_locking_callback(int mode, int type, const char *file, int line) {
	if (type < ssl_num_locks) {
		if (mode & CRYPTO_LOCK)
			apr_thread_mutex_lock(ssl_locks[type]);
		else
			apr_thread_mutex_unlock(ssl_locks[type]);
	}
}

#ifdef OPENSSL_NO_THREADID
static unsigned long oidc_ssl_id_callback(void) {
	return (unsigned long)apr_os_thread_current();
}
#else
static void oidc_ssl_id_callback(CRYPTO_THREADID *id) {
	CRYPTO_THREADID_set_numeric(id, (unsigned long)apr_os_thread_current());
}
#endif /* OPENSSL_NO_THREADID */

#endif /* defined(OPENSSL_THREADS) && APR_HAS_THREADS */

/*
 * set up what the configuration of a virtual host needs at run time: the cache backend, which defaults to shm, the
 * mutex for refreshing tokens and the metrics
 */
int oidc_server_post_config(apr_pool_t *pool, oidc_cfg_t *cfg, server_rec *s) {
	oidc_cache_t *cache = oidc_cfg_cache_impl_get(cfg);
	if (cache == NULL) {
		cache = &oidc_cache_shm;
		oidc_cfg_cache_impl_set(cfg, cache);
	}
	if ((cache->post_config != NULL) && (cache->post_config(pool, s) != OK))
		return HTTP_INTERNAL_SERVER_ERROR;
	if (oidc_refresh_mutex_post_config(s) != TRUE)
		return HTTP_INTERNAL_SERVER_ERROR;
	if ((oidc_cfg_metrics_hook_data_get(cfg) != NULL) && (oidc_metrics_post_config(s) != TRUE))
		return HTTP_INTERNAL_SERVER_ERROR;
	return OK;
}

/*
 * initialize the same in a child process
 */
void oidc_server_child_init(apr_pool_t *pool, const oidc_cfg_t *cfg, server_rec *s) {
	const oidc_cache_t *cache = oidc_cfg_cache_impl_get(cfg);
	if ((cache->child_init != NULL) && (cache->child_init(pool, s) != APR_SUCCESS))
		oidc_serror(s, "cfg->cache->child_init failed");
	oidc_refresh_mutex_child_init(pool, s);
	if ((oidc_cfg_metrics_hook_data_get(cfg) != NULL) && (oidc_metrics_child_init(pool, s) != APR_SUCCESS))
		oidc_serror(s, "oidc_metrics_cache_child_init failed");
}

/*
 * release the mutex for refreshing tokens and the metrics when the process ends
 */
void oidc_server_process_cleanup(oidc_cfg_t *cfg, server_rec *s) {
	oidc_refresh_mutex_destroy(s);
	if (oidc_cfg_metrics_hook_data_get(cfg) != NULL) {
		if (oidc_metrics_cleanup(s) != APR_SUCCESS) {
			oidc_serror(s, "oidc_metrics_cleanup failed");
		}
		oidc_cfg_metrics_hook_data_clear(cfg);
	}
}

/*
 * cleanup resources allocated in a process
 */
static apr_status_t oidc_process_cleanup(void *data) {

	server_rec *sp = (server_rec *)data;
	while (sp != NULL) {
		oidc_cfg_t *cfg = (oidc_cfg_t *)ap_get_module_config(sp->module_config, &auth_openidc_module);
		oidc_server_process_cleanup(cfg, sp);
		sp = sp->next;
	}

#if ((OPENSSL_VERSION_NUMBER < 0x10100000) && defined(OPENSSL_THREADS) && APR_HAS_THREADS)
	if (CRYPTO_get_locking_callback() == oidc_ssl_locking_callback)
		CRYPTO_set_locking_callback(NULL);
#ifdef OPENSSL_NO_THREADID
	if (CRYPTO_get_id_callback() == oidc_ssl_id_callback)
		CRYPTO_set_id_callback(NULL);
#else
	if (CRYPTO_THREADID_get_callback() == oidc_ssl_id_callback)
		CRYPTO_THREADID_set_callback(NULL);
#endif /* OPENSSL_NO_THREADID */

#endif /* (OPENSSL_VERSION_NUMBER < 0x10100000) && defined (OPENSSL_THREADS) && APR_HAS_THREADS */

	oidc_http_cleanup();

	ap_log_error(APLOG_MARK, APLOG_INFO, 0, (server_rec *)data, "%s - shutdown", NAMEVERSION);

	return APR_SUCCESS;
}

/*
 * handler that is called after the configuration phase; check if everything is OK
 */
static int oidc_post_config(apr_pool_t *pool, apr_pool_t *p1, apr_pool_t *p2, server_rec *s) {

	/* at startup httpd runs this hook twice and the first pass only checks the configuration: skip that one;
	 * a restart runs it once, and that is the first call for a module that the restart loaded */
	if (ap_state_query(AP_SQ_MAIN_STATE) == AP_SQ_MS_CREATE_PRE_CONFIG)
		return OK;

#ifdef USE_MEMCACHE
#define _OIDC_USE_MEMCACHE "yes"
#else
#define _OIDC_USE_MEMCACHE "no"
#endif

#ifdef USE_LIBHIREDIS
#define _OIDC_USE_REDIS "yes"
#else
#define _OIDC_USE_REDIS "no"
#endif

#ifdef USE_LIBJQ
#define _OIDC_USE_JQ "yes"
#else
#define _OIDC_USE_JQ "no"
#endif

	ap_log_error(APLOG_MARK, APLOG_INFO, 0, s,
		     "%s - init - cjose %s, %s, EC=%s, GCM=%s, Memcache=%s, Redis=%s, JQ=%s", NAMEVERSION,
		     oidc_jose_version(), oidc_util_openssl_version(s->process->pool),
		     OIDC_JOSE_EC_SUPPORT ? "yes" : "no", OIDC_JOSE_GCM_SUPPORT ? "yes" : "no", _OIDC_USE_MEMCACHE,
		     _OIDC_USE_REDIS, _OIDC_USE_JQ);

	if (oidc_util_key_fips_enabled() == TRUE)
		ap_log_error(APLOG_MARK, APLOG_INFO, 0, s,
			     "%s - OpenSSL operates in FIPS mode: an " OIDCCryptoPassphrase
			     " of fewer than %d characters is refused",
			     NAMEVERSION, OIDC_UTIL_KEY_FIPS_PASSPHRASE_LEN_MIN);

	oidc_http_init();

#if ((OPENSSL_VERSION_NUMBER < 0x10100000) && defined(OPENSSL_THREADS) && APR_HAS_THREADS)
	ssl_num_locks = CRYPTO_num_locks();
	ssl_locks = apr_pcalloc(s->process->pool, ssl_num_locks * sizeof(*ssl_locks));

	int i;
	for (i = 0; i < ssl_num_locks; i++)
		apr_thread_mutex_create(&(ssl_locks[i]), APR_THREAD_MUTEX_DEFAULT, s->process->pool);

#ifdef OPENSSL_NO_THREADID
	if (CRYPTO_get_locking_callback() == NULL && CRYPTO_get_id_callback() == NULL) {
		CRYPTO_set_locking_callback(oidc_ssl_locking_callback);
		CRYPTO_set_id_callback(oidc_ssl_id_callback);
	}
#else
	if (CRYPTO_get_locking_callback() == NULL && CRYPTO_THREADID_get_callback() == NULL) {
		CRYPTO_set_locking_callback(oidc_ssl_locking_callback);
		CRYPTO_THREADID_set_callback(oidc_ssl_id_callback);
	}
#endif /* OPENSSL_NO_THREADID */

#endif /* (OPENSSL_VERSION_NUMBER < 0x10100000) && defined (OPENSSL_THREADS) && APR_HAS_THREADS */

	apr_pool_cleanup_register(pool, s, oidc_process_cleanup, apr_pool_cleanup_null);

	/* must come after the oidc_process_cleanup registration: pool cleanups run last-in-first-out
	 * and the pooled easy handles have to be cleaned up before that cleanup's
	 * curl_global_cleanup() tears down libcurl underneath them */
	oidc_http_curl_pool_init(pool);

	if (oidc_cfg_dir_post_config(s) != OK)
		return HTTP_INTERNAL_SERVER_ERROR;

	server_rec *sp = s;
	while (sp != NULL) {
		oidc_cfg_t *cfg = (oidc_cfg_t *)ap_get_module_config(sp->module_config, &auth_openidc_module);
		if (oidc_server_post_config(pool, cfg, sp) != OK)
			return HTTP_INTERNAL_SERVER_ERROR;
		sp = sp->next;
	}

	return oidc_cfg_check_vhosts(pool, s);
}

static const authz_provider oidc_authz_claim_provider = {
    &oidc_authz_24_checker_claim,
    &oidc_authz_spec_parse_line,
};
#ifdef USE_LIBJQ
static const authz_provider oidc_authz_claims_expr_provider = {
    &oidc_authz_24_checker_claims_expr,
    NULL,
};
#endif

/*
 * initialize cache context in child process if required
 */
static void oidc_child_init(apr_pool_t *p, server_rec *s) {
	server_rec *sp = s;
	/* drop any curl handles inherited over fork(): their connections share descriptors and
	 * TLS state with the parent process */
	oidc_http_curl_pool_child_init();
#if (OPENSSL_VERSION_NUMBER < 0x10101000L)
	/* OpenSSL 1.1.1 and later reseed their random number generator after a fork by themselves; before that the
	 * processes that inherited one state differ only in what is mixed into each output, the process id above
	 * all, and a later child can be given the process id of an earlier one */
	if (RAND_poll() != 1)
		oidc_swarn(s, "RAND_poll failed: the random number generator of this process was not reseeded");
#endif
	while (sp != NULL) {
		const oidc_cfg_t *cfg = (oidc_cfg_t *)ap_get_module_config(sp->module_config, &auth_openidc_module);
		oidc_server_child_init(p, cfg, sp);
		sp = sp->next;
	}
}

/*
 * the lookups of the directive values that the configuration cannot implement itself
 */
static const oidc_cfg_vocabulary_t oidc_vocabulary = {
    .cache_backend_names = oidc_cache_backend_names,
    .cache_backend_get = oidc_cache_backend_get,
    .metrics_is_valid_classname = oidc_metrics_is_valid_classname,
    .proxy_auth_options = oidc_http_proxy_auth_options,
    .proxy_s2auth = oidc_http_proxy_s2auth,
};

void oidc_vocabulary_register(void) {
	oidc_cfg_vocabulary_register(&oidc_vocabulary);
}

/*
 * the module is about to be unloaded: the pool that register_hooks gets is the one that it is loaded in
 */
static apr_status_t oidc_unload_cleanup(void *data) {
	(void)data;
	oidc_cfg_pre_config_cleanup();
	return APR_SUCCESS;
}

/*
 * register our authentication and authorization hooks
 */
static void oidc_register_hooks(apr_pool_t *pool) {
	oidc_cfg_pre_config_init();
	/* registered here and not in post_config, which does nothing in the pass at startup that only checks the
	 * configuration: the module is unloaded after that pass as well */
	apr_pool_cleanup_register(pool, NULL, oidc_unload_cleanup, apr_pool_cleanup_null);
	/* before any directive of the module can be read: Apache runs register_hooks when it loads the module */
	oidc_vocabulary_register();
	ap_hook_post_config(oidc_post_config, NULL, NULL, APR_HOOK_LAST);
	ap_hook_child_init(oidc_child_init, NULL, NULL, APR_HOOK_MIDDLE);
	ap_hook_fixups(oidc_fixups, NULL, NULL, APR_HOOK_MIDDLE);
	/*
	 * the content handler must run before any other: authentication and authorization let requests through
	 * with r->user set to "" when the response is produced here instead (Discovery page, POST authentication
	 * request, POST preservation, step-up authentication), so a handler running before this one, such as
	 * mod_cache's with CacheQuickHandler Off or a mod_lua LuaMapHandler, would serve the protected content to
	 * an unauthenticated or unauthorized user; the successor constraints take precedence over the order
	 */
	static const char *const content_succ[] = {"mod_proxy.c", "mod_cache.c", "mod_lua.c", NULL};
	ap_hook_handler(oidc_content_handler, NULL, content_succ, APR_HOOK_REALLY_FIRST);
	ap_hook_insert_filter(oidc_filter_in_insert_filter, NULL, NULL, APR_HOOK_MIDDLE);
	ap_register_input_filter(OIDC_FILTER_IN_NAME, oidc_filter_in_filter, NULL, AP_FTYPE_RESOURCE);
	ap_hook_check_authn(oidc_check_user_id, NULL, NULL, APR_HOOK_MIDDLE, AP_AUTH_INTERNAL_PER_CONF);
	ap_register_auth_provider(pool, AUTHZ_PROVIDER_GROUP, OIDC_REQUIRE_CLAIM_NAME, "0", &oidc_authz_claim_provider,
				  AP_AUTH_INTERNAL_PER_CONF);
#ifdef USE_LIBJQ
	ap_register_auth_provider(pool, AUTHZ_PROVIDER_GROUP, OIDC_REQUIRE_CLAIMS_EXPR_NAME, "0",
				  &oidc_authz_claims_expr_provider, AP_AUTH_INTERNAL_PER_CONF);
#endif
}

// clang-format off
module AP_MODULE_DECLARE_DATA auth_openidc_module = {
    STANDARD20_MODULE_STUFF,
	oidc_cfg_dir_config_create,
	oidc_cfg_dir_config_merge,
	oidc_cfg_server_create,
	oidc_cfg_server_merge,
	oidc_cfg_cmds,
	oidc_register_hooks
};
// clang-format on
