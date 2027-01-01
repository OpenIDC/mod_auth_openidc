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
 * The cache of the access tokens that were validated, by introspection or as a JWT: the key of an entry,
 * how long it may stay and what is in it
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "cache/cache.h"
#include "cfg/dir.h"
#include "cfg/oauth.h"
#include "handle/oauth.h"
#include "http/http.h"
#include "jose/jose.h"
#include "util/util.h"

/*
 * Bound the cache entry by the configured expiry claim. Missing or nonnumeric mandatory claims
 * fail; optional unusable claims and nonpositive numeric claims leave the default unchanged.
 */
apr_byte_t oidc_oauth_cache_expiry(request_rec *r, const oidc_json_t *introspection_response,
				   const char *expiry_claim_name,
				   oidc_oauth_introspection_token_expiry_claim_format_t expiry_format,
				   oidc_oauth_introspection_token_expiry_claim_required_t expiry_required,
				   apr_time_t *cache_until) {

	apr_byte_t expiry_claim_is_mandatory = (expiry_required == OIDC_TOKEN_EXPIRY_CLAIM_REQUIRED_MANDATORY);

	oidc_debug(r, "expiry_claim_name=%s, expiry_format=%d, expiry_claim_is_mandatory=%d", expiry_claim_name,
		   expiry_format, expiry_claim_is_mandatory);

	const oidc_json_t *expiry = oidc_json_object_get(introspection_response, expiry_claim_name);

	if (expiry == NULL) {
		if (expiry_claim_is_mandatory) {
			oidc_error(r, "the token claims did not contain the mandatory \"%s\" expiry claim",
				   expiry_claim_name);
			return FALSE;
		}
		return TRUE;
	}

	/*
	 * a NumericDate is a JSON number and may hold a non-integer value (RFC 7519 section 2), so accept any
	 * number here: this matches what oidc_proto_jwt_validate accepted when it verified the same claim
	 */
	if (!oidc_json_is_number(expiry)) {
		if (expiry_claim_is_mandatory) {
			oidc_error(r,
				   "the token claims contain a \"%s\" expiry claim but it is not a JSON number (RFC "
				   "7519 section 2)",
				   expiry_claim_name);
			return FALSE;
		}
		oidc_warn(r,
			  "the token claims contain an (optional) \"%s\" expiry claim that is not a JSON number (RFC "
			  "7519 section 2); caching the result for the default %d seconds instead",
			  expiry_claim_name, OIDC_OAUTH_CACHE_DEFAULT_EXPIRY_SECONDS);
		return TRUE;
	}

	/* Truncate to expire no later than the claim; clamp the double before converting it. */
	double value = oidc_json_number_value(expiry);
	if (!(value > 0)) {
		/* NB: the value itself is not logged: it comes from the token or the introspection response and
		 * formatting an arbitrary double takes hundreds of digits */
		oidc_warn(r,
			  "the \"%s\" expiry claim has a value that is not greater than 0; caching the result for the "
			  "default %d seconds instead",
			  expiry_claim_name, OIDC_OAUTH_CACHE_DEFAULT_EXPIRY_SECONDS);
		return TRUE;
	}

	*cache_until = oidc_util_apr_time_from_sec(value);
	if (expiry_format == OIDC_TOKEN_EXPIRY_CLAIM_FORMAT_RELATIVE)
		*cache_until = oidc_util_apr_time_add(*cache_until, apr_time_now());

	return TRUE;
}

#define OIDC_OAUTH_CACHE_KEY_RESPONSE "r"
#define OIDC_OAUTH_CACHE_KEY_TIMESTAMP "t"

static const char *oidc_oauth_cache_key_str(const char *s) {
	return (s != NULL) ? s : "";
}

static int oidc_oauth_cache_key_cmp(const void *a, const void *b) {
	return _oidc_strcmp(*(const char *const *)a, *(const char *const *)b);
}

/*
 * add the JSON serialization of each local verification key, sorted so that the result does not
 * depend on configuration order or on the iteration order of the shared key hash table
 */
static apr_byte_t oidc_oauth_cache_key_add_jwks(request_rec *r, const oidc_cfg_t *cfg, apr_array_header_t *parts) {
	const apr_array_header_t *public_keys = oidc_cfg_oauth_verify_public_keys_get(cfg);
	apr_hash_t *shared_keys = oidc_cfg_oauth_verify_shared_keys_get(cfg);
	apr_array_header_t *keys = apr_array_make(r->pool, 4, sizeof(const char *));
	oidc_jose_error_t err;
	char *s_json = NULL;

	for (int i = 0; (public_keys != NULL) && (i < public_keys->nelts); i++) {
		if (oidc_jose_jwk_to_json(r->pool, APR_ARRAY_IDX(public_keys, i, const oidc_jwk_t *), &s_json, &err) ==
		    FALSE)
			goto error;
		APR_ARRAY_PUSH(keys, const char *) = s_json;
	}

	for (apr_hash_index_t *hi = (shared_keys != NULL) ? apr_hash_first(r->pool, shared_keys) : NULL; hi != NULL;
	     hi = apr_hash_next(hi)) {
		void *jwk = NULL;
		apr_hash_this(hi, NULL, NULL, &jwk);
		if (oidc_jose_jwk_to_json(r->pool, (const oidc_jwk_t *)jwk, &s_json, &err) == FALSE)
			goto error;
		APR_ARRAY_PUSH(keys, const char *) = s_json;
	}

	qsort(keys->elts, keys->nelts, keys->elt_size, oidc_oauth_cache_key_cmp);
	apr_array_cat(parts, keys);
	return TRUE;

error:
	oidc_error(r, "oidc_jose_jwk_to_json failed: %s", oidc_jose_e2s(r->pool, err));
	return FALSE;
}

/*
 * what the key says of a server that had a part in the validation, the introspection endpoint or the JWKs URI:
 * its URL and how it is validated (OIDCOAuthSSLValidateServer, OIDCCABundlePath), as the key of a document that
 * a provider serves does, see oidc_http_cache_key(). What a server said of a token to a virtual host that does not
 * validate that server is so not used by one on the same cache that does. Empty when there is no such server.
 */
static const char *oidc_oauth_cache_key_server(request_rec *r, const oidc_cfg_t *cfg, const char *url) {
	if (url == NULL)
		return "";
	return oidc_http_cache_key(r->pool, cfg, url, oidc_cfg_oauth_ssl_validate_server_get(cfg));
}

/*
 * return the cache key for the validation result of an access token: the result is only valid for
 * the verifier that produced it, so bind it to the introspection endpoint, how its server is validated and the
 * client, or to the JWKs URI, how its server is validated and the local verification keys; returns NULL when
 * the key cannot be constructed
 */
const char *oidc_oauth_cache_key(request_rec *r, const oidc_cfg_t *cfg, const char *access_token) {
	apr_array_header_t *parts = apr_array_make(r->pool, 8, sizeof(const char *));
	const char *url = oidc_cfg_oauth_introspection_endpoint_url_get(cfg);
	char *binding = NULL;

	if (url != NULL) {
		APR_ARRAY_PUSH(parts, const char *) = "introspect";
		APR_ARRAY_PUSH(parts, const char *) = oidc_oauth_cache_key_server(r, cfg, url);
		APR_ARRAY_PUSH(parts, const char *) = oidc_oauth_cache_key_str(oidc_cfg_oauth_client_id_get(cfg));
	} else {
		APR_ARRAY_PUSH(parts, const char *) = "jwt";
		APR_ARRAY_PUSH(parts, const char *) =
		    oidc_oauth_cache_key_server(r, cfg, oidc_cfg_oauth_verify_jwks_uri_get(cfg));
		if (oidc_oauth_cache_key_add_jwks(r, cfg, parts) == FALSE)
			return NULL;
	}

	if (oidc_jose_hash_string_and_base64url_encode(r, OIDC_JOSE_ALG_SHA256, apr_array_pstrcat(r->pool, parts, '\n'),
						       &binding) == FALSE)
		return NULL;

	return apr_pstrcat(r->pool, binding, ".", access_token, NULL);
}

/*
 * the cache key of an access token's validation result as oidc_oauth_check_userid() stores it, i.e. with the
 * endpoints obtained from OIDCOAuthServerMetadataURL when configured
 */
const char *oidc_oauth_cache_key_resolved(request_rec *r, oidc_cfg_t *cfg, const char *access_token) {
	return oidc_oauth_cache_key(r, oidc_oauth_provider_config(r, cfg), access_token);
}

/*
 * cache the OAuth 2.0 introspection results for the specified access token
 */
apr_byte_t oidc_oauth_cache_set(request_rec *r, const oidc_cfg_t *cfg, apr_time_t cache_until, const char *access_token,
				oidc_json_t *json) {

	/* no cache mode */
	int token_introspection_interval = oidc_cfg_dir_token_introspection_interval_get(r);
	if (token_introspection_interval == OIDC_TOKEN_INTROSPECTION_INTERVAL_NO_CACHE) {
		oidc_debug(r, "not caching introspection result");
		return TRUE;
	}

	const char *key = oidc_oauth_cache_key(r, cfg, access_token);
	if (key == NULL)
		return FALSE;

	oidc_debug(r, "caching introspection result");

	oidc_json_t *cache_entry = oidc_json_object();
	oidc_json_object_set(cache_entry, OIDC_OAUTH_CACHE_KEY_RESPONSE, json);
	oidc_json_object_set_new(cache_entry, OIDC_OAUTH_CACHE_KEY_TIMESTAMP,
				 oidc_json_integer(apr_time_sec(apr_time_now())));
	const char *cache_value = oidc_json_encode(r->pool, cache_entry, OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT);

	/* set it in the cache so subsequent request don't need to validate the access_token and get the claims anymore
	 */
	oidc_cache_set_access_token(r, key, cache_value, cache_until);

	oidc_json_decref(cache_entry);

	return TRUE;
}

apr_byte_t oidc_oauth_cache_get(request_rec *r, const oidc_cfg_t *cfg, const char *access_token, oidc_json_t **json) {
	oidc_json_t *cache_entry = NULL;
	char *s_cache_entry = NULL;

	/* no cache mode */
	int token_introspection_interval = oidc_cfg_dir_token_introspection_interval_get(r);
	if (token_introspection_interval == OIDC_TOKEN_INTROSPECTION_INTERVAL_NO_CACHE) {
		return FALSE;
	}

	const char *key = oidc_oauth_cache_key(r, cfg, access_token);
	if (key == NULL)
		return FALSE;

	oidc_cache_get_access_token(r, key, &s_cache_entry);

	if (s_cache_entry == NULL)
		return FALSE;

	if (oidc_json_decode_object(r, s_cache_entry, &cache_entry) == FALSE) {
		*json = NULL;
		return FALSE;
	}

	/* compare the timestamp against the freshness requirement */
	const oidc_json_t *v = oidc_json_object_get(cache_entry, OIDC_OAUTH_CACHE_KEY_TIMESTAMP);
	apr_time_t now = apr_time_sec(apr_time_now());
	if ((token_introspection_interval > 0) && (now > oidc_json_integer_value(v) + token_introspection_interval)) {

		/* printout info about the event */
		char buf[APR_RFC822_DATE_LEN + 1];
		apr_rfc822_date(buf, apr_time_from_sec(oidc_json_integer_value(v)));
		oidc_debug(r,
			   "token that was validated/cached at: [%s], does not meet token freshness requirement: %d)",
			   buf, token_introspection_interval);

		/* invalidate the cache entry */
		*json = NULL;
		oidc_json_decref(cache_entry);
		return FALSE;
	}

	oidc_debug(r, "returning cached introspection result that meets freshness requirements: %s", s_cache_entry);

	/* we've got a cached introspection result that is still valid for this path's requirements */
	*json = oidc_json_copy(oidc_json_object_get(cache_entry, OIDC_OAUTH_CACHE_KEY_RESPONSE));

	oidc_json_decref(cache_entry);
	return TRUE;
}
