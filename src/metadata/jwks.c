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
 * JWKS retrieval, caching, and validation for OIDC metadata.
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "cfg/dir.h"
#include "metadata/internal.h"

#include "cache/cache.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "proto/proto.h"

#include <apr_hash.h>
#include <apr_strings.h>

/*
 * the signed JWKS URI is used only when there is a key to verify its content with. Without one nothing tells what
 * the provider signed from what else may be served at that URL, and a document that is no JWT at all was taken
 * for the keys of the provider, unverified. A provider that has a plain JWKS URI as well, as one that advertises
 * a signed_jwks_uri next to its jwks_uri in its metadata, is asked for that one then.
 */
static apr_byte_t oidc_metadata_jwks_is_signed(const oidc_jwks_uri_t *jwks_uri) {
	return (jwks_uri->signed_uri != NULL) && (jwks_uri->jwk_list != NULL) && (jwks_uri->jwk_list->nelts > 0);
}

/*
 * the URL that the JWKs are obtained from; NULL when there is none that can be used
 */
static const char *oidc_metadata_jwks_url(const oidc_jwks_uri_t *jwks_uri) {
	return oidc_metadata_jwks_is_signed(jwks_uri) ? jwks_uri->signed_uri : jwks_uri->uri;
}

/*
 * where the JWKs are obtained: that URL, with its server validated as the caller says, which is the setting of
 * whoever the keys are for
 */
static oidc_metadata_source_t oidc_metadata_jwks_source(const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server) {
	const oidc_metadata_source_t source = {
	    .url = oidc_metadata_jwks_url(jwks_uri),
	    .ssl_validate_server = ssl_validate_server,
	};
	return source;
}

/* postfix of the cache key for what a signed JWKS URI serves, see oidc_metadata_jwks_cache_key() */
#define OIDC_METADATA_JWKS_SIGNED_POSTFIX "#signed"

/*
 * get the cache key for the JWKs of a specified URI. What a signed JWKS URI serves is cached as it was served, a
 * JWT, and under a key of its own: whoever reads it verifies it with the keys that are pinned for it, see
 * oidc_metadata_jwks_cached_decode(). The keys of a JWT that was verified for one provider are so never handed
 * to another that pins another key for the same URL, nor are keys that were obtained from that URL as a plain
 * JWKS URI.
 *
 * The key also says how the server of that URL was validated, see oidc_metadata_source_cache_key(): keys that were
 * obtained without validating the server are not handed to a virtual host on the same cache that validates it.
 */
static const char *oidc_metadata_jwks_cache_key(request_rec *r, const oidc_cfg_t *cfg, const oidc_jwks_uri_t *jwks_uri,
						int ssl_validate_server) {
	const oidc_metadata_source_t source = oidc_metadata_jwks_source(jwks_uri, ssl_validate_server);
	const char *key = oidc_metadata_source_cache_key(r, cfg, &source);
	if (oidc_metadata_jwks_is_signed(jwks_uri) == FALSE)
		return key;
	return apr_pstrcat(r->pool, key, OIDC_METADATA_JWKS_SIGNED_POSTFIX, NULL);
}

/* rate-limit forced (i.e. cache-bypassing) refreshes of a jwks_uri to one per this many seconds */
#define OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_DEFAULT 60

/* environment variable overriding that window, in seconds; 0 turns the rate limit off entirely */
#define OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_ENVVAR "OIDC_JWKS_FORCED_REFRESH_INTERVAL"

/* upper bound on the window: past an hour a genuine key rollover would go unnoticed for too long */
#define OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_MAX 3600

/*
 * postfix distinguishing the forced-refresh marker from the JWKs document under the same key. There are two, one
 * for each reason to fetch keys that are in the cache, so that each has a rate limit of its own:
 *  - "#forced": a key is needed that is not among the cached ones, or a signature does not verify with them, so the
 *    provider may have rolled its keys over. That is rare, and the fetch is what makes the request succeed.
 *  - "#latest": the keys are wanted as the provider has them now, whatever the cache holds: for the key to encrypt
 *    a request object with, which is for every such request. With one marker for both, that used up the fetch of
 *    the first: a key that the provider began to sign with in the interval after an encrypted request object was
 *    not fetched, and every token signed with it was refused until the interval was over.
 */
#define OIDC_METADATA_JWKS_FORCED_REFRESH_POSTFIX "#forced"
#define OIDC_METADATA_JWKS_LATEST_POSTFIX "#latest"

/* the value of a marker once the fetch that it was written for is over; until then it is the time, in microseconds,
 * at which that fetch began */
#define OIDC_METADATA_JWKS_FORCED_REFRESH_DONE "done"

/* how long a request that waits for the fetch of another request sleeps before it looks at the marker again, in
 * milliseconds: this long at first, then twice as long every time, up to the maximum */
#define OIDC_METADATA_JWKS_FORCED_REFRESH_POLL_MIN 10
#define OIDC_METADATA_JWKS_FORCED_REFRESH_POLL_MAX 250

/*
 * Forced-refresh rate-limit window. OIDC_JWKS_FORCED_REFRESH_INTERVAL accepts 0-3600 seconds;
 * invalid values retain the safe default.
 */
static int oidc_metadata_jwks_forced_refresh_interval(request_rec *r) {
	int interval = 0;
	const char *s_interval =
	    (r->subprocess_env != NULL)
		? apr_table_get(r->subprocess_env, OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_ENVVAR)
		: NULL;

	if (s_interval == NULL)
		return OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_DEFAULT;

	if ((_oidc_str_to_int_checked(s_interval, &interval) == FALSE) || (interval < 0) ||
	    (interval > OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_MAX)) {
		oidc_warn(
		    r, "ignoring %s value \"%s\": must be an integer number of seconds between 0 and %d; using %d",
		    OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_ENVVAR, s_interval,
		    OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_MAX, OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_DEFAULT);
		return OIDC_METADATA_JWKS_FORCED_REFRESH_INTERVAL_DEFAULT;
	}

	return interval;
}

/* the shared-cache key recording that a forced refresh of this jwks_uri was recently attempted, for one of the
 * two reasons (postfix): the key of the JWKs that such a refresh replaces, so one for each document in the cache */
static const char *oidc_metadata_jwks_forced_refresh_key(request_rec *r, const oidc_cfg_t *cfg,
							 const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server,
							 const char *postfix) {
	return apr_pstrcat(r->pool, oidc_metadata_jwks_cache_key(r, cfg, jwks_uri, ssl_validate_server), postfix, NULL);
}

/*
 * Check whether a forced refresh was made within the rate-limit window, going by its marker, which is returned in
 * *value when there is one. Unauthenticated unknown-key requests must not each trigger an outbound fetch. This
 * check has no side effects; oidc_metadata_jwks_get_for() records the attempt.
 */
static apr_byte_t oidc_metadata_jwks_forced_refresh_marked(request_rec *r, const char *key, char **value) {
	*value = NULL;
	/* a zero-length window disables the guard: never report a forced refresh as throttled, whatever
	 * marker an earlier request may have left in the cache */
	if (oidc_metadata_jwks_forced_refresh_interval(r) == 0)
		return FALSE;
	if (oidc_cache_get_jwks(r, key, value) == FALSE) {
		/* Fail the throttle closed on cache errors to prevent unknown-key fetches during an outage. */
		oidc_warn(r, "cache lookup for the JWKs forced-refresh throttle failed; treating the forced refresh "
			     "as throttled");
		*value = NULL;
		return TRUE;
	}
	return (*value != NULL);
}

/*
 * TRUE when a forced refresh of this jwks_uri for a key that is not in the cache is rate-limited now
 */
apr_byte_t oidc_metadata_jwks_forced_refresh_throttled(request_rec *r, const oidc_cfg_t *cfg,
						       const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server) {
	char *value = NULL;
	return oidc_metadata_jwks_forced_refresh_marked(
	    r,
	    oidc_metadata_jwks_forced_refresh_key(r, cfg, jwks_uri, ssl_validate_server,
						  OIDC_METADATA_JWKS_FORCED_REFRESH_POSTFIX),
	    &value);
}

/* record a forced-refresh attempt so the next one within the window is rate-limited; stamped before
 * the fetch rather than after it, so a jwks_uri that is down or slow is not retried per request. The marker holds
 * the time at which the fetch begins, for the requests that wait for it, and *expiry is when it ends: 0 when
 * nothing was recorded */
static apr_byte_t oidc_metadata_jwks_forced_refresh_stamp(request_rec *r, const char *key, apr_time_t *expiry) {
	const int interval = oidc_metadata_jwks_forced_refresh_interval(r);
	const apr_time_t now = apr_time_now();
	*expiry = 0;
	/* with the guard disabled there is nothing to record: writing a marker that expires immediately
	 * would still put an entry in the shared cache on every forced refresh */
	if (interval == 0)
		return TRUE;
	*expiry = now + apr_time_from_sec(interval);
	return oidc_cache_set_jwks(r, key, apr_psprintf(r->pool, "%" APR_TIME_T_FMT, now), *expiry);
}

/* record that the fetch of a marker is over, whatever came of it, for the requests that wait for it. The marker
 * ends when it would have: the window counts from before the fetch */
static void oidc_metadata_jwks_forced_refresh_done(request_rec *r, const char *key, apr_time_t expiry) {
	if (expiry == 0)
		return;
	if (oidc_cache_set_jwks(r, key, OIDC_METADATA_JWKS_FORCED_REFRESH_DONE, expiry) == FALSE)
		oidc_warn(r, "could not record that the forced refresh of the JWKs is over: requests that wait for "
			     "it do so for as long as it could have taken");
}

/* the time at which the fetch of a marker began, 0 when the marker says that it is over or there is none. The "1"
 * that earlier versions wrote, and may have left in a cache that outlives an upgrade, is a fetch of long ago */
static apr_time_t oidc_metadata_jwks_forced_refresh_began(const char *value) {
	if ((value == NULL) || (_oidc_strcmp(value, OIDC_METADATA_JWKS_FORCED_REFRESH_DONE) == 0))
		return 0;
	return _oidc_str_to_time(value, 0);
}

/*
 * wait until the fetch that another request is making is over, when value, the marker of that fetch, says that it
 * may be under way.
 *
 * The marker is written before the fetch. A request for the same unknown key that arrived while the fetch was
 * under way found the marker, was rate-limited, and went by the cached keys, which do not have that key until the
 * fetch is over: it failed ("could not find a key"), although the key was on its way. After a key rollover that
 * was every login that ended while the first one fetched the keys. Such a request waits now, and then reads the
 * keys that the other request stored.
 *
 * It waits for as long as one attempt to fetch the keys may take at most, counted from the moment at which the
 * fetch began, and not from its own arrival. So nobody waits for a fetch that is not being made: after a fetch that
 * is over a request for a key that does not exist is turned down at once, as it was, and a marker whose process
 * never finished its fetch holds requests up until that moment and not for the rest of the window.
 */
static void oidc_metadata_jwks_forced_refresh_wait(request_rec *r, const oidc_cfg_t *cfg, const char *key,
						   const char *value) {
	const apr_time_t began = oidc_metadata_jwks_forced_refresh_began(value);
	const apr_time_t start = apr_time_now();
	apr_time_t now = start;
	apr_interval_time_t interval = apr_time_from_msec(OIDC_METADATA_JWKS_FORCED_REFRESH_POLL_MIN);
	char *marker = NULL;

	if (began == 0)
		return;

	/* the time is that of the server that makes the fetch, which may be another one on the same cache, with a
	 * clock that is ahead of this one: that does not make the wait longer */
	const apr_time_t deadline =
	    ((began < now) ? began : now) + apr_time_from_sec(oidc_cfg_http_timeout_long_get(cfg)->request_timeout);

	/* began longer ago than it can take: left by a process that never finished it, or by an earlier version */
	if (now >= deadline)
		return;

	oidc_debug(r, "waiting for the forced refresh of another request, for %" APR_TIME_T_FMT " ms at most",
		   apr_time_as_msec(deadline - now));

	while (now < deadline) {
		apr_sleep((now + interval < deadline) ? interval : (deadline - now));
		/* a cache error ends the wait, as does a marker that is gone: the window is over */
		if ((oidc_cache_get_jwks(r, key, &marker) == FALSE) ||
		    (oidc_metadata_jwks_forced_refresh_began(marker) == 0)) {
			oidc_debug(r, "the forced refresh of another request is over: waited %" APR_TIME_T_FMT " ms",
				   apr_time_as_msec(apr_time_now() - start));
			return;
		}
		interval *= 2;
		if (interval > apr_time_from_msec(OIDC_METADATA_JWKS_FORCED_REFRESH_POLL_MAX))
			interval = apr_time_from_msec(OIDC_METADATA_JWKS_FORCED_REFRESH_POLL_MAX);
		now = apr_time_now();
	}

	oidc_warn(r, "the forced refresh of the JWKs that another request began is not over after the time that it "
		     "may take: not waiting for it any longer");
}

/*
 * checks if a parsed JWKs file is a valid one, cq. contains "keys"
 */
static apr_byte_t oidc_metadata_jwks_is_valid(request_rec *r, const char *url, const oidc_json_t *j_jwks) {

	const oidc_json_t *keys = oidc_json_object_get(j_jwks, OIDC_METADATA_KEYS);
	if ((keys == NULL) || (!oidc_json_is_array(keys))) {
		oidc_error(
		    r, "JWKs JSON metadata obtained from URL \"%s\" did not contain a \"" OIDC_METADATA_KEYS "\" array",
		    url);
		return FALSE;
	}
	return TRUE;
}

/*
 * verify the JWT that a signed JWKS URI serves with the keys that are pinned for it, and return its payload: the JWKs
 */
static apr_byte_t oidc_metadata_jwks_signed_payload(request_rec *r, const oidc_jwks_uri_t *jwks_uri, const char *s_jwt,
						    const char **payload) {
	oidc_jwt_t *jwt = NULL;
	oidc_jose_error_t err;
	apr_hash_t *keys = apr_hash_make(r->pool);

	oidc_debug(r, "signed_jwks verifier keys count=%d", jwks_uri->jwk_list->nelts);
	for (int i = 0; i < jwks_uri->jwk_list->nelts; i++) {
		oidc_jwk_t *jwk = APR_ARRAY_IDX(jwks_uri->jwk_list, i, oidc_jwk_t *);
		if (jwk->kid != NULL) {
			oidc_debug(r, "signed_jwks verifier kid=%s", jwk->kid);
			apr_hash_set(keys, jwk->kid, APR_HASH_KEY_STRING, jwk);
		} else {
			const char *kid = apr_psprintf(r->pool, "%d", apr_hash_count(keys));
			oidc_debug(r, "signed_jwks verifier kid=%s", kid);
			apr_hash_set(keys, kid, APR_HASH_KEY_STRING, jwk);
		}
	}

	if (oidc_jose_jwt_parse(r->pool, s_jwt, &jwt, keys, FALSE, &err) == FALSE) {
		oidc_error(r, "parsing JWT failed: %s", oidc_jose_e2s(r->pool, err));
		return FALSE;
	}

	oidc_debug(r, "successfully parsed JWT returned from \"signed_jwks_uri\" endpoint");

	if (oidc_jose_jwt_verify(r->pool, jwt, keys, &err) == FALSE) {
		oidc_error(r, "verifying JWT failed: %s", oidc_jose_e2s(r->pool, err));
		oidc_jose_jwt_destroy(jwt);
		return FALSE;
	}

	const oidc_proto_jwt_validation_t validation = {
	    .issuer = NULL,
	    .require_exp = FALSE,
	    .require_iat = FALSE,
	    .iat_slack = OIDC_IAT_SLACK_DISABLED,
	};
	if (oidc_proto_jwt_validate(r, jwt, &validation) == FALSE) {
		oidc_jose_jwt_destroy(jwt);
		return FALSE;
	}

	oidc_debug(r, "successfully verified and validated JWKs JWT");

	*payload = jwt->payload.value.str;
	oidc_jose_jwt_destroy(jwt);

	return TRUE;
}

/*
 * decode the JWKs that came from the cache. What a signed JWKS URI served is verified first, with the keys that are
 * pinned for the provider that asks now: those may not be the keys that it was verified with when it was stored
 */
static apr_byte_t oidc_metadata_jwks_cached_decode(request_rec *r, const oidc_jwks_uri_t *jwks_uri, const char *value,
						   oidc_json_t **j_jwks) {
	const char *jwks = value;

	if ((oidc_metadata_jwks_is_signed(jwks_uri) == TRUE) &&
	    (oidc_metadata_jwks_signed_payload(r, jwks_uri, value, &jwks) == FALSE)) {
		oidc_warn(r,
			  "the cached JWT of the signed JWKS URI \"%s\" does not verify with the keys that are set for "
			  "it here: obtaining it again",
			  jwks_uri->signed_uri);
		return FALSE;
	}

	if (oidc_json_decode_and_check_error(r, jwks, j_jwks) == FALSE) {
		oidc_warn(r, "JSON parsing of cached JWKs data failed");
		return FALSE;
	}

	return TRUE;
}

/*
 * helper function to get the JWKs for the specified issuer
 */
static apr_byte_t oidc_metadata_jwks_retrieve_and_cache(request_rec *r, const oidc_cfg_t *cfg,
							const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server,
							oidc_json_t **j_jwks) {

	char *response = NULL;
	const oidc_metadata_source_t source = oidc_metadata_jwks_source(jwks_uri, ssl_validate_server);
	const char *url = source.url;

	if ((jwks_uri->signed_uri != NULL) && (oidc_metadata_jwks_is_signed(jwks_uri) == FALSE))
		oidc_warn(r,
			  "the signed JWKS URI \"%s\" is not used, since there is no key to verify its content with: "
			  "the keys are obtained from the JWKS URI \"%s\"",
			  jwks_uri->signed_uri, url);

	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);

	/* get the JWKs from the specified URL with the specified parameters */
	if (oidc_metadata_source_fetch(r, cfg, &source, oidc_cfg_http_timeout_long_get(cfg), &response) == FALSE) {
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_JWKS_ERROR);
		return FALSE;
	}

	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_JWKS, timing_start);

	/* the keys are in the payload of what a signed JWKS URI serves, once that verifies */
	const char *jwks = response;
	if ((oidc_metadata_jwks_is_signed(jwks_uri) == TRUE) &&
	    (oidc_metadata_jwks_signed_payload(r, jwks_uri, response, &jwks) == FALSE))
		return FALSE;

	/* decode and see if it is not an error response somehow */
	if (oidc_json_decode_and_check_error(r, jwks, j_jwks) == FALSE) {
		oidc_error(r, "JSON parsing of JWKs published at the jwks_uri failed");
		return FALSE;
	}

	/* check to see if it is a set of valid JWKs */
	if (oidc_metadata_jwks_is_valid(r, url, *j_jwks) == FALSE) {
		/* the decoded object is ours now; release it before bailing */
		oidc_json_decref(*j_jwks);
		*j_jwks = NULL;
		return FALSE;
	}

	/* store the JWKs in the cache: for a signed JWKS URI the JWT as it was served, verified again when read */
	oidc_cache_set_jwks(r, oidc_metadata_jwks_cache_key(r, cfg, jwks_uri, ssl_validate_server), response,
			    apr_time_now() + apr_time_from_sec(oidc_cfg_jwks_uri_refresh_interval_get(jwks_uri)));

	return TRUE;
}

/*
 * return JWKs for the specified issuer; postfix names the marker that limits a forced refresh, i.e. the reason
 * for which *refresh is set
 */
static apr_byte_t oidc_metadata_jwks_get_for(request_rec *r, const oidc_cfg_t *cfg, const oidc_jwks_uri_t *jwks_uri,
					     int ssl_validate_server, oidc_json_t **j_jwks, apr_byte_t *refresh,
					     const char *postfix) {
	char *value = NULL;
	const char *url = oidc_metadata_jwks_url(jwks_uri);
	/* a forced refresh that was throttled, could not be stamped, or already fetched-and-failed: the
	 * fallback path below must not turn round and fetch again, which would defeat the rate limit */
	apr_byte_t forced_refresh_attempted = FALSE;

	if (url == NULL) {
		oidc_error(r,
			   "no keys can be obtained: the signed JWKS URI \"%s\" has no key to verify its content with "
			   "(the 2nd parameter of " OIDCProviderSignedJwksUri
			   " or \"signed_jwks_uri_key\" in the .conf "
			   "file of the provider) and there is no JWKS URI to use in its place",
			   jwks_uri->signed_uri ? jwks_uri->signed_uri : "");
		return FALSE;
	}

	oidc_debug(r, "enter, %sjwks_uri=%s, refresh=%d", oidc_metadata_jwks_is_signed(jwks_uri) ? "signed_" : "", url,
		   *refresh);

	/* see if we need to do a forced refresh */
	if (*refresh == TRUE) {
		const char *marker =
		    oidc_metadata_jwks_forced_refresh_key(r, cfg, jwks_uri, ssl_validate_server, postfix);
		apr_time_t expiry = 0;
		forced_refresh_attempted = TRUE;
		if (oidc_metadata_jwks_forced_refresh_marked(r, marker, &value) == TRUE) {
			oidc_debug(r,
				   "not refreshing the JWKs from URI \"%s\": a forced refresh was already "
				   "attempted less than %d seconds ago",
				   url, oidc_metadata_jwks_forced_refresh_interval(r));
			/* the keys that it obtains are the ones to go by: wait for it when it is not over yet */
			oidc_metadata_jwks_forced_refresh_wait(r, cfg, marker, value);
			// fall back to any cached JWKs
		} else if (oidc_metadata_jwks_forced_refresh_stamp(r, marker, &expiry) == FALSE) {
			oidc_warn(r, "not refreshing the JWKs from URI \"%s\": could not record the rate-limit marker",
				  url);
			// fall back to any cached JWKs
		} else {
			oidc_debug(r, "doing a forced refresh of the JWKs from URI \"%s\"", url);
			const apr_byte_t rc =
			    oidc_metadata_jwks_retrieve_and_cache(r, cfg, jwks_uri, ssl_validate_server, j_jwks);
			/* after the keys are stored, so that who waited for this finds them */
			oidc_metadata_jwks_forced_refresh_done(r, marker, expiry);
			if (rc == TRUE)
				return TRUE;
			// else: fall back to any cached JWKs
		}
	}

	/* see if the JWKs is cached, verifies where it has to and decodes cleanly (a cached error response is treated
	 * as a miss) */
	value = NULL;
	if ((oidc_cache_get_jwks(r, oidc_metadata_jwks_cache_key(r, cfg, jwks_uri, ssl_validate_server), &value) ==
	     TRUE) &&
	    (value != NULL) && (oidc_metadata_jwks_cached_decode(r, jwks_uri, value, j_jwks) == FALSE))
		value = NULL;

	if (value == NULL) {
		/* a forced refresh that was throttled or already failed must not fall through into another
		 * unguarded fetch. An ordinary initial cache miss (no forced refresh was requested) is not
		 * throttled and still fetches normally. */
		if (forced_refresh_attempted == TRUE)
			return FALSE;
		/* it is non-existing, invalid or expired: do a forced refresh */
		*refresh = TRUE;
		return oidc_metadata_jwks_retrieve_and_cache(r, cfg, jwks_uri, ssl_validate_server, j_jwks);
	}

	return TRUE;
}

/*
 * return JWKs for the specified issuer: the cached ones, or with *refresh set the ones that are fetched for a key
 * that the cached ones do not have
 */
apr_byte_t oidc_metadata_jwks_get(request_rec *r, const oidc_cfg_t *cfg, const oidc_jwks_uri_t *jwks_uri,
				  int ssl_validate_server, oidc_json_t **j_jwks, apr_byte_t *refresh) {
	return oidc_metadata_jwks_get_for(r, cfg, jwks_uri, ssl_validate_server, j_jwks, refresh,
					  OIDC_METADATA_JWKS_FORCED_REFRESH_POSTFIX);
}

/*
 * return JWKs for the specified issuer as the provider has them now, for a use that is not to go by the cache
 */
apr_byte_t oidc_metadata_jwks_get_latest(request_rec *r, const oidc_cfg_t *cfg, const oidc_jwks_uri_t *jwks_uri,
					 int ssl_validate_server, oidc_json_t **j_jwks) {
	apr_byte_t refresh = TRUE;
	return oidc_metadata_jwks_get_for(r, cfg, jwks_uri, ssl_validate_server, j_jwks, &refresh,
					  OIDC_METADATA_JWKS_LATEST_POSTFIX);
}
