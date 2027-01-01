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

/*
 * find the configuration of the Provider for a request: the statically configured one, the one of an
 * issuer from the metadata directory, or the one that issued the session
 */

#include "handle/handle.h"
#include "metadata/metadata.h"

/*
 * let go of the keys of the provider that a request made a copy of: the copy is memory of the request, the keys
 * that it holds are not, and each of them counts who holds it
 */
static apr_status_t oidc_provider_copy_cleanup(void *data) {
	oidc_cfg_provider_destroy((oidc_provider_t *)data);
	return APR_SUCCESS;
}

/*
 * return the static provider configuration, i.e. from a metadata URL or configuration primitives
 */
apr_byte_t oidc_provider_static_config(request_rec *r, oidc_cfg_t *cfg, oidc_provider_t **provider) {

	oidc_json_t *j_provider = NULL;

	/* see if we should configure a static provider based on external (cached) metadata */
	if ((oidc_cfg_metadata_dir_get(cfg) != NULL) ||
	    (oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(cfg)) == NULL)) {
		*provider = oidc_cfg_provider_get(cfg);
		return TRUE;
	}

	if (oidc_metadata_provider_url_get(r, cfg, &j_provider) == FALSE)
		return FALSE;

	*provider = oidc_cfg_provider_copy(r->pool, oidc_cfg_provider_get(cfg));
	apr_pool_cleanup_register(r->pool, *provider, oidc_provider_copy_cleanup, apr_pool_cleanup_null);

	if (oidc_metadata_provider_parse(r, cfg, j_provider, *provider) == FALSE) {
		oidc_error(r, "could not parse metadata from url: %s",
			   oidc_cfg_provider_metadata_url_get(oidc_cfg_provider_get(cfg)));
		oidc_json_decref(j_provider);
		return FALSE;
	}

	oidc_json_decref(j_provider);

	return TRUE;
}

/*
 * return the oidc_provider_t struct for the specified issuer
 */
oidc_provider_t *oidc_provider_for_issuer(request_rec *r, oidc_cfg_t *cfg, const char *issuer,
					  apr_byte_t allow_discovery) {

	/* by default we'll assume that we're dealing with a single statically configured OP */
	oidc_provider_t *provider = NULL;
	if (oidc_provider_static_config(r, cfg, &provider) == FALSE)
		return NULL;

	/* if a metadata directory was configured, try and get the provider settings from there; there
	 * are none for a missing issuer, whose metadata file name cannot be derived */
	if ((oidc_cfg_metadata_dir_get(cfg) != NULL) &&
	    ((issuer == NULL) || (oidc_metadata_get(r, cfg, issuer, &provider, allow_discovery) == FALSE) ||
	     (provider == NULL))) {
		/* don't know nothing about this OP/issuer */
		oidc_error(r, "no provider metadata found for issuer \"%s\"", issuer);
		return NULL;
	}

	return provider;
}

/*
 * get a handle to the provider configuration via the "issuer" stored in the session
 */
apr_byte_t oidc_provider_from_session(request_rec *r, oidc_cfg_t *cfg, const oidc_session_t *session,
				      oidc_provider_t **provider) {

	oidc_debug(r, "enter");

	/* get the issuer value from the session state */
	const char *issuer = oidc_session_get_issuer(r, session);
	if (issuer == NULL) {
		oidc_warn(r, "empty or invalid session: no issuer found");
		return FALSE;
	}

	/* get the provider info associated with the issuer value */
	oidc_provider_t *p = oidc_provider_for_issuer(r, cfg, issuer, FALSE);
	if (p == NULL) {
		oidc_error(r, "session corrupted: no provider found for issuer: %s", issuer);
		return FALSE;
	}

	*provider = p;

	return TRUE;
}
