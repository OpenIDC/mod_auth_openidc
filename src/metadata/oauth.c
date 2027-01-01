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
 * OAuth 2.0 authorization-server metadata parsing.
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "metadata/internal.h"

#include "cache/cache.h"
#include "cfg/oauth.h"
#include "http/http.h"
#include "proto/proto.h"

/*
 * parse the JSON OAuth 2.0 provider metadata in to the cfg->oauth struct
 */
apr_byte_t oidc_metadata_oauth_provider_parse(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_provider) {

	char *issuer = NULL;
	char *value = NULL;
	const char *rv = NULL;

	/* get the "issuer" from the provider metadata */
	oidc_json_object_get_string(r->pool, j_provider, OIDC_METADATA_ISSUER, &issuer, NULL);

	/* get a handle to the introspection endpoint */
	oidc_json_object_get_string(r->pool, j_provider, OIDC_METADATA_INTROSPECTION_ENDPOINT, &value, NULL);
	if (value != NULL) {
		rv = oidc_cfg_oauth_introspection_endpoint_url_set(r->pool, cfg, value);
		if (rv != NULL)
			oidc_error(r, "oidc_oauth_introspection_endpoint_url_set error: %s", rv);
	}

	/* get a handle to the jwks_uri endpoint */
	oidc_json_object_get_string(r->pool, j_provider, OIDC_METADATA_JWKS_URI, &value, NULL);
	if (value != NULL) {
		rv = oidc_cfg_oauth_verify_jwks_uri_set(r->pool, cfg, value);
		if (rv != NULL)
			oidc_error(r, "oidc_oauth_verify_jwks_uri_set error: %s", rv);
	}

	/* the secret/certificate interplay that decides on RFC 8705 mutual-TLS is documented at
	 * oidc_proto_profile_token_endpoint_auth_policy; no provider means no profile applies */
	oidc_proto_endpoint_auth_policy_t policy = oidc_proto_profile_token_endpoint_auth_policy(
	    cfg, NULL, oidc_cfg_oauth_client_secret_get(cfg) != NULL,
	    oidc_cfg_oauth_introspection_endpoint_tls_client_cert_get(cfg) != NULL);
	if (oidc_metadata_endpoint_auth_select(r, cfg, j_provider,
					       OIDC_METADATA_INTROSPECTON_ENDPOINT_AUTH_METHODS_SUPPORTED, &policy,
					       &value) != NULL) {
		oidc_error(r,
			   "could not find a supported token endpoint authentication method in provider metadata (%s) "
			   "for entry \"" OIDC_METADATA_INTROSPECTON_ENDPOINT_AUTH_METHODS_SUPPORTED "\"",
			   issuer);
		return FALSE;
	} else {
		rv = oidc_cfg_oauth_introspection_endpoint_auth_set(r->pool, cfg, value);
		if (rv != NULL)
			oidc_error(r, "oidc_oauth_introspection_endpoint_auth_set error: %s", rv);
	}

	/* RFC 8705 section 5: prefer the "mtls_endpoint_aliases" introspection endpoint when the mutual-TLS
	 * behaviour applies, i.e. under mutual-TLS client authentication and (subject to
	 * OIDCCertBoundAccessTokens) with a certificate configured for section 3 token binding only */
	if (oidc_metadata_cert_bound_tokens_enabled(
		r, j_provider, oidc_proto_profile_cert_bound_tokens_get(oidc_cfg_provider_get(cfg)),
		oidc_cfg_oauth_introspection_endpoint_auth_get(cfg),
		oidc_cfg_oauth_introspection_endpoint_tls_client_cert_get(cfg) != NULL) == TRUE) {
		value = NULL;
		const oidc_json_t *j_aliases = oidc_metadata_mtls_endpoint_aliases_get(j_provider);
		if (j_aliases != NULL)
			oidc_json_object_get_string(r->pool, j_aliases, OIDC_METADATA_INTROSPECTION_ENDPOINT, &value,
						    NULL);
		if (value != NULL) {
			rv = oidc_cfg_oauth_introspection_endpoint_url_set(r->pool, cfg, value);
			if (rv != NULL)
				oidc_error(r, "oidc_oauth_introspection_endpoint_url_set error: %s", rv);
		}
	}

	return TRUE;
}

/*
 * where the metadata of the authorization server is obtained: its URL, with the server validated as
 * OIDCOAuthSSLValidateServer says
 */
static oidc_metadata_source_t oidc_metadata_oauth_provider_source(const oidc_cfg_t *cfg, const char *url) {
	const oidc_metadata_source_t source = {
	    .url = url,
	    .ssl_validate_server = oidc_cfg_oauth_ssl_validate_server_get(cfg),
	};
	return source;
}

/*
 * retrieve the OAuth 2.0 metadata discovery document from the specified URL
 */
apr_byte_t oidc_metadata_oauth_provider_retrieve(request_rec *r, const oidc_cfg_t *cfg, const char *url,
						 oidc_json_t **j_metadata, char **response) {

	const oidc_metadata_source_t source = oidc_metadata_oauth_provider_source(cfg, url);

	/* get provider metadata from the specified URL with the specified parameters */
	if (oidc_metadata_source_fetch(r, cfg, &source, oidc_cfg_http_timeout_short_get(cfg), response) == FALSE)
		return FALSE;

	/* decode and see if it is not an error response somehow */
	if (oidc_json_decode_and_check_error(r, *response, j_metadata) == FALSE) {
		oidc_error(r, "JSON parsing of retrieved Discovery document failed");
		return FALSE;
	}

	return TRUE;
}

/*
 * the metadata of the authorization server at OIDCOAuthServerMetadataURL: from the cache, and fetched when it is
 * not there. The key says how the server of that URL is validated, as for the metadata of an OpenID Connect
 * provider
 */
apr_byte_t oidc_metadata_oauth_provider_get(request_rec *r, const oidc_cfg_t *cfg, oidc_json_t **j_provider) {
	const oidc_metadata_source_t source =
	    oidc_metadata_oauth_provider_source(cfg, oidc_cfg_oauth_metadata_url_get(cfg));
	const char *key = oidc_metadata_source_cache_key(r, cfg, &source);
	char *s_json = NULL;

	*j_provider = NULL;

	oidc_cache_get_oauth_provider(r, key, &s_json);

	if (s_json != NULL) {
		oidc_json_decode_object(r, s_json, j_provider);
		return TRUE;
	}

	if (oidc_metadata_oauth_provider_retrieve(r, cfg, source.url, j_provider, &s_json) == FALSE) {
		oidc_error(r, "could not retrieve metadata from url: %s", source.url);
		return FALSE;
	}

	oidc_cache_set_oauth_provider(r, key, s_json, apr_time_now() + oidc_metadata_source_url_expiry(cfg));

	return TRUE;
}
