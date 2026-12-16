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
 * Thin orchestrator over the metadata subsystem, and the helpers that its
 * files share: validators, path/filename conversion, and file I/O. The
 * per-domain code lives under src/metadata/ (provider.c, conf.c, client.c,
 * oauth.c, jwks.c).
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "http/http.h"
#include "metadata/internal.h"

#include "cfg/parse.h"
#include "jose/jose.h"
#include "util/util.h"

#include <apr_file_info.h>
#include <apr_strings.h>

/*
 * get the metadata for a specified issuer
 *
 * fills the oidc_provider_t struct by reading and merging the provider, conf
 * and client metadata files for the issuer
 */
apr_byte_t oidc_metadata_get(request_rec *r, oidc_cfg_t *cfg, const char *issuer, oidc_provider_t **provider,
			     apr_byte_t allow_discovery) {

	apr_byte_t rc = FALSE;

	/* pointers to the parsed JSON metadata */
	oidc_json_t *j_provider = NULL;
	oidc_json_t *j_client = NULL;
	oidc_json_t *j_conf = NULL;

	/* allocate space for a parsed-and-merged metadata struct */
	*provider = oidc_cfg_provider_create(r->pool);

	/*
	 * read and parse the provider, conf and client metadata respectively
	 * NB: order is important here
	 */

	if (oidc_metadata_provider_get(r, cfg, issuer, &j_provider, allow_discovery) == FALSE)
		goto end;
	if (oidc_metadata_conf_get(r, issuer, &j_conf) == FALSE)
		goto end;

	/* the provider metadata is parsed against the settings of this OP, so those of its conf
	 * metadata that it depends on are applied to the (still empty) provider struct up front */
	oidc_metadata_conf_parse_pre_provider(r, cfg, j_conf, *provider);

	if (oidc_metadata_provider_parse(r, cfg, j_provider, *provider) == FALSE)
		goto end;
	if (oidc_metadata_conf_parse(r, cfg, j_conf, *provider) == FALSE)
		goto end;

	if (oidc_metadata_client_get(r, cfg, issuer, *provider, &j_client) == FALSE)
		goto end;
	if (oidc_metadata_client_parse(r, cfg, j_client, *provider) == FALSE)
		goto end;

	rc = TRUE;

end:

	if (j_provider)
		oidc_json_decref(j_provider);
	if (j_conf)
		oidc_json_decref(j_conf);
	if (j_client)
		oidc_json_decref(j_client);

	return rc;
}

/*
 * get a list of configured OIDC providers based on the entries in the provider metadata directory
 */
apr_byte_t oidc_metadata_list(request_rec *r, oidc_cfg_t *cfg, apr_array_header_t **list) {
	apr_status_t rc;
	apr_dir_t *dir;
	apr_finfo_t fi;
	char s_err[128];

	oidc_debug(r, "enter");

	/* A failed static-provider lookup may reach discovery without a metadata directory. */
	if (oidc_cfg_metadata_dir_get(cfg) == NULL) {
		oidc_error(r, "" OIDCMetadataDir " is not set: no providers can be listed");
		return FALSE;
	}

	/* open the metadata directory */
	if ((rc = apr_dir_open(&dir, oidc_cfg_metadata_dir_get(cfg), r->pool)) != APR_SUCCESS) {
		oidc_error(r, "error opening metadata directory '%s' (%s)", oidc_cfg_metadata_dir_get(cfg),
			   apr_strerror(rc, s_err, sizeof(s_err)));
		return FALSE;
	}

	/* allocate some space in the array that will hold the list of providers */
	*list = apr_array_make(r->pool, 5, sizeof(const char *));
	/* BTW: we could estimate the number in the array based on # directory entries... */

	/* loop over the entries in the provider metadata directory */
	while (apr_dir_read(&fi, APR_FINFO_NAME, dir) == APR_SUCCESS) {

		/* skip "." and ".." entries */
		if (fi.name[0] == OIDC_CHAR_DOT)
			continue;
		/* skip other non-provider entries */
		const char *ext = strrchr(fi.name, OIDC_CHAR_DOT);
		if (ext == NULL)
			continue;
		ext++;
		if (_oidc_strcmp(ext, OIDC_METADATA_SUFFIX_PROVIDER) != 0)
			continue;

		/* get the issuer from the filename */
		const char *issuer = oidc_metadata_filename_to_issuer(r, fi.name);
		/* The legacy filename format strips the scheme, so use the issuer from
		 * the provider document when it is available. This preserves HTTP
		 * issuers while retaining the filename-derived fallback for malformed
		 * entries, which will be rejected by the normal metadata validation. */
		const char *provider_path = apr_psprintf(r->pool, "%s/%s", oidc_cfg_metadata_dir_get(cfg), fi.name);
		oidc_json_t *j_provider = NULL;
		char *metadata_issuer = NULL;
		if (oidc_metadata_file_read_json(r, provider_path, &j_provider) == TRUE)
			oidc_json_object_get_string(r->pool, j_provider, OIDC_METADATA_ISSUER, &metadata_issuer, NULL);
		/* NB: oidc_json_object_get_string returns TRUE with a NULL value for an absent key,
		 * so the fallback must check the value, not the return code */
		if (metadata_issuer != NULL)
			issuer = metadata_issuer;
		if (j_provider != NULL)
			oidc_json_decref(j_provider);

		/* get the provider and client metadata, do all checks and registration if possible */
		oidc_provider_t *provider = NULL;
		if (oidc_metadata_get(r, cfg, issuer, &provider, FALSE) == TRUE) {
			/* push the decoded issuer filename in to the array */
			APR_ARRAY_PUSH(*list, const char *) = oidc_cfg_provider_issuer_get(provider);
		}
	}

	/* we're done, cleanup now */
	apr_dir_close(dir);

	return TRUE;
}

/*
 * get the metadata filename for a specified issuer (cq. urlencode it)
 */
const char *oidc_metadata_issuer_to_filename(request_rec *r, const char *issuer) {

	/* strip leading https:// */
	char *p = _oidc_strstr(issuer, "https://");
	if (p == issuer) {
		p = apr_pstrdup(r->pool, issuer + _oidc_strlen("https://"));
	} else {
		p = _oidc_strstr(issuer, "http://");
		if (p == issuer) {
			p = apr_pstrdup(r->pool, issuer + _oidc_strlen("http://"));
		} else {
			p = apr_pstrdup(r->pool, issuer);
		}
	}

	/* strip trailing '/' */
	int n = (int)_oidc_strlen(p);
	if ((n > 0) && (p[n - 1] == OIDC_CHAR_FORWARD_SLASH))
		p[n - 1] = '\0';

	return oidc_http_url_encode(r, p);
}

/*
 * get the issuer from a metadata filename (cq. urldecode it)
 */
const char *oidc_metadata_filename_to_issuer(request_rec *r, const char *filename) {
	char *result = apr_pstrdup(r->pool, filename);
	char *p = strrchr(result, OIDC_CHAR_DOT);
	*p = '\0';
	p = oidc_http_url_decode(r, result);
	return apr_psprintf(r->pool, "https://%s", p);
}

/*
 * get the full path to the metadata file for a specified issuer and directory
 */
static const char *oidc_metadata_file_path(request_rec *r, const oidc_cfg_t *cfg, const char *issuer,
					   const char *type) {
	return apr_psprintf(r->pool, "%s/%s.%s", oidc_cfg_metadata_dir_get(cfg),
			    oidc_metadata_issuer_to_filename(r, issuer), type);
}

const char *oidc_metadata_provider_file_path(request_rec *r, const char *issuer) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	return oidc_metadata_file_path(r, cfg, issuer, OIDC_METADATA_SUFFIX_PROVIDER);
}

const char *oidc_metadata_client_file_path(request_rec *r, const char *issuer) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	return oidc_metadata_file_path(r, cfg, issuer, OIDC_METADATA_SUFFIX_CLIENT);
}

const char *oidc_metadata_conf_path(request_rec *r, const char *issuer) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	return oidc_metadata_file_path(r, cfg, issuer, OIDC_METADATA_SUFFIX_CONF);
}

/*
 * read a JSON metadata file from disk
 */
apr_byte_t oidc_metadata_file_read_json(request_rec *r, const char *path, oidc_json_t **result) {
	char *buf = NULL;
	if (oidc_util_file_read(r, path, r->pool, &buf) == FALSE)
		return FALSE;
	return oidc_json_decode_object(r, buf, result);
}

/*
 * check if the specified entry in metadata is a valid URI
 */
apr_byte_t oidc_metadata_is_valid_uri(request_rec *r, const char *type, const char *issuer, const oidc_json_t *json,
				      const char *key, char **value, apr_byte_t is_mandatory) {

	char *s_value = NULL;
	oidc_json_object_get_string(r->pool, json, key, &s_value, NULL);

	if (s_value == NULL) {
		if (is_mandatory) {
			oidc_error(r, "%s (%s) JSON metadata does not contain the mandatory \"%s\" string entry", type,
				   issuer, key);
		}
		return (!is_mandatory);
	}

	if (oidc_cfg_parse_is_valid_http_url(r->pool, s_value) != NULL) {
		oidc_warn(r, "\"%s\" is not a valid http URL for key \"%s\"", s_value, key);
		return FALSE;
	}

	if (value)
		*value = s_value;

	return TRUE;
}

/*
 * what an array entry must pass to be selected, and which entry to prefer
 */
typedef struct oidc_metadata_array_filter_t {
	/* the entry must be valid */
	oidc_valid_function_t valid;
	/* ... and, unless NULL, permitted */
	oidc_valid_function_t permitted;
	/* the entry to select when present, before falling back to the first one that passes; may be NULL */
	const char *preference;
} oidc_metadata_array_filter_t;

/*
 * try a single array entry against the filter; returns TRUE when the entry matches the preference and the
 * caller should stop iterating
 */
static apr_byte_t oidc_metadata_array_string_apply(apr_pool_t *pool, const oidc_json_t *elem,
						   const oidc_metadata_array_filter_t *filter, char **value,
						   apr_byte_t *found) {
	if (!oidc_json_is_string(elem))
		return FALSE;
	if (filter->valid(pool, oidc_json_string_value(elem)) != NULL)
		return FALSE;
	if ((filter->permitted != NULL) && (filter->permitted(pool, oidc_json_string_value(elem)) != NULL))
		return FALSE;

	*found = TRUE;

	if (value == NULL)
		return FALSE;

	if ((filter->preference != NULL) && (_oidc_strcmp(oidc_json_string_value(elem), filter->preference) == 0)) {
		*value = apr_pstrdup(pool, oidc_json_string_value(elem));
		return TRUE;
	}

	if (*value == NULL)
		*value = apr_pstrdup(pool, oidc_json_string_value(elem));

	return FALSE;
}

/*
 * check if there's an entry in a string of arrays that passes the filter, with its preference
 */
static const char *oidc_metadata_valid_string_in_array_impl(apr_pool_t *pool, const oidc_json_t *json, const char *key,
							    const oidc_metadata_array_filter_t *filter, char **value,
							    apr_byte_t optional) {
	if (value)
		*value = NULL;

	const oidc_json_t *json_arr = oidc_json_object_get(json, key);
	if ((json_arr == NULL) || !oidc_json_is_array(json_arr)) {
		if (optional == FALSE)
			return apr_psprintf(pool, "JSON object did not contain a \"%s\" array", key);
		return NULL;
	}

	apr_byte_t found = FALSE;
	for (size_t i = 0; i < oidc_json_array_size(json_arr); i++) {
		if (oidc_metadata_array_string_apply(pool, oidc_json_array_get(json_arr, i), filter, value, &found))
			break;
	}

	if (found == FALSE)
		return apr_psprintf(pool, "could not find a valid array string element for entry \"%s\"", key);

	return NULL;
}

/*
 * check if there's a valid entry in a string of arrays, with a preference
 */
const char *oidc_metadata_valid_string_in_array(apr_pool_t *pool, const oidc_json_t *json, const char *key,
						oidc_valid_function_t valid_function, char **value, apr_byte_t optional,
						const char *preference) {
	const oidc_metadata_array_filter_t filter = {valid_function, NULL, preference};
	return oidc_metadata_valid_string_in_array_impl(pool, json, key, &filter, value, optional);
}

/*
 * select an endpoint authentication method from the methods advertised in the metadata under a selection policy,
 * as obtained from oidc_proto_profile_token_endpoint_auth_policy; only the methods the configured credentials can
 * perform are candidates
 */
const char *oidc_metadata_endpoint_auth_select(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *j_provider,
					       const char *key, const oidc_proto_endpoint_auth_policy_t *policy,
					       char **value) {
	const oidc_metadata_array_filter_t filter = {oidc_cfg_get_valid_endpoint_auth_function(cfg, policy->allow_mtls),
						     policy->permitted, policy->preference};
	return oidc_metadata_valid_string_in_array_impl(r->pool, j_provider, key, &filter, value, TRUE);
}

/*
 * Enable RFC 8705 behavior for mTLS client authentication or, as cert_bound_tokens permits, a
 * configured certificate used only for token binding. Auto mode also requires provider support.
 */
apr_byte_t oidc_metadata_cert_bound_tokens_enabled(request_rec *r, const oidc_json_t *j_provider,
						   oidc_cert_bound_tokens_t mode, const char *auth, apr_byte_t b_cert) {
	int advertised = FALSE;

	if (oidc_cfg_endpoint_auth_is_mtls(auth) == TRUE)
		return TRUE;

	if ((b_cert == FALSE) || (mode == OIDC_CERT_BOUND_TOKENS_OFF))
		return FALSE;

	if (mode == OIDC_CERT_BOUND_TOKENS_ON)
		return TRUE;

	oidc_metadata_parse_boolean(r, j_provider, OIDC_METADATA_TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS,
				    &advertised, FALSE);

	return (advertised == TRUE) ? TRUE : FALSE;
}

/*
 * RFC 8705 section 5: return the "mtls_endpoint_aliases" metadata object holding the endpoint
 * URLs to prefer under mutual-TLS, or NULL when absent or not an object
 */
const oidc_json_t *oidc_metadata_mtls_endpoint_aliases_get(const oidc_json_t *j_provider) {
	const oidc_json_t *j_aliases = oidc_json_object_get(j_provider, OIDC_METADATA_MTLS_ENDPOINT_ALIASES);
	return (oidc_json_is_object(j_aliases) != 0) ? j_aliases : NULL;
}

/*
 * parse boolean value from JSON configuration
 */
void oidc_metadata_parse_boolean(request_rec *r, const oidc_json_t *json, const char *key, int *value,
				 int default_value) {
	int int_value = 0;
	char *s_value = NULL;
	if (oidc_json_object_get_bool(json, key, &int_value, default_value) == FALSE) {
		oidc_json_object_get_string(r->pool, json, key, &s_value, NULL);
		if (s_value != NULL) {
			const char *rv = oidc_cfg_parse_boolean(r->pool, s_value, &int_value);
			if (rv != NULL) {
				oidc_warn(r, "%s: %s", key, rv);
				int_value = default_value;
			}
		} else {
			oidc_json_object_get_int(json, key, &int_value, default_value);
		}
	}
	*value = (int_value != 0) ? TRUE : FALSE;
}

/*
 * parse URL value from JSON configuration
 */
void oidc_metadata_parse_url(request_rec *r, const char *type, const char *issuer, const oidc_json_t *json,
			     const char *key, char **value, const char *default_value) {
	*value = NULL;
	if ((oidc_metadata_is_valid_uri(r, type, issuer, json, key, value, FALSE) == FALSE) ||
	    ((*value == NULL) && (default_value != NULL))) {
		*value = apr_pstrdup(r->pool, default_value);
	}
}

/*
 * parse a set of JWKs from a JSON metadata object
 */
void oidc_metadata_get_jwks(request_rec *r, const oidc_json_t *json, apr_array_header_t **jwk_list) {
	const oidc_json_t *keys = NULL;
	oidc_jose_error_t err;
	oidc_jwk_t *jwk = NULL;
	const oidc_json_t *elem = NULL;

	keys = oidc_json_object_get(json, OIDC_JOSE_JWKS_KEYS_STR);
	if (keys == NULL)
		return;

	if (!oidc_json_is_array(keys)) {
		oidc_error(r, "trying to parse a list of JWKs but the value for key \"%s\" is not a JSON array",
			   OIDC_JOSE_JWKS_KEYS_STR);
		return;
	}

	for (size_t i = 0; i < oidc_json_array_size(keys); i++) {

		elem = oidc_json_array_get(keys, i);

		if (oidc_jose_jwk_parse_json(r->pool, elem, &jwk, &err) == FALSE) {
			oidc_warn(r, "oidc_jose_jwk_parse_json failed: %s", oidc_jose_e2s(r->pool, err));
			continue;
		}

		if (*jwk_list == NULL)
			*jwk_list = apr_array_make(r->pool, 4, sizeof(const oidc_jwk_t *));
		APR_ARRAY_PUSH(*jwk_list, const oidc_jwk_t *) = jwk;
	}
}
