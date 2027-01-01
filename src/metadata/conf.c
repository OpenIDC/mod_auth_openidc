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
 * Per-issuer .conf overrides — read from disk, validate JOSE algorithms,
 * and apply each section onto a partially-built oidc_provider_t.
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "metadata/internal.h"

#include "cfg/parse.h"
#include "proto/proto.h"

#include <apr_file_info.h>

/* Apply a table of settings in its order. A missing .conf value inherits the global provider setting. */
static void oidc_metadata_conf_strings(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
				       oidc_provider_t *provider, const oidc_metadata_string_field_t *fields, int n) {
	for (int i = 0; i < n; i++) {
		char *value = NULL;
		oidc_json_object_get_string(r->pool, j_conf, fields[i].key, &value,
					    fields[i].get(oidc_cfg_provider_get(cfg)));
		oidc_metadata_set_string(r, provider, fields[i].name, fields[i].set, value);
	}
}

static void oidc_metadata_conf_ints(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
				    oidc_provider_t *provider, const oidc_metadata_int_field_t *fields, int n) {
	for (int i = 0; i < n; i++) {
		int value = OIDC_CONFIG_POS_INT_UNSET;
		oidc_json_object_get_int(j_conf, fields[i].key, &value, fields[i].get(oidc_cfg_provider_get(cfg)));
		oidc_metadata_set_int(r, provider, fields[i].name, fields[i].set, value);
	}
}

static void oidc_metadata_conf_bools(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
				     oidc_provider_t *provider, const oidc_metadata_int_field_t *fields, int n) {
	for (int i = 0; i < n; i++) {
		int value = OIDC_CONFIG_POS_INT_UNSET;
		oidc_metadata_parse_boolean(r, j_conf, fields[i].key, &value,
					    fields[i].get(oidc_cfg_provider_get(cfg)));
		oidc_metadata_set_int(r, provider, fields[i].name, fields[i].set, value);
	}
}

/*
 * check is a specified JOSE feature is supported
 */
static apr_byte_t oidc_metadata_conf_jose_is_supported(request_rec *r, const oidc_json_t *j_conf, const char *issuer,
						       const char *key, oidc_valid_function_t valid_function) {
	char *s_value = NULL;
	oidc_json_object_get_string(r->pool, j_conf, key, &s_value, NULL);
	if (s_value == NULL)
		return TRUE;
	const char *rv = valid_function(r->pool, s_value);
	if (rv != NULL) {
		oidc_error(r,
			   "(%s) JSON conf data has \"%s\" entry but it contains an unsupported algorithm or "
			   "encryption type: \"%s\" (%s)",
			   issuer, key, s_value, rv);
		return FALSE;
	}
	return TRUE;
}

/*
 * check to see if JSON configuration data is valid
 */
static apr_byte_t oidc_metadata_conf_is_valid(request_rec *r, const oidc_json_t *j_conf, const char *issuer) {

	if (oidc_metadata_conf_jose_is_supported(r, j_conf, issuer, OIDC_METADATA_ID_TOKEN_SIGNED_RESPONSE_ALG,
						 oidc_cfg_parse_is_valid_signed_response_alg) == FALSE)
		return FALSE;
	if (oidc_metadata_conf_jose_is_supported(r, j_conf, issuer, OIDC_METADATA_ID_TOKEN_ENCRYPTED_RESPONSE_ALG,
						 oidc_cfg_parse_is_valid_encrypted_response_alg) == FALSE)
		return FALSE;
	if (oidc_metadata_conf_jose_is_supported(r, j_conf, issuer, OIDC_METADATA_ID_TOKEN_ENCRYPTED_RESPONSE_ENC,
						 oidc_cfg_parse_is_valid_encrypted_response_enc) == FALSE)
		return FALSE;
	if (oidc_metadata_conf_jose_is_supported(r, j_conf, issuer, OIDC_METADATA_USERINFO_SIGNED_RESPONSE_ALG,
						 oidc_cfg_parse_is_valid_signed_response_alg) == FALSE)
		return FALSE;
	if (oidc_metadata_conf_jose_is_supported(r, j_conf, issuer, OIDC_METADATA_USERINFO_ENCRYPTED_RESPONSE_ALG,
						 oidc_cfg_parse_is_valid_encrypted_response_alg) == FALSE)
		return FALSE;
	if (oidc_metadata_conf_jose_is_supported(r, j_conf, issuer, OIDC_METADATA_USERINFO_ENCRYPTED_RESPONSE_ENC,
						 oidc_cfg_parse_is_valid_encrypted_response_enc) == FALSE)
		return FALSE;

	return TRUE;
}

const char *oidc_metadata_conf_path(request_rec *r, const char *issuer) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	return oidc_metadata_file_path(r, cfg, issuer, OIDC_METADATA_SUFFIX_CONF);
}

/*
 * see if we have config metadata
 */
apr_byte_t oidc_metadata_conf_get(request_rec *r, const char *issuer, oidc_json_t **j_conf) {

	/* get the full file path to the conf metadata for this issuer */
	const char *conf_path = oidc_metadata_conf_path(r, issuer);

	/* the .conf file is optional */
	apr_finfo_t fi;
	if (apr_stat(&fi, conf_path, APR_FINFO_MTIME, r->pool) != APR_SUCCESS)
		return TRUE;

	/* see if we have valid metadata already, if so, return it */
	if (oidc_metadata_file_read_json(r, conf_path, j_conf) == TRUE) {

		/* return the validation result */
		return oidc_metadata_conf_is_valid(r, *j_conf, issuer);
	}

	return FALSE;
}

/*
 * apply the conf profile; must run first so it can override potentially non-conformant / insecure settings
 */
static void oidc_metadata_conf_parse_profile(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					     oidc_provider_t *provider) {
	char *value = NULL;

	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_PROFILE, &value, NULL);
	if (value != NULL)
		OIDC_METADATA_SET_STRING(r, provider, profile, value);
	else
		oidc_cfg_provider_profile_int_set(provider, oidc_cfg_provider_profile_get(oidc_cfg_provider_get(cfg)));
}

/*
 * release the heap cjose keys wrapped in a JWK list; registered as a request-pool cleanup because the
 * per-request provider built by oidc_metadata_get() is never oidc_cfg_provider_destroy'd
 */
static apr_status_t oidc_metadata_conf_jwk_list_cleanup(void *data) {
	oidc_jose_jwk_list_destroy((apr_array_header_t *)data);
	return APR_SUCCESS;
}

/*
 * apply the client JWKS settings: jwks_uri, inline keys and signed-jwks-uri verification keys
 */
static void oidc_metadata_conf_parse_keys(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					  oidc_provider_t *provider) {
	static const oidc_metadata_string_field_t strings[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_CLIENT_JWKS_URI, client_jwks_uri),
	};
	const char *rv = NULL;
	apr_array_header_t *keys = NULL;

	oidc_metadata_conf_strings(r, cfg, j_conf, provider, strings, OIDC_METADATA_FIELDS_SIZE(strings));

	oidc_metadata_get_jwks(r, j_conf, &keys);
	if (keys != NULL) {
		oidc_cfg_provider_client_keys_set_keys(provider, keys);
		/* the inline .conf "keys" are freshly parsed and owned by this per-request provider, so free
		 * them when the request pool is destroyed rather than leaking one cjose key set per
		 * authentication */
		apr_pool_cleanup_register(r->pool, keys, oidc_metadata_conf_jwk_list_cleanup, apr_pool_cleanup_null);
	}

	rv = oidc_cfg_provider_signed_jwks_uri_keys_set(
	    r->pool, provider, oidc_json_object_get(j_conf, "signed_jwks_uri_key"),
	    oidc_cfg_provider_signed_jwks_uri_keys_get(oidc_cfg_provider_get(cfg)));
	if (rv != NULL)
		oidc_error(r, "oidc_cfg_provider_signed_jwks_uri_keys_set: %s", rv);
	/* the signed-JWKs verification keys are now uniformly owned by this per-request provider -- a
	 * freshly parsed .conf "signed_jwks_uri_key" or a copy of the global keys -- so release them with
	 * the request pool like the inline "keys" above rather than leaking them per authentication */
	if (oidc_cfg_provider_signed_jwks_uri_keys_get(provider) != NULL)
		apr_pool_cleanup_register(r->pool, oidc_cfg_provider_signed_jwks_uri_keys_get(provider),
					  oidc_metadata_conf_jwk_list_cleanup, apr_pool_cleanup_null);
}

/*
 * apply the id_token signing & encryption settings and the audience override
 */
static void oidc_metadata_conf_parse_id_token(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					      oidc_provider_t *provider) {
	static const oidc_metadata_string_field_t strings[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_ID_TOKEN_SIGNED_RESPONSE_ALG, id_token_signed_response_alg),
	    OIDC_METADATA_FIELD(OIDC_METADATA_ID_TOKEN_ENCRYPTED_RESPONSE_ALG, id_token_encrypted_response_alg),
	    OIDC_METADATA_FIELD(OIDC_METADATA_ID_TOKEN_ENCRYPTED_RESPONSE_ENC, id_token_encrypted_response_enc),
	};
	apr_array_header_t *auds = NULL;

	oidc_metadata_conf_strings(r, cfg, j_conf, provider, strings, OIDC_METADATA_FIELDS_SIZE(strings));

	/* the default is the list that is configured for the server, not what the profile makes of that for the
	 * server: FAPI 2.0 makes a list of the client id when there is none, which is to be the client id of this
	 * provider and is made of that when an ID token is validated; with a metadata directory the server has none */
	oidc_json_object_get_string_array(r->pool, j_conf, OIDC_METADATA_ID_TOKEN_AUD_VALUES, &auds,
					  oidc_cfg_provider_id_token_aud_values_get(oidc_cfg_provider_get(cfg)));
	if (auds != NULL)
		oidc_cfg_provider_id_token_aud_values_set_str_list(provider, auds);
}

/*
 * apply the userinfo signing & encryption settings, refresh interval and token presentation method
 */
static void oidc_metadata_conf_parse_userinfo(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					      oidc_provider_t *provider) {
	static const oidc_metadata_string_field_t strings[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_USERINFO_SIGNED_RESPONSE_ALG, userinfo_signed_response_alg),
	    OIDC_METADATA_FIELD(OIDC_METADATA_USERINFO_ENCRYPTED_RESPONSE_ALG, userinfo_encrypted_response_alg),
	    OIDC_METADATA_FIELD(OIDC_METADATA_USERINFO_ENCRYPTED_RESPONSE_ENC, userinfo_encrypted_response_enc),
	};
	static const oidc_metadata_int_field_t ints[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_USERINFO_REFRESH_INTERVAL, userinfo_refresh_interval),
	};
	char *value = NULL;

	oidc_metadata_conf_strings(r, cfg, j_conf, provider, strings, OIDC_METADATA_FIELDS_SIZE(strings));
	oidc_metadata_conf_ints(r, cfg, j_conf, provider, ints, OIDC_METADATA_FIELDS_SIZE(ints));

	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_USERINFO_TOKEN_METHOD, &value, NULL);
	if (value != NULL)
		OIDC_METADATA_SET_STRING(r, provider, userinfo_token_method, value);
	else
		oidc_cfg_provider_userinfo_token_method_int_set(
		    provider, oidc_cfg_provider_userinfo_token_method_get(oidc_cfg_provider_get(cfg)));
}

/*
 * apply SSL/issuer validation flags and session-related interval overrides
 */
static void oidc_metadata_conf_parse_session(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					     oidc_provider_t *provider) {
	static const oidc_metadata_int_field_t bools[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_SSL_VALIDATE_SERVER, ssl_validate_server),
	    OIDC_METADATA_FIELD(OIDC_METADATA_VALIDATE_ISSUER, validate_issuer),
	};
	static const oidc_metadata_int_field_t ints[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_JWKS_REFRESH_INTERVAL, jwks_uri_refresh_interval),
	    OIDC_METADATA_FIELD(OIDC_METADATA_IDTOKEN_IAT_SLACK, idtoken_iat_slack),
	    OIDC_METADATA_FIELD(OIDC_METADATA_SESSION_MAX_DURATION, session_max_duration),
	};

	oidc_metadata_conf_bools(r, cfg, j_conf, provider, bools, OIDC_METADATA_FIELDS_SIZE(bools));
	oidc_metadata_conf_ints(r, cfg, j_conf, provider, ints, OIDC_METADATA_FIELDS_SIZE(ints));
}

/*
 * apply the scope, the various request-parameter overrides and the request_object setting
 */
static void oidc_metadata_conf_parse_request_params(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
						    oidc_provider_t *provider) {
	static const oidc_metadata_string_field_t strings[] = {
	    // NB: the configured client scopes are used as-is; they are not intersected with the provider's
	    // "scopes_supported"
	    /* NB: a missing "openid" value in the configured scopes is warned about at authentication-request
	     * time in oidc_proto_request_auth_scope_set(), which covers this .conf path, the OIDCScope
	     * directive and the per-path scopes alike */
	    OIDC_METADATA_FIELD(OIDC_METADATA_SCOPE, scope),
	    OIDC_METADATA_FIELD(OIDC_METADATA_AUTH_REQUEST_PARAMS, auth_request_params),
	    OIDC_METADATA_FIELD(OIDC_METADATA_LOGOUT_REQUEST_PARAMS, logout_request_params),
	    OIDC_METADATA_FIELD(OIDC_METADATA_TOKEN_ENDPOINT_PARAMS, token_endpoint_params),
	    OIDC_METADATA_FIELD(OIDC_METADATA_REQUEST_OBJECT, request_object),
	};

	oidc_metadata_conf_strings(r, cfg, j_conf, provider, strings, OIDC_METADATA_FIELDS_SIZE(strings));
}

/*
 * apply the response/PKCE settings
 */
static void oidc_metadata_conf_parse_response(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					      oidc_provider_t *provider) {
	static const oidc_metadata_string_field_t strings[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_RESPONSE_MODE, response_mode),
	};
	char *value = NULL;
	int ivalue = OIDC_CONFIG_POS_INT_UNSET;

	oidc_metadata_conf_strings(r, cfg, j_conf, provider, strings, OIDC_METADATA_FIELDS_SIZE(strings));

	/* pkce default uses the proto-profile default, not the global config */
	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_PKCE_METHOD, &value,
				    oidc_proto_profile_pkce_get(provider)->method);
	OIDC_METADATA_SET_STRING(r, provider, pkce, value);

	/* Preserve an absent response_type so client parsing can prefer the first advertised value. */
	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_RESPONSE_TYPE, &value, NULL);
	OIDC_METADATA_SET_STRING(r, provider, response_type, value);

	oidc_metadata_parse_boolean(r, j_conf, OIDC_METADATA_RESPONSE_REQUIRE_ISS, &ivalue,
				    oidc_proto_profile_response_require_iss_get(provider));
	OIDC_METADATA_SET_INT(r, provider, response_require_iss, ivalue);
}

/*
 * apply the client name/contact and dynamic registration metadata overrides
 */
static void oidc_metadata_conf_parse_client(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					    oidc_provider_t *provider) {
	static const oidc_metadata_string_field_t strings[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_CLIENT_NAME, client_name),
	    OIDC_METADATA_FIELD(OIDC_METADATA_CLIENT_CONTACT, client_contact),
	    OIDC_METADATA_FIELD(OIDC_METADATA_REGISTRATION_TOKEN, registration_token),
	    OIDC_METADATA_FIELD(OIDC_METADATA_REGISTRATION_ENDPOINT_JSON, registration_endpoint_json),
	};

	oidc_metadata_conf_strings(r, cfg, j_conf, provider, strings, OIDC_METADATA_FIELDS_SIZE(strings));
}

/*
 * apply the token endpoint authentication method and the "aud" of its client assertions
 */
static void oidc_metadata_conf_parse_endpoint_auth(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
						   oidc_provider_t *provider) {
	const char *rv = NULL;
	char *value = NULL;
	const oidc_provider_t *primary = oidc_cfg_provider_get(cfg);
	const char *global_auth = oidc_cfg_provider_token_endpoint_auth_get(primary);
	const char *global_alg = oidc_cfg_provider_token_endpoint_auth_alg_get(primary);

	/* Recombine the global method and algorithm so the fallback inherits both. */
	const char *fallback = global_auth;
	if ((global_auth != NULL) && (global_alg != NULL))
		fallback = apr_psprintf(r->pool, "%s:%s", global_auth, global_alg);

	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_TOKEN_ENDPOINT_AUTH, &value, fallback);
	if (value != NULL) {
		rv = oidc_cfg_provider_token_endpoint_auth_set(r->pool, cfg, provider, value);
		if (rv != NULL)
			oidc_error(r, "oidc_cfg_provider_token_endpoint_auth_set: %s", rv);
	}

	value = NULL;
	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_TOKEN_ENDPOINT_AUTH_AUD, &value, NULL);
	if (value != NULL)
		OIDC_METADATA_SET_STRING(r, provider, token_endpoint_auth_aud, value);
	else
		oidc_cfg_provider_token_endpoint_auth_aud_int_set(
		    provider, oidc_cfg_provider_token_endpoint_auth_aud_get(primary));
}

/*
 * apply the TLS client certificate auth settings for the token endpoint
 */
static void oidc_metadata_conf_parse_tls_client(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
						oidc_provider_t *provider) {
	static const oidc_metadata_string_field_t strings[] = {
	    OIDC_METADATA_FIELD(OIDC_METADATA_TOKEN_ENDPOINT_TLS_CLIENT_CERT, token_endpoint_tls_client_cert),
	    OIDC_METADATA_FIELD(OIDC_METADATA_TOKEN_ENDPOINT_TLS_CLIENT_KEY, token_endpoint_tls_client_key),
	    OIDC_METADATA_FIELD(OIDC_METADATA_TOKEN_ENDPOINT_TLS_CLIENT_KEY_PWD, token_endpoint_tls_client_key_pwd),
	};

	oidc_metadata_conf_strings(r, cfg, j_conf, provider, strings, OIDC_METADATA_FIELDS_SIZE(strings));
}

/*
 * apply the DPoP mode: the one of the .conf file or else the global OIDCDPoPMode, which that key overrides, and
 * what the profile of the provider makes of it; without the global one a provider of the metadata directory ran
 * without DPoP where "OIDCDPoPMode required" was configured
 */
static void oidc_metadata_conf_parse_dpop_mode(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					       oidc_provider_t *provider) {
	char *value = NULL;

	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_DPOP_MODE, &value, NULL);
	if (value != NULL) {
		OIDC_METADATA_SET_STRING(r, provider, dpop_mode, value);
		return;
	}
	oidc_cfg_provider_dpop_mode_int_set(provider, oidc_cfg_provider_dpop_mode_get(oidc_cfg_provider_get(cfg)));
	oidc_cfg_provider_dpop_mode_int_set(provider, oidc_proto_profile_dpop_mode_get(provider));
}

/*
 * apply the RFC 8705 certificate-bound access tokens mode
 */
static void oidc_metadata_conf_parse_cert_bound_tokens(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
						       oidc_provider_t *provider) {
	char *value = NULL;

	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_CERT_BOUND_TOKENS, &value, NULL);
	if (value != NULL)
		OIDC_METADATA_SET_STRING(r, provider, cert_bound_tokens, value);
	else
		oidc_cfg_provider_cert_bound_tokens_int_set(
		    provider, oidc_cfg_provider_cert_bound_tokens_get(oidc_cfg_provider_get(cfg)));
}

/*
 * apply the HTTP method used to deliver the authentication request: the one of the .conf file or else the global
 * OIDCProviderAuthRequestMethod, which that key overrides, and what the profile of the provider makes of it;
 * without the global one a provider of the metadata directory was sent a plain GET where PAR was configured
 */
static void oidc_metadata_conf_parse_auth_request_method(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
							 oidc_provider_t *provider) {
	char *value = NULL;

	oidc_json_object_get_string(r->pool, j_conf, OIDC_METADATA_AUTH_REQUEST_METHOD, &value, NULL);
	if (value != NULL) {
		OIDC_METADATA_SET_STRING(r, provider, auth_request_method, value);
		return;
	}
	oidc_cfg_provider_auth_request_method_int_set(
	    provider, oidc_cfg_provider_auth_request_method_get(oidc_cfg_provider_get(cfg)));
	oidc_cfg_provider_auth_request_method_int_set(provider, oidc_proto_profile_auth_request_method_get(provider));
}

/*
 * Apply profile, authentication, and certificate overrides before provider parsing because its
 * RFC 8705 decisions depend on them. The full conf parse applies them again later.
 */
void oidc_metadata_conf_parse_pre_provider(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
					   oidc_provider_t *provider) {
	oidc_metadata_conf_parse_profile(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_endpoint_auth(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_tls_client(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_cert_bound_tokens(r, cfg, j_conf, provider);
}

/*
 * parse the JSON conf metadata in to a oidc_provider_t struct
 */
apr_byte_t oidc_metadata_conf_parse(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
				    oidc_provider_t *provider) {
	oidc_metadata_conf_parse_profile(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_keys(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_id_token(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_userinfo(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_session(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_request_params(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_response(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_client(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_endpoint_auth(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_tls_client(r, cfg, j_conf, provider);
	/* NB: no oidc_metadata_conf_parse_cert_bound_tokens() here: it is applied by
	 *     oidc_metadata_conf_parse_pre_provider() only, since oidc_metadata_provider_parse() has
	 *     resolved the setting into a definitive "on"/"off" on the provider by now and re-applying
	 *     the configured (possibly "auto") value would discard that outcome */
	oidc_metadata_conf_parse_dpop_mode(r, cfg, j_conf, provider);
	oidc_metadata_conf_parse_auth_request_method(r, cfg, j_conf, provider);
	return TRUE;
}
