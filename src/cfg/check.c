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

/*
 * post-config validation of the module's server configuration: mandatory directives, the
 * relationship between OIDCRedirectURI and OIDCCookieDomain, the OAuth resource-server settings
 * and the crypto passphrase / key derivation.
 *
 * This is configuration knowledge, so it belongs beside the rest of cfg/ rather than in the module
 * core it was written in; oidc_cfg_check_vhosts() is the single entry point post_config calls.
 */

#include <apr_lib.h>

#include "cfg/check.h"
#include "util/key.h"

#include "cfg/oauth.h"
#include "cfg/provider.h"
#include "const.h"
#include "proto/proto.h"
#include "util/util.h"

#include <apr_hash.h>
#include <apr_strings.h>

/* Prefix post-config messages with the vhost because httpd does not add that context. */
static const char *oidc_check_config_vhost(const server_rec *s) {
	apr_pool_t *pool = s->process->pconf;
	const char *name = (s->server_hostname != NULL) ? s->server_hostname : "(no ServerName)";
	if (s->defn_name == NULL)
		return name;
	if (s->defn_line_number == 0)
		return apr_psprintf(pool, "%s (%s)", name, s->defn_name);
	return apr_psprintf(pool, "%s (%s:%u)", name, s->defn_name, s->defn_line_number);
}

#define oidc_check_serror(s, fmt, ...) oidc_serror(s, "[%s] " fmt, oidc_check_config_vhost(s), ##__VA_ARGS__)
#define oidc_check_swarn(s, fmt, ...) oidc_swarn(s, "[%s] " fmt, oidc_check_config_vhost(s), ##__VA_ARGS__)

/*
 * report a config error
 */
static int oidc_check_config_error(server_rec *s, const char *config_str) {
	oidc_check_serror(s, "mandatory parameter '%s' is not set", config_str);
	return HTTP_INTERNAL_SERVER_ERROR;
}

/*
 * validate the provider source configuration: OIDCMetadataDir vs OIDCProviderMetadataURL vs static provider settings
 */
static int oidc_check_config_openid_openidc_provider(apr_pool_t *pool, server_rec *s, oidc_cfg_t *c) {
	const oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *metadata_url = oidc_cfg_provider_metadata_url_get(provider);

	if (oidc_cfg_metadata_dir_get(c) != NULL) {
		if (metadata_url != NULL) {
			oidc_check_serror(s, "only one of '" OIDCProviderMetadataURL "' or '" OIDCMetadataDir
					     "' should be set");
			return HTTP_INTERNAL_SERVER_ERROR;
		}
		return OK;
	}

	if (metadata_url == NULL) {
		if (oidc_cfg_provider_issuer_get(provider) == NULL)
			return oidc_check_config_error(s, OIDCProviderIssuer);
		if (oidc_cfg_provider_authorization_endpoint_url_get(provider) == NULL)
			return oidc_check_config_error(s, OIDCProviderAuthorizationEndpoint);
	} else {
		apr_uri_t r_uri;
		apr_uri_parse(pool, metadata_url, &r_uri);
		if ((r_uri.scheme == NULL) || (_oidc_strnatcasecmp(r_uri.scheme, "https") != 0)) {
			oidc_check_swarn(s,
					 "the URL scheme (%s) of the configured " OIDCProviderMetadataURL
					 " SHOULD be \"https\" for security reasons!",
					 r_uri.scheme);
		}
	}

	if (oidc_cfg_provider_client_id_get(provider) == NULL)
		return oidc_check_config_error(s, OIDCClientID);

	return OK;
}

/*
 * validate OIDCCookieDomain against the redirect_uri's hostname
 */
static int oidc_check_config_openid_openidc_cookie_domain(server_rec *s, const oidc_cfg_t *c, const apr_uri_t *r_uri,
							  apr_byte_t redirect_uri_is_relative) {
	const char *cookie_domain = oidc_cfg_cookie_domain_get(c);
	if (cookie_domain == NULL)
		return OK;

	if (redirect_uri_is_relative) {
		oidc_check_swarn(s, "if the configured " OIDCRedirectURI " is relative, " OIDCCookieDomain
				    " SHOULD be empty");
		return OK;
	}

	if (oidc_util_cookie_domain_valid(r_uri->hostname, cookie_domain) == FALSE) {
		oidc_check_serror(s,
				  "the domain (%s) configured in " OIDCCookieDomain
				  " does not match the URL hostname (%s) of the configured " OIDCRedirectURI
				  " (%s): setting \"state\" and \"session\" cookies will not work!",
				  cookie_domain, r_uri->hostname, oidc_cfg_redirect_uri_get(c));
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	return OK;
}

/*
 * warn about a private_key_jwt signing algorithm that OIDCProfile does not permit, whether configured or derived
 * from the signing key
 */
static void oidc_check_config_openid_openidc_endpoint_auth_alg(apr_pool_t *pool, server_rec *s, oidc_cfg_t *c,
							       const char *auth) {
	const oidc_provider_t *provider = oidc_cfg_provider_get(c);

	if ((auth == NULL) || (_oidc_strcmp(auth, OIDC_ENDPOINT_AUTH_PRIVATE_KEY_JWT) != 0))
		return;

	// NULL means no usable signing key, which fails at runtime and, when there is no TLS client certificate
	// either, already failed the startup check on the method
	const char *alg = oidc_proto_profile_token_endpoint_auth_alg_get(c, provider);
	if ((alg == NULL) || (oidc_proto_profile_jws_alg_permitted(pool, provider, alg) == TRUE))
		return;

	// like a method that the profile does not permit, the algorithm is still used: the Provider may accept it
	if (oidc_cfg_provider_token_endpoint_auth_alg_get(provider) != NULL)
		oidc_check_swarn(
		    s,
		    "'" OIDCProviderTokenEndpointAuth
		    "' sets the private_key_jwt signing algorithm to \"%s\", which the configured '" OIDCProfile
		    "' does not permit",
		    alg);
	else
		oidc_check_swarn(s,
				 "the private_key_jwt signing key ('" OIDCPrivateKeyFiles
				 "') signs with \"%s\", which the configured '" OIDCProfile
				 "' does not permit; use an RSA key or a P-256 Elliptic Curve key",
				 alg);
}

/*
 * warn about a DPoP proof signing algorithm, derived from the signing key, that OIDCProfile does not permit; like the
 * private_key_jwt one, it is still used
 */
static void oidc_check_config_openid_openidc_dpop_alg(apr_pool_t *pool, server_rec *s, oidc_cfg_t *c) {
	const oidc_provider_t *provider = oidc_cfg_provider_get(c);

	if (oidc_proto_profile_dpop_mode_get(provider) == OIDC_DPOP_MODE_OFF)
		return;

	const char *alg = oidc_proto_dpop_signing_alg(c);
	if ((alg == NULL) || (oidc_proto_profile_jws_alg_permitted(pool, provider, alg) == TRUE))
		return;

	oidc_check_swarn(s,
			 "the DPoP signing key ('" OIDCPrivateKeyFiles
			 "') signs with \"%s\", which the configured '" OIDCProfile
			 "' does not permit; use an RSA key or a P-256 Elliptic Curve key",
			 alg);
}

/*
 * check that the token endpoint authentication method is one that OIDCProfile permits; a configured one is
 * warned about only, since it may be deliberate, but having none that the configured credentials can perform
 * is an error, rather than falling back to client_secret_basic or to a public client
 */
static int oidc_check_config_openid_openidc_endpoint_auth(apr_pool_t *pool, server_rec *s, oidc_cfg_t *c) {
	const oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *auth = oidc_proto_profile_token_endpoint_auth_get(c, provider);

	if (oidc_proto_profile_token_endpoint_auth_permitted(pool, provider, auth) == TRUE) {
		oidc_check_config_openid_openidc_endpoint_auth_alg(pool, s, c, auth);
		return OK;
	}

	if (oidc_cfg_provider_token_endpoint_auth_get(provider) != NULL) {
		oidc_check_swarn(s,
				 "'" OIDCProviderTokenEndpointAuth
				 "' is set to \"%s\", which the configured '" OIDCProfile "' does not permit",
				 auth);
		return OK;
	}

	// the per-provider .conf files may still configure a TLS client certificate
	if (oidc_cfg_metadata_dir_get(c) != NULL)
		return OK;

	oidc_check_serror(s, "the configured '" OIDCProfile "' requires private_key_jwt or mutual-TLS client "
			     "authentication, but neither a signing key ('" OIDCPrivateKeyFiles
			     "') nor a TLS client certificate ('" OIDCClientTokenEndpointCert "') is configured");
	return HTTP_INTERNAL_SERVER_ERROR;
}

/*
 * check the config required for the OpenID Connect RP role
 */
static int oidc_check_config_openid_openidc(apr_pool_t *pool, server_rec *s, oidc_cfg_t *c) {
	const oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *redirect_uri = oidc_cfg_redirect_uri_get(c);

	if ((oidc_cfg_metadata_dir_get(c) == NULL) && (oidc_cfg_provider_issuer_get(provider) == NULL) &&
	    (oidc_cfg_provider_metadata_url_get(provider) == NULL)) {
		oidc_check_serror(s, "one of '" OIDCProviderIssuer "', '" OIDCProviderMetadataURL
				     "' or '" OIDCMetadataDir "' must be set");
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	if (redirect_uri == NULL)
		return oidc_check_config_error(s, OIDCRedirectURI);

	int rc = oidc_check_config_openid_openidc_provider(pool, s, c);
	if (rc != OK)
		return rc;

	apr_byte_t redirect_uri_is_relative = (redirect_uri[0] == '/');
	apr_uri_t r_uri;
	apr_uri_parse(pool, redirect_uri, &r_uri);

	if (!redirect_uri_is_relative && (_oidc_strnatcasecmp(r_uri.scheme, "https") != 0)) {
		oidc_check_swarn(s,
				 "the URL scheme (%s) of the configured " OIDCRedirectURI
				 " SHOULD be \"https\" for security reasons (moreover: some Providers may reject "
				 "non-HTTPS URLs)",
				 r_uri.scheme);
	}

	rc = oidc_check_config_openid_openidc_cookie_domain(s, c, &r_uri, redirect_uri_is_relative);
	if (rc != OK)
		return rc;

	rc = oidc_check_config_openid_openidc_endpoint_auth(pool, s, c);
	if (rc != OK)
		return rc;

	if ((oidc_proto_profile_dpop_mode_get(provider) != OIDC_DPOP_MODE_OFF) &&
	    (oidc_util_key_list_first(oidc_cfg_private_keys_get(c), -1, OIDC_JOSE_JWK_SIG_STR) == NULL)) {
		oidc_check_serror(s, "'" OIDCDPoPMode "' is configured but the required signing keys have not been "
				     "provided in '" OIDCPrivateKeyFiles "'/'" OIDCPublicKeyFiles "'");
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	oidc_check_config_openid_openidc_dpop_alg(pool, s, c);

	return OK;
}

/*
 * check the config required for the OAuth 2.0 RS role
 */
static int oidc_check_config_oauth(apr_pool_t *pool, server_rec *s, const oidc_cfg_t *c) {

	apr_uri_t r_uri;
	const char *metadata_url = oidc_cfg_oauth_metadata_url_get(c);

	oidc_check_swarn(
	    s, "The OAuth 2.0 Resource Server functionality is deprecated and superseded by a new module, see: "
	       "https://github.com/OpenIDC/mod_oauth2!");

	if (metadata_url != NULL) {
		apr_uri_parse(pool, metadata_url, &r_uri);
		if ((r_uri.scheme == NULL) || (_oidc_strnatcasecmp(r_uri.scheme, "https") != 0)) {
			oidc_check_swarn(s,
					 "the URL scheme (%s) of the configured " OIDCOAuthServerMetadataURL
					 " SHOULD be \"https\" for security reasons!",
					 r_uri.scheme);
		}
		return OK;
	}

	if (oidc_cfg_oauth_introspection_endpoint_url_get(c) == NULL) {

		if ((oidc_cfg_oauth_verify_jwks_uri_get(c) == NULL) &&
		    (oidc_cfg_oauth_verify_public_keys_get(c) == NULL) &&
		    (oidc_cfg_oauth_verify_shared_keys_get(c) == NULL)) {
			oidc_check_serror(s, "one of '" OIDCOAuthServerMetadataURL "', '" OIDCOAuthIntrospectionEndpoint
					     "', '" OIDCOAuthVerifyJwksUri "', '" OIDCOAuthVerifySharedKeys
					     "' or '" OIDCOAuthVerifyCertFiles "' must be set");
			return HTTP_INTERNAL_SERVER_ERROR;
		}

		if (oidc_cfg_oauth_verify_aud_values_get(c) == NULL)
			oidc_check_swarn(
			    s, "JWT access tokens are validated locally but '" OIDCOAuthVerifyAudience
			       "' is not set, so any token signed by the configured key(s) is accepted, "
			       "including one issued for a different resource server; set '" OIDCOAuthVerifyAudience
			       "' to the identifier(s) of this resource server");

	} else if ((oidc_cfg_oauth_verify_jwks_uri_get(c) != NULL) ||
		   (oidc_cfg_oauth_verify_public_keys_get(c) != NULL) ||
		   (oidc_cfg_oauth_verify_shared_keys_get(c) != NULL)) {
		oidc_check_serror(
		    s, "only '" OIDCOAuthIntrospectionEndpoint "' OR one (or more) out of ('" OIDCOAuthVerifyJwksUri
		       "', '" OIDCOAuthVerifySharedKeys "' or '" OIDCOAuthVerifyCertFiles "') must be set");
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	return OK;
}

/*
 * Derive keys for every live server config, including the base server. Auto-generation is
 * optional because vhosts may deliberately leave the base passphrase unset. Cache PBKDF2 by
 * secret so vhosts sharing a passphrase derive it only once.
 */
static int oidc_config_ensure_crypto_passphrase(server_rec *s, oidc_cfg_t *cfg, apr_byte_t auto_generate,
						apr_hash_t *kdf_cache) {
	if (oidc_cfg_crypto_passphrase_secret1_get(cfg) == NULL) {
		if (!auto_generate)
			return OK;
		const char *generated = oidc_util_rand_hex_str(NULL, s->process->pool, 32);
		/* refused here, by name: without it the server would start, and fail every request that needs it */
		if (generated == NULL) {
			oidc_check_serror(s, "'" OIDCCryptoPassphrase
					     "' is not set and no passphrase could be generated: no random bytes");
			return HTTP_INTERNAL_SERVER_ERROR;
		}
		oidc_cfg_crypto_passphrase_secret1_set(cfg, generated);
	}

	/* a passphrase that is too short to derive a key from in FIPS mode, the previous one included: refused
	 * here, by the name of its directive, since a FIPS provider that has a minimum refuses the derivation
	 * without telling why and one that has none would derive the key */
	const char *refused =
	    oidc_util_key_fips_check_passphrase(s->process->pconf, oidc_cfg_crypto_passphrase_secret1_get(cfg));
	if (refused == NULL)
		refused =
		    oidc_util_key_fips_check_passphrase(s->process->pconf, oidc_cfg_crypto_passphrase_secret2_get(cfg));
	if (refused != NULL) {
		oidc_check_serror(s, "'" OIDCCryptoPassphrase "' cannot be used: %s", refused);
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	if (oidc_cfg_crypto_passphrase_derive_keys_cached(s->process->pool, kdf_cache, cfg) == FALSE) {
		oidc_check_serror(s, "oidc_cfg_crypto_passphrase_derive_keys_cached failed");
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	return OK;
}

/*
 * skip what may precede the "^" of an expression: opening parentheses and inline options such as "(?i)"
 */
static const char *oidc_check_regexp_skip_groups(const char *p) {
	while (*p == '(') {
		p++;
		if (*p != '?')
			continue;
		p += strcspn(p, ":)");
		if (*p != '\0')
			p++;
	}
	return p;
}

/*
 * find the start of the hostname in an expression: what follows "://", in which the slashes may be escaped
 */
static const char *oidc_check_regexp_host(const char *regexp) {
	for (const char *p = strchr(regexp, ':'); p != NULL; p = strchr(p + 1, ':')) {
		const char *q = p + 1;
		int slashes = 0;
		while ((*q == '/') || ((*q == '\\') && (q[1] == '/'))) {
			q += (*q == '/') ? 1 : 2;
			slashes++;
		}
		if (slashes == 2)
			return q;
	}
	return NULL;
}

/*
 * step over a character class; sets *wild when it is a negated one that can match the end of a hostname and *end when
 * it matches nothing but what ends a hostname
 */
static const char *oidc_check_regexp_skip_class(const char *p, apr_byte_t *wild, apr_byte_t *end) {
	apr_byte_t negated = FALSE;
	apr_byte_t slash = FALSE;
	apr_byte_t query = FALSE;
	apr_byte_t fragment = FALSE;
	apr_byte_t other = FALSE;
	const char *first = NULL;

	p++;
	if (*p == '^') {
		negated = TRUE;
		p++;
	}
	/* a "]" that comes first is a member of the class */
	first = p;
	while ((*p != '\0') && ((*p != ']') || (p == first))) {
		if ((*p == '\\') && (p[1] != '\0'))
			p++;
		slash = slash || (*p == '/');
		query = query || (*p == '?');
		fragment = fragment || (*p == '#');
		other = other || (strchr("/?#", *p) == NULL);
		p++;
	}
	*wild = negated && !(slash && query && fragment);
	*end = !negated && !other;
	return (*p == ']') ? p + 1 : p;
}

/*
 * see if a quantifier allows for zero occurrences of what it follows
 */
static apr_byte_t oidc_check_regexp_is_optional(const char *p) {
	return (*p == '?') || (*p == '*') || ((*p == '{') && ((p[1] == '0') || (p[1] == ',')));
}

/*
 * see if there is a wildcard outside of a character class that can match the end of a hostname
 */
static apr_byte_t oidc_check_regexp_is_wildcard(const char *p) {
	if (*p == '.')
		return (p[1] == '*') || (p[1] == '+') || (p[1] == '{');
	return (*p == '\\') && ((p[1] == 'S') || (p[1] == 'D') || (p[1] == 'W'));
}

/*
 * see if this is where the hostname ends: a "$", a "\z" or a "/" that is not optional
 */
static apr_byte_t oidc_check_regexp_is_host_end(const char *p) {
	if (*p == '\\') {
		p++;
		if ((*p == 'z') || (*p == 'Z'))
			return TRUE;
		if (*p != '/')
			return FALSE;
	}
	return (*p == '$') || ((*p == '/') && (oidc_check_regexp_is_optional(p + 1) == FALSE));
}

/*
 * find the end of the group that p is in: returns what follows its closing parenthesis
 */
static const char *oidc_check_regexp_group_end(const char *p) {
	apr_byte_t ignore = FALSE;
	int depth = 1;
	while (*p != '\0') {
		if (*p == '[') {
			p = oidc_check_regexp_skip_class(p, &ignore, &ignore);
			continue;
		}
		if (*p == '(')
			depth++;
		else if (*p == ')')
			depth--;
		if (depth == 0)
			return p + 1;
		p += ((*p == '\\') && (p[1] != '\0')) ? 2 : 1;
	}
	return p;
}

/*
 * see if p is in a group that is optional, looking at the *depth groups around it from the inside out: returns what
 * follows that group and sets *depth to the number of groups around that, or returns NULL
 */
static const char *oidc_check_regexp_optional_group(const char *p, int *depth) {
	for (int d = *depth; d > 0; d--) {
		p = oidc_check_regexp_group_end(p);
		if (oidc_check_regexp_is_optional(p)) {
			*depth = d - 1;
			return p;
		}
	}
	return NULL;
}

/*
 * step over one element of an expression outside of a character class: an escaped character, a counted quantifier or a
 * single character; keeps track of the depth of the groups and sets *literal for a letter or a digit
 */
static const char *oidc_check_regexp_step(const char *p, int *depth, apr_byte_t *literal) {
	if (*p == '\\')
		return (p[1] != '\0') ? p + 2 : p + 1;
	if (*p == '{') {
		p += strcspn(p, "}");
		return (*p == '}') ? p + 1 : p;
	}
	if (*p == '(')
		(*depth)++;
	else if ((*p == ')') && (*depth > 0))
		(*depth)--;
	else if (apr_isalnum(*p))
		*literal = TRUE;
	return p + 1;
}

/*
 * look for what lets the hostname part of an expression match more than a hostname, returns NULL if nothing is found
 */
static const char *oidc_check_regexp_host_loose(const char *p) {
	apr_byte_t wild = FALSE;
	apr_byte_t literal = FALSE;
	int depth = 0;
	while ((*p != '\0') && (wild == FALSE)) {
		apr_byte_t end = FALSE;
		const char *next = NULL;
		if (*p == '[') {
			next = oidc_check_regexp_skip_class(p, &wild, &end);
			end = end && (oidc_check_regexp_is_optional(next) == FALSE);
		} else {
			end = oidc_check_regexp_is_host_end(p);
			wild = (end == FALSE) && oidc_check_regexp_is_wildcard(p);
		}
		if (end) {
			/* "(/.*)?" does not end the hostname, what comes after it may */
			const char *after = oidc_check_regexp_optional_group(p, &depth);
			if (after == NULL)
				return literal ? NULL
					       : "its hostname part has no literal text in it, so that it matches any "
						 "host";
			p = after;
			continue;
		}
		p = (next != NULL) ? next : oidc_check_regexp_step(p, &depth, &literal);
	}
	if (wild)
		return "its hostname part has a wildcard that also matches a \"/\", \"?\" or \"#\", so that the "
		       "hostname may follow in the path or the query of a URL on another host; use e.g. "
		       "\"[^/?#]*\" instead of \".*\"";
	return "it does not mark the end of the hostname with a \"/\" or a \"$\", so that it also matches a longer "
	       "hostname that starts with it";
}

/*
 * tell why an OIDCRedirectURLsAllowed expression may allow a redirect to any host, NULL if there is no sign of that.
 *
 * This is a heuristic on the text of the expression, good enough for a warning and for nothing else: it does not
 * look into the alternatives of an expression beyond the first hostname.
 */
static const char *oidc_check_redirect_url_allowed_loose(apr_pool_t *pool, const char *regexp) {
	/* hosts that no expression has a reason to match; the last one is a URL for which "^/" is not enough */
	static const char *const others[] = {"https://redirect-check.invalid/", "//redirect-check.invalid/", NULL};
	const char *start = NULL;
	const char *host = NULL;

	for (int i = 0; others[i] != NULL; i++) {
		char *error_str = NULL;
		if (oidc_util_regexp_first_match(pool, others[i], regexp, NULL, &error_str) == TRUE)
			return apr_psprintf(pool, "it matches a URL on any host, such as \"%s\"", others[i]);
	}

	start = oidc_check_regexp_skip_groups(regexp);
	if ((*start != '^') && (_oidc_strncmp(start, "\\A", 2) != 0))
		return "it does not start with a \"^\", so that it also matches in the path or the query of a URL on "
		       "another host";

	host = oidc_check_regexp_host(start);
	return (host != NULL) ? oidc_check_regexp_host_loose(host) : NULL;
}

/*
 * warn about the OIDCRedirectURLsAllowed expressions that look like they allow more than was meant: no more than a
 * warning, since refusing them would stop servers that run today
 */
static void oidc_check_config_redirect_urls_allowed(apr_pool_t *pool, server_rec *s, const oidc_cfg_t *c) {
	apr_hash_t *allowed = oidc_cfg_redirect_urls_allowed_get(c);
	const char *regexp = NULL;
	if (allowed == NULL)
		return;
	for (apr_hash_index_t *hi = apr_hash_first(pool, allowed); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&regexp, NULL, NULL);
		const char *loose = oidc_check_redirect_url_allowed_loose(pool, regexp);
		if (loose != NULL)
			oidc_check_swarn(s,
					 "the expression \"%s\" in " OIDCRedirectURLsAllowed
					 " may allow redirects to other hosts than intended (an open redirect): %s",
					 regexp, loose);
	}
}

/*
 * check the config of a vhost
 */
static int oidc_config_check_vhost_config(apr_pool_t *pool, server_rec *s, apr_hash_t *kdf_cache) {
	oidc_cfg_t *cfg = ap_get_module_config(s->module_config, &auth_openidc_module);

	oidc_sdebug(s, "enter");

	/* Warn on every start because disabling masking exposes credentials in the error log. */
	if (oidc_cfg_debug_mask_secrets_get(cfg) == 0)
		oidc_check_swarn(
		    s,
		    "%s is Off: secrets and tokens are written to the log unmasked whenever LogLevel is "
		    "debug or higher. Intended for short-lived troubleshooting only - turn it back On, and "
		    "treat any log written meanwhile as containing live credentials",
		    OIDCDebugMaskSecrets);

	oidc_check_config_redirect_urls_allowed(pool, s, cfg);

	if (oidc_config_ensure_crypto_passphrase(s, cfg, TRUE, kdf_cache) != OK)
		return HTTP_INTERNAL_SERVER_ERROR;

	const oidc_provider_t *provider = oidc_cfg_provider_get(cfg);
	const apr_byte_t openidc_configured = (oidc_cfg_metadata_dir_get(cfg) != NULL) ||
					      (oidc_cfg_provider_issuer_get(provider) != NULL) ||
					      (oidc_cfg_provider_metadata_url_get(provider) != NULL);

	const apr_byte_t oauth_configured =
	    (oidc_cfg_oauth_metadata_url_get(cfg) != NULL) || (oidc_cfg_oauth_client_id_get(cfg) != NULL) ||
	    (oidc_cfg_oauth_client_secret_get(cfg) != NULL) ||
	    (oidc_cfg_oauth_introspection_endpoint_url_get(cfg) != NULL) ||
	    (oidc_cfg_oauth_verify_jwks_uri_get(cfg) != NULL) || (oidc_cfg_oauth_verify_public_keys_get(cfg) != NULL) ||
	    (oidc_cfg_oauth_verify_shared_keys_get(cfg) != NULL);

	/*
	 * Without OAuth RS settings, an explicitly configured OIDCRedirectURI implies RP intent.
	 * An inherited URI does not, because unrelated vhosts commonly inherit the server default.
	 */
	const apr_byte_t rp_intent = (oidc_cfg_redirect_uri_get(cfg) != NULL) &&
				     (!oidc_cfg_redirect_uri_inherited_get(cfg)) && (oauth_configured == FALSE);

	if ((openidc_configured || rp_intent) && (oidc_check_config_openid_openidc(pool, s, cfg) != OK))
		return HTTP_INTERNAL_SERVER_ERROR;

	if (oauth_configured && (oidc_check_config_oauth(pool, s, cfg) != OK))
		return HTTP_INTERNAL_SERVER_ERROR;

	return OK;
}

/*
 * check the config of a merged vhost
 */
static int oidc_config_check_merged_vhost_configs(apr_pool_t *pool, server_rec *s) {
	int status = OK;
	server_rec *sp = s;
	/* shared across every server_rec below, so hundreds of vhosts inheriting/setting the same
	 * OIDCCryptoPassphrase only pay for the PBKDF2 derivation once per distinct secret -- see
	 * oidc_config_ensure_crypto_passphrase() */
	apr_hash_t *kdf_cache = apr_hash_make(pool);
	while ((sp != NULL) && (status == OK)) {
		oidc_cfg_t *cfg = ap_get_module_config(sp->module_config, &auth_openidc_module);
		if (oidc_cfg_merged_get(cfg)) {
			/* a merged vhost config is checked in full, exactly as before */
			status = oidc_config_check_vhost_config(pool, sp, kdf_cache);
		} else {
			/*
			 * Derive an explicit base-server passphrase, but do not generate one when only
			 * vhosts need it.
			 */
			status = oidc_config_ensure_crypto_passphrase(sp, cfg, FALSE, kdf_cache);
		}
		sp = sp->next;
	}
	return status;
}

/*
 * check if any merged vhost configs exist
 */
static apr_byte_t oidc_config_merged_vhost_configs_exist(server_rec *s) {
	server_rec *sp = s;
	while (sp != NULL) {
		const oidc_cfg_t *cfg = ap_get_module_config(sp->module_config, &auth_openidc_module);
		if (oidc_cfg_merged_get(cfg)) {
			return TRUE;
		}
		sp = sp->next;
	}
	return FALSE;
}

/* Check only the base config when nothing was merged; otherwise check every merged vhost. */
int oidc_cfg_check_vhosts(apr_pool_t *pool, server_rec *s) {
	if (oidc_config_merged_vhost_configs_exist(s) == FALSE) {
		/* nothing merged, only check the base vhost -- a single server_rec, so there is
		 * nothing for a kdf_cache to deduplicate */
		return oidc_config_check_vhost_config(pool, s, NULL);
	}
	return oidc_config_check_merged_vhost_configs(pool, s);
}
