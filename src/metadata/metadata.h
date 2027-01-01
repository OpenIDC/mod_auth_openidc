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

#ifndef _MOD_AUTH_OPENIDC_METADATA_H_
#define _MOD_AUTH_OPENIDC_METADATA_H_

#include "cfg/provider.h"
#include "json.h"

/*
 * where a document that a provider serves is obtained: its URL and whether the server at that URL is validated.
 * What is asked of that server and the key that its answer has in the cache are both made from the one value, see
 * metadata/source.c
 */
typedef struct oidc_metadata_source_t {
	const char *url;
	int ssl_validate_server;
} oidc_metadata_source_t;

/* the key of the cache for what a source serves: the URL and how its server is validated (not, against the CA
 * certificates of the system or against those of OIDCCABundlePath), in r->pool */
const char *oidc_metadata_source_cache_key(request_rec *r, const oidc_cfg_t *cfg, const oidc_metadata_source_t *source);
/* ask a source for what it serves, giving up after timeout: TRUE with its answer in *response (r->pool) */
apr_byte_t oidc_metadata_source_fetch(request_rec *r, const oidc_cfg_t *cfg, const oidc_metadata_source_t *source,
				      const oidc_http_timeout_t *timeout, char **response);

/*
 * The metadata of a provider in OIDCMetadataDir: three files by the name of its issuer, with its discovery document
 * (.provider), the client that is registered with it (.client) and the settings for it (.conf). JSON that a
 * function hands out in an output parameter is the caller's to release with oidc_json_decref.
 */

/* the discovery document of an issuer: from its file, or fetched from the issuer and written to the file when
 * there is none (only with allow_discovery) or it is older than OIDCProviderMetadataRefreshInterval; a file that
 * could not be refreshed is used for another interval. FALSE, logged, when there is no valid document: release
 * *j_provider all the same when it is not NULL */
apr_byte_t oidc_metadata_provider_get(request_rec *r, oidc_cfg_t *cfg, const char *issuer, oidc_json_t **j_provider,
				      apr_byte_t allow_discovery);
/* the discovery document of OIDCProviderMetadataURL: from the cache, or fetched and kept there for
 * OIDCProviderMetadataRefreshInterval when it can be used. FALSE, logged, when there is none to be had */
apr_byte_t oidc_metadata_provider_url_get(request_rec *r, oidc_cfg_t *cfg, oidc_json_t **j_provider);
/* fetch a discovery document from url: TRUE with the JSON in *j_metadata and its text in *response (r->pool).
 * FALSE, logged, when it cannot be fetched, is not JSON or is an error, or is not valid for issuer (see below) */
apr_byte_t oidc_metadata_provider_retrieve(request_rec *r, oidc_cfg_t *cfg, const char *issuer, const char *url,
					   oidc_json_t **j_metadata, char **response);
/* apply a discovery document to provider, in which a value that is set already is kept. FALSE, logged, when it
 * lists no method of authentication to the token endpoint that the client can use */
apr_byte_t oidc_metadata_provider_parse(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_provider,
					oidc_provider_t *provider);
/* whether a discovery document can be used: it has an "issuer", which is issuer when that is not NULL, an
 * authorization endpoint, URLs for the other endpoints that it names, and a response type, a response mode and a
 * method of authentication to the token endpoint that the module has; FALSE is logged */
apr_byte_t oidc_metadata_provider_is_valid(request_rec *r, const oidc_cfg_t *cfg, const oidc_json_t *j_provider,
					   const char *issuer);
/* apply the settings of a .conf file and the client of a .client file to provider; TRUE */
apr_byte_t oidc_metadata_conf_parse(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_conf,
				    oidc_provider_t *provider);
apr_byte_t oidc_metadata_client_parse(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_client,
				      oidc_provider_t *provider);
/* the issuers of the providers in the metadata directory that can be used, as an array of const char * in r->pool;
 * FALSE, logged, without a directory that can be read */
apr_byte_t oidc_metadata_list(request_rec *r, oidc_cfg_t *cfg, apr_array_header_t **list);
/* the provider of an issuer, made in r->pool from its discovery document, its settings and its client. FALSE when
 * one of them cannot be had or is not valid: *provider is then not to be used */
apr_byte_t oidc_metadata_get(request_rec *r, oidc_cfg_t *cfg, const char *issuer, oidc_provider_t **provider,
			     apr_byte_t allow_discovery);
/* the keys of a jwks_uri as a JWKS: from the cache, or fetched when they are not there, which sets *refresh. A
 * *refresh that is set on entry asks for a fetch first, for a key that the cached ones do not have, which is done
 * once in an interval at most (see below) and falls back on the cache: after waiting for the fetch, when another
 * request is making it. FALSE when there are no keys to be had */
apr_byte_t oidc_metadata_jwks_get(request_rec *r, const oidc_cfg_t *cfg, const oidc_jwks_uri_t *jwks_uri,
				  int ssl_validate_server, oidc_json_t **j_jwks, apr_byte_t *refresh);
/* the keys of a jwks_uri as the provider has them now, for a use that is not to go by the cache (the key to encrypt
 * with): fetched, once in an interval at most for such a use, which is not the interval of oidc_metadata_jwks_get,
 * and otherwise the cached ones. FALSE when there are no keys to be had */
apr_byte_t oidc_metadata_jwks_get_latest(request_rec *r, const oidc_cfg_t *cfg, const oidc_jwks_uri_t *jwks_uri,
					 int ssl_validate_server, oidc_json_t **j_jwks);
/* TRUE when a fetch of this jwks_uri for a key that is not in the cache is rate-limited now; see metadata/jwks.c */
apr_byte_t oidc_metadata_jwks_forced_refresh_throttled(request_rec *r, const oidc_cfg_t *cfg,
						       const oidc_jwks_uri_t *jwks_uri, int ssl_validate_server);
/* the metadata of the authorization server at OIDCOAuthServerMetadataURL: from the cache, or fetched and kept there
 * for OIDCProviderMetadataRefreshInterval. FALSE, logged, when it cannot be fetched; *j_provider is NULL when what
 * the cache holds is not a JSON object */
apr_byte_t oidc_metadata_oauth_provider_get(request_rec *r, const oidc_cfg_t *cfg, oidc_json_t **j_provider);
/* fetch the metadata of an authorization server from url: TRUE with the JSON in *j_metadata and its text in
 * *response (r->pool). FALSE, logged, when it cannot be fetched, is not JSON or is an error */
apr_byte_t oidc_metadata_oauth_provider_retrieve(request_rec *r, const oidc_cfg_t *cfg, const char *url,
						 oidc_json_t **j_metadata, char **response);
/* apply the metadata of an authorization server to the settings of the resource server (OIDCOAuth*): its
 * introspection endpoint, its jwks_uri and how to authenticate to it. FALSE, logged, when it lists no method of
 * authentication to the introspection endpoint that the client can use */
apr_byte_t oidc_metadata_oauth_provider_parse(request_rec *r, oidc_cfg_t *cfg, const oidc_json_t *j_provider);

#endif /* _MOD_AUTH_OPENIDC_METADATA_H_ */
