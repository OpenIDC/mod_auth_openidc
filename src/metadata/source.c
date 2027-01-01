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
 * Where a document of a provider is obtained: the request for it and its key in the cache.
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include "metadata/internal.h"

#include "http/http.h"

/*
 * A source is where a document that a provider serves is obtained, for every request that needs it: its discovery
 * document, its keys. It is the URL and whether the server at that URL is validated.
 *
 * What is asked of the server and the key that its answer is kept under in the cache are made here, from the same
 * value. A cache is shared by the virtual hosts that name it, and one of them may validate the server of a URL that
 * another one does not: an answer that is kept under a key that says less of its server than the request that
 * obtained it is used by a virtual host that would not have accepted that server. That has gone wrong once for each
 * kind of document, each time where a key was put together next to the code that made the request. So a document of
 * a provider that is kept in the cache is fetched with oidc_metadata_source_fetch() and kept under
 * oidc_metadata_source_cache_key(), of one source, and under nothing else.
 */

/* how long the document of a metadata URL is kept in the cache when OIDCProviderMetadataRefreshInterval is not set,
 * in seconds */
#define OIDC_METADATA_SOURCE_URL_EXPIRY_DEFAULT 86400

/*
 * the key of the cache for what a source serves
 */
const char *oidc_metadata_source_cache_key(request_rec *r, const oidc_cfg_t *cfg,
					   const oidc_metadata_source_t *source) {
	return oidc_http_cache_key(r->pool, cfg, source->url, source->ssl_validate_server);
}

/*
 * ask a source for what it serves
 */
apr_byte_t oidc_metadata_source_fetch(request_rec *r, const oidc_cfg_t *cfg, const oidc_metadata_source_t *source,
				      const oidc_http_timeout_t *timeout, char **response) {
	const oidc_http_options_t opts = oidc_http_options(r, cfg, timeout, source->ssl_validate_server);
	return oidc_http_get(r, source->url, NULL, &opts, response);
}

/*
 * how long the document of a metadata URL is kept in the cache
 */
apr_interval_time_t oidc_metadata_source_url_expiry(const oidc_cfg_t *cfg) {
	const int interval = oidc_cfg_provider_metadata_refresh_interval_get(cfg);
	return apr_time_from_sec(interval <= 0 ? OIDC_METADATA_SOURCE_URL_EXPIRY_DEFAULT : interval);
}
