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

#ifndef _MOD_AUTH_OPENIDC_OAUTH_H_
#define _MOD_AUTH_OPENIDC_OAUTH_H_

#include "cfg/cfg.h"
#include "cfg/oauth.h"
#include "json.h"

// oauth.c
int oidc_oauth_check_userid(request_rec *r, oidc_cfg_t *cfg, const char *access_token);
apr_byte_t oidc_oauth_get_bearer_token(request_rec *r, const char **access_token);
apr_byte_t oidc_oauth_metadata_provider_retrieve(request_rec *r, const oidc_cfg_t *cfg, const char *url,
						 oidc_json_t **j_metadata, char **response);
/* the configuration with the endpoints of the authorization server's metadata in it, for this request only */
oidc_cfg_t *oidc_oauth_provider_config(request_rec *r, oidc_cfg_t *cfg);

// oauth_cache.c
/* number of seconds a validated token is cached for when its expiry claim cannot bound the entry */
#define OIDC_OAUTH_CACHE_DEFAULT_EXPIRY_SECONDS 60
const char *oidc_oauth_cache_key(request_rec *r, const oidc_cfg_t *cfg, const char *access_token);
const char *oidc_oauth_cache_key_resolved(request_rec *r, oidc_cfg_t *cfg, const char *access_token);
/* until when the claims of a token may be cached, from its expiry claim; FALSE when that is required and missing */
apr_byte_t oidc_oauth_cache_expiry(request_rec *r, const oidc_json_t *introspection_response,
				   const char *expiry_claim_name,
				   oidc_oauth_introspection_token_expiry_claim_format_t expiry_format,
				   oidc_oauth_introspection_token_expiry_claim_required_t expiry_required,
				   apr_time_t *cache_until);
apr_byte_t oidc_oauth_cache_set(request_rec *r, const oidc_cfg_t *cfg, apr_time_t cache_until, const char *access_token,
				oidc_json_t *json);
/* the cached claims of a token, when they are fresh enough for this location; release them with oidc_json_decref */
apr_byte_t oidc_oauth_cache_get(request_rec *r, const oidc_cfg_t *cfg, const char *access_token, oidc_json_t **json);

// oauth_introspect.c and oauth_jwt.c
/* the two ways to validate an access token: its claims in token, to be released with oidc_json_decref, and the
 * same as a JSON string from r->pool in response */
apr_byte_t oidc_oauth_introspect_access_token(request_rec *r, const oidc_cfg_t *cfg, const char *access_token,
					      oidc_json_t **token, char **response);
apr_byte_t oidc_oauth_jwt_validate_access_token(request_rec *r, oidc_cfg_t *cfg, const char *access_token,
						oidc_json_t **token, char **response);

#endif /* _MOD_AUTH_OPENIDC_OAUTH_H_ */
