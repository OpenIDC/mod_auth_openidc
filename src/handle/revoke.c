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

#include "cache/cache.h"
#include "handle/handle.h"
#include "handle/oauth.h"
#include "http/http.h"
#include "names.h"
#include "util/url.h"

int oidc_revoke_session(request_rec *r, const oidc_cfg_t *cfg) {
	apr_byte_t rc = FALSE;
	char *session_id = NULL;

	oidc_util_url_parameter_get(r, OIDC_REDIRECT_URI_REQUEST_REVOKE_SESSION, &session_id);
	if (session_id == NULL)
		return HTTP_BAD_REQUEST;

	if (oidc_cfg_session_type_get(cfg) == OIDC_SESSION_TYPE_SERVER_CACHE) {
		/*
		 * loaded for its sid/sub index entries, which go with it as in a logout; one that cannot be loaded is
		 * removed all the same. The id is the caller's, and the endpoint is not authenticated: only a session
		 * that is there leaves the marker of its removal, which one that is there but cannot be read does too.
		 */
		oidc_session_t session;
		_oidc_memset(&session, 0, sizeof(oidc_session_t));
		const apr_byte_t unreadable = (oidc_session_load_cache_by_uuid(r, cfg, session_id, &session) == FALSE);
		session.uuid = session_id;
		rc = oidc_session_kill_cached(r, &session, unreadable);
	} else
		oidc_warn(r, "cannot revoke session because server side caching is not in use");

	r->user = "";

	return (rc == TRUE) ? OK : HTTP_INTERNAL_SERVER_ERROR;
}

/*
 * handle a request to invalidate a cached access token introspection result
 */
int oidc_revoke_at_cache_remove(request_rec *r, oidc_cfg_t *cfg) {
	char *access_token = NULL;
	oidc_util_url_parameter_get(r, OIDC_REDIRECT_URI_REQUEST_REMOVE_AT_CACHE, &access_token);
	if (access_token == NULL)
		return HTTP_BAD_REQUEST;

	/* the key the validation result was cached under, which binds the endpoints from the metadata URL too */
	const char *key = oidc_oauth_cache_key_resolved(r, cfg, access_token);
	if (key == NULL)
		return HTTP_INTERNAL_SERVER_ERROR;

	char *cache_entry = NULL;
	oidc_cache_get_access_token(r, key, &cache_entry);
	if (cache_entry == NULL) {
		oidc_error(r, "no cached access token found for value: %s", oidc_http_log_mask_value(r, access_token));
		return HTTP_NOT_FOUND;
	}

	oidc_cache_set_access_token(r, key, NULL, 0);

	/* answered by the content handler, with nothing: a request that is let through needs a user for that, be it
	 * an empty one, or httpd makes a 500 of it; nobody was authenticated, so the OIDC headers are the client's */
	oidc_pass_scrub_headers(r);
	r->user = "";

	return OK;
}
