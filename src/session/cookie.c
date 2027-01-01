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

#include "cfg/dir.h"
#include "http/http.h"
#include "session/internal.h"
#include "util/url.h"

const char *oidc_session_cookie_samesite(const request_rec *r, const oidc_cfg_t *cfg, oidc_session_save_t first_time) {
	const char *rv = NULL;
	switch (oidc_cfg_cookie_same_site_session_get(cfg)) {
	case OIDC_SAMESITE_COOKIE_STRICT:
		rv = first_time ? OIDC_HTTP_COOKIE_SAMESITE_LAX : OIDC_HTTP_COOKIE_SAMESITE_STRICT;
		break;
	case OIDC_SAMESITE_COOKIE_LAX:
		rv = OIDC_HTTP_COOKIE_SAMESITE_LAX;
		break;
	case OIDC_SAMESITE_COOKIE_NONE:
		rv = OIDC_HTTP_COOKIE_SAMESITE_NONE(cfg, r);
		break;
	case OIDC_SAMESITE_COOKIE_DISABLED:
		break;
	default:
		break;
	}
	return rv;
}

/*
 * load the session from a self-contained client-side cookie
 */
apr_byte_t oidc_session_cookie_load(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session) {
	const char *cookie_value =
	    oidc_http_cookie_chunked_get(r, oidc_cfg_dir_cookie_get(r), oidc_cfg_session_cookie_chunk_size_get(cfg));

	if (cookie_value == NULL)
		return TRUE;

	if (oidc_session_payload_decode(r, cfg, session, cookie_value, TRUE) == FALSE)
		return FALSE;

	return TRUE;
}

/*
 * store the session in a self-contained client-side-only cookie storage
 */
apr_byte_t oidc_session_cookie_save(request_rec *r, const oidc_session_t *session, oidc_session_save_t first_time) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	char *cookie_value = "";
	if ((session->state != NULL) && (oidc_session_payload_encode(r, cfg, session, &cookie_value, TRUE) == FALSE))
		return FALSE;

	/* Reject sessions that exceed the cookie-chunk limit to avoid an authentication loop. */
	return oidc_http_cookie_chunked_set(
	    r, oidc_cfg_dir_cookie_get(r), cookie_value,
	    oidc_cfg_persistent_session_cookie_get(cfg) ? session->expiry : OIDC_HTTP_COOKIE_NO_EXPIRES,
	    oidc_cfg_session_cookie_chunk_size_get(cfg),
	    (session->state == NULL) ? OIDC_HTTP_COOKIE_SAMESITE_NONE(cfg, r)
				     : oidc_session_cookie_samesite(r, cfg, first_time));
}

/* Reject session cookies issued for another host sharing the cache or encryption key. */
apr_byte_t oidc_session_check_cookie_domain(request_rec *r, const oidc_cfg_t *cfg, const oidc_session_t *session) {
	const char *c_cookie_domain = oidc_cfg_cookie_domain_get(cfg)
					  ? oidc_cfg_cookie_domain_get(cfg)
					  : oidc_util_url_cur_host(r, oidc_cfg_x_forwarded_headers_get(cfg));
	const char *s_cookie_domain = oidc_session_get_cookie_domain(r, session);
	if ((s_cookie_domain == NULL) || (_oidc_strcasecmp(c_cookie_domain, s_cookie_domain) != 0)) {
		oidc_warn(r,
			  "aborting: detected attempt to play cookie against a different domain/host than issued for! "
			  "(issued=%s, current=%s)",
			  s_cookie_domain, c_cookie_domain);
		return FALSE;
	}

	return TRUE;
}
