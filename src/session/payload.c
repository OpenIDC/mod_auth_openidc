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

#include "session/internal.h"
#include "util/jwt.h"

/* the name of the remote-user attribute in the session  */
#define OIDC_SESSION_REMOTE_USER_KEY "r"
/* the name of the session expiry attribute in the session */
#define OIDC_SESSION_EXPIRY_KEY "e"
/* the name of the payload format version attribute in the session */
#define OIDC_SESSION_FORMAT_VERSION_KEY "v"

/*
 * Bump only when older readers cannot safely interpret the payload. Adding keys is compatible
 * because readers ignore unknown keys. A missing version means the original, version-1 layout.
 */
#define OIDC_SESSION_FORMAT_VERSION 1

/* Write the fields common to cache entries and self-contained cookies. */
void oidc_session_payload_prepare(request_rec *r, oidc_session_t *session) {
	oidc_session_set_int(r, session, OIDC_SESSION_FORMAT_VERSION_KEY, OIDC_SESSION_FORMAT_VERSION);
	oidc_session_set(r, session, OIDC_SESSION_REMOTE_USER_KEY, session->remote_user);
	oidc_session_set_timestamp(r, session, OIDC_SESSION_EXPIRY_KEY, session->expiry);
	oidc_session_set(r, session, OIDC_SESSION_SESSION_ID, session->uuid);
}

/*
 * encode/serialize the session object/data into a string, possibly a serialized encrypted JWT when encryption is
 * requested
 */
apr_byte_t oidc_session_payload_encode(request_rec *r, const oidc_cfg_t *cfg, const oidc_session_t *session,
				       char **s_value, apr_byte_t encrypt) {

	if (encrypt == FALSE) {
		*s_value = oidc_json_encode(r->pool, session->state, OIDC_JSON_COMPACT);
		return (*s_value != NULL);
	} else if (oidc_cfg_crypto_passphrase_secret1_get(cfg) == NULL) {
		oidc_error(r, "cannot encrypt session state because " OIDCCryptoPassphrase " is not set");
		return FALSE;
	}

	if (oidc_util_jwt_create(r, oidc_cfg_crypto_passphrase_get(cfg),
				 oidc_json_encode(r->pool, session->state, OIDC_JSON_COMPACT), s_value) == FALSE)
		return FALSE;

	return TRUE;
}

/* Reject payloads from newer layouts so the caller re-authenticates instead of misreading them. */
static apr_byte_t oidc_session_version_supported(request_rec *r, oidc_session_t *session) {
	int version = 0;
	/* absent: written before the field existed, i.e. the original layout */
	oidc_json_object_get_int(session->state, OIDC_SESSION_FORMAT_VERSION_KEY, &version, 1);
	if (version > OIDC_SESSION_FORMAT_VERSION) {
		oidc_warn(r,
			  "discarding a session in payload format version %d: this module writes and understands "
			  "up to version %d, so it was written by a newer mod_auth_openidc sharing this cache",
			  version, OIDC_SESSION_FORMAT_VERSION);
		/* the rejected object is refcounted, not pool-owned: drop it here, because the
		 * callers treat FALSE as "no session" and a fallback load
		 * (OIDCSessionCacheFallbackToCookie) overwrites the pointer and leaks it */
		oidc_json_decref(session->state);
		session->state = NULL;
		return FALSE;
	}
	return TRUE;
}

/*
 * parse a session object from the provided string, which may be an encrypted JWT when encryption is on
 */
apr_byte_t oidc_session_payload_decode(request_rec *r, const oidc_cfg_t *cfg, oidc_session_t *session,
				       const char *s_json, apr_byte_t encrypt) {
	char *s_payload = NULL;

	if (encrypt == FALSE) {
		if (oidc_json_decode_object(r, s_json, &session->state) == FALSE)
			return FALSE;
		return oidc_session_version_supported(r, session);
	} else if (oidc_cfg_crypto_passphrase_secret1_get(cfg) == NULL) {
		oidc_error(r, "cannot decrypt session state because " OIDCCryptoPassphrase " is not set");
		return FALSE;
	}

	if (oidc_util_jwt_verify(r, oidc_cfg_crypto_passphrase_get(cfg), s_json, &s_payload) == FALSE) {
		oidc_error(r, "could not verify secure JWT: cache value possibly corrupted");
		return FALSE;
	}

	if (oidc_json_decode_object(r, s_payload, &session->state) == FALSE)
		return FALSE;

	return oidc_session_version_supported(r, session);
}

/*
 * parse data from the session state into the session struct members
 */
apr_byte_t oidc_session_payload_extract(request_rec *r, oidc_session_t *session) {
	/* sanity check also taking into account OIDC_DONT_STORE_ID_TOKEN_CLAIMS_IN_SESSION=true */
	const oidc_json_t *json = oidc_session_get_idtoken_claims(r, session);
	if ((json != NULL) && (!oidc_json_is_object(json))) {
		oidc_error(r, "session is corrupted/incompatible: id_token claims is not a JSON object");
		return FALSE;
	}

	/* check whether it has expired */
	session->expiry = oidc_session_get_key2timestamp(r, session, OIDC_SESSION_EXPIRY_KEY);
	if (apr_time_now() > session->expiry) {
		oidc_warn(r, "session restored from cache has expired");
		return FALSE;
	}

	oidc_session_get(r, session, OIDC_SESSION_REMOTE_USER_KEY, &session->remote_user);
	oidc_session_get(r, session, OIDC_SESSION_SID_KEY, &session->sid);
	oidc_session_get(r, session, OIDC_SESSION_SUB_KEY, &session->sub);
	oidc_session_get(r, session, OIDC_SESSION_SESSION_ID, &session->uuid);

	return TRUE;
}
