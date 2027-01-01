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

#ifndef _MOD_AUTH_OPENIDC_HTTP_H_
#define _MOD_AUTH_OPENIDC_HTTP_H_

#include "const.h" // for the PACKAGE_* defines
#include "util/url.h"
#include <apr.h>
#include <apr_hash.h>
#include <apr_time.h>
// clang-format off
#include <httpd.h>
#include <http_request.h>
// clang-format on
#include "json.h"
#include "names.h"
#include "types.h"

#define OIDC_HTTP_CONTENT_TYPE_JSON "application/json"
#define OIDC_HTTP_CONTENT_TYPE_JWT "application/jwt"
#define OIDC_HTTP_CONTENT_TYPE_FORM_ENCODED "application/x-www-form-urlencoded"
#define OIDC_HTTP_CONTENT_TYPE_IMAGE_PNG "image/png"
#define OIDC_HTTP_CONTENT_TYPE_TEXT_HTML "text/html"
#define OIDC_HTTP_CONTENT_TYPE_APP_XHTML_XML "application/xhtml+xml"
#define OIDC_HTTP_CONTENT_TYPE_ANY "*/*"

// body.c
/* Send data now. Return success_rvalue on success or HTTP_INTERNAL_SERVER_ERROR on output failure. */
int oidc_http_send(request_rec *r, const char *data, size_t data_len, const char *content_type, int success_rvalue);
/* Save a response for the content handler, set r->user to the empty string and return OK. */
int oidc_http_content_prep(request_rec *r, const char *data, size_t data_len, const char *content_type);
/* Send the prepared response and return OK or HTTP_INTERNAL_SERVER_ERROR. */
int oidc_http_content_send(request_rec *r);
/* Merge decoded names and values into table, keeping the last value. Both reject_dup variants
 * return FALSE without modifying table if a name in the NULL-terminated no_repeat list occurs
 * twice, including a value already in table. */
apr_byte_t oidc_http_read_form_encoded_params(request_rec *r, apr_table_t *table, const char *data);
apr_byte_t oidc_http_read_form_encoded_params_reject_dup(request_rec *r, apr_table_t *table, const char *data,
							 const char *const *no_repeat);
/* Read and decode a form POST as above. FALSE also for a different method or content type or a
 * read error. With propagate, save the parameters for the input filter, omitting strip_param_name
 * from that copy only. */
apr_byte_t oidc_http_read_post_params(request_rec *r, apr_table_t *table, apr_byte_t propagate,
				      const char *strip_param_name);
apr_byte_t oidc_http_read_post_params_reject_dup(request_rec *r, apr_table_t *table, apr_byte_t propagate,
						 const char *strip_param_name, const char *const *no_repeat);

// client.c
#define OIDC_HTTP_PROXY_AUTH_BASIC "basic"
#define OIDC_HTTP_PROXY_AUTH_DIGEST "digest"
#define OIDC_HTTP_PROXY_AUTH_NTLM "ntlm"
#define OIDC_HTTP_PROXY_AUTH_ANY "any"
#define OIDC_HTTP_PROXY_AUTH_NEGOTIATE "negotiate"

/* Options borrow their inputs for one synchronous call. The constructors supply the required
 * timeout and proxy settings, plus the cookies configured for this request. */
typedef struct oidc_http_options_t {
	const oidc_http_timeout_t *timeout;
	const oidc_http_outgoing_proxy_t *proxy;
	const apr_array_header_t *pass_cookies;
	int ssl_validate_server;
	const char *ssl_cert;
	const char *ssl_key;
	const char *ssl_key_pwd;
	const char *basic_auth;
	const char *access_token;
	const char *dpop;
	/* Optional caller-owned destinations. Only headers named in response_hdrs are collected. */
	long *response_code;
	apr_hash_t *response_hdrs;
} oidc_http_options_t;

oidc_http_options_t oidc_http_options(request_rec *r, const oidc_cfg_t *cfg, const oidc_http_timeout_t *timeout,
				      int ssl_validate_server);
oidc_http_options_t oidc_http_options_short(request_rec *r, const oidc_cfg_t *cfg, int ssl_validate_server);
oidc_http_options_t oidc_http_options_long(request_rec *r, const oidc_cfg_t *cfg, int ssl_validate_server);
/* the key under which to cache what url returned for all that share the cache: the URL and how its server was
 * validated (not, against the system's CA certificates or against OIDCCABundlePath), in pool. For a document that a
 * provider serves it is used through a source of metadata/source.c, which makes the request from the same settings;
 * the cached result of the validation of an access token says the same of the server that it was obtained from
 * (handle/oauth_cache.c) */
const char *oidc_http_cache_key(apr_pool_t *pool, const oidc_cfg_t *cfg, const char *url, int ssl_validate_server);
void oidc_http_options_client_cert(oidc_http_options_t *opts, const oidc_provider_t *provider);

/* A successful transfer returns the response body in r->pool. Check response_code separately for HTTP errors. */
apr_byte_t oidc_http_get(request_rec *r, const char *url, const apr_table_t *params, const oidc_http_options_t *opts,
			 char **response);
apr_byte_t oidc_http_post_form(request_rec *r, const char *url, const apr_table_t *params,
			       const oidc_http_options_t *opts, char **response);
apr_byte_t oidc_http_post_json(request_rec *r, const char *url, const oidc_json_t *json,
			       const oidc_http_options_t *opts, char **response);

const char *const *oidc_http_proxy_auth_options(void);
unsigned long oidc_http_proxy_s2auth(const char *arg);

void oidc_http_init(void);
void oidc_http_cleanup(void);
void oidc_http_curl_pool_init(apr_pool_t *pool);
void oidc_http_curl_pool_child_init(void);

// cookie.c
#define OIDC_HTTP_COOKIE_SAMESITE_LAX "SameSite=Lax"
#define OIDC_HTTP_COOKIE_SAMESITE_STRICT "SameSite=Strict"
#define OIDC_HTTP_COOKIE_SAMESITE_NONE(c, r) oidc_util_url_cur_is_secure(r, c) ? "SameSite=None" : NULL

/* The first matching cookie value in r->pool, or NULL if absent. */
char *oidc_http_cookie_get(request_rec *r, const char *cookie_name);
/* The expires of a cookie that is set without an Expires attribute. */
#define OIDC_HTTP_COOKIE_NO_EXPIRES (-1)
/* Append a Set-Cookie header even for redirects and error responses. expires is a time or
 * OIDC_HTTP_COOKIE_NO_EXPIRES; an empty value clears the cookie whatever expires is. */
void oidc_http_cookie_set(request_rec *r, const char *cookie_name, const char *cookie_value, apr_time_t expires,
			  const char *ext);
/* Return the assembled value in r->pool or NULL for invalid or missing chunks. With chunk_size
 * zero or no chunk count, read the single cookie instead. */
char *oidc_http_cookie_chunked_get(request_rec *r, const char *cookie_name, int chunk_size);
/* Write a single cookie or a set of chunks. FALSE if the value would need too many chunks. */
apr_byte_t oidc_http_cookie_chunked_set(request_rec *r, const char *cookie_name, const char *cookie_value,
					apr_time_t expires, int chunk_size, const char *ext);
/* Expire the counter and the chunks it identifies, leaving the single cookie alone. */
void oidc_http_cookie_chunked_clear(request_rec *r, const char *cookie_name, const char *ext);

// hdr.c
/* the value of a header as it is written to the debug log: masked unless it cannot carry a credential or a token */
const char *oidc_http_hdr_value_for_log(const request_rec *r, const char *name, const char *value);
void oidc_http_hdr_err_out_add(const request_rec *r, const char *name, const char *value);
void oidc_http_hdr_no_cache_set(const request_rec *r);
void oidc_http_hdr_in_set(const request_rec *r, const char *name, const char *value);
void oidc_http_hdr_table_add(const request_rec *r, apr_table_t *table, const char *name, const char *value);
const char *oidc_http_hdr_in_cookie_get(const request_rec *r);
void oidc_http_hdr_in_cookie_set(const request_rec *r, const char *value);
const char *oidc_http_hdr_in_user_agent_get(const request_rec *r);
const char *oidc_http_hdr_in_x_forwarded_for_get(const request_rec *r);
const char *oidc_http_hdr_in_content_type_get(const request_rec *r);
const char *oidc_http_hdr_in_content_length_get(const request_rec *r);
const char *oidc_http_hdr_in_x_requested_with_get(const request_rec *r);
const char *oidc_http_hdr_in_sec_fetch_mode_get(const request_rec *r);
const char *oidc_http_hdr_in_sec_fetch_dest_get(const request_rec *r);
const char *oidc_http_hdr_in_accept_get(const request_rec *r);
apr_byte_t oidc_http_hdr_in_accept_contains(const request_rec *r, const char *needle);
const char *oidc_http_hdr_in_authorization_get(const request_rec *r);
const char *oidc_http_hdr_in_x_forwarded_proto_get(const request_rec *r);
const char *oidc_http_hdr_in_x_forwarded_port_get(const request_rec *r);
const char *oidc_http_hdr_in_x_forwarded_host_get(const request_rec *r);
const char *oidc_http_hdr_in_forwarded_get(const request_rec *r);
const char *oidc_http_hdr_in_host_get(const request_rec *r);
const char *oidc_http_hdr_in_traceparent_get(const request_rec *r);
void oidc_http_hdr_out_location_set(const request_rec *r, const char *value);
const char *oidc_http_hdr_out_location_get(const request_rec *r);
const char *oidc_http_hdr_forwarded_get(const request_rec *r, const char *elem);
char *oidc_http_hdr_normalize_name(const request_rec *r, const char *str);
void oidc_http_hdr_set_trace_parent(request_rec *r, const oidc_cfg_t *cfg, const char *span);

// log.c
/* TRUE when a protocol parameter of this name carries a secret or token and its value
 * must be redacted before it is written to the debug log */
apr_byte_t oidc_http_log_param_is_sensitive(const request_rec *r, const char *key);
/* mask well-known sensitive parameter values inside a URL-form-encoded body or query for debug-log purposes */
const char *oidc_http_log_redact_body(const request_rec *r, const char *data);
/* the same for the query of a URL */
const char *oidc_http_log_redact_url(const request_rec *r, const char *url);
/* redact a secret/token for the debug log, unless OIDCDebugMaskSecrets is Off for this server */
const char *oidc_http_log_mask_value(const request_rec *r, const char *value);
/* whether secrets are to be masked in the log for this request's server */
apr_byte_t oidc_http_log_mask_secrets(const request_rec *r);

// url.c
char *oidc_http_url_encode(const request_rec *r, const char *str);
char *oidc_http_url_decode(const request_rec *r, const char *str);
char *oidc_http_url_query_encoded(request_rec *r, const char *url, const apr_table_t *params);
char *oidc_http_url_form_encoded(request_rec *r, const apr_table_t *params);

#endif /* _MOD_AUTH_OPENIDC_HTTP_H_ */
