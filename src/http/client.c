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

#include <stddef.h>
#ifndef WIN32
#include <unistd.h>
#endif

#include <apr_strings.h>

#include <curl/curl.h>

#include "const.h"
#include "http/http.h"
#include "http/internal.h"
#include "metrics/metrics.h"
#include "names.h"
#include "util/util.h"

/* the reusable-handle pool lives at the bottom of this file */
static CURL *oidc_http_curl_acquire(void);
static void oidc_http_curl_release(CURL *curl, apr_byte_t reuse);

/*
 * callback for CURL to write bytes that come back from an HTTP call
 */
size_t oidc_http_response_data(void *contents, size_t size, size_t nmemb, void *userp) {
	size_t realsize = size * nmemb;
	oidc_curl_resp_data_ctx_t *mem = (oidc_curl_resp_data_ctx_t *)userp;

	/* check if we don't run over the maximum buffer/memory size for HTTP responses */
	if (mem->size + realsize > OIDC_CURL_RESPONSE_DATA_SIZE_MAX) {
		oidc_error(
		    mem->r,
		    "HTTP response larger than maximum allowed size: current size=%ld, additional size=%ld, max=%d",
		    (long)mem->size, (long)realsize, OIDC_CURL_RESPONSE_DATA_SIZE_MAX);
		return 0;
	}

	/* grow the buffer geometrically: pool memory is only released when the request ends, so allocating a new
	 * buffer of the exact size for every chunk would keep all earlier copies around and use memory quadratic
	 * in the response size */
	const size_t needed = mem->size + realsize + 1;
	if (needed > mem->capacity) {
		size_t capacity = mem->capacity * 2;
		if (capacity > OIDC_CURL_RESPONSE_DATA_SIZE_MAX + 1)
			capacity = OIDC_CURL_RESPONSE_DATA_SIZE_MAX + 1;
		if (capacity < needed)
			capacity = needed;

		char *newptr = apr_palloc(mem->r->pool, capacity);
		if (newptr == NULL) {
			oidc_error(mem->r, "memory allocation for new buffer of %ld bytes failed", (long)capacity);
			return 0;
		}

		/* copy over the data from current memory */
		if (mem->size > 0)
			_oidc_memcpy(newptr, mem->memory, mem->size);
		mem->memory = newptr;
		mem->capacity = capacity;
	}

	/* append the cURL buffer */
	_oidc_memcpy(&(mem->memory[mem->size]), contents, realsize);
	mem->size += realsize;
	mem->memory[mem->size] = 0;

	return realsize;
}

/*
 * callback for CURL to write response headers that come back from an HTTP call
 */
size_t oidc_http_response_header(const char *buffer, size_t size, size_t nitems, void *userdata) {
	/* received header is nitems * size long in 'buffer' NOT ZERO TERMINATED */
	oidc_curl_resp_hdr_ctx_t *ctx = (oidc_curl_resp_hdr_ctx_t *)userdata;
	const char *hdr = NULL;
	char *value = NULL;
	char *h_name = NULL;
	apr_ssize_t h_len = 0;
	int i = 0;

	/* see if there is a header to search for */
	if ((ctx->hdrs == NULL) || (apr_hash_count(ctx->hdrs) == 0))
		goto end;

	/* make hdr a \0 terminated string for easier processing */
	hdr = apr_pstrndup(ctx->r->pool, buffer, nitems * size);

	/* search for a name: value pair */
	value = _oidc_strstr(hdr, OIDC_STR_COLON);
	if (value == NULL)
		goto end;

	/* split the header name and value */
	*value = '\0';

	/* see if there's any header value characters at all after the colon */
	if (_oidc_strlen(hdr) < nitems * size) {
		value++;
		/* skip spaces after the colon */
		while (*value == ' ')
			value++;
		/* remove trailing /r/n */
		i = (int)_oidc_strlen(value) - 1;
		while ((i >= 0) && ((value[i] == '\r') || (value[i] == '\n')))
			value[i--] = '\0';
	}

	/* check if the caller is interested in the value of the current response header */
	for (apr_hash_index_t *hi = apr_hash_first(NULL, ctx->hdrs); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&h_name, &h_len, NULL);
		if (_oidc_strcasecmp(hdr, h_name) == 0) {
			oidc_debug(ctx->r, "returning response header: %s: %s", h_name,
				   oidc_http_hdr_value_for_log(ctx->r, h_name, value));
			apr_hash_set(ctx->hdrs, h_name, APR_HASH_KEY_STRING, apr_pstrdup(ctx->r->pool, value));
			break;
		}
	}

end:

	return nitems * size;
}

/*
 * call curl_easy_setopt with error checking and reporting
 */
#define OIDC_HTTP_CURL_SETOPT_PARMS(r, curl, code, option, ...)                                                        \
	code = curl_easy_setopt(curl, option, __VA_ARGS__);                                                            \
	if (code != CURLE_OK)                                                                                          \
	oidc_error(r, "curl_easy_setopt(%s) failed with: %s", #option, curl_easy_strerror(code))

#define OIDC_HTTP_CURL_SETOPT(...) OIDC_HTTP_CURL_SETOPT_PARMS(r, curl, code, __VA_ARGS__)

#define OIDC_HTTP_CURL_SETOPT_SSL(option, value)                                                                       \
	if (_oidc_strstr(env_var_value, #value) != NULL) {                                                             \
		oidc_debug(r, "curl_easy_setopt(%s): %s (%ld)", #option, #value, (long)value);                         \
		OIDC_HTTP_CURL_SETOPT(option, (long)value);                                                            \
	}

static void oidc_http_set_curl_ssl_options(request_rec *r, CURL *curl) {
	// NB: the variable names r, curl, code and env_var_value are used in the OIDC_HTTP_CURL_SETOPT_SSL macro
	const char *env_var_value = NULL;
	CURLcode code = CURLE_OK;
	if (r->subprocess_env != NULL)
		env_var_value = apr_table_get(r->subprocess_env, OIDC_CURLOPT_SSL_OPTIONS_ENV_VAR_NAME);
	if (env_var_value == NULL)
		return;
	oidc_debug(r, "SSL options environment variable %s=%s found", OIDC_CURLOPT_SSL_OPTIONS_ENV_VAR_NAME,
		   env_var_value);
#if LIBCURL_VERSION_NUM >= 0x071900
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSL_OPTIONS, CURLSSLOPT_ALLOW_BEAST);
#endif
#if LIBCURL_VERSION_NUM >= 0x072c00
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSL_OPTIONS, CURLSSLOPT_NO_REVOKE)
#endif
#if LIBCURL_VERSION_NUM >= 0x074400
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSL_OPTIONS, CURLSSLOPT_NO_PARTIALCHAIN)
#endif
#if LIBCURL_VERSION_NUM >= 0x074600
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSL_OPTIONS, CURLSSLOPT_REVOKE_BEST_EFFORT)
#endif
#if LIBCURL_VERSION_NUM >= 0x074700
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSL_OPTIONS, CURLSSLOPT_NATIVE_CA)
#endif
#if LIBCURL_VERSION_NUM >= 0x072200
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0)
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_1)
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2)
#endif
#if LIBCURL_VERSION_NUM >= 0x073400
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_3)
#endif
#if LIBCURL_VERSION_NUM >= 0x073600
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_0)
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_1)
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_2)
	OIDC_HTTP_CURL_SETOPT_SSL(CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_3)
#endif
}

/*
 * construct our User-Agent header for outgoing requests
 */
const char *oidc_http_user_agent(request_rec *r) {
	const char *s_useragent = apr_table_get(r->subprocess_env, OIDC_USER_AGENT_ENV_VAR);
	if (s_useragent == NULL) {
		s_useragent = apr_psprintf(r->pool, "[%s:%u:%lu] %s", r->server->server_hostname,
					   r->connection->local_addr->port, (unsigned long)getpid(), NAMEVERSION);
		s_useragent = apr_psprintf(r->pool, "%s libcurl-%s %s", s_useragent, LIBCURL_VERSION,
					   oidc_util_openssl_version(r->pool));
	}
	return s_useragent;
}

/*
 * construct our local address/interface for outgoing requests
 */
const char *oidc_http_interface(const request_rec *r) {
	return apr_table_get(r->subprocess_env, OIDC_CURL_INTERFACE_ENV_VAR);
}

/*
 * configure the CA bundle for SSL server certificate verification, falling
 * back to the system curl-ca-bundle.crt on Windows when no explicit bundle
 * was configured
 */
static void oidc_http_request_setup_ca_bundle(request_rec *r, CURL *curl, const oidc_cfg_t *c) {
	// NB: the variable names r, curl, and code are used in the OIDC_HTTP_CURL_SETOPT macro
	CURLcode code = CURLE_OK;

	if (oidc_cfg_ca_bundle_path_get(c) != NULL) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_CAINFO, oidc_cfg_ca_bundle_path_get(c));
		return;
	}

#ifdef WIN32
	DWORD buflen;
	char *ptr = NULL;
	char *retval = (char *)malloc(sizeof(TCHAR) * (MAX_PATH + 1));
	retval[0] = '\0';
	buflen = SearchPath(NULL, "curl-ca-bundle.crt", NULL, MAX_PATH + 1, retval, &ptr);
	if (buflen > 0) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_CAINFO, retval);
	} else {
		oidc_warn(r, "no curl-ca-bundle.crt file found in path");
	}
	free(retval);
#endif
}

/*
 * configure the curl handle to use the optional outgoing proxy, including
 * its credentials and authentication type when supplied
 */
static void oidc_http_request_setup_proxy(request_rec *r, CURL *curl,
					  const oidc_http_outgoing_proxy_t *outgoing_proxy) {
	// NB: the variable names r, curl, and code are used in the OIDC_HTTP_CURL_SETOPT macro
	CURLcode code = CURLE_OK;

	if (outgoing_proxy->host_port == NULL)
		return;

	OIDC_HTTP_CURL_SETOPT(CURLOPT_PROXY, outgoing_proxy->host_port);
	if (outgoing_proxy->username_password) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_PROXYUSERPWD, outgoing_proxy->username_password);
	}
	if (outgoing_proxy->auth_type != (unsigned long)OIDC_CONFIG_POS_INT_UNSET) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_PROXYAUTH, outgoing_proxy->auth_type);
	}
}

/*
 * build the list of custom request headers (authorization, content-type,
 * traceparent, DPoP) to pass on to curl
 */
struct curl_slist *oidc_http_request_build_header_list(request_rec *r, const oidc_cfg_t *c, const char *content_type,
						       const char *access_token, const char *dpop) {
	struct curl_slist *h_list = NULL;

	/* see if we need to add token in the Bearer/DPoP Authorization header */
	if (access_token != NULL)
		h_list = curl_slist_append(h_list, apr_psprintf(r->pool, "%s: %s %s", OIDC_HTTP_HDR_AUTHORIZATION,
								dpop ? "DPoP" : "Bearer", access_token));

	if (content_type != NULL)
		h_list = curl_slist_append(h_list,
					   apr_psprintf(r->pool, "%s: %s", OIDC_HTTP_HDR_CONTENT_TYPE, content_type));

	const char *traceparent = oidc_http_hdr_in_traceparent_get(r);
	if (traceparent && oidc_cfg_trace_parent_get(c) != OIDC_TRACE_PARENT_OFF) {
		oidc_debug(r, "propagating traceparent header: %s", traceparent);
		h_list =
		    curl_slist_append(h_list, apr_psprintf(r->pool, "%s: %s", OIDC_HTTP_HDR_TRACE_PARENT, traceparent));
		/* tracestate accompanies traceparent (W3C Trace Context section 3.3) so propagate it alongside */
		const char *tracestate = oidc_http_hdr_in_get(r, OIDC_HTTP_HDR_TRACE_STATE);
		if (tracestate != NULL) {
			oidc_debug(r, "propagating tracestate header: %s", tracestate);
			h_list = curl_slist_append(
			    h_list, apr_psprintf(r->pool, "%s: %s", OIDC_HTTP_HDR_TRACE_STATE, tracestate));
		}
	}

	if (dpop != NULL) {
		oidc_debug(r, "appending DPoP header (len=%d)", (int)_oidc_strlen(dpop));
		h_list = curl_slist_append(h_list, apr_psprintf(r->pool, "%s: %s", OIDC_HTTP_HDR_DPOP, dpop));
	}

	return h_list;
}

/*
 * pass cookies from the incoming request through to the curl handle by
 * concatenating the configured cookies into a single Cookie header value
 */
static void oidc_http_request_pass_cookies(request_rec *r, CURL *curl, const apr_array_header_t *pass_cookies) {
	// NB: the variable names r, curl, and code are used in the OIDC_HTTP_CURL_SETOPT macro
	CURLcode code = CURLE_OK;
	char *cookie_string = NULL;

	if (pass_cookies == NULL)
		return;

	for (int i = 0; i < pass_cookies->nelts; i++) {
		const char *cookie_name = APR_ARRAY_IDX(pass_cookies, i, const char *);
		char *cookie_value = oidc_http_cookie_get(r, cookie_name);
		if (cookie_value == NULL)
			continue;
		cookie_string = (cookie_string == NULL)
				    ? apr_psprintf(r->pool, "%s=%s", cookie_name, cookie_value)
				    : apr_psprintf(r->pool, "%s; %s=%s", cookie_string, cookie_name, cookie_value);
	}

	if (cookie_string == NULL)
		return;

	oidc_debug(r, "passing browser cookies on backend call: %s", oidc_http_log_mask_value(r, cookie_string));
	OIDC_HTTP_CURL_SETOPT(CURLOPT_COOKIE, cookie_string);
}

/*
 * execute the curl request honoring the configured retry policy; retries
 * are skipped on a request/transfer timeout and short-circuited on success
 */
static apr_byte_t oidc_http_request_perform_with_retries(request_rec *r, const oidc_cfg_t *c, CURL *curl,
							 const char *url, const char *curl_err,
							 const oidc_http_timeout_t *http_timeout,
							 oidc_curl_resp_data_ctx_t *d_buf) {
	CURLcode res = CURLE_OK;

	for (int i = 0; i <= http_timeout->retries; i++) {
		/* drop what an earlier attempt received before it broke off: the response is sent from the start again
		 */
		d_buf->memory = NULL;
		d_buf->size = 0;
		d_buf->capacity = 0;
		res = curl_easy_perform(curl);
		if (res == CURLE_OK)
			return TRUE;
		if (res == CURLE_OPERATION_TIMEDOUT) {
			/* in case of a request/transfer timeout (which includes the connect timeout) we'll not retry */
			oidc_error(r, "curl_easy_perform failed with a timeout for %s: [%s]; won't retry", url,
				   curl_err[0] ? curl_err : "<n/a>");
			/* label with the generic error text: curl_err carries the host name, elapsed time and
			 * byte counts, so it would record a new label value, and output line, for nearly every
			 * failure, including for host names supplied in an unauthenticated request */
			OIDC_METRICS_COUNTER_INC_VALUE(r, c, OM_PROVIDER_CONNECT_ERROR, curl_easy_strerror(res));
			return FALSE;
		}
		oidc_error(r, "curl_easy_perform(%d/%d) failed for %s with: [%s]", i + 1, http_timeout->retries + 1,
			   url, curl_err[0] ? curl_err : "<n/a>");
		OIDC_METRICS_COUNTER_INC_VALUE(r, c, OM_PROVIDER_CONNECT_ERROR, curl_easy_strerror(res));
		/* in case of a connectivity/network glitch we'll back off before retrying */
		if (i < http_timeout->retries)
			apr_sleep(apr_time_from_msec(http_timeout->retry_interval));
	}

	return FALSE;
}

/*
 * execute a HTTP (GET or POST) request
 */
static apr_byte_t oidc_http_request(request_rec *r, const char *url, const char *data, const char *content_type,
				    const char *basic_auth, const char *access_token, const char *dpop,
				    int ssl_validate_server, char **response, long *response_code,
				    apr_hash_t *response_hdrs, const oidc_http_timeout_t *http_timeout,
				    const oidc_http_outgoing_proxy_t *outgoing_proxy,
				    const apr_array_header_t *pass_cookies, const char *ssl_cert, const char *ssl_key,
				    const char *ssl_key_pwd) {

	// NB: the variable names r, curl, and code are used in the OIDC_HTTP_CURL_SETOPT macro
	CURL *curl = NULL;
	CURLcode code = CURLE_OK;
	char curl_err[CURL_ERROR_SIZE];
	oidc_curl_resp_data_ctx_t d_buf = {r, NULL, 0, 0};
	oidc_curl_resp_hdr_ctx_t h_buf = {r, response_hdrs};
	struct curl_slist *h_list = NULL;
	long http_code = 0;
	apr_byte_t rv = FALSE;
	const oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	/* do some logging about the inputs */
	oidc_debug(r,
		   "url=%s, data=%s, content_type=%s, basic_auth=%s, access_token=%s, dpop=%s, ssl_validate_server=%d, "
		   "request_timeout=%d, connect_timeout=%d, retries=%d, retry_interval=%d, outgoing_proxy=%s:%s:%d, "
		   "pass_cookies=%pp, ssl_cert=%s, ssl_key=%s, ssl_key_pwd=%s",
		   url, oidc_http_log_redact_body(r, data), content_type, basic_auth ? "****" : "null",
		   oidc_http_log_mask_value(r, access_token), dpop, ssl_validate_server, http_timeout->request_timeout,
		   http_timeout->connect_timeout, http_timeout->retries, http_timeout->retry_interval,
		   outgoing_proxy->host_port, outgoing_proxy->username_password ? "****" : "(null)",
		   (int)outgoing_proxy->auth_type, pass_cookies, ssl_cert, ssl_key, ssl_key_pwd ? "****" : "(null)");

	/* an endpoint that is not configured is a caller error, not a transfer failure: fail here rather
	 * than hand curl a NULL URL and then back off and retry a request that can never be sent */
	if (url == NULL) {
		oidc_error(r, "no URL to send the request to: the endpoint is not configured");
		return FALSE;
	}

	curl = oidc_http_curl_acquire();
	if (curl == NULL) {
		oidc_error(r, "could not obtain a curl handle");
		goto end;
	}

	/* set the error buffer as empty before performing a request */
	curl_err[0] = 0;

	/* some of these are not really required */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_HEADER, 0L);
	OIDC_HTTP_CURL_SETOPT(CURLOPT_NOPROGRESS, 1L);
	OIDC_HTTP_CURL_SETOPT(CURLOPT_NOSIGNAL, 1L);
	/* keep reused connections alive across the (potentially long) intervals between calls */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_TCP_KEEPALIVE, 1L);
	OIDC_HTTP_CURL_SETOPT(CURLOPT_ERRORBUFFER, curl_err);
	OIDC_HTTP_CURL_SETOPT(CURLOPT_FOLLOWLOCATION, 1L);
	OIDC_HTTP_CURL_SETOPT(CURLOPT_MAXREDIRS, 5L);

	/* set the timeouts */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_TIMEOUT, (long)http_timeout->request_timeout);
	OIDC_HTTP_CURL_SETOPT(CURLOPT_CONNECTTIMEOUT, (long)http_timeout->connect_timeout);

	/* setup the buffer where the response data will be written to */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_WRITEFUNCTION, oidc_http_response_data);
	/* coverity[bad_sizeof] */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_WRITEDATA, &d_buf);

	/* setup the buffer where the response headers will be written to */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_HEADERFUNCTION, oidc_http_response_header);
	/* coverity[bad_sizeof] */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_HEADERDATA, &h_buf);

#ifndef LIBCURL_NO_CURLPROTO
#if LIBCURL_VERSION_NUM >= 0x075500
	OIDC_HTTP_CURL_SETOPT(CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
	OIDC_HTTP_CURL_SETOPT(CURLOPT_PROTOCOLS_STR, "http,https");
#else
	OIDC_HTTP_CURL_SETOPT(CURLOPT_REDIR_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
	OIDC_HTTP_CURL_SETOPT(CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS);
#endif
#endif

	/* set the options for validating the SSL server certificate that the remote site presents */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_SSL_VERIFYPEER, (ssl_validate_server != FALSE ? 1L : 0L));
	OIDC_HTTP_CURL_SETOPT(CURLOPT_SSL_VERIFYHOST, (ssl_validate_server != FALSE ? 2L : 0L));

	oidc_http_set_curl_ssl_options(r, curl);

	oidc_http_request_setup_ca_bundle(r, curl, c);

	/* identify this HTTP client */
	const char *s_useragent = oidc_http_user_agent(r);
	if ((s_useragent != NULL) && (_oidc_strcmp(s_useragent, "") != 0)) {
		oidc_debug(r, "set HTTP request header User-Agent to: %s", s_useragent);
		OIDC_HTTP_CURL_SETOPT(CURLOPT_USERAGENT, s_useragent);
	}

	/* set the local interface if defined */
	const char *s_interface = oidc_http_interface(r);
	if ((s_interface != NULL) && (_oidc_strcmp(s_interface, "") != 0)) {
#if LIBCURL_VERSION_NUM >= 0x073000
		oidc_debug(r, "set local interface to: %s", s_interface);
		OIDC_HTTP_CURL_SETOPT(CURLOPT_INTERFACE, s_interface);
#else
		oidc_warn(
		    r, "local interface is configured to %s, but the cURL version in use does not support setting this",
		    s_interface);
#endif
	}

	oidc_http_request_setup_proxy(r, curl, outgoing_proxy);

	/* see if we need to perform HTTP basic authentication to the remote site */
	if (basic_auth != NULL) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
		OIDC_HTTP_CURL_SETOPT(CURLOPT_USERPWD, basic_auth);
	}

	if (ssl_cert != NULL) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_SSLCERT, ssl_cert);
	}
	if (ssl_key != NULL) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_SSLKEY, ssl_key);
	}
	if (ssl_key_pwd != NULL) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_KEYPASSWD, ssl_key_pwd);
	}

	if (data != NULL) {
		/* set POST data and switch HTTP method to POST */
		OIDC_HTTP_CURL_SETOPT(CURLOPT_POSTFIELDS, data);
		OIDC_HTTP_CURL_SETOPT(CURLOPT_POST, 1L);
	}

	h_list = oidc_http_request_build_header_list(r, c, content_type, access_token, dpop);
	if (h_list != NULL) {
		OIDC_HTTP_CURL_SETOPT(CURLOPT_HTTPHEADER, h_list);
	}

	oidc_http_request_pass_cookies(r, curl, pass_cookies);

	/* set the target URL */
	OIDC_HTTP_CURL_SETOPT(CURLOPT_URL, url);

	/* call it and record the result */
	rv = oidc_http_request_perform_with_retries(r, c, curl, url, curl_err, http_timeout, &d_buf);
	if (rv == FALSE)
		goto end;

	curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
	oidc_debug(r, "HTTP response code=%ld", http_code);

	OIDC_METRICS_COUNTER_INC_VALUE(r, c, OM_PROVIDER_HTTP_RESPONSE_CODE, apr_psprintf(r->pool, "%ld", http_code));

	*response = apr_pstrmemdup(r->pool, d_buf.memory, d_buf.size);
	if (response_code)
		*response_code = http_code;

	/* set and log the response; the token, introspection and registration responses carry
	 * credentials, so redact them the way the request body above already is */
	oidc_debug(r, "response=%s", oidc_http_log_redact_json(r, *response ? *response : ""));

end:

	/* cleanup and return the result; a handle that performed successfully goes back to the
	 * pool with its connection kept alive for the next request to the same endpoint */
	if (h_list != NULL)
		curl_slist_free_all(h_list);
	oidc_http_curl_release(curl, rv);

	return rv;
}

/*
 * execute HTTP GET request
 */
apr_byte_t oidc_http_get(request_rec *r, const char *url, const apr_table_t *params, const char *basic_auth,
			 const char *access_token, const char *dpop, int ssl_validate_server, char **response,
			 long *response_code, apr_hash_t *response_hdrs, const oidc_http_timeout_t *http_timeout,
			 const oidc_http_outgoing_proxy_t *outgoing_proxy, const apr_array_header_t *pass_cookies,
			 const char *ssl_cert, const char *ssl_key, const char *ssl_key_pwd) {
	const char *query_url = oidc_http_url_query_encoded(r, url, params);
	return oidc_http_request(r, query_url, NULL, NULL, basic_auth, access_token, dpop, ssl_validate_server,
				 response, response_code, response_hdrs, http_timeout, outgoing_proxy, pass_cookies,
				 ssl_cert, ssl_key, ssl_key_pwd);
}

/*
 * execute HTTP POST request with form-encoded data
 */
apr_byte_t oidc_http_post_form(request_rec *r, const char *url, const apr_table_t *params, const char *basic_auth,
			       const char *access_token, const char *dpop, int ssl_validate_server, char **response,
			       long *response_code, apr_hash_t *response_hdrs, const oidc_http_timeout_t *http_timeout,
			       const oidc_http_outgoing_proxy_t *outgoing_proxy, const apr_array_header_t *pass_cookies,
			       const char *ssl_cert, const char *ssl_key, const char *ssl_key_pwd) {
	const char *data = oidc_http_url_form_encoded(r, params);
	return oidc_http_request(r, url, data, OIDC_HTTP_CONTENT_TYPE_FORM_ENCODED, basic_auth, access_token, dpop,
				 ssl_validate_server, response, response_code, response_hdrs, http_timeout,
				 outgoing_proxy, pass_cookies, ssl_cert, ssl_key, ssl_key_pwd);
}

/*
 * execute HTTP POST request with JSON-encoded data
 */
apr_byte_t oidc_http_post_json(request_rec *r, const char *url, const oidc_json_t *json, const char *basic_auth,
			       const char *access_token, const char *dpop, int ssl_validate_server, char **response,
			       long *response_code, apr_hash_t *response_hdrs, const oidc_http_timeout_t *http_timeout,
			       const oidc_http_outgoing_proxy_t *outgoing_proxy, const apr_array_header_t *pass_cookies,
			       const char *ssl_cert, const char *ssl_key, const char *ssl_key_pwd) {
	const char *data =
	    json != NULL ? oidc_json_encode(r->pool, json, OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT) : NULL;
	return oidc_http_request(r, url, data, OIDC_HTTP_CONTENT_TYPE_JSON, basic_auth, access_token, dpop,
				 ssl_validate_server, response, response_code, response_hdrs, http_timeout,
				 outgoing_proxy, pass_cookies, ssl_cert, ssl_key, ssl_key_pwd);
}

/*
 * construct the HTTP outgoing proxy options
 */
const char **oidc_http_proxy_auth_options(void) {
	static const char *options[] = {OIDC_HTTP_PROXY_AUTH_BASIC,
					OIDC_HTTP_PROXY_AUTH_DIGEST,
					OIDC_HTTP_PROXY_AUTH_NTLM,
					OIDC_HTTP_PROXY_AUTH_ANY,
#ifdef CURLAUTH_NEGOTIATE
					OIDC_HTTP_PROXY_AUTH_NEGOTIATE,
#endif
					NULL};
	return options;
}

/*
 * return the CURL enum value for the HTTP outgoing proxy options
 */
unsigned long oidc_http_proxy_s2auth(const char *arg) {
	if (_oidc_strcmp(arg, OIDC_HTTP_PROXY_AUTH_BASIC) == 0)
		return CURLAUTH_BASIC;
	if (_oidc_strcmp(arg, OIDC_HTTP_PROXY_AUTH_DIGEST) == 0)
		return CURLAUTH_DIGEST;
	if (_oidc_strcmp(arg, OIDC_HTTP_PROXY_AUTH_NTLM) == 0)
		return CURLAUTH_NTLM;
	if (_oidc_strcmp(arg, OIDC_HTTP_PROXY_AUTH_ANY) == 0)
		return CURLAUTH_ANY;
#ifdef CURLAUTH_NEGOTIATE
	if (_oidc_strcmp(arg, OIDC_HTTP_PROXY_AUTH_NEGOTIATE) == 0)
		return CURLAUTH_NEGOTIATE;
#endif
	return CURLAUTH_NONE;
}

/*
 * initialize the HTTP/cURL environment
 */
void oidc_http_init(void) {
	curl_global_init(CURL_GLOBAL_ALL);
}

/*
 * clean up the HTTP/cURL environment
 */
void oidc_http_cleanup(void) {
	curl_global_cleanup();
}

/* Pool reset handles to retain their connection, DNS, and TLS caches. */
#define OIDC_HTTP_CURL_POOL_MAX 16

static CURL *_oidc_http_curl_pool[OIDC_HTTP_CURL_POOL_MAX];

static int _oidc_http_curl_pool_num = 0;

static apr_byte_t _oidc_http_curl_pool_enabled = FALSE;

#if APR_HAS_THREADS
static apr_thread_mutex_t *_oidc_http_curl_pool_mutex = NULL;
#endif

static void oidc_http_curl_pool_lock(void) {
#if APR_HAS_THREADS
	apr_thread_mutex_lock(_oidc_http_curl_pool_mutex);
#endif
}

static void oidc_http_curl_pool_unlock(void) {
#if APR_HAS_THREADS
	apr_thread_mutex_unlock(_oidc_http_curl_pool_mutex);
#endif
}

static apr_status_t oidc_http_curl_pool_cleanup(void *data) {
	for (int i = 0; i < _oidc_http_curl_pool_num; i++)
		curl_easy_cleanup(_oidc_http_curl_pool[i]);
	_oidc_http_curl_pool_num = 0;
	_oidc_http_curl_pool_enabled = FALSE;
#if APR_HAS_THREADS
	_oidc_http_curl_pool_mutex = NULL;
#endif
	return APR_SUCCESS;
}

void oidc_http_curl_pool_init(apr_pool_t *pool) {
	if (_oidc_http_curl_pool_enabled == TRUE)
		return;
#if APR_HAS_THREADS
	if (apr_thread_mutex_create(&_oidc_http_curl_pool_mutex, APR_THREAD_MUTEX_DEFAULT, pool) != APR_SUCCESS)
		return;
#endif
	_oidc_http_curl_pool_num = 0;
	_oidc_http_curl_pool_enabled = TRUE;
	apr_pool_cleanup_register(pool, NULL, oidc_http_curl_pool_cleanup, apr_pool_cleanup_null);
}

/*
 * forget any handles inherited over fork(): their connections share file descriptors and TLS
 * state with the parent, so the child must neither use nor curl_easy_cleanup them (a cleanup
 * would write a TLS close-notify into a socket the parent may still be using)
 */
void oidc_http_curl_pool_child_init(void) {
	_oidc_http_curl_pool_num = 0;
}

static CURL *oidc_http_curl_acquire(void) {
	CURL *curl = NULL;
	if (_oidc_http_curl_pool_enabled == FALSE)
		return curl_easy_init();
	oidc_http_curl_pool_lock();
	if (_oidc_http_curl_pool_num > 0)
		curl = _oidc_http_curl_pool[--_oidc_http_curl_pool_num];
	oidc_http_curl_pool_unlock();
	return (curl != NULL) ? curl : curl_easy_init();
}

/*
 * return a handle to the pool after a successful request: the reset clears its options but
 * keeps the connection/DNS/TLS-session caches; a handle whose request failed is destroyed
 * rather than reused so a poisoned connection state cannot carry over
 */
static void oidc_http_curl_release(CURL *curl, apr_byte_t reuse) {
	if (curl == NULL)
		return;
	if ((reuse == TRUE) && (_oidc_http_curl_pool_enabled == TRUE)) {
		curl_easy_reset(curl);
		oidc_http_curl_pool_lock();
		if (_oidc_http_curl_pool_num < OIDC_HTTP_CURL_POOL_MAX) {
			_oidc_http_curl_pool[_oidc_http_curl_pool_num++] = curl;
			curl = NULL;
		}
		oidc_http_curl_pool_unlock();
	}
	if (curl != NULL)
		curl_easy_cleanup(curl);
}
