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

/*
 * the body of the incoming request, its form and POST parameters, and sending a response
 */

#include "const.h"
#include "http/http.h"
#include "util/request_state.h"

#include <apr_strings.h>
#include <http_protocol.h>

/*
 * sends data to the user agent
 */
int oidc_http_send(request_rec *r, const char *data, size_t data_len, const char *content_type, int success_rvalue) {
	ap_set_content_type(r, content_type);
	apr_bucket_brigade *bb = apr_brigade_create(r->pool, r->connection->bucket_alloc);
	apr_bucket *b = apr_bucket_transient_create(data, data_len, r->connection->bucket_alloc);
	APR_BRIGADE_INSERT_TAIL(bb, b);
	b = apr_bucket_eos_create(r->connection->bucket_alloc);
	APR_BRIGADE_INSERT_TAIL(bb, b);
	int rc = ap_pass_brigade(r->output_filters, bb);
	if (rc != APR_SUCCESS) {
		oidc_error(r,
			   "ap_pass_brigade returned an error: %d; if you're using this module combined with "
			   "mod_deflate try make an exception for the " OIDCRedirectURI
			   " e.g. using SetEnvIf Request_URI <url> no-gzip",
			   rc);
		return HTTP_INTERNAL_SERVER_ERROR;
	}

	if ((success_rvalue == OK) && (r->user == NULL)) {
		/*
		 * satisfy Apache 2.4 mod_authz_core:
		 * prevent it to return HTTP 500 after sending content
		 */
		r->user = "";
	}

	return success_rvalue;
}

/*
 * called from the authentication handler:
 * prepares data to be sent to the user agent in the content handler
 */
int oidc_http_content_prep(request_rec *r, const char *data, size_t data_len, const char *content_type) {
	/* store data, data_len and content-type in the request state; a NULL removes what an earlier call left
	 * there */
	oidc_util_request_state_set_bytes(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA, data, data_len);
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA_LEN,
				    data_len ? apr_psprintf(r->pool, "%d", (int)data_len) : NULL);
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_HTTP_CONTENT_TYPE, content_type);
	/* signal that there's HTTP data to be sent in the content handler */
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_HTTP, "");
	/* make sure that we pass the authorization phase since we have to return data from the content handler */
	r->user = "";
	/* return OK to make sure that we continue in the content handler */
	return OK;
}

/*
 * called from the content handler:
 * sends data that was prepared in oidc_http_content_prep to the user agent
 */
int oidc_http_content_send(request_rec *r) {
	const char *data = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA);
	int data_len = _oidc_str_to_int(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA_LEN), 0);
	const char *content_type = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_CONTENT_TYPE);
	return oidc_http_send(r, data, data_len, content_type, OK);
}

/* the maximum size of data that we accept in a single POST value: 1MB */
#define OIDC_MAX_POST_DATA_LEN (1024 * 1024)

/*
 * read all bytes from the HTTP request
 */
static apr_byte_t oidc_util_read(request_rec *r, char **rbuf) {
	apr_size_t bytes_read;
	apr_size_t bytes_left;
	apr_size_t len;
	long read_length;

	if (ap_setup_client_block(r, REQUEST_CHUNKED_DECHUNK) != OK)
		return FALSE;

	len = ap_should_client_block(r) ? r->remaining : 0;

	if (len > OIDC_MAX_POST_DATA_LEN) {
		oidc_error(r, "POST parameter value is too large: %lu bytes (max=%d)", (unsigned long)len,
			   OIDC_MAX_POST_DATA_LEN);
		return FALSE;
	}

	*rbuf = (char *)apr_palloc(r->pool, len + 1);
	if (*rbuf == NULL) {
		oidc_error(r, "could not allocate memory for %lu bytes of POST data.", (unsigned long)len);
		return FALSE;
	}
	(*rbuf)[len] = '\0';

	bytes_read = 0;
	bytes_left = len;
	while (bytes_left > 0) {
		read_length = ap_get_client_block(r, &(*rbuf)[bytes_read], bytes_left);
		if (read_length == 0) {
			(*rbuf)[bytes_read] = '\0';
			break;
		} else if (read_length < 0) {
			oidc_error(r, "failed to read POST data from client");
			return FALSE;
		}
		bytes_read += read_length;
		bytes_left -= read_length;
	}

	return TRUE;
}

/*
 * TRUE when key is one of the NUL-terminated no_repeat parameter names (a NULL list matches nothing)
 */
static apr_byte_t oidc_util_param_must_not_repeat(const char *const *no_repeat, const char *key) {
	if (no_repeat == NULL)
		return FALSE;
	for (const char *const *n = no_repeat; *n != NULL; n++)
		if (_oidc_strcmp(*n, key) == 0)
			return TRUE;
	return FALSE;
}

/*
 * Parse form parameters, optionally rejecting repeated names from no_repeat. The parameters are collected in a
 * table of their own and merged into the result in one apr_table_overlap(): an apr_table_set() per parameter
 * scans the table for the name, which takes time quadratic in the number of parameters, i.e. tens of seconds
 * for the 1MB body that an unauthenticated POST to the redirect URI may carry; the overlap sorts once and keeps
 * the last value of a name that occurs more than once, at the position of its first one, as the set did.
 */
static apr_byte_t oidc_util_read_form_encoded_params_impl(request_rec *r, apr_table_t *table, const char *data,
							  const char *const *no_repeat) {
	const char *key = NULL;
	const char *val = NULL;
	const char *p = data;
	apr_table_t *params = apr_table_make(apr_table_elts(table)->pool, 16);

	while (p && (*p)) {
		val = ap_getword(r->pool, &p, '&');
		if (val == NULL)
			break;
		key = ap_getword(r->pool, &val, '=');
		key = oidc_http_url_decode(r, key);
		val = oidc_http_url_decode(r, val);
		if (oidc_util_param_must_not_repeat(no_repeat, key) &&
		    ((apr_table_get(table, key) != NULL) || (apr_table_get(params, key) != NULL))) {
			oidc_error(r, "duplicate \"%s\" parameter is not allowed", key);
			return FALSE;
		}
		/* this parses the front-channel authorization response and the back-channel logout
		 * request, so the values include the authorization code and bare tokens */
		oidc_debug(r, "read: %s=%s", key, oidc_http_log_param_is_sensitive(r, key) ? "***" : val);
		apr_table_add(params, key, val);
	}

	apr_table_overlap(table, params, APR_OVERLAP_TABLES_SET);

	oidc_debug(r, "parsed: %d bytes into %d elements", data ? (int)_oidc_strlen(data) : 0,
		   apr_table_elts(table)->nelts);

	return TRUE;
}

apr_byte_t oidc_http_read_form_encoded_params(request_rec *r, apr_table_t *table, const char *data) {
	return oidc_util_read_form_encoded_params_impl(r, table, data, NULL);
}

apr_byte_t oidc_http_read_form_encoded_params_reject_dup(request_rec *r, apr_table_t *table, const char *data,
							 const char *const *no_repeat) {
	return oidc_util_read_form_encoded_params_impl(r, table, data, no_repeat);
}

/*
 * keep the POST parameters with the request, all but the one that is taken out, for the input filter that makes a
 * body of them again; they are collected in a table of their own and merged into what was kept before in one
 * apr_table_overlap(), for the reason that is given for the parsing above: an apr_table_set() for each of them
 * takes time quadratic in their number, and the body is the client's
 */
static void oidc_util_userdata_set_post_params(request_rec *r, const apr_table_t *table, const char *strip_param_name) {
	const apr_array_header_t *arr = apr_table_elts(table);
	const apr_table_entry_t *elts = (const apr_table_entry_t *)arr->elts;
	apr_table_t *params = apr_table_make(r->pool, arr->nelts);
	apr_table_t *userdata_post_params = NULL;

	for (int i = 0; i < arr->nelts; i++) {
		if (_oidc_strcmp(elts[i].key, strip_param_name) != 0)
			apr_table_add(params, elts[i].key, elts[i].val);
	}
	if (apr_is_empty_table(params))
		return;

	apr_pool_userdata_get((void **)&userdata_post_params, OIDC_USERDATA_POST_PARAMS_KEY, r->pool);
	if (userdata_post_params == NULL)
		userdata_post_params = apr_table_make(r->pool, arr->nelts);
	apr_table_overlap(userdata_post_params, params, APR_OVERLAP_TABLES_SET);
	apr_pool_userdata_set(userdata_post_params, OIDC_USERDATA_POST_PARAMS_KEY, NULL, r->pool);
}

/*
 * read the POST parameters in to a table
 */
static apr_byte_t oidc_util_read_post_params_impl(request_rec *r, apr_table_t *table, apr_byte_t propagate,
						  const char *strip_param_name, const char *const *no_repeat) {
	apr_byte_t rc = FALSE;
	char *data = NULL;
	const char *content_type = NULL;

	content_type = oidc_http_hdr_in_content_type_get(r);
	if ((r->method_number != M_POST) || (content_type == NULL) ||
	    (_oidc_strstr(content_type, OIDC_HTTP_CONTENT_TYPE_FORM_ENCODED) != content_type)) {
		oidc_debug(r, "required content-type %s not found", OIDC_HTTP_CONTENT_TYPE_FORM_ENCODED);
		goto end;
	}

	if (oidc_util_read(r, &data) != TRUE)
		goto end;

	rc = oidc_util_read_form_encoded_params_impl(r, table, data, no_repeat);
	if (rc != TRUE)
		goto end;

	if (propagate == TRUE)
		oidc_util_userdata_set_post_params(r, table, strip_param_name);

end:

	return rc;
}

apr_byte_t oidc_http_read_post_params(request_rec *r, apr_table_t *table, apr_byte_t propagate,
				      const char *strip_param_name) {
	return oidc_util_read_post_params_impl(r, table, propagate, strip_param_name, NULL);
}

apr_byte_t oidc_http_read_post_params_reject_dup(request_rec *r, apr_table_t *table, apr_byte_t propagate,
						 const char *strip_param_name, const char *const *no_repeat) {
	return oidc_util_read_post_params_impl(r, table, propagate, strip_param_name, no_repeat);
}
