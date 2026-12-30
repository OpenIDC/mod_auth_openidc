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
 *
 **************************************************************************/

#include "test_util.h"

/*
 * the tests that the util suite has of functions in src/http: reading form-encoded and POST parameters, the
 * traceparent header and the masking of values in the log
 */

START_TEST(test_util_read_form_encoded_params) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);

	char *form = "a=1&b=two%20words&c=3";
	ck_assert_msg(oidc_http_read_form_encoded_params(r, t, form) == TRUE,
		      "oidc_http_read_form_encoded_params returned FALSE");

	ck_assert_table_str(t, "a", "1");
	ck_assert_table_str(t, "b", "two words");
	ck_assert_table_str(t, "c", "3");

	/* arbitrary application fields keep the historical last-value-wins behaviour */
	const char *const no_repeat[] = {OIDC_PROTO_STATE, OIDC_PROTO_CODE, NULL};
	t = apr_table_make(r->pool, 2);
	ck_assert_int_eq(oidc_http_read_form_encoded_params_reject_dup(r, t, "color=red&color=blue", no_repeat), TRUE);
	ck_assert_table_str(t, "color", "blue");

	/* a selected protocol field must occur exactly once, even when the duplicate spelling is
	 * percent-encoded (st%61te decodes to state) */
	t = apr_table_make(r->pool, 2);
	ck_assert_int_eq(oidc_http_read_form_encoded_params_reject_dup(r, t, "state=good&st%61te=bad", no_repeat),
			 FALSE);
	t = apr_table_make(r->pool, 2);
	ck_assert_int_eq(oidc_http_read_form_encoded_params_reject_dup(r, t, "code=one&code=two", no_repeat), FALSE);
}
END_TEST

/* a name that occurs more than once keeps its last value, at the position of its first occurrence, and a
 * table that already holds parameters is merged with */
START_TEST(test_util_read_form_encoded_params_repeated) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);
	apr_table_set(t, "z", "old");
	apr_table_set(t, "keep", "me");

	ck_assert_int_eq(oidc_http_read_form_encoded_params(r, t, "a=1&b=2&A=3&z=new&b=4&=empty&novalue"), TRUE);

	const apr_array_header_t *arr = apr_table_elts(t);
	const apr_table_entry_t *e = (const apr_table_entry_t *)arr->elts;
	ck_assert_int_eq(arr->nelts, 6);
	ck_assert_str_eq(e[0].key, "z");
	ck_assert_str_eq(e[0].val, "new");
	ck_assert_str_eq(e[1].key, "keep");
	ck_assert_str_eq(e[1].val, "me");
	/* table keys are case-insensitive: "A" replaces "a" */
	ck_assert_str_eq(e[2].val, "3");
	ck_assert_str_eq(e[3].key, "b");
	ck_assert_str_eq(e[3].val, "4");
	ck_assert_str_eq(e[4].key, "");
	ck_assert_str_eq(e[4].val, "empty");
	ck_assert_str_eq(e[5].key, "novalue");
	ck_assert_str_eq(e[5].val, "");

	/* a protocol field that must not repeat is refused against what the table already holds, too */
	const char *const no_repeat[] = {OIDC_PROTO_STATE, NULL};
	t = apr_table_make(r->pool, 2);
	apr_table_set(t, OIDC_PROTO_STATE, "first");
	ck_assert_int_eq(oidc_http_read_form_encoded_params_reject_dup(r, t, "x=1&state=second", no_repeat), FALSE);
	ck_assert_table_str(t, OIDC_PROTO_STATE, "first");
}
END_TEST

/* the largest form body that is accepted, 1MB, filled with as many distinct parameters as fit: parsing it takes
 * time linear in their number; setting them in the table one by one took about 20 seconds for it, which anyone
 * can have the server spend with a single POST to the redirect URI */
START_TEST(test_util_read_form_encoded_params_many) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);
	const int n = 100000;
	char *form = apr_palloc(r->pool, (apr_size_t)n * 10 + 1);
	char *p = form;

	/* same first character and same first four characters, the worst case for a table lookup */
	for (int i = 0; i < n; i++)
		p += apr_snprintf(p, 11, "aaaa%05d&", i);
	ck_assert_int_lt((int)(p - form), 1024 * 1024);

	apr_time_t start = apr_time_now();
	ck_assert_int_eq(oidc_http_read_form_encoded_params(r, t, form), TRUE);
	apr_time_t elapsed = apr_time_now() - start;

	ck_assert_int_eq(apr_table_elts(t)->nelts, n);
	ck_assert_table_str(t, "aaaa00000", "");
	ck_assert_table_str(t, "aaaa99999", "");
	ck_assert_msg(elapsed < apr_time_from_sec(10), "parsing %d parameters took %d seconds", n,
		      (int)apr_time_sec(elapsed));
}
END_TEST

START_TEST(test_util_read_post_params_wrong_content_type) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 2);

	r->method_number = M_GET;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	ck_assert_msg(oidc_http_read_post_params(r, t, FALSE, NULL) == FALSE,
		      "oidc_http_read_post_params should return FALSE for non-POST method");

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/json");
	ck_assert_msg(oidc_http_read_post_params(r, t, FALSE, NULL) == FALSE,
		      "oidc_http_read_post_params should return FALSE for wrong content-type");
}
END_TEST

START_TEST(test_util_read_post_params_oversized) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 2);

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");

	r->remaining = (apr_size_t)(1024 * 1024 + 1);

	ck_assert_msg(oidc_http_read_post_params(r, t, FALSE, NULL) == FALSE,
		      "oidc_http_read_post_params should return FALSE for oversized POST body");
}
END_TEST

START_TEST(test_util_read_post_params) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);

	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	const char *form = "a=1&b=2";
	r->remaining = (apr_size_t)_oidc_strlen(form);
	r->args = apr_pstrdup(r->pool, form);

	apr_byte_t rc = oidc_http_read_post_params(r, t, FALSE, NULL);
	ck_assert_msg(rc == TRUE, "oidc_http_read_post_params returned FALSE when propagate==FALSE");

	apr_table_t *userdata_post_params = NULL;
	apr_pool_userdata_get((void **)&userdata_post_params, OIDC_USERDATA_POST_PARAMS_KEY, r->pool);
	ck_assert_ptr_null(userdata_post_params);

	rc = oidc_http_read_post_params(r, t, TRUE, NULL);
	ck_assert_msg(rc == TRUE, "oidc_http_read_post_params returned FALSE when propagate==TRUE");
}
END_TEST

/* hand the request a form-encoded POST body */
static void util_http_post_body(request_rec *r, const char *form) {
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	r->remaining = (apr_size_t)_oidc_strlen(form);
	r->args = apr_pstrdup(r->pool, form);
}

/* the parameters that a read of the POST body kept with the request, for the input filter */
static const apr_table_t *util_http_kept_post_params(request_rec *r) {
	apr_table_t *kept = NULL;
	apr_pool_userdata_get((void **)&kept, OIDC_USERDATA_POST_PARAMS_KEY, r->pool);
	return kept;
}

/*
 * what is kept for the input filter: every parameter but the one that is taken out, a name that occurs more than
 * once with its last value at the place of its first, added to what an earlier read kept, and nothing at all when
 * nothing is left
 */
START_TEST(test_util_read_post_params_propagate) {
	request_rec *r = oidc_test_request_get();

	/* only the parameter that is taken out: nothing is kept, so no input filter is added */
	util_http_post_body(r, "access_token=AT");
	ck_assert_int_eq(oidc_http_read_post_params(r, apr_table_make(r->pool, 4), TRUE, "access_token"), TRUE);
	ck_assert_ptr_null(util_http_kept_post_params(r));

	util_http_post_body(r, "a=1&access_token=AT&b=2&a=3&c=");
	ck_assert_int_eq(oidc_http_read_post_params(r, apr_table_make(r->pool, 4), TRUE, "access_token"), TRUE);
	const apr_table_t *kept = util_http_kept_post_params(r);
	ck_assert_ptr_nonnull(kept);
	const apr_table_entry_t *e = (const apr_table_entry_t *)apr_table_elts(kept)->elts;
	ck_assert_int_eq(apr_table_elts(kept)->nelts, 3);
	ck_assert_str_eq(e[0].key, "a");
	ck_assert_str_eq(e[0].val, "3");
	ck_assert_str_eq(e[1].key, "b");
	ck_assert_str_eq(e[1].val, "2");
	ck_assert_str_eq(e[2].key, "c");
	ck_assert_str_eq(e[2].val, "");

	/* a second read: its values replace the ones of the same name, the rest is added */
	util_http_post_body(r, "b=9&d=4");
	ck_assert_int_eq(oidc_http_read_post_params(r, apr_table_make(r->pool, 4), TRUE, NULL), TRUE);
	ck_assert_ptr_eq(util_http_kept_post_params(r), kept);
	e = (const apr_table_entry_t *)apr_table_elts(kept)->elts;
	ck_assert_int_eq(apr_table_elts(kept)->nelts, 4);
	ck_assert_str_eq(e[0].key, "a");
	ck_assert_str_eq(e[0].val, "3");
	ck_assert_str_eq(e[1].key, "b");
	ck_assert_str_eq(e[1].val, "9");
	ck_assert_str_eq(e[2].key, "c");
	ck_assert_str_eq(e[3].key, "d");
	ck_assert_str_eq(e[3].val, "4");
}
END_TEST

#define UTIL_HTTP_MANY_PARAMS 100000

/*
 * a body of nearly the largest size that is read, made of short parameters: all of them are kept, in the order of
 * the body. Keeping them takes time in proportion to their number (30 ms here); with a search of the table for each
 * of them it took the square of that (1.3 s). The time is not asserted: a test that fails on a slow machine is
 * worse than none.
 */
START_TEST(test_util_read_post_params_propagate_many) {
	request_rec *r = oidc_test_request_get();
	apr_array_header_t *parts = apr_array_make(r->pool, UTIL_HTTP_MANY_PARAMS, sizeof(const char *));

	for (int i = 0; i < UTIL_HTTP_MANY_PARAMS; i++)
		APR_ARRAY_PUSH(parts, const char *) = apr_psprintf(r->pool, "p%d=", i);
	util_http_post_body(r, apr_array_pstrcat(r->pool, parts, '&'));
	ck_assert_int_lt((int)r->remaining, 1024 * 1024);

	ck_assert_int_eq(oidc_http_read_post_params(r, apr_table_make(r->pool, 4), TRUE, "access_token"), TRUE);

	const apr_table_t *kept = util_http_kept_post_params(r);
	ck_assert_ptr_nonnull(kept);
	ck_assert_int_eq(apr_table_elts(kept)->nelts, UTIL_HTTP_MANY_PARAMS);
	ck_assert_str_eq(((const apr_table_entry_t *)apr_table_elts(kept)->elts)[UTIL_HTTP_MANY_PARAMS - 1].key,
			 apr_psprintf(r->pool, "p%d", UTIL_HTTP_MANY_PARAMS - 1));
}
END_TEST

/* hand the request a form-encoded POST body that is sent in chunks: it has no length */
static void util_http_post_body_chunked(request_rec *r, const char *form) {
	r->method_number = M_POST;
	apr_table_set(r->headers_in, "Content-Type", "application/x-www-form-urlencoded");
	apr_table_set(r->headers_in, "Transfer-Encoding", "chunked");
	r->remaining = 0;
	r->read_length = 0;
	r->args = apr_pstrdup(r->pool, form);
}

/* a form-encoded body of len bytes: a parameter first, one that fills it up, and a parameter last */
static const char *util_http_body_of(apr_pool_t *pool, apr_size_t len) {
	static const char head[] = "first=1&pad=";
	static const char tail[] = "&last=2";
	char *body = apr_palloc(pool, len + 1);
	memset(body, 'x', len);
	memcpy(body, head, sizeof(head) - 1);
	memcpy(body + len - (sizeof(tail) - 1), tail, sizeof(tail) - 1);
	body[len] = '\0';
	return body;
}

/*
 * a body that is sent in chunks (Transfer-Encoding: chunked) is read as one with a Content-Length is: the server
 * has no length for it, and a read that went by that length took it for an empty body, so that a back-channel
 * logout, a form_post response or a bearer token that was sent that way was not seen
 */
START_TEST(test_util_read_post_params_chunked) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);

	util_http_post_body_chunked(r, "a=1&b=2");
	ck_assert_int_eq(oidc_http_read_post_params(r, t, FALSE, NULL), TRUE);
	ck_assert_int_eq(apr_table_elts(t)->nelts, 2);
	ck_assert_str_eq(apr_table_get(t, "a"), "1");
	ck_assert_str_eq(apr_table_get(t, "b"), "2");

	/* a body in chunks that has nothing in it */
	t = apr_table_make(r->pool, 4);
	util_http_post_body_chunked(r, "");
	ck_assert_int_eq(oidc_http_read_post_params(r, t, FALSE, NULL), TRUE);
	ck_assert_int_eq(apr_table_elts(t)->nelts, 0);

	/* and it is kept for the input filter like any other */
	util_http_post_body_chunked(r, "a=1&access_token=AT");
	ck_assert_int_eq(oidc_http_read_post_params(r, apr_table_make(r->pool, 4), TRUE, "access_token"), TRUE);
	const apr_table_t *kept = util_http_kept_post_params(r);
	ck_assert_ptr_nonnull(kept);
	ck_assert_int_eq(apr_table_elts(kept)->nelts, 1);
	ck_assert_str_eq(apr_table_get(kept, "a"), "1");
}
END_TEST

/*
 * the sizes around the buffer that a body in chunks is read into, which starts at 8192 bytes and is made twice as
 * large when it is full: all of the body arrives, whatever of it a single read returns
 */
START_TEST(test_util_read_post_params_chunked_sizes) {
	request_rec *r = oidc_test_request_get();
	static const apr_size_t sizes[] = {2999, 3000, 3001, 8191, 8192, 8193, 16384, 16385, 100000, 524288, 524289};

	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		apr_table_t *t = apr_table_make(r->pool, 4);
		util_http_post_body_chunked(r, util_http_body_of(r->pool, sizes[i]));
		ck_assert_int_eq(oidc_http_read_post_params(r, t, FALSE, NULL), TRUE);
		ck_assert_int_eq((int)r->read_length, (int)sizes[i]);
		ck_assert_int_eq(apr_table_elts(t)->nelts, 3);
		ck_assert_str_eq(apr_table_get(t, "first"), "1");
		ck_assert_str_eq(apr_table_get(t, "last"), "2");
		ck_assert_int_eq((int)_oidc_strlen(apr_table_get(t, "pad")), (int)(sizes[i] - 19));
	}
}
END_TEST

/* the limit of 1MB holds for a body in chunks as well: one of that size is read, one byte more is refused */
START_TEST(test_util_read_post_params_chunked_limit) {
	request_rec *r = oidc_test_request_get();
	apr_table_t *t = apr_table_make(r->pool, 4);

	util_http_post_body_chunked(r, util_http_body_of(r->pool, 1024 * 1024));
	ck_assert_int_eq(oidc_http_read_post_params(r, t, FALSE, NULL), TRUE);
	ck_assert_str_eq(apr_table_get(t, "last"), "2");

	t = apr_table_make(r->pool, 4);
	util_http_post_body_chunked(r, util_http_body_of(r->pool, 1024 * 1024 + 1));
	ck_assert_int_eq(oidc_http_read_post_params(r, t, FALSE, NULL), FALSE);
	ck_assert_int_eq(apr_table_elts(t)->nelts, 0);
	/* and no more of it was read than it takes to see that */
	ck_assert_int_eq((int)r->read_length, 1024 * 1024 + 1);

	/* a body that is much larger is not read to its end */
	t = apr_table_make(r->pool, 4);
	util_http_post_body_chunked(r, util_http_body_of(r->pool, 3 * 1024 * 1024));
	ck_assert_int_eq(oidc_http_read_post_params(r, t, FALSE, NULL), FALSE);
	ck_assert_int_eq((int)r->read_length, 1024 * 1024 + 1);
}
END_TEST

START_TEST(test_util_set_trace_parent_flags) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();

	oidc_cmd_trace_parent_set(oidc_test_cmd_get(OIDCTraceParent), NULL, "generate");
	oidc_cmd_metrics_hook_data_set(oidc_test_cmd_get(OIDCMetricsData), NULL, "authn");

	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_TRACE_ID, NULL);
	oidc_http_hdr_set_trace_parent(r, cfg, NULL);

	const char *tp = apr_table_get(r->headers_in, OIDC_HTTP_HDR_TRACE_PARENT);
	ck_assert_ptr_nonnull(tp);
	int len = (int)_oidc_strlen(tp);
	ck_assert_msg(len >= 2, "traceparent header too short");
	ck_assert_msg(_oidc_strncmp(&tp[len - 2], "01", 2) == 0,
		      "traceparent flags byte is not 01 when metrics hook is set");

	/* the generated trace-id is exported into the notes and environment for log correlation
	 * and matches the trace-id field of the traceparent header ("00-<32 hex>-...") */
	const char *tid = apr_table_get(r->notes, "OIDC_TRACE_ID");
	ck_assert_ptr_nonnull(tid);
	ck_assert_int_eq((int)_oidc_strlen(tid), 32);
	ck_assert_msg(_oidc_strncmp(&tp[3], tid, 32) == 0, "OIDC_TRACE_ID does not match the traceparent trace-id");
	tid = apr_table_get(r->subprocess_env, "OIDC_TRACE_ID");
	ck_assert_ptr_nonnull(tid);
	ck_assert_msg(_oidc_strncmp(&tp[3], tid, 32) == 0, "OIDC_TRACE_ID (env) does not match the trace-id");
}
END_TEST

/* the traceparent set for a span: "00-<32 hex trace-id>-<16 hex parent-id>-<2 hex flags>" */
static const char *test_util_trace_parent(request_rec *r, const oidc_cfg_t *cfg, const char *span) {
	oidc_http_hdr_set_trace_parent(r, cfg, span);
	const char *tp = apr_table_get(r->headers_in, OIDC_HTTP_HDR_TRACE_PARENT);
	ck_assert_ptr_nonnull(tp);
	ck_assert_int_eq((int)_oidc_strlen(tp), 55);
	return apr_pstrdup(r->pool, tp);
}

/*
 * a span (e.g. the session or access token the request is processed for) keeps the request's trace-id but gets a
 * parent-id of its own, derived from the span value
 */
START_TEST(test_util_set_trace_parent_span) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cmd_trace_parent_set(oidc_test_cmd_get(OIDCTraceParent), NULL, "generate");

	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_TRACE_ID, NULL);
	const char *request = test_util_trace_parent(r, cfg, NULL);
	const char *span1 = test_util_trace_parent(r, cfg, "session-1");
	const char *span2 = test_util_trace_parent(r, cfg, "session-2");

	/* one trace-id throughout the request */
	ck_assert_int_eq(_oidc_strncmp(request, span1, 35), 0);
	ck_assert_int_eq(_oidc_strncmp(request, span2, 35), 0);

	/* a parent-id per span, the same one for the same span value */
	ck_assert_str_ne(request + 36, span1 + 36);
	ck_assert_str_ne(span1 + 36, span2 + 36);
	ck_assert_str_eq(test_util_trace_parent(r, cfg, "session-1"), span1);

	/* a span on a request that has no trace-id yet still gets a traceparent, with a new trace-id */
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_TRACE_ID, NULL);
	const char *orphan = test_util_trace_parent(r, cfg, "session-1");
	ck_assert_int_ne(_oidc_strncmp(orphan, span1, 35), 0);
	ck_assert_str_eq(orphan + 36, span1 + 36);
}
END_TEST

START_TEST(test_util_mask_value) {
	request_rec *r = oidc_test_request_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCDebugMaskSecrets);

	// masking is the default
	ck_assert_int_eq(oidc_http_log_mask_secrets(r), TRUE);

	// NULL values are represented as "(null)"
	ck_assert_str_eq(oidc_http_log_mask_value(r, NULL), "(null)");

	// values up to the prefix length are masked entirely so nothing of a short secret leaks
	ck_assert_str_eq(oidc_http_log_mask_value(r, ""), "***");
	ck_assert_str_eq(oidc_http_log_mask_value(r, "abc"), "***");
	ck_assert_str_eq(oidc_http_log_mask_value(r, "abcd"), "***");

	// longer values keep a 4-char prefix plus the length, for log correlation without disclosure
	ck_assert_str_eq(oidc_http_log_mask_value(r, "abcde"), "abcd...(5 chars)");
	ck_assert_str_eq(oidc_http_log_mask_value(r, "eyJhbGciOiJSUzI1NiJ9"), "eyJh...(20 chars)");

	// OIDCDebugMaskSecrets Off hands back the value itself, which is the point of the directive
	ck_assert_ptr_null(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "Off"));
	ck_assert_int_eq(oidc_http_log_mask_secrets(r), FALSE);
	ck_assert_str_eq(oidc_http_log_mask_value(r, "eyJhbGciOiJSUzI1NiJ9"), "eyJhbGciOiJSUzI1NiJ9");
	ck_assert_str_eq(oidc_http_log_mask_value(r, "abc"), "abc");
	// ... but a NULL is still reported as such rather than dereferenced
	ck_assert_str_eq(oidc_http_log_mask_value(r, NULL), "(null)");

	// and back on again
	ck_assert_ptr_null(oidc_cmd_debug_mask_secrets_set(cmd, NULL, "On"));
	ck_assert_int_eq(oidc_http_log_mask_secrets(r), TRUE);
	ck_assert_str_eq(oidc_http_log_mask_value(r, "eyJhbGciOiJSUzI1NiJ9"), "eyJh...(20 chars)");
}
END_TEST

void oidc_test_util_http(Suite *s) {
	TCase *c = oidc_test_tcase(s, "http", 0);
	tcase_add_test(c, test_util_read_form_encoded_params);
	tcase_add_test(c, test_util_read_form_encoded_params_repeated);
	tcase_add_test(c, test_util_read_form_encoded_params_many);
	tcase_add_test(c, test_util_read_post_params_wrong_content_type);
	tcase_add_test(c, test_util_read_post_params_oversized);
	tcase_add_test(c, test_util_read_post_params);
	tcase_add_test(c, test_util_read_post_params_propagate);
	tcase_add_test(c, test_util_read_post_params_propagate_many);
	tcase_add_test(c, test_util_read_post_params_chunked);
	tcase_add_test(c, test_util_read_post_params_chunked_sizes);
	tcase_add_test(c, test_util_read_post_params_chunked_limit);
	tcase_add_test(c, test_util_set_trace_parent_flags);
	tcase_add_test(c, test_util_set_trace_parent_span);
	tcase_add_test(c, test_util_mask_value);
}
