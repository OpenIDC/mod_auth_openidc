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

START_TEST(test_util_html_escape) {
	apr_pool_t *pool = oidc_test_pool_get();

	ck_assert_str_eq(oidc_util_html_escape(pool, NULL), "");
	ck_assert_str_eq(oidc_util_html_escape(pool, ""), "");
	ck_assert_str_eq(oidc_util_html_escape(pool, "<script>alert('This is an XSS attack');</script>"),
			 "&lt;script&gt;alert(&apos;This is an XSS attack&apos;);&lt;/script&gt;");

	// TODO: which spec/function is actually followed here?
	ck_assert_ptr_eq(oidc_util_html_javascript_escape(pool, NULL), NULL);
	ck_assert_str_eq(oidc_util_html_javascript_escape(pool, "@*_+-./"), "@*_+-.\\/");

	/* every entry of the JavaScript escape table in one go: quote, double quote, backslash,
	 * forward slash, CR, LF, and the angle brackets that would otherwise close a <script> */
	ck_assert_str_eq(oidc_util_html_javascript_escape(pool, "'"
								"\""
								"\\"
								"/"
								"\r"
								"\n"
								"<"
								">"),
			 "\\'"
			 "\\\""
			 "\\\\"
			 "\\/"
			 "\\r"
			 "\\n"
			 "\\x3c"
			 "\\x3e");

	/* characters with no escape sequence pass through unchanged, interleaved with escaped ones */
	ck_assert_str_eq(oidc_util_html_javascript_escape(pool, "a<b>c"), "a\\x3cb\\x3ec");
}
END_TEST

START_TEST(test_util_html_content) {
	int rv = -1;
	request_rec *r = oidc_test_request_get();

	r->user = NULL;
	rv = oidc_util_html_content_prep(r, "test_util_html_content", "test title", "test head", "onload", "test body");
	ck_assert_msg(rv == OK, "oidc_util_html_content_prep did not return OK: %d", rv);
	ck_assert_str_eq(r->user, "");
	ck_assert_str_eq(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTML_TITLE), "test title");

	r->user = NULL;
	rv = oidc_util_html_content_send(r);
	ck_assert_msg(rv == OK, "oidc_util_html_content_send did not return OK: %d", rv);
	ck_assert_str_eq(r->user, "");

	r->user = NULL;
	rv = oidc_util_html_send(r, "test title", "test head", "onload", "test body", OK);
	ck_assert_msg(rv == OK, "oidc_util_html_send did not return OK: %d", rv);
	ck_assert_str_eq(r->user, "");

	r->user = NULL;
	rv = oidc_util_html_send(r, "test title", "test head", "onload", "test body", 201);
	ck_assert_msg(rv == 201, "oidc_util_html_send did not return 201: %d", rv);
	ck_assert_ptr_null(r->user);

	rv = oidc_util_html_send_error(r, "my error", "my error description", 404);
	ck_assert_msg(rv == 404, "oidc_util_html_send_error did not return 404: %d", rv);
	ck_assert_table_str(r->subprocess_env, "OIDC_ERROR", "my error");
	ck_assert_table_str(r->subprocess_env, "OIDC_ERROR_DESC", "my error description");
}
END_TEST

START_TEST(test_util_html_template) {
	int rv = -1;
	char *template_contents = NULL;
	request_rec *r = oidc_test_request_get();
	const char *dir = oidc_test_srcdir();
	char *fname = apr_psprintf(r->pool, "%s/%s", dir, "post_preserve.template");

	rv = oidc_util_html_send_in_template(r, fname, &template_contents, "arg1", OIDC_POST_PRESERVE_ESCAPE_NONE,
					     "arg2", OIDC_POST_PRESERVE_ESCAPE_NONE);
	ck_assert_msg(rv == OK, "oidc_util_html_send_in_template did not return OK: %d", rv);
	ck_assert_int_eq(_oidc_strlen(template_contents), 489);
	ck_assert_int_eq(_oidc_strncmp(template_contents, "<!DOCTYPE HTML PUBLIC", 10), 0);
	ck_assert_str_eq(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA_LEN), "493");
	ck_assert_ptr_nonnull(
	    _oidc_strstr(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA), "window.location='arg2"));
	ck_assert_str_eq(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_CONTENT_TYPE), "text/html");
}
END_TEST

START_TEST(test_util_html_template_escape_and_format) {
	int rv = -1;
	char *contents = NULL;
	char *path = NULL;
	const char *dir = NULL;
	request_rec *r = oidc_test_request_get();

	apr_temp_dir_get(&dir, r->pool);

	/* a template that cannot be read is an error, as one that is refused is: the caller is not told that a
	 * page was made when there is none; the cached content stays NULL, so that a later request tries again */
	rv = oidc_util_html_send_in_template(r, apr_psprintf(r->pool, "%s/oidc-no-such-template.html", dir), &contents,
					     "arg1", OIDC_POST_PRESERVE_ESCAPE_NONE, NULL,
					     OIDC_POST_PRESERVE_ESCAPE_NONE);
	ck_assert_int_eq(rv, HTTP_INTERNAL_SERVER_ERROR);
	ck_assert_ptr_null(contents);
	ck_assert_ptr_null(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA));

	/* "%%" is a literal percent rather than a placeholder, so a single "%s" still matches the
	 * one placeholder expected for a NULL arg2; the HTML escape mode escapes the argument */
	path = apr_psprintf(r->pool, "%s/oidc-test-template-ok.html", dir);
	ck_assert_int_eq(oidc_util_file_write(r, path, "100%% <b>%s</b>"), TRUE);
	contents = NULL;
	rv = oidc_util_html_send_in_template(r, path, &contents, "<script>", OIDC_POST_PRESERVE_ESCAPE_HTML, NULL,
					     OIDC_POST_PRESERVE_ESCAPE_NONE);
	ck_assert_int_eq(rv, OK);
	ck_assert_str_eq(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP_DATA),
			 "100% <b>&lt;script&gt;</b>");

	/* a specifier that is neither "%s" nor "%%" is refused outright: passing e.g. "%n" on to
	 * apr_psprintf is what the format check exists to prevent */
	path = apr_psprintf(r->pool, "%s/oidc-test-template-bad-specifier.html", dir);
	ck_assert_int_eq(oidc_util_file_write(r, path, "%s and %x"), TRUE);
	contents = NULL;
	rv = oidc_util_html_send_in_template(r, path, &contents, "arg1", OIDC_POST_PRESERVE_ESCAPE_NONE, NULL,
					     OIDC_POST_PRESERVE_ESCAPE_NONE);
	ck_assert_int_eq(rv, HTTP_INTERNAL_SERVER_ERROR);

	/* the right specifiers but the wrong number of them is refused just the same */
	path = apr_psprintf(r->pool, "%s/oidc-test-template-bad-count.html", dir);
	ck_assert_int_eq(oidc_util_file_write(r, path, "%s and %s"), TRUE);
	contents = NULL;
	rv = oidc_util_html_send_in_template(r, path, &contents, "arg1", OIDC_POST_PRESERVE_ESCAPE_NONE, NULL,
					     OIDC_POST_PRESERVE_ESCAPE_NONE);
	ck_assert_int_eq(rv, HTTP_INTERNAL_SERVER_ERROR);
}
END_TEST

void oidc_test_util_html(Suite *s) {
	TCase *c = oidc_test_tcase(s, "html", 0);
	tcase_add_test(c, test_util_html_escape);
	tcase_add_test(c, test_util_html_content);
	tcase_add_test(c, test_util_html_template);
	tcase_add_test(c, test_util_html_template_escape_and_format);
}
