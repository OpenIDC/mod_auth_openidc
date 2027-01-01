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
 *
 **************************************************************************/

#include "test_util.h"

#ifdef HAVE_LIBPCRE2

/*
 * the reason that is reported when the first group of a match cannot be had is that of the call that failed to
 * get it; it was looked up by the result of the match, which is the number of groups that matched and never one
 * of the errors, so that every reason came out as "failed (rv=<number>)"
 */
START_TEST(test_util_pcre_get_substring_error_reasons) {
	apr_pool_t *pool = oidc_test_pool_get();

	const struct {
		const char *pattern;
		const char *reason;
	} cases[] = {
	    /* a pattern without a group */
	    {"[a-z]+", "there are no groups of that number"},
	    /* a group that the match did not use */
	    {"(x)?[a-z]+", "the group did not participate in the match"},
	};
	for (unsigned int i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		char *err = NULL;
		char *sub = NULL;
		struct oidc_pcre *pcre = oidc_util_pcre_compile(pool, cases[i].pattern, &err);
		ck_assert_ptr_nonnull(pcre);
		int rc = oidc_util_pcre_exec(pool, pcre, "abc", 3, &err);
		ck_assert_int_gt(rc, 0);
		ck_assert_int_lt(oidc_util_pcre_get_substring(pool, pcre, "abc", rc, &sub, &err), 1);
		ck_assert_ptr_null(sub);
		ck_assert_ptr_nonnull(err);
		ck_assert_msg(_oidc_strstr(err, cases[i].reason) != NULL, "expected \"%s\" in error, got: %s",
			      cases[i].reason, err);
		oidc_util_pcre_free_match(pcre);
		oidc_util_pcre_free(pcre);

		/* and it is what the caller of a match for the first group is told, e.g. for the expression of
		 * OIDCRemoteUserClaim */
		err = NULL;
		sub = NULL;
		ck_assert_int_eq(oidc_util_regexp_first_match(pool, "abc", cases[i].pattern, &sub, &err), FALSE);
		ck_assert_ptr_nonnull(err);
		ck_assert_msg(_oidc_strstr(err, cases[i].reason) != NULL, "expected \"%s\" in error, got: %s",
			      cases[i].reason, err);
	}

	/* a group that did match is returned, with no reason */
	char *err = NULL;
	char *sub = NULL;
	ck_assert_int_eq(oidc_util_regexp_first_match(pool, "abc", "a(b)c", &sub, &err), TRUE);
	ck_assert_str_eq(sub, "b");
	ck_assert_ptr_null(err);
}
END_TEST

#endif /* HAVE_LIBPCRE2 */

/*
 * a pattern that does not compile must cost the pool nothing: APR pools cannot release individual
 * allocations, so a caller that compiles an invalid pattern repeatedly against a long-lived pool
 * would retain the wrapper and the error message from every attempt.
 */
START_TEST(test_util_pcre_compile_failure_allocates_nothing) {
	apr_pool_t *pool = oidc_test_pool_get();
	apr_pool_t *p = NULL;
	char *before = NULL;
	char *after = NULL;
	char *err = NULL;

	ck_assert_int_eq(apr_pool_create(&p, pool), APR_SUCCESS);

	/* error_str is optional: the cache's build callback has no use for the message */
	ck_assert_ptr_null(oidc_util_pcre_compile(p, "[unterminated", NULL));

	/* APR pools allocate by bumping a pointer, so two adjacent allocations of the same size are
	 * exactly that size apart when nothing was allocated in between */
	before = apr_palloc(p, 64);
	for (int i = 0; i < 32; i++)
		ck_assert_ptr_null(oidc_util_pcre_compile(p, "[unterminated", NULL));
	after = apr_palloc(p, 64);
	ck_assert_msg((after - before) == 64,
		      "32 failing compiles allocated %d bytes from the pool; they must allocate none",
		      (int)(after - before) - 64);

	/* asking for the message does allocate it, which is right for the per-request caller that
	 * logs it out of a request pool */
	ck_assert_ptr_null(oidc_util_pcre_compile(p, "[unterminated", &err));
	ck_assert_ptr_nonnull(err);
	ck_assert_msg(_oidc_strstr(err, "not a valid regular expression") != NULL, "got: %s", err);

	/* a pattern that does compile still yields a usable program; the compiled program itself is
	 * malloc'ed by pcre2 rather than taken from the pool, so it needs the explicit free */
	struct oidc_pcre *compiled = oidc_util_pcre_compile(p, "[a-z]+", NULL);
	ck_assert_ptr_nonnull(compiled);
	oidc_util_pcre_free(compiled);

	apr_pool_destroy(p);
}
END_TEST

void oidc_test_util_pcre(Suite *s) {
	TCase *c = oidc_test_tcase(s, "pcre", 0);
#ifdef HAVE_LIBPCRE2
	tcase_add_test(c, test_util_pcre_get_substring_error_reasons);
#endif
	tcase_add_test(c, test_util_pcre_compile_failure_allocates_nothing);
}
