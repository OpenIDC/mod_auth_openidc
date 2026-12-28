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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

/* handle/redirect_url.c: the URLs that the module may redirect to */

#include "test_handle.h"

START_TEST(test_handle_legacy_open_redirect) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	char *err_str = NULL, *err_desc = NULL;

	/* a same-host URL is allowed; a different-host URL is not */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://www.example.com/somewhere",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 TRUE);
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://evil.example.com/somewhere",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	/* a hostname that differs from the current one only by whitespace is a different host */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://www.exam ple.com/somewhere",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);

	/* a same-host URL with a scheme other than http(s) is not, in any case */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "HTTPS://www.example.com/somewhere",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 TRUE);
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "javascript://www.example.com/%0aalert(1)",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "JaVaScRiPt://www.example.com/%0aalert(1)",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "data://www.example.com/x", OIDC_REDIRECT_URL_SAME_HOST,
						    &err_str, &err_desc),
			 FALSE);

	/* now walk the open-redirect payload list — every entry must be REJECTED */
	const char *dir = oidc_test_srcdir();
	const char *filename = apr_psprintf(r->pool, "%s/%s", dir, "open-redirect-payload-list.txt");
	apr_file_t *f = NULL;
	apr_status_t rv = apr_file_open(&f, filename, APR_READ, APR_OS_DEFAULT, r->pool);
	ck_assert_msg(rv == APR_SUCCESS, "could not open open-redirect-payload-list.txt at %s", filename);

	char line_buf[8096];
	while (apr_file_gets(line_buf, sizeof(line_buf), f) == APR_SUCCESS) {
		size_t line_s = _oidc_strlen(line_buf);
		if (line_s > 0 && line_buf[line_s - 1] == '\n')
			line_buf[line_s - 1] = '\0';
		err_str = NULL;
		err_desc = NULL;
		ck_assert_msg(oidc_redirect_url_validate(r, c, line_buf, OIDC_REDIRECT_URL_SAME_HOST, &err_str,
							 &err_desc) == FALSE,
			      "open-redirect payload was accepted: %s", line_buf);
	}
	apr_file_close(f);
}
END_TEST

START_TEST(test_handle_mod_validate_redirect_url_backslash_relative) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	char *err_str = NULL, *err_desc = NULL;

	/* a hostname-less URL whose only path is the empty string can't be
	 * relative-validated: the "starts with /" check fails and we get
	 * "Malformed URL" */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "evil", OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_ptr_nonnull(err_str);
	ck_assert_str_eq(err_str, "Malformed URL");
}
END_TEST

START_TEST(test_handle_mod_validate_redirect_url_allowed) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCRedirectURLsAllowed);
	ck_assert_ptr_null(oidc_cmd_redirect_urls_allowed_set(cmd, NULL, "^https://[a-z]+\\.example\\.com/"));

	char *err_str = NULL, *err_desc = NULL;
	/* matching the configured regex bypasses the same-host check */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://other.example.com/return",
						    OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 TRUE);

	/* a URL that does not match the regex is rejected with "URL not allowed" */
	err_str = NULL;
	err_desc = NULL;
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, "https://evil.test/return", OIDC_REDIRECT_URL_SAME_HOST,
						    &err_str, &err_desc),
			 FALSE);
	ck_assert_ptr_nonnull(err_str);
	ck_assert_str_eq(err_str, "URL not allowed");
}
END_TEST

START_TEST(test_handle_mod_validate_redirect_url_edge_cases) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	char *err_str = NULL, *err_desc = NULL;

	/* a NULL URL is rejected up front */
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, NULL, OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_ptr_nonnull(err_str);
	ck_assert_str_eq(err_str, "Invalid URL");

	/* a URL exceeding the maximum length is rejected before parsing */
	char *too_long = apr_pcalloc(r->pool, 20001);
	for (int i = 0; i < 20000; i++)
		too_long[i] = 'a';
	too_long[0] = '/';
	err_str = NULL;
	err_desc = NULL;
	ck_assert_int_eq(oidc_redirect_url_validate(r, c, too_long, OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
			 FALSE);
	ck_assert_ptr_nonnull(err_str);
	ck_assert_str_eq(err_str, "URL too long");

	/* a relative URL carrying a CR/LF header-splitting character is rejected */
	err_str = NULL;
	err_desc = NULL;
	ck_assert_int_eq(
	    oidc_redirect_url_validate(r, c, "/path\ninjected", OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
	    FALSE);
	ck_assert_ptr_nonnull(err_str);
}
END_TEST

/* a redirect URL starting with slash-backslash is refused: the backslash is normalized to a forward
 * slash first, and the resulting "//evil.example.org/" parses as a URL with that hostname, so it is
 * the same-host check that refuses it */
START_TEST(test_handle_mod_validate_redirect_url_slash_backslash) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	char *err_str = NULL;
	char *err_desc = NULL;
	ck_assert_int_eq(
	    oidc_redirect_url_validate(r, c, "/\\evil.example.org/", OIDC_REDIRECT_URL_SAME_HOST, &err_str, &err_desc),
	    FALSE);
	ck_assert_str_eq(err_str, "Invalid Request");
	ck_assert_ptr_nonnull(_oidc_strstr(err_desc, "evil.example.org"));
	ck_assert_ptr_nonnull(_oidc_strstr(err_desc, "does not match the hostname of the current request"));
}
END_TEST

/* leading whitespace does not hide a network-path reference: "<space>//host" parses as a path without a
 * hostname, but a browser strips the whitespace from the Location header and goes to that host; it is
 * refused, also when it matches OIDCRedirectURLsAllowed */
START_TEST(test_handle_mod_validate_redirect_url_leading_whitespace) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	static const char *const urls[] = {" //evil.example.org/", "\t//evil.example.org/", " /\\evil.example.org/",
					   " https://evil.example.org/", NULL};

	/* the first pass is without OIDCRedirectURLsAllowed, the second one with an expression that matches */
	for (int pass = 0; pass < 2; pass++) {
		if (pass == 1) {
			cmd_parms *cmd = oidc_test_cmd_get(OIDCRedirectURLsAllowed);
			ck_assert_ptr_null(oidc_cmd_redirect_urls_allowed_set(cmd, NULL, "evil\\.example\\.org"));
		}
		for (int i = 0; urls[i] != NULL; i++) {
			char *err_str = NULL;
			char *err_desc = NULL;
			ck_assert_msg(oidc_redirect_url_validate(r, c, urls[i], OIDC_REDIRECT_URL_SAME_HOST, &err_str,
								 &err_desc) == FALSE,
				      "pass %d: \"%s\" was accepted", pass, urls[i]);
			/* which check refuses it depends on how this version of APR parses it */
			ck_assert_ptr_nonnull(err_str);
		}
	}
}
END_TEST

void oidc_test_handle_redirect_url(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "redirect_url", 0);
	tcase_add_test(tc, test_handle_legacy_open_redirect);
	tcase_add_test(tc, test_handle_mod_validate_redirect_url_backslash_relative);
	tcase_add_test(tc, test_handle_mod_validate_redirect_url_allowed);
	tcase_add_test(tc, test_handle_mod_validate_redirect_url_edge_cases);
	tcase_add_test(tc, test_handle_mod_validate_redirect_url_slash_backslash);
	tcase_add_test(tc, test_handle_mod_validate_redirect_url_leading_whitespace);
}
