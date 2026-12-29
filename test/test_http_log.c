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

#include "test_http.h"

START_TEST(test_log_redact_body) {
	request_rec *r = oidc_test_request_get();

	// NULL body passes through as NULL
	ck_assert_ptr_null(oidc_http_log_redact_body(r, NULL));

	// a body without sensitive parameters is left untouched
	const char *plain = "grant_type=client_credentials&scope=openid";
	ck_assert_str_eq(oidc_http_log_redact_body(r, plain), plain);

	// each well-known sensitive parameter value is masked; the "code=" needle must not
	// match inside "authorization_code" or "code_verifier"
	ck_assert_str_eq(oidc_http_log_redact_body(r,
						   "grant_type=authorization_code&code=abc123&client_secret=verysecret&"
						   "code_verifier=xyz789&redirect_uri=https%3A%2F%2Fexample.org"),
			 "grant_type=authorization_code&code=***&client_secret=***&"
			 "code_verifier=***&redirect_uri=https%3A%2F%2Fexample.org");

	// a sensitive value at the end of the body (no trailing separator) is masked too
	ck_assert_str_eq(oidc_http_log_redact_body(r, "refresh_token=rt-1&access_token=at-1"),
			 "refresh_token=***&access_token=***");

	// client_assertion values (private_key_jwt) are masked
	ck_assert_str_eq(oidc_http_log_redact_body(r, "client_assertion=eyJhbGciOi.abc.def&scope=openid"),
			 "client_assertion=***&scope=openid");

	// a parameter that occurs more than once is masked at every occurrence, not just the first
	ck_assert_str_eq(oidc_http_log_redact_body(r, "code=first&scope=openid&code=second&code=third"),
			 "code=***&scope=openid&code=***&code=***");

	// the needle only matches at a parameter boundary: a parameter whose name merely ends in a
	// sensitive one keeps its value
	ck_assert_str_eq(oidc_http_log_redact_body(r, "xcode=keepme&code=hideme"), "xcode=keepme&code=***");
	/* an empty value is still masked, a leading/trailing "&" and a value-less name are kept as they are */
	ck_assert_str_eq(oidc_http_log_redact_body(r, "code=&scope=openid"), "code=***&scope=openid");
	ck_assert_str_eq(oidc_http_log_redact_body(r, "&code=x&"), "&code=***&");
	ck_assert_str_eq(oidc_http_log_redact_body(r, "code&scope=openid&code=y"), "code&scope=openid&code=***");
	ck_assert_str_eq(oidc_http_log_redact_body(r, "code=a=b&x=code=c"), "code=***&x=code=c");

	// ... including as the very first parameter of the body
	ck_assert_str_eq(oidc_http_log_redact_body(r, "my_access_token=keepme&scope=openid"),
			 "my_access_token=keepme&scope=openid");
}
END_TEST

START_TEST(test_log_redact_json) {
	request_rec *r = oidc_test_request_get();

	// NULL body passes through as NULL
	ck_assert_ptr_null(oidc_http_log_redact_json(r, NULL));

	// a response without credentials is left untouched
	const char *plain = "{\"active\":true,\"sub\":\"joe\",\"scope\":\"openid\"}";
	ck_assert_str_eq(oidc_http_log_redact_json(r, plain), plain);

	// a token endpoint response: every credential masked, everything else kept verbatim
	ck_assert_str_eq(
	    oidc_http_log_redact_json(r, "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
					 "\"refresh_token\":\"RT-1\",\"id_token\":\"eyJ.a.b\"}"),
	    "{\"access_token\":\"***\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
	    "\"refresh_token\":\"***\",\"id_token\":\"***\"}");

	// a dynamic client registration response
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"client_id\":\"c1\",\"client_secret\":\"s3cr3t\","
						      "\"registration_access_token\":\"RAT-1\"}"),
			 "{\"client_id\":\"c1\",\"client_secret\":\"***\","
			 "\"registration_access_token\":\"***\"}");

	// whitespace between the member name, the colon and the value is tolerated
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{ \"access_token\" : \"AT-1\" }"),
			 "{ \"access_token\" : \"***\" }");

	// a non-string value is left alone rather than guessed at
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"access_token\":null}"), "{\"access_token\":null}");

	// a member whose name merely ends in a sensitive one keeps its value
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"my_access_token\":\"keepme\"}"),
			 "{\"my_access_token\":\"keepme\"}");

	// a body that is not JSON at all must pass through unchanged
	const char *html = "<html><body>Internal Server Error</body></html>";
	ck_assert_str_eq(oidc_http_log_redact_json(r, html), html);

	// a truncated body whose value never closes is masked to the end, so that the partial
	// token it starts with does not reach the log
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"access_token\":\"AT-trunc"), "{\"access_token\":\"***");
	/* repeated members and an empty value */
	ck_assert_str_eq(
	    oidc_http_log_redact_json(r, "{\"access_token\":\"\",\"access_token\":\"x\",\"id_token\":\"y\"}"),
	    "{\"access_token\":\"***\",\"access_token\":\"***\",\"id_token\":\"***\"}");

	// more than one occurrence is masked, not just the first
	ck_assert_str_eq(oidc_http_log_redact_json(r, "{\"a\":{\"access_token\":\"1\"},"
						      "\"b\":{\"access_token\":\"2\"}}"),
			 "{\"a\":{\"access_token\":\"***\"},\"b\":{\"access_token\":\"***\"}}");
}
END_TEST

void oidc_test_http_log(Suite *s) {
	TCase *c = oidc_test_tcase(s, "log", 0);
	tcase_add_test(c, test_log_redact_body);
	tcase_add_test(c, test_log_redact_json);
}
