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

START_TEST(test_util_appinfo_set) {
	apr_byte_t rc = FALSE;
	oidc_json_t *claims = NULL;
	request_rec *r = oidc_test_request_get();

	rc = oidc_json_decode_object(r,
				     "{"
				     "\"simple\":\"hans\","
				     "\"name\": \"GÜnther\","
				     "\"dagger\": \"D†gÿger\","
				     "\"anarr\" : [ false, \"hans\", \"piet\", true, {} ],"
				     "\"emptyarr\" : [],"
				     "\"leadingempty\" : [ \"\", \"a\", \"\", \"b,c\" ],"
				     "\"names\" : [ \"hans\", \"piet\" ],"
				     "\"abool\": true,"
				     "\"anint\": 5,"
				     "\"lint\": 1111111111,"
				     "\"areal\": 1.5,"
				     "\"anobj\" : { \"hans\": \"piet\", \"abool\": false },"
				     "\"anull\": null"
				     "}",
				     &claims);
	ck_assert_int_eq(rc, TRUE);

	oidc_util_appinfo_set_all(r, NULL, "OIDC_CLAIM_", ",", OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);

	oidc_util_appinfo_set_all(r, claims, "OIDC_CLAIM_", ",", OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_simple", "hans");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_name", "G\u00DCnther");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_dagger", "D\u2020gÿger");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_anarr", "0,hans,piet,1");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_names", "hans,piet");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_emptyarr", "");
	/* empty elements in front of the first non-empty one leave no trace, later ones do; delimiters are escaped */
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_leadingempty", "a,,b\\,c");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_abool", "1");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_anint", "5");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_lint", "1111111111");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_areal", "1.5");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_anobj", "{\"hans\":\"piet\",\"abool\":false}");

	ck_assert_table_unset(r->headers_in, "OIDC_CLAIM_anull");
	ck_assert_table_unset(r->subprocess_env, "OIDC_CLAIM_names");

	oidc_util_appinfo_set_all(r, claims, "MYPREFIX_", "#", OIDC_APPINFO_PASS_HEADERS | OIDC_APPINFO_PASS_ENVVARS,
				  OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_str(r->headers_in, "MYPREFIX_simple", "hans");
	ck_assert_table_str(r->headers_in, "MYPREFIX_name", "G\u00DCnther");
	ck_assert_table_str(r->headers_in, "MYPREFIX_dagger", "D\u2020gÿger");
	ck_assert_table_str(r->headers_in, "MYPREFIX_anarr", "0#hans#piet#1");

	ck_assert_table_unset(r->subprocess_env, "OIDC_CLAIM_names");
	ck_assert_table_str(r->subprocess_env, "MYPREFIX_anarr", "0#hans#piet#1");

	oidc_util_appinfo_set_all(r, claims, "OIDC_CLAIM_", ",", OIDC_APPINFO_PASS_HEADERS,
				  OIDC_APPINFO_ENCODING_BASE64URL);
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_simple", "aGFucw");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_name", "R8OcbnRoZXI");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_dagger", "ROKAoGfDv2dlcg");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_anarr", "MCxoYW5zLHBpZXQsMQ");

	oidc_util_appinfo_set_all(r, claims, "OIDC_CLAIM_", ",", OIDC_APPINFO_PASS_HEADERS,
				  OIDC_APPINFO_ENCODING_LATIN1);
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_simple", "hans");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_name", "G\xDCnther");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_dagger", "D?g\xFFger");

	oidc_json_decref(claims);
}
END_TEST

/*
 * overwrite the part of the stack that the functions that the caller called before have used, which is what
 * the remainder of a request does to it before the application gets to see what was passed to it
 */
static void oidc_test_stack_overwrite(void) {
	volatile char buf[4096];
	for (size_t i = 0; i < sizeof(buf); i++)
		buf[i] = ((i % 16) == 15) ? '\0' : 'X';
}

START_TEST(test_util_appinfo_env_encoding_none) {
	/* called through a volatile pointer so that it is not inlined and gets a stack frame of its own */
	void (*volatile stack_overwrite)(void) = oidc_test_stack_overwrite;
	oidc_json_t *claims = NULL;
	request_rec *r = oidc_test_request_get();

	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{"
						 "\"sub\":\"joe\","
						 "\"iat\":1796735054,"
						 "\"anint\":5,"
						 "\"neg\":-42,"
						 "\"abool\":true,"
						 "\"areal\":1.5"
						 "}",
						 &claims),
			 TRUE);

	oidc_util_appinfo_set_all(r, claims, "OIDC_CLAIM_", ",", OIDC_APPINFO_PASS_HEADERS | OIDC_APPINFO_PASS_ENVVARS,
				  OIDC_APPINFO_ENCODING_NONE);

	/* the values must be the request's own by now: neither the stack nor the claims are there to stay */
	oidc_json_decref(claims);
	stack_overwrite();

	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_sub", "joe");
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_iat", "1796735054");
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_anint", "5");
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_neg", "-42");
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_abool", "1");
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_areal", "1.5");

	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_sub", "joe");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_iat", "1796735054");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_anint", "5");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_neg", "-42");
}
END_TEST

#ifdef USE_LIBJQ
START_TEST(test_util_appinfo_env_encoding_none_userinfo_claims_expr) {
	const char *name = "Joe Tester, whose name is long enough to be allocated in a block of its own";
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	oidc_json_t *claims = NULL;
	oidc_session_t *session = NULL;

	ck_assert_ptr_null(
	    oidc_cmd_dir_pass_claims_as_set(oidc_test_cmd_get(OIDCPassClaimsAs), dir_cfg, "environment", "none"));
	/* the identity filter: the claims that are passed are those of the object that the filter produced */
	ck_assert_ptr_null(
	    oidc_cmd_dir_userinfo_claims_expr_set(oidc_test_cmd_get(OIDCUserInfoClaimsExpr), dir_cfg, "."));

	/* there is no session cookie on the request: this creates an empty session */
	oidc_session_load(r, &session);
	ck_assert_ptr_nonnull(session);
	ck_assert_int_eq(oidc_json_decode_object(
			     r, apr_psprintf(r->pool, "{\"sub\":\"joe\",\"name\":\"%s\",\"anint\":5}", name), &claims),
			 TRUE);
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_json_decref(claims);

	oidc_userinfo_pass_as(r, cfg, session, oidc_cfg_dir_pass_info_in_get(r),
			      oidc_cfg_dir_pass_info_encoding_get(r));

	/* the object that the filter produced is gone by now, the claims of the session are not */
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_sub", "joe");
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_name", name);
	ck_assert_table_str(r->subprocess_env, "OIDC_CLAIM_anint", "5");
	ck_assert_table_unset(r->headers_in, "OIDC_CLAIM_name");

	oidc_session_free(r, session);
}
END_TEST
#endif

START_TEST(test_util_appinfo_array_delimiter_escape) {
	apr_byte_t rc = FALSE;
	oidc_json_t *claims = NULL;
	request_rec *r = oidc_test_request_get();

	rc = oidc_json_decode_object(r,
				     "{"
				     "\"roles\" : [ \"a,b\", \"c\\\\d\", \"e\" ],"
				     "\"dns\" : [ \"CN=Admins,OU=Groups\", \"plain\" ]"
				     "}",
				     &claims);
	ck_assert_int_eq(rc, TRUE);

	/* a delimiter (or the backslash escape char) inside an element value is escaped so it cannot be
	 * mistaken for an element separator: "a,b" -> "a\,b", "c\d" -> "c\\d" */
	oidc_util_appinfo_set_all(r, claims, "OIDC_CLAIM_", ",", OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_roles", "a\\,b,c\\\\d,e");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_dns", "CN=Admins\\,OU=Groups,plain");

	/* a multi-character delimiter is matched and escaped as a unit (no delimiter present => unchanged) */
	oidc_util_appinfo_set_all(r, claims, "OIDC_CLAIM_", "::", OIDC_APPINFO_PASS_HEADERS,
				  OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_dns", "CN=Admins,OU=Groups::plain");

	oidc_json_decref(claims);
}
END_TEST

/*
 * an integer claim is passed as the number that it is, whatever its size: it went through a long, which has 32
 * bits on Windows and on 32-bit platforms, so that a number over 2,147,483,647 (an identifier, a time in
 * milliseconds) reached the application as another number
 */
START_TEST(test_util_appinfo_integer_of_64_bits) {
	oidc_json_t *claims = NULL;
	request_rec *r = oidc_test_request_get();

	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{"
						 "\"over32\": 4294967301,"
						 "\"millis\": 1798675200123,"
						 "\"negative\": -5000000000,"
						 "\"largest\": 9223372036854775807,"
						 "\"smallest\": -9223372036854775808"
						 "}",
						 &claims),
			 TRUE);

	oidc_util_appinfo_set_all(r, claims, "OIDC_CLAIM_", ",", OIDC_APPINFO_PASS_HEADERS, OIDC_APPINFO_ENCODING_NONE);
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_over32", "4294967301");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_millis", "1798675200123");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_negative", "-5000000000");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_largest", "9223372036854775807");
	ck_assert_table_str(r->headers_in, "OIDC_CLAIM_smallest", "-9223372036854775808");

	oidc_json_decref(claims);
}
END_TEST

void oidc_test_util_appinfo(Suite *s) {
	TCase *c = oidc_test_tcase(s, "appinfo", 0);
	tcase_add_test(c, test_util_appinfo_set);
	tcase_add_test(c, test_util_appinfo_env_encoding_none);
#ifdef USE_LIBJQ
	tcase_add_test(c, test_util_appinfo_env_encoding_none_userinfo_claims_expr);
#endif
	tcase_add_test(c, test_util_appinfo_array_delimiter_escape);
	tcase_add_test(c, test_util_appinfo_integer_of_64_bits);
}
