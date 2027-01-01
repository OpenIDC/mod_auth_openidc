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

START_TEST(test_util_json) {
	request_rec *r = oidc_test_request_get();
	apr_byte_t rv = FALSE;
	oidc_json_t *json = NULL;
	oidc_json_t *src = NULL;
	oidc_json_t *dst = NULL;
	json_error_t json_error;
	apr_pool_t *pool = oidc_test_pool_get();
	apr_array_header_t *arr = NULL;
	int v = 0;

	ck_assert_msg(oidc_json_decode_and_check_error(r, NULL, &json) == FALSE, "result for NULL is not FALSE: %d",
		      rv);
	oidc_json_decref(json);
	ck_assert_msg(oidc_json_decode_and_check_error(r, "{}", &json) == TRUE, "result for {} is not FALSE: %d", rv);
	oidc_json_decref(json);
	ck_assert_msg(oidc_json_decode_and_check_error(r, "[ 1, 2 ]", &json) == FALSE,
		      "result for array object is not TRUE: %d", rv);
	oidc_json_decref(json);
	ck_assert_msg(oidc_json_decode_and_check_error(r, "{\"error\":\"yes\"}", &json) == FALSE,
		      "result for error object is not FALSE: %d", rv);
	oidc_json_decref(json);

	json = json_loads("[ \"hi\", 2 ]", 0, &json_error);
	ck_assert_ptr_nonnull(json);
	ck_assert_msg(oidc_json_array_has_value(r, json, "ho") == FALSE, "result for \"ho\" is not FALSE");
	ck_assert_msg(oidc_json_array_has_value(r, json, "hi") == TRUE, "result for \"hi\" is not TRUE");
	oidc_json_decref(json);
	/* nothing to look in, and an object in place of an array */
	ck_assert_int_eq(oidc_json_array_has_value(r, NULL, "hi"), FALSE);
	json = json_loads("{ \"hi\": \"hi\" }", 0, &json_error);
	ck_assert_int_eq(oidc_json_array_has_value(r, json, "hi"), FALSE);
	oidc_json_decref(json);

	/* no string to parse */
	char *s_err = NULL;
	ck_assert_int_eq(oidc_json_parse(pool, NULL, 0, &json, &s_err), FALSE);
	ck_assert_ptr_null(json);
	ck_assert_str_eq(s_err, "input string is NULL");
	ck_assert_int_eq(oidc_json_parse(pool, NULL, 0, &json, NULL), FALSE);

	/* an integer that does not fit in an int is held to its range */
	json = json_loads("{ \"big\": 4294967296, \"small\": -4294967296 }", 0, &json_error);
	ck_assert_ptr_nonnull(json);
	ck_assert_int_eq(oidc_json_object_get_int(json, "big", &v, 0), TRUE);
	ck_assert_int_eq(v, INT_MAX);
	ck_assert_int_eq(oidc_json_object_get_int(json, "small", &v, 0), TRUE);
	ck_assert_int_eq(v, INT_MIN);
	oidc_json_decref(json);

	json = json_loads("{ \"myarr\": [ \"hi\", \"ho\" ] }", 0, &json_error);
	ck_assert_ptr_nonnull(json);
	ck_assert_msg(oidc_json_object_get_string_array(pool, json, "my", &arr, NULL) == TRUE, "result is not TRUE");
	ck_assert_ptr_null(arr);
	ck_assert_msg(oidc_json_object_get_string_array(pool, json, "myarr", &arr, NULL) == TRUE, "result is not TRUE");
	ck_assert_ptr_nonnull(arr);
	ck_assert_msg(arr->nelts == 2, "array size is not 2");
	oidc_json_decref(json);

	json = json_loads("{ \"myint\": 1, \"mybool\": true }", 0, &json_error);
	ck_assert_ptr_nonnull(json);
	ck_assert_msg(oidc_json_object_get_int(json, "my", &v, 0) == FALSE, "result is not FALSE");
	ck_assert_int_eq(v, 0);
	ck_assert_msg(oidc_json_object_get_int(json, "myint", &v, 0) == TRUE, "result is not TRUE");
	ck_assert_int_eq(v, 1);
	ck_assert_msg(oidc_json_object_get_bool(json, "my", &v, 0) == FALSE, "result is not FALSE");
	ck_assert_int_eq(v, 0);
	ck_assert_msg(oidc_json_object_get_bool(json, "mybool", &v, 0) == TRUE, "result is not TRUE");
	ck_assert_int_eq(v, 1);
	oidc_json_decref(json);

	src = json_loads("{ \"myint1\": 1, \"mybool1\": false }", 0, &json_error);
	ck_assert_ptr_nonnull(src);
	dst = json_loads("{ \"myint2\": 2, \"mybool2\": true }", 0, &json_error);
	ck_assert_ptr_nonnull(dst);
	ck_assert_msg(oidc_json_merge(r, src, dst) == TRUE, "result is not TRUE");
	ck_assert_ptr_nonnull(src);
	ck_assert_ptr_nonnull(dst);
	ck_assert_msg(oidc_json_object_get_bool(dst, "mybool2", &v, 0) == TRUE, "result is not TRUE");
	ck_assert_int_eq(v, 1);
	ck_assert_msg(oidc_json_object_get_bool(dst, "mybool1", &v, 1) == TRUE, "result is not TRUE");
	ck_assert_int_eq(v, 0);
	oidc_json_decref(src);
	oidc_json_decref(dst);
}
END_TEST

/*
 * Tests migrated from the legacy test/test.c suite — covers the
 * non-NULL/non-oversized branches of oidc_json_decode_object that
 * test_util_json above doesn't reach.
 */
START_TEST(test_util_legacy_json_decode_object) {
	request_rec *r = oidc_test_request_get();
	oidc_json_t *json = NULL;

	/* embedded NUL via a \u0000 escape must be rejected */
	ck_assert_int_eq(oidc_json_decode_object(r, "{ \"n\": \"\\u0000<?php echo 'Hello' ?>\"}", &json), FALSE);

	/* an oversized JSON blob (>4 KiB of garbage) must be rejected by the size guard */
	apr_pool_t *pool = oidc_test_pool_get();
	apr_size_t big_len = 8192;
	char *big = apr_palloc(pool, big_len + 1);
	memset(big, 'a', big_len);
	big[big_len] = '\0';
	ck_assert_int_eq(oidc_json_decode_object(r, big, &json), FALSE);
}
END_TEST

START_TEST(test_util_json_string_and_encode) {
	apr_pool_t *pool = oidc_test_pool_get();
	request_rec *r = oidc_test_request_get();
	oidc_json_t *json = NULL;
	char *value = NULL;
	char *encoded = NULL;

	/* encode NULL must return NULL */
	ck_assert_ptr_null(oidc_json_encode(pool, NULL, 0));

	/* with no JSON, default is returned */
	oidc_json_object_get_string(pool, NULL, "any", &value, "fallback");
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "fallback");

	/* NULL default must produce NULL output */
	value = (char *)0xdeadbeef;
	oidc_json_object_get_string(pool, NULL, "any", &value, NULL);
	ck_assert_ptr_null(value);

	ck_assert_msg(oidc_json_decode_object(r, "{\"name\":\"hans\",\"age\":42}", &json) == TRUE,
		      "decode of valid object failed");
	ck_assert_ptr_nonnull(json);

	/* existing string key */
	value = NULL;
	oidc_json_object_get_string(pool, json, "name", &value, "default");
	ck_assert_str_eq(value, "hans");

	/* missing key falls back to default */
	value = NULL;
	oidc_json_object_get_string(pool, json, "missing", &value, "default");
	ck_assert_str_eq(value, "default");

	/* non-string key (integer) falls back to default */
	value = NULL;
	oidc_json_object_get_string(pool, json, "age", &value, "default");
	ck_assert_str_eq(value, "default");

	/* round-trip encode */
	encoded = oidc_json_encode(pool, json, OIDC_JSON_PRESERVE_ORDER | OIDC_JSON_COMPACT);
	ck_assert_ptr_nonnull(encoded);
	ck_assert_str_eq(encoded, "{\"name\":\"hans\",\"age\":42}");
	oidc_json_decref(json);

	/* NULL input string returns FALSE and does not crash */
	json = NULL;
	ck_assert_msg(oidc_json_decode_object_err(r, NULL, &json, FALSE) == FALSE, "decode NULL must fail");
	ck_assert_ptr_null(json);

	/* malformed JSON must fail, but with log_err==FALSE no error is logged */
	json = NULL;
	ck_assert_msg(oidc_json_decode_object_err(r, "{not json", &json, FALSE) == FALSE,
		      "decode of invalid JSON must fail");
	ck_assert_ptr_null(json);

	/* suppressing the log must not change object validation semantics: a top-level array is
	 * still not an object and must be rejected even with log_err == FALSE */
	json = NULL;
	ck_assert_msg(oidc_json_decode_object_err(r, "[1,2,3]", &json, FALSE) == FALSE,
		      "decode of a non-object JSON value must fail even when logging is disabled");
	ck_assert_ptr_null(json);
}
END_TEST

void oidc_test_util_json(Suite *s) {
	TCase *c = oidc_test_tcase(s, "json", 0);
	tcase_add_test(c, test_util_json);
	tcase_add_test(c, test_util_legacy_json_decode_object);

	c = oidc_test_tcase(s, "json-string", 0);
	tcase_add_test(c, test_util_json_string_and_encode);
}
