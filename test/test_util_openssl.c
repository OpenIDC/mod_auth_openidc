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

/* util/openssl.c: the version of the library that the module was built with */
START_TEST(test_util_openssl_version) {
	const char *v = oidc_util_openssl_version(oidc_test_pool_get());
	ck_assert_ptr_nonnull(v);
	ck_assert_int_gt(_oidc_strlen(v), 0);
}
END_TEST

/* the server loads and unloads the module with every pass over its configuration, so what the module does for the
 * library at each of those moments can be done and undone any number of times, and leaves a library that knows its
 * algorithms by name */
START_TEST(test_util_openssl_lifecycle) {
	apr_pool_t *pool = oidc_test_pool_get();
	for (int pass = 0; pass < 3; pass++) {
		oidc_util_openssl_init();
		oidc_util_openssl_threads_init(pool);
		ck_assert_int_eq(oidc_util_openssl_child_init(), TRUE);
		ck_assert_ptr_nonnull(EVP_get_digestbyname("sha256"));
		oidc_util_openssl_threads_cleanup();
		oidc_util_openssl_cleanup();
	}
	/* as the fixture left it */
	oidc_util_openssl_init();
	ck_assert_ptr_nonnull(EVP_get_digestbyname("sha256"));
}
END_TEST

void oidc_test_util_openssl(Suite *s) {
	TCase *c = oidc_test_tcase(s, "openssl", 0);
	tcase_add_test(c, test_util_openssl_version);
	tcase_add_test(c, test_util_openssl_lifecycle);
}
