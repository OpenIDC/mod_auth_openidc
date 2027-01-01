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

START_TEST(test_util_random) {
	request_rec *r = oidc_test_request_get();
	unsigned int v;
	char *s = NULL;

	v = oidc_util_rand_int(10);
	ck_assert_msg((v < 10), "value out of range");
	v = oidc_util_rand_int(3);
	ck_assert_msg((v < 3), "value out of range");

	ck_assert_msg(oidc_util_rand_str(r, &s, 8) == TRUE, "oidc_util_rand_str returned FALSE");
	ck_assert_int_eq(_oidc_strlen(s), 11);
	ck_assert_msg(oidc_util_rand_str(r, &s, 12) == TRUE, "oidc_util_rand_str returned FALSE");
	ck_assert_int_eq(_oidc_strlen(s), 16);

	s = oidc_util_rand_hex_str(r, r->pool, 8);
	ck_assert_ptr_nonnull(s);
	ck_assert_int_eq(_oidc_strlen(s), 16);
	s = oidc_util_rand_hex_str(r, r->pool, 16);
	ck_assert_ptr_nonnull(s);
	ck_assert_int_eq(_oidc_strlen(s), 32);
}
END_TEST

/*
 * the bytes come from the random number generator of OpenSSL: no bytes at all is not an error and leaves the
 * buffer alone, a length that RAND_bytes cannot take is refused, and what comes back is not all zeroes and not
 * the same twice
 */
START_TEST(test_util_rand_bytes) {
	unsigned char a[32];
	unsigned char b[32];
	unsigned char zero[32];

	_oidc_memset(zero, 0, sizeof(zero));
	_oidc_memset(a, 0, sizeof(a));
	_oidc_memset(b, 0, sizeof(b));

	ck_assert_int_eq(oidc_util_rand_bytes(a, 0), TRUE);
	ck_assert_int_eq(memcmp(a, zero, sizeof(a)), 0);
	ck_assert_int_eq(oidc_util_rand_bytes(NULL, (apr_size_t)INT_MAX + 1), FALSE);

	ck_assert_int_eq(oidc_util_rand_bytes(a, sizeof(a)), TRUE);
	ck_assert_int_eq(oidc_util_rand_bytes(b, sizeof(b)), TRUE);
	ck_assert_int_ne(memcmp(a, zero, sizeof(a)), 0);
	ck_assert_int_ne(memcmp(b, zero, sizeof(b)), 0);
	ck_assert_int_ne(memcmp(a, b, sizeof(a)), 0);
}
END_TEST

#ifndef _WIN32
/*
 * the children of the server inherit the state that the random number generator has in the parent, and must not
 * return the same bytes because of it: neither two children that are forked from one state, nor a child and the
 * parent that goes on from that state
 */
START_TEST(test_util_rand_bytes_fork) {
	unsigned char parent[32];
	unsigned char children[2][32];

	/* the generator is in use before the first fork, as it is in the server once it has read its configuration */
	ck_assert_int_eq(oidc_util_rand_bytes(parent, sizeof(parent)), TRUE);

	for (int child = 0; child < 2; child++) {
		int fds[2];
		int status = 0;
		ck_assert_int_eq(pipe(fds), 0);
		const pid_t pid = fork();
		ck_assert_msg(pid >= 0, "fork failed");
		if (pid == 0) {
			unsigned char bytes[32];
			close(fds[0]);
			if (oidc_util_rand_bytes(bytes, sizeof(bytes)) != TRUE)
				_exit(2);
			if (write(fds[1], bytes, sizeof(bytes)) != (ssize_t)sizeof(bytes))
				_exit(3);
			_exit(0);
		}
		close(fds[1]);
		ck_assert_int_eq(read(fds[0], children[child], sizeof(children[child])),
				 (ssize_t)sizeof(children[child]));
		close(fds[0]);
		ck_assert_int_eq(waitpid(pid, &status, 0), pid);
		ck_assert_msg(WIFEXITED(status) && (WEXITSTATUS(status) == 0), "child %d failed with status %d", child,
			      status);
	}

	ck_assert_int_eq(oidc_util_rand_bytes(parent, sizeof(parent)), TRUE);
	ck_assert_int_ne(memcmp(children[0], children[1], sizeof(parent)), 0);
	ck_assert_int_ne(memcmp(children[0], parent, sizeof(parent)), 0);
	ck_assert_int_ne(memcmp(children[1], parent, sizeof(parent)), 0);
}
END_TEST
#endif

void oidc_test_util_rand(Suite *s) {
	TCase *c = oidc_test_tcase(s, "random", 0);
	tcase_add_test(c, test_util_random);
	tcase_add_test(c, test_util_rand_bytes);
#ifndef _WIN32
	tcase_add_test(c, test_util_rand_bytes_fork);
#endif
}
