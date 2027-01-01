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

#ifndef _MOD_AUTH_OPENIDC_TEST_UTIL_SUITE_H_
#define _MOD_AUTH_OPENIDC_TEST_UTIL_SUITE_H_

#include "check_util.h"
#include "handle/handle.h"
#include "http/http.h"
#include "session/session.h"
#include "util.h"
#ifdef OIDC_TEST_FAULTS
#include "fault.h"
#endif
#include "util/appinfo.h"
#include "util/expr.h"
#include "util/html.h"
#include "util/jq.h"
#include "util/jwt.h"
#include "util/key.h"
#include "util/openssl.h"
#include "util/pcre.h"
#include "util/request_state.h"
#include "util/url.h"
#include "util/util.h"
#include <jansson.h> /* this test builds JSON fixtures with the backend API directly (no longer pulled in via jose/jose.h) */
#include <limits.h>	 /* INT_MAX for the length that the random number generator refuses */
#include <openssl/evp.h> /* EVP_get_digestbyname for what the library knows after its setup */
#ifndef _WIN32
/* POSIX headers for the symlink, EMFILE and RLIMIT_FSIZE tests in this suite */
#include <fcntl.h>	  /* open()/close() for the EMFILE fd-exhaustion trick */
#include <signal.h>	  /* SIGXFSZ for the RLIMIT_FSIZE trick */
#include <sys/resource.h> /* getrlimit()/setrlimit(RLIMIT_NOFILE/RLIMIT_FSIZE) for the same tricks */
#include <sys/wait.h>	  /* waitpid() for the children of the random number generator test */
#include <unistd.h>
#endif

#ifdef HAVE_LIBPCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

void oidc_test_util_base64(Suite *s);
void oidc_test_util_appinfo(Suite *s);
void oidc_test_util_expr(Suite *s);
void oidc_test_util_file(Suite *s);
void oidc_test_util_html(Suite *s);
void oidc_test_util_http(Suite *s);
void oidc_test_util_jq(Suite *s);
void oidc_test_util_json(Suite *s);
void oidc_test_util_jwt(Suite *s);
void oidc_test_util_key_derivation(TCase *c);
void oidc_test_util_key(Suite *s);
void oidc_test_util_openssl(Suite *s);
void oidc_test_util_pcre(Suite *s);
void oidc_test_util_rand(Suite *s);
void oidc_test_util_url(Suite *s);

#endif /* _MOD_AUTH_OPENIDC_TEST_UTIL_SUITE_H_ */
