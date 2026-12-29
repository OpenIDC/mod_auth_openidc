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
 */

#ifndef _MOD_AUTH_OPENIDC_TEST_SESSION_H_
#define _MOD_AUTH_OPENIDC_TEST_SESSION_H_

/*
 * What the files of the session tests have in common. test_session.c has main, the tests of the session itself
 * and what more than one file uses; test_session_<topic>.c has the tests of one topic, with a function that adds
 * them to the suite as one test case.
 */

#include "cache/cache.h"
#include "cfg/cfg_int.h"
#include "cfg/dir.h"
#include "check_util.h"
#include "jose/jose.h"
#include "session/session.h"
#include "util.h"
#include "util/util.h"
#include <jansson.h> /* json_pack for claim fixtures */

#ifdef OIDC_TEST_FAULTS
#include "fault.h"
#endif

/* copy every Set-Cookie written during a save into the request Cookie header so
 * the next load reads it back — bridges err_headers_out -> headers_in and works
 * regardless of how many chunks the (potentially chunked) session cookie spans */
void replay_set_cookies(request_rec *r);
/* the value of the response's Set-Cookie for the named cookie, or NULL */
const char *e2e_set_cookie_value(request_rec *r, const char *name);
/* what a browser makes of a response: a cookie that is set replaces the one it has by that name, one that is set to
 * nothing is dropped, and the others stay; the result is the Cookie header of the next request */
void e2e_browser_cookies(request_rec *r);
/* the session cookies that the browser holds: the one by the name itself, its chunks and their counter */
const char *e2e_browser_session_cookies(request_rec *r);
/* a cache that takes nothing and holds nothing */
extern oidc_cache_t e2e_refusing_cache;

/* the test cases, one for each file */
void oidc_test_session_cookie(Suite *s);
void oidc_test_session_fallback(Suite *s);
void oidc_test_session_removal(Suite *s);
void oidc_test_session_claims(Suite *s);

#endif /* _MOD_AUTH_OPENIDC_TEST_SESSION_H_ */
