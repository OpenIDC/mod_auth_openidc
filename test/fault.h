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

#ifndef _MOD_AUTH_OPENIDC_TEST_FAULT_H_
#define _MOD_AUTH_OPENIDC_TEST_FAULT_H_

/*
 * Fault injection for the unit tests: a test arms a library function by its name, and then the calls of it fail
 * the way that function fails when the system lets it down (a full disk, no shared memory, no semaphores, an I/O
 * error, a client that went away, no entropy). fault.c wraps the library functions; stub.c asks the same
 * question for the Apache functions that it stubs.
 *
 * Only where configure found dlsym(RTLD_NEXT), which defines OIDC_TEST_FAULTS; the tests that inject faults are
 * compiled out elsewhere. The module is linked into the test programs statically, so its calls of a wrapped
 * function bind to the wrapper. A library's calls of its own functions do not, and the calls that a library makes of
 * another one (cjose of RAND_bytes) are passed on: arming a function makes only the calls of the module and the
 * tests fail.
 *
 * Whose call it is, a wrapper reads from its return address. That goes wrong for a call in tail position, which
 * an optimizing compiler makes a jump: the wrapper then returns to the caller's caller. The test programs are
 * compiled without that optimization. The module is not, since it is tested as it is built, so one case is left:
 * a function of the module that a library calls back (a pool cleanup, a callback of libcurl) and that ends in
 * the call of a wrapped function is taken for that library, and its call is passed on. Hence the rule that every
 * oidc_test_fault_arm() is followed by an assertion on oidc_test_fault_fired(): a fault that was not delivered
 * then fails the test, rather than passing it for a failure that the module never saw.
 *
 * The same jump can deliver a fault that was not meant: a library function that ends in the call of a wrapped one
 * (libapr's apr_global_mutex_unlock ends in apr_thread_mutex_unlock) arrives with the return address of its own
 * caller, which is the module's. It does so only where the library calls its own functions through the PLT; where
 * it binds them directly, as Debian's and Ubuntu's libapr do, such a call never reaches a wrapper. So arm the
 * function that the module calls, not one that a library may reach it through: a count from
 * oidc_test_fault_fired() that is higher than the calls the test made is the sign of it.
 */

#ifdef OIDC_TEST_FAULTS

/* fail the calls of "name" that follow the first "skip" of them, "times" of them, or all of them for -1 */
void oidc_test_fault_arm(const char *name, unsigned int skip, int times);

/* how many calls of "name" failed since it was armed: so that a test can tell that what it armed was reached */
unsigned int oidc_test_fault_fired(const char *name);

/* disarm everything; the common test setup does this before every test */
void oidc_test_fault_clear(void);

/* for the wrappers and the stubs: whether this call of "name" fails */
int oidc_test_fault_hit(const char *name);

#endif

#endif
