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

#ifndef _MOD_AUTH_OPENIDC_TEST_CACHE_H_
#define _MOD_AUTH_OPENIDC_TEST_CACHE_H_

#include "cache/cache.h"
#include "cache/shm.h"
#include "cfg/cache.h"
#include "cfg/cfg_int.h"
#include "check_util.h"
#include "jose/jose.h"
#include "util.h"
#include "util/jwt.h"
#include <apr_thread_proc.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
/* POSIX headers for the symlink, FIFO, permission and RLIMIT_FSIZE cache tests */
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#if APR_HAS_FORK
#include <sys/wait.h>
#endif

#ifdef USE_LIBHIREDIS
#include "cache/redis.h"
#endif

#ifdef OIDC_TEST_FAULTS
#include "fault.h"
/* the version of OpenSSL, which the wrappers of fault.c are there for */
#include <openssl/opensslv.h>
#endif

#ifdef USE_MEMCACHE
#include "cache/memcache.h"
#endif

void oidc_test_cache_shm(TCase *core);
void oidc_test_cache_file(Suite *s);
void oidc_test_cache_redis(Suite *s);
void oidc_test_cache_memcache(Suite *s);

#endif /* _MOD_AUTH_OPENIDC_TEST_CACHE_H_ */
