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
 * The OpenSSL library that the module runs with: see util/openssl.c
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#ifndef _MOD_AUTH_OPENIDC_UTIL_OPENSSL_H_
#define _MOD_AUTH_OPENIDC_UTIL_OPENSSL_H_

#include <apr.h>
#include <apr_pools.h>

#include <openssl/evp.h>
#include <openssl/opensslv.h>

/* the version of OpenSSL that the module was built with */
char *oidc_util_openssl_version(apr_pool_t *pool);

/*
 * The five moments at which the module has something to do for the library. All of it is for OpenSSL before 1.1,
 * which sets up, locks and releases nothing by itself, and for the reseeding that came with 1.1.1: with a newer
 * OpenSSL these do next to nothing.
 */
/* the module is loaded: before a directive is read */
void oidc_util_openssl_init(void);
/* the configuration was read: locks and thread ids, made in a pool that lives as long as the process */
void oidc_util_openssl_threads_init(apr_pool_t *pool);
/* a child process starts: FALSE when its random number generator could not be reseeded */
apr_byte_t oidc_util_openssl_child_init(void);
/* the process ends, or the configuration is about to be read again */
void oidc_util_openssl_threads_cleanup(void);
/* the module is unloaded */
void oidc_util_openssl_cleanup(void);

/* EVP_MD_CTX_new and EVP_MD_CTX_free came with OpenSSL 1.1 */
#if (OPENSSL_VERSION_NUMBER < 0x10100000) || defined(LIBRESSL_VERSION_NUMBER)
EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
#endif

#endif /* _MOD_AUTH_OPENIDC_UTIL_OPENSSL_H_ */
