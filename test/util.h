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
 */

#ifndef _MOD_AUTH_OPENIDC_TEST_UTIL_H_
#define _MOD_AUTH_OPENIDC_TEST_UTIL_H_

#include "const.h" // for the PACKAGE_* defines
#include <apr_pools.h>
#include <httpd.h>
#include <stdbool.h>

#include "cfg/cfg.h"

void oidc_test_setup(void);
void oidc_test_teardown(void);
apr_pool_t *oidc_test_pool_get(void);
request_rec *oidc_test_request_get(void);
oidc_cfg_t *oidc_test_cfg_get(void);

/*
 * The fixture of the test that runs, for a test to use without fetching it first: the request, the
 * configuration of its server and the provider of that configuration, i.e. what the two functions
 * above and oidc_cfg_provider_get return. oidc_test_setup makes them anew before every test, so
 * what a test does to them is gone with it. A test or a helper that declares one of these names
 * itself has its own.
 */
extern request_rec *r;
extern oidc_cfg_t *cfg;
extern oidc_provider_t *provider;
cmd_parms *oidc_test_cmd_get(const char *primitive);
/* a fresh, empty directory under the system temp dir, "<tmp>/<prefix>.<unique>"; NULL when it
 * could not be made; the portable replacement for mkdtemp("/tmp/<prefix>.XXXXXX") */
char *oidc_test_mkdtemp(apr_pool_t *pool, const char *prefix);
/* the directory the fixture files (private.pem, ...) are in: $srcdir as the automake test driver
 * sets it, "." otherwise, with forward slashes even on Windows so it can go into a JSON string */
const char *oidc_test_srcdir(void);
/* set/unset an environment variable the way the module reads it back with getenv */
void oidc_test_setenv(apr_pool_t *pool, const char *name, const char *value);
void oidc_test_unsetenv(apr_pool_t *pool, const char *name);
void oidc_test_set_auth_type(const char *auth_type);
void oidc_test_set_auth_name(const char *auth_name);
void oidc_test_crypto_passphrase_rederive(oidc_cfg_t *cfg);
/*
 * make OpenSSL fetch FIPS approved algorithms only, or not, and return what it did before, for restoring it; -1
 * when this OpenSSL cannot be switched (before 3.0); NB: with the mode on and no FIPS provider loaded there is
 * nothing to fetch, so only what the module refuses before it calls OpenSSL can be tested that way
 */
int oidc_test_fips_set(int on);
/* whether the fixture's cache is shm (decides which tests a suite registers), and the name of its backend */
int oidc_test_cache_is_shm(void);
const char *oidc_test_cache_name(void);

/*
 * the server-lifetime hooks the module registers with httpd, recorded by the ap_hook_* stubs so a
 * test can call them the way httpd would; NULL until auth_openidc_module.register_hooks() has run
 */
typedef int (*oidc_test_hook_post_config_fn)(apr_pool_t *pool, apr_pool_t *p1, apr_pool_t *p2, server_rec *s);
typedef void (*oidc_test_hook_child_init_fn)(apr_pool_t *p, server_rec *s);
typedef void (*oidc_test_hook_insert_filter_fn)(request_rec *r);
typedef apr_status_t (*oidc_test_input_filter_fn)(ap_filter_t *f, apr_bucket_brigade *b, ap_input_mode_t mode,
						  apr_read_type_e block, apr_off_t nbytes);
oidc_test_hook_post_config_fn oidc_test_hook_post_config_get(void);
/* the state that ap_state_query(AP_SQ_MAIN_STATE) reports, e.g. AP_SQ_MS_CREATE_PRE_CONFIG */
void oidc_test_main_state_set(int state);
oidc_test_hook_child_init_fn oidc_test_hook_child_init_get(void);
oidc_test_hook_insert_filter_fn oidc_test_hook_insert_filter_get(void);
oidc_test_input_filter_fn oidc_test_input_filter_get(void);

/* the name ap_add_input_filter was last called with, i.e. whether the module inserted its filter */
const char *oidc_test_added_input_filter_get(void);
void oidc_test_added_input_filter_reset(void);

/* prime the next ap_get_brigade() call to yield `body` followed by EOS, and to return `rc` */
void oidc_test_brigade_prime(const char *body, apr_status_t rc);

/* what ap_get_exec_line() hands back for an "exec:" directive; NULL (the default) means the
 * command could not be run at all */
void oidc_test_exec_line_prime(const char *output);

/* capture the error-level (and more severe) messages logged for a request, one per line, from start until stop;
 * stop returns them; meant for code that logs on the test's own thread */
void oidc_test_log_errors_start(void);
const char *oidc_test_log_errors_stop(void);
/* the same for the messages at the given level (APLOG_WARNING, APLOG_DEBUG, ...) or more severe; also stopped and
 * returned by oidc_test_log_errors_stop() */
void oidc_test_log_start(int level);

/* the number of messages logged so far, at any level that the server would write, and how many of those came
 * without the module that they are from: such a message has no module name in the error log and follows the
 * server's log level instead of the module's */
void oidc_test_log_count(unsigned int *logged, unsigned int *unnamed);

/* the first authz_provider the module registered, for driving its parse_require_line */
const void *oidc_test_authz_provider_get(void);

/* the string member "key" of the header (part 0) or payload (part 1) of an unverified compact JWT, or NULL */
const char *oidc_test_jwt_part_str_get(apr_pool_t *pool, const char *s_jwt, int part, const char *key);

#endif // _MOD_AUTH_OPENIDC_TEST_UTIL_H_
