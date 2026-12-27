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
 * Copyright (C) 2023-2026 ZmartZone Holding BV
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

#ifndef WIN32
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#endif

#include "cfg/cfg.h"
#include "metrics/internal.h"
#include "util/util.h"
#include <apr_atomic.h>
#include <apr_thread_proc.h>

/* Atomic stop flag shared by the flush, cleanup, and child-init paths. */
static volatile apr_uint32_t _oidc_metrics_thread_exit = 0;
// pointer to the thread that periodically writes the locally gathered metrics to shared memory
static apr_thread_t *_oidc_metrics_thread = NULL;
// pid that owns _oidc_metrics_thread; used to tell a post-fork stale handle from a same-process double-init
static pid_t _oidc_metrics_thread_pid = 0;
// default shared memory write interval in milliseconds
#define OIDC_METRICS_CACHE_STORAGE_INTERVAL_DEFAULT 5000

#define OIDC_METRICS_CACHE_STORAGE_INTERVAL_ENV_VAR "OIDC_METRICS_CACHE_STORAGE_INTERVAL"

/*
 * obtain the metrics flush interval: directive, environment variable or default
 */
static inline apr_interval_time_t _oidc_metrics_interval(server_rec *s) {
	const oidc_cfg_t *cfg = ap_get_module_config(s->module_config, &auth_openidc_module);
	int n = oidc_cfg_metrics_cache_storage_interval_get(cfg);
	if (n == OIDC_CONFIG_POS_INT_UNSET)
		n = oidc_metrics_get_env_int(OIDC_METRICS_CACHE_STORAGE_INTERVAL_ENV_VAR,
					     OIDC_METRICS_CACHE_STORAGE_INTERVAL_DEFAULT);
	return apr_time_from_msec(n);
}

#define OIDC_METRICS_POLL_INTERVAL 250

/*
 * thread that periodically writes the local data into the shared memory
 */
static void *APR_THREAD_FUNC oidc_metrics_thread_run(apr_thread_t *thread, void *data) {
	server_rec *s = (server_rec *)data;

	/* sleep for a short random time <0.1s so child processes write-lock on a different frequency */
	apr_sleep(apr_time_from_msec(oidc_util_rand_int(100)));

	/* split the flush interval into POLL_INTERVAL-sized ticks so shutdown is observed quickly; if the
	 * configured interval is shorter than POLL_INTERVAL, use it as the tick directly so we still flush
	 * on schedule rather than busy-looping with n=0 */
	apr_interval_time_t interval = _oidc_metrics_interval(s);
	/* a misconfigured env var parses to 0 (or negative) — fall back to the default to avoid 0/0 below */
	if (interval <= 0)
		interval = apr_time_from_msec(OIDC_METRICS_CACHE_STORAGE_INTERVAL_DEFAULT);
	apr_interval_time_t tick = apr_time_from_msec(OIDC_METRICS_POLL_INTERVAL);
	if (tick > interval)
		tick = interval;
	int n = (int)(interval / tick);

	/* NB: test for exit only after flushing, because we need to write our local metrics into the cache before
	 * exiting, also when asked to exit during the random sleep above */
	do {

		/* break up the sleep interval in short intervals so we can exit timely fashion without confusing Apache
		 * at shutdown */
		for (int i = 0; (i < n) && (apr_atomic_read32(&_oidc_metrics_thread_exit) == 0); i++)
			apr_sleep(tick);

		if (oidc_metrics_flush(s) == FALSE)
			break;

	} while (apr_atomic_read32(&_oidc_metrics_thread_exit) == 0);

	/* NB: don't call apr_thread_exit here because it seems that Apache is cleaning up its own threads */

	return NULL;
}

/*
 * stop the flush thread, which writes what it gathered into shared memory one last time on its way out; a handle
 * inherited over fork() names a thread that does not exist in this process and is just dropped
 */
void oidc_metrics_thread_stop(server_rec *s) {
	apr_status_t rv = APR_SUCCESS;

	if ((_oidc_metrics_thread != NULL) && (_oidc_metrics_thread_pid == getpid())) {
		apr_atomic_set32(&_oidc_metrics_thread_exit, 1);
		if (apr_thread_join(&rv, _oidc_metrics_thread) != APR_SUCCESS)
			oidc_serror(s, "apr_thread_join failed");
		apr_atomic_set32(&_oidc_metrics_thread_exit, 0);
	}
	_oidc_metrics_thread = NULL;
	_oidc_metrics_thread_pid = 0;
}

/*
 * child pool cleanup: stop the flush thread before the child exits; leaving that to oidc_metrics_cleanup() is too
 * late, since that is a pconf cleanup which at exit only runs after apr_terminate() has already destroyed the
 * local collection pool that the thread clears after every flush (see oidc_metrics_local_pool_cleanup), and a
 * flush landing in between crashes in apr_pool_clear()
 */
static apr_status_t oidc_metrics_child_cleanup(void *data) {
	oidc_metrics_thread_stop((server_rec *)data);
	return APR_SUCCESS;
}

/*
 * start the flush thread, as a thread that takes no signal that is sent to the process
 *
 * A signal for a process is handled by any one of its threads that does not block it, and a thread starts with
 * the signals blocked that its creator blocks. The prefork MPM blocks none in a child, and its handler of SIGTERM
 * and of SIGHUP destroys the child pool and exits, right there in the handler. On the flush thread that takes the
 * pools of a request away under the thread that is still working on it: a child that segfaults in the output
 * filter at shutdown, when the signal arrives during a request. The kernel hands a signal to the main thread
 * when it can, so this is rare in a server that runs by itself; under valgrind, which hands it to a thread that
 * sleeps rather than to one that runs, it is not. Left alone are the signals that a thread raises itself by a
 * fault: a blocked one of those is handled differently per platform, and it must take the process down.
 */
apr_status_t oidc_metrics_thread_start(apr_pool_t *p, server_rec *s) {
	apr_status_t rv = APR_SUCCESS;
#ifndef WIN32
	sigset_t set;
	sigset_t saved;
	int masked = 0;

	sigfillset(&set);
	sigdelset(&set, SIGABRT);
	sigdelset(&set, SIGBUS);
	sigdelset(&set, SIGFPE);
	sigdelset(&set, SIGILL);
	sigdelset(&set, SIGPIPE);
	sigdelset(&set, SIGSEGV);
	sigdelset(&set, SIGSYS);
	sigdelset(&set, SIGTRAP);
	masked = (pthread_sigmask(SIG_BLOCK, &set, &saved) == 0);
#endif

	rv = apr_thread_create(&_oidc_metrics_thread, NULL, oidc_metrics_thread_run, s, s->process->pool);

#ifndef WIN32
	if (masked)
		pthread_sigmask(SIG_SETMASK, &saved, NULL);
#endif

	if (rv != APR_SUCCESS)
		return rv;
	_oidc_metrics_thread_pid = getpid();

	/* stop it again when the child pool goes; registered after the mutex child_init calls above so that, cleanups
	 * running last-in-first-out, the thread's final flush still finds them initialized */
	apr_pool_cleanup_register(p, s, oidc_metrics_child_cleanup, apr_pool_cleanup_null);

	return APR_SUCCESS;
}
