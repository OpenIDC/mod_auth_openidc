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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 *
 **************************************************************************/

#include "cache/cache.h"
#include "cfg/cfg.h"
#include "cfg/cfg_int.h"
#include "cfg/directives.h"
#include "check_util.h"
#include "fault.h"
#include "handle/handle.h"
#include "metrics/metrics.h"
#include "session/session.h"
#include "util.h"
#include "util/request_state.h"

#ifndef _WIN32
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#endif

/*
 * Tests for oidc_metrics_is_valid_classname — pure validation against the
 * static class-name table; no subsystem init required.
 */

START_TEST(test_metrics_type_name2s) {
	apr_pool_t *pool = oidc_test_pool_get();
	/* without a name the OIDCMetricsData lookup key is just the counter's class */
	ck_assert_str_eq(_oidc_metrics_type_name2s(pool, OM_AUTHTYPE_MOD_AUTH_OPENIDC, NULL), "authtype");
	/* with a name (the claim-counter case) it is class.metric.name */
	ck_assert_str_eq(_oidc_metrics_type_name2s(pool, OM_AUTHTYPE_MOD_AUTH_OPENIDC, "sub"),
			 "authtype.mod_auth_openidc.sub");
}
END_TEST

START_TEST(test_metrics_is_valid_classname_known) {
	apr_pool_t *pool = oidc_test_pool_get();
	char *valid_names = NULL;
	/* class names come from the static OM_CLASS_* table; "provider" covers both timings and counters */
	ck_assert_int_eq(oidc_metrics_is_valid_classname(pool, "provider", &valid_names), TRUE);
	ck_assert_ptr_nonnull(valid_names);
	valid_names = NULL;
	ck_assert_int_eq(oidc_metrics_is_valid_classname(pool, "session", &valid_names), TRUE);
	valid_names = NULL;
	ck_assert_int_eq(oidc_metrics_is_valid_classname(pool, "authtype", &valid_names), TRUE);
	valid_names = NULL;
	ck_assert_int_eq(oidc_metrics_is_valid_classname(pool, "authn", &valid_names), TRUE);
}
END_TEST

START_TEST(test_metrics_is_valid_classname_claim_wildcard) {
	apr_pool_t *pool = oidc_test_pool_get();
	char *valid_names = NULL;
	/* the "claim" namespace is matched as a substring rather than a hash hit */
	ck_assert_int_eq(oidc_metrics_is_valid_classname(pool, "claim.id_token.email", &valid_names), TRUE);
	valid_names = NULL;
	ck_assert_int_eq(oidc_metrics_is_valid_classname(pool, "claim.userinfo.sub", &valid_names), TRUE);
}
END_TEST

START_TEST(test_metrics_is_valid_classname_unknown) {
	apr_pool_t *pool = oidc_test_pool_get();
	char *valid_names = NULL;
	ck_assert_int_eq(oidc_metrics_is_valid_classname(pool, "totally_bogus", &valid_names), FALSE);
	/* on failure the helper still populates the human-readable list of allowed classnames */
	ck_assert_ptr_nonnull(valid_names);
	ck_assert_msg(_oidc_strstr(valid_names, "session") != NULL, "valid_names list should mention 'session'");
}
END_TEST

/* the timings enum and the metrics/metrics.c info table are maintained by hand: pin the
 * index correspondence for the entries added for the provider JWKs/PAR calls */
START_TEST(test_metrics_timing_table_order) {
	ck_assert_str_eq(_oidc_metrics_timings_info[OM_PROVIDER_METADATA].metric_name, "metadata");
	ck_assert_str_eq(_oidc_metrics_timings_info[OM_PROVIDER_USERINFO].metric_name, "userinfo");
	ck_assert_str_eq(_oidc_metrics_timings_info[OM_PROVIDER_JWKS].metric_name, "jwks");
	ck_assert_str_eq(_oidc_metrics_timings_info[OM_PROVIDER_PAR].metric_name, "par");
	ck_assert_str_eq(_oidc_metrics_timings_info[OM_CACHE_READ].metric_name, "read");
	ck_assert_str_eq(_oidc_metrics_timings_info[OM_CACHE_WRITE].metric_name, "write");
}
END_TEST

START_TEST(test_metrics_counter_names_unique) {
	/* the exported class.metric name must be unique per counter or two series collide in the output */
	int i, j;
	for (i = 0; i < OM_NUMBER_OF_COUNTERS; i++)
		for (j = i + 1; j < OM_NUMBER_OF_COUNTERS; j++)
			ck_assert_msg((_oidc_strcmp(_oidc_metrics_counters_info[i].class_name,
						    _oidc_metrics_counters_info[j].class_name) != 0) ||
					  (_oidc_strcmp(_oidc_metrics_counters_info[i].metric_name,
							_oidc_metrics_counters_info[j].metric_name) != 0),
				      "counters %d and %d both export \"%s.%s\"", i, j,
				      _oidc_metrics_counters_info[i].class_name,
				      _oidc_metrics_counters_info[i].metric_name);
}
END_TEST

/* Each metrics lifecycle test owns setup and teardown of the process-wide subsystem. */

/* enable metrics on the cfg by registering one counter and one timing class */
static void enable_metrics_hook_data(request_rec *r) {
	cmd_parms *cmd = oidc_test_cmd_get("OIDCMetricsData");
	ck_assert_ptr_null(oidc_cmd_metrics_hook_data_set(cmd, NULL, "session"));
	cmd = oidc_test_cmd_get("OIDCMetricsData");
	ck_assert_ptr_null(oidc_cmd_metrics_hook_data_set(cmd, NULL, "provider"));
}

static void metrics_subsystem_setup(request_rec *r) {
	enable_metrics_hook_data(r);
	ck_assert_int_eq(oidc_metrics_post_config(r->server), TRUE);
	ck_assert_int_eq(oidc_metrics_child_init(r->server->process->pconf, r->server), APR_SUCCESS);
}

static void metrics_subsystem_teardown(request_rec *r) {
	ck_assert_int_eq(oidc_metrics_cleanup(r->server), APR_SUCCESS);
}

START_TEST(test_metrics_handle_request_not_initialized) {
	request_rec *r = oidc_test_request_get();

	/* OIDCMetricsPublish without OIDCMetricsData leaves the subsystem uninitialized: every format
	 * must be refused rather than dereference the missing mutex */
	r->args = "";
	ck_assert_int_eq(oidc_metrics_handle_request(r), HTTP_NOT_FOUND);
	r->args = "format=status";
	ck_assert_int_eq(oidc_metrics_handle_request(r), HTTP_NOT_FOUND);
}
END_TEST

START_TEST(test_metrics_handle_request_no_format_default_prometheus) {
	request_rec *r = oidc_test_request_get();
	metrics_subsystem_setup(r);

	r->args = "";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	metrics_subsystem_teardown(r);
}
END_TEST

START_TEST(test_metrics_handle_request_format_json) {
	request_rec *r = oidc_test_request_get();
	metrics_subsystem_setup(r);

	r->args = "format=json";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	metrics_subsystem_teardown(r);
}
END_TEST

START_TEST(test_metrics_handle_request_format_internal) {
	request_rec *r = oidc_test_request_get();
	metrics_subsystem_setup(r);

	/* the "internal" handler returns NOT_FOUND when the shm has nothing in it
	 * (we haven't waited long enough for the background flush thread to fire) */
	r->args = "format=internal";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);

	metrics_subsystem_teardown(r);
}
END_TEST

/*
 * the child pool going away stops the flush thread, which flushes on its way out: at exit that has to happen
 * before apr_terminate() destroys the local collection pool the thread clears after every flush, so it cannot
 * be left to oidc_metrics_cleanup(), a pconf cleanup that only runs after that pool is gone
 *
 * NB: not on Windows, where the handles that the child-init phase opens on the metrics mutexes are
 * closed with the child pool, so that the handler cannot be used to read the result back afterwards
 */
#ifndef _WIN32
START_TEST(test_metrics_child_pool_cleanup_stops_and_flushes) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_pool_t *pchild = NULL;

	/* an interval long enough that no periodic flush can land within the test */
	oidc_test_setenv(r->pool, "OIDC_METRICS_CACHE_STORAGE_INTERVAL", "600000");
	enable_metrics_hook_data(r);
	ck_assert_int_eq(oidc_metrics_post_config(r->server), TRUE);
	ck_assert_int_eq(apr_pool_create(&pchild, r->server->process->pconf), APR_SUCCESS);
	ck_assert_int_eq(oidc_metrics_child_init(pchild, r->server), APR_SUCCESS);

	/* NB: a class that enable_metrics_hook_data enabled, or nothing is recorded and there is nothing to flush */
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");
	r->args = "format=internal&reset=false";
	ck_assert_int_eq(oidc_metrics_handle_request(r), HTTP_NOT_FOUND);

	/* no wait: the thread is stopped, and has flushed, by the time the child pool is gone, also when
	 * that happens while it is still in its initial random sleep */
	apr_pool_destroy(pchild);
	r->args = "format=internal&reset=false";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_msg((body != NULL) && (_oidc_strstr(body, "\"200\"") != NULL), "flushed: [%.300s]", body);

	metrics_subsystem_teardown(r);
	oidc_test_unsetenv(r->pool, "OIDC_METRICS_CACHE_STORAGE_INTERVAL");
}
END_TEST
#endif

#ifndef _WIN32
static pthread_t _test_metrics_signal_main_thread;
static volatile sig_atomic_t _test_metrics_signal_seen = 0;
static volatile sig_atomic_t _test_metrics_signal_on_other_thread = 0;

static void test_metrics_signal_handler(int sig) {
	(void)sig;
	_test_metrics_signal_seen = 1;
	if (pthread_equal(pthread_self(), _test_metrics_signal_main_thread) == 0)
		_test_metrics_signal_on_other_thread = 1;
}

/*
 * the flush thread is not a thread that takes a signal that is sent to the process
 *
 * A signal for a process is handled by any one of its threads that does not block it, and the prefork MPM
 * blocks none in its children. Its handler of SIGTERM and of SIGHUP destroys the child pool and exits, right
 * there in the handler: run on the flush thread, that takes the pools of a request away under the thread
 * that is still working on it. Here the signal is blocked in the thread of the test, so that the flush thread
 * is the only one left to take it.
 */
START_TEST(test_metrics_thread_takes_no_signal) {
	request_rec *r = oidc_test_request_get();
	apr_pool_t *pchild = NULL;
	struct sigaction sa;
	struct sigaction sa_saved;
	sigset_t set;
	sigset_t set_saved;

	/* an interval long enough that the thread is asleep for all of the test */
	oidc_test_setenv(r->pool, "OIDC_METRICS_CACHE_STORAGE_INTERVAL", "600000");
	enable_metrics_hook_data(r);
	ck_assert_int_eq(oidc_metrics_post_config(r->server), TRUE);
	ck_assert_int_eq(apr_pool_create(&pchild, r->server->process->pconf), APR_SUCCESS);

	_test_metrics_signal_main_thread = pthread_self();
	_test_metrics_signal_seen = 0;
	_test_metrics_signal_on_other_thread = 0;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = test_metrics_signal_handler;
	sigemptyset(&sa.sa_mask);
	ck_assert_int_eq(sigaction(SIGUSR2, &sa, &sa_saved), 0);

	ck_assert_int_eq(oidc_metrics_child_init(pchild, r->server), APR_SUCCESS);

	sigemptyset(&set);
	sigaddset(&set, SIGUSR2);
	ck_assert_int_eq(pthread_sigmask(SIG_BLOCK, &set, &set_saved), 0);
	ck_assert_int_eq(kill(getpid(), SIGUSR2), 0);

	/* a thread that can take it does so at once, also out of its sleep: this is ample */
	apr_sleep(apr_time_from_msec(250));
	ck_assert_msg(_test_metrics_signal_seen == 0, "a signal that this thread blocks was handled, by %s thread",
		      _test_metrics_signal_on_other_thread ? "another" : "this");

	/* still pending for the process: it is handled here, as soon as this thread lets it in */
	ck_assert_int_eq(pthread_sigmask(SIG_SETMASK, &set_saved, NULL), 0);
	ck_assert_int_eq(_test_metrics_signal_seen, 1);
	ck_assert_int_eq(_test_metrics_signal_on_other_thread, 0);

	ck_assert_int_eq(sigaction(SIGUSR2, &sa_saved, NULL), 0);
	apr_pool_destroy(pchild);
	metrics_subsystem_teardown(r);
	oidc_test_unsetenv(r->pool, "OIDC_METRICS_CACHE_STORAGE_INTERVAL");
}
END_TEST
#endif

START_TEST(test_metrics_handle_request_format_status) {
	request_rec *r = oidc_test_request_get();
	metrics_subsystem_setup(r);

	/* without a counter selector format=status on the OIDCMetricsPublish path is a readiness probe, which the
	 * content handler answers: it round-trips the cache backend and reports the provider metadata configuration */
	ck_assert_ptr_null(oidc_cmd_metrics_path_set(oidc_test_cmd_get(OIDCMetricsPublish), NULL, "/metrics"));
	r->parsed_uri.path = "/metrics";
	r->args = "format=status";
	int rc = oidc_content_handler(r);
	ck_assert_int_eq(rc, OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strncmp(body, "OK\n", 3) == 0, "body starts with [%.200s]", body);
	const char *cache_ok = apr_psprintf(r->pool, "cache: %s: ok", oidc_test_cache_name());
	ck_assert_msg(_oidc_strstr(body, cache_ok) != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "provider: metadata: ") != NULL, "body starts with [%.200s]", body);

	metrics_subsystem_teardown(r);
}
END_TEST

START_TEST(test_metrics_readiness_not_collected) {
	request_rec *r = oidc_test_request_get();

	/* OIDCMetricsPublish without OIDCMetricsData: the readiness probe is answered, since it uses no metrics, and
	 * every other request on the path is still refused */
	ck_assert_ptr_null(oidc_cmd_metrics_path_set(oidc_test_cmd_get(OIDCMetricsPublish), NULL, "/metrics"));
	r->parsed_uri.path = "/metrics";
	r->args = "format=status";
	ck_assert_int_eq(oidc_content_handler(r), OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strncmp(body, "OK\n", 3) == 0, "body starts with [%.200s]", body);

	r->args = "format=status&counter=authn.request.error.url";
	ck_assert_int_eq(oidc_content_handler(r), HTTP_NOT_FOUND);
	r->args = "format=prometheus";
	ck_assert_int_eq(oidc_content_handler(r), HTTP_NOT_FOUND);
}
END_TEST

START_TEST(test_metrics_handle_request_format_unknown) {
	request_rec *r = oidc_test_request_get();
	metrics_subsystem_setup(r);

	r->args = "format=totally_bogus";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, HTTP_NOT_FOUND);

	metrics_subsystem_teardown(r);
}
END_TEST

START_TEST(test_metrics_handle_request_with_samples) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	metrics_subsystem_setup(r);

	/* push one counter sample for each AUTHN_REQUEST counter class via the macro
	 * and one timing sample for the PROVIDER_TOKEN class — these exercise the
	 * counter_inc / timing_add storage paths that handle_request later reads */
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHN_REQUEST_ERROR_URL);
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");

	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);
	apr_sleep(apr_time_from_msec(1));
	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, timing_start);

	r->args = "format=json&reset=true";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	metrics_subsystem_teardown(r);
}
END_TEST

/* Force a background flush so formatter tests exercise populated shared-memory data. */

static void e2e_force_metrics_flush(request_rec *r, oidc_cfg_t *cfg) {
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHN_REQUEST_ERROR_URL);
	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);
	apr_sleep(apr_time_from_msec(1));
	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, timing_start);
	/* the thread first sleeps up to 100ms of randomized jitter, then one flush tick of
	 * OIDC_METRICS_CACHE_STORAGE_INTERVAL (=100ms here); a fixed sleep races that on a
	 * loaded builder, so poll the "internal" handler, which returns NOT_FOUND until the
	 * shm holds the flushed JSON */
	int waited = 0;
	r->args = "format=internal&reset=false";
	while ((oidc_metrics_handle_request(r) != OK) && (waited < 5000)) {
		apr_sleep(apr_time_from_msec(100));
		waited += 100;
	}
}

static void e2e_metrics_setup_flushed(request_rec *r) {
	/* shrink the flush interval before post_config because the thread reads the env once */
	oidc_test_setenv(r->pool, "OIDC_METRICS_CACHE_STORAGE_INTERVAL", "100");
	metrics_subsystem_setup(r);
}

static void e2e_metrics_teardown_flushed(request_rec *r) {
	metrics_subsystem_teardown(r);
	oidc_test_unsetenv(r->pool, "OIDC_METRICS_CACHE_STORAGE_INTERVAL");
}

/* defined below: poll the JSON formatter until the asynchronously-flushed data appears, so a value
 * assertion need not race the background flush interval on a loaded builder */
static const char *metrics_json_wait_for(request_rec *r, const char *needle, int max_ms);

START_TEST(test_metrics_handle_request_flushed_prometheus) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	e2e_force_metrics_flush(r, cfg);

	r->args = "format=prometheus";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

START_TEST(test_metrics_handle_request_flushed_json) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	e2e_force_metrics_flush(r, cfg);

	r->args = "format=json";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

START_TEST(test_metrics_handle_request_flushed_internal) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	e2e_force_metrics_flush(r, cfg);

	/* now that the shm has real JSON, the "internal" handler returns it as-is */
	r->args = "format=internal";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

START_TEST(test_metrics_handle_request_flushed_status) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	e2e_force_metrics_flush(r, cfg);

	r->args = "format=status";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

START_TEST(test_metrics_handle_request_flushed_status_counter_selector) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	e2e_force_metrics_flush(r, cfg);

	/* select the AUTHN_REQUEST_ERROR_URL counter we incremented in the flush helper:
	 * format=status&server_name=<host>&counter=authn.request.error.url => "OK: 1\n"
	 * (oidc_metrics_status_find_counter + oidc_metrics_status_select_value) */
	r->args = "format=status&server_name=www.example.com&counter=authn.request.error.url";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

START_TEST(test_metrics_handle_request_flushed_status_counter_with_value) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	/* push a value-indexed counter (provider.http.response.code) with value "200" then flush */
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");
	apr_sleep(apr_time_from_msec(300));

	/* counter=provider.http.response.code&value=200 selects the per-value sub-counter
	 * via oidc_metrics_status_select_value's object/value branch */
	r->args = "format=status&server_name=www.example.com&counter=provider.http.response.code&value=200";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* format=json no longer resets the collected metrics by default (pre-2.4.20.4 behavior);
 * an explicit reset=true is required */
START_TEST(test_metrics_handle_request_flushed_json_default_no_reset) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");
	ck_assert_ptr_nonnull(_oidc_strstr(metrics_json_wait_for(r, "\"200\"", 5000), "\"200\""));

	/* serve the json format without a reset parameter */
	r->args = "format=json";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);

	/* the counter must still be there afterwards */
	r->args = "format=status&server_name=www.example.com&counter=provider.http.response.code&value=200";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "OK: 1") != NULL,
		      "expected the counter to survive a default format=json request, got: %s", body);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* Reset a flushed value-indexed counter to exercise recursive cleanup of nested metric objects. */
START_TEST(test_metrics_handle_request_flushed_reset_nested_counter) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");
	/* wait for the async flush to land the counter in shared memory instead of a fixed sleep a
	 * loaded builder can outrun; only then can the reset below zero an actually-present counter */
	ck_assert_ptr_nonnull(_oidc_strstr(metrics_json_wait_for(r, "\"200\"", 5000), "\"200\""));

	r->args = "format=json&reset=true";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	/* the value-indexed sub-counter must have been zeroed, not left at its pre-reset value */
	r->args = "format=status&server_name=www.example.com&counter=provider.http.response.code&value=200";
	rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "OK: 0") != NULL, "expected the reset counter to read back as 0, got: %s",
		      body);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* the "provider.token" timing entry of the (single) server in a format=json metrics document */
static oidc_json_t *e2e_metrics_json_provider_token(request_rec *r, const char *body, oidc_json_t **json) {
	ck_assert_ptr_nonnull(body);
	ck_assert_int_eq(oidc_json_decode_object(r, body, json), TRUE);
	void *iter = oidc_json_object_iter(*json);
	ck_assert_ptr_nonnull(iter);
	oidc_json_t *timings = oidc_json_object_get(oidc_json_object_iter_value(iter), "timings");
	ck_assert_ptr_nonnull(timings);
	oidc_json_t *timing = oidc_json_object_get(timings, "provider.token");
	ck_assert_ptr_nonnull(timing);
	return timing;
}

/* reset=true zeroes the count, the sum and every bucket of a flushed timing, and keeps the entry itself */
START_TEST(test_metrics_handle_request_flushed_reset_timing) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_json_t *json = NULL;
	e2e_metrics_setup_flushed(r);

	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);
	apr_sleep(apr_time_from_msec(2));
	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, timing_start);
	oidc_json_t *timing =
	    e2e_metrics_json_provider_token(r, metrics_json_wait_for(r, "\"provider.token\"", 5000), &json);
	ck_assert_int_eq(oidc_json_integer_value(oidc_json_object_get(timing, "count")), 1);
	oidc_json_decref(json);

	r->args = "format=json&reset=true";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);

	r->args = "format=json&reset=false";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	timing = e2e_metrics_json_provider_token(r, oidc_util_request_state_get(r, "sent_body"), &json);
	int n = 0;
	for (void *iter = oidc_json_object_iter(timing); iter != NULL;
	     iter = oidc_json_object_iter_next(timing, iter)) {
		const oidc_json_t *v = oidc_json_object_iter_value(iter);
		if (!oidc_json_is_integer(v))
			continue;
		ck_assert_msg(oidc_json_integer_value(v) == 0, "timing member \"%s\" was not reset",
			      oidc_json_object_iter_key(iter));
		n++;
	}
	/* the buckets plus "sum" and "count" */
	ck_assert_int_gt(n, 2);
	oidc_json_decref(json);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* Increment twice before flushing to exercise the existing-counter branch. */
START_TEST(test_metrics_handle_request_flushed_counter_inc_twice_before_flush) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");
	/* wait for both increments to be flushed (they merge into one shm entry in a single store)
	 * rather than racing a fixed sleep on a loaded builder */
	ck_assert_ptr_nonnull(_oidc_strstr(metrics_json_wait_for(r, "\"200\"", 5000), "\"200\""));

	r->args = "format=status&server_name=www.example.com&counter=provider.http.response.code&value=200";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "OK: 2") != NULL,
		      "expected the twice-incremented counter to read back as 2, got: %s", body);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* poll the JSON formatter (non-destructively: reset=false) until the
 * asynchronously-flushed data contains the needle (instrumented/valgrind runs
 * can outlast a single fixed sleep) */
static const char *metrics_json_wait_for(request_rec *r, const char *needle, int max_ms) {
	const char *body = NULL;
	int waited = 0;
	while (waited <= max_ms) {
		r->args = "format=json&reset=false";
		ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
		body = oidc_util_request_state_get(r, "sent_body");
		if ((body != NULL) && (_oidc_strstr(body, needle) != NULL))
			return body;
		apr_sleep(apr_time_from_msec(100));
		waited += 100;
	}
	return body;
}

/* a cache that takes nothing: neither a session nor the removal of one */
static apr_byte_t e2e_refusing_cache_get(request_rec *r, const char *section, const char *key, char **value) {
	*value = NULL;
	return TRUE;
}

static apr_byte_t e2e_refusing_cache_set(request_rec *r, const char *section, const char *key, const char *value,
					 apr_time_t expiry) {
	return FALSE;
}

static oidc_cache_t e2e_refusing_cache = {"refusing", 1, NULL, NULL, e2e_refusing_cache_get, e2e_refusing_cache_set,
					  NULL};

/* session.fallback-cookie counts the sessions that went into a cookie because the cache did not take them, and
 * not the ones that the cache could not remove: for those the fallback only clears the cookie */
START_TEST(test_metrics_session_fallback_cookie_counts_saves_only) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *impl = cfg->cache.impl;
	oidc_json_t *json = NULL;
	oidc_session_t *session = NULL;
	e2e_metrics_setup_flushed(r);
	cfg->session_cache_fallback_to_cookie = 1;
	cfg->cache.impl = &e2e_refusing_cache;

	/* a session without a state is one that is being removed */
	oidc_session_load(r, &session);
	ck_assert_ptr_null(session->state);
	oidc_session_save(r, session, OIDC_SESSION_SAVE_UPDATE);

	/* and one with a state is saved: in a cookie, since the cache refuses it */
	session->remote_user = "dave";
	session->expiry = apr_time_now() + apr_time_from_sec(60);
	oidc_session_set_issuer(r, session, "https://idp.example.com");
	ck_assert_int_eq(oidc_session_save(r, session, OIDC_SESSION_SAVE_NEW), TRUE);
	cfg->cache.impl = impl;

	const char *body = metrics_json_wait_for(r, "\"session.fallback-cookie\"", 5000);
	ck_assert_ptr_nonnull(body);
	ck_assert_int_eq(oidc_json_decode_object(r, body, &json), TRUE);
	void *iter = oidc_json_object_iter(json);
	ck_assert_ptr_nonnull(iter);
	const oidc_json_t *counter = oidc_json_object_get(
	    oidc_json_object_get(oidc_json_object_iter_value(iter), "counters"), "session.fallback-cookie");
	ck_assert_ptr_nonnull(counter);
	ck_assert_int_eq(oidc_json_integer_value(oidc_json_object_get(counter, "count")), 1);
	oidc_json_decref(json);

	oidc_session_free(r, session);
	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* two flush rounds for the same metrics: the second round merges into the
 * existing shm entries via oidc_metrics_counter_update / timings_update, and
 * the prometheus formatter renders the plain, value-keyed and name+value
 * counter shapes */
START_TEST(test_metrics_flushed_twice_updates_entries) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);

	/* the fixture only enables the session+provider classes; the plain
	 * counter below lives in the authn class and the name+value one is a
	 * per-claim metric that must be enabled by its full name */
	cmd_parms *cmd = oidc_test_cmd_get("OIDCMetricsData");
	ck_assert_ptr_null(oidc_cmd_metrics_hook_data_set(cmd, NULL, "authn"));
	cmd = oidc_test_cmd_get("OIDCMetricsData");
	ck_assert_ptr_null(oidc_cmd_metrics_hook_data_set(cmd, NULL, "claim.id_token.email"));

	/* round 1: create the global entries */
	{
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHN_REQUEST_ERROR_URL);
		OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");
		OIDC_METRICS_COUNTER_INC_NAME_VALUE(r, cfg, OM_CLAIM_ID_TOKEN, "email", "alice@example.com");
		const apr_time_t timing_start = oidc_metrics_timing_start(cfg);
		apr_sleep(apr_time_from_msec(1));
		oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, timing_start);
	}
	ck_assert_ptr_nonnull(_oidc_strstr(metrics_json_wait_for(r, "\"200\"", 5000), "\"200\""));

	/* round 2: the same metrics again plus a new keyed value; this merges
	 * into the existing entries (oidc_metrics_timings_update and
	 * oidc_metrics_counter_update incl. its new-key branch) */
	{
		OIDC_METRICS_COUNTER_INC(r, cfg, OM_AUTHN_REQUEST_ERROR_URL);
		OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "200");
		OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE, "404");
		OIDC_METRICS_COUNTER_INC_NAME_VALUE(r, cfg, OM_CLAIM_ID_TOKEN, "email", "alice@example.com");
		const apr_time_t timing_start = oidc_metrics_timing_start(cfg);
		apr_sleep(apr_time_from_msec(1));
		oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, timing_start);
	}
	const char *body = metrics_json_wait_for(r, "\"404\"", 5000);
	ck_assert_ptr_nonnull(body);
	ck_assert_ptr_nonnull(_oidc_strstr(body, "\"404\""));

	/* the prometheus formatter must render the counter lines incl. the
	 * plain, value-labeled and name+value-labeled shapes; the twice-flushed
	 * "200" counter must show the merged value of 2 */
	r->args = "format=prometheus&reset=false";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "oidc_authn_request_error_url") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "value=\"200\"} 2") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "value=\"404\"} 1") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "name=\"email\"") != NULL, "body starts with [%.200s]", body);

	/* the status formatter with a name+value selector digs into the nested
	 * name -> value counter object */
	r->args = "format=status&server_name=www.example.com&counter=claim.id_token"
		  "&name=email&value=alice%40example.com";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "OK: 2") != NULL, "body starts with [%.200s]", body);

	/* a name that does not exist under the counter yields the bare OK */
	r->args = "format=status&server_name=www.example.com&counter=claim.id_token"
		  "&name=missing&value=whatever";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* Prometheus label values must escape quotes, backslashes and line feeds so a
 * claim cannot terminate a label or inject another exposition line. */
START_TEST(test_metrics_prometheus_escapes_claim_labels) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	const char *claim_name = "display\"\\\nname";
	const char *claim_value = "quote\"slash\\line\nnext";
	cmd_parms *cmd = oidc_test_cmd_get("OIDCMetricsData");
	ck_assert_ptr_null(
	    oidc_cmd_metrics_hook_data_set(cmd, NULL, apr_psprintf(r->pool, "claim.id_token.%s", claim_name)));
	e2e_metrics_setup_flushed(r);

	OIDC_METRICS_COUNTER_INC_NAME_VALUE(r, cfg, OM_CLAIM_ID_TOKEN, claim_name, claim_value);
	ck_assert_ptr_nonnull(metrics_json_wait_for(r, "display", 5000));

	r->args = "format=prometheus&reset=false";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "name=\"display\\\"\\\\\\nname\"") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "value=\"quote\\\"slash\\\\line\\nnext\"} 1") != NULL,
		      "body starts with [%.200s]", body);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* Prometheus histogram le buckets are inclusive at the exact boundary. */
START_TEST(test_metrics_histogram_boundary_inclusive) {
	request_rec *r = oidc_test_request_get();
	e2e_metrics_setup_flushed(r);

	oidc_metrics_timing_add(r, OM_PROVIDER_TOKEN, apr_time_from_msec(1));
	ck_assert_ptr_nonnull(metrics_json_wait_for(r, "\"le1\":1", 5000));

	r->args = "format=prometheus&reset=false";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(
	    _oidc_strstr(body, "oidc_provider_token_seconds_bucket{le=\"0.001\",server_name=\"www.example.com\"} 1") !=
		NULL,
	    "body starts with [%.200s]", body);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/*
 * A counter recorded both without a value and with values -- an error counter labeled with a failure reason only
 * when one was recorded, or a claim that is empty for one user and not for another -- keeps the unlabeled count
 * under the default "_" value, whichever of the two the flush meets first and whether they arrive in the same
 * flush interval or in different ones. Before, the flush replaced the value object with the unlabeled count,
 * leaking the object and dropping the labeled counts, or failed to add the labeled counts to an integer.
 */
START_TEST(test_metrics_counter_mixed_default_and_values) {
	request_rec *r = oidc_test_request_get();
	e2e_metrics_setup_flushed(r);

	/* flush 1: both shapes of one counter in the same interval, and only the unlabeled one of another */
	oidc_metrics_counter_inc(r, OM_AUTHZ_ERROR_OAUTH20, NULL, NULL);
	oidc_metrics_counter_inc(r, OM_AUTHZ_ERROR_OAUTH20, NULL, "exp");
	oidc_metrics_counter_inc(r, OM_AUTHN_RESPONSE_ERROR_PROTOCOL, NULL, NULL);
	ck_assert_ptr_nonnull(metrics_json_wait_for(r, "\"exp\"", 5000));

	/* flush 2: the unlabeled one again, and the first labeled sample of the integer counter */
	oidc_metrics_counter_inc(r, OM_AUTHZ_ERROR_OAUTH20, NULL, NULL);
	oidc_metrics_counter_inc(r, OM_AUTHN_RESPONSE_ERROR_PROTOCOL, NULL, "nonce");
	ck_assert_ptr_nonnull(metrics_json_wait_for(r, "\"nonce\"", 5000));

	r->args = "format=prometheus&reset=false";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "oidc_authz_error_oauth20{server_name=\"www.example.com\",value=\"_\"} 2") !=
			  NULL,
		      "body: [%s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_authz_error_oauth20{server_name=\"www.example.com\",value=\"exp\"} 1") !=
			  NULL,
		      "body: [%s]", body);
	ck_assert_msg(
	    _oidc_strstr(body, "oidc_authn_response_error_protocol{server_name=\"www.example.com\",value=\"_\"} 1") !=
		NULL,
	    "body: [%s]", body);
	ck_assert_msg(
	    _oidc_strstr(
		body, "oidc_authn_response_error_protocol{server_name=\"www.example.com\",value=\"nonce\"} 1") != NULL,
	    "body: [%s]", body);

	/* format=status selects the count that was recorded without a value when it is not asked for one, as
	 * it did for as long as the counter was not recorded with values, and a labeled count by its value */
	r->args = "format=status&server_name=www.example.com&counter=authz.error.oauth20";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	ck_assert_str_eq(oidc_util_request_state_get(r, "sent_body"), "OK: 2\n");
	r->args = "format=status&server_name=www.example.com&counter=authz.error.oauth20&value=exp";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	ck_assert_str_eq(oidc_util_request_state_get(r, "sent_body"), "OK: 1\n");
	/* a counter that is only recorded with values has no such count */
	oidc_metrics_counter_inc(r, OM_PROVIDER_HTTP_RESPONSE_CODE, NULL, "200");
	ck_assert_ptr_nonnull(metrics_json_wait_for(r, "\"200\"", 5000));
	r->args = "format=status&server_name=www.example.com&counter=provider.http.response.code";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	ck_assert_str_eq(oidc_util_request_state_get(r, "sent_body"), "OK\n");

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* the counters and timers added for the instrumentation gaps flush and render */
START_TEST(test_metrics_flushed_gap_counters) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);

	cmd_parms *cmd = oidc_test_cmd_get("OIDCMetricsData");
	ck_assert_ptr_null(oidc_cmd_metrics_hook_data_set(cmd, NULL, "logout"));
	cmd = oidc_test_cmd_get("OIDCMetricsData");
	ck_assert_ptr_null(oidc_cmd_metrics_hook_data_set(cmd, NULL, "cache"));

	OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_JWKS_ERROR);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_PAR_ERROR);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_REGISTRATION_ERROR);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_REVOCATION_ERROR);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_DPOP_RETRY);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_SESSION_FALLBACK_COOKIE);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_CACHE_RETRY);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_CACHE_HIT);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_CACHE_MISS);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_CACHE_EVICTION);
	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_CACHE_ERROR, "shm");
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_LOGOUT_BACKCHANNEL);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_LOGOUT_BACKCHANNEL_ERROR);
	oidc_metrics_timing_add(r, OM_PROVIDER_JWKS, apr_time_from_msec(2));
	oidc_metrics_timing_add(r, OM_PROVIDER_PAR, apr_time_from_msec(2));

	const char *body = metrics_json_wait_for(r, "backchannel", 5000);
	ck_assert_ptr_nonnull(body);

	r->args = "format=prometheus&reset=false";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_jwks_error") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_par_error") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_registration_error") != NULL, "body starts with [%.200s]",
		      body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_revocation_error") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_dpop_retry") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_session_fallback_cookie") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_cache_cache_retry") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_cache_cache_hit") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_cache_cache_miss") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_cache_cache_eviction") != NULL, "body starts with [%.200s]", body);
	/* the cache.error counter is labeled with the backend name */
	ck_assert_msg(_oidc_strstr(body, "oidc_cache_cache_error") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "value=\"shm\"} 1") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_logout_backchannel") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_jwks_bucket") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_par_bucket") != NULL, "body starts with [%.200s]", body);

	/* the timing histograms are dual-emitted: the legacy millisecond family (above) and the
	 * Prometheus-idiomatic _seconds family with seconds le= labels and 10s/30s buckets */
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_jwks_seconds_bucket") != NULL, "body starts with [%.200s]",
		      body);
	ck_assert_msg(_oidc_strstr(body, "le=\"0.0001\"") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "le=\"30\"") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "le=\"30000\"") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_jwks_seconds_sum") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_provider_jwks_seconds_count") != NULL, "body starts with [%.200s]",
		      body);

	/* the prometheus output opens with the build info and the metrics self-health gauges */
	ck_assert_msg(_oidc_strstr(body, "oidc_build_info{version=\"") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_metrics_flush_errors 0") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_metrics_last_flush_timestamp_seconds ") != NULL,
		      "body starts with [%.200s]", body);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* the two metrics cache directives are bounds-checked and readable through their getters */
START_TEST(test_metrics_cache_directive_bounds) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	ck_assert_int_eq(oidc_cfg_metrics_cache_storage_interval_get(cfg), OIDC_CONFIG_POS_INT_UNSET);
	ck_assert_int_eq(oidc_cfg_metrics_cache_json_max_get(cfg), OIDC_CONFIG_POS_INT_UNSET);
	ck_assert_ptr_nonnull(oidc_cmd_metrics_cache_storage_interval_set(
	    oidc_test_cmd_get(OIDCMetricsCacheStorageInterval), NULL, "50"));
	ck_assert_ptr_nonnull(
	    oidc_cmd_metrics_cache_json_max_set(oidc_test_cmd_get(OIDCMetricsCacheJsonMax), NULL, "10"));
	ck_assert_ptr_null(oidc_cmd_metrics_cache_storage_interval_set(
	    oidc_test_cmd_get(OIDCMetricsCacheStorageInterval), NULL, "250"));
	ck_assert_int_eq(oidc_cfg_metrics_cache_storage_interval_get(cfg), 250);
	ck_assert_ptr_null(
	    oidc_cmd_metrics_cache_json_max_set(oidc_test_cmd_get(OIDCMetricsCacheJsonMax), NULL, "2048"));
	ck_assert_int_eq(oidc_cfg_metrics_cache_json_max_get(cfg), 2048);
}
END_TEST

/* the OIDCMetricsCacheStorageInterval directive drives the flush thread (no env var set) */
START_TEST(test_metrics_flush_interval_directive) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	ck_assert_ptr_null(oidc_cmd_metrics_cache_storage_interval_set(
	    oidc_test_cmd_get(OIDCMetricsCacheStorageInterval), NULL, "100"));
	metrics_subsystem_setup(r);
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_CONNECT_ERROR);
	/* well within the poll budget only because the directive shrank the 5s default interval */
	ck_assert_ptr_nonnull(metrics_json_wait_for(r, "connect", 3000));
	metrics_subsystem_teardown(r);
}
END_TEST

/* a flush that outgrows the shm JSON segment is dropped and counted in the self-health output */
START_TEST(test_metrics_flush_errors_reported) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	int i = 0;
	int waited = 0;
	const char *body = NULL;

	/* size (and tear down) a segment at the default first: the size must be re-read from the
	 * configuration when the subsystem is set up again, not kept from the previous segment */
	metrics_subsystem_setup(r);
	metrics_subsystem_teardown(r);

	/* shrink the segment via the directive so the first flush cannot fit */
	ck_assert_ptr_null(
	    oidc_cmd_metrics_cache_json_max_set(oidc_test_cmd_get(OIDCMetricsCacheJsonMax), NULL, "1024"));
	e2e_metrics_setup_flushed(r);

	for (i = 0; i < 40; i++)
		OIDC_METRICS_COUNTER_INC_VALUE(
		    r, cfg, OM_PROVIDER_HTTP_RESPONSE_CODE,
		    apr_psprintf(r->pool, "code-%02d-%s", i, "0123456789012345678901234567890123456789"));

	/* poll the prometheus output until the dropped flush shows up */
	while (waited <= 5000) {
		r->args = "format=prometheus&reset=false";
		ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
		body = oidc_util_request_state_get(r, "sent_body");
		if ((body != NULL) && (_oidc_strstr(body, "oidc_metrics_flush_errors 1") != NULL))
			break;
		apr_sleep(apr_time_from_msec(100));
		waited += 100;
	}
	ck_assert_ptr_nonnull(body);
	/* NB: keep the diagnostic short: libcheck aborts the whole run on an over-long failure message */
	ck_assert_msg(_oidc_strstr(body, "oidc_metrics_flush_errors 1") != NULL,
		      "no dropped flush reported after %d ms; body starts with [%.200s]", waited, body);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

#ifdef OIDC_TEST_FAULTS
/* the build info and the self-health metrics do not depend on the stored document being readable */
START_TEST(test_metrics_fault_prometheus_unreadable_document) {
	request_rec *r = oidc_test_request_get();
	metrics_subsystem_setup(r);

	r->args = "format=prometheus&reset=false";
	oidc_test_fault_arm("json_loads", 0, 1);
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	ck_assert_int_eq(oidc_test_fault_fired("json_loads"), 1);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "oidc_build_info{version=\"") != NULL, "body starts with [%.200s]", body);
	ck_assert_msg(_oidc_strstr(body, "oidc_metrics_flush_errors 0") != NULL, "body starts with [%.200s]", body);

	metrics_subsystem_teardown(r);
}
END_TEST

/*
 * the semaphores of the system are used up, so that the lock on the shared memory cannot be made: the metrics do
 * not start, and the cleanup of the process that follows a failed start finds the lock of the process not made.
 * With LogLevel trace1 it ended in a segmentation fault there. After it the metrics start as they do the first
 * time.
 */
START_TEST(test_metrics_fault_start_without_semaphores) {
	request_rec *r = oidc_test_request_get();
	const int level = r->server->log.level;
	enable_metrics_hook_data(r);

	oidc_test_fault_arm("apr_global_mutex_create", 0, 1);
	ck_assert_int_eq(oidc_metrics_post_config(r->server), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_global_mutex_create"), 1);
	r->server->log.level = APLOG_TRACE1;
	ck_assert_int_eq(oidc_metrics_cleanup(r->server), APR_SUCCESS);
	r->server->log.level = level;

	metrics_subsystem_setup(r);
	metrics_subsystem_teardown(r);
}
END_TEST
#endif

/* an out-of-bounds OIDC_METRICS_CACHE_JSON_MAX falls back to the default shm size */
START_TEST(test_metrics_shm_size_env_out_of_bounds) {
	request_rec *r = oidc_test_request_get();
	oidc_test_setenv(r->pool, "OIDC_METRICS_CACHE_JSON_MAX", "0");
	metrics_subsystem_setup(r);
	r->args = "format=status";
	ck_assert_int_eq(oidc_metrics_handle_request(r), OK);
	metrics_subsystem_teardown(r);
	oidc_test_unsetenv(r->pool, "OIDC_METRICS_CACHE_JSON_MAX");
}
END_TEST

/* without OIDCMetricsData nothing asks for the time and nothing is kept or added, also when the subsystem was never
 * set up; with it a timing starts at the time now */
START_TEST(test_metrics_timing_start_without_and_with_metrics) {
	request_rec *r = oidc_test_request_get();
	const oidc_cfg_t *cfg = oidc_test_cfg_get();

	ck_assert_msg(oidc_metrics_timing_start(cfg) == 0, "a timing started without OIDCMetricsData");
	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, 0);
	oidc_metrics_timing_request_start(r, cfg);
	oidc_test_log_start(APLOG_WARNING);
	oidc_metrics_timing_request_stop(r, cfg, OM_PROVIDER_TOKEN);
	ck_assert_str_eq(oidc_test_log_errors_stop(), "");

	metrics_subsystem_setup(r);
	const apr_time_t before = apr_time_now();
	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);
	ck_assert_msg((timing_start >= before) && (timing_start <= apr_time_now()),
		      "a timing did not start at the time now");
	metrics_subsystem_teardown(r);
}
END_TEST

/* a timer that was not started adds no sample */
START_TEST(test_metrics_timing_stop_without_start) {
	request_rec *r = oidc_test_request_get();
	const oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_json_t *json = NULL;
	e2e_metrics_setup_flushed(r);

	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, 0);
	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);
	ck_assert_msg(timing_start > 0, "a timing did not start with metrics switched on");
	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, timing_start);

	const char *body = metrics_json_wait_for(r, "\"provider.token\"", 5000);
	const oidc_json_t *timing = e2e_metrics_json_provider_token(r, body, &json);
	ck_assert_int_eq(oidc_json_integer_value(oidc_json_object_get(timing, "count")), 1);
	oidc_json_decref(json);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* the timing of a request over two of its hooks: a stop that no start went before adds nothing and says so, and
 * one after a start adds the time since as a sample; a timing of a class that is not collected is left out */
START_TEST(test_metrics_timing_request) {
	request_rec *r = oidc_test_request_get();
	const oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_json_t *json = NULL;
	e2e_metrics_setup_flushed(r);

	oidc_test_log_start(APLOG_WARNING);
	oidc_metrics_timing_request_stop(r, cfg, OM_PROVIDER_TOKEN);
	ck_assert_ptr_nonnull(_oidc_strstr(oidc_test_log_errors_stop(), "start timer was not found"));

	oidc_metrics_timing_request_start(r, cfg);
	/* "authn" is not one of the classes that the fixture collects */
	oidc_metrics_timing_request_stop(r, cfg, OM_AUTHN_REQUEST);
	oidc_metrics_timing_request_stop(r, cfg, OM_PROVIDER_TOKEN);

	const char *body = metrics_json_wait_for(r, "\"provider.token\"", 5000);
	const oidc_json_t *timing = e2e_metrics_json_provider_token(r, body, &json);
	ck_assert_int_eq(oidc_json_integer_value(oidc_json_object_get(timing, "count")), 1);
	ck_assert_ptr_null(_oidc_strstr(body, "\"authn."));
	oidc_json_decref(json);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

/* a negative elapsed time is discarded; a sum overflow resets the timing entry */
START_TEST(test_metrics_timing_negative_and_overflow) {
	request_rec *r = oidc_test_request_get();
	metrics_subsystem_setup(r);

	oidc_metrics_timing_add(r, OM_PROVIDER_TOKEN, -5);

	/* two huge samples: the second would overflow the jansson integer range and
	 * resets the entry instead */
	apr_time_t huge = APR_INT64_MAX / 2 + 10;
	oidc_metrics_timing_add(r, OM_PROVIDER_TOKEN, huge);
	oidc_metrics_timing_add(r, OM_PROVIDER_TOKEN, huge);

	metrics_subsystem_teardown(r);
}
END_TEST

/* staggered flush rounds: a counters-only round followed by a timings-only round, so
 * each flush finds the other family absent in the shm JSON; a status counter query
 * against the timings-only server section reports the bare OK */
START_TEST(test_metrics_flushed_staggered_families) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);

	/* round 1: counters only */
	OIDC_METRICS_COUNTER_INC(r, cfg, OM_PROVIDER_CONNECT_ERROR);
	ck_assert_ptr_nonnull(metrics_json_wait_for(r, "connect", 5000));

	/* round 2: timings only */
	const apr_time_t timing_start = oidc_metrics_timing_start(cfg);
	apr_sleep(apr_time_from_msec(1));
	oidc_metrics_timing_stop(r, cfg, OM_PROVIDER_TOKEN, timing_start);
	ck_assert_ptr_nonnull(metrics_json_wait_for(r, "token", 5000));

	e2e_metrics_teardown_flushed(r);
}
END_TEST

START_TEST(test_metrics_handle_request_flushed_status_unknown_counter) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	e2e_force_metrics_flush(r, cfg);

	/* a counter name that does not exist in the shm JSON: the find returns NULL,
	 * the handler returns the bare "OK\n" message (still rc=OK) */
	r->args = "format=status&server_name=www.example.com&counter=totally.bogus.counter";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

START_TEST(test_metrics_handle_request_flushed_status_unknown_server) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	e2e_metrics_setup_flushed(r);
	e2e_force_metrics_flush(r, cfg);

	/* server_name not present in the JSON: short-circuits via j_server==NULL */
	r->args = "format=status&server_name=other.host.example&counter=authn.request.error.url";
	int rc = oidc_metrics_handle_request(r);
	ck_assert_int_eq(rc, OK);

	e2e_metrics_teardown_flushed(r);
}
END_TEST

int main(void) {
	TCase *classname = tcase_create("classname");
	tcase_add_checked_fixture(classname, oidc_test_setup, oidc_test_teardown);
	tcase_add_test(classname, test_metrics_type_name2s);
	tcase_add_test(classname, test_metrics_is_valid_classname_known);
	tcase_add_test(classname, test_metrics_is_valid_classname_claim_wildcard);
	tcase_add_test(classname, test_metrics_is_valid_classname_unknown);
	tcase_add_test(classname, test_metrics_timing_table_order);
	tcase_add_test(classname, test_metrics_counter_names_unique);

	TCase *lifecycle = tcase_create("lifecycle");
	tcase_add_checked_fixture(lifecycle, oidc_test_setup, oidc_test_teardown);
	tcase_set_timeout(lifecycle, 30);
	tcase_add_test(lifecycle, test_metrics_handle_request_not_initialized);
	tcase_add_test(lifecycle, test_metrics_handle_request_no_format_default_prometheus);
	tcase_add_test(lifecycle, test_metrics_handle_request_format_json);
	tcase_add_test(lifecycle, test_metrics_handle_request_format_internal);
#ifndef _WIN32
	tcase_add_test(lifecycle, test_metrics_child_pool_cleanup_stops_and_flushes);
	tcase_add_test(lifecycle, test_metrics_thread_takes_no_signal);
#endif
	tcase_add_test(lifecycle, test_metrics_handle_request_format_status);
	tcase_add_test(lifecycle, test_metrics_readiness_not_collected);
	tcase_add_test(lifecycle, test_metrics_handle_request_format_unknown);
	tcase_add_test(lifecycle, test_metrics_handle_request_with_samples);
	tcase_add_test(lifecycle, test_metrics_timing_start_without_and_with_metrics);

	TCase *flushed = tcase_create("flushed");
	tcase_add_checked_fixture(flushed, oidc_test_setup, oidc_test_teardown);
	tcase_set_timeout(flushed, 60);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_prometheus);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_json);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_internal);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_status);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_status_counter_selector);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_status_counter_with_value);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_json_default_no_reset);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_reset_nested_counter);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_reset_timing);
	tcase_add_test(flushed, test_metrics_timing_stop_without_start);
	tcase_add_test(flushed, test_metrics_timing_request);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_counter_inc_twice_before_flush);
	tcase_add_test(flushed, test_metrics_flushed_twice_updates_entries);
	tcase_add_test(flushed, test_metrics_session_fallback_cookie_counts_saves_only);
	tcase_add_test(flushed, test_metrics_prometheus_escapes_claim_labels);
	tcase_add_test(flushed, test_metrics_histogram_boundary_inclusive);
	tcase_add_test(flushed, test_metrics_counter_mixed_default_and_values);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_status_unknown_counter);
	tcase_add_test(flushed, test_metrics_handle_request_flushed_status_unknown_server);
	tcase_add_test(flushed, test_metrics_flushed_gap_counters);
	tcase_add_test(flushed, test_metrics_cache_directive_bounds);
	tcase_add_test(flushed, test_metrics_flush_interval_directive);
	tcase_add_test(flushed, test_metrics_flush_errors_reported);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(flushed, test_metrics_fault_prometheus_unreadable_document);
	tcase_add_test(flushed, test_metrics_fault_start_without_semaphores);
#endif
	tcase_add_test(flushed, test_metrics_shm_size_env_out_of_bounds);
	tcase_add_test(flushed, test_metrics_timing_negative_and_overflow);
	tcase_add_test(flushed, test_metrics_flushed_staggered_families);

	Suite *s = suite_create("metrics");
	suite_add_tcase(s, classname);
	suite_add_tcase(s, lifecycle);
	suite_add_tcase(s, flushed);

	return oidc_test_suite_run(s);
}
