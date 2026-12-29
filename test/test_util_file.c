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

START_TEST(test_util_file) {
	request_rec *r = oidc_test_request_get();
	const char *dir = NULL;
	char *path = NULL;
	apr_byte_t rc = FALSE;
	char *text = NULL, *read = NULL;

	apr_temp_dir_get(&dir, r->pool);
	path = apr_psprintf(r->pool, "%s/test.tmp", dir);

	oidc_util_rand_str(r, &text, 32);
	// write directory instead of file
	rc = oidc_util_file_write(r, dir, text);
	ck_assert_msg(rc == FALSE, "oidc_util_file_write returned TRUE");

	rc = oidc_util_file_write(r, path, text);
	ck_assert_msg(rc == TRUE, "oidc_util_file_write returned FALSE");

	// read no- existing file
	rc = oidc_util_file_read(r, apr_psprintf(r->pool, "%s/bogus.tmp", dir), r->pool, &read);
	ck_assert_msg(rc == FALSE, "oidc_util_file_read returned TRUE");

	// read directory instead of file
	rc = oidc_util_file_read(r, dir, r->pool, &read);
	ck_assert_msg(rc == FALSE, "oidc_util_file_read returned TRUE");

	rc = oidc_util_file_read(r, path, r->pool, &read);
	ck_assert_msg(rc == TRUE, "oidc_util_file_read returned FALSE");
	ck_assert_ptr_nonnull(read);
	ck_assert_str_eq(read, text);
}
END_TEST

/* Accept symlinks to regular config files, but reject directory and dangling targets. */
#ifndef _WIN32
START_TEST(test_util_file_read_symlink) {
	request_rec *r = oidc_test_request_get();
	const char *dir = NULL;
	char *target = NULL, *link_path = NULL, *dir_link = NULL, *dangling = NULL, *read = NULL;

	apr_temp_dir_get(&dir, r->pool);
	target = apr_psprintf(r->pool, "%s/test-symlink-target.tmp", dir);
	ck_assert_int_eq(oidc_util_file_write(r, target, "linked-content"), TRUE);

	link_path = apr_psprintf(r->pool, "%s/test-symlink.tmp", dir);
	unlink(link_path); /* in case a previous run left it behind */
	ck_assert_int_eq(symlink(target, link_path), 0);
	ck_assert_int_eq(oidc_util_file_read(r, link_path, r->pool, &read), TRUE);
	ck_assert_ptr_nonnull(read);
	ck_assert_str_eq(read, "linked-content");

	/* a symlink to a directory is not a regular file however you look at it */
	dir_link = apr_psprintf(r->pool, "%s/test-symlink-dir.tmp", dir);
	unlink(dir_link);
	ck_assert_int_eq(symlink(dir, dir_link), 0);
	read = NULL;
	ck_assert_int_eq(oidc_util_file_read(r, dir_link, r->pool, &read), FALSE);
	ck_assert_ptr_null(read);

	/* and a dangling one reads as absent */
	dangling = apr_psprintf(r->pool, "%s/test-symlink-dangling.tmp", dir);
	unlink(dangling);
	ck_assert_int_eq(symlink(apr_psprintf(r->pool, "%s/test-symlink-nonexistent", dir), dangling), 0);
	read = NULL;
	ck_assert_int_eq(oidc_util_file_read(r, dangling, r->pool, &read), FALSE);
	ck_assert_ptr_null(read);

	unlink(link_path);
	unlink(dir_link);
	unlink(dangling);
	apr_file_remove(target, r->pool);
}
END_TEST
#endif

/* Exhaust descriptors so stat succeeds but open fails with EMFILE, even when tests run as root. */
#ifndef _WIN32
START_TEST(test_util_file_read_open_fails_after_stat) {
	request_rec *r = oidc_test_request_get();
	const char *dir = NULL;
	char *path = NULL;
	char *read = NULL;
	apr_byte_t rc;
	struct rlimit rl_orig, rl_low;

	apr_temp_dir_get(&dir, r->pool);
	path = apr_psprintf(r->pool, "%s/test-emfile.tmp", dir);
	ck_assert_int_eq(oidc_util_file_write(r, path, "content"), TRUE);

	int probe_fd = open("/dev/null", O_RDONLY);
	ck_assert_int_ge(probe_fd, 0);
	close(probe_fd);

	ck_assert_int_eq(getrlimit(RLIMIT_NOFILE, &rl_orig), 0);
	rl_low.rlim_cur = probe_fd;
	rl_low.rlim_max = rl_orig.rlim_max;
	ck_assert_int_eq(setrlimit(RLIMIT_NOFILE, &rl_low), 0);

	rc = oidc_util_file_read(r, path, r->pool, &read);

	/* restore before asserting, so a failed assertion cannot starve the rest of the suite of fds */
	ck_assert_int_eq(setrlimit(RLIMIT_NOFILE, &rl_orig), 0);

	ck_assert_int_eq(rc, FALSE);
	ck_assert_ptr_null(read);

	apr_file_remove(path, r->pool);
}
END_TEST
#endif

/* a file larger than OIDC_UTIL_FILE_SIZE_MAX (16MB) is rejected before its contents are read; a
 * sparse file (seek past the cap, write one byte) gets it reported as that large without actually
 * writing 16MB to disk */
START_TEST(test_util_file_read_too_large) {
	request_rec *r = oidc_test_request_get();
	const char *dir = NULL;
	char *path = NULL;
	char *read = NULL;
	apr_file_t *fd = NULL;
	apr_off_t offset = (apr_off_t)(16 * 1024 * 1024) + 1;
	apr_size_t nbytes = 1;

	apr_temp_dir_get(&dir, r->pool);
	path = apr_psprintf(r->pool, "%s/test-too-large.tmp", dir);

	ck_assert_int_eq(
	    apr_file_open(&fd, path, APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE, APR_OS_DEFAULT, r->pool),
	    APR_SUCCESS);
	ck_assert_int_eq(apr_file_seek(fd, APR_SET, &offset), APR_SUCCESS);
	ck_assert_int_eq(apr_file_write(fd, "x", &nbytes), APR_SUCCESS);
	apr_file_close(fd);

	ck_assert_int_eq(oidc_util_file_read(r, path, r->pool, &read), FALSE);
	ck_assert_ptr_null(read);

	apr_file_remove(path, r->pool);
}
END_TEST

/*
 * a message is logged as the module's, also by the files that need nothing of the configuration: one that does
 * not tell the server which module it is from has no module name in the error log, and whether it is written is
 * decided by the server's log level and not by the one in "LogLevel auth_openidc:<level>"
 */
START_TEST(test_util_log_names_the_module) {
	request_rec *r = oidc_test_request_get();
	char *result = NULL;
	oidc_json_t *json = NULL;
	unsigned int logged = 0;
	unsigned int before = 0;
	unsigned int unnamed = 0;

	/* util/file.c */
	oidc_test_log_count(&before, &unnamed);
	ck_assert_int_eq(oidc_util_file_read(r, "/nonexistent/file", r->pool, &result), FALSE);
	oidc_test_log_count(&logged, &unnamed);
	ck_assert_uint_gt(logged, before);
	ck_assert_uint_eq(unnamed, 0);

	/* json.c */
	before = logged;
	ck_assert_int_eq(oidc_json_decode_object(r, "{", &json), FALSE);
	oidc_test_log_count(&logged, &unnamed);
	ck_assert_uint_gt(logged, before);
	ck_assert_uint_eq(unnamed, 0);

	/* jose/jwt.c */
	before = logged;
	ck_assert_ptr_null(oidc_jose_jwt_header_peek(r, "no-dot-in-here", NULL, NULL, NULL));
	oidc_test_log_count(&logged, &unnamed);
	ck_assert_uint_gt(logged, before);
	ck_assert_uint_eq(unnamed, 0);
}
END_TEST

/* oidc_util_file_read_server is the server-scoped (no request_rec) twin of oidc_util_file_read,
 * used at startup where there is no request yet; nothing in this (open-source) module calls it --
 * only the commercial license check does -- so exercise all four outcomes directly */
START_TEST(test_util_file_read_server) {
	request_rec *r = oidc_test_request_get();
	const char *dir = NULL;
	char *path = NULL;
	char *read = NULL;
	apr_file_t *fd = NULL;
	apr_off_t offset = (apr_off_t)(16 * 1024 * 1024) + 1;
	apr_size_t nbytes = 1;

	apr_temp_dir_get(&dir, r->pool);

	/* OK */
	path = apr_psprintf(r->pool, "%s/test-server-ok.tmp", dir);
	ck_assert_int_eq(oidc_util_file_write(r, path, "server-scoped"), TRUE);
	ck_assert_int_eq(oidc_util_file_read_server(r->server, path, r->pool, &read), TRUE);
	ck_assert_str_eq(read, "server-scoped");
	apr_file_remove(path, r->pool);

	/* NOT_FOUND */
	read = NULL;
	ck_assert_int_eq(
	    oidc_util_file_read_server(r->server, apr_psprintf(r->pool, "%s/bogus-server.tmp", dir), r->pool, &read),
	    FALSE);
	ck_assert_ptr_null(read);

	/* NOT_REGULAR: a directory */
	read = NULL;
	ck_assert_int_eq(oidc_util_file_read_server(r->server, dir, r->pool, &read), FALSE);
	ck_assert_ptr_null(read);

	/* the default/error arm (IO_ERROR): the same oversized-file trick as above */
	path = apr_psprintf(r->pool, "%s/test-server-too-large.tmp", dir);
	ck_assert_int_eq(
	    apr_file_open(&fd, path, APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE, APR_OS_DEFAULT, r->pool),
	    APR_SUCCESS);
	ck_assert_int_eq(apr_file_seek(fd, APR_SET, &offset), APR_SUCCESS);
	ck_assert_int_eq(apr_file_write(fd, "x", &nbytes), APR_SUCCESS);
	apr_file_close(fd);
	read = NULL;
	ck_assert_int_eq(oidc_util_file_read_server(r->server, path, r->pool, &read), FALSE);
	ck_assert_ptr_null(read);
	apr_file_remove(path, r->pool);
}
END_TEST

/* A failed final rename must not leave its temporary file behind. */
START_TEST(test_util_file_write_rename_fails) {
	request_rec *r = oidc_test_request_get();
	const char *dir = NULL;
	char *target_dir = NULL;
	apr_dir_t *d = NULL;
	apr_finfo_t fi;
	int count = 0;

	apr_temp_dir_get(&dir, r->pool);
	target_dir = apr_psprintf(r->pool, "%s/test-rename-target-dir", dir);
	apr_dir_remove(target_dir, r->pool); /* in case a previous run left it behind */
	ck_assert_int_eq(apr_dir_make(target_dir, APR_OS_DEFAULT, r->pool), APR_SUCCESS);

	ck_assert_int_eq(oidc_util_file_write(r, target_dir, "data"), FALSE);

	/* the directory itself must still be there, and empty: the tmp file failed to replace it and
	 * must have been cleaned up rather than left behind alongside it */
	ck_assert_int_eq(apr_stat(&fi, target_dir, APR_FINFO_TYPE, r->pool), APR_SUCCESS);
	ck_assert_int_eq(fi.filetype, APR_DIR);

	ck_assert_int_eq(apr_dir_open(&d, target_dir, r->pool), APR_SUCCESS);
	while (apr_dir_read(&fi, APR_FINFO_NAME, d) == APR_SUCCESS) {
		if ((_oidc_strcmp(fi.name, ".") == 0) || (_oidc_strcmp(fi.name, "..") == 0))
			continue;
		count++;
	}
	apr_dir_close(d);
	ck_assert_int_eq(count, 0);

	apr_dir_remove(target_dir, r->pool);
}
END_TEST

/* apr_file_write_full surfaces a hard error (rather than a silent short write) as soon as the
 * underlying write(2) cannot make progress; RLIMIT_FSIZE, with SIGXFSZ ignored so the process is
 * not killed, gets there deterministically once the cap is exceeded, without needing a full disk */
#ifndef _WIN32
START_TEST(test_util_file_write_hard_failure) {
	request_rec *r = oidc_test_request_get();
	const char *dir = NULL;
	char *path = NULL;
	apr_byte_t rc;
	apr_finfo_t fi;
	struct rlimit rl_orig, rl_low;
	void (*prev_handler)(int);
	int gr, sr_low, sr_restore;

	apr_temp_dir_get(&dir, r->pool);
	path = apr_psprintf(r->pool, "%s/test-write-hard-failure.tmp", dir);
	apr_file_remove(path, r->pool); /* in case a previous run left it behind */

	/* No ck_assert may run while RLIMIT_FSIZE is capped: libcheck's fork mode writes each result
	 * as it is recorded, and on older libcheck (el7's 0.9.9) that internal write is itself subject
	 * to the 4-byte cap, fails with EFBIG and takes the child down before the body finishes
	 * ("Early exit with return value 2"). So capture the rlimit calls' returns, do the write,
	 * restore the limit, and only then assert -- which also keeps a failed assertion from leaving
	 * the rest of the suite capped. */
	prev_handler = signal(SIGXFSZ, SIG_IGN);
	gr = getrlimit(RLIMIT_FSIZE, &rl_orig);
	rl_low.rlim_cur = 4;
	rl_low.rlim_max = rl_orig.rlim_max;
	sr_low = setrlimit(RLIMIT_FSIZE, &rl_low);

	rc = oidc_util_file_write(r, path, "this string is longer than the 4-byte cap above");

	sr_restore = setrlimit(RLIMIT_FSIZE, &rl_orig);
	signal(SIGXFSZ, prev_handler);

	ck_assert_int_eq(gr, 0);
	ck_assert_int_eq(sr_low, 0);
	ck_assert_int_eq(sr_restore, 0);
	ck_assert_int_eq(rc, FALSE);
	/* the write failed before the rename, so the destination must not exist either */
	ck_assert_int_ne(apr_stat(&fi, path, APR_FINFO_TYPE, r->pool), APR_SUCCESS);
}
END_TEST
#endif

#ifdef OIDC_TEST_FAULTS
/*
 * A wrapper tells by its return address who calls it (fault.c). A call of one that is the last thing a function
 * does is compiled as a jump, unless the compiler is told not to, and then that address is the one that the
 * function itself returns to: the C library's here, which calls the function back, so that the call would be let
 * through as a library's own. The test programs are compiled with -fno-optimize-sibling-calls for that reason
 * (test/Makefile.am), and this holds the build to it.
 */
static apr_pool_t *test_util_fault_tail_pool = NULL;

static int test_util_fault_tail_compare(const void *a, const void *b) {
	return apr_file_remove(*(const char *const *)a, test_util_fault_tail_pool);
}

START_TEST(test_util_fault_tail_call) {
	const char *paths[] = {"/nonexistent/a", "/nonexistent/b"};
	test_util_fault_tail_pool = oidc_test_pool_get();
	oidc_test_fault_arm("apr_file_remove", 0, 1);
	qsort(paths, 2, sizeof(const char *), test_util_fault_tail_compare);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_remove"), 1);
}
END_TEST

/* a file that is there but cannot be read: neither its size nor its contents */
START_TEST(test_util_fault_file_read) {
	request_rec *r = oidc_test_request_get();
	const char *dir = NULL;
	char *read = NULL;

	ck_assert_int_eq(apr_temp_dir_get(&dir, r->pool), APR_SUCCESS);
	const char *path = apr_psprintf(r->pool, "%s/test-fault-%" APR_TIME_T_FMT ".tmp", dir, apr_time_now());
	ck_assert_int_eq(oidc_util_file_write(r, path, "contents"), TRUE);

	oidc_test_fault_arm("apr_file_info_get", 0, 1);
	ck_assert_int_eq(oidc_util_file_read(r, path, r->pool, &read), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_info_get"), 1);
	oidc_test_fault_arm("apr_file_read_full", 0, 1);
	ck_assert_int_eq(oidc_util_file_read(r, path, r->pool, &read), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_read_full"), 1);

	oidc_test_fault_clear();
	ck_assert_int_eq(oidc_util_file_read(r, path, r->pool, &read), TRUE);
	ck_assert_str_eq(read, "contents");
	apr_file_remove(path, r->pool);
}
END_TEST

/* without randomness no random value is made up out of whatever the buffer held */
START_TEST(test_util_fault_no_randomness) {
	request_rec *r = oidc_test_request_get();
	unsigned char buf[16];
	char *str = NULL;

	oidc_test_fault_arm("RAND_bytes", 0, -1);
	ck_assert_int_eq(oidc_util_rand_bytes(buf, sizeof(buf)), FALSE);
	ck_assert_int_eq(oidc_util_rand_str(r, &str, 16), FALSE);
	ck_assert_ptr_null(str);
	ck_assert_ptr_null(oidc_util_rand_hex_str(r, r->pool, 16));
	ck_assert_ptr_null(oidc_util_rand_hex_str(NULL, r->pool, 16));
	ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 4);
	/* not left armed for the teardown, which runs before the next test's setup disarms it */
	oidc_test_fault_clear();
}
END_TEST
#endif

void oidc_test_util_file(Suite *s) {
	TCase *c = oidc_test_tcase(s, "file", 0);
	tcase_add_test(c, test_util_file);
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(c, test_util_fault_tail_call);
	tcase_add_test(c, test_util_fault_file_read);
	tcase_add_test(c, test_util_fault_no_randomness);
#endif
#ifndef _WIN32
	tcase_add_test(c, test_util_file_read_symlink);
#endif
#ifndef _WIN32
	tcase_add_test(c, test_util_file_read_open_fails_after_stat);
#endif
	tcase_add_test(c, test_util_file_read_too_large);
	tcase_add_test(c, test_util_file_read_server);
	tcase_add_test(c, test_util_log_names_the_module);
	tcase_add_test(c, test_util_file_write_rename_fails);
#ifndef _WIN32
	tcase_add_test(c, test_util_file_write_hard_failure);
#endif
}
