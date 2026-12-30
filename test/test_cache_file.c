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

#include "test_cache.h"

/* File-cache tests use a fresh temporary directory and the fixture's existing shared mutex. */

static oidc_cache_t *e2e_switch_to_file_backend(request_rec *r) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev = (oidc_cache_t *)cfg->cache.impl;
	cfg->cache.impl = &oidc_cache_file;

	char *tmpl = oidc_test_mkdtemp(r->pool, "oidc-test-cache");
	ck_assert_msg(tmpl != NULL, "could not create a temp dir for oidc-test-cache");
	cfg->cache.file_dir = tmpl;

	ck_assert_int_eq(oidc_cache_file.post_config(r->server->process->pconf, r->server), OK);
	return prev;
}

static void e2e_restore_cache_backend(oidc_cache_t *prev) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	cfg->cache.impl = prev;
}

START_TEST(test_cache_file_set_get_basic) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);

	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "file-k1", "file-v1", expiry), TRUE);

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "file-k1", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "file-v1");

	e2e_restore_cache_backend(prev);
}
END_TEST

START_TEST(test_cache_file_miss) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);

	char *value = NULL;
	/* a key that was never set must return TRUE with *value == NULL */
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "no-such-key", &value), TRUE);
	ck_assert_ptr_null(value);

	e2e_restore_cache_backend(prev);
}
END_TEST

START_TEST(test_cache_file_expired_entry_is_miss) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);

	/* set with an expiry already in the past => get must report a miss */
	apr_time_t past = apr_time_now() - apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "file-expired", "stale-value", past), TRUE);

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "file-expired", &value), TRUE);
	ck_assert_ptr_null(value);

	e2e_restore_cache_backend(prev);
}
END_TEST

START_TEST(test_cache_file_overwrite_and_delete) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);

	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "file-k2", "first-value", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "file-k2", "second-value", expiry), TRUE);
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "file-k2", &value), TRUE);
	ck_assert_str_eq(value, "second-value");

	/* setting NULL deletes the cache entry */
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "file-k2", NULL, 0), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "file-k2", &value), TRUE);
	ck_assert_ptr_null(value);

	e2e_restore_cache_backend(prev);
}
END_TEST

START_TEST(test_cache_file_default_tmp_dir) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev = (oidc_cache_t *)cfg->cache.impl;
	cfg->cache.impl = &oidc_cache_file;
	/* leave cache.file_dir NULL — post_config must pick a system tmp dir via apr_temp_dir_get */
	cfg->cache.file_dir = NULL;

	ck_assert_int_eq(oidc_cache_file.post_config(r->server->process->pconf, r->server), OK);
	ck_assert_ptr_nonnull(cfg->cache.file_dir);

	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_set(r, OIDC_CACHE_SECTION_SESSION, "file-default-dir", "ok", expiry), TRUE);
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_get(r, OIDC_CACHE_SECTION_SESSION, "file-default-dir", &value), TRUE);
	ck_assert_str_eq(value, "ok");

	cfg->cache.impl = prev;
}
END_TEST

/* Use raw file-cache operations so corruption tests can predict and modify the on-disk path. */
static char *e2e_file_cache_path(request_rec *r, const char *section, const char *key) {
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	return apr_psprintf(r->pool, "%s/mod-auth-openidc-%s-%s", cfg->cache.file_dir, section, key);
}

static void e2e_file_write_raw(request_rec *r, const char *path, const char *bytes, apr_size_t len) {
	apr_file_t *fd = NULL;
	apr_size_t written = 0;
	ck_assert_int_eq(apr_file_open(&fd, path, APR_FOPEN_WRITE | APR_FOPEN_CREATE | APR_FOPEN_TRUNCATE,
				       APR_FPROT_UREAD | APR_FPROT_UWRITE, r->pool),
			 APR_SUCCESS);
	ck_assert_int_eq(apr_file_write_full(fd, bytes, len, &written), APR_SUCCESS);
	apr_file_close(fd);
}

static void e2e_file_truncate(request_rec *r, const char *path, apr_off_t len) {
	apr_file_t *fd = NULL;
	ck_assert_int_eq(apr_file_open(&fd, path, APR_FOPEN_WRITE, APR_OS_DEFAULT, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_file_trunc(fd, len), APR_SUCCESS);
	apr_file_close(fd);
}

/*
 * a cache file that is shorter than what its header says must be reported as an error rather than
 * handed back as a short value: the caller would otherwise get a truncated session or state cookie
 */
START_TEST(test_cache_file_truncated_entry_is_an_error) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	const char *value_written = "0123456789";
	char *value = NULL;
	apr_finfo_t fi;
	apr_size_t header_len = 0;

	apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "trunc", value_written, expiry), TRUE);

	/* derive the header length from a real entry rather than from the (private) header struct,
	 * so this does not have to track its layout: the file is the header plus the NUL-terminated value */
	const char *path = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "trunc");
	ck_assert_int_eq(apr_stat(&fi, path, APR_FINFO_SIZE, r->pool), APR_SUCCESS);
	header_len = (apr_size_t)fi.size - (_oidc_strlen(value_written) + 1);
	ck_assert_int_gt((int)header_len, 0);

	/* the header survives but the value behind it is short */
	e2e_file_truncate(r, path, (apr_off_t)header_len + 1);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "trunc", &value), FALSE);

	/* the header itself is short */
	e2e_file_truncate(r, path, 2);
	value = NULL;
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "trunc", &value), FALSE);
	ck_assert_ptr_null(value);

	e2e_restore_cache_backend(prev);
}
END_TEST

START_TEST(test_cache_file_rejects_oversized_value_length) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	const char *path = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "oversized");
	struct {
		apr_size_t len;
		apr_time_t expire;
	} header = {
	    .len = (apr_size_t)(16 * 1024 * 1024 + 1),
	    .expire = apr_time_now() + apr_time_from_sec(60),
	};
	char *value = NULL;

	e2e_file_write_raw(r, path, (const char *)&header, sizeof(header));
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "oversized", &value), FALSE);
	ck_assert_ptr_null(value);

	e2e_restore_cache_backend(prev);
}
END_TEST

/* Expired reads leave the file for the cleaner, avoiding a race with atomic replacement. */
START_TEST(test_cache_file_expired_entry_left_for_cleaner) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	char *value = NULL;
	apr_finfo_t fi;

	/* keep a write from running a cleaning cycle underneath the assertions below */
	cfg->cache.file_clean_interval = 3600;

	apr_time_t past = apr_time_now() - apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "stale", "stale-value", past), TRUE);
	const char *path = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "stale");

	/* the read reports the miss it found ... */
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "stale", &value), TRUE);
	ck_assert_ptr_null(value);
	/* ... and leaves the file for the cleaning cycle */
	ck_assert_int_eq(apr_stat(&fi, path, APR_FINFO_TYPE, r->pool), APR_SUCCESS);

	/* the regression this pins: an entry freshly written for the same key survives, instead of
	 * being unlinked by the reader that had just found the previous one expired */
	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "stale", "fresh-value", future), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "stale", &value), TRUE);
	ck_assert_ptr_nonnull(value);
	ck_assert_str_eq(value, "fresh-value");

	e2e_restore_cache_backend(prev);
}
END_TEST

/*
 * the cleaning cycle walks the cache directory and has to cope with whatever else is in there:
 * an entry it cannot open, an entry whose header is unreadable, and files that are not its own
 */
#ifndef _WIN32
START_TEST(test_cache_file_clean_cycle_handles_junk) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	apr_finfo_t fi;

	/* clean on every write instead of once a minute */
	cfg->cache.file_clean_interval = 0;

	/* a directory is not a cache entry and must survive cleaning */
	const char *subdir = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "subdir");
	ck_assert_int_eq(apr_dir_make(subdir, APR_FPROT_OS_DEFAULT, r->pool), APR_SUCCESS);

	/* a dangling symlink, which is skipped as a non-regular entry rather than opened */
	const char *dangling = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "dangling");
	ck_assert_int_eq(symlink("/nonexistent/target", dangling), 0);

	/* a FIFO, which would block the cleaning cycle (and the request running it) forever in open() */
	const char *fifo = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "fifo");
	ck_assert_int_eq(mkfifo(fifo, 0600), 0);

	/* an entry too short to hold a header */
	const char *corrupt = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "corrupt");
	e2e_file_write_raw(r, corrupt, "xx", 2);

	/* and a file that is none of our business */
	const char *foreign = apr_psprintf(r->pool, "%s/not-ours.txt", cfg->cache.file_dir);
	e2e_file_write_raw(r, foreign, "leave me alone", 14);

	/* the first write into a fresh directory creates the "last cleaned" marker and runs a cycle */
	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "keep", "keep-value", future), TRUE);

	/* the unreadable entry is gone, the entry just written and the foreign file are not, and the
	 * directory is left alone rather than being reported as a corrupt entry and removed */
	ck_assert_int_ne(apr_stat(&fi, corrupt, APR_FINFO_TYPE, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_stat(&fi, foreign, APR_FINFO_TYPE, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_stat(&fi, subdir, APR_FINFO_TYPE, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_stat(&fi, fifo, APR_FINFO_TYPE, r->pool), APR_SUCCESS);
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "keep", &value), TRUE);
	ck_assert_str_eq(value, "keep-value");

	/* a second cycle, which unlike the first one runs with entries already in the directory: one
	 * still valid (kept) and one expired (removed) */
	ck_assert_int_eq(
	    oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "stale", "v", apr_time_now() - apr_time_from_sec(60)),
	    TRUE);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "keep2", "v2", future), TRUE);
	ck_assert_int_ne(
	    apr_stat(&fi, e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "stale"), APR_FINFO_TYPE, r->pool),
	    APR_SUCCESS);
	ck_assert_int_eq(
	    apr_stat(&fi, e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "keep"), APR_FINFO_TYPE, r->pool),
	    APR_SUCCESS);

	apr_file_remove(dangling, r->pool);
	apr_file_remove(fifo, r->pool);
	apr_dir_remove(subdir, r->pool);
	e2e_restore_cache_backend(prev);
}
END_TEST
#endif

/*
 * a cache directory that cannot be listed must not stop entries from being written: cleaning is
 * housekeeping, and its failure is logged rather than propagated
 */
#ifndef _WIN32
START_TEST(test_cache_file_clean_cycle_unreadable_dir) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);

	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "before", "v", future), TRUE);

	/* writable and searchable but not listable, so apr_dir_open fails while the write still works.
	 * NB: running as root defeats the mode bits, in which case this simply exercises a plain
	 * cleaning cycle instead of the failure -- it does not turn into a false failure */
	cfg->cache.file_clean_interval = 0;
	ck_assert_int_eq(apr_file_perms_set(cfg->cache.file_dir, APR_FPROT_UWRITE | APR_FPROT_UEXECUTE), APR_SUCCESS);
	apr_byte_t rv = oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "after", "v2", future);
	ck_assert_int_eq(
	    apr_file_perms_set(cfg->cache.file_dir, APR_FPROT_UREAD | APR_FPROT_UWRITE | APR_FPROT_UEXECUTE),
	    APR_SUCCESS);
	ck_assert_int_eq(rv, TRUE);

	char *value = NULL;
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "after", &value), TRUE);
	ck_assert_str_eq(value, "v2");

	e2e_restore_cache_backend(prev);
}
END_TEST
#endif

/*
 * a cache directory that does not exist: neither the "last cleaned" marker nor the entry itself
 * can be created, and the write has to report that rather than claim the entry was stored
 */
START_TEST(test_cache_file_missing_dir_fails_the_write) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);

	cfg->cache.file_dir = apr_psprintf(r->pool, "%s/does-not-exist", cfg->cache.file_dir);

	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "nowhere", "v", future), FALSE);

	/* reading from it is an ordinary miss, not an error */
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "nowhere", &value), TRUE);
	ck_assert_ptr_null(value);

	e2e_restore_cache_backend(prev);
}
END_TEST

/*
 * deleting an entry that is not there, and a write whose atomic rename into place cannot happen, and a delete that
 * cannot happen for the same reason
 */
START_TEST(test_cache_file_delete_missing_and_rename_failure) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	apr_finfo_t fi;

	/* deleting an entry that was never written reports success: the caller asked for it to be
	 * gone, and it is */
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "never-written", NULL, 0), TRUE);

	/* a non-empty directory sitting where the entry should go: the temporary file is written but
	 * cannot be renamed over it, and the partial file must not be left behind */
	const char *target = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "blocked");
	ck_assert_int_eq(apr_dir_make(target, APR_FPROT_OS_DEFAULT, r->pool), APR_SUCCESS);
	e2e_file_write_raw(r, apr_psprintf(r->pool, "%s/occupied", target), "x", 1);

	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "blocked", "v", future), FALSE);
	ck_assert_int_eq(apr_stat(&fi, target, APR_FINFO_TYPE, r->pool), APR_SUCCESS);

	/* nor can it be deleted, for root neither: a delete that leaves the entry in place fails, so that a logout or
	 * a revoke_session request does not report a session gone that is still there */
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "blocked", NULL, 0), FALSE);
	ck_assert_int_eq(apr_stat(&fi, target, APR_FINFO_TYPE, r->pool), APR_SUCCESS);

	apr_file_remove(apr_psprintf(r->pool, "%s/occupied", target), r->pool);
	apr_dir_remove(target, r->pool);
	e2e_restore_cache_backend(prev);
}
END_TEST

/*
 * a delete of an entry that a request is reading at that moment: the reader has the file open, the delete succeeds all
 * the same, and so does one more delete of it (a logout deletes its session more than once, and so may another
 * request). Windows used to keep a deleted file in its directory for as long as someone had it open, and to refuse a
 * second delete of it, and a failed delete is an error since it stopped reporting success for an entry that is still
 * there. Windows Server 2022 removes the name at once and passes this test; on a system that does not (an older
 * Windows, a filesystem other than NTFS) this test is what shows it
 */
START_TEST(test_cache_file_delete_while_a_reader_has_it_open) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	apr_file_t *reader = NULL;
	char *value = NULL;

	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "being-read", "v", future), TRUE);
	/* as the backend opens an entry to read it */
	ck_assert_int_eq(apr_file_open(&reader, e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "being-read"),
				       APR_FOPEN_READ | APR_FOPEN_BUFFERED, APR_OS_DEFAULT, r->pool),
			 APR_SUCCESS);

	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "being-read", NULL, 0), TRUE);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "being-read", NULL, 0), TRUE);

	/* gone for the next reader, and no obstacle to a new entry under that key */
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "being-read", &value), TRUE);
	ck_assert_ptr_null(value);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "being-read", "w", future), TRUE);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "being-read", &value), TRUE);
	ck_assert_str_eq(value, "w");

	ck_assert_int_eq(apr_file_close(reader), APR_SUCCESS);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "being-read", NULL, 0), TRUE);
	e2e_restore_cache_backend(prev);
}
END_TEST

/*
 * RLIMIT_FSIZE simulates a failed write. Ignore SIGXFSZ so the write fails instead of killing
 * the process; the set must fail and remove its partial temp file.
 */
#ifndef _WIN32
START_TEST(test_cache_file_short_write_fails_the_set) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	struct rlimit saved, tight;
	void (*saved_handler)(int) = NULL;
	apr_byte_t rv_header = TRUE, rv_value = TRUE;
	apr_byte_t limited = FALSE;
	apr_finfo_t fi;
	apr_size_t header_len = 0;
	const char *value_written = "0123456789";
	apr_time_t future = apr_time_now() + apr_time_from_sec(60);

	/* create the "last cleaned" marker while writing still works, so that the limit below only
	 * affects the entry being written, and measure the header from a real entry */
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "primer", value_written, future), TRUE);
	ck_assert_int_eq(
	    apr_stat(&fi, e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "primer"), APR_FINFO_SIZE, r->pool),
	    APR_SUCCESS);
	header_len = (apr_size_t)fi.size - (_oidc_strlen(value_written) + 1);

	ck_assert_int_eq(getrlimit(RLIMIT_FSIZE, &saved), 0);
	saved_handler = signal(SIGXFSZ, SIG_IGN);

	tight = saved;
	tight.rlim_cur = header_len / 2; /* the header write itself cannot complete */
	if (setrlimit(RLIMIT_FSIZE, &tight) == 0) {
		limited = TRUE;
		rv_header = oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "toobig-header", value_written, future);
		/* room for the header but not for the value behind it */
		tight.rlim_cur = header_len + 1;
		setrlimit(RLIMIT_FSIZE, &tight);
		rv_value = oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "toobig-value", value_written, future);
		setrlimit(RLIMIT_FSIZE, &saved);
	}
	signal(SIGXFSZ, saved_handler);

	/* asserted only once the limit is back: libcheck's CK_FORK=no mode (which the valgrind runs
	 * use) shares this process, so a failed assertion inside the limited region would leave the
	 * rest of the run unable to write */
	if (limited == FALSE)
		return;
	ck_assert_int_eq(rv_header, FALSE);
	ck_assert_int_eq(rv_value, FALSE);

	/* neither attempt stored anything readable, and neither left a temporary file behind */
	char *value = NULL;
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "toobig-header", &value), TRUE);
	ck_assert_ptr_null(value);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "toobig-value", &value), TRUE);
	ck_assert_ptr_null(value);

	e2e_restore_cache_backend(prev);
}
END_TEST
#endif

#ifdef OIDC_TEST_FAULTS
/* no temporary directory to keep the cache files in when none is configured */
START_TEST(test_cache_fault_file_no_temp_dir) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	char *prev = cfg->cache.file_dir;

	cfg->cache.file_dir = NULL;
	oidc_test_fault_arm("apr_temp_dir_get", 0, 1);
	ck_assert_int_eq(oidc_cache_file.post_config(r->server->process->pconf, r->server), HTTP_INTERNAL_SERVER_ERROR);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_temp_dir_get"), 1);

	cfg->cache.file_dir = prev;
}
END_TEST

/* a cache file that disappears after it was found is a miss, and one that cannot be read is an error */
START_TEST(test_cache_fault_file_get) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	char *value = NULL;

	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "entry", "the-value", future), TRUE);

	oidc_test_fault_arm("apr_file_open", 0, 1);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "entry", &value), TRUE);
	ck_assert_ptr_null(value);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_open"), 1);

	/* its size, its header, its value */
	oidc_test_fault_arm("apr_file_info_get", 0, 1);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "entry", &value), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_info_get"), 1);
	for (unsigned int skip = 0; skip <= 1; skip++) {
		oidc_test_fault_arm("apr_file_read_full", skip, 1);
		ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "entry", &value), FALSE);
		ck_assert_uint_eq(oidc_test_fault_fired("apr_file_read_full"), 1);
	}

	oidc_test_fault_clear();
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "entry", &value), TRUE);
	ck_assert_str_eq(value, "the-value");

	e2e_restore_cache_backend(prev);
}
END_TEST

/* the cleaning cycle and the write that runs it get past a "last cleaned" marker that fails to close, an entry that
 * cannot be opened and an entry that cannot be removed; the entries are left for the next cycle */
/* the number of files in the cache directory whose name ends in ".tmp": what a write leaves when it gives up */
static int e2e_file_cache_count_tmp(request_rec *r) {
	const oidc_cfg_t *cfg = oidc_test_cfg_get();
	apr_dir_t *dir = NULL;
	apr_finfo_t fi;
	int n = 0;
	ck_assert_int_eq(apr_dir_open(&dir, cfg->cache.file_dir, r->pool), APR_SUCCESS);
	while (apr_dir_read(&fi, APR_FINFO_NAME, dir) == APR_SUCCESS) {
		const size_t len = strlen(fi.name);
		if ((len > 4) && (strcmp(fi.name + len - 4, ".tmp") == 0))
			n++;
	}
	apr_dir_close(dir);
	return n;
}

/* a close that fails, as it does when a quota or a file server refuses what was written: the entry is not
 * replaced by a file that may be incomplete, and that file is not left behind */
START_TEST(test_cache_fault_file_close_fails) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	char *value = NULL;

	/* the first write creates the marker of the cleaning cycle, so that the next one closes its own file only */
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "kept", "old", future), TRUE);

	oidc_test_fault_arm("apr_file_close", 0, 1);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "kept", "new", future), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_close"), 1);
	ck_assert_int_eq(e2e_file_cache_count_tmp(r), 0);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, "kept", &value), TRUE);
	ck_assert_str_eq(value, "old");

	e2e_restore_cache_backend(prev);
}
END_TEST

/* an entry is deleted without drawing a random number, which only the name of a file to write to needs: a
 * logout does not fail for want of randomness */
START_TEST(test_cache_fault_file_delete_needs_no_randomness) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	apr_finfo_t fi;

	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "gone", "v", future), TRUE);

	/* a write does need one, and fails without */
	oidc_test_fault_arm("RAND_bytes", 0, -1);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "other", "v", future), FALSE);
	ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 1);

	/* the fault is still armed, and not reached */
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "gone", NULL, 0), TRUE);
	ck_assert_uint_eq(oidc_test_fault_fired("RAND_bytes"), 1);
	ck_assert_int_ne(
	    apr_stat(&fi, e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "gone"), APR_FINFO_TYPE, r->pool),
	    APR_SUCCESS);

	oidc_test_fault_clear();
	e2e_restore_cache_backend(prev);
}
END_TEST

START_TEST(test_cache_fault_file_clean_cycle) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	apr_time_t future = apr_time_now() + apr_time_from_sec(60);
	apr_finfo_t fi;

	cfg->cache.file_clean_interval = 0;

	/* the first write into the fresh directory creates the marker, and the first close is the marker's: its
	 * failure is logged and the write goes on; had it been the entry's close, the write would have failed
	 * (test_cache_fault_file_close_fails) */
	oidc_test_fault_arm("apr_file_close", 0, 1);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "first", "v", future), TRUE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_close"), 1);
	ck_assert_int_eq(apr_file_remove(e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "first"), r->pool),
			 APR_SUCCESS);

	/* an entry too short to hold a header, which a cycle removes, but which is the only entry it looks at */
	const char *corrupt = e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "corrupt");
	e2e_file_write_raw(r, corrupt, "xx", 2);

	oidc_test_fault_arm("apr_file_open", 0, 1);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "second", "v", future), TRUE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_open"), 1);
	ck_assert_int_eq(apr_stat(&fi, corrupt, APR_FINFO_TYPE, r->pool), APR_SUCCESS);
	ck_assert_int_eq(apr_file_remove(e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, "second"), r->pool),
			 APR_SUCCESS);

	oidc_test_fault_arm("apr_file_remove", 0, 1);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "third", "v", future), TRUE);
	ck_assert_uint_eq(oidc_test_fault_fired("apr_file_remove"), 1);
	ck_assert_int_eq(apr_stat(&fi, corrupt, APR_FINFO_TYPE, r->pool), APR_SUCCESS);

	/* the next cycle that can, removes it */
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, "fourth", "v", future), TRUE);
	ck_assert_int_ne(apr_stat(&fi, corrupt, APR_FINFO_TYPE, r->pool), APR_SUCCESS);

	e2e_restore_cache_backend(prev);
}
END_TEST
#endif

/* a key of a number of characters that are not encoded in the name of a file, ending in the given one */
static char *e2e_file_long_key(request_rec *r, apr_size_t len, char last) {
	char *key = apr_pcalloc(r->pool, len + 1);
	memset(key, 'k', len);
	key[len - 1] = last;
	return key;
}

/*
 * a key that makes a name that is too long for a file. That takes OIDCCacheEncrypt Off, since a key is the hash
 * of itself and the passphrase otherwise: an access token of a few hundred characters, a URL with many characters
 * that are encoded. Such an entry could not be written, so it was looked up at the provider with every request.
 * It is stored under the hash of its key now; the other names are what they were.
 */
START_TEST(test_cache_file_key_over_the_file_name_limit) {
	request_rec *r = oidc_test_request_get();
	oidc_cache_t *prev = e2e_switch_to_file_backend(r);
	const apr_time_t expiry = apr_time_now() + apr_time_from_sec(60);
	apr_finfo_t fi;
	char *value = NULL;

	/* two keys of 300 characters that differ in the last one only */
	const char *key1 = e2e_file_long_key(r, 300, '1');
	const char *key2 = e2e_file_long_key(r, 300, '2');
	ck_assert_msg(oidc_cache_file.set(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key1, "v1", expiry) == TRUE,
		      "an entry with a key of 300 characters could not be stored");
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key2, "v2", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key1, &value), TRUE);
	ck_assert_str_eq(value, "v1");
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key2, &value), TRUE);
	ck_assert_str_eq(value, "v2");

	/* replaced and removed as any other */
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key1, "v1b", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key1, &value), TRUE);
	ck_assert_str_eq(value, "v1b");
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key1, NULL, 0), TRUE);
	value = NULL;
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key1, &value), TRUE);
	ck_assert_ptr_null(value);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_ACCESS_TOKEN, key2, &value), TRUE);
	ck_assert_str_eq(value, "v2");

	/* a key of 90 characters that take three each in the name */
	char *slashes = e2e_file_long_key(r, 90, '/');
	memset(slashes, '/', 90);
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_JWKS, slashes, "v3", expiry), TRUE);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_JWKS, slashes, &value), TRUE);
	ck_assert_str_eq(value, "v3");

	/* the longest key that fits has the name that it had: the name is "mod-auth-openidc-", the section, "-" and
	 * the key, 19 characters and the key, and the file that the entry is written to has 21 more (a ".", 16
	 * random characters and ".tmp") */
	const char *fits = e2e_file_long_key(r, 255 - 21 - 19, 'f');
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, fits, "v4", expiry), TRUE);
	ck_assert_int_eq(
	    apr_stat(&fi, e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, fits), APR_FINFO_TYPE, r->pool),
	    APR_SUCCESS);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, fits, &value), TRUE);
	ck_assert_str_eq(value, "v4");

	/* one character more does not, and is found all the same */
	const char *over = e2e_file_long_key(r, 255 - 21 - 19 + 1, 'o');
	ck_assert_int_eq(oidc_cache_file.set(r, OIDC_CACHE_SECTION_SESSION, over, "v5", expiry), TRUE);
	ck_assert_int_ne(
	    apr_stat(&fi, e2e_file_cache_path(r, OIDC_CACHE_SECTION_SESSION, over), APR_FINFO_TYPE, r->pool),
	    APR_SUCCESS);
	ck_assert_int_eq(oidc_cache_file.get(r, OIDC_CACHE_SECTION_SESSION, over, &value), TRUE);
	ck_assert_str_eq(value, "v5");

	e2e_restore_cache_backend(prev);
}
END_TEST

void oidc_test_cache_file(Suite *s) {
	TCase *file = oidc_test_tcase(s, "file", 0);
	tcase_add_test(file, test_cache_file_set_get_basic);
	tcase_add_test(file, test_cache_file_miss);
	tcase_add_test(file, test_cache_file_expired_entry_is_miss);
	tcase_add_test(file, test_cache_file_overwrite_and_delete);
	tcase_add_test(file, test_cache_file_default_tmp_dir);
	tcase_add_test(file, test_cache_file_truncated_entry_is_an_error);
	tcase_add_test(file, test_cache_file_rejects_oversized_value_length);
	tcase_add_test(file, test_cache_file_expired_entry_left_for_cleaner);
#ifndef _WIN32
	tcase_add_test(file, test_cache_file_clean_cycle_handles_junk);
#endif
#ifndef _WIN32
	tcase_add_test(file, test_cache_file_clean_cycle_unreadable_dir);
#endif
	tcase_add_test(file, test_cache_file_missing_dir_fails_the_write);
	tcase_add_test(file, test_cache_file_delete_missing_and_rename_failure);
	tcase_add_test(file, test_cache_file_delete_while_a_reader_has_it_open);
	tcase_add_test(file, test_cache_file_key_over_the_file_name_limit);
#ifndef _WIN32
	tcase_add_test(file, test_cache_file_short_write_fails_the_set);
#endif
#ifdef OIDC_TEST_FAULTS
	tcase_add_test(file, test_cache_fault_file_no_temp_dir);
	tcase_add_test(file, test_cache_fault_file_get);
	tcase_add_test(file, test_cache_fault_file_close_fails);
	tcase_add_test(file, test_cache_fault_file_delete_needs_no_randomness);
	tcase_add_test(file, test_cache_fault_file_clean_cycle);
#endif
}
