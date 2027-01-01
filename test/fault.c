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

/*
 * The wrappers behind fault.h. Each library function that a test can make fail is defined here, so that the
 * module's calls of it bind to this definition, which passes the call on to the library's own one unless the test
 * armed it. What a wrapper returns instead is what the function returns when the system fails it for real.
 */

/*
 * Nothing of this file without OIDC_TEST_FAULTS. Where fault injection cannot be had this file is not built at all,
 * and a build with the switch taken away (make -C test check CPPFLAGS=-UOIDC_TEST_FAULTS, a step of the build job
 * of the workflow) has to be that build: without the wrappers, and not only without the tests that arm them.
 */
#ifdef OIDC_TEST_FAULTS

/* RTLD_NEXT is a GNU extension of dlfcn.h: ask for it before any header includes that */
#define _GNU_SOURCE 1

#include "fault.h"

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <apr_file_io.h>
#include <apr_global_mutex.h>
#include <apr_shm.h>
#include <apr_thread_mutex.h>
#include <cjose/cjose.h>
#include <jansson.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#ifdef USE_ZLIB
#include <zlib.h>
#endif

#ifdef USE_LIBHIREDIS
#include <hiredis/hiredis.h>
#endif

/* how many functions can be armed at the same time */
#define OIDC_TEST_FAULT_MAX 8

typedef struct oidc_test_fault_t {
	const char *name;
	unsigned int skip;
	int times;
	unsigned int fired;
} oidc_test_fault_t;

static oidc_test_fault_t oidc_test_faults[OIDC_TEST_FAULT_MAX];

/* whether anything is armed at all: a wrapper has nothing to look up when nothing is, which is nearly always, and
 * all that a program pays that only links this file */
static int oidc_test_fault_any = 0;

static oidc_test_fault_t *oidc_test_fault_find(const char *name) {
	for (int i = 0; i < OIDC_TEST_FAULT_MAX; i++)
		if ((oidc_test_faults[i].name != NULL) && (strcmp(oidc_test_faults[i].name, name) == 0))
			return &oidc_test_faults[i];
	return NULL;
}

void oidc_test_fault_arm(const char *name, unsigned int skip, int times) {
	oidc_test_fault_t *f = oidc_test_fault_find(name);
	for (int i = 0; (f == NULL) && (i < OIDC_TEST_FAULT_MAX); i++)
		if (oidc_test_faults[i].name == NULL)
			f = &oidc_test_faults[i];
	if (f == NULL) {
		fprintf(stderr, "%s: more than %d functions armed at once\n", __func__, OIDC_TEST_FAULT_MAX);
		abort();
	}
	f->name = name;
	f->skip = skip;
	f->times = times;
	f->fired = 0;
	oidc_test_fault_any = 1;
}

unsigned int oidc_test_fault_fired(const char *name) {
	const oidc_test_fault_t *f = oidc_test_fault_find(name);
	return (f != NULL) ? f->fired : 0;
}

void oidc_test_fault_clear(void) {
	memset(oidc_test_faults, 0, sizeof(oidc_test_faults));
	oidc_test_fault_any = 0;
}

int oidc_test_fault_hit(const char *name) {
	oidc_test_fault_t *f = oidc_test_fault_find(name);
	if ((f == NULL) || (f->times == 0))
		return 0;
	if (f->skip > 0) {
		f->skip--;
		return 0;
	}
	if (f->times > 0)
		f->times--;
	f->fired++;
	return 1;
}

/* the address at which the test program, the module and the tests that is, is loaded */
static void *oidc_test_fault_ours = NULL;

/*
 * whether the call of "name" from "caller" is to fail: a library that calls a function of another one, as cjose
 * calls RAND_bytes, binds to the definition here as well, and what that library does when the call fails is not what
 * these tests are about; the caller is looked up only for a function that is armed
 */
static int oidc_test_fault_hit_from(const char *name, const void *caller) {
	Dl_info info;
	if ((oidc_test_fault_any == 0) || (oidc_test_fault_find(name) == NULL))
		return 0;
	if ((dladdr(caller, &info) == 0) || (info.dli_fbase != oidc_test_fault_ours))
		return 0;
	return oidc_test_fault_hit(name);
}

/*
 * define the wrapper "rtype name params": unless this call is to fail, in which case it does "fail", it calls the
 * library's definition with "args"; that definition is looked up once, before main(), in oidc_test_fault_init
 * below, so that no two threads of a test race to fill it in; never inlined, because its return address is what
 * tells who calls it: with link-time optimization a wrapper inlined into a test returned the address the test
 * returns to, in libcheck where that is a shared library, and the call was let through as a library's own
 */
#define OIDC_TEST_FAULT_WRAP(rtype, name, params, args, fail)                                                          \
	static rtype(*oidc_test_fault_next_##name) params = NULL;                                                      \
	__attribute__((noinline)) rtype name params {                                                                  \
		if (oidc_test_fault_hit_from(#name, __builtin_return_address(0))) {                                    \
			fail;                                                                                          \
		}                                                                                                      \
		return oidc_test_fault_next_##name args;                                                               \
	}

/* the system has no usable temporary directory */
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_temp_dir_get, (const char **temp_dir, apr_pool_t *p), (temp_dir, p),
		     return APR_EGENERAL)

/* the system's semaphores are used up, as semget(2) and sem_open(3) report it; where a process mutex is global the
 * apr_global_mutex functions are macros that name the process mutex ones, which the module's tests do not need */
#if !APR_PROC_MUTEX_IS_GLOBAL
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_global_mutex_create,
		     (apr_global_mutex_t * *mutex, const char *fname, apr_lockmech_e mech, apr_pool_t *pool),
		     (mutex, fname, mech, pool), return APR_ENOSPC)
/* a lock that fails is not taken; an unlock that fails does release the lock, or the rest of the test (and its
 * teardown, which takes it as well) would wait for it forever */
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_global_mutex_lock, (apr_global_mutex_t * mutex), (mutex), return APR_EINVAL)
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_global_mutex_unlock, (apr_global_mutex_t * mutex), (mutex),
		     (void)oidc_test_fault_next_apr_global_mutex_unlock(mutex);
		     return APR_EINVAL)
#endif

#if APR_HAS_THREADS
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_thread_mutex_create,
		     (apr_thread_mutex_t * *mutex, unsigned int flags, apr_pool_t *pool), (mutex, flags, pool),
		     return APR_ENOMEM)
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_thread_mutex_lock, (apr_thread_mutex_t * mutex), (mutex), return APR_EINVAL)
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_thread_mutex_unlock, (apr_thread_mutex_t * mutex), (mutex),
		     (void)oidc_test_fault_next_apr_thread_mutex_unlock(mutex);
		     return APR_EINVAL)
#endif

/* /dev/shm is full */
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_shm_create,
		     (apr_shm_t * *m, apr_size_t reqsize, const char *filename, apr_pool_t *pool),
		     (m, reqsize, filename, pool), return APR_ENOSPC)

/* a file that is not ours to open or remove, and a disk that fails to read or to write back on close */
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_file_open,
		     (apr_file_t * *newf, const char *fname, apr_int32_t flag, apr_fileperms_t perm, apr_pool_t *pool),
		     (newf, fname, flag, perm, pool), return APR_EACCES)
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_file_remove, (const char *path, apr_pool_t *pool), (path, pool),
		     return APR_EACCES)
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_file_info_get, (apr_finfo_t * finfo, apr_int32_t wanted, apr_file_t *thefile),
		     (finfo, wanted, thefile), return APR_FROM_OS_ERROR(EIO))
static apr_status_t oidc_test_fault_read_error(apr_size_t *bytes_read) {
	if (bytes_read != NULL)
		*bytes_read = 0;
	return APR_FROM_OS_ERROR(EIO);
}
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_file_read_full,
		     (apr_file_t * thefile, void *buf, apr_size_t nbytes, apr_size_t *bytes_read),
		     (thefile, buf, nbytes, bytes_read), return oidc_test_fault_read_error(bytes_read))
/* close(2) releases the descriptor also when it reports an error */
OIDC_TEST_FAULT_WRAP(apr_status_t, apr_file_close, (apr_file_t * file), (file),
		     (void)oidc_test_fault_next_apr_file_close(file);
		     return APR_FROM_OS_ERROR(EIO))

/* the random generator has no entropy, or is in an error state (a failed self-test of a FIPS provider) */
OIDC_TEST_FAULT_WRAP(int, RAND_bytes, (unsigned char *buf, int num), (buf, num), return 0)

/*
 * OpenSSL runs out of memory, or its provider has no implementation of what is asked for (a FIPS provider that does
 * not offer an algorithm): either way a NULL or a 0, with the reason on its error queue; only for OpenSSL 3, whose
 * declarations these follow (some of them have lost or gained a const since 1.1)
 */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
OIDC_TEST_FAULT_WRAP(EVP_MD_CTX *, EVP_MD_CTX_new, (void), (), return NULL)
OIDC_TEST_FAULT_WRAP(int, EVP_DigestInit_ex, (EVP_MD_CTX * ctx, const EVP_MD *type, ENGINE *impl), (ctx, type, impl),
		     return 0)
OIDC_TEST_FAULT_WRAP(int, EVP_DigestUpdate, (EVP_MD_CTX * ctx, const void *d, size_t cnt), (ctx, d, cnt), return 0)
OIDC_TEST_FAULT_WRAP(int, EVP_DigestFinal, (EVP_MD_CTX * ctx, unsigned char *md, unsigned int *s), (ctx, md, s),
		     return 0)
OIDC_TEST_FAULT_WRAP(BIO *, BIO_new, (const BIO_METHOD *type), (type), return NULL)
OIDC_TEST_FAULT_WRAP(BIO *, BIO_new_mem_buf, (const void *buf, int len), (buf, len), return NULL)
OIDC_TEST_FAULT_WRAP(int, PEM_write_bio_X509, (BIO * out, const X509 *x), (out, x), return 0)
OIDC_TEST_FAULT_WRAP(int, i2d_X509, (const X509 *a, unsigned char **out), (a, out), return -1)
OIDC_TEST_FAULT_WRAP(EVP_PKEY *, X509_get_pubkey, (X509 * x), (x), return NULL)
OIDC_TEST_FAULT_WRAP(int, EVP_PKEY_get_bn_param, (const EVP_PKEY *pkey, const char *key_name, BIGNUM **bn),
		     (pkey, key_name, bn), return 0)
OIDC_TEST_FAULT_WRAP(int, EVP_PKEY_get_utf8_string_param,
		     (const EVP_PKEY *pkey, const char *key_name, char *str, size_t max_buf_sz, size_t *out_sz),
		     (pkey, key_name, str, max_buf_sz, out_sz), return 0)
#endif

/* cjose runs out of memory: it says so in the error that the caller passes, when it passes one */
static void oidc_test_fault_cjose_error(cjose_err *err) {
	if (err == NULL)
		return;
	err->code = CJOSE_ERR_NO_MEMORY;
	err->message = "out of memory";
	err->function = "<fault>";
	err->file = __FILE__;
	err->line = __LINE__;
}

OIDC_TEST_FAULT_WRAP(bool, cjose_base64url_encode,
		     (const uint8_t *input, const size_t inlen, char **output, size_t *outlen, cjose_err *err),
		     (input, inlen, output, outlen, err), oidc_test_fault_cjose_error(err);
		     return false)
OIDC_TEST_FAULT_WRAP(bool, cjose_jwk_set_kid, (cjose_jwk_t * jwk, const char *kid, size_t len, cjose_err *err),
		     (jwk, kid, len, err), oidc_test_fault_cjose_error(err);
		     return false)
OIDC_TEST_FAULT_WRAP(cjose_jwk_t *, cjose_jwk_create_RSA_spec, (const cjose_jwk_rsa_keyspec *spec, cjose_err *err),
		     (spec, err), oidc_test_fault_cjose_error(err);
		     return NULL)
OIDC_TEST_FAULT_WRAP(cjose_jwk_t *, cjose_jwk_create_EC_spec, (const cjose_jwk_ec_keyspec *spec, cjose_err *err),
		     (spec, err), oidc_test_fault_cjose_error(err);
		     return NULL)
OIDC_TEST_FAULT_WRAP(cjose_jwk_t *, cjose_jwk_create_oct_spec, (const uint8_t *data, size_t len, cjose_err *err),
		     (data, len, err), oidc_test_fault_cjose_error(err);
		     return NULL)
OIDC_TEST_FAULT_WRAP(bool, cjose_jws_get_plaintext,
		     (const cjose_jws_t *jws, uint8_t **plaintext, size_t *plaintext_len, cjose_err *err),
		     (jws, plaintext, plaintext_len, err), oidc_test_fault_cjose_error(err);
		     return false)
OIDC_TEST_FAULT_WRAP(cjose_jwe_t *, cjose_jwe_encrypt,
		     (const cjose_jwk_t *jwk, cjose_header_t *header, const uint8_t *plaintext, size_t plaintext_len,
		      cjose_err *err),
		     (jwk, header, plaintext, plaintext_len, err), oidc_test_fault_cjose_error(err);
		     return NULL)
OIDC_TEST_FAULT_WRAP(char *, cjose_jwe_export, (cjose_jwe_t * jwe, cjose_err *err), (jwe, err),
		     oidc_test_fault_cjose_error(err);
		     return NULL)
OIDC_TEST_FAULT_WRAP(bool, cjose_jws_export, (cjose_jws_t * jws, const char **ser, cjose_err *err), (jws, ser, err),
		     oidc_test_fault_cjose_error(err);
		     return false)

/* Jansson runs out of memory */
static json_t *oidc_test_fault_json_error(json_error_t *error) {
	if (error != NULL) {
		memset(error, 0, sizeof(*error));
		snprintf(error->text, sizeof(error->text), "%s", "out of memory");
	}
	return NULL;
}

OIDC_TEST_FAULT_WRAP(json_t *, json_loads, (const char *input, size_t flags, json_error_t *error),
		     (input, flags, error), return oidc_test_fault_json_error(error))
OIDC_TEST_FAULT_WRAP(char *, json_dumps, (const json_t *json, size_t flags), (json, flags), return NULL)

#ifdef USE_ZLIB
/*
 * zlib runs out of memory for the state of a stream: as zlib does, fill in the allocator that the caller left out
 * and leave the state alone, so that a caller that ends a stream that never started ends whatever was in it
 */
static voidpf oidc_test_fault_zalloc(voidpf opaque, uInt items, uInt size) {
	return calloc(items, size);
}

static void oidc_test_fault_zfree(voidpf opaque, voidpf address) {
	free(address);
}

static int oidc_test_fault_zlib_error(z_streamp strm) {
	strm->msg = Z_NULL;
	if (strm->zalloc == Z_NULL) {
		strm->zalloc = oidc_test_fault_zalloc;
		strm->opaque = Z_NULL;
	}
	if (strm->zfree == Z_NULL)
		strm->zfree = oidc_test_fault_zfree;
	return Z_MEM_ERROR;
}

OIDC_TEST_FAULT_WRAP(int, deflateInit2_,
		     (z_streamp strm, int level, int method, int windowBits, int memLevel, int strategy,
		      const char *version, int stream_size),
		     (strm, level, method, windowBits, memLevel, strategy, version, stream_size),
		     return oidc_test_fault_zlib_error(strm))
/* the output does not fit, which deflate reports as an error when it is asked to finish */
OIDC_TEST_FAULT_WRAP(int, deflate, (z_streamp strm, int flush), (strm, flush), return Z_BUF_ERROR)
OIDC_TEST_FAULT_WRAP(int, inflateInit_, (z_streamp strm, const char *version, int stream_size),
		     (strm, version, stream_size), return oidc_test_fault_zlib_error(strm))
/* inflate allocates its window when it first writes output, and has no memory for it */
OIDC_TEST_FAULT_WRAP(int, inflate, (z_streamp strm, int flush), (strm, flush), return Z_MEM_ERROR)
#endif

#ifdef USE_LIBHIREDIS
/* setsockopt(2) fails on the connection, which hiredis records in the context as an I/O error */
static int oidc_test_fault_redis_error(redisContext *c) {
	c->err = REDIS_ERR_IO;
	snprintf(c->errstr, sizeof(c->errstr), "%s", strerror(EINVAL));
	return REDIS_ERR;
}

OIDC_TEST_FAULT_WRAP(int, redisEnableKeepAlive, (redisContext * c), (c), return oidc_test_fault_redis_error(c))
#if HIREDIS_MAJOR >= 1 && HIREDIS_MINOR >= 2
OIDC_TEST_FAULT_WRAP(int, redisEnableKeepAliveWithInterval, (redisContext * c, int interval), (c, interval),
		     return oidc_test_fault_redis_error(c))
#endif
OIDC_TEST_FAULT_WRAP(int, redisSetTimeout, (redisContext * c, const struct timeval tv), (c, tv),
		     return oidc_test_fault_redis_error(c))
#endif

/* store the library's definition of "name" in "next", through memcpy because C has no conversion of a void * into
 * a pointer to a function */
static void oidc_test_fault_resolve(const char *name, void *next, size_t len) {
	void *fn = dlsym(RTLD_NEXT, name);
	if (fn == NULL) {
		fprintf(stderr, "%s: no definition of %s after this one: %s\n", __func__, name, dlerror());
		abort();
	}
	memcpy(next, &fn, len);
}

#define OIDC_TEST_FAULT_RESOLVE(name)                                                                                  \
	oidc_test_fault_resolve(#name, &oidc_test_fault_next_##name, sizeof(oidc_test_fault_next_##name))

__attribute__((constructor)) static void oidc_test_fault_init(void) {
	Dl_info info;
	if (dladdr(&oidc_test_fault_ours, &info) == 0) {
		fprintf(stderr, "%s: cannot tell where this program is loaded: %s\n", __func__, dlerror());
		abort();
	}
	oidc_test_fault_ours = info.dli_fbase;

	OIDC_TEST_FAULT_RESOLVE(apr_temp_dir_get);
#if !APR_PROC_MUTEX_IS_GLOBAL
	OIDC_TEST_FAULT_RESOLVE(apr_global_mutex_create);
	OIDC_TEST_FAULT_RESOLVE(apr_global_mutex_lock);
	OIDC_TEST_FAULT_RESOLVE(apr_global_mutex_unlock);
#endif
#if APR_HAS_THREADS
	OIDC_TEST_FAULT_RESOLVE(apr_thread_mutex_create);
	OIDC_TEST_FAULT_RESOLVE(apr_thread_mutex_lock);
	OIDC_TEST_FAULT_RESOLVE(apr_thread_mutex_unlock);
#endif
	OIDC_TEST_FAULT_RESOLVE(apr_shm_create);
	OIDC_TEST_FAULT_RESOLVE(apr_file_open);
	OIDC_TEST_FAULT_RESOLVE(apr_file_remove);
	OIDC_TEST_FAULT_RESOLVE(apr_file_info_get);
	OIDC_TEST_FAULT_RESOLVE(apr_file_read_full);
	OIDC_TEST_FAULT_RESOLVE(apr_file_close);
	OIDC_TEST_FAULT_RESOLVE(RAND_bytes);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	OIDC_TEST_FAULT_RESOLVE(EVP_MD_CTX_new);
	OIDC_TEST_FAULT_RESOLVE(EVP_DigestInit_ex);
	OIDC_TEST_FAULT_RESOLVE(EVP_DigestUpdate);
	OIDC_TEST_FAULT_RESOLVE(EVP_DigestFinal);
	OIDC_TEST_FAULT_RESOLVE(BIO_new);
	OIDC_TEST_FAULT_RESOLVE(BIO_new_mem_buf);
	OIDC_TEST_FAULT_RESOLVE(PEM_write_bio_X509);
	OIDC_TEST_FAULT_RESOLVE(i2d_X509);
	OIDC_TEST_FAULT_RESOLVE(X509_get_pubkey);
	OIDC_TEST_FAULT_RESOLVE(EVP_PKEY_get_bn_param);
	OIDC_TEST_FAULT_RESOLVE(EVP_PKEY_get_utf8_string_param);
#endif
	OIDC_TEST_FAULT_RESOLVE(cjose_base64url_encode);
	OIDC_TEST_FAULT_RESOLVE(cjose_jwk_set_kid);
	OIDC_TEST_FAULT_RESOLVE(cjose_jwk_create_RSA_spec);
	OIDC_TEST_FAULT_RESOLVE(cjose_jwk_create_EC_spec);
	OIDC_TEST_FAULT_RESOLVE(cjose_jwk_create_oct_spec);
	OIDC_TEST_FAULT_RESOLVE(cjose_jws_get_plaintext);
	OIDC_TEST_FAULT_RESOLVE(cjose_jwe_encrypt);
	OIDC_TEST_FAULT_RESOLVE(cjose_jwe_export);
	OIDC_TEST_FAULT_RESOLVE(cjose_jws_export);
	OIDC_TEST_FAULT_RESOLVE(json_loads);
	OIDC_TEST_FAULT_RESOLVE(json_dumps);
#ifdef USE_ZLIB
	OIDC_TEST_FAULT_RESOLVE(deflateInit2_);
	OIDC_TEST_FAULT_RESOLVE(deflate);
	OIDC_TEST_FAULT_RESOLVE(inflateInit_);
	OIDC_TEST_FAULT_RESOLVE(inflate);
#endif
#ifdef USE_LIBHIREDIS
	OIDC_TEST_FAULT_RESOLVE(redisEnableKeepAlive);
#if HIREDIS_MAJOR >= 1 && HIREDIS_MINOR >= 2
	OIDC_TEST_FAULT_RESOLVE(redisEnableKeepAliveWithInterval);
#endif
	OIDC_TEST_FAULT_RESOLVE(redisSetTimeout);
#endif
}

#else

/* a translation unit has to declare something */
typedef int oidc_test_fault_none_t;

#endif /* OIDC_TEST_FAULTS */
