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
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

/*
 * Plaintext HTTP/1.0 loopback fixture used by the Check-based unit tests to
 * drive `oidc_http_get/post_form/post_json` end-to-end without depending on a
 * network service. The server binds to 127.0.0.1 on a kernel-assigned free
 * port and serves one connection per scripted response, in order, capturing
 * each request; with a single response it accepts one connection and exits.
 * Serving a sequence (oidc_test_http_server_start_seq) enables multi-request
 * flows such as a 401-then-retry or refresh-then-userinfo exchange.
 *
 * Typical usage in a test:
 *
 *     oidc_test_http_response_t resp = {.status_code = 200,
 *                                       .content_type = "application/json",
 *                                       .body = "{}"};
 *     oidc_test_http_server_t *srv = oidc_test_http_server_start(pool, &resp);
 *     // drive oidc_http_get(...) against oidc_test_http_server_url(srv, pool)
 *     const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
 *     // assert on cap->method, cap->path, cap->headers, cap->body
 *     oidc_test_http_server_stop(srv);
 *
 * oidc_test_http_server_start_tls serves the same over TLS, for the requests that the module sends to an https URL
 * only (WebFinger); the client has to be told not to validate the server's certificate, which is self-signed.
 */

#ifndef _MOD_AUTH_OPENIDC_TEST_HTTP_SERVER_H_
#define _MOD_AUTH_OPENIDC_TEST_HTTP_SERVER_H_

#include <apr_pools.h>
#include <apr_tables.h>

typedef struct oidc_test_http_response_t {
	int status_code;	    /* e.g. 200, 404 */
	const char *content_type;   /* nullable; if set, emitted as Content-Type response header */
	const char *body;	    /* nullable response body (treated as 0-length when NULL) */
	apr_table_t *extra_headers; /* nullable; emitted as additional response headers */
	/* number of bytes that Content-Length announces on top of the body: the connection is closed without sending
	 * them, so that the client sees a transfer that broke off */
	apr_size_t missing;
	/* nullable; called in the server thread once the request has been read and before this response is sent,
	 * i.e. while the client blocks on it: lets a test change shared state (e.g. the cache) "during" the request;
	 * it must not allocate from a pool that the client thread uses */
	void (*on_request)(void *data);
	void *on_request_data;
} oidc_test_http_response_t;

typedef struct oidc_test_http_captured_t {
	char *method;	      /* "GET", "POST", ... */
	char *path;	      /* request-target, e.g. "/p?a=1" */
	apr_table_t *headers; /* request headers, name preserved */
	char *body;	      /* request body bytes (may be NULL) */
	apr_size_t body_len;  /* length of body in bytes */
} oidc_test_http_captured_t;

typedef struct oidc_test_http_server_t oidc_test_http_server_t;

/*
 * Start a loopback HTTP server that will handle exactly one connection
 * with the given response. Returns NULL on bind/listen failure. The
 * returned handle is allocated in `pool`.
 */
oidc_test_http_server_t *oidc_test_http_server_start(apr_pool_t *pool, const oidc_test_http_response_t *response);

/*
 * Serve and capture exactly n_responses loopback requests in order. Fewer requests leave accept()
 * blocked until the test timeout; invalid arguments or bind/listen failures return NULL.
 */
oidc_test_http_server_t *oidc_test_http_server_start_seq(apr_pool_t *pool, const oidc_test_http_response_t *responses,
							 int n_responses);

/*
 * As oidc_test_http_server_start_seq, over TLS: the server presents the certificate and the private key in the PEM
 * files given. Returns NULL also when they cannot be loaded.
 */
oidc_test_http_server_t *oidc_test_http_server_start_tls(apr_pool_t *pool, const oidc_test_http_response_t *responses,
							 int n_responses, const char *cert_file, const char *key_file);

/* The kernel-assigned port the server bound to. */
int oidc_test_http_server_port(const oidc_test_http_server_t *s);

/* "http://127.0.0.1:<port>", or "https://127.0.0.1:<port>" for a TLS server, allocated in `pool`. */
const char *oidc_test_http_server_url(const oidc_test_http_server_t *s, apr_pool_t *pool);

/*
 * Wait for the server thread to finish handling the request and return
 * the captured request. Returns NULL on accept/read failure. Safe to
 * call multiple times; subsequent calls return the same pointer.
 */
const oidc_test_http_captured_t *oidc_test_http_server_wait(oidc_test_http_server_t *s);

/*
 * Join the server thread (if needed) and return the request captured for the
 * `index`-th scripted response, or NULL if that request was never made. wait()
 * is equivalent to captured(s, 0).
 */
const oidc_test_http_captured_t *oidc_test_http_server_captured(oidc_test_http_server_t *s, int index);

/* Join the server thread (if needed) and return the number of requests handled. */
int oidc_test_http_server_request_count(oidc_test_http_server_t *s);

/* Join the server thread (calls wait internally) and release resources. */
void oidc_test_http_server_stop(oidc_test_http_server_t *s);

/*
 * Bind+release a loopback TCP port and return the (now likely-free) port
 * number. Use this to drive curl at a port that has nothing listening,
 * e.g. to test the connect-refused retry path. Returns 0 on failure.
 */
int oidc_test_http_free_port(apr_pool_t *pool);

#endif /* _MOD_AUTH_OPENIDC_TEST_HTTP_SERVER_H_ */
