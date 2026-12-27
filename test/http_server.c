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

#include "http_server.h"

#include <apr_network_io.h>
#include <apr_strings.h>
#include <apr_thread_proc.h>

#include <openssl/ssl.h>

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* below OpenSSL 1.1.0 nothing initializes libssl or makes it safe for a second thread in the test programs */
#define OIDC_TEST_SRV_TLS (OPENSSL_VERSION_NUMBER >= 0x10100000L)

#define OIDC_TEST_SRV_READ_BUF 8192
#define OIDC_TEST_SRV_BACKLOG 1

struct oidc_test_http_server_t {
	apr_pool_t *pool;
	apr_socket_t *listen_sock;
	apr_port_t port;
	apr_thread_t *thread;
	const oidc_test_http_response_t *responses; /* scripted, served in order */
	int n_responses;
	oidc_test_http_captured_t *captured; /* one slot per scripted response */
	int captured_count;		     /* number of requests actually handled */
	int stopped;
	SSL_CTX *tls; /* NULL for plaintext */
};

/*
 * one accepted connection; with TLS, OpenSSL reads from and writes to memory, and the data goes through the APR
 * socket, so that the timeout set on it holds for TLS as well (APR implements it with a non-blocking socket, which
 * OpenSSL would have to be driven around if it used the socket itself)
 */
typedef struct srv_conn_t {
	apr_socket_t *sock;
	SSL *ssl; /* NULL for plaintext */
	BIO *in;  /* what came in on the socket, for OpenSSL to read */
	BIO *out; /* what OpenSSL wrote, to go out on the socket */
} srv_conn_t;

static apr_status_t srv_send_all(apr_socket_t *sock, const char *buf, apr_size_t len) {
	while (len > 0) {
		apr_size_t n = len;
		apr_status_t rv = apr_socket_send(sock, buf, &n);
		if (rv != APR_SUCCESS)
			return rv;
		buf += n;
		len -= n;
	}
	return APR_SUCCESS;
}

/* send what OpenSSL wrote */
static apr_status_t srv_tls_flush(srv_conn_t *c) {
	char buf[OIDC_TEST_SRV_READ_BUF];
	int n = 0;
	while ((n = BIO_read(c->out, buf, sizeof(buf))) > 0) {
		apr_status_t rv = srv_send_all(c->sock, buf, (apr_size_t)n);
		if (rv != APR_SUCCESS)
			return rv;
	}
	return APR_SUCCESS;
}

/* as apr_socket_recv: up to *len bytes, *len set to what was read; with TLS the first call does the handshake */
static apr_status_t srv_recv(srv_conn_t *c, char *buf, apr_size_t *len) {
	if (c->ssl == NULL)
		return apr_socket_recv(c->sock, buf, len);
	int want = (*len > INT_MAX) ? INT_MAX : (int)*len;
	*len = 0;
	for (;;) {
		int n = SSL_read(c->ssl, buf, want);
		if (n > 0) {
			*len = (apr_size_t)n;
			return APR_SUCCESS;
		}
		/* not even an alert goes out after an error: the client may have closed its end, e.g. after refusing
		 * the certificate, and a write would raise SIGPIPE */
		if (SSL_get_error(c->ssl, n) != SSL_ERROR_WANT_READ)
			return APR_EGENERAL;
		/* in the handshake OpenSSL has written before it wants to read, and the client waits for it */
		apr_status_t rv = srv_tls_flush(c);
		if (rv != APR_SUCCESS)
			return rv;
		char in[OIDC_TEST_SRV_READ_BUF];
		apr_size_t got = sizeof(in);
		rv = apr_socket_recv(c->sock, in, &got);
		if (rv != APR_SUCCESS)
			return rv;
		if ((got == 0) || (BIO_write(c->in, in, (int)got) != (int)got))
			return APR_EGENERAL;
	}
}

/* with TLS, what is sent here goes out when the connection is closed, together with the close_notify that follows it:
 * the client waits for all of it, so nothing is written after it may have closed its end */
static void srv_send(srv_conn_t *c, const char *buf, apr_size_t len) {
	if (c->ssl == NULL)
		(void)srv_send_all(c->sock, buf, len);
	else if (len <= INT_MAX)
		(void)SSL_write(c->ssl, buf, (int)len);
}

static int srv_tls_open(oidc_test_http_server_t *s, srv_conn_t *c) {
	c->ssl = SSL_new(s->tls);
	c->in = BIO_new(BIO_s_mem());
	c->out = BIO_new(BIO_s_mem());
	if ((c->ssl == NULL) || (c->in == NULL) || (c->out == NULL)) {
		BIO_free(c->in);
		BIO_free(c->out);
		SSL_free(c->ssl);
		c->ssl = NULL;
		return 0;
	}
	/* the SSL owns the BIOs from here */
	SSL_set_bio(c->ssl, c->in, c->out);
	SSL_set_accept_state(c->ssl);
	return 1;
}

/* served: whether a response was sent, which then goes out, followed by a close_notify */
static void srv_close(srv_conn_t *c, int served) {
	if (c->ssl != NULL) {
		if (served) {
			(void)SSL_shutdown(c->ssl);
			(void)srv_tls_flush(c);
		}
		SSL_free(c->ssl);
		c->ssl = NULL;
	}
	apr_socket_close(c->sock);
}

/* read until \r\n\r\n; on success returns header length (incl. terminator), -1 on failure */
static apr_ssize_t srv_read_headers(srv_conn_t *conn, char *buf, apr_size_t cap, apr_size_t *received_total) {
	apr_size_t total = 0;
	while (total < cap) {
		apr_size_t want = cap - total;
		apr_status_t rv = srv_recv(conn, buf + total, &want);
		if (rv != APR_SUCCESS || want == 0)
			return -1;
		total += want;
		/* look for end of header block */
		if (total >= 4) {
			for (apr_size_t i = 3; i < total; i++) {
				if (buf[i - 3] == '\r' && buf[i - 2] == '\n' && buf[i - 1] == '\r' && buf[i] == '\n') {
					*received_total = total;
					return (apr_ssize_t)(i + 1);
				}
			}
		}
	}
	return -1;
}

static void srv_parse_request(apr_pool_t *p, oidc_test_http_captured_t *cap, char *headers, apr_size_t headers_len,
			      const char *trailing_body, apr_size_t trailing_body_len, srv_conn_t *conn) {
	cap->headers = apr_table_make(p, 16);

	/* request line: METHOD<sp>PATH<sp>HTTP/1.x\r\n */
	char *eol = strstr(headers, "\r\n");
	if (eol == NULL)
		return;
	*eol = '\0';
	char *sp1 = strchr(headers, ' ');
	if (sp1 == NULL)
		return;
	*sp1 = '\0';
	char *sp2 = strchr(sp1 + 1, ' ');
	if (sp2 == NULL)
		return;
	*sp2 = '\0';
	cap->method = apr_pstrdup(p, headers);
	cap->path = apr_pstrdup(p, sp1 + 1);

	/* header lines until empty line */
	char *line = eol + 2;
	apr_size_t content_length = 0;
	while (line < headers + headers_len) {
		char *next = strstr(line, "\r\n");
		if (next == line)
			break;
		if (next == NULL)
			break;
		*next = '\0';
		char *colon = strchr(line, ':');
		if (colon != NULL) {
			*colon = '\0';
			char *name = line;
			char *value = colon + 1;
			while (*value == ' ' || *value == '\t')
				value++;
			apr_table_set(cap->headers, name, value);
			if (strcasecmp(name, "Content-Length") == 0)
				content_length = (apr_size_t)apr_atoi64(value);
		}
		line = next + 2;
	}

	/* body: anything past headers we already read, plus more reads if needed */
	if (content_length > 0) {
		char *body = apr_palloc(p, content_length + 1);
		apr_size_t got = 0;
		if (trailing_body_len > 0) {
			apr_size_t take = trailing_body_len < content_length ? trailing_body_len : content_length;
			memcpy(body, trailing_body, take);
			got = take;
		}
		while (got < content_length) {
			apr_size_t want = content_length - got;
			apr_status_t rv = srv_recv(conn, body + got, &want);
			if (rv != APR_SUCCESS || want == 0)
				break;
			got += want;
		}
		body[got] = '\0';
		cap->body = body;
		cap->body_len = got;
	}
}

static const char *srv_reason(int code) {
	switch (code) {
	case 200:
		return "OK";
	case 201:
		return "Created";
	case 204:
		return "No Content";
	case 400:
		return "Bad Request";
	case 401:
		return "Unauthorized";
	case 403:
		return "Forbidden";
	case 404:
		return "Not Found";
	case 500:
		return "Internal Server Error";
	case 502:
		return "Bad Gateway";
	case 503:
		return "Service Unavailable";
	default:
		return "Unknown";
	}
}

/* iterate apr_table_t with apr_table_do; appends "Name: value\r\n" to *acc */
typedef struct {
	apr_pool_t *pool;
	char *acc;
} srv_hdr_acc_t;

static int srv_append_hdr(void *rec, const char *key, const char *value) {
	srv_hdr_acc_t *a = (srv_hdr_acc_t *)rec;
	a->acc = apr_psprintf(a->pool, "%s%s: %s\r\n", a->acc ? a->acc : "", key, value);
	return 1;
}

static void srv_send_response(oidc_test_http_server_t *s, const oidc_test_http_response_t *r, srv_conn_t *conn) {
	apr_size_t body_len = r->body ? strlen(r->body) : 0;
	unsigned int content_length = (unsigned int)(body_len + r->missing);
	srv_hdr_acc_t acc = {s->pool, NULL};
	if (r->extra_headers != NULL)
		apr_table_do(srv_append_hdr, &acc, r->extra_headers, NULL);

	char *head =
	    apr_psprintf(s->pool,
			 "HTTP/1.0 %d %s\r\n"
			 "%s%s%s"
			 "Content-Length: %u\r\n"
			 "Connection: close\r\n"
			 "\r\n",
			 r->status_code, srv_reason(r->status_code), r->content_type ? "Content-Type: " : "",
			 r->content_type ? r->content_type : "", r->content_type ? "\r\n" : "", content_length);
	if (acc.acc) {
		/* splice extra headers in before the blank line */
		head = apr_pstrcat(
		    s->pool, apr_psprintf(s->pool, "HTTP/1.0 %d %s\r\n", r->status_code, srv_reason(r->status_code)),
		    r->content_type ? apr_psprintf(s->pool, "Content-Type: %s\r\n", r->content_type) : "", acc.acc,
		    apr_psprintf(s->pool, "Content-Length: %u\r\n", content_length), "Connection: close\r\n\r\n", NULL);
	}

	srv_send(conn, head, strlen(head));
	if (body_len > 0)
		srv_send(conn, r->body, body_len);
}

static void *APR_THREAD_FUNC srv_run(apr_thread_t *t, void *data) {
	oidc_test_http_server_t *s = (oidc_test_http_server_t *)data;

	/* serve one connection per scripted response, in order; each oidc_http_*
	 * call opens a fresh connection (the responses say "Connection: close") */
	for (int i = 0; i < s->n_responses; i++) {
		apr_socket_t *conn = NULL;
		apr_status_t rv = apr_socket_accept(&conn, s->listen_sock, s->pool);
		if (rv != APR_SUCCESS)
			/* accept fails when the listen socket is torn down by stop(); a
			 * well-formed test drives exactly n_responses requests so this is
			 * only reached at shutdown */
			break;

		/* short timeouts so a misbehaving test doesn't hang the suite */
		apr_socket_timeout_set(conn, apr_time_from_sec(5));

		srv_conn_t c = {conn, NULL, NULL, NULL};
		if ((s->tls != NULL) && (srv_tls_open(s, &c) == 0)) {
			apr_socket_close(conn);
			break;
		}

		char *buf = apr_palloc(s->pool, OIDC_TEST_SRV_READ_BUF);
		apr_size_t received_total = 0;
		/* with TLS this is where a client that refuses the certificate gives up */
		apr_ssize_t hdr_end = srv_read_headers(&c, buf, OIDC_TEST_SRV_READ_BUF, &received_total);
		if (hdr_end < 0) {
			srv_close(&c, 0);
			break;
		}
		/* NUL-terminate inside the header block (replacing the final '\n' of the
		 * "\r\n\r\n" terminator). This bounds the header-parser's strstr calls
		 * without touching the first byte of any inline body bytes at buf[hdr_end]. */
		buf[hdr_end - 1] = '\0';
		apr_size_t trailing_len = received_total - (apr_size_t)hdr_end;
		const char *trailing = (trailing_len > 0) ? (buf + hdr_end) : NULL;

		oidc_test_http_captured_t *cap = &s->captured[i];
		srv_parse_request(s->pool, cap, buf, (apr_size_t)hdr_end, trailing, trailing_len, &c);
		if ((cap->method != NULL) && (cap->path != NULL))
			s->captured_count = i + 1;

		if (s->responses[i].on_request != NULL)
			s->responses[i].on_request(s->responses[i].on_request_data);

		srv_send_response(s, &s->responses[i], &c);

		srv_close(&c, 1);
	}

	apr_thread_exit(t, APR_SUCCESS);
	return NULL;
}

static oidc_test_http_server_t *srv_start(apr_pool_t *pool, const oidc_test_http_response_t *responses, int n_responses,
					  SSL_CTX *tls) {
	if ((responses == NULL) || (n_responses < 1))
		return NULL;

	oidc_test_http_server_t *s = apr_pcalloc(pool, sizeof(*s));
	s->pool = pool;
	s->tls = tls;
	s->responses = responses;
	s->n_responses = n_responses;
	s->captured = apr_pcalloc(pool, sizeof(oidc_test_http_captured_t) * n_responses);

	apr_sockaddr_t *sa = NULL;
	if (apr_sockaddr_info_get(&sa, "127.0.0.1", APR_INET, 0, 0, pool) != APR_SUCCESS)
		return NULL;
	if (apr_socket_create(&s->listen_sock, sa->family, SOCK_STREAM, APR_PROTO_TCP, pool) != APR_SUCCESS)
		return NULL;
	apr_socket_opt_set(s->listen_sock, APR_SO_REUSEADDR, 1);
	if (apr_socket_bind(s->listen_sock, sa) != APR_SUCCESS)
		return NULL;
	if (apr_socket_listen(s->listen_sock, OIDC_TEST_SRV_BACKLOG) != APR_SUCCESS)
		return NULL;

	/* recover the actual bound port */
	apr_sockaddr_t *bound = NULL;
	if (apr_socket_addr_get(&bound, APR_LOCAL, s->listen_sock) != APR_SUCCESS)
		return NULL;
	s->port = bound->port;

	if (apr_thread_create(&s->thread, NULL, srv_run, s, pool) != APR_SUCCESS)
		return NULL;
	return s;
}

oidc_test_http_server_t *oidc_test_http_server_start_seq(apr_pool_t *pool, const oidc_test_http_response_t *responses,
							 int n_responses) {
	return srv_start(pool, responses, n_responses, NULL);
}

#if OIDC_TEST_SRV_TLS
static apr_status_t srv_tls_ctx_free(void *data) {
	SSL_CTX_free((SSL_CTX *)data);
	return APR_SUCCESS;
}
#endif

oidc_test_http_server_t *oidc_test_http_server_start_tls(apr_pool_t *pool, const oidc_test_http_response_t *responses,
							 int n_responses, const char *cert_file, const char *key_file) {
#if OIDC_TEST_SRV_TLS
	SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
	if (ctx == NULL)
		return NULL;
	/* freed with the pool, after the server thread that uses it has been joined by stop() */
	apr_pool_cleanup_register(pool, ctx, srv_tls_ctx_free, apr_pool_cleanup_null);
	if ((SSL_CTX_use_certificate_file(ctx, cert_file, SSL_FILETYPE_PEM) != 1) ||
	    (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1))
		return NULL;
	return srv_start(pool, responses, n_responses, ctx);
#else
	(void)pool;
	(void)responses;
	(void)n_responses;
	(void)cert_file;
	(void)key_file;
	return NULL;
#endif
}

oidc_test_http_server_t *oidc_test_http_server_start(apr_pool_t *pool, const oidc_test_http_response_t *response) {
	return oidc_test_http_server_start_seq(pool, response, 1);
}

int oidc_test_http_server_port(const oidc_test_http_server_t *s) {
	return s ? (int)s->port : 0;
}

const char *oidc_test_http_server_url(const oidc_test_http_server_t *s, apr_pool_t *pool) {
	if (s == NULL)
		return NULL;
	return apr_psprintf(pool, "%s://127.0.0.1:%d", (s->tls != NULL) ? "https" : "http", (int)s->port);
}

const oidc_test_http_captured_t *oidc_test_http_server_wait(oidc_test_http_server_t *s) {
	return oidc_test_http_server_captured(s, 0);
}

int oidc_test_http_server_request_count(oidc_test_http_server_t *s) {
	if (s == NULL || s->thread == NULL)
		return 0;
	if (!s->stopped) {
		apr_status_t status = APR_SUCCESS;
		apr_thread_join(&status, s->thread);
		s->stopped = 1;
	}
	return s->captured_count;
}

const oidc_test_http_captured_t *oidc_test_http_server_captured(oidc_test_http_server_t *s, int index) {
	if (s == NULL)
		return NULL;
	int count = oidc_test_http_server_request_count(s);
	if ((index < 0) || (index >= count))
		return NULL;
	return &s->captured[index];
}

void oidc_test_http_server_stop(oidc_test_http_server_t *s) {
	if (s == NULL)
		return;
	(void)oidc_test_http_server_wait(s);
	if (s->listen_sock != NULL) {
		apr_socket_close(s->listen_sock);
		s->listen_sock = NULL;
	}
}

int oidc_test_http_free_port(apr_pool_t *pool) {
	apr_sockaddr_t *sa = NULL;
	apr_socket_t *sock = NULL;
	if (apr_sockaddr_info_get(&sa, "127.0.0.1", APR_INET, 0, 0, pool) != APR_SUCCESS)
		return 0;
	if (apr_socket_create(&sock, sa->family, SOCK_STREAM, APR_PROTO_TCP, pool) != APR_SUCCESS)
		return 0;
	apr_socket_opt_set(sock, APR_SO_REUSEADDR, 1);
	if (apr_socket_bind(sock, sa) != APR_SUCCESS) {
		apr_socket_close(sock);
		return 0;
	}
	apr_sockaddr_t *bound = NULL;
	int port = 0;
	if (apr_socket_addr_get(&bound, APR_LOCAL, sock) == APR_SUCCESS)
		port = bound->port;
	apr_socket_close(sock);
	return port;
}
