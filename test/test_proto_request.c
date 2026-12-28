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

/* the authorization request as it is sent: by redirect, by POST and pushed (handle/request.c) */

#include "test_proto.h"

static oidc_proto_state_t *_authorization_request_state(const oidc_provider_t *provider) {
	oidc_proto_state_t *proto_state = oidc_proto_state_new();
	oidc_proto_state_set_nonce(proto_state, "anonce");
	oidc_proto_state_set_original_url(proto_state, "https://localhost/protected/index.php");
	oidc_proto_state_set_original_method(proto_state, OIDC_METHOD_GET);
	oidc_proto_state_set_issuer(proto_state, oidc_cfg_provider_issuer_get(provider));
	oidc_proto_state_set_response_type(proto_state, oidc_cfg_provider_response_type_get(provider));
	oidc_proto_state_set_timestamp_now(proto_state);
	return proto_state;
}

START_TEST(test_proto_authorization_request) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();

	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");
	oidc_cfg_provider_auth_request_params_set(r->pool, provider, "jan=piet&foo=#");

	const char *redirect_uri = "https://www.example.com/protected/";
	const char *state = "12345";

	/* oidc_request_auth takes the state over and destroys it: each call gets a new one */
	oidc_proto_auth_request_t request = {
	    .redirect_uri = redirect_uri,
	    .state = state,
	};
	ck_assert_int_eq(oidc_request_auth(r, c, provider, &request, _authorization_request_state(provider)),
			 HTTP_MOVED_TEMPORARILY);

	ck_assert_table_str(
	    r->headers_out, "Location",
	    "https://idp.example.com/"
	    "authorize?response_type=code&scope=openid&client_id=client_id&state=12345&redirect_uri=https%"
	    "3A%2F%2Fwww.example.com%2Fprotected%2F&nonce=anonce&jan=piet&foo=bar");

	/* a PKCE code challenge goes along with its method, and a scope for the path is added to the provider's */
	apr_table_clear(r->headers_out);
	request.code_challenge = "achallenge";
	request.path_scope = "email";
	ck_assert_int_eq(oidc_request_auth(r, c, provider, &request, _authorization_request_state(provider)),
			 HTTP_MOVED_TEMPORARILY);
	const char *location = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(_oidc_strstr(location, "&scope=openid%20email&"));
	ck_assert_ptr_nonnull(
	    _oidc_strstr(location, apr_psprintf(r->pool, "&code_challenge=achallenge&code_challenge_method=%s&",
						oidc_proto_profile_pkce_get(provider)->method)));

	/* the scope for the path alone when the provider's is empty */
	oidc_cfg_provider_scope_set(r->pool, provider, "");
	apr_table_clear(r->headers_out);
	request.code_challenge = NULL;
	ck_assert_int_eq(oidc_request_auth(r, c, provider, &request, _authorization_request_state(provider)),
			 HTTP_MOVED_TEMPORARILY);
	ck_assert_ptr_nonnull(_oidc_strstr(apr_table_get(r->headers_out, "Location"), "&scope=email&"));
}
END_TEST

START_TEST(test_proto_request_auth_par_redirect) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"request_uri\":\"urn:ietf:params:oauth:request_uri:abc123\","
						  "\"expires_in\":60}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_pushed_authorization_request_endpoint_url_set(r->pool, provider,
									oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_auth_request_method_int_set(provider, OIDC_AUTH_REQUEST_METHOD_PAR);

	oidc_proto_state_t *ps = oidc_proto_state_new();
	oidc_proto_state_set_nonce(ps, "n1");
	oidc_proto_state_set_original_url(ps, "https://rp.example.com/protected/");
	oidc_proto_state_set_original_method(ps, OIDC_METHOD_GET);
	oidc_proto_state_set_issuer(ps, "https://idp.example.com");
	oidc_proto_state_set_response_type(ps, OIDC_PROTO_RESPONSE_TYPE_CODE);
	oidc_proto_state_set_timestamp_now(ps);

	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://rp.example.com/cb",
	    .state = "state-1",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "https://idp.example.com/authorize") != NULL,
		      "redirect targets the authorization endpoint");
	ck_assert_msg(_oidc_strstr(loc, "request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc123") != NULL,
		      "redirect includes the PAR-issued request_uri");
	/* OpenID Connect requires scope=openid beside it */
	ck_assert_msg(_oidc_strstr(loc, "scope=openid") != NULL, "redirect includes scope=openid: %s", loc);
	/* and the client, but nothing of what went into the pushed request */
	ck_assert_msg(_oidc_strstr(loc, "client_id=client_id") != NULL, "%s", loc);
	ck_assert_msg(_oidc_strstr(loc, "response_type=") == NULL, "%s", loc);
	ck_assert_msg(_oidc_strstr(loc, "state=") == NULL, "%s", loc);

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "response_type=code") != NULL,
		      "PAR POST body carries response_type=code");

	oidc_test_http_server_stop(srv);
}
END_TEST

/*
 * a pushed authorization request that the client cannot authenticate is not sent, and a response that carries no
 * usable request_uri refuses the authorization request, instead of the user being sent to the provider without one
 */
START_TEST(test_proto_request_auth_par_refused) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const char *bodies[] = {"{\"expires_in\":60}", "{\"request_uri\":42,\"expires_in\":60}",
				"{\"request_uri\":\"\",\"expires_in\":60}"};

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_auth_request_method_int_set(provider, OIDC_AUTH_REQUEST_METHOD_PAR);

	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://rp.example.com/cb",
	    .state = "state-par-refused",
	};

	for (size_t i = 0; i < sizeof(bodies) / sizeof(bodies[0]); i++) {
		oidc_test_http_response_t resp = {
		    .status_code = 201, .content_type = "application/json", .body = bodies[i]};
		oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
		ck_assert_ptr_nonnull(srv);
		oidc_cfg_provider_pushed_authorization_request_endpoint_url_set(
		    r->pool, provider, oidc_test_http_server_url(srv, r->pool));
		apr_table_unset(r->headers_out, "Location");
		int rc = oidc_request_auth(r, c, provider, &request, e2e_make_proto_state(r));
		ck_assert_msg(rc == HTTP_INTERNAL_SERVER_ERROR, "%s: %d", bodies[i], rc);
		ck_assert_msg(apr_table_get(r->headers_out, "Location") == NULL, "%s: %s", bodies[i],
			      apr_table_get(r->headers_out, "Location"));
		ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
		oidc_test_http_server_stop(srv);
	}

	/* private_key_jwt without a key to sign the assertion with: nothing is pushed; the server is scripted for the
	 * one request that follows, authenticated with the client secret */
	oidc_test_http_response_t ok = {
	    .status_code = 201,
	    .content_type = "application/json",
	    .body = "{\"request_uri\":\"urn:ietf:params:oauth:request_uri:x\",\"expires_in\":60}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &ok);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_pushed_authorization_request_endpoint_url_set(r->pool, provider,
									oidc_test_http_server_url(srv, r->pool));
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(r->pool, c, provider, "private_key_jwt"));
	apr_array_header_t *fixture_keys = (apr_array_header_t *)oidc_cfg_private_keys_get(c);
	c->private_keys = NULL;
	apr_table_unset(r->headers_out, "Location");
	request.state = "state-par-noauth";
	ck_assert_int_eq(oidc_request_auth(r, c, provider, &request, e2e_make_proto_state(r)),
			 HTTP_INTERNAL_SERVER_ERROR);
	c->private_keys = fixture_keys;
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));

	oidc_cfg_provider_client_secret_set(r->pool, provider, "par-client-secret");
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(r->pool, c, provider, "client_secret_basic"));
	request.state = "state-par-ok";
	ck_assert_int_eq(oidc_request_auth(r, c, provider, &request, e2e_make_proto_state(r)), HTTP_MOVED_TEMPORARILY);
	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 1);
	ck_assert_ptr_nonnull(_oidc_strstr(oidc_test_http_server_wait(srv)->body, "state=state-par-ok"));
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_proto_auth_request_params_cannot_duplicate_ours) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	/* auth_request_params arrives with the request: a key that duplicates one this module
	 * sets itself must be dropped rather than sent alongside ours, since RFC 6749 3.1 does
	 * not allow the parameter twice and the provider decides which one wins */
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-dup",
	    .auth_request_params = "redirect_uri=https%3A%2F%2Fevil.example%2Fcb&acr_values=loa3",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);
	ck_assert_msg(_oidc_strstr(loc, "evil.example") == NULL,
		      "an injected duplicate redirect_uri must not reach the provider");
	/* a parameter that collides with nothing is still added */
	ck_assert_msg(_oidc_strstr(loc, "acr_values=loa3") != NULL,
		      "a non-colliding extra parameter must still be sent");
}
END_TEST

/* Configured parameters may override module values; request-forwarding "#" parameters may not. */
START_TEST(test_proto_auth_request_params_configured) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");

	/* "login_hint=#" forwards the request's own login_hint; "prompt=#" asks for one the request
	 * does not carry and is left out rather than sent empty; "scope" overrides ours.
	 * NB: written unescaped because the ap_unescape_url stub does not decode. */
	ck_assert_ptr_null(oidc_cfg_provider_auth_request_params_set(
	    r->pool, provider, "login_hint=#&prompt=#&scope=openid profile&extra=configured"));
	r->args = "login_hint=alice%40example.com";

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-cfgparams",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);

	ck_assert_msg(_oidc_strstr(loc, "login_hint=alice%40example.com") != NULL,
		      "a \"#\" value must forward the request's own parameter: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "prompt=") == NULL,
		      "a \"#\" value for a parameter the request does not carry must be left out: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "scope=openid%20profile") != NULL,
		      "a configured parameter must be allowed to override ours: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "scope=openid&") == NULL, "and ours must not also be sent: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "extra=configured") != NULL, "a non-colliding one is added: %s", loc);
}
END_TEST

/* a configured "#" forward of a parameter that this module sets itself is dropped: a configured value may replace
 * ours, a value that the request carries may not */
START_TEST(test_proto_auth_request_params_configured_forward_of_ours) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");
	ck_assert_ptr_null(
	    oidc_cfg_provider_auth_request_params_set(r->pool, provider, "redirect_uri=#&state=#&login_hint=#"));
	r->args = "redirect_uri=https%3A%2F%2Fevil.example%2Fcb&state=evil-state&"
		  "login_hint=a.user.with.a.rather.long.name%40example.com";

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-cfg-fwd",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);

	ck_assert_msg(_oidc_strstr(loc, "evil") == NULL, "a forward must not replace a parameter of ours: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "redirect_uri=https%3A%2F%2Fwww.example.com%2Fprotected%2F") != NULL,
		      "ours is sent: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "state=state-cfg-fwd") != NULL, "ours is sent: %s", loc);
	/* the last parameter of the query string is forwarded whole */
	const char *hint = _oidc_strstr(loc, "login_hint=a.user.with.a.rather.long.name%40example.com");
	ck_assert_msg(hint != NULL, "the request's login_hint is forwarded: %s", loc);
	hint += _oidc_strlen("login_hint=a.user.with.a.rather.long.name%40example.com");
	ck_assert_msg((*hint == '\0') || (*hint == '&'), "and nothing more: %s", loc);
}
END_TEST

/* Repeats within a directive remain valid for multi-valued parameters such as RFC 8707 resource. */
START_TEST(test_proto_auth_request_params_repeated_key) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");

	/* NB: written unescaped because the ap_unescape_url stub does not decode */
	ck_assert_ptr_null(oidc_cfg_provider_auth_request_params_set(r->pool, provider,
								     "resource=urn:example:a&resource=urn:example:b"));

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-repeated",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);

	ck_assert_msg(_oidc_strstr(loc, "resource=urn%3Aexample%3Aa") != NULL,
		      "the first occurrence of a repeated parameter must be sent: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "resource=urn%3Aexample%3Ab") != NULL,
		      "the second occurrence of a repeated parameter must be sent too: %s", loc);
}
END_TEST

/* Repeated RFC 8707 resource values may span global and per-path directives. */
START_TEST(test_proto_auth_request_params_across_directives) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");

	/* NB: written unescaped because the ap_unescape_url stub does not decode */
	ck_assert_ptr_null(oidc_cfg_provider_auth_request_params_set(r->pool, provider, "resource=urn:example:global"));

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-across",
	    .auth_request_params = "resource=urn:example:path&state=evil",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);

	ck_assert_msg(_oidc_strstr(loc, "resource=urn%3Aexample%3Aglobal") != NULL,
		      "the configured directive's occurrence must be sent: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "resource=urn%3Aexample%3Apath") != NULL,
		      "the per-path occurrence of the same key must be sent alongside it, not dropped: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "state=evil") == NULL,
		      "a dynamic parameter duplicating a module-owned one must still be dropped: %s", loc);
}
END_TEST

static int test_proto_count_occurrences(const char *haystack, const char *needle) {
	int n = 0;
	const char *p = _oidc_strstr(haystack, needle);
	while (p != NULL) {
		n++;
		p = _oidc_strstr(p + _oidc_strlen(needle), needle);
	}
	return n;
}

/*
 * A "#" value forwards a key from the query string once, however often either directive repeats it:
 * every repeat yields the same value, and repeats in a long auth_request_params made each pair
 * allocate the whole query string again (OSS-Fuzz 585215402, 2.6GB for a 259KB query string).
 */
START_TEST(test_proto_auth_request_params_forward_once) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");
	/* NB: written unescaped because the ap_unescape_url stub does not decode */
	ck_assert_ptr_null(oidc_cfg_provider_auth_request_params_set(r->pool, provider, "resource=#&resource=#"));

	/* a long query string, so that a copy of it per forward would show */
	const int n = 20000;
	char *filler = apr_palloc(r->pool, 65537);
	_oidc_memset(filler, 'x', 65536);
	filler[65536] = '\0';
	r->args = apr_psprintf(r->pool, "redirect_uri=https%%3A%%2F%%2Fevil.example&resource=urn%%3Aexample%%3Ar&f=%s",
			       filler);

	apr_array_header_t *pairs = apr_array_make(r->pool, 2 * n, sizeof(const char *));
	for (int i = 0; i < n; i++) {
		APR_ARRAY_PUSH(pairs, const char *) = "redirect_uri=#";
		APR_ARRAY_PUSH(pairs, const char *) = "resource=#";
	}
	const char *auth_request_params = apr_array_pstrcat(r->pool, pairs, '&');

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-fwd-once",
	    .auth_request_params = auth_request_params,
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);

	ck_assert_int_eq(test_proto_count_occurrences(loc, "resource=urn%3Aexample%3Ar"), 1);
	ck_assert_msg(_oidc_strstr(loc, "evil.example") == NULL,
		      "a forward of a module-owned parameter must still be dropped: %s", loc);
	ck_assert_int_eq(test_proto_count_occurrences(loc, "redirect_uri="), 1);
}
END_TEST

/*
 * a parameter that this module sets itself is sent once: of the values that OIDCAuthRequestParams
 * gives it the last one wins, and a value of the per-path directive does not come in next to it;
 * a key that is not ours still repeats, within and across the directives
 */
START_TEST(test_proto_auth_request_params_configured_override_last_wins) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");
	/* NB: written unescaped because the ap_unescape_url stub does not decode */
	const char *configured = "scope=openid profile&resource=urn:example:a&"
				 "scope=openid phone&resource=urn:example:b&"
				 "scope=openid email";
	ck_assert_ptr_null(oidc_cfg_provider_auth_request_params_set(r->pool, provider, configured));

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-last-wins",
	    .auth_request_params = "scope=evil&resource=urn:example:c",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_MOVED_TEMPORARILY);
	const char *loc = apr_table_get(r->headers_out, "Location");
	ck_assert_ptr_nonnull(loc);

	ck_assert_int_eq(test_proto_count_occurrences(loc, "scope="), 1);
	ck_assert_msg(_oidc_strstr(loc, "scope=openid%20email") != NULL, "the last configured value wins: %s", loc);
	ck_assert_msg(_oidc_strstr(loc, "evil") == NULL,
		      "a per-path value does not come in next to a configured override: %s", loc);
	ck_assert_int_eq(test_proto_count_occurrences(loc, "resource=urn%3Aexample%3Aa"), 1);
	ck_assert_int_eq(test_proto_count_occurrences(loc, "resource=urn%3Aexample%3Ab"), 1);
	ck_assert_int_eq(test_proto_count_occurrences(loc, "resource=urn%3Aexample%3Ac"), 1);
}
END_TEST

/*
 * a Pushed Authorization Request that cannot be made: the OP never advertised the endpoint, or it
 * answers with an error. Either way the user must get an error page rather than a redirect to an
 * authorization request that was never pushed.
 */
START_TEST(test_proto_request_auth_par_failures) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");
	oidc_cfg_provider_auth_request_method_int_set(provider, OIDC_AUTH_REQUEST_METHOD_PAR);

	/* PAR is requested but the provider metadata never carried a PAR endpoint */
	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-par-1",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);

	/* an endpoint that answers with an OAuth error object */
	oidc_test_http_response_t resp = {
	    .status_code = 400, .content_type = "application/json", .body = "{\"error\":\"invalid_request\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	ck_assert_ptr_null(oidc_cfg_provider_pushed_authorization_request_endpoint_url_set(
	    r->pool, provider, oidc_test_http_server_url(srv, r->pool)));

	ps = e2e_make_proto_state(r);
	request.state = "state-par-2";
	rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_proto_request_auth_post_html) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);

	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");
	oidc_cfg_provider_auth_request_method_int_set(provider, OIDC_AUTH_REQUEST_METHOD_POST);

	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-1",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	/* POST returns OK with an auto-submitting form rather than a 302 redirect */
	ck_assert_int_eq(rc, OK);
	ck_assert_table_unset(r->headers_out, "Location");
}
END_TEST

START_TEST(test_proto_request_auth_no_client_id) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	/* fresh provider without client_id => function returns INTERNAL_SERVER_ERROR early */
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");

	/* oidc_request_auth() releases the state on every path, also when it fails early: keep a reference to
	 * see that it does, since its caller does not release it either */
	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	json_incref((json_t *)ps);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-1",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
	ck_assert_int_eq((int)((json_t *)ps)->refcount, 1);
	oidc_proto_state_destroy(ps);
}
END_TEST

START_TEST(test_proto_request_auth_unknown_method) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_create(r->pool);
	oidc_cfg_provider_issuer_set(r->pool, provider, "https://idp.example.com");
	oidc_cfg_provider_authorization_endpoint_url_set(r->pool, provider, "https://idp.example.com/authorize");
	oidc_cfg_provider_client_id_set(r->pool, provider, "client_id");
	/* an out-of-enum value triggers the default branch in the dispatch switch */
	oidc_cfg_provider_auth_request_method_int_set(provider, 999);

	/* the state is released here too, see test_proto_request_auth_no_client_id */
	oidc_proto_state_t *ps = e2e_make_proto_state(r);
	json_incref((json_t *)ps);
	oidc_proto_auth_request_t request = {
	    .redirect_uri = "https://www.example.com/protected/",
	    .state = "state-1",
	};
	int rc = oidc_request_auth(r, c, provider, &request, ps);
	ck_assert_int_eq(rc, HTTP_INTERNAL_SERVER_ERROR);
	ck_assert_int_eq((int)((json_t *)ps)->refcount, 1);
	oidc_proto_state_destroy(ps);
}
END_TEST

void oidc_test_proto_request(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "request", 30);
	tcase_add_test(tc, test_proto_authorization_request);
	tcase_add_test(tc, test_proto_request_auth_par_redirect);
	tcase_add_test(tc, test_proto_request_auth_par_refused);
	tcase_add_test(tc, test_proto_auth_request_params_cannot_duplicate_ours);
	tcase_add_test(tc, test_proto_auth_request_params_configured);
	tcase_add_test(tc, test_proto_auth_request_params_configured_forward_of_ours);
	tcase_add_test(tc, test_proto_auth_request_params_repeated_key);
	tcase_add_test(tc, test_proto_auth_request_params_forward_once);
	tcase_add_test(tc, test_proto_auth_request_params_configured_override_last_wins);
	tcase_add_test(tc, test_proto_auth_request_params_across_directives);
	tcase_add_test(tc, test_proto_request_auth_par_failures);
	tcase_add_test(tc, test_proto_request_auth_post_html);
	tcase_add_test(tc, test_proto_request_auth_no_client_id);
	tcase_add_test(tc, test_proto_request_auth_unknown_method);
}
