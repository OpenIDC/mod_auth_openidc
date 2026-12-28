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

/* proto/token.c: the token endpoint */

#include "test_proto.h"

START_TEST(test_proto_token_endpoint_request_success) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\",\"expires_in\":3600,"
		    "\"refresh_token\":\"RT-1\",\"scope\":\"openid profile\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_GRANT_TYPE, OIDC_PROTO_GRANT_TYPE_AUTHZ_CODE);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-code");
	apr_table_setn(params, OIDC_PROTO_REDIRECT_URI, "https://rp.example.com/cb");
	/* OIDCProviderTokenEndpointParams, with nothing to decode in it: the ap_unescape_url stub does not decode */
	oidc_cfg_provider_token_endpoint_params_set(r->pool, provider, "audience=api&extra=x");

	oidc_proto_token_response_t tokens = {.expires_in = -1};
	ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), TRUE);
	ck_assert_str_eq(tokens.access_token, "AT-1");
	ck_assert_str_eq(tokens.token_type, "Bearer");
	ck_assert_int_eq(tokens.expires_in, 3600);
	ck_assert_str_eq(tokens.refresh_token, "RT-1");
	ck_assert_str_eq(tokens.scope, "openid profile");

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_str_eq(cap->method, "POST");
	ck_assert_msg(_oidc_strstr(cap->body, "grant_type=authorization_code") != NULL, "grant_type sent in form body");
	ck_assert_msg(_oidc_strstr(cap->body, "code=the-code") != NULL, "code sent in form body");
	ck_assert_msg(_oidc_strstr(cap->body, "audience=api") != NULL, "%s", cap->body);
	ck_assert_msg(_oidc_strstr(cap->body, "extra=x") != NULL, "%s", cap->body);

	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_proto_token_endpoint_request_error) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {.status_code = 400,
					  .content_type = "application/json",
					  .body =
					      "{\"error\":\"invalid_grant\",\"error_description\":\"code expired\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	apr_table_t *params = apr_table_make(r->pool, 1);
	apr_table_setn(params, OIDC_PROTO_GRANT_TYPE, OIDC_PROTO_GRANT_TYPE_AUTHZ_CODE);

	oidc_proto_token_response_t tokens = {.expires_in = -1};
	ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), FALSE);
	ck_assert_ptr_null(tokens.access_token);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

START_TEST(test_proto_token_refresh_request_success) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {
	    .status_code = 200,
	    .content_type = "application/json",
	    .body = "{\"access_token\":\"AT-NEW\",\"token_type\":\"Bearer\",\"refresh_token\":\"RT-NEW\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	oidc_cfg_provider_scope_set(r->pool, provider, "openid");

	oidc_proto_token_response_t tokens = {.expires_in = -1};
	ck_assert_int_eq(oidc_proto_token_refresh_request(r, c, provider, "OLD-RT", &tokens), TRUE);
	ck_assert_str_eq(tokens.access_token, "AT-NEW");
	ck_assert_str_eq(tokens.refresh_token, "RT-NEW");

	const oidc_test_http_captured_t *cap = oidc_test_http_server_wait(srv);
	ck_assert_msg(_oidc_strstr(cap->body, "grant_type=refresh_token") != NULL,
		      "refresh grant_type sent in form body");
	ck_assert_msg(_oidc_strstr(cap->body, "refresh_token=OLD-RT") != NULL, "old refresh_token sent in form body");
	ck_assert_msg(_oidc_strstr(cap->body, "scope=openid") != NULL, "scope sent in form body: %s", cap->body);

	oidc_test_http_server_stop(srv);
}
END_TEST

/* an unsupported token_type combined with a configured userinfo endpoint makes
 * the token-endpoint response parser drop the access token (not a hard error) */
START_TEST(test_proto_token_endpoint_request_unsupported_token_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-MAC\",\"token_type\":\"mac\","
						  "\"id_token\":\"dummy\",\"expires_in\":3600}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_userinfo_endpoint_url_set(r->pool, provider, "https://idp.example.com/userinfo");
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_GRANT_TYPE, OIDC_PROTO_GRANT_TYPE_AUTHZ_CODE);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-code");

	oidc_proto_token_response_t tokens = {.expires_in = -1};
	ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), TRUE);
	ck_assert_ptr_null(tokens.access_token);
	ck_assert_ptr_null(tokens.token_type);
	ck_assert_ptr_nonnull(tokens.id_token);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* a bearer token, whatever its case, is kept */
	resp.body = "{\"access_token\":\"AT-BEARER\",\"token_type\":\"bearer\",\"id_token\":\"dummy\"}";
	srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), TRUE);
	ck_assert_ptr_nonnull(tokens.access_token);
	ck_assert_str_eq(tokens.access_token, "AT-BEARER");
	ck_assert_str_eq(tokens.token_type, "bearer");
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);

	/* and so is a DPoP token */
	resp.body = "{\"access_token\":\"AT-DPOP\",\"token_type\":\"DPoP\",\"id_token\":\"dummy\"}";
	srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), TRUE);
	ck_assert_str_eq(tokens.access_token, "AT-DPOP");
	ck_assert_str_eq(tokens.token_type, "DPoP");
	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* "expires_in" as a number, as a string (as old Entra ID / Azure AD versions send it), absent and out of range */
START_TEST(test_proto_token_endpoint_request_expires_in) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);
	const struct {
		const char *value;
		int expected;
	} cases[] = {
	    {"3599", 3599},	      {"\"3598\"", 3598},	 {NULL, -1},	 {"\"soon\"", -1},
	    {"99999999999", INT_MAX}, {"-99999999999", INT_MIN}, {"[3600]", -1},
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		oidc_test_http_response_t resp = {
		    .status_code = 200,
		    .content_type = "application/json",
		    .body = cases[i].value
				? apr_psprintf(r->pool,
					       "{\"access_token\":\"AT\",\"token_type\":\"Bearer\",\"expires_in\":%s}",
					       cases[i].value)
				: "{\"access_token\":\"AT\",\"token_type\":\"Bearer\"}"};
		oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
		ck_assert_ptr_nonnull(srv);
		oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
		oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);

		apr_table_t *params = apr_table_make(r->pool, 2);
		apr_table_setn(params, OIDC_PROTO_GRANT_TYPE, OIDC_PROTO_GRANT_TYPE_AUTHZ_CODE);
		apr_table_setn(params, OIDC_PROTO_CODE, "the-code");
		oidc_proto_token_response_t tokens = {.expires_in = 42};
		ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), TRUE);
		ck_assert_msg(tokens.expires_in == cases[i].expected, "%s: %d",
			      cases[i].value ? cases[i].value : "(none)", tokens.expires_in);
		(void)oidc_test_http_server_wait(srv);
		oidc_test_http_server_stop(srv);
	}
}
END_TEST

/* OIDCDPoPMode required: a Bearer token-endpoint response must be rejected */
START_TEST(test_proto_token_endpoint_request_dpop_required_but_bearer) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {.status_code = 200,
					  .content_type = "application/json",
					  .body = "{\"access_token\":\"AT-1\",\"token_type\":\"Bearer\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	ck_assert_ptr_null(oidc_cfg_provider_dpop_mode_set(r->pool, provider, "required"));
	/* a private key so the DPoP proof for the token request can be created
	 * and the request actually reaches the (Bearer-answering) endpoint */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(
	    oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-dpop-tk#%s/private.pem", dir)));

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_GRANT_TYPE, OIDC_PROTO_GRANT_TYPE_AUTHZ_CODE);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-code");

	oidc_proto_token_response_t tokens = {.expires_in = -1};
	ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), FALSE);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* OIDCDPoPMode required: a token-endpoint response that omits token_type entirely must be
 * rejected too, and without handing a NULL token_type to the error log's "%s" */
START_TEST(test_proto_token_endpoint_request_dpop_required_but_missing_token_type) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	oidc_test_http_response_t resp = {
	    .status_code = 200, .content_type = "application/json", .body = "{\"access_token\":\"AT-1\"}"};
	oidc_test_http_server_t *srv = oidc_test_http_server_start(r->pool, &resp);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	ck_assert_ptr_null(oidc_cfg_provider_dpop_mode_set(r->pool, provider, "required"));
	/* a private key so the DPoP proof for the token request can be created
	 * and the request actually reaches the (token_type-less-answering) endpoint */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(
	    oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-dpop-tk#%s/private.pem", dir)));

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_GRANT_TYPE, OIDC_PROTO_GRANT_TYPE_AUTHZ_CODE);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-code");

	oidc_proto_token_response_t tokens = {.expires_in = -1};
	ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), FALSE);
	ck_assert_ptr_null(tokens.token_type);

	(void)oidc_test_http_server_wait(srv);
	oidc_test_http_server_stop(srv);
}
END_TEST

/* the value of a single x-www-form-urlencoded parameter in a captured request body,
 * plus the number of times that parameter occurs in it */
static const char *e2e_form_param(apr_pool_t *pool, const char *body, const char *name, int *count) {
	const char *value = NULL;
	const char *needle = apr_psprintf(pool, "%s=", name);
	const char *p = body;
	*count = 0;
	while ((p != NULL) && (p = _oidc_strstr(p, needle)) != NULL) {
		/* only match at the start of the body or right after a parameter separator */
		if ((p == body) || (*(p - 1) == '&')) {
			(*count)++;
			p += _oidc_strlen(needle);
			const char *amp = _oidc_strstr(p, "&");
			if (value == NULL)
				value = (amp != NULL) ? apr_pstrmemdup(pool, p, amp - p) : apr_pstrdup(pool, p);
		} else {
			p += _oidc_strlen(needle);
		}
	}
	return value;
}

/* a "use_dpop_nonce" error must be retried with a nonce-bound DPoP proof *and* with freshly minted
 * client authentication: reusing the client_assertion of the failed attempt replays its one-time jti */
START_TEST(test_proto_token_endpoint_request_dpop_nonce_retry_new_assertion) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *c = oidc_test_cfg_get();
	oidc_provider_t *provider = oidc_cfg_provider_get(c);

	apr_table_t *extra = apr_table_make(r->pool, 1);
	apr_table_set(extra, OIDC_HTTP_HDR_DPOP_NONCE, "nonce-abc");
	oidc_test_http_response_t resp[2] = {
	    {.status_code = 400,
	     .content_type = "application/json",
	     .body = "{\"error\":\"use_dpop_nonce\"}",
	     .extra_headers = extra},
	    {.status_code = 200,
	     .content_type = "application/json",
	     .body = "{\"access_token\":\"AT-2\",\"token_type\":\"DPoP\",\"expires_in\":3600}"}};
	oidc_test_http_server_t *srv = oidc_test_http_server_start_seq(r->pool, resp, 2);
	ck_assert_ptr_nonnull(srv);
	oidc_cfg_provider_token_endpoint_url_set(r->pool, provider, oidc_test_http_server_url(srv, r->pool));
	oidc_cfg_provider_ssl_validate_server_set(r->pool, provider, 0);
	ck_assert_ptr_null(oidc_cfg_provider_dpop_mode_set(r->pool, provider, "required"));

	/* a private key for both the DPoP proof and the private_key_jwt client assertion */
	const char *dir = oidc_test_srcdir();
	cmd_parms *cmd = oidc_test_cmd_get(OIDCPrivateKeyFiles);
	ck_assert_ptr_null(oidc_cmd_private_keys_set(cmd, NULL, apr_psprintf(r->pool, "rsa-1#%s/private.pem", dir)));
	oidc_cfg_provider_client_id_set(r->pool, provider, "myclient");
	ck_assert_ptr_null(oidc_cfg_provider_token_endpoint_auth_set(r->pool, c, provider, OIDC_PROTO_PRIVATE_KEY_JWT));

	apr_table_t *params = apr_table_make(r->pool, 4);
	apr_table_setn(params, OIDC_PROTO_GRANT_TYPE, OIDC_PROTO_GRANT_TYPE_AUTHZ_CODE);
	apr_table_setn(params, OIDC_PROTO_CODE, "the-code");

	oidc_proto_token_response_t tokens = {.expires_in = -1};
	ck_assert_int_eq(oidc_proto_token_endpoint_request(r, c, provider, params, &tokens), TRUE);
	/* the retry response is the one that was parsed */
	ck_assert_str_eq(tokens.access_token, "AT-2");
	ck_assert_str_eq(tokens.token_type, "DPoP");

	ck_assert_int_eq(oidc_test_http_server_request_count(srv), 2);
	const oidc_test_http_captured_t *cap1 = oidc_test_http_server_captured(srv, 0);
	const oidc_test_http_captured_t *cap2 = oidc_test_http_server_captured(srv, 1);
	ck_assert_ptr_nonnull(cap1);
	ck_assert_ptr_nonnull(cap2);

	/* the retry carries the server-provided nonce in its DPoP proof */
	const char *dpop1 = apr_table_get(cap1->headers, OIDC_HTTP_HDR_DPOP);
	const char *dpop2 = apr_table_get(cap2->headers, OIDC_HTTP_HDR_DPOP);
	ck_assert_ptr_nonnull(dpop1);
	ck_assert_ptr_nonnull(dpop2);
	ck_assert_str_ne(dpop1, dpop2);

	/* and a new client assertion, with a new jti, exactly once in the form body */
	int n1 = 0, n2 = 0;
	const char *a1 = e2e_form_param(r->pool, cap1->body, OIDC_PROTO_CLIENT_ASSERTION, &n1);
	const char *a2 = e2e_form_param(r->pool, cap2->body, OIDC_PROTO_CLIENT_ASSERTION, &n2);
	ck_assert_ptr_nonnull(a1);
	ck_assert_ptr_nonnull(a2);
	ck_assert_int_eq(n1, 1);
	ck_assert_msg(n2 == 1, "the retry must carry exactly one client_assertion, found %d: %s", n2, cap2->body);
	ck_assert_str_ne(a1, a2);
	ck_assert_str_ne(e2e_jwt_jti(r, a1), e2e_jwt_jti(r, a2));

	oidc_test_http_server_stop(srv);
}
END_TEST

void oidc_test_proto_token(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "token", 30);
	tcase_add_test(tc, test_proto_token_endpoint_request_success);
	tcase_add_test(tc, test_proto_token_endpoint_request_error);
	tcase_add_test(tc, test_proto_token_refresh_request_success);
	tcase_add_test(tc, test_proto_token_endpoint_request_unsupported_token_type);
	tcase_add_test(tc, test_proto_token_endpoint_request_expires_in);
	tcase_add_test(tc, test_proto_token_endpoint_request_dpop_required_but_bearer);
	tcase_add_test(tc, test_proto_token_endpoint_request_dpop_required_but_missing_token_type);
	tcase_add_test(tc, test_proto_token_endpoint_request_dpop_nonce_retry_new_assertion);
}
