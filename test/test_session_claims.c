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
 */

#include "test_session.h"

/* claim black/whitelisting and the claim-size warning threshold */
START_TEST(test_session_claim_filtering) {
	request_rec *r = oidc_test_request_get();
	oidc_cfg_t *cfg = oidc_test_cfg_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	/* blacklist filters out the named claim */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCBlackListedClaims);
	ck_assert_ptr_null(oidc_cmd_black_listed_claims_set(cmd, NULL, "secret"));
	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "secret", "hide-me");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(oidc_json_object_get(stored, "sub"));
	ck_assert_ptr_null(oidc_json_object_get(stored, "secret"));
	oidc_json_decref(claims);
	cfg->black_listed_claims = NULL;

	/* whitelist keeps only the named claim */
	cmd = oidc_test_cmd_get(OIDCWhiteListedClaims);
	ck_assert_ptr_null(oidc_cmd_white_listed_claims_set(cmd, NULL, "sub"));
	claims = json_pack("{s:s,s:s}", "sub", "alice", "extra", "drop-me");
	oidc_session_set_userinfo_claims(r, session, claims);
	stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(oidc_json_object_get(stored, "sub"));
	ck_assert_ptr_null(oidc_json_object_get(stored, "extra"));
	oidc_json_decref(claims);
	cfg->white_listed_claims = NULL;

	/* a claim larger than the (env-var-lowered) threshold triggers the size warning */
	apr_table_set(r->subprocess_env, "OIDC_SESSION_WARN_CLAIM_SIZE", "8");
	claims = json_pack("{s:s}", "big", "a-claim-value-larger-than-eight-bytes");
	oidc_session_set_userinfo_claims(r, session, claims);
	stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(oidc_json_object_get(stored, "big"));
	apr_table_unset(r->subprocess_env, "OIDC_SESSION_WARN_CLAIM_SIZE");
	oidc_json_decref(claims);

	oidc_session_free(r, session);
}
END_TEST

#ifdef USE_LIBJQ
/* OIDCFilterClaimsExpr JQ-filters the claims before they are stored in the session */
START_TEST(test_session_claim_jq_filter) {
	request_rec *r = oidc_test_request_get();
	oidc_session_t *session = NULL;
	oidc_session_load(r, &session);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCFilterClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_filter_claims_expr_set(cmd, NULL, "{sub: .sub}"));

	oidc_json_t *claims = json_pack("{s:s,s:s}", "sub", "alice", "secret", "hide-me");
	oidc_session_set_userinfo_claims(r, session, claims);
	oidc_json_t *stored = oidc_session_get_userinfo_claims(r, session);
	ck_assert_ptr_nonnull(stored);
	ck_assert_ptr_nonnull(oidc_json_object_get(stored, "sub"));
	ck_assert_ptr_null(oidc_json_object_get(stored, "secret"));
	oidc_json_decref(claims);

	/* a filter that does not yield a JSON object drops the claims with an error */
	cmd = oidc_test_cmd_get(OIDCFilterClaimsExpr);
	ck_assert_ptr_null(oidc_cmd_filter_claims_expr_set(cmd, NULL, ".sub"));
	claims = json_pack("{s:s}", "sub", "alice");
	oidc_session_set_userinfo_claims(r, session, claims);
	ck_assert_ptr_null(oidc_session_get_userinfo_claims(r, session));
	oidc_json_decref(claims);

	oidc_session_free(r, session);
}
END_TEST
#endif

void oidc_test_session_claims(Suite *s) {
	TCase *c = oidc_test_tcase(s, "claims", 0);
	tcase_add_test(c, test_session_claim_filtering);
#ifdef USE_LIBJQ
	tcase_add_test(c, test_session_claim_jq_filter);
#endif
}
