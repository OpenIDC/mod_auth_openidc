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

/* handle/authz.c, authz_spec.c and authz_match.c: the Require directives, their arguments and the claims they are
 * matched against */

#include "test_handle.h"

/*
 * Tests migrated from the legacy test/test.c TST_ASSERT-based suite: the Require-claim authz
 * worker.
 */

/* helper that re-applies the same Require-claim pattern used throughout the legacy tests */
static authz_status _legacy_authz(request_rec *r, oidc_json_t *json, const char *require_args) {
	const void *parsed = NULL;
	ck_assert_ptr_null(oidc_authz_spec_parse_line(oidc_test_cmd_get("Require"), require_args, &parsed));
	ck_assert_ptr_nonnull(parsed);
	return oidc_authz_24_worker(r, json, require_args, parsed, oidc_authz_match_claim);
}

/*
 * The specifications of a "Require claim" line are told apart when the configuration is read and each one is
 * evaluated as an expression of its own. The tests below record what a line is evaluated to with a match
 * function that never matches. The expression stubs are a model of httpd: that the result is what httpd makes
 * of these lines was established by comparing two builds of the module in httpd itself.
 */
static apr_array_header_t *_authz_recorded = NULL;

static apr_byte_t _authz_record(request_rec *r, const char *spec, oidc_json_t *claims) {
	(void)claims;
	APR_ARRAY_PUSH(_authz_recorded, const char *) = apr_pstrdup(r->pool, spec);
	return FALSE;
}

/* have a line evaluated that was parsed beforehand, with the match function that records and never matches */
static void _authz_evaluate(request_rec *r, const char *line, const void *parsed) {
	oidc_json_t *claims = oidc_json_object();
	r->user = "dummy";
	_authz_recorded = apr_array_make(r->pool, 4, sizeof(const char *));
	ck_assert_int_eq(oidc_authz_24_worker(r, claims, line, parsed, _authz_record), AUTHZ_DENIED);
	oidc_json_decref(claims);
	/* a line that is denied is added to a list in the request environment, which is copied each time: that
	 * adds up over the thousands of lines that one request is used for here */
	apr_table_unset(r->subprocess_env, "OIDC_AUTHZ_ERROR");
}

/* the words of a line that is evaluated as a whole and split afterwards, which is what a line used to mean */
static const apr_array_header_t *_authz_words(request_rec *r, const char *line) {
	apr_array_header_t *words = apr_array_make(r->pool, 4, sizeof(const char *));
	ap_expr_info_t whole;
	memset(&whole, 0, sizeof(whole));
	whole.filename = line;
	const char *t = ap_expr_str_exec(r, &whole, NULL);
	const char *w = ap_getword_conf(r->pool, &t);
	while (w[0] != '\0') {
		APR_ARRAY_PUSH(words, const char *) = w;
		w = ap_getword_conf(r->pool, &t);
	}
	return words;
}

/* assert that the specifications that were recorded for a line are the expected ones */
static void _authz_assert_recorded(const char *line, const apr_array_header_t *expected) {
	const apr_array_header_t *specs = _authz_recorded;
	ck_assert_msg(specs->nelts == expected->nelts, "\"%s\": %d specifications, expected %d", line, specs->nelts,
		      expected->nelts);
	for (int i = 0; i < specs->nelts; i++)
		ck_assert_msg(
		    _oidc_strcmp(APR_ARRAY_IDX(specs, i, const char *), APR_ARRAY_IDX(expected, i, const char *)) == 0,
		    "\"%s\": specification %d is \"%s\", expected \"%s\"", line, i,
		    APR_ARRAY_IDX(specs, i, const char *), APR_ARRAY_IDX(expected, i, const char *));
}

/* assert that a line is accepted and evaluated to the expected specifications */
static void _authz_assert_specs(request_rec *r, const char *line, const apr_array_header_t *expected) {
	const void *parsed = NULL;
	ck_assert_ptr_null(oidc_authz_spec_parse_line(oidc_test_cmd_get("Require"), line, &parsed));
	ck_assert_ptr_nonnull(parsed);
	_authz_evaluate(r, line, parsed);
	_authz_assert_recorded(line, expected);
}

/* assert that a line is evaluated to the given specifications; the list ends with NULL */
static void _authz_assert_specs_are(request_rec *r, const char *line, ...) {
	apr_array_header_t *expected = apr_array_make(r->pool, 4, sizeof(const char *));
	va_list ap;
	va_start(ap, line);
	const char *spec = va_arg(ap, const char *);
	while (spec != NULL) {
		APR_ARRAY_PUSH(expected, const char *) = spec;
		spec = va_arg(ap, const char *);
	}
	va_end(ap);
	_authz_assert_specs(r, line, expected);
}

/* quoting and escape sequences: a line means what it meant when it was split after it was evaluated */
START_TEST(test_handle_authz_specs_quoting) {
	_authz_assert_specs_are(r, "sub:a sub:b", "sub:a", "sub:b", NULL);
	_authz_assert_specs_are(r, "  sub:a \t sub:b  ", "sub:a", "sub:b", NULL);
	_authz_assert_specs_are(r, "\"name:Hans Jones\" 'dept:Human Resources' sub:a", "name:Hans Jones",
				"dept:Human Resources", "sub:a", NULL);
	_authz_assert_specs_are(r, "\"a\"b c", "a", "b", "c", NULL);
	_authz_assert_specs_are(r, "a\"b c\"", "a\"b", "c\"", NULL);
	_authz_assert_specs_are(r, "\"not closed a b", "not closed a b", NULL);

	/* the expression parser takes a backslash off, so that one for a regular expression is written twice */
	_authz_assert_specs_are(r, "\"email~^alice@example\\\\.com$\"", "email~^alice@example\\.com$", NULL);
	_authz_assert_specs_are(r, "email~^alice@example\\\\.com$", "email~^alice@example\\.com$", NULL);
	_authz_assert_specs_are(r, "\"sub~^user\\\\d+$\"", "sub~^user\\d+$", NULL);
	_authz_assert_specs_are(r, "\"name~\\w+ Jones$\"", "name~w+ Jones$", NULL);
	_authz_assert_specs_are(r, "\"a\\\\\\\\b\"", "a\\b", NULL);

	/* an escape sequence for a space separates two specifications, one for a quote opens or closes one */
	_authz_assert_specs_are(r, "a\\ b", "a", "b", NULL);
	_authz_assert_specs_are(r, "a\\40b a\\tb", "a", "b", "a", "b", NULL);
	_authz_assert_specs_are(r, "\\\"a b\\\" c", "a b", "c", NULL);
	_authz_assert_specs_are(r, "\\42a b\\42 c", "a b", "c", NULL);
	_authz_assert_specs_are(r, "\\47a b\\47 c", "a b", "c", NULL);
	_authz_assert_specs_are(r, "\"a\\\\\\\" b\" c", "a\" b", "c", NULL);
	_authz_assert_specs_are(r, "'a\\\\\\' b' c", "a' b", "c", NULL);
	_authz_assert_specs_are(r, "a\\101b", "aAb", NULL);

	/* an empty specification in quotes ends the list, as an empty word did */
	_authz_assert_specs_are(r, "sub:a \"\" sub:b", "sub:a", NULL);
	_authz_assert_specs_are(r, "", NULL);
	_authz_assert_specs_are(r, "   ", NULL);
	_authz_assert_specs_are(r, NULL, NULL);

	/* text after a NUL character is cut off, a back reference is empty */
	_authz_assert_specs_are(r, "a\\0b c", "a", NULL);
	_authz_assert_specs_are(r, "a $1 b$2 $3\"c d\"", "a", "b", "c d", NULL);
	_authz_assert_specs_are(r, "\\0x y$1\"c d\" \"e\\\\$2\" f\"", "c d", "e\" f", NULL);
}
END_TEST

/* what a variable holds is part of the specification that it is written in */
START_TEST(test_handle_authz_specs_variables) {
	apr_table_set(r->headers_in, "X-Dept", "sales");
	_authz_assert_specs_are(r, "\"dept:%{HTTP:X-Dept}\" sub:a", "dept:sales", "sub:a", NULL);
	_authz_assert_specs_are(r, "dept:%{HTTP:X-Dept} sub:a", "dept:sales", "sub:a", NULL);
	_authz_assert_specs_are(r, "dept:\\%{HTTP:X-Dept}", "dept:%{HTTP:X-Dept}", NULL);
	/* text after a NUL character is cut off up to the next variable, which an escaped percent does not start */
	_authz_assert_specs_are(r, "a\\0b %{HTTP:X-Dept} c", "asales", "c", NULL);
	_authz_assert_specs_are(r, "a\\0b\\%{HTTP:X-Dept} c", "a", NULL);
	_authz_assert_specs_are(r, "x:%{HTTP:%{HTTP:X-Dept}} \"y %{HTTP:X\\}} z\"", "x:", "y  z", NULL);

	/* whitespace and quotes in it do not start another specification */
	apr_table_set(r->headers_in, "X-Dept", "x\" \"sub~.");
	_authz_assert_specs_are(r, "\"dept:%{HTTP:X-Dept}\" sub:a", "dept:x\" \"sub~.", "sub:a", NULL);
	apr_table_set(r->headers_in, "X-Dept", "x' 'sub~.");
	_authz_assert_specs_are(r, "'dept:%{HTTP:X-Dept}' sub:a", "dept:x' 'sub~.", "sub:a", NULL);
	apr_table_set(r->headers_in, "X-Dept", "x sub~.");
	_authz_assert_specs_are(r, "dept:%{HTTP:X-Dept} sub:a", "dept:x sub~.", "sub:a", NULL);
	apr_table_set(r->headers_in, "X-Dept", "\"sub~.\"");
	_authz_assert_specs_are(r, "%{HTTP:X-Dept} sub:a", "\"sub~.\"", "sub:a", NULL);
	apr_table_set(r->headers_in, "X-Dept", "Human Resources");
	_authz_assert_specs_are(r, "dept:%{HTTP:X-Dept}", "dept:Human Resources", NULL);

	/* a backslash at the end of it does not take the closing quote with it */
	apr_table_set(r->headers_in, "X-Dept", "x\\");
	_authz_assert_specs_are(r, "\"dept:%{HTTP:X-Dept}\" sub:a", "dept:x\\", "sub:a", NULL);
	/* two backslashes in it stand for one, as in any word */
	apr_table_set(r->headers_in, "X-Dept", "a\\\\b");
	_authz_assert_specs_are(r, "\"dept:%{HTTP:X-Dept}\" dept:%{HTTP:X-Dept}", "dept:a\\b", "dept:a\\b", NULL);

	/* one that is empty: a specification without quotes is not there, one in quotes ends the list */
	apr_table_unset(r->headers_in, "X-Dept");
	_authz_assert_specs_are(r, "%{HTTP:X-Dept} sub:a", "sub:a", NULL);
	_authz_assert_specs_are(r, "sub:a \"%{HTTP:X-Dept}\" sub:b", "sub:a", NULL);
	apr_table_set(r->subprocess_env, "HINT", "h1");
	_authz_assert_specs_are(r, "\"uid:%{ENV:HINT}\"", "uid:h1", NULL);
}
END_TEST

/* a line whose variables hold no whitespace, quote or backslash is evaluated to the words that it was split into
 * before */
START_TEST(test_handle_authz_specs_as_before) {
	static const char *const lines[] = {
	    "sub:user42",
	    "\"email~^alice@example\\\\.com$\"",
	    "\"sub~^user\\\\d+$\"",
	    "\"name~\\w+ Jones$\"",
	    "\"name:Hans Jones\"",
	    "sub:nobody sub:user42",
	    "\"dept:%{HTTP:X-A}\"",
	    "dept:%{HTTP:X-A}",
	    "\"\" sub:user42",
	    "%{HTTP:X-None} sub:user42",
	    "\"%{HTTP:X-None}\" sub:user42",
	    "\"a\"b c",
	    "a\"b c\"",
	    "'a b' \"c d\"",
	    "\"unterminated a b",
	    "a\\ b",
	    "a\\40b",
	    "\"a\\42 b\" c",
	    "\\\"a b\\\"",
	    "a\\\\\\\\b",
	    "\"a\\\\\\\" b\" c",
	    "\"a\\\\\" b",
	    "a\\0b c",
	    "\"a\\0b\" c",
	    "$1\"a b\"",
	    "a $1 b $0",
	    "sub~^a{1,3}$",
	    "x:%{md5:%{HTTP:X-A}} y",
	    "\"x %{HTTP:X-A\\}} y\" z",
	    "$0+\"A|%{HTTP:X-None}\\w",
	    "\",\"\\bx1",
	    "\\'sub^  =\\f''",
	    ")\\134%{nosuchvar}=  x1 \\\"\"\\ '",
	    "%{HTTP:X-B} +$0 a\\101",
	    "\\$ A*$1x1sub%{HTTP:X-A\\}}user\\x",
	    "\"\\}|~",
	    "user $\\f$1%{HTTP:X-B}",
	    "\\42",
	    "=%{HTTP:X-A\\}}A\\42'",
	    "\"%{HTTP:X-A}\t%{HTTP:%{HTTP:X-A}}=\\7\"\"",
	    "\"\\7",
	    "\",",
	    "\\fsub",
	    ").*\\r^)user\\w",
	    "\\d'%{HTTP:X-None}?\",  b+~. \\\"",
	    "\\}% \"\\. (\\ |",
	    ".\\134user*\"\\.%{HTTP:X-A}\\\\%{HTTP:X-B}).\"\\\"a",
	    "(\\\\\\7\"    \"'\"'",
	    "'.",
	    "%{HTTP:X-A\\}}(\"",
	    "'%{HTTP:X-A\\}}:,",
	    "\\%",
	    "'~@aa:'",
	    "-\\\"!%{HTTP:X-None}^\t/",
	    "%{HTTP:X+ \";\\w~",
	    "\\b*' ,",
	    "*\\134\\d\" \"'\\z",
	    "\"~*\\  ,%{HTTP:X-A})   'a",
	    "-!\"\\\\z",
	    "\"$0\\\\z",
	    "\\\".|%{nosuchvar}.*\"",
	    "\\134",
	    "b%{HTTP:X-B}    \\.",
	    "~-;\\%:'\\f?/",
	    "\\nb\\47\"",
	};

	apr_table_set(r->headers_in, "X-A", "alpha");
	apr_table_set(r->headers_in, "X-B", "be.ta");
	for (size_t i = 0; i < sizeof(lines) / sizeof(lines[0]); i++)
		_authz_assert_specs(r, lines[i], _authz_words(r, lines[i]));
}
END_TEST

/* make up a line from the given characters */
static const char *_authz_random_line(request_rec *r, unsigned int *seed, const char *alphabet, size_t max) {
	const size_t n = strlen(alphabet);
	*seed = (*seed * 1103515245U) + 12345U;
	const size_t len = (*seed >> 16) % max;
	char *line = apr_pcalloc(r->pool, len + 1);
	for (size_t i = 0; i < len; i++) {
		*seed = (*seed * 1103515245U) + 12345U;
		line[i] = alphabet[(*seed >> 16) % n];
	}
	return line;
}

/* the same for lines that are made up of the characters that tell specifications apart */
START_TEST(test_handle_authz_specs_random) {
	unsigned int seed = 20261209;
	const void *parsed = NULL;
	int compared = 0;

	/* without a variable: the words that the line was split into before; a line that is refused, for an
	 * escape sequence that the expression parser does not know, was refused before */
	for (int i = 0; i < 4000; i++) {
		const char *line = _authz_random_line(r, &seed, "\\\\\\\\\"\"''  \t$0179a:n.b", 24);
		if (oidc_authz_spec_parse_line(oidc_test_cmd_get("Require"), line, &parsed) == NULL) {
			_authz_evaluate(r, line, parsed);
			_authz_assert_recorded(line, _authz_words(r, line));
			compared++;
		}
	}
	ck_assert_int_gt(compared, 3000);

	/* with variables, closed or not: a line that is accepted is evaluated, whatever it holds */
	for (int i = 0; i < 4000; i++) {
		const char *line = _authz_random_line(r, &seed, "\\\\\"' $0%%{{}}a:HTTP", 24);
		if (oidc_authz_spec_parse_line(oidc_test_cmd_get("Require"), line, &parsed) == NULL)
			_authz_evaluate(r, line, parsed);
	}
}
END_TEST

/* a claim is matched against the specifications, and a line that cannot be parsed or evaluated matches nothing */
START_TEST(test_handle_authz_specs_match) {
	const void *parsed = NULL;
	oidc_json_t *claims = NULL;
	r->user = "dummy";
	const char *json = "{\"sub\":\"mallory\",\"dept\":\"none\",\"name\":\"Hans Jones\"}";
	ck_assert_int_eq(oidc_json_decode_object(r, json, &claims), TRUE);

	ck_assert_int_eq(_legacy_authz(r, claims, "sub:alice \"name:Hans Jones\""), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, claims, "sub:alice name:Hans Jones"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, claims, "\"name~^\\\\w+ Jones$\""), AUTHZ_GRANTED);

	/* a value that says more than one thing does not add a specification that matches */
	apr_table_set(r->headers_in, "X-Dept", "none");
	ck_assert_int_eq(_legacy_authz(r, claims, "\"dept:%{HTTP:X-Dept}\""), AUTHZ_GRANTED);
	apr_table_set(r->headers_in, "X-Dept", "x\" \"sub~.");
	ck_assert_int_eq(_legacy_authz(r, claims, "\"dept:%{HTTP:X-Dept}\""), AUTHZ_DENIED);
	apr_table_set(r->headers_in, "X-Dept", "x sub~.");
	ck_assert_int_eq(_legacy_authz(r, claims, "dept:%{HTTP:X-Dept}"), AUTHZ_DENIED);

	/* a value that starts with a separator is a value: it is not a regular expression or the name of a child,
	 * also when it does not match */
	apr_table_set(r->headers_in, "X-Dept", "~.");
	ck_assert_int_eq(_legacy_authz(r, claims, "\"dept:%{HTTP:X-Dept}\""), AUTHZ_DENIED);
	apr_table_set(r->headers_in, "X-Dept", "~^n");
	ck_assert_int_eq(_legacy_authz(r, claims, "\"dept:%{HTTP:X-Dept}\""), AUTHZ_DENIED);
	apr_table_set(r->headers_in, "X-Dept", ".x:y");
	ck_assert_int_eq(_legacy_authz(r, claims, "\"dept:%{HTTP:X-Dept}\""), AUTHZ_DENIED);
	apr_table_unset(r->headers_in, "X-Dept");
	ck_assert_int_eq(_legacy_authz(r, claims, "dept:~."), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, claims, "dept~:."), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, claims, "dept~^no"), AUTHZ_GRANTED);

	/* an empty specification in quotes ends the list before one that would match */
	ck_assert_int_eq(_legacy_authz(r, claims, "\"\" sub:mallory"), AUTHZ_DENIED);

	/* an expression that cannot be evaluated denies, also when a specification before it matches */
	ck_assert_int_eq(_legacy_authz(r, claims, "sub:mallory \"x:%{error:now}\""), AUTHZ_DENIED);

	/* an expression that cannot be parsed is a configuration error: the stubbed parser refuses "#" and an
	 * escape sequence that httpd does not know */
	cmd_parms *cmd = oidc_test_cmd_get("Require");
	ck_assert_ptr_nonnull(oidc_authz_spec_parse_line(cmd, "sub:mallory # sub:a", &parsed));
	ck_assert_ptr_nonnull(oidc_authz_spec_parse_line(cmd, "sub:mallory \"x:a\\8\"", &parsed));
	/* also in text that is in none of the specifications, because it comes after a NUL character */
	ck_assert_ptr_nonnull(oidc_authz_spec_parse_line(cmd, "sub:mallory \\0 \\8", &parsed));
	ck_assert_ptr_nonnull(oidc_authz_spec_parse_line(cmd, "\\0\\1234", &parsed));
	ck_assert_ptr_null(parsed);

	/* a line that was not parsed beforehand is split into words as it is */
	ck_assert_int_eq(oidc_authz_24_worker(r, claims, "sub:alice \"name:Hans Jones\"", NULL, oidc_authz_match_claim),
			 AUTHZ_GRANTED);
	ck_assert_int_eq(oidc_authz_24_worker(r, claims, NULL, NULL, oidc_authz_match_claim), AUTHZ_DENIED);

	oidc_json_decref(claims);
}
END_TEST

START_TEST(test_handle_legacy_authz_worker) {
	r->user = "dummy";

	const char *claims = "{"
			     "\"sub\":\"stef\","
			     "\"areal\":1.1,"
			     "\"anull\":null,"
			     "\"anint\":99,"
			     "\"anegativeint\":-99,"
			     "\"aminusoneint\":-1,"
			     "\"atilde\":\"~x\","
			     "\"adot\":\".x:y\","
			     "\"nested\":{\"level1\":{\"level2\":\"hans\"},"
			     "\"nestedarray\":[\"b\",\"c\",true,\"false\",[\"d\",\"e\"]],"
			     "\"somebool\":false},"
			     "\"somearray\":[\"one\",\"two\",\"three\"],"
			     "\"somebool\":false,"
			     "\"sometrue\":true,"
			     "\"realm_access\":{\"roles\":[\"someRole1\",\"someRole2\"]},"
			     "\"resource_access\":{\"someClient\":{\"roles\":[\"someRole3\",\"someRole4\"]}},"
			     "\"https://test.com/pay\":\"alot\","
			     "\"https://company.com/productAccess\":[\"snake2\",\"snake2ref\",\"fxt\"]"
			     "}";
	json_error_t err;
	oidc_json_t *json = json_loads(claims, 0, &err);
	ck_assert_msg(json != NULL, "JSON parsed [%s]", err.text);

	/* simple sub claim — denied / granted */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sub:hans"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sub:stef"), AUTHZ_GRANTED);

	/* nested-dotted-path claims */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1.level2:hans"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray:a"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray:c"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1:a"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim somebool:a"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim somebool.level1:a"), AUTHZ_DENIED);

	/* Keycloak-style role checks */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim realm_access.roles:someRole1"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim resource_access.someClient.roles:someRole4"),
			 AUTHZ_GRANTED);

	/* namespaced (URI-shaped) keys */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim https://test.com/pay:alot"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim https://company.com/productAccess:snake2"),
			 AUTHZ_GRANTED);

	/* PCRE expressions */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1.level2~.an."), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1.level2~zan."), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray~."), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray~.b"), AUTHZ_DENIED);
	/* every string in an array is tried, the first and the ones after it */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray~^b$"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray~^c$"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim email~...$"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sub~...$"), AUTHZ_GRANTED);
	/* repeated evaluation of the same pattern exercises the compiled-pattern cache hit path */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sub~...$"), AUTHZ_GRANTED);

	/* the separator after the name of the claim decides how the rest is compared, and it alone */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested:.level1.level2:hans"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1:.level2:hans"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.level1.level2:~.an."), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim atilde:~x"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim atilde~^~x$"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim adot:.x:y"), AUTHZ_GRANTED);

	/* numeric / null comparisons */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim areal:1.1"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anull:null"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim areal:null"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:99"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:100"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anegativeint:-99"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anegativeint:$99"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim aminusoneint:-1"), AUTHZ_GRANTED);
	/* a number is the whole of the value in the specification */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:99abc"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:99.0"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:99999999999999999999"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anint:+99"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim areal:1.1x"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim areal:1.1.1"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim areal:"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim areal:11e-1"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim anull:x"), AUTHZ_DENIED);

	/* true and false are matched by that word only */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sometrue:true"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim sometrue:false"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim somebool:false"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim somebool:true"), AUTHZ_DENIED);

	/* a value in an array is matched by its type, but an array in an array is not looked into */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray:true"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim nested.nestedarray:d"), AUTHZ_DENIED);

	oidc_json_decref(json);
}
END_TEST

/* a line that is denied is added to OIDC_AUTHZ_ERROR, for an error document to tell what was required */
START_TEST(test_handle_authz_error_env) {
	r->user = "dummy";
	oidc_json_t *json = json_pack("{s:s}", "sub", "alice");

	ck_assert_ptr_null(apr_table_get(r->subprocess_env, "OIDC_AUTHZ_ERROR"));
	ck_assert_int_eq(_legacy_authz(r, json, "sub:bob"), AUTHZ_DENIED);
	ck_assert_table_str(r->subprocess_env, "OIDC_AUTHZ_ERROR", "sub:bob");
	ck_assert_int_eq(_legacy_authz(r, json, "sub:carol email~x"), AUTHZ_DENIED);
	ck_assert_table_str(r->subprocess_env, "OIDC_AUTHZ_ERROR", "sub:bob,sub:carol email~x");

	/* a line that is granted adds nothing */
	ck_assert_int_eq(_legacy_authz(r, json, "sub:alice"), AUTHZ_GRANTED);
	ck_assert_table_str(r->subprocess_env, "OIDC_AUTHZ_ERROR", "sub:bob,sub:carol email~x");

	oidc_json_decref(json);
}
END_TEST

/* the name of a claim may itself contain ":" or "~", so a provider could name a claim "iss:https" and give it the
 * rest of the value that "Require claim iss:https://..." asks for; when the claim that the spec names is there,
 * it alone decides */
START_TEST(test_handle_authz_claim_name_cannot_take_over_value) {
	oidc_json_t *json = NULL;
	r->user = "dummy";

	/* what a provider other than https://idp.example.com can put in its id_token or userinfo response */
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{"
						 "\"iss\":\"https://rogue.example.net\","
						 "\"iss:https\":\"//idp.example.com\","
						 "\"iss~^https\":\"//idp\\\\.example\\\\.com$\","
						 "\"aud\":[\"client_id\"],"
						 "\"aud:api\":\"//orders\","
						 "\"groups\":[\"users\"],"
						 "\"groups:urn\":\"admins\""
						 "}",
						 &json),
			 TRUE);

	ck_assert_int_eq(_legacy_authz(r, json, "Require claim iss:https://idp.example.com"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim iss~^https://idp\\.example\\.com$"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim aud:api://orders"), AUTHZ_DENIED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim groups:urn:admins"), AUTHZ_DENIED);

	/* the claims that the specs name still match on their own values */
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim iss:https://rogue.example.net"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim iss~^https://rogue\\."), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim aud:client_id"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim groups:users"), AUTHZ_GRANTED);
	oidc_json_decref(json);

	/* names that contain a separator keep working when no shorter claim reads the spec as its value, also
	 * next to a claim that the spec only reaches into as an object */
	json = NULL;
	ck_assert_int_eq(oidc_json_decode_object(r,
						 "{"
						 "\"https://test.com/pay\":\"alot\","
						 "\"urn:oid:1.3.6.1.4.1.5923.1.1.1.7\":[\"urn:x:staff\"],"
						 "\"realm\":{\"roles\":[\"a\"]},"
						 "\"realm.roles\":[\"b\"]"
						 "}",
						 &json),
			 TRUE);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim https://test.com/pay:alot"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim urn:oid:1.3.6.1.4.1.5923.1.1.1.7:urn:x:staff"),
			 AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim realm.roles:a"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim realm.roles:b"), AUTHZ_GRANTED);
	ck_assert_int_eq(_legacy_authz(r, json, "Require claim realm.roles:c"), AUTHZ_DENIED);
	oidc_json_decref(json);
}
END_TEST

/*
 * Tests for handle/authz.c — drive oidc_authz_24_checker_claim through the
 * anonymous shortcuts, the OAuth20 vs OpenID-Connect denial branches and
 * the OIDCUnAutzAction policy paths so oidc_authz_24_unauthorized_user,
 * oidc_authz_merge_claims, oidc_authz_get_claims_idtoken_scope and
 * oidc_authz_skip_to_content_handler all get exercised.
 */

START_TEST(test_handle_authz_24_claim_granted_from_idtoken) {
	r->user = apr_pstrdup(r->pool, "alice");
	/* seed an id_token in the request state so merge_claims has something to evaluate */
	oidc_json_t *id_token = json_pack("{s:s}", "sub", "alice");
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);
	oidc_json_decref(id_token);

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:alice", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

#ifdef USE_LIBJQ
/* Require claims_expr: the jq expression evaluates to true against the
 * claims merged from the request state */
START_TEST(test_handle_authz_24_claims_expr_granted) {
	r->user = apr_pstrdup(r->pool, "alice");
	oidc_json_t *id_token = json_pack("{s:s,s:[s,s]}", "sub", "alice", "groups", "users", "admins");
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);
	oidc_json_decref(id_token);

	/* NB: the Require line is split on unquoted whitespace by ap_getword_conf,
	 * so a real-world jq expression argument is either quoted or space-free */
	authz_status rc = oidc_authz_24_checker_claims_expr(r, ".groups|index(\"admins\")!=null", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

/* Require claims_expr: a jq expression that does not evaluate to true denies */
START_TEST(test_handle_authz_24_claims_expr_denied) {
	r->user = apr_pstrdup(r->pool, "alice");
	oidc_json_t *id_token = json_pack("{s:s}", "sub", "alice");
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);
	oidc_json_decref(id_token);

	authz_status rc = oidc_authz_24_checker_claims_expr(r, ".sub==\"bob\"", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
}
END_TEST
#endif

START_TEST(test_handle_authz_24_anonymous_unauth_pass) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAuthAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "pass", NULL));

	r->user = apr_pstrdup(r->pool, "");
	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

START_TEST(test_handle_authz_24_anonymous_skip_via_discovery_state) {
	r->user = apr_pstrdup(r->pool, "");
	/* discovery state set => skip_to_content_handler short-circuits to GRANTED */
	oidc_util_request_state_set(r, OIDC_REQUEST_STATE_KEY_DISCOVERY, "1");

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

START_TEST(test_handle_authz_24_anonymous_options_method) {
	r->user = apr_pstrdup(r->pool, "");
	r->method_number = M_OPTIONS;

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL);
	ck_assert_int_eq(rc, AUTHZ_GRANTED);
}
END_TEST

/*
 * the request states that send an anonymous request on to the content handler, one at a time: each of them
 * grants on its own, and without any of them the request is not granted
 */
START_TEST(test_handle_authz_24_anonymous_skip_via_each_state) {
	static const char *const keys[] = {OIDC_REQUEST_STATE_KEY_DISCOVERY, OIDC_REQUEST_STATE_KEY_AUTHN_POST,
					   OIDC_REQUEST_STATE_KEY_AUTHN_PRESERVE, OIDC_REQUEST_STATE_KEY_HTTP,
					   OIDC_REQUEST_STATE_KEY_HTML};
	for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
		r->user = apr_pstrdup(r->pool, "");
		oidc_util_request_state_set(r, keys[i], "1");
		ck_assert_msg(oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL) == AUTHZ_GRANTED,
			      "request state \"%s\" did not skip authorization", keys[i]);
		oidc_util_request_state_set(r, keys[i], NULL);
	}
}
END_TEST

START_TEST(test_handle_authz_24_anonymous_without_skip_not_granted) {
	r->user = apr_pstrdup(r->pool, "");

	ck_assert_int_ne(oidc_authz_24_checker_claim(r, "claim sub:nobody", NULL), AUTHZ_GRANTED);
}
END_TEST

/* OIDCUnAuthAction pass is about anonymous requests: an authenticated user still has to match the claims */
START_TEST(test_handle_authz_24_authenticated_unauth_pass_still_checks_claims) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAuthAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "pass", NULL));

	r->user = apr_pstrdup(r->pool, "alice");
	oidc_json_t *id_token = json_pack("{s:s}", "sub", "alice");
	oidc_util_request_state_json_set(r, OIDC_REQUEST_STATE_KEY_IDTOKEN, id_token);
	oidc_json_decref(id_token);

	ck_assert_int_ne(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_GRANTED);
	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:alice", NULL), AUTHZ_GRANTED);
}
END_TEST

START_TEST(test_handle_authz_24_oauth20_denied) {
	r->user = apr_pstrdup(r->pool, "alice");
	/* setting r->ap_auth_type doesn't influence ap_auth_type(r) in the fixture
	 * (that reads from core_dir_config), so we just verify the worker denies
	 * when the claim doesn't match the id_token */
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_OAUTH20);

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
}
END_TEST

START_TEST(test_handle_authz_24_oauth20_sets_bearer_scope_error) {
	r->user = apr_pstrdup(r->pool, "alice");
	/* oidc_test_set_auth_type actually drives ap_auth_type(r), unlike r->ap_auth_type
	 * in this fixture, so this reaches the OAuth20-specific denial branch in
	 * oidc_authz_24_unauthorized_user rather than the OIDCUnAutzAction switch */
	oidc_test_set_auth_type(OIDC_AUTH_TYPE_OPENID_OAUTH20);

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	ck_assert_table_str(r->subprocess_env, "OIDC_OAUTH_BEARER_SCOPE_ERROR",
			    "Bearer error=\"insufficient_scope\", error_description=\"Different scope(s) or other "
			    "claims required\"");

	oidc_test_set_auth_type(NULL);
}
END_TEST

/*
 * AuthType auth-openidc takes a request with an access token as OAuth 2.0 and any other as OpenID Connect. A request
 * with a token that is valid and not authorized is answered as OAuth 2.0 is: denied, with the error for the
 * WWW-Authenticate header. It was answered with the OIDCUnAutzAction that is for a browser: a page that sends it
 * to the provider to log in, with a state cookie, or a redirect, to a client that has presented a token.
 */
START_TEST(test_handle_authz_24_mixed_with_a_token_is_denied_as_oauth20) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "auth", NULL));
	apr_table_set(r->headers_in, "Accept", "text/html");
	oidc_test_set_auth_type(OIDC_AUTH_TYPE_OPENID_BOTH);

	/* authenticated with an access token, which is what the authentication of such a request leaves behind */
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_OAUTH20);
	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_DENIED);
	ck_assert_msg(oidc_util_request_state_get(r, "sent_body") == NULL,
		      "a request with an access token was answered with a page: %s",
		      oidc_util_request_state_get(r, "sent_body"));
	ck_assert_int_eq(r->header_only, 0);
	ck_assert_ptr_null(apr_table_get(r->err_headers_out, "Set-Cookie"));
	ck_assert_table_str(r->subprocess_env, "OIDC_OAUTH_BEARER_SCOPE_ERROR",
			    "Bearer error=\"insufficient_scope\", error_description=\"Different scope(s) or other "
			    "claims required\"");

	/* authenticated with a session under the same AuthType: the action for a browser, as it was */
	apr_table_unset(r->subprocess_env, "OIDC_OAUTH_BEARER_SCOPE_ERROR");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);
	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_DENIED);
	ck_assert_int_eq(r->header_only, 1);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_ptr_nonnull(_oidc_strstr(body, "https://idp.example.com/authorize"));
	ck_assert_ptr_null(apr_table_get(r->subprocess_env, "OIDC_OAUTH_BEARER_SCOPE_ERROR"));

	oidc_test_set_auth_type(NULL);
}
END_TEST

START_TEST(test_handle_authz_24_unauthz_authenticate_redirects) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	/* OIDCUnAutzAction must be explicitly set to "auth" - the default is 403, which never
	 * reaches the OIDC_UNAUTHZ_AUTHENTICATE case at all */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "auth", NULL));

	/* An HTML-capable request without an unauth expression reaches static-provider step-up authentication. */
	apr_table_set(r->headers_in, "Accept", "text/html");
	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	ck_assert_int_eq(r->header_only, 1);
	/* the real authorization redirect was captured into the HTML refresh meta tag, not
	 * left on the outgoing Location header (that was cleared) */
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));
	/* oidc_util_html_send writes straight to the response body via ap_pass_brigade; the
	 * test stub captures that under the "sent_body" request state key */
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "https://idp.example.com/authorize") != NULL,
		      "stepup body carries the authorization redirect");
}
END_TEST

START_TEST(test_handle_authz_24_unauthz_authenticate_xhr_denied_401) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	/* OIDCUnAutzAction must be explicitly set to "auth" to reach the AUTHENTICATE case */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "auth", NULL));

	/* no unauth_expression configured, and an XHR-shaped request is not auth-capable,
	 * so the exception check denies with a plain 401 instead of redirecting */
	apr_table_set(r->headers_in, "X-Requested-With", "XMLHttpRequest");

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));
	ck_assert_ptr_null(oidc_util_request_state_get(r, "sent_body"));
}
END_TEST

START_TEST(test_handle_authz_24_unauthz_authenticate_expr_bypasses_xhr_check) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	/* OIDCUnAutzAction must be explicitly set to "auth" to reach the AUTHENTICATE case */
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(oidc_test_cmd_get(OIDCUnAutzAction), dir_cfg, "auth", NULL));

	/*
	 * An OIDCUnAuthAction expression replaces the XHR heuristic. Here the stub evaluator reports
	 * an error, so the default authenticate action drives the redirect.
	 */
	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAuthAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauth_action_set(cmd, dir_cfg, "401", "req('X-Requested-With')"));
	apr_table_set(r->headers_in, "X-Requested-With", "XMLHttpRequest");

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	/* the XHR header did NOT stop the redirect: the stepup HTML-refresh page was sent */
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "https://idp.example.com/authorize") != NULL,
		      "stepup body carries the authorization redirect despite the XHR header");
}
END_TEST

START_TEST(test_handle_authz_24_oidc_unauthz_return_401) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "401", "Denied"));

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
}
END_TEST

START_TEST(test_handle_authz_24_oidc_unauthz_return_302) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);

	cmd_parms *cmd = oidc_test_cmd_get(OIDCUnAutzAction);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(cmd, dir_cfg, "302", "https://www.example.com/denied"));

	authz_status rc = oidc_authz_24_checker_claim(r, "claim sub:bob", NULL);
	ck_assert_int_eq(rc, AUTHZ_DENIED);
	/* the redirect is a refresh in the page that is sent, with only its headers */
	ck_assert_int_eq(r->header_only, 1);
	const char *body = oidc_util_request_state_get(r, "sent_body");
	ck_assert_ptr_nonnull(body);
	ck_assert_msg(_oidc_strstr(body, "url=https://www.example.com/denied") != NULL, "refresh to the URL: %s", body);
}
END_TEST

/* with OIDCMetadataDir the provider is chosen on the discovery page that the content handler sends, so the
 * request is let through to it, with an empty user */
START_TEST(test_handle_authz_24_unauthz_authenticate_discovery) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(oidc_test_cmd_get(OIDCUnAutzAction), dir_cfg, "auth", NULL));
	apr_table_set(r->headers_in, "Accept", "text/html");
	e2e_discovery_set_empty_metadata_dir(r);

	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_GRANTED);
	ck_assert_str_eq(r->user, "");
	ck_assert_ptr_nonnull(oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY));
	ck_assert_ptr_null(apr_table_get(r->headers_out, "Location"));
}
END_TEST

/* a step-up authentication request that cannot be made, here for want of the provider's metadata, is denied */
START_TEST(test_handle_authz_24_unauthz_authenticate_fails) {
	oidc_dir_cfg_t *dir_cfg = ap_get_module_config(r->per_dir_config, &auth_openidc_module);
	r->user = apr_pstrdup(r->pool, "alice");
	r->ap_auth_type = apr_pstrdup(r->pool, OIDC_AUTH_TYPE_OPENID_CONNECT);
	ck_assert_ptr_null(oidc_cmd_dir_unauthz_action_set(oidc_test_cmd_get(OIDCUnAutzAction), dir_cfg, "auth", NULL));
	apr_table_set(r->headers_in, "Accept", "text/html");
	ck_assert_ptr_null(
	    oidc_cfg_provider_metadata_url_set(r->pool, oidc_cfg_provider_get(cfg), "http://127.0.0.1:1/metadata"));

	ck_assert_int_eq(oidc_authz_24_checker_claim(r, "claim sub:bob", NULL), AUTHZ_DENIED);
	ck_assert_str_eq(r->user, "alice");
	ck_assert_ptr_null(oidc_util_request_state_get(r, "sent_body"));
}
END_TEST

void oidc_test_handle_authz(Suite *s) {
	TCase *tc = oidc_test_tcase(s, "authz", 0);
	tcase_add_test(tc, test_handle_legacy_authz_worker);
	tcase_add_test(tc, test_handle_authz_error_env);
	tcase_add_test(tc, test_handle_authz_specs_quoting);
	tcase_add_test(tc, test_handle_authz_specs_variables);
	tcase_add_test(tc, test_handle_authz_specs_as_before);
	tcase_add_test(tc, test_handle_authz_specs_random);
	tcase_add_test(tc, test_handle_authz_specs_match);
	tcase_add_test(tc, test_handle_authz_claim_name_cannot_take_over_value);
	tcase_add_test(tc, test_handle_authz_24_claim_granted_from_idtoken);
#ifdef USE_LIBJQ
	tcase_add_test(tc, test_handle_authz_24_claims_expr_granted);
	tcase_add_test(tc, test_handle_authz_24_claims_expr_denied);
#endif
	tcase_add_test(tc, test_handle_authz_24_anonymous_unauth_pass);
	tcase_add_test(tc, test_handle_authz_24_anonymous_skip_via_discovery_state);
	tcase_add_test(tc, test_handle_authz_24_anonymous_options_method);
	tcase_add_test(tc, test_handle_authz_24_anonymous_skip_via_each_state);
	tcase_add_test(tc, test_handle_authz_24_anonymous_without_skip_not_granted);
	tcase_add_test(tc, test_handle_authz_24_authenticated_unauth_pass_still_checks_claims);
	tcase_add_test(tc, test_handle_authz_24_oauth20_denied);
	tcase_add_test(tc, test_handle_authz_24_oauth20_sets_bearer_scope_error);
	tcase_add_test(tc, test_handle_authz_24_mixed_with_a_token_is_denied_as_oauth20);
	tcase_add_test(tc, test_handle_authz_24_oidc_unauthz_return_401);
	tcase_add_test(tc, test_handle_authz_24_oidc_unauthz_return_302);
	tcase_add_test(tc, test_handle_authz_24_unauthz_authenticate_redirects);
	tcase_add_test(tc, test_handle_authz_24_unauthz_authenticate_xhr_denied_401);
	tcase_add_test(tc, test_handle_authz_24_unauthz_authenticate_expr_bypasses_xhr_check);
	tcase_add_test(tc, test_handle_authz_24_unauthz_authenticate_discovery);
	tcase_add_test(tc, test_handle_authz_24_unauthz_authenticate_fails);
}
