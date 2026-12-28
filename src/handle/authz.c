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

#include <apr_lib.h>

#include "cfg/dir.h"
#include "handle/handle.h"
#include "http/http.h"
#include "metrics/metrics.h"
#include "util/html.h"
#include "util/jq.h"
#include "util/pcre.h"
#include "util/request_state.h"
#include "util/url.h"

static apr_byte_t oidc_authz_match_json_string(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	return (_oidc_strcmp(oidc_json_string_value(val), spec) == 0);
}

static apr_byte_t oidc_authz_match_json_integer(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	oidc_json_int_t i = 0;
	if ((spec == NULL) || (val == NULL))
		return FALSE;
	if (sscanf(spec, "%" OIDC_JSON_INT_FORMAT, &i) != 1) {
		oidc_warn(r, "integer parsing error for spec input: %s", spec);
		return FALSE;
	}
	return (oidc_json_integer_value(val) == i);
}

static apr_byte_t oidc_authz_match_json_real(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	double d = 0;
	if ((spec == NULL) || (val == NULL))
		return FALSE;
	if (sscanf(spec, "%lf", &d) != 1) {
		oidc_warn(r, "double parsing error for spec input: %s", spec);
		return FALSE;
	}
	return (oidc_json_real_value(val) == d);
}

static apr_byte_t oidc_authz_match_json_true(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	if ((spec == NULL) || (val == NULL))
		return FALSE;
	return (_oidc_strcmp(spec, "true") == 0);
}

static apr_byte_t oidc_authz_match_json_false(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	if ((spec == NULL) || (val == NULL))
		return FALSE;
	return (_oidc_strcmp(spec, "false") == 0);
}

static apr_byte_t oidc_authz_match_json_null(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	if ((spec == NULL) || (val == NULL))
		return FALSE;
	return (_oidc_strcmp(spec, "null") == 0);
}

typedef apr_byte_t(oidc_match_json_function_t)(request_rec *r, const char *spec, oidc_json_t *val, const char *key);

typedef struct oidc_authz_json_handler_t {
	oidc_json_type_t type;
	oidc_match_json_function_t *handler;
} oidc_authz_json_handler_t;

static apr_byte_t oidc_authz_match_json_array(request_rec *r, const char *spec, oidc_json_t *val, const char *key);

// clang-format off
static oidc_authz_json_handler_t _oidc_authz_json_handlers[] = {
	{ OIDC_JSON_TYPE_ARRAY, oidc_authz_match_json_array },
	{ OIDC_JSON_TYPE_STRING, oidc_authz_match_json_string },
	{ OIDC_JSON_TYPE_INTEGER, oidc_authz_match_json_integer },
	{ OIDC_JSON_TYPE_REAL, oidc_authz_match_json_real },
	{ OIDC_JSON_TYPE_TRUE, oidc_authz_match_json_true },
	{ OIDC_JSON_TYPE_FALSE, oidc_authz_match_json_false },
	{ OIDC_JSON_TYPE_NULL, oidc_authz_match_json_null },
	{ 0, NULL}
};
// clang-format on

static apr_byte_t oidc_authz_match_json_array_elem(request_rec *r, const char *spec, oidc_json_t *e, const char *key) {
	// avoid recursing into a nested array; matching needs to be done with the "." syntax
	if (oidc_json_typeof(e) != OIDC_JSON_TYPE_ARRAY)
		// loop over the JSON object type handlers
		for (const oidc_authz_json_handler_t *h = _oidc_authz_json_handlers; h->handler; h++)
			if (h->type == oidc_json_typeof(e))
				// found the handler for this type: its result decides the match
				return h->handler(r, spec, e, key);

	oidc_warn(r, "unhandled in-array JSON object type [%d] for key \"%s\"", oidc_json_typeof(e), key);
	return FALSE;
}

static apr_byte_t oidc_authz_match_json_array(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	oidc_json_t *e = NULL;

	if ((spec == NULL) || (val == NULL) || (key == NULL))
		return FALSE;

	// loop over the elements in the array, trying to find a match
	for (size_t i = 0; i < oidc_json_array_size(val); i++) {
		e = oidc_json_array_get(val, i);
		if (oidc_authz_match_json_array_elem(r, spec, e, key) == TRUE)
			return TRUE;
	}
	return FALSE;
}

static apr_byte_t oidc_authz_match_value(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	if ((spec == NULL) || (val == NULL) || (key == NULL))
		return FALSE;

	oidc_debug(r, "matching: spec=%s, key=%s", spec, key);

	for (const oidc_authz_json_handler_t *h = _oidc_authz_json_handlers; h->handler; h++) {
		if (h->type == oidc_json_typeof(val))
			return h->handler(r, spec, val, key);
	}

	oidc_warn(r, "unhandled JSON object type [%d] for key \"%s\"", oidc_json_typeof(val), (const char *)key);

	return FALSE;
}

typedef apr_byte_t(oidc_match_pcre_function_t)(request_rec *r, const char *, const oidc_json_t *, const char *,
					       struct oidc_pcre *);

typedef struct oidc_authz_pcre_handler_t {
	oidc_json_type_t type;
	oidc_match_pcre_function_t *handler;
} oidc_authz_pcre_handler_t;

static apr_byte_t oidc_authz_match_pcre_string(request_rec *r, const char *spec, const oidc_json_t *val,
					       const char *key, struct oidc_pcre *preg) {
	char *s_err = NULL;
	const char *s = oidc_json_string_value(val);

	if ((spec == NULL) || (val == NULL) || (key == NULL) || (preg == NULL))
		return FALSE;

	if (oidc_util_pcre_exec(r->pool, preg, s, (int)_oidc_strlen(s), &s_err) <= 0) {
		if (s_err)
			oidc_debug(r, "oidc_util_pcre_exec error: %s", s_err);
		return FALSE;
	}

	oidc_debug(r, "value \"%s\" matched regex \"%s\" for key \"%s\"", s, spec, key);

	return TRUE;
}

static apr_byte_t oidc_authz_match_pcre_array(request_rec *r, const char *spec, const oidc_json_t *val, const char *key,
					      struct oidc_pcre *);

// clang-format off
static oidc_authz_pcre_handler_t _oidc_authz_pcre_handlers[] = {
	{ OIDC_JSON_TYPE_ARRAY, oidc_authz_match_pcre_array },
	{ OIDC_JSON_TYPE_STRING, oidc_authz_match_pcre_string },
	{ 0, NULL }
};
// clang-format on

static apr_byte_t oidc_authz_match_pcre_array(request_rec *r, const char *spec, const oidc_json_t *val, const char *key,
					      struct oidc_pcre *preg) {

	const oidc_json_t *e = NULL;

	if ((spec == NULL) || (val == NULL) || (key == NULL) || (preg == NULL))
		return FALSE;

	// loop over the elements in the array, trying to find a match
	for (size_t i = 0; i < oidc_json_array_size(val); i++) {
		e = oidc_json_array_get(val, i);

		if (oidc_json_typeof(e) == OIDC_JSON_TYPE_STRING) {

			if (oidc_authz_match_pcre_string(r, spec, e, key, preg) == TRUE)
				return TRUE;

			// need to free any failed match to avoid a memory leak in subsequent calls to
			// oidc_util_pcre_exec
			oidc_util_pcre_free_match(preg);

			continue;
		}

		oidc_warn(r, "unhandled non-string in-array JSON object type [%d] for key \"%s\"", oidc_json_typeof(e),
			  key);
	}

	return FALSE;
}

static apr_byte_t oidc_authz_match_pcre(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	apr_byte_t rc = FALSE;
	struct oidc_pcre *preg = NULL;
	char *s_err = NULL;
	const oidc_authz_pcre_handler_t *h = NULL;

	if ((spec == NULL) || (val == NULL) || (key == NULL))
		return FALSE;

	preg = oidc_util_pcre_compile(r->pool, spec, &s_err);
	if (preg == NULL) {
		oidc_error(r, "pattern [%s] is not a valid regular expression: %s", spec, s_err ? s_err : "<n/a>");
		return FALSE;
	}

	// loop over the JSON object PCRE handlers
	for (h = _oidc_authz_pcre_handlers; h->handler; h++) {
		if (h->type != oidc_json_typeof(val))
			continue;
		// we found a handler, and possibly a match
		rc = h->handler(r, spec, val, key, preg);
		break;
	}

	// see if we have found an object handler
	if (h->handler == NULL)
		oidc_warn(r, "unhandled JSON object type [%d] for key \"%s\"", oidc_json_typeof(val), key);

	oidc_util_pcre_free(preg);

	return rc;
}

static apr_byte_t oidc_authz_separator_dot(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	if ((spec == NULL) || (val == NULL) || (key == NULL))
		return FALSE;
	if (oidc_json_is_object(val)) {
		oidc_debug(r, "attribute chunk matched, evaluating children of key: \"%s\".", key);
		return oidc_authz_match_claim(r, spec, val);
	}
	oidc_warn(r,
		  "JSON key \"%s\" matched a \".\" and child nodes should be evaluated, but the corresponding JSON "
		  "value is not an object",
		  key);
	return FALSE;
}

/* dispatch on the separator character that introduces the spec, rather than on a JSON type */
typedef struct oidc_authz_separator_handler_t {
	char sep;
	oidc_match_json_function_t *handler;
} oidc_authz_separator_handler_t;

// clang-format off
static oidc_authz_separator_handler_t _oidc_authz_separator_handlers[] = {
	{ OIDC_CHAR_COLON, oidc_authz_match_value },
	{ OIDC_CHAR_TILDE, oidc_authz_match_pcre },
	{ OIDC_CHAR_DOT, oidc_authz_separator_dot },
	{ 0, NULL }
};
// clang-format on

static apr_byte_t oidc_auth_handle_separator(request_rec *r, const char *key, oidc_json_t *val, const char *spec) {
	if ((spec == NULL) || (val == NULL) || (key == NULL))
		return FALSE;
	for (const oidc_authz_separator_handler_t *h = _oidc_authz_separator_handlers; h->handler; h++) {
		// NB: spec advances past each matched separator, so after a non-matching handler the
		// remaining handlers are compared against the following character (preserved behavior)
		if (h->sep != (*spec))
			continue;
		// skip the separator
		spec++;
		if (h->handler(r, spec, val, key) == TRUE)
			return TRUE;
	}
	return FALSE;
}

/*
 * The name of a claim may contain the characters that separate it from the value in a Require spec, e.g. a name in
 * the form of a URL, so the claim that a spec refers to is found by trying every claim whose name it starts with.
 * A provider that names its own claims could use that to satisfy a requirement on another claim with a value that
 * it cannot set, e.g. "Require claim iss:https://op.example.com" with a claim "iss:https" whose value is
 * the rest of that URL. Return the name of the shortest claim for which the spec reads as "<name>:<value>" or
 * "<name>~<regex>", i.e. the one that it most directly names: when there is such a claim it alone decides, and
 * no claim with a longer name is tried.
 */
static const char *oidc_authz_value_claim(const char *attr_spec, oidc_json_t *claims) {
	const char *result = NULL;
	size_t result_len = 0;
	void *iter = oidc_json_object_iter(claims);
	while (iter) {
		const char *key = oidc_json_object_iter_key(iter);
		const size_t len = _oidc_strlen(key);
		if ((_oidc_strncmp(attr_spec, key, len) == 0) &&
		    ((attr_spec[len] == OIDC_CHAR_COLON) || (attr_spec[len] == OIDC_CHAR_TILDE)) &&
		    ((result == NULL) || (len < result_len))) {
			result = key;
			result_len = len;
		}
		iter = oidc_json_object_iter_next(claims, iter);
	}
	return result;
}

/*
 * see if a the Require value matches with a set of provided claims
 */
apr_byte_t oidc_authz_match_claim(request_rec *r, const char *const attr_spec, oidc_json_t *claims) {

	const char *key = NULL;
	const char *attr_c = NULL;
	const char *spec_c = NULL;
	oidc_json_t *val = NULL;

	// if we don't have any claims, they can never match any Require claim primitive
	if ((claims == NULL) || (attr_spec == NULL))
		return FALSE;

	// the claim that decides on its own, if the spec names one directly
	const char *value_claim = oidc_authz_value_claim(attr_spec, claims);
	const size_t value_claim_len = _oidc_strlen(value_claim);

	// loop over all of the user claims to find one that matches the attr_spec
	void *iter = oidc_json_object_iter(claims);
	while (iter) {

		key = oidc_json_object_iter_key(iter);
		val = oidc_json_object_iter_value(iter);

		oidc_debug(r, "evaluating key \"%s\"", (const char *)key);

		// initialize pointers for traversing the attribute name and the Require spec
		attr_c = key;
		spec_c = attr_spec;

		// walk both strings until we get to the end of either or we find a differing character
		while ((*attr_c) && (*spec_c) && (*attr_c) == (*spec_c)) {
			attr_c++;
			spec_c++;
		}

		if (!(*attr_c)) {
			if ((value_claim != NULL) && (_oidc_strlen(key) > value_claim_len))
				oidc_debug(r, "not evaluating key \"%s\": the value of claim \"%s\" decides", key,
					   value_claim);
			else if (oidc_auth_handle_separator(r, key, val, spec_c) == TRUE)
				return TRUE;
		}

		iter = oidc_json_object_iter_next(claims, iter);
	}

	return FALSE;
}

#ifdef USE_LIBJQ

/*
 * see if a the Require value matches a configured expression
 */
static apr_byte_t oidc_authz_match_claims_expr(request_rec *r, const char *const attr_spec, oidc_json_t *claims) {
	apr_byte_t rv = FALSE;
	const char *str = NULL;

	oidc_debug(r, "enter: '%s'", attr_spec);

	str = oidc_util_jq_filter(r, claims, attr_spec);
	rv = (_oidc_strcmp(str, "true") == 0);

	return rv;
}

#endif

#define OIDC_AUTHZ_ERROR "OIDC_AUTHZ_ERROR"

static void oidc_authz_error_add(request_rec *r, const char *msg) {
	const char *envvar = NULL;
	if (r->subprocess_env != NULL) {
		envvar = apr_table_get(r->subprocess_env, OIDC_AUTHZ_ERROR);
		oidc_debug(r, "adding %s to environment variable %s=%s", msg, OIDC_AUTHZ_ERROR, envvar);
		apr_table_set(r->subprocess_env, OIDC_AUTHZ_ERROR,
			      apr_psprintf(r->pool, "%s%s%s", envvar ? envvar : "", envvar ? "," : "", msg ? msg : ""));
	}
}

/*
 * get the claims and id_token from request state
 */
static void oidc_authz_get_claims_idtoken_scope(request_rec *r, oidc_json_t **claims, oidc_json_t **id_token,
						const char **scope) {
	*claims = oidc_util_request_state_json_get(r, OIDC_REQUEST_STATE_KEY_CLAIMS);
	*id_token = oidc_util_request_state_json_get(r, OIDC_REQUEST_STATE_KEY_IDTOKEN);
	*scope = oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_SCOPE);
}

/*
 * merge the claims from the userinfo endpoint, the claims from the id_token, and the scope returned
 * from the userinfo endpoint into a single set of claims that can be used to authorize on
 */
static oidc_json_t *oidc_authz_merge_claims(request_rec *r) {
	oidc_json_t *result = oidc_json_object();
	oidc_json_t *claims = NULL;
	oidc_json_t *id_token = NULL;
	const char *scope = NULL;

	/* get the set of claims from the request state as they have been set in the authentication part earlier */
	oidc_authz_get_claims_idtoken_scope(r, &claims, &id_token, &scope);

	/* if scope was returned from the token endpoint, include it in the set of authorization claims */
	if (scope)
		oidc_json_object_set_new(result, OIDC_CLAIM_SCOPE, oidc_json_string(scope));

	/* merge userinfo claims into the authorization claims (take precedence over scope) */
	if (claims)
		oidc_json_merge(r, claims, result);

	/* merge id_token claims (e.g. "iss") into the authorization claims (take precedence over userinfo claims and
	 * scope) */
	if (id_token)
		oidc_json_merge(r, id_token, result);

	return result;
}

/*
 * check if this request should be passed to the content handler without applying authorization
 */
static apr_byte_t oidc_authz_skip_to_content_handler(request_rec *r) {
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY) != NULL)
		return TRUE;
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_AUTHN_POST) != NULL)
		return TRUE;
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_AUTHN_PRESERVE) != NULL)
		return TRUE;
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTTP) != NULL)
		return TRUE;
	if (oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_HTML) != NULL)
		return TRUE;
	return FALSE;
}

/*
 * A "Require claim" line holds one or more specifications, separated by whitespace and optionally in quotes,
 * each of which may contain Apache expression syntax. Its specifications are told apart when the configuration
 * is read and each one is compiled as an expression of its own, so that what a variable holds at run time is
 * part of the specification that it was written in: whitespace or a quote in it does not start another one.
 *
 * The line used to be evaluated as a whole and split into words afterwards, with ap_getword_conf. The functions
 * below find the words that this yields for the line as it is written, so that a line means what it meant:
 * they follow the escape sequences that the expression parser resolves and then the rules of ap_getword_conf.
 */

/* a specification in a "Require claim" line */
typedef struct oidc_authz_spec_t {
	/* the expression that yields it, NULL for one that is empty */
	const ap_expr_info_t *expr;
	/* the quote that it was written in, or 0 */
	char quote;
} oidc_authz_spec_t;

/* stands for the result of a part of an expression that is not known until the expression is evaluated */
#define OIDC_AUTHZ_EXPR_UNKNOWN (-1)

/* stands for the result of a part of an expression that yields nothing, whatever the request */
#define OIDC_AUTHZ_EXPR_NOTHING (-2)

/* nothing matched, as an outcome that is kept apart from a denial */
#define OIDC_AUTHZ_NO_MATCH AUTHZ_NEUTRAL

/*
 * see if a regular expression back reference starts at s: a dollar sign and a digit, which yields nothing in an
 * expression that is evaluated to a string
 */
static apr_byte_t oidc_authz_expr_is_backref(const char *s) {
	return (s[0] == '$') && apr_isdigit(s[1]);
}

/*
 * see if a variable starts at s: a percent sign and an opening brace
 */
static apr_byte_t oidc_authz_expr_is_variable(const char *s) {
	return (s[0] == '%') && (s[1] == '{');
}

/*
 * return the length of the variable that starts at s, including the variables in its argument
 */
static apr_size_t oidc_authz_expr_variable_len(const char *s) {
	apr_size_t n = 2;
	int depth = 1;
	while ((s[n] != '\0') && (depth > 0)) {
		if ((s[n] == '\\') && (s[n + 1] != '\0')) {
			/* an escaped character, a closing brace for one, is part of the argument */
			n++;
		} else if ((s[n] == '%') && (s[n + 1] == '{')) {
			depth++;
			n++;
		} else if (s[n] == '}') {
			depth--;
		}
		n++;
	}
	return n;
}

/*
 * return the length of the escape sequence that starts with a backslash and a digit at s, and the character
 * that it stands for: one to three octal digits; the expression parser refuses any other run of digits
 */
static apr_size_t oidc_authz_expr_octal(const char *s, int *c) {
	apr_size_t n = 1;
	int value = 0;
	apr_byte_t valid = TRUE;
	while (apr_isdigit(s[n])) {
		if ((s[n] > '7') || (n > 3))
			valid = FALSE;
		else
			value = (value * 8) + (s[n] - '0');
		n++;
	}
	if (valid && (value <= 0xff))
		*c = value;
	return n;
}

/*
 * return the length of the escape sequence that starts with a backslash at s, and the character that it
 * stands for in the result of the expression
 */
static apr_size_t oidc_authz_expr_escape(const char *s, int *c) {
	if (s[1] == '\0')
		return 1;
	if (apr_isdigit(s[1]))
		return oidc_authz_expr_octal(s, c);
	switch (s[1]) {
	case 'n':
		*c = '\n';
		break;
	case 'r':
		*c = '\r';
		break;
	case 't':
		*c = '\t';
		break;
	case 'b':
		*c = '\b';
		break;
	case 'f':
		*c = '\f';
		break;
	default:
		*c = (unsigned char)s[1];
		break;
	}
	return 2;
}

/*
 * return the length of the part of an expression that starts at s - a character, an escape sequence, a
 * variable or a back reference - and the character that it yields: OIDC_AUTHZ_EXPR_UNKNOWN for a variable,
 * whose value depends on the request, and OIDC_AUTHZ_EXPR_NOTHING for a part that yields nothing
 */
static apr_size_t oidc_authz_expr_part(const char *s, int *c) {
	apr_size_t n = 0;
	*c = OIDC_AUTHZ_EXPR_UNKNOWN;
	if (oidc_authz_expr_is_variable(s))
		return oidc_authz_expr_variable_len(s);
	if (oidc_authz_expr_is_backref(s)) {
		*c = OIDC_AUTHZ_EXPR_NOTHING;
		return 2;
	}
	if (s[0] != '\\') {
		*c = (unsigned char)s[0];
		return 1;
	}
	n = oidc_authz_expr_escape(s, c);
	if (*c != '\0')
		return n;
	/* the parser cuts the text off at a NUL character, up to the next variable or back reference */
	*c = OIDC_AUTHZ_EXPR_NOTHING;
	while ((s[n] != '\0') && (oidc_authz_expr_is_variable(s + n) == FALSE) &&
	       (oidc_authz_expr_is_backref(s + n) == FALSE))
		n += ((s[n] == '\\') && (s[n + 1] != '\0')) ? 2 : 1;
	return n;
}

/*
 * see if a part of an expression yields whitespace
 */
static apr_byte_t oidc_authz_expr_is_space(int c) {
	return (c >= 0) && apr_isspace(c);
}

/*
 * skip what does not start a specification: whitespace and what yields nothing
 */
static const char *oidc_authz_spec_skip(const char *s) {
	int c = 0;
	apr_size_t n = 0;
	while (*s != '\0') {
		n = oidc_authz_expr_part(s, &c);
		if ((c != OIDC_AUTHZ_EXPR_NOTHING) && (oidc_authz_expr_is_space(c) == FALSE))
			break;
		s += n;
	}
	return s;
}

/*
 * return the end of the specification without quotes that starts at s: the next whitespace
 */
static const char *oidc_authz_spec_end(const char *s) {
	int c = 0;
	apr_size_t n = 0;
	while (*s != '\0') {
		n = oidc_authz_expr_part(s, &c);
		if (oidc_authz_expr_is_space(c))
			break;
		s += n;
	}
	return s;
}

/*
 * return the length of what a backslash takes with it in a specification in quotes: the quote or the backslash
 * that follows it at s, together with what yields nothing in between
 */
static apr_size_t oidc_authz_spec_escaped_len(const char *s, char quote) {
	int c = OIDC_AUTHZ_EXPR_NOTHING;
	apr_size_t len = 0;
	while ((s[len] != '\0') && (c == OIDC_AUTHZ_EXPR_NOTHING))
		len += oidc_authz_expr_part(s + len, &c);
	return ((c == quote) || (c == '\\')) ? len : 0;
}

/*
 * return the end of the specification in quotes whose text starts at s, and where the line continues after
 * it: at the quote that closes it, a quote or a backslash that follows a backslash being part of the text
 */
static const char *oidc_authz_spec_end_quoted(const char *s, char quote, const char **next) {
	int c = 0;
	apr_size_t n = 0;
	while (*s != '\0') {
		n = oidc_authz_expr_part(s, &c);
		if (c == quote) {
			*next = s + n;
			return s;
		}
		if (c == '\\')
			n += oidc_authz_spec_escaped_len(s + n, quote);
		s += n;
	}
	*next = s;
	return s;
}

/*
 * compile text as an expression that yields a string
 */
static const char *oidc_authz_expr_compile(cmd_parms *cmd, const char *text, const ap_expr_info_t **expr) {
	const char *expr_err = NULL;

	*expr = ap_expr_parse_cmd(cmd, text, AP_EXPR_FLAG_STRING_RESULT, &expr_err, NULL);
	if (expr_err != NULL)
		return apr_pstrcat(cmd->temp_pool, "Cannot parse expression in require line: ", expr_err, NULL);

	return NULL;
}

/*
 * parse the specification that starts at *s into an expression and set *s to where the line continues after it
 */
static const char *oidc_authz_spec_parse(cmd_parms *cmd, const char **s, oidc_authz_spec_t *spec) {
	const char *text = *s;
	const char *end = NULL;
	int c = 0;
	const apr_size_t n = oidc_authz_expr_part(text, &c);

	spec->expr = NULL;
	spec->quote = '\0';

	if ((c == '"') || (c == '\'')) {
		spec->quote = (char)c;
		text += n;
		end = oidc_authz_spec_end_quoted(text, spec->quote, s);
	} else {
		end = oidc_authz_spec_end(text);
		*s = end;
	}

	/* nothing between the quotes: there is no expression to evaluate */
	if (end == text)
		return NULL;

	return oidc_authz_expr_compile(cmd, apr_pstrmemdup(cmd->pool, text, end - text), &spec->expr);
}

/*
 * parse the specifications of a "Require claim" line when the configuration is read
 */
const char *oidc_authz_24_parse_config(cmd_parms *cmd, const char *require_line, const void **parsed_require_line) {
	apr_array_header_t *specs = apr_array_make(cmd->pool, 4, sizeof(oidc_authz_spec_t));
	const char *line = require_line ? require_line : "";
	const char *s = oidc_authz_spec_skip(line);
	const ap_expr_info_t *whole = NULL;

	/* the line has to be an expression as a whole, as it had to be before: text that yields nothing is not
	 * part of a specification, so that an error in it would not be found otherwise */
	const char *err = oidc_authz_expr_compile(cmd, line, &whole);

	while ((*s != '\0') && (err == NULL)) {
		err = oidc_authz_spec_parse(cmd, &s, apr_array_push(specs));
		s = oidc_authz_spec_skip(s);
	}

	if (err != NULL)
		return err;

	*parsed_require_line = specs;

	return NULL;
}

/*
 * undo the quoting of a specification as ap_getword_conf does for a word: two backslashes stand for one and,
 * within quotes, a backslash and the quote stand for that quote
 */
static const char *oidc_authz_spec_unquote(apr_pool_t *pool, const char *s, char quote) {
	char *result = NULL;
	char *o = NULL;
	if (strchr(s, '\\') == NULL)
		return s;
	result = apr_palloc(pool, _oidc_strlen(s) + 1);
	o = result;
	while (*s != '\0') {
		if ((s[0] == '\\') && ((s[1] == '\\') || ((quote != '\0') && (s[1] == quote))))
			s++;
		*o = *s;
		o++;
		s++;
	}
	*o = '\0';
	return result;
}

/*
 * evaluate a specification for this request; returns NULL when its expression cannot be evaluated
 */
static const char *oidc_authz_spec_evaluate(request_rec *r, const oidc_authz_spec_t *spec, const char *require_args) {
	const char *err = NULL;
	const char *value = NULL;
	if (spec->expr == NULL)
		return "";
	value = ap_expr_str_exec(r, spec->expr, &err);
	if (err != NULL) {
		oidc_error(r, "could not evaluate expression '%s': %s", require_args, err);
		return NULL;
	}
	return (value != NULL) ? oidc_authz_spec_unquote(r->pool, value, spec->quote) : "";
}

/*
 * see if the claims match a specification
 */
static apr_byte_t oidc_authz_spec_match(request_rec *r, oidc_json_t *claims, const char *require_args, const char *w,
					oidc_authz_match_claim_fn_type match_claim_fn) {
	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	oidc_debug(r, "evaluating claim/expr specification: %s", w);

	/* see if we can match any of out input claims against this Require'd value */
	if (match_claim_fn(r, w, claims) == FALSE)
		return FALSE;

	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_AUTHZ_MATCH_REQUIRE_CLAIM, require_args);

	oidc_debug(r, "require claim/expr '%s' matched", w);

	return TRUE;
}

/*
 * match the claims against the specifications that were parsed from a "Require claim" line
 */
static authz_status oidc_authz_24_match_specs(request_rec *r, oidc_json_t *claims, const char *require_args,
					      const apr_array_header_t *specs,
					      oidc_authz_match_claim_fn_type match_claim_fn, int *count) {
	const char **words = apr_pcalloc(r->pool, (specs->nelts + 1) * sizeof(const char *));

	/* evaluate all of them first: a line with an expression that cannot be evaluated matches nothing */
	for (int i = 0; i < specs->nelts; i++) {
		words[i] = oidc_authz_spec_evaluate(r, &APR_ARRAY_IDX(specs, i, oidc_authz_spec_t), require_args);
		if (words[i] == NULL)
			return AUTHZ_DENIED;
	}

	for (int i = 0; i < specs->nelts; i++) {
		if (words[i][0] != '\0') {
			(*count)++;
			if (oidc_authz_spec_match(r, claims, require_args, words[i], match_claim_fn) == TRUE)
				return AUTHZ_GRANTED;
		} else if (APR_ARRAY_IDX(specs, i, oidc_authz_spec_t).quote != '\0') {
			/* an empty word ends the list that ap_getword_conf yields, so one in quotes does that
			 * here; one without quotes would not have been a word */
			break;
		}
	}

	return OIDC_AUTHZ_NO_MATCH;
}

/*
 * match the claims against the words of a Require line that was not parsed beforehand
 */
static authz_status oidc_authz_24_match_words(request_rec *r, oidc_json_t *claims, const char *require_args,
					      oidc_authz_match_claim_fn_type match_claim_fn, int *count) {
	const char *t = require_args ? require_args : "";
	const char *w = ap_getword_conf(r->pool, &t);

	while ((w != NULL) && (w[0] != '\0')) {
		(*count)++;
		if (oidc_authz_spec_match(r, claims, require_args, w, match_claim_fn) == TRUE)
			return AUTHZ_GRANTED;
		w = ap_getword_conf(r->pool, &t);
	}

	return OIDC_AUTHZ_NO_MATCH;
}

/*
 * Apache >=2.4 authorization routine: match the claims from the authenticated user against the Require primitive
 */
authz_status oidc_authz_24_worker(request_rec *r, oidc_json_t *claims, const char *require_args,
				  const void *parsed_require_args, oidc_authz_match_claim_fn_type match_claim_fn) {

	const oidc_cfg_t *cfg = ap_get_module_config(r->server->module_config, &auth_openidc_module);
	int count_oauth_claims = 0;
	authz_status rc = OIDC_AUTHZ_NO_MATCH;

	/* needed for anonymous authentication */
	if (r->user == NULL)
		return AUTHZ_DENIED_NO_USER;

	/* if no claims, impossible to satisfy */
	if (!claims)
		return AUTHZ_DENIED;

	/* loop over the Required specifications */
	if (parsed_require_args != NULL)
		rc = oidc_authz_24_match_specs(r, claims, require_args, parsed_require_args, match_claim_fn,
					       &count_oauth_claims);
	else
		rc = oidc_authz_24_match_words(r, claims, require_args, match_claim_fn, &count_oauth_claims);
	if (rc != OIDC_AUTHZ_NO_MATCH)
		return rc;

	/* if there wasn't anything after the Require claims directive... */
	if (count_oauth_claims == 0) {
		oidc_warn(r, "'require claim/expr' missing specification(s) in configuration, denying");
	}

	OIDC_METRICS_COUNTER_INC_VALUE(r, cfg, OM_AUTHZ_ERROR_REQUIRE_CLAIM, require_args);

	oidc_debug(r, "could not match require claim expression '%s'", require_args);
	oidc_authz_error_add(r, require_args);

	return AUTHZ_DENIED;
}

#define OIDC_OAUTH_BEARER_SCOPE_ERROR "OIDC_OAUTH_BEARER_SCOPE_ERROR"
#define OIDC_OAUTH_BEARER_SCOPE_ERROR_VALUE                                                                            \
	"Bearer error=\"insufficient_scope\", error_description=\"Different scope(s) or other claims required\""

/*
 * find out which action we need to take when encountering an unauthorized request
 */
static authz_status oidc_authz_24_unauthorized_user(request_rec *r) {

	const char *html_head = NULL;

	oidc_debug(r, "enter");

	oidc_cfg_t *c = ap_get_module_config(r->server->module_config, &auth_openidc_module);

	if (_oidc_strnatcasecmp(ap_auth_type(r), OIDC_AUTH_TYPE_OPENID_OAUTH20) == 0) {
		/* counted without a value: the access token of this request was accepted; one that is rejected
		 * never gets here and is counted, with the check that it failed, in oidc_oauth_check_userid */
		OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHZ_ERROR_OAUTH20);
		oidc_debug(r, "setting environment variable %s to \"%s\" for usage in mod_headers",
			   OIDC_OAUTH_BEARER_SCOPE_ERROR, OIDC_OAUTH_BEARER_SCOPE_ERROR_VALUE);
		apr_table_set(r->subprocess_env, OIDC_OAUTH_BEARER_SCOPE_ERROR, OIDC_OAUTH_BEARER_SCOPE_ERROR_VALUE);
		return AUTHZ_DENIED;
	}

	/* see if we've configured OIDCUnAutzAction for this path */
	switch (oidc_cfg_dir_unautz_action_get(r)) {
	case OIDC_UNAUTZ_RETURN403:
	case OIDC_UNAUTZ_RETURN401:
		OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHZ_ACTION_401);
		oidc_util_html_send_error(r, "Authorization Error", oidc_cfg_dir_unauthz_arg_get(r), HTTP_UNAUTHORIZED);
		return AUTHZ_DENIED;
	case OIDC_UNAUTZ_RETURN302:
		OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHZ_ACTION_302);
		html_head = apr_psprintf(r->pool, "<meta http-equiv=\"refresh\" content=\"0; url=%s\">",
					 oidc_util_html_escape(r->pool, oidc_cfg_dir_unauthz_arg_get(r)));
		oidc_util_html_send(r, "Authorization Error Redirect", html_head, NULL, NULL, HTTP_UNAUTHORIZED);
		r->header_only = 1;
		return AUTHZ_DENIED;
	case OIDC_UNAUTZ_AUTHENTICATE:
		/* Do not redirect requests that cannot complete authentication; OIDCUnAuthAction may identify them. */
		if (oidc_cfg_dir_unauth_expr_is_set(r) == TRUE) {
			if (oidc_cfg_dir_unauth_action_get(r) != OIDC_UNAUTH_AUTHENTICATE) {
				OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHZ_ACTION_401);
				return AUTHZ_DENIED;
			}
		} else if (oidc_request_is_auth_capable(r) == FALSE) {
			OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHZ_ACTION_401);
			return AUTHZ_DENIED;
		}

		OIDC_METRICS_COUNTER_INC(r, c, OM_AUTHZ_ACTION_AUTH);

		break;
	}

	const oidc_request_authn_t authn = {
	    .original_url = oidc_util_url_cur(r, oidc_cfg_x_forwarded_headers_get(c)),
	    .auth_request_params = oidc_cfg_dir_path_auth_request_params_get(r),
	    .path_scope = oidc_cfg_dir_path_scope_get(r),
	};
	oidc_request_authenticate_user(r, c, &authn);

	const char *location = oidc_http_hdr_out_location_get(r);

	if ((oidc_util_request_state_get(r, OIDC_REQUEST_STATE_KEY_DISCOVERY) != NULL) && (location == NULL))
		return AUTHZ_GRANTED;

	if (location != NULL) {
		oidc_debug(r, "send HTML refresh with authorization redirect: %s", location);
		oidc_http_hdr_out_location_set(r, NULL);
		html_head = apr_psprintf(r->pool, "<meta http-equiv=\"refresh\" content=\"0; url=%s\">",
					 oidc_util_html_escape(r->pool, location));
		oidc_util_html_send(r, "Stepup Authentication", html_head, NULL, NULL, HTTP_UNAUTHORIZED);
		r->header_only = 1;
	}

	return AUTHZ_DENIED;
}

/*
 * generic Apache >=2.4 authorization hook for this module
 * handles both OpenID Connect or OAuth 2.0 in the same way, based on the claims stored in the session
 */
authz_status oidc_authz_24_checker(request_rec *r, const char *require_args, const void *parsed_require_args,
				   oidc_authz_match_claim_fn_type match_claim_fn) {

	oidc_debug(r, "enter: (r->user=%s) require_args=\"%s\"", r->user, require_args);

	/* check for anonymous access and PASS mode */
	if ((r->user != NULL) && (_oidc_strlen(r->user) == 0)) {
		if (oidc_cfg_dir_unauth_action_get(r) == OIDC_UNAUTH_PASS)
			return AUTHZ_GRANTED;
		if (oidc_authz_skip_to_content_handler(r) == TRUE)
			return AUTHZ_GRANTED;
		if (r->method_number == M_OPTIONS)
			return AUTHZ_GRANTED;
	}

	/* Rebuild merged claims for each authorization phase or subrequest; request state may have changed. */
	oidc_json_t *claims = oidc_authz_merge_claims(r);

	/* dispatch to the >=2.4 specific authz routine */
	authz_status rc = oidc_authz_24_worker(r, claims, require_args, parsed_require_args, match_claim_fn);

	/* cleanup */
	if (claims)
		oidc_json_decref(claims);

	if ((rc == AUTHZ_DENIED) && ap_auth_type(r))
		rc = oidc_authz_24_unauthorized_user(r);

	return rc;
}

authz_status oidc_authz_24_checker_claim(request_rec *r, const char *require_args, const void *parsed_require_args) {
	return oidc_authz_24_checker(r, require_args, parsed_require_args, oidc_authz_match_claim);
}

#ifdef USE_LIBJQ
authz_status oidc_authz_24_checker_claims_expr(request_rec *r, const char *require_args,
					       const void *parsed_require_args) {
	return oidc_authz_24_checker(r, require_args, parsed_require_args, oidc_authz_match_claims_expr);
}
#endif
