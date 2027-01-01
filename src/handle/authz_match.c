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
 * Whether a set of claims matches a specification of a "Require claim" line, or the expression of a
 * "Require claims_expr" line
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include <errno.h>
#include <stdlib.h>

#include "handle/handle.h"
#include "util/jq.h"
#include "util/pcre.h"

/*
 * a number in a spec is the whole of what follows the separator: "5abc" is not 5
 */
static apr_byte_t oidc_authz_match_json_integer(request_rec *r, const char *spec, const oidc_json_t *val) {
	char *end = NULL;
	errno = 0;
	const oidc_json_int_t i = strtoll(spec, &end, 10);
	if ((end == spec) || (*end != '\0') || (errno == ERANGE)) {
		oidc_warn(r, "integer parsing error for spec input: %s", spec);
		return FALSE;
	}
	return (oidc_json_integer_value(val) == i);
}

static apr_byte_t oidc_authz_match_json_real(request_rec *r, const char *spec, const oidc_json_t *val) {
	char *end = NULL;
	errno = 0;
	const double d = strtod(spec, &end);
	if ((end == spec) || (*end != '\0') || (errno == ERANGE)) {
		oidc_warn(r, "double parsing error for spec input: %s", spec);
		return FALSE;
	}
	return (oidc_json_real_value(val) == d);
}

/*
 * match a value that is not an array or an object, on its own or as an element of an array
 */
static apr_byte_t oidc_authz_match_json_scalar(request_rec *r, const char *spec, const oidc_json_t *val,
					       const char *key) {
	switch (oidc_json_typeof(val)) {
	case OIDC_JSON_TYPE_STRING:
		return (_oidc_strcmp(oidc_json_string_value(val), spec) == 0);
	case OIDC_JSON_TYPE_INTEGER:
		return oidc_authz_match_json_integer(r, spec, val);
	case OIDC_JSON_TYPE_REAL:
		return oidc_authz_match_json_real(r, spec, val);
	case OIDC_JSON_TYPE_TRUE:
		return (_oidc_strcmp(spec, "true") == 0);
	case OIDC_JSON_TYPE_FALSE:
		return (_oidc_strcmp(spec, "false") == 0);
	case OIDC_JSON_TYPE_NULL:
		return (_oidc_strcmp(spec, "null") == 0);
	default:
		oidc_warn(r, "unhandled JSON object type [%d] for key \"%s\"", oidc_json_typeof(val), key);
		return FALSE;
	}
}

static apr_byte_t oidc_authz_match_json_array(request_rec *r, const char *spec, const oidc_json_t *val,
					      const char *key) {
	// loop over the elements in the array, trying to find a match
	for (size_t i = 0; i < oidc_json_array_size(val); i++) {
		const oidc_json_t *e = oidc_json_array_get(val, i);
		// avoid recursing into a nested array or object; matching needs to be done with the "." syntax
		if (oidc_json_is_array(e) || oidc_json_is_object(e))
			oidc_warn(r, "unhandled in-array JSON object type [%d] for key \"%s\"", oidc_json_typeof(e),
				  key);
		else if (oidc_authz_match_json_scalar(r, spec, e, key) == TRUE)
			return TRUE;
	}
	return FALSE;
}

static apr_byte_t oidc_authz_match_value(request_rec *r, const char *spec, oidc_json_t *val, const char *key) {
	if ((spec == NULL) || (val == NULL) || (key == NULL))
		return FALSE;

	oidc_debug(r, "matching: spec=%s, key=%s", spec, key);

	if (oidc_json_is_array(val))
		return oidc_authz_match_json_array(r, spec, val, key);
	return oidc_authz_match_json_scalar(r, spec, val, key);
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
static const oidc_authz_pcre_handler_t _oidc_authz_pcre_handlers[] = {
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

/* not a pointer to const: the children of an object are visited with an iterator, which takes a non-const object */
typedef apr_byte_t(oidc_match_json_function_t)(request_rec *r, const char *spec, oidc_json_t *val, const char *key);

/* dispatch on the separator character that introduces the spec, rather than on a JSON type */
typedef struct oidc_authz_separator_handler_t {
	char sep;
	oidc_match_json_function_t *handler;
} oidc_authz_separator_handler_t;

// clang-format off
static const oidc_authz_separator_handler_t _oidc_authz_separator_handlers[] = {
	{ ':', oidc_authz_match_value },
	{ '~', oidc_authz_match_pcre },
	{ '.', oidc_authz_separator_dot },
	{ 0, NULL }
};
// clang-format on

static apr_byte_t oidc_authz_handle_separator(request_rec *r, const char *key, oidc_json_t *val, const char *spec) {
	if ((spec == NULL) || (val == NULL) || (key == NULL))
		return FALSE;
	/* the separator that follows the name of the claim says how the rest of the spec is compared, and it alone:
	 * what comes after it is a value, a regular expression or the name of a child, also when that starts with
	 * a separator itself, as a value that was taken from the request may */
	for (const oidc_authz_separator_handler_t *h = _oidc_authz_separator_handlers; h->handler; h++) {
		if (h->sep == (*spec))
			return h->handler(r, spec + 1, val, key);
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
		if ((_oidc_strncmp(attr_spec, key, len) == 0) && ((attr_spec[len] == ':') || (attr_spec[len] == '~')) &&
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
			else if (oidc_authz_handle_separator(r, key, val, spec_c) == TRUE)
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
apr_byte_t oidc_authz_match_claims_expr(request_rec *r, const char *const attr_spec, oidc_json_t *claims) {
	apr_byte_t rv = FALSE;
	const char *str = NULL;

	oidc_debug(r, "enter: '%s'", attr_spec);

	str = oidc_util_jq_filter(r, claims, attr_spec);
	rv = (_oidc_strcmp(str, "true") == 0);

	return rv;
}

#endif
