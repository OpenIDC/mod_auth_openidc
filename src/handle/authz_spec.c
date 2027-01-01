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
 * The specifications of a "Require claim" line: told apart when the configuration is read, evaluated for
 * each request
 *
 * @Author: Hans Zandbelt - hans.zandbelt@openidc.com
 */

#include <apr_lib.h>

#include "handle/handle.h"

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

/* stands for the result of a part of an expression that is not known until the expression is evaluated */
#define OIDC_AUTHZ_EXPR_UNKNOWN (-1)

/* stands for the result of a part of an expression that yields nothing, whatever the request */
#define OIDC_AUTHZ_EXPR_NOTHING (-2)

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
const char *oidc_authz_spec_parse_line(cmd_parms *cmd, const char *require_line, const void **parsed_require_line) {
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
const char *oidc_authz_spec_evaluate(request_rec *r, const oidc_authz_spec_t *spec, const char *require_args) {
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
