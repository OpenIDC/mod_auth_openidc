/*************************************************
 *      PCRE string replacement                   *
 *************************************************/

/*
PCRE is a library of functions to support regular expressions whose syntax
and semantics are as close as possible to those of the Perl 5 language.
pcre_subst is a wrapper around pcre_exec designed to make it easier to
perform PERL style replacements with PCRE.

Written by: Bert Driehuis <driehuis@playbeing.org>

	   Copyright (c) 2000 Bert Driehuis

-----------------------------------------------------------------------------
Permission is granted to anyone to use this software for any purpose on any
computer system, and to redistribute it freely, subject to the following
restrictions:

1. This software is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

2. The origin of this software must not be misrepresented, either by
   explicit claim or by omission.

3. Altered versions must be plainly marked as such, and must not be
   misrepresented as being the original software.

4. If PCRE is embedded in any software that is released under the GNU
   General Purpose Licence (GPL), then the terms of that licence shall
   supersede any condition above with which it is incompatible.
*/

#ifndef _MOD_AUTH_OPENIDC_PCRE_SUBST_H_
#define _MOD_AUTH_OPENIDC_PCRE_SUBST_H_

#include "const.h"

#include <apr_pools.h>

#define OIDC_PCRE_MAXCAPTURE 255
#define OIDC_UTIL_REGEXP_MATCH_SIZE 30
#define OIDC_UTIL_REGEXP_MATCH_NR 1

/* first guess at the size of a substitution result; PCRE2_SUBSTITUTE_OVERFLOW_LENGTH reports what
 * is actually needed when this falls short, so it is a starting point and not a limit */
#define OIDC_PCRE_SUBST_INITIAL_BUF_LEN 1024

/* the longest input oidc_util_regexp_substitute will operate on: a bound on the work that a single
 * (possibly attacker-influenced) claim value can cause, not a constraint of the library */
#define OIDC_PCRE_SUBST_MAX_INPUT_LEN 4096

struct oidc_pcre;

/* compile `regexp`; `error_str` is optional (pass NULL to not have a failure message built). Nothing
 * is allocated from `pool` unless the compile succeeds, so failing is free for a caller that hands
 * in a long-lived pool */
struct oidc_pcre *oidc_util_pcre_compile(apr_pool_t *pool, const char *regexp, char **error_str);
/* the first len bytes of str with what matches the expression replaced by rep (every match with PCRE2, the first
 * one with PCRE), in pool; NULL when nothing matches */
char *oidc_util_pcre_subst(apr_pool_t *pool, const struct oidc_pcre *pcre, const char *str, int len, const char *rep);
/* match the first len bytes of input: what the library returns, which is negative without a match and on an
 * error, with a message in *error_str (pool). pcre keeps the match: release it with oidc_util_pcre_free_match */
int oidc_util_pcre_exec(apr_pool_t *pool, struct oidc_pcre *pcre, const char *input, int len, char **error_str);
/* release a compiled expression, which is not memory of the pool, and the match that it keeps */
void oidc_util_pcre_free(struct oidc_pcre *pcre);
/* release the match only */
void oidc_util_pcre_free_match(struct oidc_pcre *pcre);
/* the first group of the match that oidc_util_pcre_exec found in input and returned rc for: greater than 0 with the
 * group in *sub_str (pool), otherwise with a message in *error_str (pool) */
int oidc_util_pcre_get_substring(apr_pool_t *pool, const struct oidc_pcre *pcre, const char *input, int rc,
				 char **sub_str, char **error_str);

#endif /* _MOD_AUTH_OPENIDC_PCRE_SUBST_H_ */
