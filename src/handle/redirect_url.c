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

/*
 * validate a URL that the module is asked to redirect the browser to, so that it cannot be used as an
 * open redirect
 */

#include "handle/handle.h"
#include "util/url.h"
#include "util/util.h"

#define OIDC_MAX_URL_LENGTH (8192 * 2)

/*
 * reject the URL when it contains characters used for HTTP header splitting or other smuggling tricks
 */
/*
 * substrings that must not occur in a URL that is redirected to: URL-smuggling and scheme-injection
 * vectors such as (percent-encoded) tab/slash/backslash separators, embedded scheme prefixes, and
 * CJK look-alike separator characters; each entry states whether it is matched case-insensitively
 */
static const struct {
	const char *needle;
	apr_byte_t case_insensitive;
} _oidc_redirect_url_illegal_substrings[] = {
    {"/%09", FALSE},  {"/%2f", TRUE},	 {"/\t", FALSE},	 {"/%68", FALSE},
    {"/http:", TRUE}, {"/https:", TRUE}, {"/javascript:", TRUE}, {"%01javascript:", TRUE},
    {"/〱", FALSE},   {"/〵", FALSE},	 {"/ゝ", FALSE},	 {"/ー", FALSE},
    {"/ｰ", FALSE},    {"/<", FALSE},	 {"/%5c", FALSE},	 {"/\\", FALSE},
    {NULL, FALSE},
};

/*
 * fill the err_str/err_desc out-params, log the error and return FALSE
 */
static apr_byte_t oidc_validate_redirect_url_fail(request_rec *r, char **err_str, char **err_desc, const char *str,
						  const char *desc) {
	*err_str = apr_pstrdup(r->pool, str);
	*err_desc = apr_pstrdup(r->pool, desc);
	oidc_error(r, "%s: %s", *err_str, *err_desc);
	return FALSE;
}

/*
 * verify the URL matches one of the OIDCRedirectURLsAllowed regexes
 */
static apr_byte_t oidc_validate_redirect_url_allowed(request_rec *r, apr_hash_t *allowed, const char *url,
						     char **err_str, char **err_desc) {
	const char *c_host = NULL;
	for (apr_hash_index_t *hi = apr_hash_first(NULL, allowed); hi; hi = apr_hash_next(hi)) {
		apr_hash_this(hi, (const void **)&c_host, NULL, NULL);
		if (oidc_util_regexp_first_match(r->pool, url, c_host, NULL, err_str) == TRUE)
			return TRUE;
	}
	return oidc_validate_redirect_url_fail(
	    r, err_str, err_desc, "URL not allowed",
	    apr_psprintf(r->pool, "value does not match the list of allowed redirect URLs: %s", url));
}

/*
 * verify the URL hostname matches the hostname of the current request
 */
static apr_byte_t oidc_validate_redirect_url_host(request_rec *r, const oidc_cfg_t *cfg, apr_uri_t *uri, char **err_str,
						  char **err_desc) {
	const char *c_host = oidc_util_url_cur_host(r, oidc_cfg_x_forwarded_headers_get(cfg));
	/* IPv6 literals need to be wrapped in brackets to compare with the current hostname */
	const char *url_ipv6_aware =
	    strchr(uri->hostname, ':') ? apr_pstrcat(r->pool, "[", uri->hostname, "]", NULL) : uri->hostname;
	if (_oidc_strcasecmp(c_host, url_ipv6_aware) == 0)
		return TRUE;
	return oidc_validate_redirect_url_fail(
	    r, err_str, err_desc, "Invalid Request",
	    apr_psprintf(r->pool, "URL value \"%s\" does not match the hostname of the current request \"%s\"",
			 apr_uri_unparse(r->pool, uri, 0), c_host));
}

/*
 * for hostname-less URLs, require the URL to be a safe relative path; NB: "/\" needs no check of its
 * own: the caller has already replaced every backslash with a forward slash, and apr_uri_parse reads
 * the resulting two forward slashes as the start of a network-path reference that carries a hostname,
 * so such a URL is subject to the host checks instead and never arrives here
 */
static apr_byte_t oidc_validate_redirect_url_relative(request_rec *r, const char *url, char **err_str,
						      char **err_desc) {
	if (_oidc_strstr(url, "/") != url)
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "Malformed URL",
		    apr_psprintf(
			r->pool,
			"No hostname was parsed and it does not seem to be relative, i.e starting with '/': %s", url));
	if (_oidc_strstr(url, "//") == url)
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "Malformed URL",
		    apr_psprintf(r->pool, "No hostname was parsed and starting with '//': %s", url));
	return TRUE;
}

static apr_byte_t oidc_validate_redirect_url_chars(request_rec *r, const char *url, char **err_str, char **err_desc) {
	if ((_oidc_strstr(url, "\n") != NULL) || (_oidc_strstr(url, "\r") != NULL))
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "Invalid URL",
		    apr_psprintf(r->pool, "URL value \"%s\" contains illegal \"\n\" or \"\r\" character(s)", url));

	for (int i = 0; _oidc_redirect_url_illegal_substrings[i].needle != NULL; i++) {
		const char *needle = _oidc_redirect_url_illegal_substrings[i].needle;
		const char *found = _oidc_redirect_url_illegal_substrings[i].case_insensitive
					? oidc_util_strcasestr(url, needle)
					: _oidc_strstr(url, needle);
		if (found != NULL)
			return oidc_validate_redirect_url_fail(
			    r, err_str, err_desc, "Invalid URL",
			    apr_psprintf(r->pool, "URL value \"%s\" contains illegal character(s)", url));
	}

	return TRUE;
}

/*
 * avoid cross site request forgery on the redirect_to_url
 */
apr_byte_t oidc_redirect_url_validate(request_rec *r, const oidc_cfg_t *cfg, const char *redirect_to_url,
				      oidc_redirect_url_scope_t scope, char **err_str, char **err_desc) {
	apr_uri_t uri;
	if (redirect_to_url == NULL)
		return oidc_validate_redirect_url_fail(r, err_str, err_desc, "Invalid URL", "URL value is NULL");
	if (_oidc_strlen(redirect_to_url) > OIDC_MAX_URL_LENGTH)
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "URL too long",
		    apr_psprintf(r->pool, "URL value exceeds the maximum length of %d bytes", OIDC_MAX_URL_LENGTH));
	char *url = apr_pstrdup(r->pool, redirect_to_url);

	// replace potentially harmful backslashes with forward slashes
	for (size_t i = 0; i < _oidc_strlen(url); i++)
		if (url[i] == '\\')
			url[i] = '/';

	if (apr_uri_parse(r->pool, url, &uri) != APR_SUCCESS)
		return oidc_validate_redirect_url_fail(r, err_str, err_desc, "Malformed URL",
						       apr_psprintf(r->pool, "not a valid URL value: %s", url));

	/* only http(s) URLs may be redirected to: a "javascript:" or "data:" URL that passes the host check would
	 * execute script when it ends up in a Javascript sink such as the POST-restore form action */
	if ((uri.scheme != NULL) && (_oidc_strnatcasecmp(uri.scheme, "https") != 0) &&
	    (_oidc_strnatcasecmp(uri.scheme, "http") != 0))
		return oidc_validate_redirect_url_fail(
		    r, err_str, err_desc, "Invalid URL",
		    apr_psprintf(r->pool, "URL value \"%s\" has a scheme other than \"http\" or \"https\"", url));

	if (oidc_cfg_redirect_urls_allowed_get(cfg) != NULL) {
		if (oidc_validate_redirect_url_allowed(r, oidc_cfg_redirect_urls_allowed_get(cfg), url, err_str,
						       err_desc) == FALSE)
			return FALSE;
	} else if ((uri.hostname != NULL) && (scope == OIDC_REDIRECT_URL_SAME_HOST) &&
		   (oidc_validate_redirect_url_host(r, cfg, &uri, err_str, err_desc) == FALSE)) {
		return FALSE;
	}

	if ((uri.hostname == NULL) && (oidc_validate_redirect_url_relative(r, url, err_str, err_desc) == FALSE))
		return FALSE;

	/* validate the URL to prevent HTTP header splitting */
	return oidc_validate_redirect_url_chars(r, url, err_str, err_desc);
}
