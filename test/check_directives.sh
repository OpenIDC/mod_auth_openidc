#!/bin/sh
#
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  Licensed under the Apache License,
# Version 2.0 (the "License"); you may not use this file except in
# compliance with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Copyright (C) 2017-2026 ZmartZone Holding BV - hans.zandbelt@openidc.com
#
# check_directives.sh
#
# Fail the build when a member of the per-directory config struct
# (oidc_dir_cfg_t, declared in src/cfg/cfg_int.h) is not handled in BOTH
# oidc_cfg_dir_config_create() (its create-time default) and
# oidc_cfg_dir_config_merge() (its base/add merge rule).
#
# Those two sites fail silently when forgotten: a directive added without a
# create default or a merge rule still compiles and its setter/getter still
# work, but the value is wrong in a merged (per-location) config -- it falls
# back to the apr_pcalloc(0) zero instead of the inherited or default value.
# This is the empty/sentinel-handling regression class that config merging
# has historically suffered from. This script runs as part of `make check`.
#
# The same for the merge of the other configuration structs in that header
# (oidc_cfg_t, oidc_cfg_cache_t, oidc_provider_t, oidc_oauth_t): a member that
# is declared by hand, beside the member list that the create and merge
# functions and test/test_cfg_core.c expand, has to be named in the merge function.
# One that is not is zero in every vhost that inherits its configuration, and
# the merge tests do not see it: they name the hand-merged members one by one.
#
# Notes:
#  - POSIX sh only: $(SHELL) is dash on the CI/build hosts, so no bashisms.
#  - Adding a per-dir directive therefore means: struct member, create
#    default, merge rule, the OIDC_CFG_DIR_MEMBER_FUNCS{,_*} declaration
#    (dir.h) + definition (dir.c), and the OIDC_CFG_CMD_DIR entry (cmds.c).

set -eu

# Locate src/cfg/dir.c: prefer $srcdir (exported by the Automake test harness,
# correct under VPATH/distcheck where the test dir and src dir are siblings in
# the unpacked source tree), then fall back to build-relative paths.
dir="${srcdir:-}"
[ -n "$dir" ] || dir=$(dirname "$0")

src=""
for cand in "$dir/../src/cfg/dir.c" "../src/cfg/dir.c" "$(dirname "$0")/../src/cfg/dir.c"; do
	if [ -f "$cand" ]; then
		src="$cand"
		break
	fi
done

if [ -z "$src" ]; then
	echo "ERROR: cannot locate src/cfg/dir.c -- cannot verify directive coverage" >&2
	exit 1
fi

# the struct is declared in the header that the merge test in test_cfg_core.c reads its member lists from
hdr="$(dirname "$src")/cfg_int.h"
if [ ! -f "$hdr" ]; then
	echo "ERROR: cannot locate src/cfg/cfg_int.h -- cannot verify directive coverage" >&2
	exit 1
fi

tmp_members=$(mktemp)
tmp_create=$(mktemp)
tmp_merge=$(mktemp)
trap 'rm -f "$tmp_members" "$tmp_create" "$tmp_merge"' EXIT

# struct members: identifiers terminated by ';' inside the struct block.
# Strip C comments (// and /* */, including multi-line spans) and skip
# preprocessor lines before extracting, so a stray 'word;' inside a comment or
# macro is not mistaken for a member. Without this, a trailing annotation like
# 'int foo; /* rename to bar; */' or a block-comment continuation line would
# inject a phantom member and fail the build with a confusing error. Plain
# index()/substr() only -- no dynamic regex -- so it stays gawk/mawk portable.
awk '
	/^struct oidc_dir_cfg_t \{/ { inside = 1; next }
	inside && /^\};/ { inside = 0 }
	!inside { next }
	{
		line = $0
		if (incomment) {		# inside an open /* ... that began earlier
			p = index(line, "*/")
			if (p == 0) next	# whole line is still commented out
			line = substr(line, p + 2)
			incomment = 0
		}
		while ((p = index(line, "/*")) > 0) {	# strip /* ... */ spans
			tail = substr(line, p + 2)
			q = index(tail, "*/")
			if (q == 0) { line = substr(line, 1, p - 1); incomment = 1; break }
			line = substr(line, 1, p - 1) substr(tail, q + 2)
		}
		p = index(line, "//")			# strip // to end of line
		if (p > 0) line = substr(line, 1, p - 1)
		if (line ~ /^[ \t]*#/) next		# skip preprocessor directives
		print line
	}' "$hdr" |
	grep -aoE '[A-Za-z_][A-Za-z0-9_]*;' | tr -d ';' | sort -u >"$tmp_members"

# members assigned (c->member) inside each function, up to its 'return c;'.
# Match the function-opening line with a literal index() lookup, not a dynamic
# regex: passing a regex through awk -v is not portable -- gawk strips the '\('
# escape (warning, then a fatal "Unmatched (" because the bare paren is then an
# invalid ERE) while mawk keeps it. index() is a plain substring search, so the
# '(' is literal and no escaping is needed.
extract_assigns() {
	sig=$1
	awk -v sig="$sig" 'index($0, sig){f=1} f&&/return c;/{f=0} f' "$src" |
		grep -aoE 'c->[A-Za-z_][A-Za-z0-9_]*' | sed 's/c->//' | sort -u
}
extract_assigns 'oidc_cfg_dir_config_create(apr_pool_t' >"$tmp_create"
extract_assigns 'oidc_cfg_dir_config_merge(apr_pool_t' >"$tmp_merge"

count=$(wc -l <"$tmp_members" | tr -d ' ')
if [ "$count" -eq 0 ]; then
	echo "ERROR: no oidc_dir_cfg_t members found in $hdr -- parser out of date?" >&2
	exit 1
fi

status=0
report() {
	# label = which oidc_cfg_dir_config_*() site, file = members missing from that site
	label=$1
	file=$2
	while IFS= read -r m; do
		[ -n "$m" ] || continue
		status=1
		echo "ERROR: oidc_dir_cfg_t.$m is not handled in oidc_cfg_dir_config_$label()" \
			"-- a merged config will get the zero default, not the configured/inherited value" >&2
	done <"$file"
}

comm -23 "$tmp_members" "$tmp_create" >"$tmp_create.miss" || true
comm -23 "$tmp_members" "$tmp_merge" >"$tmp_merge.miss" || true
report create "$tmp_create.miss"
report merge "$tmp_merge.miss"
rm -f "$tmp_create.miss" "$tmp_merge.miss"

if [ "$status" -eq 0 ]; then
	echo "PASS: directive coverage -- all $count oidc_dir_cfg_t members are initialized and merged"
else
	echo "FAIL: wire the member(s) above into oidc_cfg_dir_config_create() and/or _merge() in src/cfg/dir.c" >&2
fi

# The members that the other structs declare by hand, with the same comment
# stripping as above, and what their merge function names: its text from the
# line with its signature to the closing brace in the first column.
members_of() {
	awk -v open="struct $1 {" '
		index($0, open) == 1 { inside = 1; next }
		inside && /^\};/ { inside = 0 }
		!inside { next }
		{
			line = $0
			if (incomment) {
				p = index(line, "*/")
				if (p == 0) next
				line = substr(line, p + 2)
				incomment = 0
			}
			while ((p = index(line, "/*")) > 0) {
				tail = substr(line, p + 2)
				q = index(tail, "*/")
				if (q == 0) { line = substr(line, 1, p - 1); incomment = 1; break }
				line = substr(line, 1, p - 1) substr(tail, q + 2)
			}
			p = index(line, "//")
			if (p > 0) line = substr(line, 1, p - 1)
			if (line ~ /^[ \t]*#/) next
			print line
		}' "$hdr" |
		grep -aoE '[A-Za-z_][A-Za-z0-9_]*;' | tr -d ';' | sort -u
}

# check_merge <struct> <file in src/cfg> <signature of the merge function>
#             <what precedes a member there, as an ERE> [<member not merged>...]
check_merge() {
	struct=$1
	file="$(dirname "$src")/$2"
	sig=$3
	pre=$4
	shift 4
	if [ ! -f "$file" ]; then
		echo "ERROR: cannot locate $file -- cannot verify the merge of $struct" >&2
		status=1
		return
	fi
	members_of "$struct" >"$tmp_members"
	for m in "$@"; do
		grep -vx "$m" "$tmp_members" >"$tmp_create" || true
		cp "$tmp_create" "$tmp_members"
	done
	awk -v sig="$sig" 'index($0, sig){f=1} f&&/^}/{f=0} f' "$file" |
		grep -aoE "${pre}[A-Za-z_][A-Za-z0-9_]*" | sed -E "s/^${pre}//" | sort -u >"$tmp_merge"
	n=$(wc -l <"$tmp_members" | tr -d ' ')
	if [ "$n" -eq 0 ] || [ ! -s "$tmp_merge" ]; then
		echo "ERROR: no $struct members found in $hdr, or no ${sig%%(*}() in $file -- parser out of date?" >&2
		status=1
		return
	fi
	comm -23 "$tmp_members" "$tmp_merge" >"$tmp_create"
	if [ -s "$tmp_create" ]; then
		while IFS= read -r m; do
			status=1
			echo "ERROR: $struct.$m is declared beside the member list and not merged in ${sig%%(*}()" \
				"-- a vhost that inherits its configuration gets zero, not the inherited value" >&2
		done <"$tmp_create"
		echo "FAIL: merge the member(s) above in ${sig%%(*}() in $file, and name them in the merge" \
			"tests of test/test_cfg_core.c" >&2
	else
		echo "PASS: merge coverage -- all $n hand-declared $struct members are merged"
	fi
}

# not merged: svr, the server that a configuration is created for (a merge reads it from "add"), and cache, which
# has a merge function of its own, checked next
check_merge oidc_cfg_t cfg.c 'oidc_cfg_server_merge(apr_pool_t' 'cfg->' svr cache
check_merge oidc_cfg_cache_t cache.c 'oidc_cfg_cache_merge_server_config(oidc_cfg_t' 'cfg->cache\.'
check_merge oidc_provider_t provider.c 'oidc_cfg_provider_merge(apr_pool_t' 'dst->'
check_merge oidc_oauth_t oauth.c 'oidc_cfg_oauth_merge(apr_pool_t' 'dst->'

exit "$status"
