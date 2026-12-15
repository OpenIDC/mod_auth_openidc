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
# check_naming.sh
#
# Fail the build when a function that a file in src/ exports (defines without
# static) is not named after where it lives, so that a name tells where to find
# the code and a function that moves is renamed with it.
#
# The rule: an exported function is named oidc_<directory>_..., oidc_<file>_...
# or oidc_<file>, after the directory or the file (without .c) that defines it;
# a file at the top of src/ has only its own name. Exceptions:
#  - jose/: oidc_jose_... only, whatever the file (oidc_jose_jwt_parse in
#    jose/jose.c, oidc_jose_jwk_parse in jose/jwk.c)
#  - cfg/: also oidc_cmd_..., the handlers of the configuration directives
#  - mod_auth_openidc.c, the module itself, is not checked: its functions are
#    the Apache hooks and what they call
#  - an internal helper may put an underscore in front: _oidc_jose_error_set
#  - main, in a debug build of a single file, and functions named after the
#    API of another library (an uppercase first letter, like OpenSSL's
#    EVP_MD_CTX_free, which jose/jose.c defines for old OpenSSL versions) are
#    not checked
#
# Notes:
#  - A definition is a line at the start of which a type and a name are
#    followed by "(", that does not start with "static" and after whose
#    parameter list a "{" comes before any ";" (on that line or a later one),
#    with the return type on the line of the name, as clang-format writes it.
#    Functions that macros generate, such as the configuration getters, are not
#    seen.
#  - Someone else's code is skipped, and named in the result: a directory with a
#    .git entry (a git submodule), and any directory below a directory of src/
#    (src/<dir>/<subdir>/), which is where such code lives and what is left of a
#    submodule in a dist, where it has no .git entry. The module's own code is
#    never more than one directory deep.
#  - POSIX sh only: $(SHELL) is dash on the CI/build hosts, so no bashisms.
#  - Locating an input is fatal, never a skip: a check that cannot find what it
#    checks must not report success.

set -eu

# Prefer $srcdir (exported by the Automake test harness, correct under
# VPATH/distcheck where the test dir and the source root are siblings).
dir="${srcdir:-}"
[ -n "$dir" ] || dir=$(dirname "$0")

src=""
for cand in "$dir/../src" "../src" "$(dirname "$0")/../src"; do
	if [ -f "$cand/mod_auth_openidc.c" ]; then
		src=$cand
		break
	fi
done
if [ -z "$src" ]; then
	echo "ERROR: cannot locate src/ -- cannot verify the names of its functions" >&2
	exit 1
fi

tmp_files=$(mktemp)
tmp_nested=$(mktemp)
tmp_errors=$(mktemp)
tmp_names=$(mktemp)
tmp_skipped=$(mktemp)
trap 'rm -f "$tmp_files" "$tmp_nested" "$tmp_errors" "$tmp_names" "$tmp_skipped"' EXIT

(cd "$src" && find . -name .git) | sed -e 's|^\./||' -e 's|/\.git$||' >"$tmp_nested"
(cd "$src" && find . -type f -name '*.c') | sed 's|^\./||' |
	awk -v nested="$tmp_nested" -v skipped="$tmp_skipped" '
		FILENAME == nested { if ($0 != "") skip[$0 "/"] = 1; next }
		{
			for (d in skip)
				if (index($0, d) == 1) { print substr(d, 1, length(d) - 1) >skipped; next }
			if (split($0, part, "/") > 2) { print part[1] "/" part[2] >skipped; next }
			print
		}
	' "$tmp_nested" - | LC_ALL=C sort >"$tmp_files"

nfiles=0
nfuncs=0
while IFS= read -r f; do
	[ "$f" = "mod_auth_openidc.c" ] && continue
	nfiles=$((nfiles + 1))
	d=$(dirname "$f")
	b=$(basename "$f" .c)
	# the prefixes the file's functions may have
	case $d in
	.) prefixes="oidc_${b}_" ;;
	jose) prefixes="oidc_jose_" ;;
	cfg) prefixes="oidc_cfg_ oidc_cmd_ oidc_${b}_" ;;
	*) prefixes="oidc_${d}_ oidc_${b}_" ;;
	esac
	# the exported function definitions: name and line number
	awk '
		# a "{" before any ";" makes it a definition, a ";" first a declaration
		function kind(s,    b, c) {
			b = index(s, "{"); c = index(s, ";")
			if (b && (!c || b < c)) return "def"
			if (c) return "decl"
			return ""
		}
		pending != "" {
			k = kind($0)
			if (k == "def") print pending
			if (k != "") pending = ""
			next
		}
		/^[A-Za-z_][A-Za-z0-9_ \t\*]*[ \t\*][A-Za-z_][A-Za-z0-9_]*\(/ && $0 !~ /^(static|typedef|extern|return|else)[ \t]/ {
			line = $0
			sub(/\(.*/, "", line)
			n = split(line, w, /[ \t\*]+/)
			name = w[n]
			if (index($0, "=") && index($0, "=") < index($0, "(")) next
			k = kind(substr($0, index($0, "(")))
			if (k == "def") print FNR " " name
			else if (k == "") pending = FNR " " name
		}
	' "$src/$f" | while read -r ln name; do
		case $name in
		main | [A-Z]*) continue ;;
		esac
		echo "$name" >>"$tmp_names"
		ok=0
		[ "$name" = "oidc_$b" ] && ok=1
		for p in $prefixes; do
			case $name in
			"$p"* | "_$p"*) ok=1 ;;
			esac
		done
		if [ "$ok" -eq 0 ]; then
			echo "ERROR: src/$f:$ln: $name is not named after its directory or file: use one of $prefixes" >>"$tmp_errors"
		fi
	done
done <"$tmp_files"

nfuncs=$(wc -l <"$tmp_names" | tr -d ' ')

if [ "$nfiles" -eq 0 ] || [ "$nfuncs" -eq 0 ]; then
	echo "ERROR: found no source files or functions in $src -- cannot verify their names" >&2
	exit 1
fi

if [ -s "$tmp_errors" ]; then
	cat "$tmp_errors" >&2
	echo "FAIL: rename the functions above, or move them to where their name says" >&2
	exit 1
fi

echo "PASS: the $nfuncs exported functions of $nfiles source files are named after their directory or file"
if [ -s "$tmp_skipped" ]; then
	echo "      not checked, as someone else's code: $(LC_ALL=C sort -u "$tmp_skipped" | tr '\n' ' ')"
fi
exit 0
