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
# The rule: an exported function is named oidc_<directory>_..., after the
# directory that defines it, and when the word that follows is the name of a
# file of that directory (without .c), that is the file that defines it. So
# oidc_proto_token_refresh_request lives in proto/token.c, whatever words
# follow, and oidc_proto_nonce_gen, which names no file, in proto/proto.c, the
# directory's own file, or in any other file of proto/. Two places name their
# functions after the file alone, oidc_<file>_... or oidc_<file>, where the
# same holds for the word after oidc_:
#  - the top of src/ (json.c: oidc_json_...)
#  - handle/, the handlers of requests (handle/logout.c: oidc_logout_request);
#    such a name must not begin with the name of another directory, where a
#    reader would look for it first (oidc_session_... is in session/)
# Exceptions:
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

# The patterns below hold ASCII ranges. A shell that takes a range from the
# locale's collation (bash before 5.0, which is /bin/sh on el7, el8 and SLES,
# in a UTF-8 locale) matches lowercase letters with [A-Z] too: every name would
# be skipped as another library's, and the check would pass having checked none.
LC_ALL=C
export LC_ALL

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

# the directories of the module's own code
dirs=$(sed -n 's|/.*||p' "$tmp_files" | LC_ALL=C sort -u)

nfiles=0
nfuncs=0
while IFS= read -r f; do
	[ "$f" = "mod_auth_openidc.c" ] && continue
	nfiles=$((nfiles + 1))
	d=$(dirname "$f")
	b=$(basename "$f" .c)
	# the names of the files of the same directory, without .c
	if [ "$d" = "." ]; then
		bases=$(grep -v / "$tmp_files" | sed 's|\.c$||')
	else
		bases=$(grep "^$d/" "$tmp_files" | sed -e "s|^$d/||" -e 's|\.c$||')
	fi
	# the prefixes the file's functions may have, and whether the name of the
	# file alone will do
	bare=0
	case $d in
	.)
		prefixes="oidc_${b}_"
		bare=1
		;;
	handle)
		prefixes="oidc_handle_ oidc_${b}_"
		bare=1
		;;
	cfg) prefixes="oidc_cfg_ oidc_cmd_" ;;
	*) prefixes="oidc_${d}_" ;;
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
		n=${name#_}
		ok=0
		if [ "$bare" -eq 1 ] && [ "$n" = "oidc_$b" ]; then
			ok=1
		fi
		if [ "$bare" -eq 0 ] && [ "$n" = "oidc_$d" ]; then
			ok=1
		fi
		for p in $prefixes; do
			case $n in
			"$p"*) ok=1 ;;
			esac
		done
		if [ "$ok" -eq 0 ]; then
			echo "ERROR: src/$f:$ln: $name is not named after where it lives: use one of $prefixes" >>"$tmp_errors"
			continue
		fi
		# the word after the prefix: the file that it names, if any, the longest
		# match (request_object before request), must be this one
		case $n in
		oidc_cmd_*) continue ;;
		"oidc_${d}_"*) r=${n#"oidc_${d}_"} ;;
		*) r=${n#oidc_} ;;
		esac
		best=""
		for B in $bases; do
			case $r in
			"$B" | "${B}_"*)
				if [ ${#B} -gt ${#best} ]; then
					best=$B
				fi
				;;
			esac
		done
		if [ -n "$best" ] && [ "$best" != "$b" ]; then
			there="$d/$best.c"
			[ "$d" = "." ] && there="$best.c"
			echo "ERROR: src/$f:$ln: $name is named after src/$there: rename it, or move it there" >>"$tmp_errors"
		fi
		# a name after the file alone must not begin with the name of a directory
		if [ "$bare" -eq 1 ]; then
			for D in $dirs; do
				[ "$D" = "$d" ] && continue
				case $n in
				"oidc_${D}_"* | "oidc_$D")
					echo "ERROR: src/$f:$ln: $name begins with the name of the directory src/$D/, where a reader would look for it" >>"$tmp_errors"
					;;
				esac
			done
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

echo "PASS: the $nfuncs exported functions of $nfiles source files are named after where they live"
if [ -s "$tmp_skipped" ]; then
	echo "      not checked, as someone else's code: $(LC_ALL=C sort -u "$tmp_skipped" | tr '\n' ' ')"
fi
exit 0
