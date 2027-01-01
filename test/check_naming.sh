#!/bin/sh
#
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  Licensed under the Apache License,
# Version 2.0 (the "License"); you may not use this file except in
# compliance with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Copyright (C) 2017-2027 ZmartZone Holding BV - hans.zandbelt@openidc.com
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
#    EVP_MD_CTX_free, which util/openssl.c defines for old OpenSSL versions) are
#    not checked
#
# And two things have the same name in every function that has them in hand, so
# that a line reads the same wherever it stands: the configuration of the
# server, an oidc_cfg_t, is cfg (it was c in a third of the functions), and a
# session, an oidc_session_t, is session (it was z in session/). Another name
# is for when a function has two of them: base and add in a merge.
#
# Notes:
#  - Two readings, of which the second is there for what the first cannot see:
#    1. the source. A definition is a line at the start of which a type and a
#       name are followed by "(", and after whose parameter list a "{" comes
#       before any ";" (on that line or a later one), with the return type on
#       the line of the name, as clang-format writes it. Comments and the
#       contents of string literals are left out first, and so is an
#       __attribute__((...)). The function is exported unless the file says
#       static for that name anywhere: on that line, on the line before it, or
#       in a prototype. This reads every file whatever the build has switched
#       on, but not what a macro generates (the configuration getters) and not
#       C++.
#    2. the objects of the build, when they are there and nm can read them:
#       every global function whose name begins with oidc_ or _oidc_ that the
#       first reading did not see. That is the truth for this build, and it
#       covers the generated functions and a C++ file (.cpp), of which only
#       what it exports with C linkage has a name to check. The result says how
#       many it checked this way, or that it could not: a build without objects
#       that nm can read (none yet, LTO without fat objects) passes on the
#       first reading alone, and says so.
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
tmp_seen=$(mktemp)
tmp_objnames=$(mktemp)
trap 'rm -f "$tmp_files" "$tmp_nested" "$tmp_errors" "$tmp_names" "$tmp_skipped" "$tmp_seen" "$tmp_objnames"' EXIT

(cd "$src" && find . -name .git) | sed -e 's|^\./||' -e 's|/\.git$||' >"$tmp_nested"
(cd "$src" && find . -type f \( -name '*.c' -o -name '*.cpp' \)) | sed 's|^\./||' |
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

# where the build has its objects, if it has any: next to the sources, or in the
# src/ of a build directory that this runs in (VPATH, distcheck)
obj=""
for cand in "../src" "$src"; do
	if [ -d "$cand" ] && [ -n "$(find "$cand" -name '*.o' | sed -n 1p)" ]; then
		obj=$cand
		break
	fi
done
# Mach-O puts an underscore in front of every C name
strip_us='s/^//'
[ "$(uname -s)" = "Darwin" ] && strip_us='s/^_//'

# the rule, for one function ($2) of the file that the loop below is at ($f, and
# what it derived from it); $1 says where it was found
check_name() {
	name=$2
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
		echo "ERROR: $1: $name is not named after where it lives: use one of $prefixes" >>"$tmp_errors"
		return 0
	fi
	# the word after the prefix: the file that it names, if any, the longest
	# match (request_object before request), must be this one
	case $n in
	oidc_cmd_*) return 0 ;;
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
		there="$d/$best"
		[ "$d" = "." ] && there="$best"
		there=$(grep -E "^$there\.(c|cpp)\$" "$tmp_files" || echo "$there.c")
		echo "ERROR: $1: $name is named after src/$there: rename it, or move it there" >>"$tmp_errors"
	fi
	# a name after the file alone must not begin with the name of a directory
	if [ "$bare" -eq 1 ]; then
		for D in $dirs; do
			[ "$D" = "$d" ] && continue
			case $n in
			"oidc_${D}_"* | "oidc_$D")
				echo "ERROR: $1: $name begins with the name of the directory src/$D/, where a reader would look for it" >>"$tmp_errors"
				;;
			esac
		done
	fi
	return 0
}

nfiles=0
nfuncs=0
while IFS= read -r f; do
	[ "$f" = "mod_auth_openidc.c" ] && continue
	nfiles=$((nfiles + 1))
	d=$(dirname "$f")
	b=${f##*/}
	b=${b%.cpp}
	b=${b%.c}
	# the names of the files of the same directory, without .c
	if [ "$d" = "." ]; then
		bases=$(grep -v / "$tmp_files" | sed -e 's|\.cpp$||' -e 's|\.c$||')
	else
		bases=$(grep "^$d/" "$tmp_files" | sed -e "s|^$d/||" -e 's|\.cpp$||' -e 's|\.c$||')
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
	# 1. the source: the exported function definitions, name and line number
	: >"$tmp_seen"
	case $f in
	*.c)
		awk '
			# the line without its comments and without what its string and
			# character literals hold (a "/*" in a string starts no comment,
			# a ";" in a comment ends no declaration)
			function clean(s,    out, n, i, c, c2, q) {
				if (!incomment && s !~ /[\/"\047]/) return s
				out = ""; n = length(s); i = 1
				while (i <= n) {
					c = substr(s, i, 1); c2 = substr(s, i, 2)
					if (incomment) {
						if (c2 == "*/") { incomment = 0; i += 2 } else i++
						continue
					}
					if (c2 == "/*") { incomment = 1; out = out " "; i += 2; continue }
					if (c2 == "//") break
					if (c == "\"" || c == "\047") {
						q = c; i++
						while (i <= n) {
							c = substr(s, i, 1)
							if (c == "\\") { i += 2; continue }
							i++
							if (c == q) break
						}
						out = out q q
						continue
					}
					out = out c; i++
				}
				return out
			}
			# a "{" before any ";" makes it a definition, a ";" first a declaration
			function kind(s,    b, c) {
				b = index(s, "{"); c = index(s, ";")
				if (b && (!c || b < c)) return "def"
				if (c) return "decl"
				return ""
			}
			# the name of the function that the line declares or defines, if it
			# does; is_static tells whether it says static for it
			function candidate(s,    line, n, w) {
				is_static = 0
				if (s !~ /^[A-Za-z_][A-Za-z0-9_ \t\*]*[ \t\*][A-Za-z_][A-Za-z0-9_]*\(/) return ""
				if (s ~ /^(typedef|extern|return|else)[ \t]/) return ""
				if (index(s, "=") && index(s, "=") < index(s, "(")) return ""
				line = s
				sub(/\(.*/, "", line)
				n = split(line, w, /[ \t\*]+/)
				if ((" " line " ") ~ /[ \t]static[ \t]/ || after_static) is_static = 1
				return w[n]
			}
			FNR == 1 { incomment = 0; pending = ""; after_static = 0 }
			{
				s = clean($0)
				gsub(/__attribute__[ \t]*\(\(([^()]|\([^()]*\))*\)\)[ \t]*/, "", s)
				name = candidate(s)
				# "static" on a line of its own goes with the line after it
				if (s ~ /^[ \t]*$/) { }
				else if (s ~ /^[A-Za-z_ \t]+$/ && (" " s " ") ~ /[ \t]static[ \t]/) after_static = 1
				else after_static = 0
			}
			# first time through the file: what it says static for
			NR == FNR {
				if (name != "" && is_static) statics[name] = 1
				next
			}
			pending != "" {
				k = kind(s)
				if (k == "def") print pending
				if (k != "") pending = ""
				next
			}
			name != "" && !(name in statics) {
				k = kind(substr(s, index(s, "(")))
				if (k == "def") print FNR " " name
				else if (k == "") pending = FNR " " name
			}
		' "$src/$f" "$src/$f" | while read -r ln name; do
			case $name in
			main | [A-Z]*) continue ;;
			esac
			echo "$name" >>"$tmp_names"
			echo "$name" >>"$tmp_seen"
			check_name "src/$f:$ln" "$name"
		done
		;;
	esac
	# 2. the object: the global functions that the source did not show
	[ -n "$obj" ] || continue
	for o in "$obj/$d/.libs/$b.o" "$obj/$d/$b.o" "$obj/$d"/.libs/*_la-"$b.o" "$obj/$d"/*_la-"$b.o"; do
		[ -f "$o" ] || continue
		nm -gP "$o" 2>/dev/null | awk '$2 == "T" { print $1 }' | sed "$strip_us" |
			grep -E '^_?oidc_' | while read -r name; do
			echo "$f" >>"$tmp_objnames"
			grep -q -x -F -e "$name" "$tmp_seen" && continue
			echo "$name" >>"$tmp_names"
			echo "+ $name" >>"$tmp_objnames"
			check_name "src/$f, in $o" "$name"
		done
		break
	done
done <"$tmp_files"

# the names of the configuration and of a session, in the sources and in the headers next to them
{
	cat "$tmp_files"
	sed -n 's|/[^/]*$||p' "$tmp_files" | LC_ALL=C sort -u | while IFS= read -r d; do
		(cd "$src" && ls "$d"/*.h 2>/dev/null) || :
	done
	(cd "$src" && ls ./*.h 2>/dev/null | sed 's|^\./||') || :
} | while IFS= read -r f; do
	grep -nE 'oidc_cfg_t \*(const )?c[],;) =[]|oidc_session_t \*(const )?z[],;) =[]' "$src/$f" 2>/dev/null |
		while IFS=: read -r n rest; do
			echo "ERROR: $f:$n: an oidc_cfg_t is named cfg and an oidc_session_t session" >>"$tmp_errors"
		done
done

nfuncs=$(wc -l <"$tmp_names" | tr -d ' ')
# the files of which an object showed its functions, and the functions that only an object showed
nobjs=$(grep -v '^+ ' "$tmp_objnames" | LC_ALL=C sort -u | wc -l | tr -d ' ')
nobjfuncs=$(grep -c '^+ ' "$tmp_objnames" || :)
ncpp=$(grep -c '\.cpp$' "$tmp_files" || :)

if [ "$nfiles" -eq 0 ] || [ "$nfuncs" -eq 0 ]; then
	echo "ERROR: found no source files or functions in $src -- cannot verify their names" >&2
	exit 1
fi

if [ -s "$tmp_errors" ]; then
	cat "$tmp_errors" >&2
	echo "FAIL: rename what is named above, or move a function to where its name says" >&2
	exit 1
fi

echo "PASS: the $nfuncs exported functions of $nfiles source files are named after where they live"
if [ "$nobjs" -gt 0 ]; then
	echo "      $nobjfuncs of them seen only in the objects of the build ($nobjs files): generated by a macro, or not read from the source"
else
	echo "      not checked, for want of objects that nm can read: the functions that macros generate"
	if [ "$ncpp" -gt 0 ]; then
		echo "      not checked, for the same reason: what the C++ files export ($ncpp)"
	fi
fi
if [ -s "$tmp_skipped" ]; then
	echo "      not checked, as someone else's code: $(LC_ALL=C sort -u "$tmp_skipped" | tr '\n' ' ')"
fi
exit 0
