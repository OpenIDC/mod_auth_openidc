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
# check_globals.sh
#
# Fail the build when a file in src/ has a variable that a request can write
# and that is not of that request: one at file scope, or one that is static in
# a function, without const, unless it is listed in check_globals.allow.
#
# There is one such variable for the whole process. Every thread of a threaded
# MPM reads and writes the same one, so it needs a lock or a reason why it
# needs none; the virtual hosts of a server share it, so it cannot hold what
# one of them configured; it is there before the configuration is read again
# in a restart and after the pool that it points into is gone; and in the unit
# tests it outlives the test. A page template that was read once and kept that
# way was served to every virtual host, and a list that was put together in an
# array that was static in its function was written by every thread at a time.
# Nothing in the compiler says so: the keyword is one word, and so is the const
# that is missing from a table.
#
# So the ones that there are are listed, each with what it is and why it is
# safe, and a new one fails the build until it is listed as well. Before adding
# a line, see if the value can live where its owner does: in the configuration
# of the server or the directory (made when that is read, merged and freed with
# it), in the request (its pool, the request state), or in the function that
# uses it. A table that is never written is const, and then it is not seen
# here at all.
#
# How: the objects of the build are read with objdump -t. A variable counts
# when it is a data object in a section that can be written at run time: .data
# and .bss and what the compiler makes of them (.data.rel, .data.rel.local,
# .bss.<name>), thread-local data, and a common symbol. Constant data is in
# .rodata or, when it holds an address that the loader has to fill in, in
# .data.rel.ro, which is read-only once the module is loaded: neither counts.
#
# Notes:
#  - The compiler names a variable that is static in a function after the
#    variable and a number (options.3), or after the function and the variable,
#    and link-time optimization adds to that. What is compared with the list is
#    the last part that is a name, which is the variable.
#  - A name that begins with two underscores or with a dot is not the module's:
#    the counters of a coverage build and the bookkeeping of a sanitizer.
#  - An optimizing compiler puts a table without const with the constants when
#    it can see that nothing writes to it. This check then passes at -O2 and
#    fails at -O0, where the table is the writable variable that the source says
#    it is: write the const.
#  - A line of the list for a variable that this build does not have is fine:
#    what is there depends on the libraries that it was configured with. A line
#    for a variable that the source file does not name any more fails, so that
#    the list cannot go stale.
#  - When there is nothing to read the check is skipped and says so (exit code
#    77): no objdump, or objects that it shows no data in, which is what a
#    build for link-time optimization without machine code in its objects
#    gives, and an object format that is not ELF.
#  - Someone else's code is skipped: a directory with a .git entry (a git
#    submodule), and any directory below a directory of src/.
#  - POSIX sh only: $(SHELL) is dash on the CI/build hosts, so no bashisms.
#  - Locating the source or the list is fatal, never a skip: a check that cannot
#    find what it checks must not report success.

set -eu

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
	echo "ERROR: cannot locate src/ -- cannot look for writable variables" >&2
	exit 1
fi

allow=""
for cand in "$dir/check_globals.allow" "$(dirname "$0")/check_globals.allow"; do
	if [ -f "$cand" ]; then
		allow=$cand
		break
	fi
done
if [ -z "$allow" ]; then
	echo "ERROR: cannot locate check_globals.allow -- cannot look for writable variables" >&2
	exit 1
fi

tmp_files=$(mktemp)
tmp_nested=$(mktemp)
tmp_allowed=$(mktemp)
tmp_found=$(mktemp)
tmp_errors=$(mktemp)
trap 'rm -f "$tmp_files" "$tmp_nested" "$tmp_allowed" "$tmp_found" "$tmp_errors"' EXIT

# the module's own source files: never more than one directory deep
(cd "$src" && find . -name .git) | sed -e 's|^\./||' -e 's|/\.git$||' >"$tmp_nested"
(cd "$src" && find . -type f -name '*.c') | sed 's|^\./||' |
	awk -v nested="$tmp_nested" '
		FILENAME == nested { if ($0 != "") skip[$0 "/"] = 1; next }
		{
			for (d in skip) if (index($0, d) == 1) next
			if (split($0, part, "/") > 2) next
			print
		}
	' "$tmp_nested" - | sort >"$tmp_files"

# the list: "<file> <variable>", without its comments
sed -e 's/#.*//' -e 's/[[:space:]][[:space:]]*/ /g' -e 's/^ //' -e 's/ $//' -e '/^$/d' "$allow" | sort -u >"$tmp_allowed"

# a line that names a file that is gone, or a variable that its file does not have any more
while read -r f name rest; do
	if [ -z "$name" ] || [ -n "$rest" ]; then
		echo "ERROR: check_globals.allow: \"$f $name $rest\" is not \"<file> <variable>\"" >>"$tmp_errors"
	elif [ ! -f "$src/$f" ]; then
		echo "ERROR: check_globals.allow names src/$f, which is not there: remove the line" >>"$tmp_errors"
	elif ! grep -q -w -e "$name" "$src/$f"; then
		echo "ERROR: check_globals.allow names $name in src/$f, which has no such variable: remove the line" \
			>>"$tmp_errors"
	fi
done <"$tmp_allowed"

# where the build has its objects: next to the sources, or in the src/ of a
# build directory that this runs in (VPATH, distcheck)
obj=""
for cand in "../src" "$src"; do
	if [ -d "$cand" ] && [ -n "$(find "$cand" -name '*.o' | sed -n 1p)" ]; then
		obj=$cand
		break
	fi
done

skip() {
	echo "SKIP: $1"
	echo "      the variables that src/ can write and that are not of a request were not looked for"
	exit 77
}

if [ -s "$tmp_errors" ]; then
	cat "$tmp_errors" >&2
	exit 1
fi

[ -n "$obj" ] || skip "no objects of a build in src/"
command -v objdump >/dev/null 2>&1 || skip "no objdump to read the objects of the build with"

nobjs=0
ndata=0
while IFS= read -r f; do
	d=$(dirname "$f")
	b=$(basename "$f" .c)
	for o in "$obj/$d/.libs/$b.o" "$obj/$d/$b.o" "$obj/$d"/.libs/*_la-"$b.o" "$obj/$d"/*_la-"$b.o"; do
		[ -f "$o" ] || continue
		nobjs=$((nobjs + 1))
		# "<address> <flags> <section> <size> <name>": a data object has an O among its flags, and
		# the section is the first field after the address that begins with a dot or an asterisk
		objdump -t "$o" 2>/dev/null | awk -v f="$f" '
			NF >= 5 {
				sec = ""; isobj = 0
				for (i = 2; i < NF; i++) {
					if ($i == "O") isobj = 1
					if (sec == "" && $i ~ /^[.*]/) sec = $i
				}
				if (!isobj || sec == "") next
				name = $NF
				if (name ~ /^\./ || name ~ /^__/) next
				writable = 0
				if (sec ~ /^\.(data|bss|tdata|tbss)(\.|$)/ && sec !~ /^\.data\.rel\.ro(\.|$)/) writable = 1
				if (sec == "*COM*") writable = 1
				print (writable ? "w" : "r"), f, name
			}' >>"$tmp_found"
		break
	done
done <"$tmp_files"

[ "$nobjs" -gt 0 ] || skip "no object in $obj for any of the source files"
ndata=$(wc -l <"$tmp_found" | tr -d ' ')
[ "$ndata" -gt 0 ] || skip "objdump shows no data in the $nobjs objects of the build"

# the variable of a name as the compiler wrote it: the last part that is a name
sed -n 's/^w //p' "$tmp_found" | awk '
	{
		n = split($2, part, ".")
		name = ""
		for (i = 1; i <= n; i++)
			if (part[i] ~ /^[A-Za-z_][A-Za-z0-9_]*$/ && part[i] != "lto_priv" && part[i] != "constprop" &&
			    part[i] != "isra" && part[i] != "part" && part[i] != "cold")
				name = part[i]
		if (name == "") name = $2
		print $1, name
	}' | sort -u >"$tmp_nested"

nvars=$(wc -l <"$tmp_nested" | tr -d ' ')
status=0
while read -r f name; do
	grep -q -x -F -e "$f $name" "$tmp_allowed" && continue
	status=1
	echo "ERROR: src/$f: $name can be written and is one for the whole process" >&2
done <"$tmp_nested"

if [ "$status" -ne 0 ]; then
	echo "FAIL: make it const if it is never written; else keep it in the configuration, the request or the" >&2
	echo "      function that uses it; and if it has to be one for the process, list it in check_globals.allow" >&2
	echo "      with what makes that safe" >&2
	exit 1
fi

echo "PASS: the $nvars variables of the process in $nobjs objects are the ones in check_globals.allow"
exit 0
