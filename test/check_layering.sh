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
# check_layering.sh
#
# Fail the build when a source file includes a header of a higher layer than its
# own, unless that include is on the allowlist in check_layering.allow.
#
# The code in src/ is meant to form layers, each of which uses only itself and
# the layers below it:
#
#   0 base      const.h, names.h, types.h and the generated config.h
#   1 core      json, the generic helpers in util/
#   2 jose      jose.c, jose/, util/key.c
#   3 cfg       cfg/ (except check), util/expr
#   4 services  http, cache/, metrics, the request-level helpers in util/
#   5 protocol  proto/, metadata, session, state
#   6 handlers  handle/, oauth
#   7 module    mod_auth_openidc.c, cfg/check
#
# Nothing in the compiler enforces that: an include that points upward makes the
# lower file depend on the higher one, so that the layers stop being layers.
# This check stops them. The allowlist in check_layering.allow can hold an
# exception, and is empty: when a lower file needs something of a higher layer,
# move it down to the lower layer, e.g. a constant into a header without
# dependencies, a function to the layer of the code that calls it, or a lookup
# into the vocabulary that the module registers with the configuration. The
# check also fails on an allowlist entry that no longer matches an include, so
# that the list stays exact.
#
# The layer of every file comes from the table in layer_of below: a file that it
# does not cover fails the check, so a new file has to be given a layer.
#
# Notes:
#  - Only direct includes are checked; what a file gets through another header
#    counts against that header.
#  - An include is resolved as the compiler resolves it: relative to the file
#    first, then to src/. One that resolves to neither (a system header, a
#    vendored library's own) is not ours and is skipped.
#  - A directory below src/ with a .git entry is a git submodule, i.e. someone
#    else's code, and is skipped with everything in it.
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
	echo "ERROR: cannot locate src/ -- cannot verify the layering" >&2
	exit 1
fi

allow=""
for cand in "$dir/check_layering.allow" "$(dirname "$0")/check_layering.allow"; do
	if [ -f "$cand" ]; then
		allow=$cand
		break
	fi
done
if [ -z "$allow" ]; then
	echo "ERROR: cannot locate check_layering.allow -- cannot verify the layering" >&2
	exit 1
fi

# the layer of a file, by its path relative to src/; the first match wins
layer_of() {
	case $1 in
	const.h | config.h | names.h | types.h)
		echo 0
		;;
	json.[ch] | util/base64.c | util/file.c | util/pcre_subst.[ch] | util/random.c | util/request_state.[ch] | \
		util/util.[ch])
		echo 1
		;;
	jose.[ch] | jose/* | util/key.c)
		echo 2
		;;
	cfg/check.[ch])
		echo 7
		;;
	cfg/* | util/expr.[ch])
		echo 3
		;;
	http.[ch] | http_int.h | cache/* | metrics.[ch] | util/appinfo.c | util/html.c | util/jq.c | util/jwt.c | \
		util/url.c | util/util_cfg.h)
		# util_cfg.h declares functions of util/url.c, util/jwt.c and util/appinfo.c
		echo 4
		;;
	proto/* | metadata.[ch] | metadata/* | session.[ch] | state.[ch])
		echo 5
		;;
	handle/* | oauth.[ch])
		echo 6
		;;
	mod_auth_openidc.[ch])
		echo 7
		;;
	esac
}

layer_name() {
	case $1 in
	0) echo base ;;
	1) echo core ;;
	2) echo jose ;;
	3) echo cfg ;;
	4) echo services ;;
	5) echo protocol ;;
	6) echo handlers ;;
	7) echo module ;;
	esac
}

tmp_files=$(mktemp)
tmp_found=$(mktemp)
tmp_allowed=$(mktemp)
tmp_unlayered=$(mktemp)
tmp_includes=$(mktemp)
tmp_nested=$(mktemp)
trap 'rm -f "$tmp_files" "$tmp_found" "$tmp_allowed" "$tmp_unlayered" "$tmp_includes" "$tmp_nested"' EXIT

(cd "$src" && find . -name .git) | sed -e 's|^\./||' -e 's|/\.git$||' >"$tmp_nested"
(cd "$src" && find . -type f \( -name '*.c' -o -name '*.h' \)) | sed 's|^\./||' |
	awk -v nested="$tmp_nested" '
		FILENAME == nested { if ($0 != "") skip[$0 "/"] = 1; next }
		{ for (d in skip) if (index($0, d) == 1) next; print }
	' "$tmp_nested" - | LC_ALL=C sort >"$tmp_files"

nfiles=0
while IFS= read -r f; do
	nfiles=$((nfiles + 1))
	lf=$(layer_of "$f")
	if [ -z "$lf" ]; then
		echo "$f" >>"$tmp_unlayered"
		continue
	fi
	fdir=$(dirname "$f")
	sed -n 's/^[[:space:]]*#[[:space:]]*include[[:space:]]*"\([^"]*\)".*/\1/p' "$src/$f" >"$tmp_includes"
	while IFS= read -r inc; do
		if [ "$fdir" != "." ] && [ -f "$src/$fdir/$inc" ]; then
			t="$fdir/$inc"
		elif [ -f "$src/$inc" ]; then
			t=$inc
		else
			continue
		fi
		lt=$(layer_of "$t")
		# a target without a layer is reported as a file of its own
		[ -n "$lt" ] || continue
		if [ "$lt" -gt "$lf" ]; then
			echo "$f -> $t" >>"$tmp_found"
		fi
	done <"$tmp_includes"
done <"$tmp_files"

if [ "$nfiles" -eq 0 ]; then
	echo "ERROR: found no source files in $src -- cannot verify the layering" >&2
	exit 1
fi

LC_ALL=C sort -u -o "$tmp_found" "$tmp_found"
sed -e 's/#.*//' -e 's/[[:space:]][[:space:]]*/ /g' -e 's/^ //' -e 's/ $//' -e '/^$/d' "$allow" |
	LC_ALL=C sort -u >"$tmp_allowed"

status=0

while IFS= read -r f; do
	[ -n "$f" ] || continue
	status=1
	echo "ERROR: src/$f is in no layer: add it to layer_of in check_layering.sh" >&2
done <"$tmp_unlayered"

while IFS= read -r line; do
	[ -n "$line" ] || continue
	status=1
	f=${line%% -> *}
	t=${line#* -> }
	echo "ERROR: src/$f includes $t: the $(layer_name "$(layer_of "$f")") layer may not use" \
		"the $(layer_name "$(layer_of "$t")") layer" >&2
done <<EOF
$(comm -23 "$tmp_found" "$tmp_allowed")
EOF

while IFS= read -r line; do
	[ -n "$line" ] || continue
	status=1
	echo "ERROR: \"$line\" is on the allowlist but no longer an include: remove it from" \
		"check_layering.allow" >&2
done <<EOF
$(comm -13 "$tmp_found" "$tmp_allowed")
EOF

nfound=$(wc -l <"$tmp_found" | tr -d ' ')
if [ "$status" -eq 0 ]; then
	if [ "$nfound" -eq 0 ]; then
		echo "PASS: $nfiles source files in their layers, and none includes a header of a higher layer"
	else
		echo "PASS: $nfiles source files in their layers; the $nfound upward includes are the allowlisted ones"
	fi
else
	echo "FAIL: see the errors above; the layers are described in check_layering.sh" >&2
fi

exit "$status"
