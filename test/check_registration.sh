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
# check_registration.sh
#
# Fail the build when a libcheck test body is defined with START_TEST(...)
# but never wired into a suite via tcase_add_test(...).  Such a test compiles
# cleanly yet silently never runs, so `make check` stays green while the test
# does nothing.  This script runs as part of `make check`.
#
# A suite that spans several files has the same
# hole one level up: test_<suite>_<topic>.c registers its tests in a function
# named after the file, oidc_test_<suite>_<topic>() (and optionally secondary
# oidc_test_*() helpers), and when no other file calls that function, none of
# its tests run.  So a file without a main() must define oidc_<basename>() and
# every oidc_test_*() registration function it defines must be called from
# another file.
#
# Notes:
#  - POSIX sh only: $(SHELL) is dash on the CI/build hosts, so no bashisms.
#  - Every grep uses -a (force text): some test sources embed non-text bytes
#    as test vectors.  Without -a, GNU grep prints
#    "binary file matches" and suppresses -o output, hiding that file's tests
#    from this check entirely.

set -eu

# Locate the test sources: prefer $srcdir (exported by the Automake test
# harness, and the only correct value under a VPATH/distcheck build), and fall
# back to the directory holding this script.
dir="${srcdir:-}"
[ -n "$dir" ] || dir=$(dirname "$0")

tmp_def=$(mktemp)
tmp_reg=$(mktemp)
tmp_fns=$(mktemp)
trap 'rm -f "$tmp_def" "$tmp_reg" "$tmp_fns"' EXIT

status=0
checked=0

for f in "$dir"/test_*.c; do
	# unexpanded glob (no sources found) leaves the literal pattern
	[ -e "$f" ] || continue
	checked=$((checked + 1))

	# names defined:      START_TEST (   name
	grep -aoE 'START_TEST[[:space:]]*\([[:space:]]*[A-Za-z_][A-Za-z0-9_]*' "$f" 2>/dev/null |
		sed -E 's/.*\([[:space:]]*//' | sort -u >"$tmp_def"

	# names registered:   tcase_add_test (   tcase ,   name
	grep -aoE 'tcase_add_test[[:space:]]*\([^,]*,[[:space:]]*[A-Za-z_][A-Za-z0-9_]*' "$f" 2>/dev/null |
		sed -E 's/.*,[[:space:]]*//' | sort -u >"$tmp_reg"

	# defined but never registered = silently dead tests
	missing=$(comm -23 "$tmp_def" "$tmp_reg")
	if [ -n "$missing" ]; then
		status=1
		base=$(basename "$f")
		echo "$missing" | while IFS= read -r name; do
			[ -n "$name" ] || continue
			echo "ERROR: $base: START_TEST($name) is never registered" \
				"with tcase_add_test() -- it will not run" >&2
		done
	fi
done

for f in "$dir"/test_*.c; do
	[ -e "$f" ] || continue
	# the file with main() is the one that calls
	if grep -aqE '^int[[:space:]]+main[[:space:]]*\(' "$f"; then
		continue
	fi
	base=$(basename "$f" .c)
	fn="oidc_$base"
	if ! grep -aqE "^void[[:space:]]+$fn[[:space:]]*\(" "$f"; then
		status=1
		echo "ERROR: $base.c has no main() and does not define $fn()" \
			"to add its tests to a suite -- they will not run" >&2
		continue
	fi
	grep -aoE '^void[[:space:]]+oidc_test_[A-Za-z0-9_]*[[:space:]]*\(' "$f" 2>/dev/null |
		sed -E 's/^void[[:space:]]+//; s/[[:space:]]*\($//' | sort -u >"$tmp_fns"
	while IFS= read -r reg_fn; do
		[ -n "$reg_fn" ] || continue
		called=0
		for g in "$dir"/test_*.c; do
			[ "$g" != "$f" ] || continue
			if grep -aqE "^[[:space:]]+$reg_fn[[:space:]]*\(" "$g"; then
				called=1
				break
			fi
		done
		if [ "$called" -eq 0 ]; then
			status=1
			echo "ERROR: $base.c: $reg_fn() is never called -- none of its tests will run" >&2
		fi
	done <"$tmp_fns"
done

if [ "$checked" -eq 0 ]; then
	echo "ERROR: no test_*.c sources found under '$dir' -- cannot verify registration" >&2
	exit 1
fi

if [ "$status" -eq 0 ]; then
	echo "PASS: registration check -- every START_TEST in $checked file(s) is wired into a suite"
else
	echo "FAIL: register the test(s) above with a tcase_add_test(...) call in the suite builder," \
		"and call the function of a file from the main() of its suite" >&2
fi

exit "$status"
