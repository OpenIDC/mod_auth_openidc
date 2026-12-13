#!/bin/bash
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
# lifecycle.sh
#
# Start, restart and stop a private httpd with the module the way an administrator does, and
# check after every step that the module initialized when it is loaded, that it answers a
# request and that no child process crashed. The unit tests call one hook at a time and cannot
# see what httpd does between two generations of its configuration: a module that a restart
# loaded was never initialized and every child process crashed (#1404).
#
# usage: test/lifecycle.sh [<mod_auth_openidc.so>]
#
#   the module defaults to src/.libs/mod_auth_openidc.so of this tree; the environment can set
#   MPMS     the MPMs to go through, in turn (default: "event worker prefork")
#   APXS     apxs, which tells where httpd and its modules are (default: apxs or apxs2)
#   HTTPD    the httpd binary (default: SBINDIR/TARGET of apxs)
#   MODULES  the directory with httpd's own modules (default: LIBEXECDIR of apxs)
#   PORT     the port on 127.0.0.1 to listen on (default: a random one from 20000)
#   KEEP     set to keep the server root of each MPM, with its error log
#
# No OpenID Connect provider is needed: /api is protected with AuthType oauth20 and a shared
# key, so a request without a token is answered with a 401 by the module, and with a 404 when
# the module is not loaded.
#
# Runs in the "lifecycle" job of .github/workflows/build.yml; it is not part of `make check`
# because it needs an httpd.

set -u

DIR=$(cd "$(dirname "$0")/.." && pwd)
MODULE=$(realpath "${1:-${DIR}/src/.libs/mod_auth_openidc.so}")
APXS=${APXS:-$(command -v apxs || command -v apxs2 || true)}
if [ -z "${HTTPD:-}" ] || [ -z "${MODULES:-}" ]; then
	[ -n "${APXS}" ] || { echo "no apxs found: set HTTPD and MODULES"; exit 2; }
	HTTPD=${HTTPD:-$(${APXS} -q SBINDIR)/$(${APXS} -q TARGET)}
	MODULES=${MODULES:-$(${APXS} -q LIBEXECDIR)}
fi
MPMS=${MPMS:-event worker prefork}
PORT=${PORT:-$((20000 + RANDOM % 20000))}

# the lines of the error log that tell a step apart: a new generation of the configuration,
# the module's init line and a child process that died of a signal
GEN="resuming normal operations"
INIT="mod_auth_openidc-.* - init - "
CRASH="exit signal"

[ -f "${MODULE}" ] || { echo "no module at ${MODULE}"; exit 2; }
[ -x "${HTTPD}" ] || { echo "no httpd at ${HTTPD}"; exit 2; }
command -v curl >/dev/null || { echo "curl is needed"; exit 2; }

SR=""

ctl() {
	"${HTTPD}" -d "${SR}" -f "${SR}/httpd.conf" -k "$1"
}

count() {
	local n
	n=$(grep -c -- "$1" "${SR}/logs/error_log" 2>/dev/null)
	echo "${n:-0}"
}

running() {
	local pid
	pid=$(cat "${SR}/run/httpd.pid" 2>/dev/null) && [ -n "${pid}" ] && kill -0 "${pid}" 2>/dev/null
}

stop_and_wait() {
	local i
	running && ctl "${1:-stop}"
	for i in $(seq 150); do
		running || return 0
		sleep 0.2
	done
	return 1
}

cleanup() {
	[ -n "${SR}" ] || return 0
	stop_and_wait >/dev/null 2>&1
	[ -n "${KEEP:-}" ] && echo "kept ${SR}" || rm -rf "${SR}"
	SR=""
}
trap cleanup EXIT

fail() {
	echo "FAIL: ${MPM}: $1"
	echo "--- the last lines of ${SR}/logs/error_log:"
	tail -n 15 "${SR}/logs/error_log" 2>/dev/null
	exit 1
}

# a LoadModule line for one of httpd's own modules, unless it is compiled in
load() {
	"${HTTPD}" -l | grep -q "mod_$2\.c" && return 0
	[ -f "${MODULES}/mod_$2.so" ] || { echo "no ${MODULES}/mod_$2.so" >&2; exit 2; }
	echo "LoadModule $1 ${MODULES}/mod_$2.so"
}

module_on() {
	cat >"${SR}/oidc.conf" <<EOF
LoadModule auth_openidc_module ${MODULE}
OIDCOAuthVerifySharedKeys plain##0123456789abcdef0123456789abcdef
<Location /api>
	AuthType oauth20
	Require valid-user
</Location>
EOF
	EXPECT=on
}

module_off() {
	: >"${SR}/oidc.conf"
	EXPECT=off
}

# wait until the log holds more lines matching $1 than $2
wait_for() {
	local i
	for i in $(seq 75); do
		[ "$(count "$1")" -gt "$2" ] && return 0
		sleep 0.2
	done
	return 1
}

# what /api answers: 401 from the module, 404 without it; a new generation serves requests as
# soon as it is up, but a child of the previous one can still answer the first of them
probe() {
	local want=404 code="" end=$((SECONDS + 10))
	[ "${EXPECT}" = on ] && want=401
	while [ "${SECONDS}" -lt "${end}" ]; do
		code=$(curl -s -o /dev/null -m 2 -w '%{http_code}' "http://127.0.0.1:${PORT}/api")
		[ "${code}" = "${want}" ] && return 0
		sleep 0.2
	done
	fail "$1: /api answered ${code} instead of ${want}"
}

# run one step: an httpd -k action, after which the module is loaded or not as EXPECT says
step() {
	local name=$1 action=$2 gen init crash
	gen=$(count "${GEN}")
	init=$(count "${INIT}")
	crash=$(count "${CRASH}")
	ctl "${action}" || fail "${name}: httpd -k ${action} failed"
	wait_for "${GEN}" "${gen}" || fail "${name}: no new generation of the configuration"
	probe "${name}"
	# a child process of a module that did not initialize crashes as soon as it starts
	sleep 2
	[ "$(count "${CRASH}")" -eq "${crash}" ] || fail "${name}: a child process crashed"
	if [ "${EXPECT}" = on ]; then
		[ "$(count "${INIT}")" -eq $((init + 1)) ] || fail "${name}: the module did not initialize once"
	else
		[ "$(count "${INIT}")" -eq "${init}" ] || fail "${name}: the module initialized while not loaded"
	fi
	echo "PASS: ${MPM}: ${name}"
}

stopped() {
	local name=$1 action=$2 crash
	crash=$(count "${CRASH}")
	stop_and_wait "${action}" || fail "${name}: the server did not stop"
	[ "$(count "${CRASH}")" -eq "${crash}" ] || fail "${name}: a child process crashed"
	echo "PASS: ${MPM}: ${name}"
}

for MPM in ${MPMS}; do
	SR=$(mktemp -d)
	chmod 755 "${SR}"
	mkdir -p "${SR}/logs" "${SR}/run" "${SR}/htdocs"
	echo ok >"${SR}/htdocs/index.html"
	{
		echo "ServerRoot \"${SR}\""
		echo "ServerName localhost"
		echo "Listen 127.0.0.1:${PORT}"
		echo "PidFile run/httpd.pid"
		echo "DefaultRuntimeDir run"
		echo "ErrorLog logs/error_log"
		echo "LogLevel info"
		load "mpm_${MPM}_module" "mpm_${MPM}"
		load unixd_module unixd
		load authn_core_module authn_core
		load authz_core_module authz_core
		load authz_user_module authz_user
		# root: what a container runs as, not the CI runner
		[ "$(id -u)" = 0 ] && printf 'User daemon\nGroup daemon\n'
		echo "DocumentRoot \"${SR}/htdocs\""
		echo "StartServers 2"
		echo "IncludeOptional \"${SR}/oidc.conf\""
	} >"${SR}/httpd.conf" || exit 2

	module_off
	step "start without the module" start
	module_on
	step "module added by a graceful restart" graceful
	step "graceful restart with the module" graceful
	step "restart with the module" restart
	module_off
	step "module removed by a graceful restart" graceful
	module_on
	step "module added by a restart" restart
	module_off
	step "module removed by a restart" restart
	module_on
	step "module added by a graceful restart, again" graceful
	stopped "graceful stop" graceful-stop
	step "start with the module" start
	stopped "stop" stop

	cleanup
done
