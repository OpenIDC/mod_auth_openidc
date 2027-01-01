AM_CFLAGS = -I${top_srcdir}/src @APACHE_CFLAGS@ @OPENSSL_CFLAGS@ @CURL_CFLAGS@ @JANSSON_CFLAGS@ @CJOSE_CFLAGS@ @PCRE_CFLAGS@
# -I$(srcdir) lets the fuzz targets under fuzz/ include the test fixture "util.h"
AM_CPPFLAGS = @APACHE_CPPFLAGS@ -I$(srcdir)
AM_LDFLAGS = @APACHE_LDFLAGS@
if CODE_COVERAGE_ENABLED
AM_LDFLAGS += --coverage
endif
LIBADD = $(CODE_COVERAGE_LIBS) @APACHE_LIBS@ @OPENSSL_LIBS@ @CURL_LIBS@ @JANSSON_LIBS@ @CJOSE_LIBS@ @PCRE_LIBS@

if HAVE_LIBHIREDIS
AM_CFLAGS += -DUSE_LIBHIREDIS @HIREDIS_CFLAGS@
LIBADD += @HIREDIS_LIBS@
endif

if HAVE_MEMCACHE
AM_CFLAGS += -DUSE_MEMCACHE
endif

if HAVE_LIBJQ
AM_CFLAGS += -DUSE_LIBJQ @JQ_CFLAGS@
LIBADD += @JQ_LIBS@
endif

if HAVE_LIBBROTLI
AM_CFLAGS += -DUSE_LIBBROTLI @LIBBROTLIENC_CFLAGS@ @LIBBROTLIDEC_CFLAGS@
LIBADD += @LIBBROTLIENC_LIBS@ @LIBBROTLIDEC_LIBS@
endif

if HAVE_LIBZ
AM_CFLAGS += -DUSE_ZLIB @ZLIB_CFLAGS@
LIBADD += @ZLIB_LIBS@
endif

# fault injection (fault.c): wrappers that make a library function fail when a test asks for it
if HAVE_TEST_FAULTS
AM_CPPFLAGS += -DOIDC_TEST_FAULTS
# a wrapper tells by its return address who calls it: a call of one in tail position, compiled as a
# jump, has the return address of the caller's caller, which for a function that a library calls
# back is that library (test_util_fault_tail_call); for the test programs only, not for the module
AM_CFLAGS += -fno-optimize-sibling-calls
LIBADD += @DL_LIBS@
endif

noinst_HEADERS = \
	util.h \
	fault.h \
	check_util.h \
	http_server.h \
	test_cfg.h \
	test_cache.h \
	test_metadata.h \
	test_jose.h \
	test_util.h \
	test_handle.h \
	test_proto.h \
	test_session.h \
	test_oauth.h \
	test_http.h \
	fuzz/fuzz.h


noinst_PROGRAMS = test-cmd

test_cmd_SOURCES = \
	test-cmd.c \
	util.c \
	stub.c
if HAVE_TEST_FAULTS
test_cmd_SOURCES += fault.c
endif

if HAVE_CHECK

noinst_LTLIBRARIES = libtest.la libteststub.la

libtest_la_CFLAGS = ${AM_CFLAGS} -fPIC

libtest_la_SOURCES = \
	util.c \
	check_util.c \
	http_server.c

# the Apache stubs live apart from the fixture above: the fixture calls into the module, the stubs
# call nothing, and keeping them in one archive makes the test link cyclic (see LDADD below)
libteststub_la_CFLAGS = ${AM_CFLAGS} -fPIC
libteststub_la_SOURCES = stub.c
# the wrappers go with the stubs, behind the module in the link, so that the module's calls of the
# functions they wrap bind to them rather than to the libraries
if HAVE_TEST_FAULTS
libteststub_la_SOURCES += fault.c
endif

AM_CFLAGS += @CHECK_CFLAGS@

# Ordered so that every dependency points forward and one left-to-right scan suffices: the fixture
# (util.c) calls into the module, the module needs the Apache stubs, and the stubs need nothing.
# Holding the stubs in libtest.la instead made the two archives mutually dependent, which no single
# ordering can satisfy.
#
# That link used to succeed by accident: util/util.h pulled in cfg/cfg.h, so even util/base64.o
# referenced auth_openidc_module, and that spurious edge dragged the module out of
# libauth_openidc.a before libtest.a was reached. Dropping that coupling reverses the pull order
# and breaks the link; this ordering does not depend on it either way.
LDADD = libtest.la ${top_builddir}/src/libauth_openidc.la libteststub.la ${LIBADD} @CHECK_LIBS@

oidc_unit_tests = \
	test_cfg \
	test_config \
	test_util \
	test_jose \
	test_http \
	test_cache \
	test_proto \
	test_handle \
	test_state \
	test_session \
	test_oauth \
	test_metadata \
	test_metrics

# Larger suites share one executable and register their test cases by topic.
test_cfg_SOURCES = \
	test_cfg.c \
	test_cfg_cache.c \
	test_cfg_core.c \
	test_cfg_dir.c \
	test_cfg_oauth.c \
	test_cfg_parse.c \
	test_cfg_provider.c

test_cache_SOURCES = \
	test_cache.c \
	test_cache_file.c \
	test_cache_memcache.c \
	test_cache_redis.c \
	test_cache_shm.c

test_metadata_SOURCES = \
	test_metadata.c \
	test_metadata_conf.c \
	test_metadata_disk.c \
	test_metadata_jwks.c \
	test_metadata_oauth.c \
	test_metadata_provider.c \
	test_metadata_retrieve.c

test_jose_SOURCES = \
	test_jose.c \
	test_jose_fault.c \
	test_jose_jwe.c \
	test_jose_jwk.c \
	test_jose_jwt.c \
	test_jose_legacy.c

test_util_SOURCES = \
	test_util.c \
	test_util_appinfo.c \
	test_util_base64.c \
	test_util_expr.c \
	test_util_file.c \
	test_util_html.c \
	test_util_http.c \
	test_util_jq.c \
	test_util_json.c \
	test_util_jwt.c \
	test_util_key.c \
	test_util_openssl.c \
	test_util_pcre.c \
	test_util_rand.c \
	test_util_url.c

test_proto_SOURCES = \
	test_proto.c \
	test_proto_core.c \
	test_proto_discovery.c \
	test_proto_dpop.c \
	test_proto_endpoint_auth.c \
	test_proto_idtoken.c \
	test_proto_jwks.c \
	test_proto_jwt.c \
	test_proto_pkce.c \
	test_proto_profile.c \
	test_proto_request.c \
	test_proto_request_object.c \
	test_proto_response.c \
	test_proto_state.c \
	test_proto_token.c \
	test_proto_userinfo.c

test_handle_SOURCES = \
	test_handle.c \
	test_handle_authz.c \
	test_handle_check_session.c \
	test_handle_content.c \
	test_handle_discovery.c \
	test_handle_dpop.c \
	test_handle_existing_session.c \
	test_handle_hooks.c \
	test_handle_info.c \
	test_handle_jwks.c \
	test_handle_logout.c \
	test_handle_pass.c \
	test_handle_provider.c \
	test_handle_redirect_uri.c \
	test_handle_redirect_url.c \
	test_handle_refresh.c \
	test_handle_request.c \
	test_handle_request_uri.c \
	test_handle_response.c \
	test_handle_revoke.c \
	test_handle_userinfo.c

test_session_SOURCES = \
	test_session.c \
	test_session_claims.c \
	test_session_cookie.c \
	test_session_fallback.c \
	test_session_removal.c

test_oauth_SOURCES = \
	test_oauth.c \
	test_oauth_bearer.c \
	test_oauth_introspect.c \
	test_oauth_jwt.c \
	test_oauth_metadata.c \
	test_oauth_metrics.c

test_http_SOURCES = \
	test_http.c \
	test_http_cookie.c \
	test_http_curl.c \
	test_http_e2e.c \
	test_http_hdr.c \
	test_http_log.c \
	test_http_url.c

# fuzz targets: each pairs a libFuzzer entry point (fuzz/fuzz_*.c) with the
# standalone corpus-replay driver (fuzz/standalone.c) so it builds with the
# ordinary toolchain. They are built here but not listed in TESTS directly --
# they need corpus paths as arguments, so fuzz/run-fuzzers.sh drives them.
# Real fuzzing is a separate clang/libFuzzer build; see fuzz/build.sh.
oidc_fuzz_targets = \
	fuzz_base64 \
	fuzz_url \
	fuzz_jwt \
	fuzz_json \
	fuzz_cookie \
	fuzz_response_header \
	fuzz_form_params \
	fuzz_metadata \
	fuzz_state_cookie \
	fuzz_jwks \
	fuzz_discovery_response \
	fuzz_pem_key \
	fuzz_backchannel_logout \
	fuzz_authz_response \
	fuzz_current_url \
	fuzz_bearer_token \
	fuzz_redirect_uri \
	fuzz_post_preserve \
	fuzz_strings \
	fuzz_metrics \
	fuzz_authz

fuzz_base64_SOURCES = fuzz/fuzz_base64.c fuzz/standalone.c
fuzz_url_SOURCES = fuzz/fuzz_url.c fuzz/standalone.c
fuzz_jwt_SOURCES = fuzz/fuzz_jwt.c fuzz/standalone.c
fuzz_json_SOURCES = fuzz/fuzz_json.c fuzz/standalone.c
fuzz_cookie_SOURCES = fuzz/fuzz_cookie.c fuzz/standalone.c
fuzz_response_header_SOURCES = fuzz/fuzz_response_header.c fuzz/standalone.c
fuzz_form_params_SOURCES = fuzz/fuzz_form_params.c fuzz/standalone.c
fuzz_metadata_SOURCES = fuzz/fuzz_metadata.c fuzz/standalone.c
fuzz_state_cookie_SOURCES = fuzz/fuzz_state_cookie.c fuzz/standalone.c
fuzz_jwks_SOURCES = fuzz/fuzz_jwks.c fuzz/standalone.c
fuzz_discovery_response_SOURCES = fuzz/fuzz_discovery_response.c fuzz/standalone.c
fuzz_pem_key_SOURCES = fuzz/fuzz_pem_key.c fuzz/standalone.c
fuzz_backchannel_logout_SOURCES = fuzz/fuzz_backchannel_logout.c fuzz/standalone.c
fuzz_authz_response_SOURCES = fuzz/fuzz_authz_response.c fuzz/standalone.c
fuzz_current_url_SOURCES = fuzz/fuzz_current_url.c fuzz/standalone.c
fuzz_bearer_token_SOURCES = fuzz/fuzz_bearer_token.c fuzz/standalone.c
fuzz_redirect_uri_SOURCES = fuzz/fuzz_redirect_uri.c fuzz/standalone.c
fuzz_post_preserve_SOURCES = fuzz/fuzz_post_preserve.c fuzz/standalone.c
fuzz_strings_SOURCES = fuzz/fuzz_strings.c fuzz/standalone.c
fuzz_metrics_SOURCES = fuzz/fuzz_metrics.c fuzz/standalone.c
fuzz_authz_SOURCES = fuzz/fuzz_authz.c fuzz/standalone.c

check_PROGRAMS = $(oidc_unit_tests) $(oidc_fuzz_targets)

# the libcheck binaries plus seven source guards: check_registration.sh (every
# START_TEST body is wired into a suite), check_directives.sh (every
# oidc_dir_cfg_t member is initialized and merged), check_conf_reference.sh
# (auth_openidc.conf still matches the directives and metrics classes the code
# defines), check_layering.sh (no file in src/ includes a header of a higher
# layer than its own, other than those in check_layering.allow),
# check_naming.sh (every function a file in src/ exports is named after its
# directory or file), check_globals.sh (no file in src/ has a variable that can
# be written and that there is one of for the whole process, other than those
# in check_globals.allow) and fuzz/run-fuzzers.sh (the fuzz targets survive
# their seed corpora). The fuzz binaries themselves are driven by that script, not
# run directly.
TESTS = $(oidc_unit_tests) check_registration.sh check_directives.sh check_conf_reference.sh check_layering.sh check_naming.sh check_globals.sh fuzz/run-fuzzers.sh


else

# without libcheck only test-cmd is built, and it compiles stub.c into itself
LDADD = ${top_builddir}/src/libauth_openidc.la ${LIBADD}

endif

# TEST_EXTENSIONS is read at automake time and so must be unconditional; the
# .sh handler drives the script-based tests, the non-programs in TESTS.
TEST_EXTENSIONS = .sh
SH_LOG_COMPILER = $(SHELL)

# libcheck aborts a test that outruns its per-test timeout, which defaults to 4 seconds. That is
# ample on an idle machine and not ample at all inside a distro package build: the SUSE spec runs
# "make check %{?_smp_mflags}", so suites run concurrently on a builder that is already compiling,
# and the PBKDF2 derivation in test_util_jwt_passphrase_rotation outran it on sles12 during the
# 2.4.20.2 release matrix. It surfaced as "(after this point) Test timeout expired" -- a red build
# from a slow machine, not from a wrong result, and it took the other nine licensed targets of
# that flavour down with it because make stops scheduling after a failure.
#
# Raise the default so a loaded builder does not manufacture failures, while keeping a ceiling low
# enough to still catch a genuine hang. CK_DEFAULT_TIMEOUT is honoured by every libcheck the
# supported distros ship, including the 0.9.x on el7 and sles12, and it applies only in fork mode,
# so the CK_FORK=no valgrind runs are unaffected. A value already in the environment wins, so CI
# or a developer can still tighten it for a single run.
# NB: the "export" is load-bearing. am__check_pre ends with $(AM_TESTS_ENVIRONMENT) followed by
# the log driver, so a bare "VAR=value;" is a shell assignment the test binary never inherits.
# CJOSE_VERSION lets fuzz/run-fuzzers.sh skip the one seed that trips a cjose
# bug present below 0.6.2.8; @CJOSE_VERSION@ is the version configure linked.
AM_TESTS_ENVIRONMENT = CK_DEFAULT_TIMEOUT=$${CK_DEFAULT_TIMEOUT:-60}; export CK_DEFAULT_TIMEOUT; CJOSE_VERSION=$${CJOSE_VERSION:-@CJOSE_VERSION@}; export CJOSE_VERSION;
dist_check_SCRIPTS = check_registration.sh check_directives.sh check_conf_reference.sh check_layering.sh check_naming.sh check_globals.sh fuzz/run-fuzzers.sh

EXTRA_DIST = \
	check_layering.allow \
	check_globals.allow \
	ecpriv.key \
	eccert.pem \
	private.pem \
	public.pem \
	certificate.pem \
	open-redirect-payload-list.txt \
	post_preserve.template \
	post_restore.template \
	fuzz/corpus \
	fuzz/dict \
	fuzz/build.sh \
	fuzz/oss-fuzz-build.sh \
	fuzz/README.md \
	lifecycle.sh

clean-local:
	rm -f *.gcno

${oidc_unit_tests:%=%.valgrind}: ${oidc_unit_tests}
	CK_FORK=no valgrind --error-exitcode=1 --leak-check=full --show-leak-kinds=definite --errors-for-leak-kinds=definite --read-inline-info=yes --keep-debuginfo=yes ./$$(basename $@ .valgrind)

valgrind: ${oidc_unit_tests:%=%.valgrind}

# branch coverage on top of line coverage: a line that ran still hides the leg of its
# condition that never did, and those are exactly the cases unit tests miss. NB: the
# AX_CODE_COVERAGE default derives the branch flags from CODE_COVERAGE_BRANCH_COVERAGE
# into these two variables, so setting that alone would have no effect here -- both are
# overridden below and have to carry the --rc themselves. "branch_coverage" is the lcov 2
# spelling; the older "lcov_branch_coverage"/"genhtml_branch_coverage" still work but warn.
CODE_COVERAGE_BRANCH_COVERAGE = 1
# NB: genhtml needs the same "inconsistent" tolerance as lcov above, and needs it more: it
# treats what lcov reports as a warning ("line is hit but no branches on line have been
# evaluated", which the -flto fat objects produce for a handful of lines) as a fatal error
# and refuses to write the report at all.
#
# "--filter branch" drops the branches on lines that have no condition in their source text. gcc
# reports a branch for every test in a macro expansion and for the null checks of inlined helpers,
# so a log call (oidc_debug and friends), a generated accessor or a curl_easy_setopt wrapper carries
# branches that no test can, or should, take both ways: they were two thirds of all branches never
# taken (4,631 of 6,798 at 2.4.21) and made the branch rate describe the macros rather than the code.
# What remains is the branches of lines that do decide something. Not all that a macro or an inlined
# helper adds is gone with that: the filter goes by the text of the line, so a "static inline" helper
# whose own line holds the condition is kept, once for every place it is inlined in, and a decision
# that is written as a macro is dropped with the rest. Needs lcov >= 2.0, as the "inconsistent"
# category and the "branch_coverage" spelling here already do.
# The filter is applied when the tracefile is written, so whatever reads test/coverage.info reads
# the filtered rate, the CI's branch gate included: that floor is set for this filter, and a
# tracefile captured without it would be held to it at some twenty points less.
CODE_COVERAGE_LCOV_SHOPTS = --ignore-errors inconsistent --ignore-errors unused --rc branch_coverage=1 --filter branch
CODE_COVERAGE_GENHTML_OPTIONS = --ignore-errors inconsistent --rc branch_coverage=1

# the live redis/memcache integration cases register only when
# these are set, so the default "make check" leaves them off. The coverage and
# valgrind runs turn them on so the real cache/redis.c + cache/memcache.c ops --
# which the mock-based tests bypass -- get exercised (and leak-checked under
# valgrind). Defaults assume servers on the loopback (e.g. the CI service
# containers); override via the environment to point elsewhere.
check-code-coverage: export OIDC_TEST_REDIS_SERVER ?= localhost:6379
check-code-coverage: export OIDC_TEST_MEMCACHE_SERVER ?= localhost:11211
coverage-check: export OIDC_TEST_REDIS_SERVER ?= localhost:6379
coverage-check: export OIDC_TEST_MEMCACHE_SERVER ?= localhost:11211
valgrind: export OIDC_TEST_REDIS_SERVER ?= localhost:6379
valgrind: export OIDC_TEST_MEMCACHE_SERVER ?= localhost:11211

# AX_CODE_COVERAGE's own check-code-coverage recipe runs the suite as "-$(MAKE) -k check": the
# leading "-" tells make to ignore its exit status, so a failing suite produces no error anywhere
# and surfaces only as lower coverage. That is how a transient failure of the live redis/memcache
# tests silently cost ~95 lines of coverage and published an understated figure.
#
# Run the suite strictly here and capture only if it passed. The two targets below are the same
# two steps AX_CODE_COVERAGE performs, minus the "-"; the exports above are repeated for this
# target because they are target-specific, and without them the live-backend tests would be
# skipped rather than run -- which would understate coverage by the same lines for the opposite
# reason.
.PHONY: coverage-check
coverage-check:
	$(MAKE) $(AM_MAKEFLAGS) check
	$(MAKE) $(AM_MAKEFLAGS) code-coverage-capture

@CODE_COVERAGE_RULES@
