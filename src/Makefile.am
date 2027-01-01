AM_CFLAGS = $(CODE_COVERAGE_CFLAGS) -DNAMEVER="@NAMEVER@" @APACHE_CFLAGS@ @OPENSSL_CFLAGS@ @CURL_CFLAGS@ @JANSSON_CFLAGS@ @CJOSE_CFLAGS@ @PCRE_CFLAGS@
AM_CPPFLAGS = $(CODE_COVERAGE_CPPFLAGS)  @APACHE_CPPFLAGS@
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

noinst_LTLIBRARIES = libauth_openidc.la

libauth_openidc_la_SOURCES = \
	mod_auth_openidc.c \
	state/state.c \
	cfg/cfg.c \
	cfg/check.c \
	cfg/cache.c \
	cfg/provider.c \
	cfg/oauth.c \
	cfg/dir.c \
	cfg/parse.c \
	cfg/cmds.c \
	cache/file.c \
	cache/shm.c \
	cache/cache.c \
	handle/authz.c \
	handle/authz_match.c \
	handle/authz_spec.c \
	handle/content.c \
	handle/discovery.c \
	handle/existing_session.c \
	handle/filter.c \
	handle/dpop.c \
	handle/info.c \
	handle/jwks.c \
	handle/logout.c \
	handle/pass.c \
	handle/provider.c \
	handle/redirect_uri.c \
	handle/redirect_url.c \
	handle/refresh.c	\
	handle/request_uri.c \
	handle/request.c \
	handle/response.c \
	handle/revoke.c \
	handle/check_session.c \
	handle/userinfo.c \
	proto/endpoint_auth.c \
	proto/discovery.c \
	proto/dpop.c \
	proto/idtoken.c \
	proto/jwks.c \
	proto/jwt.c \
	proto/pkce.c \
	proto/profile.c \
	proto/proto.c \
	proto/request.c \
	proto/request_object.c \
	proto/response.c \
	proto/state.c \
	proto/token.c \
	proto/userinfo.c \
	util/appinfo.c \
	util/base64.c \
	util/expr.c \
	util/file.c \
	util/html.c \
	util/jq.c \
	util/jwt.c \
	util/key.c \
	util/openssl.c \
	util/pcre.c \
	util/request_state.c \
	util/rand.c \
	util/url.c \
	util/util.c \
	metrics/metrics.c \
	metrics/storage.c \
	metrics/thread.c \
	metrics/json.c \
	metrics/prometheus.c \
	metrics/status.c \
	handle/oauth.c \
	handle/oauth_cache.c \
	handle/oauth_introspect.c \
	handle/oauth_jwt.c \
	http/body.c \
	http/client.c \
	http/cookie.c \
	http/hdr.c \
	http/log.c \
	http/url.c \
	session/session.c \
	session/cache.c \
	session/cookie.c \
	session/payload.c \
	session/claims.c \
	session/fields.c \
	metadata/metadata.c \
	metadata/source.c \
	metadata/jwks.c \
	metadata/provider.c \
	metadata/oauth.c \
	metadata/conf.c \
	metadata/client.c \
	json.c \
	jose/jose.c \
	jose/jwk.c \
	jose/jwk_pem.c \
	jose/jwt.c \
	jose/jwe.c

if HAVE_LIBHIREDIS
libauth_openidc_la_SOURCES += \
	cache/redis.c
endif

if HAVE_MEMCACHE
libauth_openidc_la_SOURCES += \
	cache/memcache.c
endif

noinst_HEADERS = \
	cfg/cfg.h \
	cfg/cfg_int.h \
	cfg/directives.h \
	cfg/cache.h \
	cfg/provider.h \
	cfg/oauth.h \
	cfg/dir.h \
	cfg/parse.h \
	cfg/check.h \
	mod_auth_openidc.h \
	state/state.h \
	handle/handle.h \
	proto/proto.h \
	cache/cache.h \
	cache/shm.h \
	util/util.h \
	util/expr.h \
	util/appinfo.h \
	util/html.h \
	util/jq.h \
	util/jwt.h \
	util/key.h \
	util/openssl.h \
	util/url.h \
	util/request_state.h \
	util/pcre.h \
	handle/oauth.h \
	metadata/metadata.h \
	metadata/internal.h \
	session/session.h \
	session/internal.h \
	json.h \
	jose/jose.h \
	jose/internal.h \
	http/http.h \
	http/internal.h \
	metrics/metrics.h \
	metrics/internal.h \
	names.h \
	types.h \
	const.h

if HAVE_LIBHIREDIS
noinst_HEADERS += \
	cache/redis.h
endif

if HAVE_MEMCACHE
noinst_HEADERS += \
	cache/memcache.h
endif

noinst_DATA = mod_auth_openidc.la

mod_auth_openidc.la: libauth_openidc.la
	${APXS} -c -o $@ libauth_openidc.la ${AM_CFLAGS} ${LIBADD}

install-exec-local:
	${INSTALL} -d $(DESTDIR)@APACHE_MODULEDIR@
	${INSTALL} -p -m 755 .libs/mod_auth_openidc.so $(DESTDIR)@APACHE_MODULEDIR@/mod_auth_openidc.so

uninstall-local:
	rm -f $(DESTDIR)@APACHE_MODULEDIR@/mod_auth_openidc.so mod_auth_openidc.la

clean-local:
	rm -f mod_auth_openidc.la *.gcno */*.gcno
