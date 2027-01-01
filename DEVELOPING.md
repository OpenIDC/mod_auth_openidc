# Working on mod_auth_openidc

## Follow a request

Start in [src/mod_auth_openidc.c](src/mod_auth_openidc.c). `oidc_register_hooks`
registers `oidc_check_user_id` as the Apache authentication hook. It selects
`oidc_check_userid_openidc`, `oidc_oauth_check_userid` or
`oidc_check_mixed_userid_oauth` according to `AuthType`. For bearer token
handling, follow [handle/oauth.c](src/handle/oauth.c).

For OpenID Connect, `oidc_check_userid_openidc` loads the session and checks
these cases in order. Each is a file of [handle/](src/handle/).

1. **Redirect URI.** [`oidc_redirect_uri_request`](src/handle/redirect_uri.c)
   uses the first match in `_oidc_redirect_uri_dispatch`. Order matters
   because back-channel logout also uses POST. For authorization responses,
   the query and POST handlers converge in
   [`oidc_response_process`](src/handle/response.c). It matches state and
   dispatches to the flow in [proto/response.c](src/proto/response.c).
   `oidc_response_start_session` resolves the user and checks `prompt=none`
   against the previous user before resetting and saving the session.
2. **Existing session.** [`oidc_handle_existing_session`](src/handle/existing_session.c)
   checks the session, refreshes tokens as needed and passes information to
   the application. The caller uses `needs_save` to decide whether to persist
   changes.
3. **No authenticated user.** [`oidc_handle_unauthenticated_user`](src/handle/request.c)
   applies the configured action. For login, `oidc_request_authenticate_user`
   can defer provider discovery to the content handler. With a provider selected,
   it prepares protocol state, sets the state cookie and calls `oidc_request_auth`.

## Find the right source file

[The layering check](test/check_layering.sh) maps each file under [src/](src/)
to a layer. Keep direct includes within the same layer or a lower one.

| Layer | Responsibility | Paths under `src/` |
| --- | --- | --- |
| 0 | Shared definitions | `const.h`, `config.h`, `names.h`, `types.h` |
| 1 | Core utilities | `json`, `util/{base64,file,openssl,pcre,rand,request_state,util}` |
| 2 | JOSE and keys | `jose/`, `util/key` |
| 3 | Configuration | `cfg/` except `cfg/check`, `util/expr` |
| 4 | Services | `http/`, `cache/`, `metrics/`, `util/{appinfo,html,jq,jwt,url}` |
| 5 | Protocol and persistence | `proto/`, `metadata/`, `session/`, `state/` |
| 6 | Request handlers | `handle/` |
| 7 | Apache integration and startup checks | `mod_auth_openidc`, `cfg/check` |

Exported names usually identify the directory and file. For example,
`oidc_proto_token_refresh_request` lives in [proto/token.c](src/proto/token.c).
Handlers omit `handle`, so look for `oidc_logout_request` in
[handle/logout.c](src/handle/logout.c). See [the naming check](test/check_naming.sh)
for exceptions. Register new files in [src/Makefile.am](src/Makefile.am).

What nearly every function has in hand is named the same everywhere: the
request is `r`, the server configuration (`oidc_cfg_t`) is `cfg`, a session
is `session` and a provider is `provider`. The naming check refuses a
configuration named `c` and a session named `z`.

In [handle/](src/handle/), a large handler is more than one file.
`authz.c` has the authorization providers behind `Require claim` and
`Require claims_expr`: `authz_spec.c` tells the specifications of such a
line apart when the configuration is read, and `authz_match.c` matches one
against the claims. `oauth.c` finds the access token of a request and sets
the user that it stands for: `oauth_introspect.c` and `oauth_jwt.c` are the
two ways to validate the token, and `oauth_cache.c` keeps the result of
either. `filter.c` is the input filter that gives the application the rest
of a form post after the module has read it for the access token in it
(`OIDCOAuthAcceptTokenAs post`).

In [jose/](src/jose/), `jwk.c` parses, copies and serializes keys, and
`jwk_pem.c` makes one from a key or certificate in PEM or from the `x5c` of
a JWK: that is where OpenSSL reads key material. `jwt.c` parses, signs and
verifies, `jwe.c` encrypts and decrypts, and `jose.c` has what they share:
the algorithms, hashing, compression and errors.

What the OpenSSL library itself needs from the module is in
[util/openssl.c](src/util/openssl.c): its setup when the module is loaded,
what a version before 1.1 cannot do by itself (locks, releasing its tables
when the module is unloaded), and the reseeding of a child process, which
a version before 1.1.1 does not do by itself either. Put a new workaround
for an old OpenSSL there, not in the hook that needs it.

In [metadata/](src/metadata/), a document that a provider serves and that
is kept in the cache for every request (its discovery document, its keys)
has a source: `source.c` makes the request for it and its key in the cache
from the one value, the URL and whether its server is validated. A cache
is shared by the virtual hosts that name it, so fetch a new kind of
document with `oidc_metadata_source_fetch` and keep it under
`oidc_metadata_source_cache_key`, not under a key of its own making.
`provider.c`, `oauth.c` and `jwks.c` do that for the documents that there
are; `metadata.c`, `conf.c` and `client.c` are for the files of
`OIDCMetadataDir`.

In [metrics/](src/metrics/), `metrics.c` collects process-local samples.
`thread.c` schedules a flush, which takes the process mutex before
`storage.c` takes the global mutex to merge samples into shared memory.
For output changes, start in `json.c`, `prometheus.c` or `status.c`.

In [session/](src/session/), `session.c` manages the session lifecycle and
decides when to fall back from the server cache to a client cookie.
`cache.c` manages cache entries and logout indexes. `cookie.c` handles
self-contained cookies and cookie policy. Both use `payload.c` to encode
and decode session state. See `claims.c` for claim filtering and `fields.c`
for the other session getters and setters.

## Check ownership before keeping a pointer

Memory allocated from `r->pool` lasts at most as long as the request.
[JSON getters](src/json.h) borrow values from their containers. If you need
an independent snapshot of [session claims](src/session/session.h) across a
session reset, use `oidc_json_deep_copy` and release it with `oidc_json_decref`.
Copy any [protocol state strings](src/proto/proto.h) you still need before
calling [`oidc_request_auth`](src/handle/handle.h). It consumes the state even
on error.

## Keep a value where its owner is

A variable at file scope, or one that is `static` in a function, is one for
the whole process: all threads write the same one, the virtual hosts share
it, and it is still there after a restart. Keep what a virtual host or a
directory configures in its configuration, and what a request works out in
the request. A table that is never written is `const`, its pointers
included (`static const char *const names[]`).
[The check](test/check_globals.sh) reads the objects of the build and fails
on a variable that can be written and is not in
[its list](test/check_globals.allow), where each one has its reason.

## Read the header for what a function promises

The comment at a prototype is the contract of the function, written for its
caller: what the return value means, what an output parameter receives and
who releases it, and what is left behind when the function fails. The comment
at the definition says how the function does it, and does not repeat the
contract. One comment above consecutive prototypes describes all of them
when they share a contract.

[`proto/proto.h`](src/proto/proto.h), [`handle/handle.h`](src/handle/handle.h)
and [`metadata/metadata.h`](src/metadata/metadata.h) describe every prototype
this way. The other headers do not yet: describe a prototype there when you
add or change it, from what the code does and not from its name. Name the
parameters of a prototype as the definition names them.

## Build and test

Install the dependencies in [INSTALL](INSTALL) and the Check development
package for the test suite. From a Git checkout, adjust the path to `apxs2`
(called `apxs` on some systems) and run

```sh
./autogen.sh
./configure --with-apxs=/usr/bin/apxs2
make
make check
```

For a focused run after editing the HTTP client, rebuild both the library
and its test executable.

```sh
make -C src && make -C test test_http && (cd test && ./test_http)
```

The cache, cfg, handle, http, jose, metadata, oauth, proto, session and util
suites each build one executable from several files. Look in
[test/Makefile.am](test/Makefile.am) for the source list. Each topic file
registers its own tests. For example,
[test/test_cache_file.c](test/test_cache_file.c) covers the file backend.
Several files can contribute to one case, such as the core cache tests and
the shared memory tests.

In the handle and proto suites, the fixture in [test/util.h](test/util.h)
creates a fresh request `r`, server configuration `cfg` and `provider` before
each test. To run just the logout case in the handle suite, use

```sh
make -C src && make -C test test_handle && (cd test && CK_RUN_CASE=logout ./test_handle)
```

The http, oauth and session suites have one case for each topic file. Its
name is in the `oidc_test_tcase` call at the end of that file. For example,
`CK_RUN_CASE=cookie ./test_http` runs the tests of
[test/test_http_cookie.c](test/test_http_cookie.c). The tests that are in
[test/test_http.c](test/test_http.c), [test/test_oauth.c](test/test_oauth.c)
and [test/test_session.c](test/test_session.c) themselves are the cases
`http`, `oauth` and `session`.

Run `make check` before submitting changes. It also checks test registration,
directives, the configuration reference, layering, naming and the variables
of the process, and replays the [test corpora](test/fuzz/README.md).
