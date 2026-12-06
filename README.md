# app-vault-cxx

[![ci](https://github.com/elampros/app-vault-cxx/actions/workflows/ci.yml/badge.svg)](https://github.com/elampros/app-vault-cxx/actions/workflows/ci.yml)
[![version](https://img.shields.io/github/v/tag/elampros/app-vault-cxx?label=version&sort=semver)](https://github.com/elampros/app-vault-cxx/tags)
[![C++11](https://img.shields.io/badge/C%2B%2B-11-blue)](include/vault/compat.hpp)
[![Vault](https://img.shields.io/badge/Vault-1.18-black?logo=vault)](docker/compose.yml)

A HashiCorp Vault client for **C++11**. AppRole authentication, KV v2 secrets,
and an HTTP layer behind an interface so the logic is testable without a socket.

Written against C++11 on purpose: it has to drop into toolchains that never got
`std::optional`, `std::string_view` or `std::make_unique`. The substitutes live
in [`include/vault/compat.hpp`](include/vault/compat.hpp).

## Quick start

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Then against a throwaway Vault:

```bash
docker compose -f docker/compose.yml up -d
./docker/bootstrap.sh                      # KV v2 mount + policy + AppRole

export VAULT_ADDR=http://127.0.0.1:8200
export VAULT_ROLE_ID=$(cat .local/role_id)
export VAULT_SECRET_ID_FILE=$PWD/.local/secret_id

./build/examples/vault_probe               # what this build can do
./build/examples/kv_demo app/payments      # full KV v2 round trip
```

### Integration tests

The unit suite proves the library sends what we think it sends. The integration
suite proves Vault agrees — error mapping especially, which is guesswork until a
real server answers. It needs the dev Vault above:

```bash
cmake -S . -B build -DVAULT_INTEGRATION_TESTS=ON && cmake --build build -j
ctest --test-dir build -L integration --output-on-failure

VAULT_HTTP_BACKEND=curl    ctest --test-dir build -L integration
VAULT_HTTP_BACKEND=httplib ctest --test-dir build -L integration
```

A plain `ctest` never runs them, so it passes on a machine with no Vault.

Every `ctest` call in CI passes `--no-tests=error`. Without it `ctest` exits 0
when no test matches, so a job that built nothing testable would pass silently.

## Using it

```cpp
#include "vault/client.hpp"

vault::Config config = vault::Config::fromEnvironment();   // VAULT_ADDR etc.
vault::Client client(config, vault::AppRoleAuth::fromEnvironment());

// A missing secret is an empty Optional, not an exception.
vault::Optional<vault::Secret> secret = client.kvGet("app/db");
if (secret) {
    std::string password = secret->get("password")->reveal();
}

std::map<std::string, std::string> fields;
fields["password"] = rotated;
client.kvPut("app/db", fields);
```

Everything else throws `vault::Error`, which carries an `ErrorKind`, the HTTP
status, and Vault's own `errors` array:

```cpp
try {
    client.kvGet("app/forbidden");
} catch (const vault::Error& error) {
    if (error.kind() == vault::ErrorKind::PermissionDenied) { /* fix the policy */ }
    if (error.isRetryable())                                { /* sealed, 429, 5xx */ }
}
```

## Design

| Layer | Header | Does |
|---|---|---|
| `Client` | `vault/client.hpp` | KV v2 operations, token lifecycle, re-auth on 401/403 |
| `AuthMethod` | `vault/auth.hpp` | `AppRoleAuth`, `TokenAuth` |
| `Transport` | *internal* | URL building, headers, retry with jitter, HTTP→`Error` |
| `HttpClient` | `vault/http.hpp` | the seam: libcurl, cpp-httplib, or a test fake |
| `SecureString` | `vault/secret.hpp` | secret bytes that get wiped, not just freed |

The HTTP seam is the point of the whole shape. `tests/fake_http.hpp` scripts
responses and records every request, so the tests assert on the exact method,
URL, headers and body the library produces — which is where Vault bugs actually
live. 71 unit test cases, no network — plus 14 integration cases that run the
same operations against a real Vault, verified on both backends.

### Token lifecycle

A `Client` logs in lazily, on the first operation. Thereafter:

- `renewIfNeeded()` calls `auth/token/renew-self` once the remaining TTL falls
  below `Config::renewThreshold` (default 1/3 of the lease).
- A failed renewal — a token past its `max_ttl`, or revoked — falls back to a
  fresh login rather than surfacing an error.
- A 401 or 403 on any operation triggers one re-login and one retry, which is
  the common case of a token that died between two calls.

### Backends

Both are built by default; `Config::backend` picks one, and libcurl wins when
compiled in. Build with just one if you prefer:

```bash
cmake -S . -B build -DVAULT_WITH_CURL=ON -DVAULT_WITH_HTTPLIB=OFF
```

With both compiled in, `VAULT_HTTP_BACKEND=curl|httplib` switches between them
at run time, which is how the integration suite checks the two behave alike.

libcurl needs its development headers (`libcurl4-openssl-dev` on Debian and
Ubuntu, `libcurl-devel` on RHEL). Without them CMake warns and drops the
backend rather than failing. cpp-httplib is fetched and pinned to v0.14.3,
the last release this project has verified at C++11.

## Security notes

- **Secrets are wiped, not just freed.** `SecureString` overwrites its buffer on
  destruction and on every reallocation, via `OPENSSL_cleanse` when OpenSSL is
  available. Best-effort: it cannot stop the OS paging the process to swap, and
  `reveal()` hands you an ordinary `std::string` that is *not* wiped.
- **No secret reaches a log.** `AuthMethod::describe()` prints the `role_id`,
  which identifies without authenticating, and never the `secret_id`. `Error`
  messages carry Vault's `errors` array, never a response body.
- **Prefer `VAULT_SECRET_ID_FILE` to `VAULT_SECRET_ID`.** An environment
  variable is readable through `/proc` by anything running as the same user and
  is inherited by every child process.
- **`VAULT_SKIP_VERIFY` is honoured, for parity with the CLI, and turns TLS into
  obfuscation.** Dev servers only.
- The bootstrap policy in `docker/bootstrap.sh` is least-privilege on purpose,
  and shows the trap in KV v2 policies: the path you write in a policy
  (`secret/data/app/*`) is not the path you pass to the client (`app/...`).

## Environment variables

| Variable | Meaning |
|---|---|
| `VAULT_ADDR` | Vault's address. Defaults to `http://127.0.0.1:8200` |
| `VAULT_NAMESPACE` | Enterprise namespace, sent as `X-Vault-Namespace` |
| `VAULT_KV_MOUNT` | KV v2 mount path. Defaults to `secret` |
| `VAULT_ROLE_ID` / `VAULT_ROLE_ID_FILE` | AppRole role_id |
| `VAULT_SECRET_ID_FILE` / `VAULT_SECRET_ID` | AppRole secret_id; the file is safer |
| `VAULT_TOKEN` | For `TokenAuth`; falls back to `~/.vault-token` |
| `VAULT_CACERT` / `VAULT_CAPATH` | CA that signed Vault's certificate |
| `VAULT_CLIENT_CERT` / `VAULT_CLIENT_KEY` | mTLS client certificate |
| `VAULT_SKIP_VERIFY` | Disables certificate verification. Dev only |
| `VAULT_HTTP_BACKEND` | `curl` or `httplib`; overrides the compiled-in default |

## Versioning

The version is declared in [`include/vault/version.hpp`](include/vault/version.hpp)
rather than generated, so the header still works when the project is vendored in
without CMake. CMake reads it back and **fails configuration** if it disagrees
with `project(VERSION ...)`, so a mislabelled tag cannot be built.

```cpp
#include "vault/version.hpp"

vault::version();        // "0.1.0" -- the headers you compiled against
vault::linkedVersion();  // what the linked library was built from
vault::versionMatches(); // false means a stale header or a swapped .so

#if VAULT_VERSION >= VAULT_VERSION_CHECK(0, 2, 0)
    // conditional compilation against a newer release
#endif
```

While the major version is 0 the API may change between minor releases.

## Not done yet

- Thread safety. A `Client` is movable but not thread-safe; token renewal
  mutates shared state. Give each thread its own, or guard it.
- Other auth methods: Kubernetes, JWT/OIDC, cert, userpass.
- Dynamic secrets and lease renewal for database/AWS credentials.
- Response wrapping, `transit`, and the `sys/*` endpoints beyond `sys/health`.
- `install(TARGETS)` and a `find_package(vault)` config, for consumption as an
  installed library rather than a subdirectory.
- A `LICENSE` file. There is none yet, which means the default applies: nobody
  else may legally reuse this. Pick one before sharing it.
