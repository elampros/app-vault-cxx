#ifndef VAULT_CLIENT_HPP
#define VAULT_CLIENT_HPP

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "vault/auth.hpp"
#include "vault/compat.hpp"
#include "vault/config.hpp"
#include "vault/error.hpp"
#include "vault/http.hpp"
#include "vault/secret.hpp"

namespace vault {

/// What token/lookup-self reports about the token currently in use.
struct TokenInfo {
    SecureString accessor;
    std::vector<std::string> policies;
    long ttlSec;
    bool renewable;
    bool orphan;
    std::string displayName;
    std::string entityId;

    TokenInfo() : ttlSec(0), renewable(false), orphan(false) {}
};

/// A Vault client: one auth method, one HTTP transport, KV v2 operations on top.
///
/// Not thread-safe. Give each thread its own Client, or guard it yourself --
/// token renewal mutates shared state.
class Client {
  public:
    /// Logs in lazily: the first operation performs the login, so constructing
    /// a Client never blocks on the network.
    Client(const Config& config, std::unique_ptr<AuthMethod> auth);

    /// For tests and for callers who want their own transport.
    Client(const Config& config, std::unique_ptr<AuthMethod> auth,
           std::unique_ptr<HttpClient> http);

    ~Client();

    /// Movable, so a Client can be returned from a factory or kept in a
    /// container. Copying is not: two Clients sharing one token would race on
    /// renewal. A moved-from Client must not be used again.
    Client(Client&& other);
    Client& operator=(Client&& other);

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    // ---- lifecycle -------------------------------------------------------

    /// Forces a login now. Safe to call repeatedly; replaces any current token.
    void authenticate();

    /// Renews the current token if its remaining TTL is below the configured
    /// threshold. Returns true if a renewal call was made.
    bool renewIfNeeded();

    /// Invalidates the current token server-side (auth/token/revoke-self).
    void revokeSelf();

    TokenInfo lookupSelf();

    /// Whether Vault is initialised, sealed, or a standby. Needs no token.
    bool isHealthy();

    // ---- KV v2 -----------------------------------------------------------

    /// Reads the latest version of `path`, relative to the configured mount.
    /// Empty Optional when the path does not exist -- a missing secret is an
    /// expected outcome, not an error.
    Optional<Secret> kvGet(const std::string& path);

    /// Reads a specific version. `version` 0 means latest.
    Optional<Secret> kvGetVersion(const std::string& path, int version);

    /// Writes all of `data`, replacing every field. Returns the new version.
    /// `casVersion` >= 0 enables check-and-set: the write fails with
    /// ErrorKind::BadRequest if the current version differs.
    int kvPut(const std::string& path, const std::map<std::string, std::string>& data,
              int casVersion = -1);

    /// Merges `data` into the existing secret, leaving other fields alone.
    int kvPatch(const std::string& path, const std::map<std::string, std::string>& data);

    /// Child keys of `path`. Directories come back with a trailing slash.
    std::vector<std::string> kvList(const std::string& path);

    /// Soft-deletes the latest version; it can still be undeleted.
    void kvDelete(const std::string& path);

    /// Irreversibly removes the given versions' data.
    void kvDestroy(const std::string& path, const std::vector<int>& versions);

    /// Removes the secret and all of its version history, irreversibly.
    void kvDeleteMetadata(const std::string& path);

    // ---- escape hatch ----------------------------------------------------

    /// Raw call against any Vault endpoint, e.g. "transit/encrypt/my-key".
    /// `path` is relative to /v1/. Authentication, retries, namespace headers
    /// and error mapping all still apply.
    std::string rawRequest(const std::string& method, const std::string& path,
                           const std::string& jsonBody = std::string());

    const Config& config() const;

  private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace vault

#endif  // VAULT_CLIENT_HPP
