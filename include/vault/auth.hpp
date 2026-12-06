#ifndef VAULT_AUTH_HPP
#define VAULT_AUTH_HPP

#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include "vault/secret.hpp"

namespace vault {

class Transport;  // internal: a configured, retrying HTTP caller

/// The result of a successful login.
struct AuthToken {
    SecureString clientToken;
    SecureString accessor;       ///< safe to log; identifies without granting
    std::vector<std::string> policies;
    bool renewable;
    long leaseDurationSec;       ///< 0 means a root/never-expiring token
    std::chrono::steady_clock::time_point obtainedAt;

    AuthToken() : renewable(false), leaseDurationSec(0) {}

    bool empty() const { return clientToken.empty(); }

    /// Seconds left before expiry, clamped at 0. Returns -1 when the token
    /// does not expire.
    long remainingTtlSec() const;

    /// True when the remaining TTL has fallen below `threshold` of the lease.
    bool needsRenewal(double threshold) const;
};

/// How to obtain a token. Implementations re-login on demand, so a client can
/// recover from an expired or revoked token without the caller intervening.
class AuthMethod {
  public:
    virtual ~AuthMethod() {}

    /// Performs the login call. Throws Error(ErrorKind::Unauthorized) on bad
    /// credentials.
    virtual AuthToken login(Transport& transport) = 0;

    /// For log lines, e.g. "approle(role_id=... )" -- must not leak secrets.
    virtual std::string describe() const = 0;
};

/// Uses a token you already have (dev root token, VAULT_TOKEN, an agent sink
/// file). Cannot re-login: once the token dies, calls fail.
class TokenAuth : public AuthMethod {
  public:
    explicit TokenAuth(const std::string& token);

    /// Reads VAULT_TOKEN, falling back to ~/.vault-token like the CLI.
    static std::unique_ptr<TokenAuth> fromEnvironment();

    AuthToken login(Transport& transport) override;
    std::string describe() const override;

  private:
    SecureString token_;
};

/// The AppRole method: a static role_id identifies the app, a secret_id proves
/// it. POSTs to auth/<mount>/login and yields a short-lived, renewable token.
class AppRoleAuth : public AuthMethod {
  public:
    AppRoleAuth(const std::string& roleId, const std::string& secretId,
                const std::string& mount = "approle");

    /// Reads VAULT_ROLE_ID and VAULT_SECRET_ID; the secret_id may instead be
    /// given as a file path in VAULT_SECRET_ID_FILE, which is the safer way --
    /// an environment variable is visible to anything that can read /proc.
    static std::unique_ptr<AppRoleAuth> fromEnvironment(const std::string& mount = "approle");

    AuthToken login(Transport& transport) override;
    std::string describe() const override;

  private:
    std::string roleId_;
    SecureString secretId_;
    std::string mount_;
};

}  // namespace vault

#endif  // VAULT_AUTH_HPP
