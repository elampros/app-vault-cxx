#ifndef VAULT_CONFIG_HPP
#define VAULT_CONFIG_HPP

#include <string>

#include "vault/http.hpp"

namespace vault {

/// Exponential backoff with full jitter, applied to 429/5xx/503 and to
/// transport failures. Vault returns 503 while sealed or in standby, which is
/// exactly the case worth waiting out.
struct RetryPolicy {
    int maxAttempts;       ///< 1 disables retrying
    long baseDelayMs;
    long maxDelayMs;
    bool retryOnTransportError;

    RetryPolicy()
        : maxAttempts(3), baseDelayMs(200), maxDelayMs(5000), retryOnTransportError(true) {}

    static RetryPolicy none() {
        RetryPolicy p;
        p.maxAttempts = 1;
        return p;
    }
};

struct Config {
    /// e.g. "https://vault.example.com:8200". Trailing slashes are trimmed.
    std::string address;

    /// Vault Enterprise namespace, sent as X-Vault-Namespace. Empty for OSS.
    std::string vaultNamespace;

    /// Mount path of the KV v2 engine, without slashes. Vault's default is "secret".
    std::string kvMount;

    /// Renew the token once its remaining TTL drops below this fraction of the
    /// original lease. 0.0 disables automatic renewal.
    double renewThreshold;

    HttpOptions http;
    RetryPolicy retry;
    HttpBackend backend;

    Config()
        : kvMount("secret"), renewThreshold(0.33), backend(HttpBackend::Default) {}

    /// Reads VAULT_ADDR, VAULT_NAMESPACE, VAULT_CACERT and VAULT_SKIP_VERIFY,
    /// matching the official CLI so a dev shell needs no extra setup.
    /// VAULT_HTTP_BACKEND ("curl" or "httplib") overrides the backend choice.
    /// Note: VAULT_SKIP_VERIFY disables certificate checking -- dev only.
    static Config fromEnvironment();

    /// Throws Error(ErrorKind::Config) if the address is missing or not http(s).
    void validate() const;
};

}  // namespace vault

#endif  // VAULT_CONFIG_HPP
