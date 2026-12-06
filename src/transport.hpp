// Internal header: not installed, not part of the public API.
#ifndef VAULT_SRC_TRANSPORT_HPP
#define VAULT_SRC_TRANSPORT_HPP

#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#include "vault/config.hpp"
#include "vault/http.hpp"
#include "vault/secret.hpp"

namespace vault {

/// Wraps an HttpClient with everything every Vault call needs: URL building,
/// the token and namespace headers, retry/backoff, and HTTP-to-Error mapping.
/// Auth methods receive one of these so that logging in reuses the same
/// retry and TLS behaviour as any other call.
class Transport {
  public:
    Transport(const Config& config, HttpClient* http);

    struct Outcome {
        int status;
        nlohmann::json json;   ///< null when the body was empty
        std::string rawBody;
    };

    /// `path` is relative to /v1/, e.g. "auth/approle/login".
    /// `token` may be null for endpoints that need no authentication.
    /// Throws Error on any non-2xx status, except that 404 returns normally
    /// when `allowNotFound` is set -- callers model a missing secret as empty.
    Outcome call(const std::string& method, const std::string& path, const std::string& body,
                 const SecureString* token, bool allowNotFound = false);

    const Config& config() const { return config_; }
    HttpClient& http() { return *http_; }

  private:
    HttpResponse sendWithRetry(const HttpRequest& request);
    std::string buildUrl(const std::string& path) const;

    const Config& config_;
    HttpClient* http_;
    unsigned int retrySeed_;
};

/// Pulls the strings out of Vault's top-level `errors` array. Returns an empty
/// vector when the body is not JSON, so error reporting never itself throws.
std::vector<std::string> extractVaultErrors(const std::string& body);

/// Reads a JSON string field, tolerating null and absence.
std::string jsonString(const nlohmann::json& object, const char* key,
                       const std::string& fallback = std::string());
long jsonLong(const nlohmann::json& object, const char* key, long fallback = 0);
bool jsonBool(const nlohmann::json& object, const char* key, bool fallback = false);
std::vector<std::string> jsonStringArray(const nlohmann::json& object, const char* key);

}  // namespace vault

#endif  // VAULT_SRC_TRANSPORT_HPP
