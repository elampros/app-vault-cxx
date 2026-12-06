#ifndef VAULT_ERROR_HPP
#define VAULT_ERROR_HPP

#include <stdexcept>
#include <string>
#include <vector>

namespace vault {

/// Why a Vault call failed. Mapped from HTTP status plus transport state.
enum class ErrorKind {
    Transport,         ///< never reached Vault (DNS, TCP, TLS, timeout)
    BadRequest,        ///< 400
    Unauthorized,      ///< 401 -- token missing, invalid or expired
    PermissionDenied,  ///< 403 -- token lacks the policy for this path
    NotFound,          ///< 404 -- path absent, or secret engine not mounted
    Unsupported,       ///< 405
    RateLimited,       ///< 429
    Sealed,            ///< 503 -- sealed or in standby
    Server,            ///< 500 and other 5xx
    Json,              ///< response body was not the JSON we expected
    Config             ///< caller gave us something unusable
};

const char* toString(ErrorKind kind);

/// Thrown by every operation in this library. Never contains secret material:
/// bodies are not copied into the message, only Vault's own `errors` array.
class Error : public std::runtime_error {
  public:
    Error(ErrorKind kind, const std::string& message, int httpStatus = 0,
          std::vector<std::string> vaultErrors = std::vector<std::string>());

    ErrorKind kind() const { return kind_; }

    /// 0 when the request never produced a response.
    int httpStatus() const { return httpStatus_; }

    /// Contents of Vault's top-level `errors` / `warnings` JSON array.
    const std::vector<std::string>& vaultErrors() const { return vaultErrors_; }

    /// True when retrying the same request could plausibly succeed.
    bool isRetryable() const;

  private:
    ErrorKind kind_;
    int httpStatus_;
    std::vector<std::string> vaultErrors_;
};

/// Build an Error from an HTTP status and Vault's parsed `errors` array.
Error errorFromStatus(int httpStatus, const std::string& context,
                      std::vector<std::string> vaultErrors = std::vector<std::string>());

}  // namespace vault

#endif  // VAULT_ERROR_HPP
