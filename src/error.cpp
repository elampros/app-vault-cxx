#include "vault/error.hpp"

#include <sstream>

namespace vault {

const char* toString(ErrorKind kind) {
    switch (kind) {
        case ErrorKind::Transport:        return "transport";
        case ErrorKind::BadRequest:       return "bad_request";
        case ErrorKind::Unauthorized:     return "unauthorized";
        case ErrorKind::PermissionDenied: return "permission_denied";
        case ErrorKind::NotFound:         return "not_found";
        case ErrorKind::Unsupported:      return "unsupported";
        case ErrorKind::RateLimited:      return "rate_limited";
        case ErrorKind::Sealed:           return "sealed";
        case ErrorKind::Server:           return "server";
        case ErrorKind::Json:             return "json";
        case ErrorKind::Config:           return "config";
    }
    return "unknown";
}

namespace {

std::string buildMessage(ErrorKind kind, const std::string& context, int httpStatus,
                         const std::vector<std::string>& vaultErrors) {
    std::ostringstream out;
    out << "vault: " << toString(kind);
    if (httpStatus != 0) out << " (HTTP " << httpStatus << ")";
    if (!context.empty()) out << ": " << context;
    for (std::size_t i = 0; i < vaultErrors.size(); ++i) {
        out << (i == 0 ? " -- " : "; ") << vaultErrors[i];
    }
    return out.str();
}

}  // namespace

Error::Error(ErrorKind kind, const std::string& message, int httpStatus,
             std::vector<std::string> vaultErrors)
    : std::runtime_error(buildMessage(kind, message, httpStatus, vaultErrors)),
      kind_(kind),
      httpStatus_(httpStatus),
      vaultErrors_(vaultErrors) {}

bool Error::isRetryable() const {
    switch (kind_) {
        case ErrorKind::Transport:
        case ErrorKind::RateLimited:
        case ErrorKind::Sealed:
        case ErrorKind::Server:
            return true;
        default:
            return false;
    }
}

Error errorFromStatus(int httpStatus, const std::string& context,
                      std::vector<std::string> vaultErrors) {
    ErrorKind kind;
    if (httpStatus == 400)      kind = ErrorKind::BadRequest;
    else if (httpStatus == 401) kind = ErrorKind::Unauthorized;
    else if (httpStatus == 403) kind = ErrorKind::PermissionDenied;
    else if (httpStatus == 404) kind = ErrorKind::NotFound;
    else if (httpStatus == 405) kind = ErrorKind::Unsupported;
    else if (httpStatus == 429) kind = ErrorKind::RateLimited;
    // 503 is Vault's "sealed or standby"; 501 is "not initialised".
    else if (httpStatus == 503 || httpStatus == 501) kind = ErrorKind::Sealed;
    else if (httpStatus >= 500) kind = ErrorKind::Server;
    // Any other 4xx is something we sent wrong: 415 for a bad Content-Type,
    // 412 for a missing consistency token, and so on.
    else if (httpStatus >= 400) kind = ErrorKind::BadRequest;
    else                        kind = ErrorKind::Server;
    return Error(kind, context, httpStatus, vaultErrors);
}

}  // namespace vault
