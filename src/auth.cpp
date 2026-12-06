#include "vault/auth.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>

#include "transport.hpp"
#include "vault/error.hpp"

namespace vault {
namespace {

std::string envOrEmpty(const char* name) {
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string();
}

/// Reads a credential from a file and trims trailing whitespace -- `echo` and
/// most templating tools append a newline that Vault would reject.
std::string readCredentialFile(const std::string& path) {
    std::ifstream file(path.c_str(), std::ios::binary);
    if (!file) {
        throw Error(ErrorKind::Config, "cannot read credential file: " + path);
    }
    std::ostringstream buffer;
    buffer << file.rdbuf();
    std::string value = buffer.str();
    while (!value.empty() && (value[value.size() - 1] == '\n' || value[value.size() - 1] == '\r' ||
                              value[value.size() - 1] == ' ' || value[value.size() - 1] == '\t')) {
        value.erase(value.size() - 1);
    }
    return value;
}

/// Turns the `auth` block of a login response into an AuthToken.
AuthToken parseAuthBlock(const nlohmann::json& response, const std::string& context) {
    nlohmann::json::const_iterator auth = response.find("auth");
    if (auth == response.end() || !auth->is_object()) {
        throw Error(ErrorKind::Json, context + ": response had no 'auth' block");
    }

    AuthToken token;
    std::string clientToken = jsonString(*auth, "client_token");
    if (clientToken.empty()) {
        throw Error(ErrorKind::Json, context + ": 'auth' block had no client_token");
    }
    token.clientToken = SecureString(clientToken);
    secureZero(&clientToken[0], clientToken.size());

    token.accessor = SecureString(jsonString(*auth, "accessor"));
    token.policies = jsonStringArray(*auth, "token_policies");
    if (token.policies.empty()) token.policies = jsonStringArray(*auth, "policies");
    token.renewable = jsonBool(*auth, "renewable");
    token.leaseDurationSec = jsonLong(*auth, "lease_duration");
    token.obtainedAt = std::chrono::steady_clock::now();
    return token;
}

}  // namespace

long AuthToken::remainingTtlSec() const {
    if (leaseDurationSec <= 0) return -1;  // root or non-expiring
    std::chrono::seconds elapsed = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now() - obtainedAt);
    long remaining = leaseDurationSec - static_cast<long>(elapsed.count());
    return remaining > 0 ? remaining : 0;
}

bool AuthToken::needsRenewal(double threshold) const {
    if (threshold <= 0.0 || !renewable) return false;
    long remaining = remainingTtlSec();
    if (remaining < 0) return false;  // never expires
    return static_cast<double>(remaining) < static_cast<double>(leaseDurationSec) * threshold;
}

// ---- TokenAuth -----------------------------------------------------------

TokenAuth::TokenAuth(const std::string& token) : token_(token) {
    if (token_.empty()) {
        throw Error(ErrorKind::Config, "TokenAuth was given an empty token");
    }
}

std::unique_ptr<TokenAuth> TokenAuth::fromEnvironment() {
    std::string token = envOrEmpty("VAULT_TOKEN");
    if (token.empty()) {
        const char* home = std::getenv("HOME");
        if (home != nullptr) {
            std::string path = std::string(home) + "/.vault-token";
            std::ifstream probe(path.c_str());
            if (probe) token = readCredentialFile(path);
        }
    }
    if (token.empty()) {
        throw Error(ErrorKind::Config,
                    "no token found: set VAULT_TOKEN or run `vault login` to write ~/.vault-token");
    }
    std::unique_ptr<TokenAuth> auth(new TokenAuth(token));
    secureZero(&token[0], token.size());
    return auth;
}

AuthToken TokenAuth::login(Transport& transport) {
    // A token we were handed needs no login call, but we do confirm it works
    // and learn its TTL, so renewIfNeeded() has something to go on.
    Transport::Outcome outcome = transport.call("GET", "auth/token/lookup-self", "", &token_);

    AuthToken token;
    token.clientToken = token_;
    token.obtainedAt = std::chrono::steady_clock::now();

    nlohmann::json::const_iterator data = outcome.json.find("data");
    if (data != outcome.json.end() && data->is_object()) {
        token.accessor = SecureString(jsonString(*data, "accessor"));
        token.policies = jsonStringArray(*data, "policies");
        token.renewable = jsonBool(*data, "renewable");
        token.leaseDurationSec = jsonLong(*data, "ttl");
    }
    return token;
}

std::string TokenAuth::describe() const { return "token(static)"; }

// ---- AppRoleAuth ---------------------------------------------------------

AppRoleAuth::AppRoleAuth(const std::string& roleId, const std::string& secretId,
                         const std::string& mount)
    : roleId_(roleId), secretId_(secretId), mount_(mount) {
    if (roleId_.empty()) {
        throw Error(ErrorKind::Config, "AppRoleAuth: role_id is empty");
    }
    if (secretId_.empty()) {
        throw Error(ErrorKind::Config, "AppRoleAuth: secret_id is empty");
    }
    if (mount_.empty()) {
        throw Error(ErrorKind::Config, "AppRoleAuth: mount is empty (Vault's default is 'approle')");
    }
    while (!mount_.empty() && mount_[mount_.size() - 1] == '/') mount_.erase(mount_.size() - 1);
}

std::unique_ptr<AppRoleAuth> AppRoleAuth::fromEnvironment(const std::string& mount) {
    std::string roleId = envOrEmpty("VAULT_ROLE_ID");
    if (roleId.empty()) {
        std::string roleIdFile = envOrEmpty("VAULT_ROLE_ID_FILE");
        if (!roleIdFile.empty()) roleId = readCredentialFile(roleIdFile);
    }

    // Prefer the file: an environment variable is readable through /proc by
    // anything running as the same user, and is inherited by child processes.
    std::string secretId;
    std::string secretIdFile = envOrEmpty("VAULT_SECRET_ID_FILE");
    if (!secretIdFile.empty()) {
        secretId = readCredentialFile(secretIdFile);
    } else {
        secretId = envOrEmpty("VAULT_SECRET_ID");
    }

    if (roleId.empty() || secretId.empty()) {
        throw Error(ErrorKind::Config,
                    "AppRole credentials missing: set VAULT_ROLE_ID and "
                    "VAULT_SECRET_ID_FILE (preferred) or VAULT_SECRET_ID");
    }

    std::unique_ptr<AppRoleAuth> auth(new AppRoleAuth(roleId, secretId, mount));
    secureZero(&secretId[0], secretId.size());
    return auth;
}

AuthToken AppRoleAuth::login(Transport& transport) {
    nlohmann::json body;
    body["role_id"] = roleId_;
    body["secret_id"] = secretId_.reveal();
    std::string serialised = body.dump();

    std::string path = "auth/" + mount_ + "/login";
    try {
        Transport::Outcome outcome = transport.call("POST", path, serialised, nullptr);
        secureZero(&serialised[0], serialised.size());
        return parseAuthBlock(outcome.json, "approle login");
    } catch (const Error& error) {
        secureZero(&serialised[0], serialised.size());
        // Vault answers 400 for a wrong or expired secret_id. Surface that as
        // an auth failure rather than a malformed request.
        if (error.kind() == ErrorKind::BadRequest) {
            throw Error(ErrorKind::Unauthorized,
                        "approle login rejected (check role_id, secret_id and its TTL/use count)",
                        error.httpStatus(), error.vaultErrors());
        }
        throw;
    }
}

std::string AppRoleAuth::describe() const {
    // role_id identifies but does not authenticate, so it is safe in a log.
    return "approle(mount=" + mount_ + ", role_id=" + roleId_ + ")";
}

}  // namespace vault
