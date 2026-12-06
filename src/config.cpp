#include "vault/config.hpp"

#include <cstdlib>
#include <cstring>
#include <string>

#include "vault/error.hpp"

namespace vault {
namespace {

std::string envOrEmpty(const char* name) {
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string();
}

bool envIsTruthy(const char* name) {
    std::string value = envOrEmpty(name);
    return value == "1" || value == "true" || value == "TRUE" || value == "yes";
}

void trimTrailingSlashes(std::string& value) {
    while (!value.empty() && value[value.size() - 1] == '/') value.erase(value.size() - 1);
}

bool startsWith(const std::string& value, const char* prefix) {
    return value.compare(0, std::strlen(prefix), prefix) == 0;
}

}  // namespace

Config Config::fromEnvironment() {
    Config config;
    config.address = envOrEmpty("VAULT_ADDR");
    if (config.address.empty()) config.address = "http://127.0.0.1:8200";
    trimTrailingSlashes(config.address);

    config.vaultNamespace = envOrEmpty("VAULT_NAMESPACE");

    std::string mount = envOrEmpty("VAULT_KV_MOUNT");
    if (!mount.empty()) config.kvMount = mount;

    std::string backend = envOrEmpty("VAULT_HTTP_BACKEND");
    if (backend == "curl") {
        config.backend = HttpBackend::Curl;
    } else if (backend == "httplib") {
        config.backend = HttpBackend::Httplib;
    } else if (!backend.empty()) {
        throw Error(ErrorKind::Config,
                    "VAULT_HTTP_BACKEND must be 'curl' or 'httplib' (got '" + backend + "')");
    }

    config.http.tls.caBundlePath = envOrEmpty("VAULT_CACERT");
    config.http.tls.caDirPath = envOrEmpty("VAULT_CAPATH");
    config.http.tls.clientCertPath = envOrEmpty("VAULT_CLIENT_CERT");
    config.http.tls.clientKeyPath = envOrEmpty("VAULT_CLIENT_KEY");

    if (envIsTruthy("VAULT_SKIP_VERIFY")) {
        // Deliberately honoured for parity with the CLI, but it turns TLS into
        // obfuscation. Only ever acceptable against a local dev server.
        config.http.tls.verifyPeer = false;
        config.http.tls.verifyHostname = false;
    }
    return config;
}

void Config::validate() const {
    if (address.empty()) {
        throw Error(ErrorKind::Config, "address is empty; set VAULT_ADDR or Config::address");
    }
    if (!startsWith(address, "http://") && !startsWith(address, "https://")) {
        throw Error(ErrorKind::Config, "address must start with http:// or https:// (got '" + address + "')");
    }
    if (address[address.size() - 1] == '/') {
        throw Error(ErrorKind::Config, "address must not end with a slash (got '" + address + "')");
    }
    if (kvMount.empty()) {
        throw Error(ErrorKind::Config, "kvMount is empty; Vault's default KV v2 mount is 'secret'");
    }
    if (renewThreshold < 0.0 || renewThreshold >= 1.0) {
        throw Error(ErrorKind::Config, "renewThreshold must be in [0.0, 1.0)");
    }
    if (retry.maxAttempts < 1) {
        throw Error(ErrorKind::Config, "retry.maxAttempts must be at least 1");
    }
}

}  // namespace vault
