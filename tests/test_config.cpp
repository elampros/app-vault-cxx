#include <catch2/catch.hpp>
#include <cstdlib>
#include <string>

#include "vault/config.hpp"
#include "vault/error.hpp"

namespace {

/// Sets an environment variable for the duration of a scope and restores the
/// previous value, so test order cannot matter.
class ScopedEnv {
  public:
    ScopedEnv(const char* name, const char* value) : name_(name), had_(false) {
        const char* existing = std::getenv(name);
        if (existing != nullptr) {
            had_ = true;
            previous_ = existing;
        }
        if (value == nullptr) {
            unsetenv(name);
        } else {
            setenv(name, value, 1);
        }
    }
    ~ScopedEnv() {
        if (had_) {
            setenv(name_, previous_.c_str(), 1);
        } else {
            unsetenv(name_);
        }
    }

  private:
    const char* name_;
    bool had_;
    std::string previous_;
};

}  // namespace

TEST_CASE("a default Config mirrors Vault's own defaults") {
    vault::Config config;
    REQUIRE(config.kvMount == "secret");
    REQUIRE(config.http.tls.verifyPeer);
    REQUIRE(config.retry.maxAttempts == 3);
    REQUIRE(config.backend == vault::HttpBackend::Default);
}

TEST_CASE("validate rejects unusable addresses") {
    vault::Config config;

    config.address = "";
    REQUIRE_THROWS_AS(config.validate(), vault::Error);

    config.address = "vault.example.com:8200";  // no scheme
    REQUIRE_THROWS_AS(config.validate(), vault::Error);

    config.address = "ftp://vault.example.com";
    REQUIRE_THROWS_AS(config.validate(), vault::Error);

    // A trailing slash would produce //v1/... which some proxies mangle.
    config.address = "https://vault.example.com:8200/";
    REQUIRE_THROWS_AS(config.validate(), vault::Error);

    config.address = "https://vault.example.com:8200";
    REQUIRE_NOTHROW(config.validate());
}

TEST_CASE("validate rejects a nonsensical renew threshold or retry count") {
    vault::Config config;
    config.address = "http://127.0.0.1:8200";

    config.renewThreshold = 1.0;  // would renew on every single call
    REQUIRE_THROWS_AS(config.validate(), vault::Error);

    config.renewThreshold = -0.1;
    REQUIRE_THROWS_AS(config.validate(), vault::Error);

    config.renewThreshold = 0.0;  // valid: disables renewal
    REQUIRE_NOTHROW(config.validate());

    config.retry.maxAttempts = 0;
    REQUIRE_THROWS_AS(config.validate(), vault::Error);
}

TEST_CASE("fromEnvironment reads the CLI's variables") {
    ScopedEnv addr("VAULT_ADDR", "https://vault.internal:8200/");
    ScopedEnv ns("VAULT_NAMESPACE", "team-a/");
    ScopedEnv mount("VAULT_KV_MOUNT", "kv");
    ScopedEnv cacert("VAULT_CACERT", "/etc/ssl/vault-ca.pem");

    vault::Config config = vault::Config::fromEnvironment();
    REQUIRE(config.address == "https://vault.internal:8200");  // slash trimmed
    REQUIRE(config.vaultNamespace == "team-a/");
    REQUIRE(config.kvMount == "kv");
    REQUIRE(config.http.tls.caBundlePath == "/etc/ssl/vault-ca.pem");
    REQUIRE_NOTHROW(config.validate());
}

TEST_CASE("fromEnvironment falls back to the local dev address") {
    ScopedEnv addr("VAULT_ADDR", nullptr);
    vault::Config config = vault::Config::fromEnvironment();
    REQUIRE(config.address == "http://127.0.0.1:8200");
}

TEST_CASE("VAULT_SKIP_VERIFY disables certificate checking") {
    ScopedEnv addr("VAULT_ADDR", "https://vault.internal:8200");
    {
        ScopedEnv skip("VAULT_SKIP_VERIFY", "true");
        vault::Config config = vault::Config::fromEnvironment();
        REQUIRE_FALSE(config.http.tls.verifyPeer);
        REQUIRE_FALSE(config.http.tls.verifyHostname);
    }
    {
        // Anything that is not an explicit yes must leave verification on.
        ScopedEnv skip("VAULT_SKIP_VERIFY", "maybe");
        vault::Config config = vault::Config::fromEnvironment();
        REQUIRE(config.http.tls.verifyPeer);
    }
}

TEST_CASE("VAULT_HTTP_BACKEND selects a backend, and rejects nonsense") {
    ScopedEnv addr("VAULT_ADDR", "http://127.0.0.1:8200");
    {
        ScopedEnv backend("VAULT_HTTP_BACKEND", "curl");
        REQUIRE(vault::Config::fromEnvironment().backend == vault::HttpBackend::Curl);
    }
    {
        ScopedEnv backend("VAULT_HTTP_BACKEND", "httplib");
        REQUIRE(vault::Config::fromEnvironment().backend == vault::HttpBackend::Httplib);
    }
    {
        ScopedEnv backend("VAULT_HTTP_BACKEND", nullptr);
        REQUIRE(vault::Config::fromEnvironment().backend == vault::HttpBackend::Default);
    }
    {
        // Silently falling back would hide a typo in a deployment's env.
        ScopedEnv backend("VAULT_HTTP_BACKEND", "libcurl");
        REQUIRE_THROWS_AS(vault::Config::fromEnvironment(), vault::Error);
    }
}

TEST_CASE("RetryPolicy::none disables retrying") {
    REQUIRE(vault::RetryPolicy::none().maxAttempts == 1);
}
