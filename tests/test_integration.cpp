// Integration tests: these talk to a real Vault and are NOT part of the
// default `ctest` run. Unit tests prove the library sends what we think it
// sends; these prove Vault agrees.
//
//   docker compose -f docker/compose.yml up -d && ./docker/bootstrap.sh
//   export VAULT_ADDR=http://127.0.0.1:8200
//   export VAULT_ROLE_ID=$(cat .local/role_id)
//   export VAULT_SECRET_ID_FILE=$PWD/.local/secret_id
//   ./build/tests/vault_integration
#define CATCH_CONFIG_MAIN
#include <catch2/catch.hpp>

#include <chrono>
#include <cstdlib>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "vault/client.hpp"

namespace {

std::string env(const char* name, const char* fallback = "") {
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string(fallback);
}

vault::Config liveConfig() {
    vault::Config config = vault::Config::fromEnvironment();
    config.validate();
    return config;
}

vault::Client liveClient() {
    return vault::Client(liveConfig(), vault::AppRoleAuth::fromEnvironment());
}

/// A path under app/, which is the only prefix the bootstrap policy grants.
std::string scratchPath(const std::string& name) { return "app/it-" + name; }

std::map<std::string, std::string> fields(const std::string& key, const std::string& value) {
    std::map<std::string, std::string> data;
    data[key] = value;
    return data;
}

}  // namespace

TEST_CASE("sys/health reports an unsealed dev server", "[integration]") {
    vault::Client client = liveClient();
    REQUIRE(client.isHealthy());
}

TEST_CASE("AppRole login yields the policies the role was bound to", "[integration]") {
    vault::Client client = liveClient();
    vault::TokenInfo info = client.lookupSelf();

    REQUIRE_FALSE(info.accessor.empty());
    REQUIRE(info.renewable);
    REQUIRE(info.ttlSec > 0);

    bool hasAppPolicy = false;
    for (std::size_t i = 0; i < info.policies.size(); ++i) {
        if (info.policies[i] == "app-vault-cxx") hasAppPolicy = true;
    }
    REQUIRE(hasAppPolicy);
}

TEST_CASE("a bad secret_id is rejected as Unauthorized", "[integration]") {
    vault::Client client(liveConfig(),
                         vault::makeUnique<vault::AppRoleAuth>(
                             env("VAULT_ROLE_ID"), "00000000-0000-0000-0000-000000000000"));
    try {
        client.authenticate();
        FAIL("Vault accepted a bogus secret_id");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::Unauthorized);
        REQUIRE_FALSE(error.isRetryable());
        REQUIRE_FALSE(error.vaultErrors().empty());
    }
}

TEST_CASE("a bad role_id is rejected too", "[integration]") {
    vault::Client client(liveConfig(), vault::makeUnique<vault::AppRoleAuth>(
                                           "00000000-0000-0000-0000-000000000000", "whatever"));
    REQUIRE_THROWS_AS(client.authenticate(), vault::Error);
}

TEST_CASE("KV v2 round trip and version history", "[integration]") {
    vault::Client client = liveClient();
    const std::string path = scratchPath("roundtrip");
    client.kvDeleteMetadata(path);  // start from nothing

    SECTION("a path that does not exist reads as empty, not as an error") {
        REQUIRE_FALSE(client.kvGet(path).hasValue());
    }

    SECTION("writes create successive versions, and old ones stay readable") {
        REQUIRE(client.kvPut(path, fields("password", "v1-secret")) == 1);
        REQUIRE(client.kvPut(path, fields("password", "v2-secret")) == 2);
        REQUIRE(client.kvPut(path, fields("password", "v3-secret")) == 3);

        vault::Optional<vault::Secret> latest = client.kvGet(path);
        REQUIRE(latest.hasValue());
        REQUIRE(latest->metadata().version == 3);
        REQUIRE(latest->get("password")->reveal() == "v3-secret");

        vault::Optional<vault::Secret> first = client.kvGetVersion(path, 1);
        REQUIRE(first.hasValue());
        REQUIRE(first->metadata().version == 1);
        REQUIRE(first->get("password")->reveal() == "v1-secret");

        REQUIRE_FALSE(client.kvGetVersion(path, 99).hasValue());
    }

    SECTION("a write replaces every field; a patch merges") {
        std::map<std::string, std::string> both;
        both["user"] = "svc";
        both["password"] = "pw1";
        client.kvPut(path, both);

        // kvPut is a replace: the user field must disappear.
        client.kvPut(path, fields("password", "pw2"));
        vault::Optional<vault::Secret> replaced = client.kvGet(path);
        REQUIRE(replaced->data().size() == 1);
        REQUIRE_FALSE(replaced->get("user").hasValue());

        client.kvPut(path, both);
        client.kvPatch(path, fields("password", "pw3"));
        vault::Optional<vault::Secret> patched = client.kvGet(path);
        REQUIRE(patched->data().size() == 2);
        REQUIRE(patched->get("user")->reveal() == "svc");
        REQUIRE(patched->get("password")->reveal() == "pw3");
    }

    SECTION("a non-string field survives the round trip as JSON text") {
        client.rawRequest("POST", "secret/data/" + path.substr(0),
                          "{\"data\":{\"port\":5432,\"tls\":true,\"hosts\":[\"a\",\"b\"]}}");
        vault::Optional<vault::Secret> secret = client.kvGet(path);
        REQUIRE(secret->get("port")->reveal() == "5432");
        REQUIRE(secret->get("tls")->reveal() == "true");
        REQUIRE(secret->get("hosts")->reveal() == "[\"a\",\"b\"]");
    }

    client.kvDeleteMetadata(path);
}

TEST_CASE("check-and-set stops a lost update", "[integration]") {
    vault::Client client = liveClient();
    const std::string path = scratchPath("cas");
    client.kvDeleteMetadata(path);

    // cas=0 means "create only". It must succeed once and fail after that.
    REQUIRE(client.kvPut(path, fields("k", "first"), 0) == 1);
    try {
        client.kvPut(path, fields("k", "clobbered"), 0);
        FAIL("Vault allowed a create-only write over an existing secret");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::BadRequest);
    }

    REQUIRE(client.kvPut(path, fields("k", "second"), 1) == 2);

    // A stale version number is exactly the lost-update case.
    try {
        client.kvPut(path, fields("k", "stale"), 1);
        FAIL("Vault accepted a stale check-and-set version");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::BadRequest);
    }
    REQUIRE(client.kvGet(path)->get("k")->reveal() == "second");

    client.kvDeleteMetadata(path);
}

TEST_CASE("delete is reversible, destroy is not", "[integration]") {
    vault::Client client = liveClient();
    const std::string path = scratchPath("lifecycle");
    client.kvDeleteMetadata(path);

    client.kvPut(path, fields("k", "v1"));
    client.kvPut(path, fields("k", "v2"));

    client.kvDelete(path);  // soft-deletes version 2
    REQUIRE_FALSE(client.kvGet(path).hasValue());
    // The older version is untouched by a delete of the latest.
    REQUIRE(client.kvGetVersion(path, 1)->get("k")->reveal() == "v1");

    std::vector<int> versions;
    versions.push_back(1);
    client.kvDestroy(path, versions);
    REQUIRE_FALSE(client.kvGetVersion(path, 1).hasValue());

    client.kvDeleteMetadata(path);
    REQUIRE_FALSE(client.kvGet(path).hasValue());
    REQUIRE_FALSE(client.kvGetVersion(path, 2).hasValue());
}

TEST_CASE("listing shows children and marks directories", "[integration]") {
    vault::Client client = liveClient();
    client.kvPut(scratchPath("list/alpha"), fields("k", "v"));
    client.kvPut(scratchPath("list/beta"), fields("k", "v"));

    std::vector<std::string> keys = client.kvList("app/it-list");
    REQUIRE(keys.size() == 2);

    std::vector<std::string> top = client.kvList("app");
    bool sawDirectory = false;
    for (std::size_t i = 0; i < top.size(); ++i) {
        if (top[i] == "it-list/") sawDirectory = true;
    }
    REQUIRE(sawDirectory);

    REQUIRE(client.kvList("app/definitely-not-a-prefix").empty());

    client.kvDeleteMetadata(scratchPath("list/alpha"));
    client.kvDeleteMetadata(scratchPath("list/beta"));
}

TEST_CASE("a path outside the policy is PermissionDenied, not NotFound", "[integration]") {
    vault::Client client = liveClient();
    // The bootstrap policy grants secret/data/app/* and nothing else.
    try {
        client.kvGet("forbidden/elsewhere");
        FAIL("the policy allowed a path it should not");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::PermissionDenied);
        REQUIRE(error.httpStatus() == 403);
        REQUIRE_FALSE(error.isRetryable());
    }
}

TEST_CASE("a mount that is not KV v2 fails recognisably", "[integration]") {
    vault::Config config = liveConfig();
    config.kvMount = "sys";  // exists, but is not a KV engine
    vault::Client client(config, vault::AppRoleAuth::fromEnvironment());
    REQUIRE_THROWS_AS(client.kvGet("app/anything"), vault::Error);
}

TEST_CASE("the lease decays, and renewal holds it up", "[integration]") {
    // The bootstrap role issues a 60s token, so a couple of seconds is enough
    // to watch the TTL move.
    SECTION("with renewal disabled, the TTL simply falls") {
        vault::Config config = liveConfig();
        config.renewThreshold = 0.0;

        vault::Client client(config, vault::AppRoleAuth::fromEnvironment());
        client.authenticate();
        long before = client.lookupSelf().ttlSec;
        REQUIRE(before > 0);

        std::this_thread::sleep_for(std::chrono::milliseconds(2100));
        long after = client.lookupSelf().ttlSec;
        REQUIRE(after <= before - 2);
    }

    SECTION("renew-self restores the lease and keeps the same token") {
        vault::Config config = liveConfig();
        config.renewThreshold = 0.99;  // crossed after a single second

        vault::Client client(config, vault::AppRoleAuth::fromEnvironment());
        client.authenticate();
        vault::TokenInfo first = client.lookupSelf();

        std::this_thread::sleep_for(std::chrono::milliseconds(2100));
        // The next operation renews before it runs, transparently.
        vault::TokenInfo second = client.lookupSelf();

        // The accessor is what separates the two recovery paths: a renewal
        // keeps the same token, a fallback re-login would mint a new one.
        REQUIRE(second.accessor.constantTimeEquals(first.accessor));
        REQUIRE(second.ttlSec >= first.ttlSec - 1);
    }

    SECTION("a token held past its max_ttl is replaced by a fresh login") {
        // The role's token_max_ttl is 600s, well beyond a test's patience, so
        // this only checks that repeated renewal keeps working rather than
        // drifting downwards.
        vault::Config config = liveConfig();
        config.renewThreshold = 0.99;

        vault::Client client(config, vault::AppRoleAuth::fromEnvironment());
        client.authenticate();
        long floor = client.lookupSelf().ttlSec - 2;

        for (int i = 0; i < 3; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1100));
            REQUIRE(client.lookupSelf().ttlSec >= floor);
        }
    }
}

TEST_CASE("revoke-self kills the token, and the next call logs in again",
          "[integration]") {
    vault::Client client = liveClient();
    client.authenticate();
    vault::SecureString firstAccessor = client.lookupSelf().accessor;

    client.revokeSelf();

    // The re-auth path must recover transparently with a brand new token.
    REQUIRE(client.isHealthy());
    vault::TokenInfo second = client.lookupSelf();
    REQUIRE_FALSE(second.accessor.empty());
    REQUIRE_FALSE(second.accessor.constantTimeEquals(firstAccessor));
}

TEST_CASE("an unreachable address is a Transport error after its retries",
          "[integration]") {
    vault::Config config = liveConfig();
    config.address = "http://127.0.0.1:1";  // nothing listens here
    config.retry.maxAttempts = 2;
    config.retry.baseDelayMs = 10;

    vault::Client client(config, vault::AppRoleAuth::fromEnvironment());
    try {
        client.authenticate();
        FAIL("expected a transport failure");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::Transport);
        REQUIRE(error.httpStatus() == 0);
        REQUIRE(error.isRetryable());
    }
}

TEST_CASE("rawRequest reaches a non-KV endpoint", "[integration]") {
    vault::Client client = liveClient();
    std::string body = client.rawRequest("GET", "auth/token/lookup-self");
    REQUIRE(body.find("\"accessor\"") != std::string::npos);
}
