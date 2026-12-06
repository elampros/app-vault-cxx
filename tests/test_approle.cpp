#include <catch2/catch.hpp>
#include <chrono>
#include <string>
#include <thread>

#include "fake_http.hpp"
#include "vault/client.hpp"

namespace {

vault::Config testConfig() {
    vault::Config config;
    config.address = "https://vault.test:8200";
    config.retry = vault::RetryPolicy::none();  // keep tests instant
    return config;
}

}  // namespace

TEST_CASE("AppRoleAuth refuses incomplete credentials at construction") {
    REQUIRE_THROWS_AS(vault::AppRoleAuth("", "secret"), vault::Error);
    REQUIRE_THROWS_AS(vault::AppRoleAuth("role", ""), vault::Error);
    REQUIRE_THROWS_AS(vault::AppRoleAuth("role", "secret", ""), vault::Error);
    REQUIRE_NOTHROW(vault::AppRoleAuth("role", "secret"));
}

TEST_CASE("describe() names the role but never the secret_id") {
    vault::AppRoleAuth auth("role-abc", "super-secret-id", "approle");
    std::string description = auth.describe();
    REQUIRE(description.find("role-abc") != std::string::npos);
    REQUIRE(description.find("super-secret-id") == std::string::npos);
}

TEST_CASE("login POSTs role_id and secret_id to the mount's login path") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson());

    vault::Client client(testConfig(),
                         vault::makeUnique<vault::AppRoleAuth>("role-abc", "sid-xyz", "approle"),
                         std::unique_ptr<vault::HttpClient>(http));
    client.authenticate();

    REQUIRE(http->callCount() == 1);
    const vault::HttpRequest& request = http->request(0);
    REQUIRE(request.method == "POST");
    REQUIRE(request.url == "https://vault.test:8200/v1/auth/approle/login");
    REQUIRE(request.body.find("\"role_id\":\"role-abc\"") != std::string::npos);
    REQUIRE(request.body.find("\"secret_id\":\"sid-xyz\"") != std::string::npos);

    // The login call itself must not carry a token -- there isn't one yet.
    REQUIRE(FakeHttpClient::header(request, "X-Vault-Token").empty());
    REQUIRE(FakeHttpClient::header(request, "Content-Type") == "application/json");
}

TEST_CASE("a non-default mount changes the login path") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson());

    vault::Client client(
        testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s", "approle-ci"),
        std::unique_ptr<vault::HttpClient>(http));
    client.authenticate();

    REQUIRE(http->request(0).url == "https://vault.test:8200/v1/auth/approle-ci/login");
}

TEST_CASE("the token from a login is sent on the next call") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson("hvs.TOKEN123"));
    http->reply(200, "{\"data\":{\"data\":{\"k\":\"v\"},\"metadata\":{\"version\":1}}}");

    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    client.kvGet("app/config");

    REQUIRE(http->callCount() == 2);
    REQUIRE(FakeHttpClient::header(http->request(1), "X-Vault-Token") == "hvs.TOKEN123");
}

TEST_CASE("login is lazy: constructing a Client makes no request") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    REQUIRE(http->callCount() == 0);
}

TEST_CASE("a rejected secret_id surfaces as Unauthorized, not BadRequest") {
    FakeHttpClient* http = new FakeHttpClient();
    // Vault answers 400 for an invalid or exhausted secret_id.
    http->reply(400, "{\"errors\":[\"invalid secret id\"]}");

    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));

    try {
        client.authenticate();
        FAIL("expected a vault::Error");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::Unauthorized);
        REQUIRE(error.httpStatus() == 400);
        REQUIRE(error.vaultErrors().size() == 1);
        REQUIRE(error.vaultErrors()[0] == "invalid secret id");
    }
}

TEST_CASE("a login response without an auth block is a JSON error") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, "{\"data\":{}}");

    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    try {
        client.authenticate();
        FAIL("expected a vault::Error");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::Json);
    }
}

TEST_CASE("login parses policies, renewability and lease duration") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson("hvs.X", 1800, true));
    http->reply(200,
                "{\"data\":{\"accessor\":\"acc-1234\",\"policies\":[\"default\",\"app-read\"],"
                "\"ttl\":1750,\"renewable\":true,\"orphan\":true,\"display_name\":\"approle\"}}");

    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    vault::TokenInfo info = client.lookupSelf();

    REQUIRE(info.accessor.reveal() == "acc-1234");
    REQUIRE(info.policies.size() == 2);
    REQUIRE(info.ttlSec == 1750);
    REQUIRE(info.renewable);
    REQUIRE(info.orphan);
    REQUIRE(http->request(1).url == "https://vault.test:8200/v1/auth/token/lookup-self");
}

TEST_CASE("an expired token triggers one re-login and a retry") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson("hvs.OLD"));
    http->reply(403, "{\"errors\":[\"permission denied\"]}");   // token died
    http->reply(200, approleLoginJson("hvs.NEW"));              // re-login
    http->reply(200, "{\"data\":{\"data\":{\"k\":\"v\"},\"metadata\":{\"version\":2}}}");

    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    vault::Optional<vault::Secret> secret = client.kvGet("app/config");

    REQUIRE(secret.hasValue());
    REQUIRE(secret->metadata().version == 2);
    REQUIRE(http->callCount() == 4);
    REQUIRE(FakeHttpClient::header(http->request(1), "X-Vault-Token") == "hvs.OLD");
    REQUIRE(FakeHttpClient::header(http->request(3), "X-Vault-Token") == "hvs.NEW");
}

TEST_CASE("a second 403 after re-login is reported, not retried forever") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson("hvs.OLD"));
    http->reply(403, "{\"errors\":[\"permission denied\"]}");
    http->reply(200, approleLoginJson("hvs.NEW"));
    http->reply(403, "{\"errors\":[\"permission denied\"]}");  // policy, not expiry

    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));

    REQUIRE_THROWS_AS(client.kvGet("app/forbidden"), vault::Error);
    REQUIRE(http->callCount() == 4);
}

TEST_CASE("a transport failure becomes ErrorKind::Transport") {
    FakeHttpClient* http = new FakeHttpClient();
    http->replyTransportError("Could not resolve host: vault.test");

    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    try {
        client.authenticate();
        FAIL("expected a vault::Error");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::Transport);
        REQUIRE(error.httpStatus() == 0);
        REQUIRE(error.isRetryable());
        REQUIRE(std::string(error.what()).find("Could not resolve host") != std::string::npos);
    }
}

TEST_CASE("retries back off and then give up") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(503, "{\"errors\":[\"Vault is sealed\"]}");
    http->reply(503, "{\"errors\":[\"Vault is sealed\"]}");
    http->reply(200, approleLoginJson());

    vault::Config config = testConfig();
    config.retry.maxAttempts = 3;
    config.retry.baseDelayMs = 1;  // do not actually sleep in a unit test
    config.retry.maxDelayMs = 2;

    vault::Client client(config, vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    REQUIRE_NOTHROW(client.authenticate());
    REQUIRE(http->callCount() == 3);
}

TEST_CASE("the namespace header is sent when configured, and omitted when not") {
    {
        FakeHttpClient* http = new FakeHttpClient();
        http->reply(200, approleLoginJson());
        vault::Config config = testConfig();
        config.vaultNamespace = "team-a/";
        vault::Client client(config, vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                             std::unique_ptr<vault::HttpClient>(http));
        client.authenticate();
        REQUIRE(FakeHttpClient::header(http->request(0), "X-Vault-Namespace") == "team-a/");
    }
    {
        FakeHttpClient* http = new FakeHttpClient();
        http->reply(200, approleLoginJson());
        vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                             std::unique_ptr<vault::HttpClient>(http));
        client.authenticate();
        REQUIRE(FakeHttpClient::header(http->request(0), "X-Vault-Namespace").empty());
    }
}

TEST_CASE("renewIfNeeded leaves a fresh token alone") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson("hvs.X", 3600, true));

    vault::Config config = testConfig();
    config.renewThreshold = 0.33;

    vault::Client client(config, vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    client.authenticate();
    REQUIRE_FALSE(client.renewIfNeeded());  // 3600s left, nowhere near 33%
    REQUIRE(http->callCount() == 1);
}

TEST_CASE("AuthToken TTL arithmetic") {
    // Testing the pure arithmetic directly beats driving a Client and waiting
    // on a wall clock: obtainedAt is a public field, so a test can backdate it.
    vault::AuthToken token;
    token.clientToken = vault::SecureString("hvs.X");
    token.renewable = true;
    token.leaseDurationSec = 3600;

    SECTION("a just-issued token has its full lease left") {
        token.obtainedAt = std::chrono::steady_clock::now();
        REQUIRE(token.remainingTtlSec() > 3590);
        REQUIRE_FALSE(token.needsRenewal(0.33));
    }

    SECTION("past the threshold it wants renewing") {
        token.obtainedAt = std::chrono::steady_clock::now() - std::chrono::seconds(3000);
        REQUIRE(token.remainingTtlSec() <= 600);
        REQUIRE(token.needsRenewal(0.33));   // 600 < 1188
        REQUIRE_FALSE(token.needsRenewal(0.1));  // 600 > 360
    }

    SECTION("an expired token reports zero, never a negative TTL") {
        token.obtainedAt = std::chrono::steady_clock::now() - std::chrono::seconds(7200);
        REQUIRE(token.remainingTtlSec() == 0);
        REQUIRE(token.needsRenewal(0.01));
    }

    SECTION("lease_duration 0 means a root token that never expires") {
        token.leaseDurationSec = 0;
        token.obtainedAt = std::chrono::steady_clock::now() - std::chrono::seconds(99999);
        REQUIRE(token.remainingTtlSec() == -1);
        REQUIRE_FALSE(token.needsRenewal(0.9));
    }

    SECTION("a non-renewable token is never a renewal candidate") {
        token.renewable = false;
        token.obtainedAt = std::chrono::steady_clock::now() - std::chrono::seconds(3500);
        REQUIRE_FALSE(token.needsRenewal(0.33));
    }

    SECTION("threshold 0 disables renewal entirely") {
        token.obtainedAt = std::chrono::steady_clock::now() - std::chrono::seconds(3599);
        REQUIRE_FALSE(token.needsRenewal(0.0));
    }
}

TEST_CASE("renewIfNeeded renews a token whose lease is nearly up") {
    FakeHttpClient* http = new FakeHttpClient();
    // A 1-second lease, slept through, is the cheapest way to reach the
    // threshold without a clock seam in the Client itself.
    http->reply(200, approleLoginJson("hvs.X", 1, true));
    http->reply(200, "{\"auth\":{\"lease_duration\":3600,\"renewable\":true}}");

    vault::Config config = testConfig();
    config.renewThreshold = 0.9;

    vault::Client client(config, vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    client.authenticate();
    REQUIRE_FALSE(client.renewIfNeeded());  // still inside its first second

    std::this_thread::sleep_for(std::chrono::milliseconds(1050));
    REQUIRE(client.renewIfNeeded());
    REQUIRE(http->request(1).url == "https://vault.test:8200/v1/auth/token/renew-self");
    REQUIRE(FakeHttpClient::header(http->request(1), "X-Vault-Token") == "hvs.X");

    // After a successful renewal the lease is long again, so no second call.
    REQUIRE_FALSE(client.renewIfNeeded());
    REQUIRE(http->callCount() == 2);
}

TEST_CASE("a non-renewable token is never renewed") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson("hvs.X", 1, false));

    vault::Config config = testConfig();
    config.renewThreshold = 0.9;

    vault::Client client(config, vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    client.authenticate();
    REQUIRE_FALSE(client.renewIfNeeded());
    REQUIRE(http->callCount() == 1);
}

TEST_CASE("a failed renewal falls back to a fresh login") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson("hvs.OLD", 1, true));
    http->reply(403, "{\"errors\":[\"token not renewable\"]}");  // hit max_ttl
    http->reply(200, approleLoginJson("hvs.NEW", 3600, true));

    vault::Config config = testConfig();
    config.renewThreshold = 0.9;

    vault::Client client(config, vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    client.authenticate();
    std::this_thread::sleep_for(std::chrono::milliseconds(1050));

    REQUIRE(client.renewIfNeeded());
    REQUIRE(http->callCount() == 3);
    REQUIRE(http->request(2).url == "https://vault.test:8200/v1/auth/approle/login");

    // And the fresh token is what subsequent calls carry.
    http->reply(200, "{\"data\":{\"data\":{},\"metadata\":{\"version\":1}}}");
    client.kvGet("app/x");
    REQUIRE(FakeHttpClient::header(http->lastRequest(), "X-Vault-Token") == "hvs.NEW");
}

TEST_CASE("revokeSelf calls Vault and forgets the token") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, approleLoginJson("hvs.X"));
    http->reply(204, "");
    http->reply(200, approleLoginJson("hvs.Y"));

    vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
    client.authenticate();
    client.revokeSelf();
    REQUIRE(http->request(1).url == "https://vault.test:8200/v1/auth/token/revoke-self");

    // The next operation must log in again rather than reuse a dead token.
    http->reply(200, "{\"data\":{\"data\":{},\"metadata\":{\"version\":1}}}");
    client.kvGet("app/x");
    REQUIRE(FakeHttpClient::header(http->lastRequest(), "X-Vault-Token") == "hvs.Y");
}

TEST_CASE("isHealthy reflects sys/health and needs no token") {
    {
        FakeHttpClient* http = new FakeHttpClient();
        http->reply(200, "{\"initialized\":true,\"sealed\":false,\"standby\":false}");
        vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                             std::unique_ptr<vault::HttpClient>(http));
        REQUIRE(client.isHealthy());
        REQUIRE(http->request(0).url == "https://vault.test:8200/v1/sys/health");
        REQUIRE(FakeHttpClient::header(http->request(0), "X-Vault-Token").empty());
    }
    {
        FakeHttpClient* http = new FakeHttpClient();
        http->reply(503, "{\"initialized\":true,\"sealed\":true}");
        vault::Client client(testConfig(), vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                             std::unique_ptr<vault::HttpClient>(http));
        REQUIRE_FALSE(client.isHealthy());
    }
}

TEST_CASE("TokenAuth validates its token via lookup-self") {
    FakeHttpClient* http = new FakeHttpClient();
    http->reply(200, "{\"data\":{\"accessor\":\"acc-9\",\"policies\":[\"root\"],\"ttl\":0,"
                     "\"renewable\":false}}");

    vault::Client client(testConfig(), vault::makeUnique<vault::TokenAuth>("hvs.ROOT"),
                         std::unique_ptr<vault::HttpClient>(http));
    client.authenticate();

    REQUIRE(http->request(0).method == "GET");
    REQUIRE(http->request(0).url == "https://vault.test:8200/v1/auth/token/lookup-self");
    REQUIRE(FakeHttpClient::header(http->request(0), "X-Vault-Token") == "hvs.ROOT");
}

TEST_CASE("TokenAuth refuses an empty token") {
    REQUIRE_THROWS_AS(vault::TokenAuth(""), vault::Error);
}
