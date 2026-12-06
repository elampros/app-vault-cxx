#include <catch2/catch.hpp>
#include <map>
#include <string>
#include <vector>

#include "fake_http.hpp"
#include "vault/client.hpp"

namespace {

vault::Config testConfig(const std::string& mount = "secret") {
    vault::Config config;
    config.address = "https://vault.test:8200";
    config.kvMount = mount;
    config.retry = vault::RetryPolicy::none();
    return config;
}

/// A Client that is already authenticated, so tests index requests from 1.
vault::Client authenticated(FakeHttpClient* http, const vault::Config& config) {
    http->reply(200, approleLoginJson());
    return vault::Client(config, vault::makeUnique<vault::AppRoleAuth>("r", "s"),
                         std::unique_ptr<vault::HttpClient>(http));
}

const char* kSecretJson =
    "{\"data\":{"
    "\"data\":{\"username\":\"svc-payments\",\"password\":\"p@ss\",\"port\":5432},"
    "\"metadata\":{\"version\":7,\"created_time\":\"2026-12-06T10:00:00Z\","
    "\"destroyed\":false,\"deletion_time\":\"\"}}}";

}  // namespace

TEST_CASE("kvGet reads the data path and unwraps KV v2's double nesting") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(200, kSecretJson);

    vault::Optional<vault::Secret> secret = client.kvGet("app/db");
    REQUIRE(secret.hasValue());

    REQUIRE(http->lastRequest().method == "GET");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/data/app/db");

    REQUIRE(secret->get("username")->reveal() == "svc-payments");
    REQUIRE(secret->get("password")->reveal() == "p@ss");
    REQUIRE(secret->metadata().version == 7);
    REQUIRE(secret->metadata().createdTime == "2026-12-06T10:00:00Z");
    REQUIRE_FALSE(secret->metadata().destroyed);
}

TEST_CASE("a non-string field is preserved as its JSON text rather than dropped") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(200, kSecretJson);

    vault::Optional<vault::Secret> secret = client.kvGet("app/db");
    REQUIRE(secret->get("port").hasValue());
    REQUIRE(secret->get("port")->reveal() == "5432");
    REQUIRE(secret->data().size() == 3);
}

TEST_CASE("a missing secret is an empty Optional, not an exception") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(404, "{\"errors\":[]}");

    vault::Optional<vault::Secret> secret = client.kvGet("app/nope");
    REQUIRE_FALSE(secret.hasValue());
}

TEST_CASE("a soft-deleted version reads as absent") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    // Vault answers 200 with an empty data block and a deletion_time.
    http->reply(200,
                "{\"data\":{\"data\":{},\"metadata\":{\"version\":3,"
                "\"deletion_time\":\"2026-12-06T11:00:00Z\",\"destroyed\":false}}}");

    REQUIRE_FALSE(client.kvGet("app/deleted").hasValue());
}

TEST_CASE("kvGetVersion appends the version query only when asked") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());

    http->reply(200, kSecretJson);
    client.kvGetVersion("app/db", 3);
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/data/app/db?version=3");

    http->reply(200, kSecretJson);
    client.kvGetVersion("app/db", 0);  // 0 means latest
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/data/app/db");
}

TEST_CASE("a response that is not KV v2 shaped is a JSON error, not a crash") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    // This is what a KV v1 mount returns: one level of nesting, not two.
    http->reply(200, "{\"data\":{\"username\":\"svc\"}}");

    try {
        client.kvGet("app/db");
        FAIL("expected a vault::Error");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::Json);
        REQUIRE(std::string(error.what()).find("KV v2") != std::string::npos);
    }
}

TEST_CASE("the mount is configurable") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig("kv-prod"));
    http->reply(200, kSecretJson);

    client.kvGet("app/db");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/kv-prod/data/app/db");
}

TEST_CASE("paths are normalised so leading and trailing slashes do not matter") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());

    http->reply(200, kSecretJson);
    client.kvGet("/app/db/");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/data/app/db");
}

TEST_CASE("kvPut wraps the fields in KV v2's data envelope") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(200, "{\"data\":{\"version\":8,\"created_time\":\"2026-12-06T12:00:00Z\"}}");

    std::map<std::string, std::string> data;
    data["password"] = "new-pass";
    int version = client.kvPut("app/db", data);

    REQUIRE(version == 8);
    REQUIRE(http->lastRequest().method == "POST");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/data/app/db");
    REQUIRE(http->lastRequest().body == "{\"data\":{\"password\":\"new-pass\"}}");
}

TEST_CASE("kvPut sends a cas option only when check-and-set is requested") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    std::map<std::string, std::string> data;
    data["k"] = "v";

    http->reply(200, "{\"data\":{\"version\":2}}");
    client.kvPut("app/db", data);
    REQUIRE(http->lastRequest().body.find("cas") == std::string::npos);

    http->reply(200, "{\"data\":{\"version\":3}}");
    client.kvPut("app/db", data, 2);
    REQUIRE(http->lastRequest().body.find("\"cas\":2") != std::string::npos);

    // cas=0 is meaningful: "only create, never overwrite".
    http->reply(200, "{\"data\":{\"version\":1}}");
    client.kvPut("app/new", data, 0);
    REQUIRE(http->lastRequest().body.find("\"cas\":0") != std::string::npos);
}

TEST_CASE("a check-and-set conflict surfaces as BadRequest") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(400, "{\"errors\":[\"check-and-set parameter did not match the current version\"]}");

    std::map<std::string, std::string> data;
    data["k"] = "v";
    try {
        client.kvPut("app/db", data, 5);
        FAIL("expected a vault::Error");
    } catch (const vault::Error& error) {
        REQUIRE(error.kind() == vault::ErrorKind::BadRequest);
        REQUIRE(error.vaultErrors()[0].find("check-and-set") != std::string::npos);
    }
}

TEST_CASE("kvPatch uses PATCH so untouched fields survive") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(200, "{\"data\":{\"version\":9}}");

    std::map<std::string, std::string> patch;
    patch["password"] = "rotated";
    REQUIRE(client.kvPatch("app/db", patch) == 9);

    REQUIRE(http->lastRequest().method == "PATCH");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/data/app/db");
    REQUIRE(http->lastRequest().body == "{\"data\":{\"password\":\"rotated\"}}");
}

TEST_CASE("PATCH is sent as merge-patch, everything else as plain JSON") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    std::map<std::string, std::string> data;
    data["k"] = "v";

    // Vault answers 415 if a PATCH arrives as application/json.
    http->reply(200, "{\"data\":{\"version\":1}}");
    client.kvPatch("app/db", data);
    REQUIRE(FakeHttpClient::header(http->lastRequest(), "Content-Type") ==
            "application/merge-patch+json");

    http->reply(200, "{\"data\":{\"version\":2}}");
    client.kvPut("app/db", data);
    REQUIRE(FakeHttpClient::header(http->lastRequest(), "Content-Type") == "application/json");

    // A bodyless request should carry no Content-Type at all.
    http->reply(204, "");
    client.kvDelete("app/db");
    REQUIRE(FakeHttpClient::header(http->lastRequest(), "Content-Type").empty());
}

TEST_CASE("kvList uses the LIST verb against the metadata path") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(200, "{\"data\":{\"keys\":[\"db\",\"nested/\",\"queue\"]}}");

    std::vector<std::string> keys = client.kvList("app");

    REQUIRE(http->lastRequest().method == "LIST");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/metadata/app");
    REQUIRE(keys.size() == 3);
    REQUIRE(keys[0] == "db");
    REQUIRE(keys[1] == "nested/");  // the trailing slash marks a directory
}

TEST_CASE("listing an empty or missing prefix gives an empty vector") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());

    http->reply(404, "{\"errors\":[]}");
    REQUIRE(client.kvList("app/nothing-here").empty());

    http->reply(200, "{\"data\":{\"keys\":[]}}");
    REQUIRE(client.kvList("app").empty());
}

TEST_CASE("kvDelete soft-deletes via the data path") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(204, "");

    client.kvDelete("app/db");
    REQUIRE(http->lastRequest().method == "DELETE");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/data/app/db");
}

TEST_CASE("kvDestroy names the versions it destroys") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(204, "");

    std::vector<int> versions;
    versions.push_back(1);
    versions.push_back(2);
    client.kvDestroy("app/db", versions);

    REQUIRE(http->lastRequest().method == "POST");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/destroy/app/db");
    REQUIRE(http->lastRequest().body == "{\"versions\":[1,2]}");
}

TEST_CASE("kvDestroy with no versions is refused before any request") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    std::size_t before = http->callCount();

    REQUIRE_THROWS_AS(client.kvDestroy("app/db", std::vector<int>()), vault::Error);
    REQUIRE(http->callCount() == before);
}

TEST_CASE("kvDeleteMetadata removes the whole history") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(204, "");

    client.kvDeleteMetadata("app/db");
    REQUIRE(http->lastRequest().method == "DELETE");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/secret/metadata/app/db");
}

TEST_CASE("rawRequest reaches any endpoint and returns the body verbatim") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(200, "{\"data\":{\"ciphertext\":\"vault:v1:abc\"}}");

    std::string body = client.rawRequest("POST", "transit/encrypt/my-key",
                                         "{\"plaintext\":\"aGVsbG8=\"}");

    REQUIRE(body == "{\"data\":{\"ciphertext\":\"vault:v1:abc\"}}");
    REQUIRE(http->lastRequest().url == "https://vault.test:8200/v1/transit/encrypt/my-key");
    REQUIRE(FakeHttpClient::header(http->lastRequest(), "X-Vault-Token") == "hvs.CAESIFAKE");
}

TEST_CASE("every call announces itself as a Vault API request") {
    FakeHttpClient* http = new FakeHttpClient();
    vault::Client client = authenticated(http, testConfig());
    http->reply(200, kSecretJson);
    client.kvGet("app/db");

    // X-Vault-Request is what lets Vault reject CSRF-style browser requests.
    REQUIRE(FakeHttpClient::header(http->lastRequest(), "X-Vault-Request") == "true");
}
