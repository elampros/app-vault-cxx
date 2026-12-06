#include <catch2/catch.hpp>
#include <string>
#include <vector>

#include "vault/error.hpp"

TEST_CASE("HTTP statuses map to the kind a caller would branch on") {
    REQUIRE(vault::errorFromStatus(400, "x").kind() == vault::ErrorKind::BadRequest);
    REQUIRE(vault::errorFromStatus(401, "x").kind() == vault::ErrorKind::Unauthorized);
    REQUIRE(vault::errorFromStatus(403, "x").kind() == vault::ErrorKind::PermissionDenied);
    REQUIRE(vault::errorFromStatus(404, "x").kind() == vault::ErrorKind::NotFound);
    REQUIRE(vault::errorFromStatus(405, "x").kind() == vault::ErrorKind::Unsupported);
    REQUIRE(vault::errorFromStatus(429, "x").kind() == vault::ErrorKind::RateLimited);
    REQUIRE(vault::errorFromStatus(500, "x").kind() == vault::ErrorKind::Server);
    // Vault uses 501 for "not initialised" and 503 for "sealed or standby".
    REQUIRE(vault::errorFromStatus(501, "x").kind() == vault::ErrorKind::Sealed);
    REQUIRE(vault::errorFromStatus(503, "x").kind() == vault::ErrorKind::Sealed);
}

TEST_CASE("only transient kinds are retryable") {
    REQUIRE(vault::Error(vault::ErrorKind::Transport, "x").isRetryable());
    REQUIRE(vault::Error(vault::ErrorKind::RateLimited, "x").isRetryable());
    REQUIRE(vault::Error(vault::ErrorKind::Sealed, "x").isRetryable());
    REQUIRE(vault::Error(vault::ErrorKind::Server, "x").isRetryable());

    // Retrying these would only repeat the same rejection.
    REQUIRE_FALSE(vault::Error(vault::ErrorKind::PermissionDenied, "x").isRetryable());
    REQUIRE_FALSE(vault::Error(vault::ErrorKind::NotFound, "x").isRetryable());
    REQUIRE_FALSE(vault::Error(vault::ErrorKind::BadRequest, "x").isRetryable());
    REQUIRE_FALSE(vault::Error(vault::ErrorKind::Config, "x").isRetryable());
}

TEST_CASE("the message carries kind, status, context and Vault's own errors") {
    std::vector<std::string> vaultErrors;
    vaultErrors.push_back("permission denied");

    vault::Error error(vault::ErrorKind::PermissionDenied, "GET secret/data/app", 403, vaultErrors);
    std::string message = error.what();

    REQUIRE(message.find("permission_denied") != std::string::npos);
    REQUIRE(message.find("403") != std::string::npos);
    REQUIRE(message.find("GET secret/data/app") != std::string::npos);
    REQUIRE(message.find("permission denied") != std::string::npos);

    REQUIRE(error.httpStatus() == 403);
    REQUIRE(error.vaultErrors().size() == 1);
}

TEST_CASE("an error that never reached the server reports status 0") {
    vault::Error error(vault::ErrorKind::Transport, "connection refused");
    REQUIRE(error.httpStatus() == 0);
    REQUIRE(std::string(error.what()).find("HTTP") == std::string::npos);
}

TEST_CASE("every kind has a printable name") {
    REQUIRE(std::string(vault::toString(vault::ErrorKind::Json)) == "json");
    REQUIRE(std::string(vault::toString(vault::ErrorKind::Sealed)) == "sealed");
    REQUIRE(std::string(vault::toString(vault::ErrorKind::Config)) == "config");
}
