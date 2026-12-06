#include <catch2/catch.hpp>
#include <cstring>
#include <string>

#include "vault/secret.hpp"

using vault::SecureString;

TEST_CASE("SecureString stores and reveals its contents") {
    SecureString s("hunter2");
    REQUIRE(s.size() == 7);
    REQUIRE(s.reveal() == "hunter2");
    REQUIRE(std::strcmp(s.c_str(), "hunter2") == 0);
    REQUIRE_FALSE(s.empty());
}

TEST_CASE("a default-constructed SecureString is empty and safely readable") {
    SecureString s;
    REQUIRE(s.empty());
    REQUIRE(s.size() == 0);
    // c_str() must never return null, even with no buffer allocated.
    REQUIRE(s.c_str() != nullptr);
    REQUIRE(std::string(s.c_str()).empty());
}

TEST_CASE("SecureString copies are independent") {
    SecureString original("first");
    SecureString copy(original);
    copy.assign("second", 6);

    REQUIRE(original.reveal() == "first");
    REQUIRE(copy.reveal() == "second");
}

TEST_CASE("reassigning to a shorter value leaves no tail of the old one") {
    SecureString s("a-very-long-secret-value");
    s.assign("short", 5);

    REQUIRE(s.size() == 5);
    REQUIRE(s.reveal() == "short");
    // The buffer is reused, so read past the new end: the old tail must be gone.
    const char* raw = s.c_str();
    for (std::size_t i = 5; i < 24; ++i) {
        REQUIRE(raw[i] == '\0');
    }
}

TEST_CASE("clear() empties without freeing") {
    SecureString s("secret");
    s.clear();
    REQUIRE(s.empty());
    REQUIRE(s.reveal().empty());
}

TEST_CASE("SecureString handles embedded NUL bytes") {
    // Vault values are JSON strings, but a base64 or binary field can contain
    // anything; size, not NUL-termination, must be authoritative.
    const char raw[] = {'a', '\0', 'b'};
    SecureString s(raw, 3);
    REQUIRE(s.size() == 3);
    REQUIRE(s.reveal() == std::string(raw, 3));
}

TEST_CASE("constant-time comparison matches ordinary equality") {
    SecureString a("token-abc");
    SecureString b("token-abc");
    SecureString c("token-abd");
    SecureString d("token-abcd");

    REQUIRE(a.constantTimeEquals(b));
    REQUIRE_FALSE(a.constantTimeEquals(c));
    REQUIRE_FALSE(a.constantTimeEquals(d));
    REQUIRE(SecureString().constantTimeEquals(SecureString()));
}

TEST_CASE("secureZero overwrites a buffer") {
    char buffer[16];
    std::memset(buffer, 'x', sizeof(buffer));
    vault::secureZero(buffer, sizeof(buffer));
    for (std::size_t i = 0; i < sizeof(buffer); ++i) REQUIRE(buffer[i] == '\0');

    // Must tolerate the degenerate cases rather than dereference null.
    vault::secureZero(nullptr, 0);
    vault::secureZero(buffer, 0);
}

TEST_CASE("Secret::get distinguishes absent from empty") {
    vault::Secret secret;
    secret.data()["password"] = SecureString("pw");
    secret.data()["blank"] = SecureString("");

    REQUIRE(secret.get("password").hasValue());
    REQUIRE(secret.get("password")->reveal() == "pw");

    REQUIRE(secret.get("blank").hasValue());
    REQUIRE(secret.get("blank")->empty());

    REQUIRE_FALSE(secret.get("nope").hasValue());
}
