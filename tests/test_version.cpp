#include <catch2/catch.hpp>
#include <string>
#include <algorithm>
#include <sstream>

#include "vault/version.hpp"

TEST_CASE("version() reports a sane semantic version") {
    std::string reported = vault::version();
    REQUIRE_FALSE(reported.empty());
    // Two dots, three numeric components.
    REQUIRE(std::count(reported.begin(), reported.end(), '.') == 2);
    REQUIRE(reported.find_first_not_of("0123456789.") == std::string::npos);
}

TEST_CASE("the headers and the linked library agree") {
    // This is the whole point of having both: a mismatch means a stale header
    // on the include path, or a shared library swapped underneath.
    REQUIRE(vault::version() == vault::linkedVersion());
    REQUIRE(vault::versionMatches());
}

TEST_CASE("the macros and the string form describe the same version") {
    std::ostringstream expected;
    expected << VAULT_VERSION_MAJOR << '.' << VAULT_VERSION_MINOR << '.' << VAULT_VERSION_PATCH;
    REQUIRE(vault::version() == expected.str());
}

TEST_CASE("VAULT_VERSION_CHECK orders versions correctly") {
    REQUIRE(VAULT_VERSION_CHECK(0, 1, 0) < VAULT_VERSION_CHECK(0, 2, 0));
    REQUIRE(VAULT_VERSION_CHECK(0, 9, 9) < VAULT_VERSION_CHECK(1, 0, 0));
    REQUIRE(VAULT_VERSION_CHECK(1, 0, 0) < VAULT_VERSION_CHECK(1, 0, 1));
    REQUIRE(VAULT_VERSION >= VAULT_VERSION_CHECK(0, 1, 0));
}
