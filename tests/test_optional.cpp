#include <catch2/catch.hpp>
#include <string>

#include "vault/compat.hpp"

using vault::Optional;

TEST_CASE("an empty Optional converts to false and throws on access") {
    Optional<std::string> empty;
    REQUIRE_FALSE(empty.hasValue());
    REQUIRE_FALSE(static_cast<bool>(empty));
    REQUIRE(empty.valueOr("fallback") == "fallback");
    REQUIRE_THROWS_AS(empty.value(), std::logic_error);
}

TEST_CASE("a filled Optional yields its value") {
    Optional<std::string> filled(std::string("here"));
    REQUIRE(filled.hasValue());
    REQUIRE(static_cast<bool>(filled));
    REQUIRE(filled.value() == "here");
    REQUIRE(*filled == "here");
    REQUIRE(filled->size() == 4);
    REQUIRE(filled.valueOr("fallback") == "here");
}

TEST_CASE("Optional copy and assignment keep the two independent") {
    Optional<std::string> source(std::string("original"));
    Optional<std::string> copy(source);
    REQUIRE(copy.value() == "original");

    copy.value() = "changed";
    REQUIRE(source.value() == "original");

    Optional<std::string> assigned;
    assigned = source;
    REQUIRE(assigned.value() == "original");

    // Assigning an empty one over a filled one must destroy the held value.
    assigned = Optional<std::string>();
    REQUIRE_FALSE(assigned.hasValue());
}

namespace {

/// Counts live instances, so the test can prove Optional neither leaks nor
/// double-destroys. A local struct cannot hold a static member in C++11.
struct Counter {
    static int alive;
    Counter() { ++alive; }
    Counter(const Counter&) { ++alive; }
    ~Counter() { --alive; }
};
int Counter::alive = 0;

}  // namespace

TEST_CASE("Optional runs its contained type's destructor exactly once") {
    REQUIRE(Counter::alive == 0);
    {
        Counter seed;
        Optional<Counter> one(seed);
        REQUIRE(Counter::alive == 2);
        Optional<Counter> two(one);
        REQUIRE(Counter::alive == 3);
        two.reset();
        REQUIRE(Counter::alive == 2);
    }
    REQUIRE(Counter::alive == 0);
}

TEST_CASE("makeUnique forwards its arguments") {
    std::unique_ptr<std::string> made = vault::makeUnique<std::string>(5, 'z');
    REQUIRE(*made == "zzzzz");
}
