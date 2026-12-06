include(FetchContent)

# Catch2 v2 on purpose: v3 requires C++14, and these tests exist partly to
# prove the library really does compile and behave under C++11.
#
# We fetch unconditionally rather than probing with find_package: a v3 install
# satisfies find_package(Catch2) and defines the same Catch2::Catch2 target,
# which then shadows the v2 one and sends the compiler to the wrong headers.
FetchContent_Declare(Catch2
    GIT_REPOSITORY https://github.com/catchorg/Catch2.git
    GIT_TAG v2.13.10
    GIT_SHALLOW TRUE)
FetchContent_MakeAvailable(Catch2)

add_executable(vault_tests
    test_main.cpp
    test_version.cpp
    test_secure_string.cpp
    test_optional.cpp
    test_config.cpp
    test_error.cpp
    test_approle.cpp
    test_kv2.cpp)

target_link_libraries(vault_tests PRIVATE vault Catch2::Catch2)
target_include_directories(vault_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(vault_tests PRIVATE -Wall -Wextra)
endif()

add_test(NAME unit COMMAND vault_tests)

# Integration tests need a live Vault, so they are a separate binary with its
# own CTest label and are excluded from the default run:
#   ctest --test-dir build -L integration
add_executable(vault_integration test_integration.cpp)
target_link_libraries(vault_integration PRIVATE vault Catch2::Catch2)
target_include_directories(vault_integration PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(vault_integration PRIVATE -Wall -Wextra)
endif()

# The binary always builds, so it cannot rot, but it is only registered with
# CTest when asked for: a plain `ctest` must not fail on a machine with no
# Vault running.
if(VAULT_INTEGRATION_TESTS)
    add_test(NAME integration COMMAND vault_integration)
    set_tests_properties(integration PROPERTIES LABELS integration TIMEOUT 120)
endif()
