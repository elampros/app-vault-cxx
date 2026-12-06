cmake_minimum_required(VERSION 3.16)
project(app_vault_cxx VERSION 0.1.0 LANGUAGES CXX)

# The whole library is deliberately C++11: it has to drop into older
# toolchains. Extensions off so GNU-only syntax cannot creep in unnoticed.
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The version lives in include/vault/version.hpp so the header works when the
# project is vendored in without CMake. That means two sources of truth, so
# fail loudly the moment they disagree rather than shipping a mislabelled tag.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/include/vault/version.hpp" _vault_version_hpp)
string(REGEX MATCH "VAULT_VERSION_MAJOR ([0-9]+)" _m "${_vault_version_hpp}")
set(_vault_hpp_major "${CMAKE_MATCH_1}")
string(REGEX MATCH "VAULT_VERSION_MINOR ([0-9]+)" _m "${_vault_version_hpp}")
set(_vault_hpp_minor "${CMAKE_MATCH_1}")
string(REGEX MATCH "VAULT_VERSION_PATCH ([0-9]+)" _m "${_vault_version_hpp}")
set(_vault_hpp_patch "${CMAKE_MATCH_1}")
set(_vault_hpp_version "${_vault_hpp_major}.${_vault_hpp_minor}.${_vault_hpp_patch}")

if(NOT _vault_hpp_version STREQUAL PROJECT_VERSION)
    message(FATAL_ERROR
        "Version mismatch: project() says ${PROJECT_VERSION} but "
        "include/vault/version.hpp says ${_vault_hpp_version}. "
        "Update both, then re-tag.")
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "" FORCE)
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# ---- options --------------------------------------------------------------

option(VAULT_WITH_CURL     "Build the libcurl HTTP backend"      ON)
option(VAULT_WITH_HTTPLIB  "Build the cpp-httplib HTTP backend"  ON)
option(VAULT_BUILD_EXAMPLES "Build the example programs"         ON)
option(VAULT_BUILD_TESTS   "Build the unit tests"                ON)
option(VAULT_WERROR        "Treat warnings as errors"            OFF)
option(VAULT_INTEGRATION_TESTS
       "Register the integration tests with CTest (needs a live Vault)" OFF)

# ---- dependencies ---------------------------------------------------------

find_package(nlohmann_json 3.9 QUIET)
if(NOT nlohmann_json_FOUND)
    message(STATUS "nlohmann_json not found locally; fetching it")
    include(FetchContent)
    FetchContent_Declare(nlohmann_json
        GIT_REPOSITORY https://github.com/nlohmann/json.git
        GIT_TAG v3.11.3
        GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(nlohmann_json)
endif()

find_package(OpenSSL QUIET)

if(VAULT_WITH_CURL)
    find_package(CURL QUIET)
    if(NOT CURL_FOUND)
        message(WARNING
            "VAULT_WITH_CURL=ON but libcurl development files were not found. "
            "Install libcurl4-openssl-dev (Debian/Ubuntu) or libcurl-devel (RHEL). "
            "Disabling the libcurl backend for this build.")
        set(VAULT_WITH_CURL OFF)
    endif()
endif()

if(VAULT_WITH_HTTPLIB)
    find_package(httplib QUIET)
    if(NOT httplib_FOUND)
        message(STATUS "cpp-httplib not found locally; fetching it")
        include(FetchContent)
        # Pinned: later releases have raised their language requirement past
        # C++11 before, and this library must stay buildable at C++11.
        FetchContent_Declare(httplib
            GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
            GIT_TAG v0.14.3
            GIT_SHALLOW TRUE)
        set(HTTPLIB_COMPILE OFF CACHE BOOL "" FORCE)
        set(HTTPLIB_REQUIRE_OPENSSL OFF CACHE BOOL "" FORCE)
        if(OPENSSL_FOUND)
            set(HTTPLIB_USE_OPENSSL_IF_AVAILABLE ON CACHE BOOL "" FORCE)
        endif()
        FetchContent_MakeAvailable(httplib)
    endif()
endif()

if(NOT VAULT_WITH_CURL AND NOT VAULT_WITH_HTTPLIB)
    message(FATAL_ERROR "At least one HTTP backend must be enabled "
                        "(-DVAULT_WITH_CURL=ON or -DVAULT_WITH_HTTPLIB=ON)")
endif()

# ---- library --------------------------------------------------------------

add_library(vault
    src/version.cpp
    src/error.cpp
    src/secret.cpp
    src/config.cpp
    src/http_common.cpp
    src/http_curl.cpp
    src/http_httplib.cpp
    src/transport.cpp
    src/auth.cpp
    src/client.cpp)

target_include_directories(vault
    PUBLIC  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:include>
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

# nlohmann/json and the HTTP backends are implementation details -- they appear
# only in src/, so they stay PRIVATE and do not leak into consumers' includes.
target_link_libraries(vault PRIVATE nlohmann_json::nlohmann_json)

if(OPENSSL_FOUND)
    target_compile_definitions(vault PRIVATE VAULT_HAVE_OPENSSL)
    target_link_libraries(vault PRIVATE OpenSSL::Crypto)
endif()

if(VAULT_WITH_CURL)
    target_compile_definitions(vault PRIVATE VAULT_WITH_CURL)
    target_link_libraries(vault PRIVATE CURL::libcurl)
endif()

if(VAULT_WITH_HTTPLIB)
    target_compile_definitions(vault PRIVATE VAULT_WITH_HTTPLIB)
    target_link_libraries(vault PRIVATE httplib::httplib)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(vault PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion)
    if(VAULT_WERROR)
        target_compile_options(vault PRIVATE -Werror)
    endif()
endif()

find_package(Threads REQUIRED)
target_link_libraries(vault PUBLIC Threads::Threads)

set_target_properties(vault PROPERTIES
    VERSION   ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR})

# ---- subdirectories -------------------------------------------------------

if(VAULT_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

if(VAULT_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

message(STATUS "")
message(STATUS "app-vault-cxx ${PROJECT_VERSION}")
message(STATUS "  C++ standard     : ${CMAKE_CXX_STANDARD}")
message(STATUS "  libcurl backend  : ${VAULT_WITH_CURL}")
message(STATUS "  httplib backend  : ${VAULT_WITH_HTTPLIB}")
message(STATUS "  OpenSSL cleanse  : ${OPENSSL_FOUND}")
message(STATUS "  examples / tests : ${VAULT_BUILD_EXAMPLES} / ${VAULT_BUILD_TESTS}")
message(STATUS "  integration tests: ${VAULT_INTEGRATION_TESTS}")
message(STATUS "")
