#ifndef VAULT_VERSION_HPP
#define VAULT_VERSION_HPP

#include <sstream>
#include <string>

/// Semantic version of this library. Kept in the source tree rather than
/// generated, so the header still works when the project is vendored in
/// without CMake; CMakeLists.txt asserts that these and project(VERSION) agree.
#define VAULT_VERSION_MAJOR 0
#define VAULT_VERSION_MINOR 1
#define VAULT_VERSION_PATCH 0

/// Single integer for comparisons:
///   #if VAULT_VERSION >= VAULT_VERSION_CHECK(0, 2, 0)
#define VAULT_VERSION_CHECK(major, minor, patch) ((major) * 10000 + (minor) * 100 + (patch))
#define VAULT_VERSION \
    VAULT_VERSION_CHECK(VAULT_VERSION_MAJOR, VAULT_VERSION_MINOR, VAULT_VERSION_PATCH)

namespace vault {

/// Version of the headers this translation unit was compiled against. Inline
/// on purpose, so it expands in the caller rather than in the library.
inline std::string version() {
    std::ostringstream out;
    out << VAULT_VERSION_MAJOR << '.' << VAULT_VERSION_MINOR << '.' << VAULT_VERSION_PATCH;
    return out.str();
}

/// Version the linked library was built from. Differs from version() only when
/// headers and binary have drifted apart -- a shared library swapped under a
/// consumer, or a stale copy earlier on the include path. Worth asserting on
/// at startup if you ship this as a .so.
std::string linkedVersion();

/// True when the headers and the linked library agree.
inline bool versionMatches() { return version() == linkedVersion(); }

}  // namespace vault

#endif  // VAULT_VERSION_HPP
