#include "vault/version.hpp"

namespace vault {

std::string linkedVersion() {
    // Deliberately not the inline version(): this one is baked into the
    // library at the time the library itself was compiled.
    std::ostringstream out;
    out << VAULT_VERSION_MAJOR << '.' << VAULT_VERSION_MINOR << '.' << VAULT_VERSION_PATCH;
    return out.str();
}

}  // namespace vault
