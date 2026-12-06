#ifndef VAULT_SECRET_HPP
#define VAULT_SECRET_HPP

#include <cstddef>
#include <map>
#include <string>

#include "vault/compat.hpp"

namespace vault {

/// A std::string replacement that wipes its buffer on destruction and on every
/// reallocation, so secret bytes do not linger in freed heap pages.
///
/// This is best-effort, not a guarantee: it cannot stop the OS from paging the
/// process out to swap, nor stop a copy you make yourself into a plain
/// std::string. Keep secrets in SecureString for as short a time as you can.
class SecureString {
  public:
    SecureString();
    SecureString(const char* data, std::size_t size);
    explicit SecureString(const std::string& value);

    SecureString(const SecureString& other);
    SecureString& operator=(const SecureString& other);
    ~SecureString();

    bool empty() const { return size_ == 0; }
    std::size_t size() const { return size_; }

    /// Pointer to NUL-terminated contents. Valid until the next mutation.
    const char* c_str() const { return data_ ? data_ : ""; }

    /// Copies out to a plain std::string. The copy is NOT wiped -- only call
    /// this at the boundary where the secret must be handed to other code.
    std::string reveal() const { return std::string(c_str(), size_); }

    void assign(const char* data, std::size_t size);
    void clear();

    /// Constant-time comparison, so callers cannot time their way to a secret.
    bool constantTimeEquals(const SecureString& other) const;

  private:
    void wipeAndFree();

    char* data_;
    std::size_t size_;
    std::size_t capacity_;
};

/// Overwrite a buffer so the compiler may not elide the store.
void secureZero(void* data, std::size_t size);

/// Metadata KV v2 returns alongside a secret's data.
struct SecretMetadata {
    int version;
    bool destroyed;
    std::string createdTime;    ///< RFC 3339, as Vault sent it
    std::string deletionTime;   ///< empty when not soft-deleted
    SecretMetadata() : version(0), destroyed(false) {}
};

/// One KV v2 secret: its key/value data plus version metadata.
class Secret {
  public:
    Secret() {}

    /// Field lookup. Empty Optional when the key is absent.
    Optional<SecureString> get(const std::string& key) const;

    const std::map<std::string, SecureString>& data() const { return data_; }
    std::map<std::string, SecureString>& data() { return data_; }

    const SecretMetadata& metadata() const { return metadata_; }
    SecretMetadata& metadata() { return metadata_; }

  private:
    std::map<std::string, SecureString> data_;
    SecretMetadata metadata_;
};

}  // namespace vault

#endif  // VAULT_SECRET_HPP
