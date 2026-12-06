#include "vault/secret.hpp"

#include <cstring>
#include <new>

#if defined(VAULT_HAVE_OPENSSL)
#include <openssl/crypto.h>
#endif

namespace vault {

void secureZero(void* data, std::size_t size) {
    if (data == nullptr || size == 0) return;
#if defined(VAULT_HAVE_OPENSSL)
    // OPENSSL_cleanse is written specifically to survive dead-store elimination.
    OPENSSL_cleanse(data, size);
#else
    // Fallback: write through a volatile pointer so the compiler must keep it.
    volatile unsigned char* p = static_cast<volatile unsigned char*>(data);
    while (size--) *p++ = 0;
#endif
}

SecureString::SecureString() : data_(nullptr), size_(0), capacity_(0) {}

SecureString::SecureString(const char* data, std::size_t size)
    : data_(nullptr), size_(0), capacity_(0) {
    assign(data, size);
}

SecureString::SecureString(const std::string& value)
    : data_(nullptr), size_(0), capacity_(0) {
    assign(value.data(), value.size());
}

SecureString::SecureString(const SecureString& other)
    : data_(nullptr), size_(0), capacity_(0) {
    assign(other.data_, other.size_);
}

SecureString& SecureString::operator=(const SecureString& other) {
    if (this != &other) assign(other.data_, other.size_);
    return *this;
}

SecureString::~SecureString() { wipeAndFree(); }

void SecureString::assign(const char* data, std::size_t size) {
    if (size == 0) {
        clear();
        return;
    }
    // Reuse the buffer when it already fits, so we do not scatter copies of the
    // secret across the heap on every reassignment.
    if (capacity_ < size + 1) {
        char* fresh = new char[size + 1];
        wipeAndFree();
        data_ = fresh;
        capacity_ = size + 1;
    }
    std::memcpy(data_, data, size);
    // Wipe whatever a longer previous value left behind, then NUL-terminate.
    secureZero(data_ + size, capacity_ - size);
    size_ = size;
}

void SecureString::clear() {
    if (data_ != nullptr) secureZero(data_, capacity_);
    size_ = 0;
}

void SecureString::wipeAndFree() {
    if (data_ != nullptr) {
        secureZero(data_, capacity_);
        delete[] data_;
        data_ = nullptr;
    }
    size_ = 0;
    capacity_ = 0;
}

bool SecureString::constantTimeEquals(const SecureString& other) const {
    // Length is not secret here, but the contents are: compare every byte.
    if (size_ != other.size_) return false;
    unsigned char diff = 0;
    for (std::size_t i = 0; i < size_; ++i) {
        diff |= static_cast<unsigned char>(data_[i] ^ other.data_[i]);
    }
    return diff == 0;
}

Optional<SecureString> Secret::get(const std::string& key) const {
    std::map<std::string, SecureString>::const_iterator it = data_.find(key);
    if (it == data_.end()) return Optional<SecureString>();
    return Optional<SecureString>(it->second);
}

}  // namespace vault
