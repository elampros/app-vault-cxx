#include "vault/http.hpp"

#include <cctype>

#include "vault/compat.hpp"
#include "vault/error.hpp"

namespace vault {

bool CaseInsensitiveLess::operator()(const std::string& a, const std::string& b) const {
    std::size_t n = a.size() < b.size() ? a.size() : b.size();
    for (std::size_t i = 0; i < n; ++i) {
        unsigned char ca = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(a[i])));
        unsigned char cb = static_cast<unsigned char>(std::tolower(static_cast<unsigned char>(b[i])));
        if (ca != cb) return ca < cb;
    }
    return a.size() < b.size();
}

// Defined by whichever backends were compiled in.
#if defined(VAULT_WITH_CURL)
std::unique_ptr<HttpClient> makeCurlHttpClient(const HttpOptions& options);
#endif
#if defined(VAULT_WITH_HTTPLIB)
std::unique_ptr<HttpClient> makeHttplibHttpClient(const HttpOptions& options);
#endif

bool isBackendAvailable(HttpBackend backend) {
    switch (backend) {
        case HttpBackend::Curl:
#if defined(VAULT_WITH_CURL)
            return true;
#else
            return false;
#endif
        case HttpBackend::Httplib:
#if defined(VAULT_WITH_HTTPLIB)
            return true;
#else
            return false;
#endif
        case HttpBackend::Default:
            return isBackendAvailable(HttpBackend::Curl) ||
                   isBackendAvailable(HttpBackend::Httplib);
    }
    return false;
}

std::unique_ptr<HttpClient> makeHttpClient(const HttpOptions& options, HttpBackend backend) {
    // Default prefers libcurl: it has the more complete TLS, proxy and redirect
    // handling, which matters more against a real Vault than against a dev one.
    if (backend == HttpBackend::Default) {
        backend = isBackendAvailable(HttpBackend::Curl) ? HttpBackend::Curl : HttpBackend::Httplib;
    }

    if (backend == HttpBackend::Curl) {
#if defined(VAULT_WITH_CURL)
        return makeCurlHttpClient(options);
#else
        throw Error(ErrorKind::Config,
                    "libcurl backend requested but not compiled in; rebuild with -DVAULT_WITH_CURL=ON");
#endif
    }

#if defined(VAULT_WITH_HTTPLIB)
    return makeHttplibHttpClient(options);
#else
    throw Error(ErrorKind::Config,
                "cpp-httplib backend requested but not compiled in; rebuild with -DVAULT_WITH_HTTPLIB=ON");
#endif
}

}  // namespace vault
