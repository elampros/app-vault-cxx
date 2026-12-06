#if defined(VAULT_WITH_CURL)

#include <curl/curl.h>

#include <cstring>
#include <sstream>
#include <string>

#include "vault/compat.hpp"
#include "vault/error.hpp"
#include "vault/http.hpp"

namespace vault {
namespace {

std::size_t writeBody(char* data, std::size_t size, std::size_t nmemb, void* userdata) {
    std::string* out = static_cast<std::string*>(userdata);
    out->append(data, size * nmemb);
    return size * nmemb;
}

std::size_t writeHeader(char* data, std::size_t size, std::size_t nmemb, void* userdata) {
    Headers* out = static_cast<Headers*>(userdata);
    std::size_t total = size * nmemb;
    std::string line(data, total);

    std::size_t colon = line.find(':');
    if (colon != std::string::npos) {
        std::string name = line.substr(0, colon);
        std::string value = line.substr(colon + 1);
        // Strip the leading space and the trailing CRLF.
        while (!value.empty() && (value[0] == ' ' || value[0] == '\t')) value.erase(0, 1);
        while (!value.empty() && (value[value.size() - 1] == '\r' || value[value.size() - 1] == '\n')) {
            value.erase(value.size() - 1);
        }
        (*out)[name] = value;
    }
    return total;
}

/// Initialises libcurl's global state once per process and tears it down at
/// exit. curl_global_init is not thread-safe, so it cannot sit in send().
class CurlGlobal {
  public:
    static void ensure() {
        static CurlGlobal instance;
        (void)instance;
    }

  private:
    CurlGlobal() { curl_global_init(CURL_GLOBAL_DEFAULT); }
    ~CurlGlobal() { curl_global_cleanup(); }
};

class CurlHttpClient : public HttpClient {
  public:
    explicit CurlHttpClient(const HttpOptions& options) : options_(options) {
        CurlGlobal::ensure();
        handle_ = curl_easy_init();
        if (handle_ == nullptr) {
            throw Error(ErrorKind::Config, "curl_easy_init() failed");
        }
    }

    ~CurlHttpClient() override {
        if (handle_ != nullptr) curl_easy_cleanup(handle_);
    }

    HttpResponse send(const HttpRequest& request) override {
        HttpResponse response;
        // Keep the handle (and its connection pool) but drop per-request state.
        curl_easy_reset(handle_);

        curl_easy_setopt(handle_, CURLOPT_URL, request.url.c_str());
        curl_easy_setopt(handle_, CURLOPT_CUSTOMREQUEST, request.method.c_str());
        curl_easy_setopt(handle_, CURLOPT_NOSIGNAL, 1L);

        if (request.method == "HEAD") {
            curl_easy_setopt(handle_, CURLOPT_NOBODY, 1L);
        } else if (!request.body.empty()) {
            curl_easy_setopt(handle_, CURLOPT_POSTFIELDS, request.body.data());
            curl_easy_setopt(handle_, CURLOPT_POSTFIELDSIZE,
                             static_cast<long>(request.body.size()));
        }

        curl_easy_setopt(handle_, CURLOPT_WRITEFUNCTION, writeBody);
        curl_easy_setopt(handle_, CURLOPT_WRITEDATA, &response.body);
        curl_easy_setopt(handle_, CURLOPT_HEADERFUNCTION, writeHeader);
        curl_easy_setopt(handle_, CURLOPT_HEADERDATA, &response.headers);

        curl_easy_setopt(handle_, CURLOPT_CONNECTTIMEOUT_MS, options_.connectTimeoutMs);
        curl_easy_setopt(handle_, CURLOPT_TIMEOUT_MS, options_.requestTimeoutMs);
        curl_easy_setopt(handle_, CURLOPT_FOLLOWLOCATION, options_.followRedirects ? 1L : 0L);
        curl_easy_setopt(handle_, CURLOPT_MAXREDIRS, static_cast<long>(options_.maxRedirects));

        curl_easy_setopt(handle_, CURLOPT_SSL_VERIFYPEER, options_.tls.verifyPeer ? 1L : 0L);
        // 2 means "check that the hostname matches the certificate".
        curl_easy_setopt(handle_, CURLOPT_SSL_VERIFYHOST,
                         options_.tls.verifyHostname ? 2L : 0L);
        if (!options_.tls.caBundlePath.empty()) {
            curl_easy_setopt(handle_, CURLOPT_CAINFO, options_.tls.caBundlePath.c_str());
        }
        if (!options_.tls.caDirPath.empty()) {
            curl_easy_setopt(handle_, CURLOPT_CAPATH, options_.tls.caDirPath.c_str());
        }
        if (!options_.tls.clientCertPath.empty()) {
            curl_easy_setopt(handle_, CURLOPT_SSLCERT, options_.tls.clientCertPath.c_str());
        }
        if (!options_.tls.clientKeyPath.empty()) {
            curl_easy_setopt(handle_, CURLOPT_SSLKEY, options_.tls.clientKeyPath.c_str());
        }
        if (!options_.proxy.empty()) {
            curl_easy_setopt(handle_, CURLOPT_PROXY, options_.proxy.c_str());
        }

        struct curl_slist* headers = nullptr;
        for (Headers::const_iterator it = request.headers.begin(); it != request.headers.end(); ++it) {
            std::string line = it->first + ": " + it->second;
            headers = curl_slist_append(headers, line.c_str());
        }
        // Vault speaks JSON; stop curl from announcing anything else.
        headers = curl_slist_append(headers, "Accept: application/json");
        headers = curl_slist_append(headers, "Expect:");
        curl_easy_setopt(handle_, CURLOPT_HTTPHEADER, headers);

        CURLcode rc = curl_easy_perform(handle_);
        curl_slist_free_all(headers);

        if (rc != CURLE_OK) {
            response.status = 0;
            response.transportError = curl_easy_strerror(rc);
            return response;
        }

        long status = 0;
        curl_easy_getinfo(handle_, CURLINFO_RESPONSE_CODE, &status);
        response.status = static_cast<int>(status);
        return response;
    }

    std::string backendName() const override {
        std::ostringstream out;
        out << "libcurl/" << curl_version_info(CURLVERSION_NOW)->version;
        return out.str();
    }

  private:
    HttpOptions options_;
    CURL* handle_;
};

}  // namespace

std::unique_ptr<HttpClient> makeCurlHttpClient(const HttpOptions& options) {
    return std::unique_ptr<HttpClient>(new CurlHttpClient(options));
}

}  // namespace vault

#endif  // VAULT_WITH_CURL
