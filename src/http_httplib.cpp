#if defined(VAULT_WITH_HTTPLIB)

#include <httplib.h>

#include <cstdlib>
#include <sstream>
#include <string>

#include "vault/compat.hpp"
#include "vault/error.hpp"
#include "vault/http.hpp"

namespace vault {
namespace {

/// Splits "https://host:8200/extra" into an origin cpp-httplib accepts and the
/// path prefix, if any. cpp-httplib wants scheme+host+port separately from path.
struct ParsedUrl {
    std::string origin;
    std::string pathAndQuery;
    bool isHttps;
    ParsedUrl() : isHttps(false) {}
};

ParsedUrl parseUrl(const std::string& url) {
    ParsedUrl parsed;
    std::size_t schemeEnd = url.find("://");
    if (schemeEnd == std::string::npos) {
        throw Error(ErrorKind::Config, "malformed URL (no scheme): " + url);
    }
    parsed.isHttps = url.compare(0, schemeEnd, "https") == 0;

    std::size_t pathStart = url.find('/', schemeEnd + 3);
    if (pathStart == std::string::npos) {
        parsed.origin = url;
        parsed.pathAndQuery = "/";
    } else {
        parsed.origin = url.substr(0, pathStart);
        parsed.pathAndQuery = url.substr(pathStart);
    }
    return parsed;
}

class HttplibHttpClient : public HttpClient {
  public:
    explicit HttplibHttpClient(const HttpOptions& options) : options_(options) {}

    HttpResponse send(const HttpRequest& request) override {
        HttpResponse response;
        ParsedUrl url = parseUrl(request.url);

#if !defined(CPPHTTPLIB_OPENSSL_SUPPORT)
        if (url.isHttps) {
            throw Error(ErrorKind::Config,
                        "cpp-httplib was built without OpenSSL support; https:// is unavailable. "
                        "Use the libcurl backend for TLS.");
        }
#endif

        httplib::Client client(url.origin.c_str());
        configure(client);

        // cpp-httplib takes the body's Content-Type as a separate argument, so
        // keep it out of the header list or it goes on the wire twice.
        std::string contentType = "application/json";
        Headers::const_iterator given = request.headers.find("Content-Type");
        if (given != request.headers.end()) contentType = given->second;

        httplib::Headers headers;
        for (Headers::const_iterator it = request.headers.begin(); it != request.headers.end(); ++it) {
            if (it != given) headers.emplace(it->first, it->second);
        }
        headers.emplace("Accept", "application/json");

        httplib::Result result = perform(client, request, url.pathAndQuery, headers, contentType);

        if (!result) {
            response.status = 0;
            response.transportError = httplib::to_string(result.error());
            return response;
        }

        response.status = result->status;
        response.body = result->body;
        for (httplib::Headers::const_iterator it = result->headers.begin();
             it != result->headers.end(); ++it) {
            response.headers[it->first] = it->second;
        }
        return response;
    }

    std::string backendName() const override {
        std::ostringstream out;
        out << "cpp-httplib/" << CPPHTTPLIB_VERSION;
#if defined(CPPHTTPLIB_OPENSSL_SUPPORT)
        out << "+tls";
#else
        out << " (no tls)";
#endif
        return out.str();
    }

  private:
    void configure(httplib::Client& client) {
        client.set_connection_timeout(0, options_.connectTimeoutMs * 1000);
        client.set_read_timeout(options_.requestTimeoutMs / 1000,
                                (options_.requestTimeoutMs % 1000) * 1000);
        client.set_write_timeout(options_.requestTimeoutMs / 1000,
                                 (options_.requestTimeoutMs % 1000) * 1000);
        client.set_follow_location(options_.followRedirects);
        client.set_keep_alive(true);

#if defined(CPPHTTPLIB_OPENSSL_SUPPORT)
        client.enable_server_certificate_verification(options_.tls.verifyPeer);
        if (!options_.tls.caBundlePath.empty()) {
            client.set_ca_cert_path(options_.tls.caBundlePath.c_str());
        }
#endif
        if (!options_.proxy.empty()) {
            ParsedUrl proxy = parseUrl(options_.proxy);
            std::size_t colon = proxy.origin.rfind(':');
            std::size_t schemeEnd = proxy.origin.find("://");
            if (colon != std::string::npos && colon > schemeEnd + 3) {
                std::string host = proxy.origin.substr(schemeEnd + 3, colon - schemeEnd - 3);
                int port = std::atoi(proxy.origin.c_str() + colon + 1);
                client.set_proxy(host.c_str(), port);
            }
        }
    }

    static httplib::Result perform(httplib::Client& client, const HttpRequest& request,
                                   const std::string& path, const httplib::Headers& headers,
                                   const std::string& contentType) {
        if (request.method == "GET")    return client.Get(path.c_str(), headers);
        if (request.method == "HEAD")   return client.Head(path.c_str(), headers);
        if (request.method == "DELETE") return client.Delete(path.c_str(), headers);
        if (request.method == "POST")
            return client.Post(path.c_str(), headers, request.body, contentType.c_str());
        if (request.method == "PUT")
            return client.Put(path.c_str(), headers, request.body, contentType.c_str());
        if (request.method == "PATCH")
            return client.Patch(path.c_str(), headers, request.body, contentType.c_str());

        // Vault's LIST verb, and anything else, go through the generic path.
        httplib::Request raw;
        raw.method = request.method;
        raw.path = path;
        raw.headers = headers;
        raw.body = request.body;
        if (!request.body.empty()) raw.set_header("Content-Type", contentType);
        return client.send(raw);
    }

    HttpOptions options_;
};

}  // namespace

std::unique_ptr<HttpClient> makeHttplibHttpClient(const HttpOptions& options) {
    return std::unique_ptr<HttpClient>(new HttplibHttpClient(options));
}

}  // namespace vault

#endif  // VAULT_WITH_HTTPLIB
