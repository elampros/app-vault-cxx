#ifndef VAULT_HTTP_HPP
#define VAULT_HTTP_HPP

#include <map>
#include <memory>
#include <string>

namespace vault {

/// Case-insensitive header bag -- HTTP header names are not case-sensitive,
/// and Vault's responses do not promise a particular casing.
struct CaseInsensitiveLess {
    bool operator()(const std::string& a, const std::string& b) const;
};
typedef std::map<std::string, std::string, CaseInsensitiveLess> Headers;

struct HttpRequest {
    std::string method;  ///< GET, PUT, POST, DELETE, or Vault's LIST
    std::string url;
    Headers headers;
    std::string body;
};

struct HttpResponse {
    int status;           ///< 0 means the request never completed
    Headers headers;
    std::string body;
    std::string transportError;  ///< non-empty iff status == 0

    HttpResponse() : status(0) {}
    bool reachedServer() const { return status != 0; }
};

struct TlsOptions {
    bool verifyPeer;          ///< leave true outside of a dev server
    bool verifyHostname;
    std::string caBundlePath; ///< PEM file with the CA that signed Vault's cert
    std::string caDirPath;
    std::string clientCertPath;  ///< for the cert auth method / mTLS
    std::string clientKeyPath;

    TlsOptions() : verifyPeer(true), verifyHostname(true) {}
};

struct HttpOptions {
    long connectTimeoutMs;
    long requestTimeoutMs;
    bool followRedirects;  ///< Vault answers 307 when you hit a standby node
    int maxRedirects;
    std::string proxy;     ///< empty means honour the environment
    TlsOptions tls;

    HttpOptions()
        : connectTimeoutMs(5000),
          requestTimeoutMs(30000),
          followRedirects(true),
          maxRedirects(3) {}
};

/// The seam this library is built around: everything above it is pure logic, so
/// tests drive the client through a fake transport and never touch a socket.
class HttpClient {
  public:
    virtual ~HttpClient() {}

    /// Must not throw for network failure -- report it in
    /// HttpResponse::transportError with status 0.
    virtual HttpResponse send(const HttpRequest& request) = 0;

    /// For logs and error messages, e.g. "libcurl/8.5.0".
    virtual std::string backendName() const = 0;
};

/// Which backend a factory should build.
enum class HttpBackend {
    Default,  ///< libcurl when compiled in, otherwise cpp-httplib
    Curl,
    Httplib
};

/// Throws Error(ErrorKind::Config) when the requested backend was not compiled
/// in. Check with isBackendAvailable() first if you want to degrade gracefully.
std::unique_ptr<HttpClient> makeHttpClient(const HttpOptions& options,
                                           HttpBackend backend = HttpBackend::Default);

bool isBackendAvailable(HttpBackend backend);

}  // namespace vault

#endif  // VAULT_HTTP_HPP
