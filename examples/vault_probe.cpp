// Reports which HTTP backends this build has, and whether Vault answers.
// Useful as the first thing to run when something is misconfigured.
#include <iostream>

#include "vault/client.hpp"
#include "vault/version.hpp"

int main() {
    std::cout << "app-vault-cxx " << vault::version();
    if (!vault::versionMatches()) {
        std::cout << "  (WARNING: linked library is " << vault::linkedVersion() << ")";
    }
    std::cout << "\n\nbackends:\n"
              << "  libcurl      : " << (vault::isBackendAvailable(vault::HttpBackend::Curl) ? "yes" : "no")
              << "\n"
              << "  cpp-httplib  : "
              << (vault::isBackendAvailable(vault::HttpBackend::Httplib) ? "yes" : "no") << "\n";

    try {
        vault::Config config = vault::Config::fromEnvironment();
        config.validate();
        std::cout << "\naddress        : " << config.address << "\n"
                  << "namespace      : " << (config.vaultNamespace.empty() ? "(none)" : config.vaultNamespace)
                  << "\n"
                  << "verify TLS     : " << (config.http.tls.verifyPeer ? "yes" : "NO -- dev only")
                  << "\n";

        std::unique_ptr<vault::HttpClient> http = vault::makeHttpClient(config.http, config.backend);
        std::cout << "active backend : " << http->backendName() << "\n";

        vault::HttpRequest request;
        request.method = "GET";
        request.url = config.address + "/v1/sys/health";
        vault::HttpResponse response = http->send(request);

        if (!response.reachedServer()) {
            std::cout << "sys/health     : unreachable -- " << response.transportError << "\n";
            return 1;
        }
        std::cout << "sys/health     : HTTP " << response.status << "\n" << response.body << "\n";
        return 0;

    } catch (const vault::Error& error) {
        std::cerr << "\nFAILED " << error.what() << "\n";
        return 1;
    }
}
