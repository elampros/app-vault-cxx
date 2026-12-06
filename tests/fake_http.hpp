#ifndef VAULT_TESTS_FAKE_HTTP_HPP
#define VAULT_TESTS_FAKE_HTTP_HPP

#include <deque>
#include <string>
#include <vector>

#include "vault/http.hpp"

/// An HttpClient that answers from a script instead of a socket. Every request
/// is recorded, so a test can assert on the method, URL, headers and body the
/// library actually produced -- which is where most Vault bugs live.
class FakeHttpClient : public vault::HttpClient {
  public:
    struct Exchange {
        vault::HttpRequest request;
        vault::HttpResponse response;
    };

    /// Queues a JSON response. Responses are returned in the order queued.
    FakeHttpClient& reply(int status, const std::string& body) {
        vault::HttpResponse response;
        response.status = status;
        response.body = body;
        response.headers["Content-Type"] = "application/json";
        scripted_.push_back(response);
        return *this;
    }

    /// Queues a network failure (status 0).
    FakeHttpClient& replyTransportError(const std::string& message) {
        vault::HttpResponse response;
        response.status = 0;
        response.transportError = message;
        scripted_.push_back(response);
        return *this;
    }

    vault::HttpResponse send(const vault::HttpRequest& request) override {
        vault::HttpResponse response;
        if (scripted_.empty()) {
            // Surface an over-call as a distinctive status rather than a crash,
            // so the failing assertion names the real problem.
            response.status = 599;
            response.body = "{\"errors\":[\"FakeHttpClient: no scripted response left\"]}";
        } else {
            response = scripted_.front();
            scripted_.pop_front();
        }
        Exchange exchange;
        exchange.request = request;
        exchange.response = response;
        history_.push_back(exchange);
        return response;
    }

    std::string backendName() const override { return "fake"; }

    std::size_t callCount() const { return history_.size(); }
    bool exhausted() const { return scripted_.empty(); }

    const vault::HttpRequest& request(std::size_t index) const { return history_.at(index).request; }
    const vault::HttpRequest& lastRequest() const { return history_.back().request; }

    /// Header value, or empty string when absent.
    static std::string header(const vault::HttpRequest& request, const std::string& name) {
        vault::Headers::const_iterator it = request.headers.find(name);
        return it == request.headers.end() ? std::string() : it->second;
    }

  private:
    std::deque<vault::HttpResponse> scripted_;
    std::vector<Exchange> history_;
};

/// Canonical AppRole login response, as Vault 1.x sends it.
inline std::string approleLoginJson(const char* token = "hvs.CAESIFAKE",
                                    long leaseSeconds = 3600, bool renewable = true) {
    std::string json =
        "{\"auth\":{\"client_token\":\"";
    json += token;
    json += "\",\"accessor\":\"acc-1234\",\"token_policies\":[\"default\",\"app-read\"],";
    json += "\"renewable\":";
    json += renewable ? "true" : "false";
    json += ",\"lease_duration\":";
    json += std::to_string(leaseSeconds);
    json += "}}";
    return json;
}

#endif  // VAULT_TESTS_FAKE_HTTP_HPP
