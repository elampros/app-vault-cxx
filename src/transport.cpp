#include "transport.hpp"

#include <chrono>
#include <cstdlib>
#include <random>
#include <thread>

#include "vault/error.hpp"

namespace vault {
namespace {

bool isSuccess(int status) { return status >= 200 && status < 300; }

bool shouldRetry(const HttpResponse& response, const RetryPolicy& policy) {
    if (!response.reachedServer()) return policy.retryOnTransportError;
    // 429 rate limit, 5xx server trouble, 503 sealed/standby: all transient.
    return response.status == 429 || response.status >= 500;
}

/// Full-jitter exponential backoff: delay = random(0, min(cap, base * 2^n)).
/// Jitter matters because many processes restarting at once would otherwise
/// retry in lockstep and keep a recovering Vault down.
long backoffDelayMs(int attempt, const RetryPolicy& policy, std::mt19937& rng) {
    long exponential = policy.baseDelayMs;
    for (int i = 0; i < attempt && exponential < policy.maxDelayMs; ++i) exponential *= 2;
    if (exponential > policy.maxDelayMs) exponential = policy.maxDelayMs;
    std::uniform_int_distribution<long> jitter(exponential / 2, exponential);
    return jitter(rng);
}

}  // namespace

std::vector<std::string> extractVaultErrors(const std::string& body) {
    std::vector<std::string> errors;
    if (body.empty()) return errors;
    nlohmann::json parsed = nlohmann::json::parse(body, nullptr, /*allow_exceptions=*/false);
    if (parsed.is_discarded() || !parsed.is_object()) return errors;

    nlohmann::json::const_iterator it = parsed.find("errors");
    if (it != parsed.end() && it->is_array()) {
        for (nlohmann::json::const_iterator e = it->begin(); e != it->end(); ++e) {
            if (e->is_string()) errors.push_back(e->get<std::string>());
        }
    }
    return errors;
}

std::string jsonString(const nlohmann::json& object, const char* key, const std::string& fallback) {
    if (!object.is_object()) return fallback;
    nlohmann::json::const_iterator it = object.find(key);
    if (it == object.end() || !it->is_string()) return fallback;
    return it->get<std::string>();
}

long jsonLong(const nlohmann::json& object, const char* key, long fallback) {
    if (!object.is_object()) return fallback;
    nlohmann::json::const_iterator it = object.find(key);
    if (it == object.end()) return fallback;
    if (it->is_number_integer() || it->is_number_unsigned()) return it->get<long>();
    if (it->is_number_float()) return static_cast<long>(it->get<double>());
    // Vault sometimes renders durations as strings ("768h", "3600").
    if (it->is_string()) return std::atol(it->get<std::string>().c_str());
    return fallback;
}

bool jsonBool(const nlohmann::json& object, const char* key, bool fallback) {
    if (!object.is_object()) return fallback;
    nlohmann::json::const_iterator it = object.find(key);
    if (it == object.end() || !it->is_boolean()) return fallback;
    return it->get<bool>();
}

std::vector<std::string> jsonStringArray(const nlohmann::json& object, const char* key) {
    std::vector<std::string> values;
    if (!object.is_object()) return values;
    nlohmann::json::const_iterator it = object.find(key);
    if (it == object.end() || !it->is_array()) return values;
    for (nlohmann::json::const_iterator e = it->begin(); e != it->end(); ++e) {
        if (e->is_string()) values.push_back(e->get<std::string>());
    }
    return values;
}

Transport::Transport(const Config& config, HttpClient* http)
    : config_(config), http_(http), retrySeed_(std::random_device()()) {}

std::string Transport::buildUrl(const std::string& path) const {
    std::string trimmed = path;
    while (!trimmed.empty() && trimmed[0] == '/') trimmed.erase(0, 1);
    return config_.address + "/v1/" + trimmed;
}

HttpResponse Transport::sendWithRetry(const HttpRequest& request) {
    std::mt19937 rng(retrySeed_);
    HttpResponse response;

    for (int attempt = 0; attempt < config_.retry.maxAttempts; ++attempt) {
        if (attempt > 0) {
            long delay = backoffDelayMs(attempt - 1, config_.retry, rng);
            std::this_thread::sleep_for(std::chrono::milliseconds(delay));
        }
        response = http_->send(request);
        if (!shouldRetry(response, config_.retry)) return response;
    }
    return response;
}

Transport::Outcome Transport::call(const std::string& method, const std::string& path,
                                   const std::string& body, const SecureString* token,
                                   bool allowNotFound) {
    HttpRequest request;
    request.method = method;
    request.url = buildUrl(path);
    request.body = body;

    if (token != nullptr && !token->empty()) {
        request.headers["X-Vault-Token"] = token->reveal();
    }
    if (!config_.vaultNamespace.empty()) {
        request.headers["X-Vault-Namespace"] = config_.vaultNamespace;
    }
    if (!body.empty()) {
        // KV v2's PATCH endpoint rejects plain application/json with a 415.
        request.headers["Content-Type"] =
            method == "PATCH" ? "application/merge-patch+json" : "application/json";
    }
    request.headers["X-Vault-Request"] = "true";

    HttpResponse response = sendWithRetry(request);

    // Do not let the token linger in the request object's heap buffer.
    Headers::iterator tokenHeader = request.headers.find("X-Vault-Token");
    if (tokenHeader != request.headers.end()) {
        secureZero(&tokenHeader->second[0], tokenHeader->second.size());
    }

    if (!response.reachedServer()) {
        throw Error(ErrorKind::Transport, method + " " + path + ": " + response.transportError);
    }

    Outcome outcome;
    outcome.status = response.status;
    outcome.rawBody = response.body;

    if (response.status == 404 && allowNotFound) return outcome;

    if (!isSuccess(response.status)) {
        throw errorFromStatus(response.status, method + " " + path,
                              extractVaultErrors(response.body));
    }

    if (!response.body.empty()) {
        outcome.json = nlohmann::json::parse(response.body, nullptr, /*allow_exceptions=*/false);
        if (outcome.json.is_discarded()) {
            throw Error(ErrorKind::Json, method + " " + path + ": response body was not valid JSON",
                        response.status);
        }
    }
    return outcome;
}

}  // namespace vault
