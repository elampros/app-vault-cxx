#include "vault/client.hpp"

#include <sstream>

#include "transport.hpp"
#include "vault/error.hpp"

namespace vault {
namespace {

/// Strips leading and trailing slashes so callers may pass "a/b", "/a/b" or
/// "a/b/" and get the same request.
std::string normalisePath(const std::string& path) {
    std::string out = path;
    while (!out.empty() && out[0] == '/') out.erase(0, 1);
    while (!out.empty() && out[out.size() - 1] == '/') out.erase(out.size() - 1);
    return out;
}

/// KV v2 puts an extra segment in the URL: secret/data/foo, secret/metadata/foo.
std::string kvPath(const std::string& mount, const char* segment, const std::string& path) {
    return normalisePath(mount) + "/" + segment + "/" + normalisePath(path);
}

Secret parseKvSecret(const nlohmann::json& response) {
    nlohmann::json::const_iterator outer = response.find("data");
    if (outer == response.end() || !outer->is_object()) {
        throw Error(ErrorKind::Json, "KV v2 read: response had no 'data' object");
    }
    // KV v2 nests twice: data.data holds the fields, data.metadata the version.
    nlohmann::json::const_iterator fields = outer->find("data");
    if (fields == outer->end() || !fields->is_object()) {
        throw Error(ErrorKind::Json,
                    "KV v2 read: no 'data.data' object -- is this mount actually KV v2?");
    }

    Secret secret;
    for (nlohmann::json::const_iterator it = fields->begin(); it != fields->end(); ++it) {
        // Non-string values (numbers, bools, nested objects) are kept as their
        // JSON text, so no field is silently dropped.
        std::string value = it->is_string() ? it->get<std::string>() : it->dump();
        secret.data()[it.key()] = SecureString(value);
        secureZero(&value[0], value.size());
    }

    nlohmann::json::const_iterator meta = outer->find("metadata");
    if (meta != outer->end() && meta->is_object()) {
        secret.metadata().version = static_cast<int>(jsonLong(*meta, "version"));
        secret.metadata().destroyed = jsonBool(*meta, "destroyed");
        secret.metadata().createdTime = jsonString(*meta, "created_time");
        secret.metadata().deletionTime = jsonString(*meta, "deletion_time");
    }
    return secret;
}

}  // namespace

class Client::Impl {
  public:
    Impl(const Config& configIn, std::unique_ptr<AuthMethod> authIn,
         std::unique_ptr<HttpClient> httpIn)
        : config(configIn),
          auth(std::move(authIn)),
          ownedHttp(std::move(httpIn)),
          transport(this->config, ownedHttp.get()) {
        config.validate();
        if (auth == nullptr) {
            throw Error(ErrorKind::Config, "Client requires an AuthMethod");
        }
        if (ownedHttp == nullptr) {
            throw Error(ErrorKind::Config, "Client requires an HttpClient");
        }
    }

    /// Logs in on first use, and renews when the lease is running low.
    const SecureString& token() {
        if (current.empty()) {
            current = auth->login(transport);
        } else if (current.needsRenewal(config.renewThreshold)) {
            renew();
        }
        return current.clientToken;
    }

    bool renew() {
        if (current.empty() || !current.renewable) return false;
        try {
            Transport::Outcome outcome =
                transport.call("POST", "auth/token/renew-self", "{}", &current.clientToken);
            nlohmann::json::const_iterator authBlock = outcome.json.find("auth");
            if (authBlock != outcome.json.end() && authBlock->is_object()) {
                current.leaseDurationSec = jsonLong(*authBlock, "lease_duration");
                current.renewable = jsonBool(*authBlock, "renewable", current.renewable);
                current.obtainedAt = std::chrono::steady_clock::now();
            }
            return true;
        } catch (const Error& error) {
            // The token may have hit its max_ttl, or been revoked outright.
            // Either way a fresh login is the right recovery, not a failure.
            if (error.kind() == ErrorKind::Unauthorized ||
                error.kind() == ErrorKind::PermissionDenied ||
                error.kind() == ErrorKind::BadRequest) {
                current = auth->login(transport);
                return true;
            }
            throw;
        }
    }

    /// Runs `operation`, and on a 403/401 logs in afresh and tries once more --
    /// the common case being a token that expired between two calls.
    template <typename Operation>
    typename Operation::result_type withReauth(Operation operation) {
        try {
            return operation(token());
        } catch (const Error& error) {
            if (error.kind() != ErrorKind::Unauthorized &&
                error.kind() != ErrorKind::PermissionDenied) {
                throw;
            }
            current = auth->login(transport);
            return operation(current.clientToken);
        }
    }

    Config config;
    std::unique_ptr<AuthMethod> auth;
    std::unique_ptr<HttpClient> ownedHttp;
    Transport transport;
    AuthToken current;
};

namespace {

/// Small functor so withReauth() can retry an arbitrary call. A lambda would
/// do in C++14, but C++11 lambdas have no result_type to deduce.
struct JsonCall {
    typedef Transport::Outcome result_type;

    Transport* transport;
    std::string method;
    std::string path;
    std::string body;
    bool allowNotFound;

    result_type operator()(const SecureString& token) const {
        return transport->call(method, path, body, &token, allowNotFound);
    }
};

JsonCall makeCall(Transport& transport, const std::string& method, const std::string& path,
                  const std::string& body = std::string(), bool allowNotFound = false) {
    JsonCall call;
    call.transport = &transport;
    call.method = method;
    call.path = path;
    call.body = body;
    call.allowNotFound = allowNotFound;
    return call;
}

}  // namespace

Client::Client(const Config& config, std::unique_ptr<AuthMethod> auth)
    : impl_(new Impl(config, std::move(auth), makeHttpClient(config.http, config.backend))) {}

Client::Client(const Config& config, std::unique_ptr<AuthMethod> auth,
               std::unique_ptr<HttpClient> http)
    : impl_(new Impl(config, std::move(auth), std::move(http))) {}

Client::~Client() {}

Client::Client(Client&& other) : impl_(std::move(other.impl_)) {}

Client& Client::operator=(Client&& other) {
    if (this != &other) impl_ = std::move(other.impl_);
    return *this;
}

const Config& Client::config() const { return impl_->config; }

void Client::authenticate() { impl_->current = impl_->auth->login(impl_->transport); }

bool Client::renewIfNeeded() {
    if (impl_->current.empty()) return false;
    if (!impl_->current.needsRenewal(impl_->config.renewThreshold)) return false;
    return impl_->renew();
}

void Client::revokeSelf() {
    if (impl_->current.empty()) return;
    impl_->transport.call("POST", "auth/token/revoke-self", "", &impl_->current.clientToken);
    impl_->current = AuthToken();
}

TokenInfo Client::lookupSelf() {
    Transport::Outcome outcome =
        impl_->withReauth(makeCall(impl_->transport, "GET", "auth/token/lookup-self"));

    TokenInfo info;
    nlohmann::json::const_iterator data = outcome.json.find("data");
    if (data != outcome.json.end() && data->is_object()) {
        info.accessor = SecureString(jsonString(*data, "accessor"));
        info.policies = jsonStringArray(*data, "policies");
        info.ttlSec = jsonLong(*data, "ttl");
        info.renewable = jsonBool(*data, "renewable");
        info.orphan = jsonBool(*data, "orphan");
        info.displayName = jsonString(*data, "display_name");
        info.entityId = jsonString(*data, "entity_id");
    }
    return info;
}

bool Client::isHealthy() {
    try {
        // sys/health needs no token. It answers 200 when unsealed and active,
        // and 429/472/473/501/503 for the various degraded states.
        impl_->transport.call("GET", "sys/health", "", nullptr);
        return true;
    } catch (const Error&) {
        return false;
    }
}

// ---- KV v2 ---------------------------------------------------------------

Optional<Secret> Client::kvGet(const std::string& path) { return kvGetVersion(path, 0); }

Optional<Secret> Client::kvGetVersion(const std::string& path, int version) {
    std::string url = kvPath(impl_->config.kvMount, "data", path);
    if (version > 0) {
        std::ostringstream query;
        query << url << "?version=" << version;
        url = query.str();
    }

    Transport::Outcome outcome =
        impl_->withReauth(makeCall(impl_->transport, "GET", url, std::string(), true));
    if (outcome.status == 404) return Optional<Secret>();

    Secret secret = parseKvSecret(outcome.json);
    // A soft-deleted version returns 200 with a null data block; treat that as
    // absent rather than as an empty secret.
    if (secret.data().empty() && !secret.metadata().deletionTime.empty()) {
        return Optional<Secret>();
    }
    return Optional<Secret>(secret);
}

int Client::kvPut(const std::string& path, const std::map<std::string, std::string>& data,
                  int casVersion) {
    nlohmann::json body;
    body["data"] = nlohmann::json::object();
    for (std::map<std::string, std::string>::const_iterator it = data.begin(); it != data.end();
         ++it) {
        body["data"][it->first] = it->second;
    }
    if (casVersion >= 0) {
        body["options"]["cas"] = casVersion;
    }
    std::string serialised = body.dump();

    Transport::Outcome outcome = impl_->withReauth(
        makeCall(impl_->transport, "POST", kvPath(impl_->config.kvMount, "data", path), serialised));
    secureZero(&serialised[0], serialised.size());

    nlohmann::json::const_iterator result = outcome.json.find("data");
    if (result == outcome.json.end()) return 0;
    return static_cast<int>(jsonLong(*result, "version"));
}

int Client::kvPatch(const std::string& path, const std::map<std::string, std::string>& data) {
    nlohmann::json body;
    body["data"] = nlohmann::json::object();
    for (std::map<std::string, std::string>::const_iterator it = data.begin(); it != data.end();
         ++it) {
        body["data"][it->first] = it->second;
    }
    std::string serialised = body.dump();

    // PATCH on KV v2 requires a Content-Type of application/merge-patch+json,
    // which the backends set for the PATCH verb.
    Transport::Outcome outcome = impl_->withReauth(makeCall(
        impl_->transport, "PATCH", kvPath(impl_->config.kvMount, "data", path), serialised));
    secureZero(&serialised[0], serialised.size());

    nlohmann::json::const_iterator result = outcome.json.find("data");
    if (result == outcome.json.end()) return 0;
    return static_cast<int>(jsonLong(*result, "version"));
}

std::vector<std::string> Client::kvList(const std::string& path) {
    Transport::Outcome outcome = impl_->withReauth(makeCall(
        impl_->transport, "LIST", kvPath(impl_->config.kvMount, "metadata", path), std::string(),
        true));
    if (outcome.status == 404) return std::vector<std::string>();

    nlohmann::json::const_iterator data = outcome.json.find("data");
    if (data == outcome.json.end()) return std::vector<std::string>();
    return jsonStringArray(*data, "keys");
}

void Client::kvDelete(const std::string& path) {
    impl_->withReauth(
        makeCall(impl_->transport, "DELETE", kvPath(impl_->config.kvMount, "data", path)));
}

void Client::kvDestroy(const std::string& path, const std::vector<int>& versions) {
    if (versions.empty()) {
        throw Error(ErrorKind::Config, "kvDestroy requires at least one version");
    }
    nlohmann::json body;
    body["versions"] = versions;
    impl_->withReauth(makeCall(impl_->transport, "POST",
                               kvPath(impl_->config.kvMount, "destroy", path), body.dump()));
}

void Client::kvDeleteMetadata(const std::string& path) {
    impl_->withReauth(
        makeCall(impl_->transport, "DELETE", kvPath(impl_->config.kvMount, "metadata", path)));
}

std::string Client::rawRequest(const std::string& method, const std::string& path,
                               const std::string& jsonBody) {
    Transport::Outcome outcome =
        impl_->withReauth(makeCall(impl_->transport, method, path, jsonBody));
    return outcome.rawBody;
}

}  // namespace vault
