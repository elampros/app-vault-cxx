// End-to-end AppRole + KV v2 walkthrough against a real Vault.
//
//   export VAULT_ADDR=http://127.0.0.1:8200
//   export VAULT_ROLE_ID=$(...)      # see docker/bootstrap.sh
//   export VAULT_SECRET_ID_FILE=/run/secrets/secret_id
//   ./kv_demo app/payments
#include <cstdlib>
#include <iostream>
#include <map>
#include <string>

#include "vault/client.hpp"

namespace {

void printSecret(const vault::Secret& secret) {
    std::cout << "  version    : " << secret.metadata().version << "\n"
              << "  created    : " << secret.metadata().createdTime << "\n"
              << "  fields     : ";
    const std::map<std::string, vault::SecureString>& data = secret.data();
    for (std::map<std::string, vault::SecureString>::const_iterator it = data.begin();
         it != data.end(); ++it) {
        if (it != data.begin()) std::cout << ", ";
        // Print the key and the value's length only. A demo that echoes
        // secrets to a terminal is a demo that teaches the wrong habit.
        std::cout << it->first << "(" << it->second.size() << "B)";
    }
    std::cout << "\n";
}

}  // namespace

int main(int argc, char** argv) {
    const std::string path = argc > 1 ? argv[1] : "app/demo";

    try {
        vault::Config config = vault::Config::fromEnvironment();
        std::cout << "Vault      : " << config.address << "\n"
                  << "KV mount   : " << config.kvMount << "\n";

        std::unique_ptr<vault::AuthMethod> auth = vault::AppRoleAuth::fromEnvironment();
        std::cout << "Auth       : " << auth->describe() << "\n";

        vault::Client client(config, std::move(auth));

        if (!client.isHealthy()) {
            std::cerr << "Vault is not healthy (sealed, standby or uninitialised)\n";
            return 2;
        }

        client.authenticate();
        vault::TokenInfo info = client.lookupSelf();
        std::cout << "Token      : accessor=" << info.accessor.reveal() << " ttl=" << info.ttlSec
                  << "s renewable=" << (info.renewable ? "yes" : "no") << "\n"
                  << "Policies   : ";
        for (std::size_t i = 0; i < info.policies.size(); ++i) {
            std::cout << (i ? ", " : "") << info.policies[i];
        }
        std::cout << "\n\n";

        std::cout << "-- write " << path << "\n";
        std::map<std::string, std::string> data;
        data["api_key"] = "demo-key-do-not-use";
        data["endpoint"] = "https://payments.example.com";
        int version = client.kvPut(path, data);
        std::cout << "  wrote version " << version << "\n\n";

        std::cout << "-- read " << path << "\n";
        vault::Optional<vault::Secret> secret = client.kvGet(path);
        if (!secret) {
            std::cerr << "  unexpectedly absent\n";
            return 3;
        }
        printSecret(*secret);

        std::cout << "\n-- merge one field\n";
        std::map<std::string, std::string> patch;
        patch["endpoint"] = "https://payments-eu.example.com";
        std::cout << "  now at version " << client.kvPatch(path, patch) << "\n";

        std::cout << "\n-- read a missing path\n";
        vault::Optional<vault::Secret> missing = client.kvGet(path + "/definitely-not-here");
        std::cout << "  present: " << (missing ? "yes" : "no") << "  (expected: no)\n";

        std::cout << "\n-- list\n";
        std::vector<std::string> keys = client.kvList("app");
        for (std::size_t i = 0; i < keys.size(); ++i) std::cout << "  " << keys[i] << "\n";

        std::cout << "\n-- clean up\n";
        client.kvDeleteMetadata(path);
        std::cout << "  deleted " << path << " and its history\n";

        client.revokeSelf();
        std::cout << "  revoked our own token\n";
        return 0;

    } catch (const vault::Error& error) {
        std::cerr << "\nFAILED [" << vault::toString(error.kind()) << "] " << error.what() << "\n";
        return 1;
    }
}
