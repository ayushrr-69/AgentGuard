#include "agentguard/publication.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace agentguard;
struct Clock final : approval::Clock {
    std::int64_t now_ms() const override { return 1700000000000LL; }
};
struct Publisher final : publication::PublisherAuthority {
    std::optional<policy::Principal> authorize(std::string_view proof, std::string_view version,
        std::string_view digest, std::string_view) const override {
        if (proof == "synthetic-publish" && !version.empty() && digest.size() == 64)
            return policy::Principal{"synthetic", "publisher"};
        return {};
    }
};
struct Gateway final : publication::ActivationAuthority {
    bool authorize(std::string_view proof, const policy::Principal& gateway, std::uint64_t generation, std::string_view incarnation,
                   std::string_view version, std::string_view digest) const override {
        return proof == "synthetic-ack" && gateway == policy::Principal{"synthetic", "gateway"} &&
               generation > 0 && incarnation.size() == 64 && !version.empty() && digest.size() == 64;
    }
};
struct Directory {
    std::string path;
    Directory() {
        auto pattern = (std::filesystem::temp_directory_path() / "agentguard-policy-demo-XXXXXX").string();
        if (!::mkdtemp(pattern.data())) throw std::runtime_error("private fixture unavailable");
        path = pattern;
    }
    ~Directory() { std::error_code ec; std::filesystem::remove_all(path, ec); }
};
std::string json(std::string_view version, std::string_view effect) {
    return R"({"schema_version":1,"policy_version":")" + std::string(version) +
        R"(","rules":[{"rule_id":"read","effect":")" + std::string(effect) +
        R"(","principal":{"issuer":"local","subject":"agent"},"tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"doc"}}]})";
}
void require(bool value) { if (!value) throw std::runtime_error("demo verification failed"); }
}
int main() {
    try {
        Directory fixture; Clock clock; Publisher publisher; Gateway gateway;
        const auto path = fixture.path + "/ledger.db";
        {
            storage::Store store(path); publication::Service service(store, clock, publisher);
            auto validation = service.validate(json("v1", "allow"));
            require(validation.added == 1);
            std::cout << "Validated v1, one added rule\n";
            auto published = service.publish(json("v1", "allow"), "", "synthetic-publish");
            std::cout << "Published v1, awaiting activation\n";
            try { (void)service.publish(json("v1", "deny"), "v1", "synthetic-publish"); return 1; }
            catch (const publication::Error& e) { require(e.code() == publication::ErrorCode::version_conflict); }
            std::cout << "Conflicting version rejected\n";
            try { (void)service.publish(json("v2", "deny"), "", "synthetic-publish"); return 1; }
            catch (const publication::Error& e) { require(e.code() == publication::ErrorCode::conflict); }
            std::cout << "Stale expected version rejected\n";
            publication::Activation activation({"synthetic", "gateway"}, gateway);
            auto generation = activation.stage(published);
            require(!activation.acquire());
            activation.acknowledge(generation, "synthetic-ack");
            require(activation.acquire().has_value());
            std::cout << "Synthetic gateway acknowledged v1\n";
        }
        {
            storage::Store store(path); publication::Service service(store, clock, publisher);
            auto current = service.current(); require(current && current->snapshot().version() == "v1");
            publication::Activation restarted({"synthetic", "gateway"}, gateway);
            require(!restarted.acquire());
            std::cout << "Restart recovered published v1; activation unacknowledged\n";
        }
        return 0;
    } catch (...) { std::cerr << "Synthetic publication demonstration failed\n"; return 1; }
}
