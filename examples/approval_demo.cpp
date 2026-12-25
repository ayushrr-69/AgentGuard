#include "agentguard/approval.hpp"

#include <iostream>
#include <variant>

namespace {
using namespace agentguard;
// Synthetic adapters for this local demonstration only.
struct DemoClock final : approval::Clock {
    std::int64_t now_ms() const override { return 1000; }
};
struct DemoAuthority final : approval::ApproverAuthority {
    std::optional<policy::Principal> authorize(std::string_view proof, std::string_view, bool) const override {
        if (proof == "demo-only-proof") return policy::Principal{"demo", "reviewer"};
        return {};
    }
};
}
int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "Provide an absolute database path in a new private directory.\n";
        return 2;
    }
    try {
        const auto parsed = policy::PolicySnapshot::parse(R"({
          "schema_version":1,"policy_version":"demo-v1","rules":[
            {"rule_id":"review","effect":"require_approval",
             "principal":{"issuer":"demo","subject":"agent"},
             "tool_id":"document.write","action_id":"write",
             "resource":{"type":"document_id","id":"doc1"}}
          ]})");
        const auto& snapshot = std::get<policy::PolicySnapshot>(parsed);
        storage::Store store(argv[1]);
        DemoClock clock;
        DemoAuthority authority;
        approval::Service service(store, clock, authority);
        const approval::Action action{{"demo", "agent"}, "document.write", "write",
            {{"document_id", "doc1"}}, {{"document_id", "doc1"}, {"content", "synthetic"}}, "demo-v1"};
        const auto id = service.request(action, "demo-request", snapshot, 60000);
        std::cout << "Created pending approval.\n";
        service.decide(id, true, "demo-only-proof");
        std::cout << "Synthetic reviewer approved.\n";
        service.consume(id, "demo-request", action, snapshot);
        std::cout << "Claim committed with an audit event. No tool was dispatched.\n";
        try {
            service.consume(id, "demo-request", action, snapshot);
            return 1;
        } catch (const approval::Error& e) {
            if (e.code() != approval::ErrorCode::replay) throw;
            std::cout << "Repeated claim rejected as replay.\n";
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Demo failed: " << e.what() << '\n';
        return 1;
    }
}
