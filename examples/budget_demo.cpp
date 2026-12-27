#include "agentguard/budget.hpp"

#include <iostream>
#include <variant>

namespace {
using namespace agentguard;
struct Clock final : approval::Clock {
    std::int64_t now_ms() const override { return 1000; }
};
struct Authority final : budget::SettlementAuthority {
    bool authorize(std::string_view proof, std::string_view, budget::Outcome, bool) const override {
        return proof == "synthetic-demo-only";
    }
};
}
int main(int argc, char** argv) {
    using namespace agentguard;
    if (argc != 2) {
        std::cerr << "Provide an absolute database path in a new private directory.\n";
        return 2;
    }
    try {
        auto parsed = policy::PolicySnapshot::parse(R"({
          "schema_version":1,"policy_version":"demo-v1","rules":[
            {"rule_id":"allow","effect":"allow","principal":{"issuer":"demo","subject":"agent"},
             "tool_id":"document.write","action_id":"write","resource":{"type":"document_id","id":"doc1"}}
          ]})");
        const auto& policy = std::get<policy::PolicySnapshot>(parsed);
        const approval::Action action{{"demo", "agent"}, "document.write", "write",
            {{"document_id", "doc1"}}, {{"document_id", "doc1"}, {"content", "synthetic"}}, "demo-v1"};
        const budget::Configuration config{{{{"demo", "agent"}, 2}}, {{"doc1", 2}}, {"doc1"}};
        Clock clock;
        Authority authority;
        {
            storage::Store store(argv[1]);
            budget::Service service(store, clock, authority, config);
            auto a = service.reserve(action, "one", policy);
            std::cout << "Authorized request; reserved one unit.\n";
            service.settle(a.id, budget::Outcome::success, "synthetic-demo-only");
            std::cout << "Confirmed success: spent 1, reserved 0.\n";
            auto b = service.reserve(action, "two", policy);
            std::cout << "Second reservation reaches the limit.\n";
            try { (void)service.reserve(action, "three", policy); return 1; }
            catch (const budget::Error& e) {
                if (e.code() != budget::ErrorCode::exhausted) throw;
                std::cout << "Additional request rejected: budget exhausted.\n";
            }
            service.settle(b.id, budget::Outcome::no_effect, "synthetic-demo-only");
            std::cout << "Confirmed no effect releases one unit.\n";
            auto c = service.reserve(action, "three", policy);
            service.settle(c.id, budget::Outcome::uncertain, "synthetic-demo-only");
            std::cout << "Uncertain outcome retains one reserved unit.\n";
            try { (void)service.reserve(action, "one", policy); return 1; }
            catch (const budget::Error& e) {
                if (e.code() != budget::ErrorCode::replay) throw;
                std::cout << "Replayed request rejected.\n";
            }
            auto invalid = action;
            invalid.arguments[1].second = std::string(65537, 'x');
            try { (void)service.reserve(invalid, "invalid", policy); return 1; }
            catch (const budget::Error& e) {
                if (e.code() != budget::ErrorCode::data_rejected) throw;
                std::cout << "Oversized payload rejected.\n";
            }
        }
        storage::Store reopened(argv[1]);
        budget::Service service(reopened, clock, authority, config);
        const auto balance = service.document_balance("doc1");
        std::cout << "Reopened database: spent " << balance.spent << ", reserved " << balance.reserved << ".\n";
        return balance.spent == 1 && balance.reserved == 1 ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << "Demo failed: " << e.what() << '\n';
        return 1;
    }
}
