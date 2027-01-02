// Synthetic test fixture only. Never linked into the management service.
#include "agentguard/storage.hpp"
#include "agentguard/budget.hpp"
#include "security.hpp"
#include "../examples/review_synthetic.hpp"
#include <filesystem>
#include <iostream>
#include <array>
#include <string_view>
namespace {
struct Clock final : agentguard::approval::Clock {
    std::int64_t now_ms() const override { return 1700000000000; }
};
struct Reviewer final : agentguard::approval::ApproverAuthority {
    std::optional<agentguard::policy::Principal> authorize(std::string_view, std::string_view, bool) const override {
        return std::nullopt;
    }
};
struct Settlement final : agentguard::budget::SettlementAuthority {
    bool authorize(std::string_view, std::string_view, agentguard::budget::Outcome, bool) const override {
        return true; // Synthetic fixture only.
    }
};
void populate_demo(agentguard::storage::Store& store) {
    using namespace agentguard;
    auto parsed = policy::PolicySnapshot::parse(R"({"schema_version":1,"policy_version":"demo-v1","rules":[
      {"rule_id":"allow","effect":"allow","principal":{"issuer":"local","subject":"demo-agent"},
       "tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"public"}},
      {"rule_id":"review","effect":"require_approval","principal":{"issuer":"local","subject":"demo-agent"},
       "tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"review"}}]})");
    const auto& policy = std::get<policy::PolicySnapshot>(parsed);
    Clock clock; Reviewer reviewer; Settlement settlement;
    approval::Service approvals(store, clock, reviewer);
    budget::Service budgets(store, clock, settlement,
        {{{{"local","demo-agent"}, 12}}, {{"public",10},{"review",5}}, {"public","review"}});
    approval::Action action{{"local","demo-agent"},"document.read","read",
        {{"document_id","public"}},{{"document_id","public"}},"demo-v1"};
    auto success = budgets.reserve(action, "demo-success", policy);
    budgets.settle(success.id, budget::Outcome::success, "synthetic");
    (void)budgets.reserve(action, "demo-pending", policy);
    action.resources[0].id = "review"; action.arguments[0].second = "review";
    (void)approvals.request(action, "demo-review", policy, 60000);
}
}
int main(int argc, char** argv) {
    bool demo = argc == 3 && std::string_view(argv[1]) == "--demo";
    bool review = argc == 3 && std::string_view(argv[1]) == "--review";
    if ((!demo && !review && argc != 2) || sodium_init() < 0) return 1;
    try {
        if (review) {
            synthetic::review_fixture::Fixture f;
            auto reviewer = f.login("reviewer");
            auto yes = f.propose("https-yes"), no = f.propose("https-no");
            auto a = f.reviews.inspect(reviewer.token, yes, true);
            auto b = f.reviews.inspect(reviewer.token, no, false);
            f.reviews.decide(reviewer.token, a.handle, true);
            {
                auto tx = f.host.store.begin();
                for (int i = 0; i < 130; ++i)
                    tx.append_audit({"00112233445566778899aabbccddeeff",
                        agentguard::storage::AuditKind::decision, agentguard::storage::AuditOutcome::allowed, 123+i});
                tx.commit();
            }
            f.reviews.decide(reviewer.token, b.handle, false);
            std::filesystem::copy_file(f.host.store.path(), argv[2]);
        }
        agentguard::storage::Store store(argv[demo || review ? 2 : 1]);
        {
            auto tx = store.begin();
            tx.put_state("synthetic.secret","synthetic-private-payload");
            for (int i=0; i<130; ++i)
                tx.append_audit({"00112233445566778899aabbccddeeff",
                    agentguard::storage::AuditKind::decision,agentguard::storage::AuditOutcome::allowed,123+i});
            tx.commit();
        }
        if (demo) populate_demo(store);
        std::array<char,crypto_pwhash_STRBYTES> hash{};
        auto password = demo ? agentguard::management::web::random_token() : std::string("synthetic-test-password");
        if (crypto_pwhash_str_alg(hash.data(),password.data(),password.size(),2,65536ULL*1024,
            crypto_pwhash_ALG_ARGON2ID13) != 0) return 2;
        // Demo output is captured by the private launcher, never sent to the terminal.
        if (demo) std::cout << agentguard::management::web::Json{
            {"password",password},{"verifier",hash.data()}}.dump();
        else std::cout << hash.data();
        sodium_memzero(password.data(),password.size());
        sodium_memzero(hash.data(),hash.size());
        return 0;
    } catch (...) { return 3; }
}
