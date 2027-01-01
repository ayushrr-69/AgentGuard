#pragma once
// Synthetic-only review fixture. Never use its passwords or authorities in deployment.
#include "durable_synthetic.hpp"
#include "agentguard/review.hpp"
#include "security.hpp"
#include <array>
#include <atomic>

namespace synthetic::review_fixture {
struct Publisher final : publication::PublisherAuthority {
    std::optional<policy::Principal> authorize(std::string_view proof, std::string_view,
        std::string_view, std::string_view) const override {
        if (proof == "synthetic-publish") return policy::Principal{"host", "publisher"};
        return {};
    }
};
struct Gateway final : publication::ActivationAuthority {
    bool authorize(std::string_view proof, const policy::Principal& gateway, std::uint64_t,
                   std::string_view incarnation, std::string_view, std::string_view digest) const override {
        return proof == "synthetic-ack" && gateway == policy::Principal{"host", "gateway"} &&
               incarnation.size() == 64 && digest.size() == 64;
    }
};
inline std::string policy_text(const std::string& version) {
    return R"({"schema_version":1,"policy_version":")" + version +
        R"(","rules":[{"rule_id":"agent","effect":"require_approval","principal":{"issuer":"demo","subject":"agent"},"tool_id":"document.write","action_id":"write","resource":{"type":"document_id","id":"doc2"}},{"rule_id":"self","effect":"require_approval","principal":{"issuer":"operator","subject":"reviewer"},"tool_id":"document.write","action_id":"write","resource":{"type":"document_id","id":"doc2"}}]})";
}
inline std::string verifier() {
    std::array<char, crypto_pwhash_STRBYTES> hash{};
    if (sodium_init() < 0 || crypto_pwhash_str_alg(hash.data(), "synthetic", 9, 2, 65536ULL * 1024,
                                                  crypto_pwhash_ALG_ARGON2ID13) != 0)
        throw std::runtime_error("synthetic verifier unavailable");
    return hash.data();
}
struct Fixture {
    Directory dir;
    Host host{dir.path};
    Publisher publisher;
    Gateway gateway_authority;
    publication::Service publications{host.store, host.clock, publisher};
    publication::Activation activation{{"host", "gateway"}, gateway_authority};
    std::atomic<std::int64_t> session_time{1000};
    std::string password_hash = verifier();
    management::web::Authority sessions{{
        {"reviewer", password_hash, {false, true, false, false, true, false}},
        {"reviewer2", password_hash, {false, true, false, false, true, false}},
        {"reader", password_hash, {false, true, false, false, false, false}},
        {"publisher", password_hash, {false, false, false, false, false, true}}
    }, [this] { return session_time.load(); }};
    review::Service reviews{sessions, activation, host.approvals, host.clock};
    Fixture() {
        host.stop();
        auto p = publications.publish(policy_text("v1"), "", "synthetic-publish");
        auto generation = activation.stage(p);
        activation.acknowledge(generation, "synthetic-ack");
        host.gateway = std::make_unique<durable::Gateway>(host.store, host.budgets, host.approvals,
            host.auth, *activation.acquire(), host.executor, nullptr, nullptr,
            std::shared_ptr<const policy::Admission>(&activation, [](const policy::Admission*) {}));
    }
    management::web::Issued login(const std::string& id) {
        auto pre = sessions.prelogin();
        auto result = sessions.login(pre.token, pre.csrf, id, "synthetic", "local", {});
        if (!result) throw std::runtime_error("synthetic login failed");
        return *result;
    }
    static approval::Action action(std::string content = "synthetic:changed") {
        return {{"demo", "agent"}, "document.write", "write", {{"document_id", "doc2"}},
            {{"document_id", "doc2"}, {"content", std::move(content)}}, "v1"};
    }
    std::string propose(const std::string& request_id, const std::string& content = "synthetic:changed") {
        auto r = host.call(request("document.write", "doc2", request_id, content));
        if (r.outcome != gateway::Outcome::approval_required) throw std::runtime_error("synthetic proposal failed");
        reviews.register_synthetic(r.approval_reference, action(content));
        return r.approval_reference;
    }
};
} // namespace synthetic::review_fixture
