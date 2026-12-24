#include "policy_test_helpers.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <random>
#include <set>

using namespace policy_test;
namespace {
constexpr unsigned seed = 0xA61E2027U;
constexpr int cases = 500;
struct GeneratedRule { int resource; int effect; bool related; };

// Set algebra provides a separate reference model for the generated domain.
Reason reference(const std::vector<GeneratedRule>& rules, const std::vector<int>& resources) {
    std::set<int> denied, allowed, approval;
    for (const auto& r : rules) {
        if (!r.related) continue;
        if (r.effect == 0) denied.insert(r.resource);
        if (r.effect == 1) allowed.insert(r.resource);
        if (r.effect == 2) approval.insert(r.resource);
    }
    const std::set<int> requested(resources.begin(), resources.end());
    for (int id : requested) if (denied.contains(id)) return Reason::explicit_deny;
    for (int id : requested) if (!allowed.contains(id) && !approval.contains(id)) return Reason::no_match;
    for (int id : requested) if (approval.contains(id)) return Reason::approval_required;
    return Reason::permitted;
}

std::vector<std::string> encode(const std::vector<GeneratedRule>& rules) {
    std::vector<std::string> encoded;
    constexpr const char* effects[]{"deny", "allow", "require_approval"};
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto& r = rules[i];
        encoded.push_back(rule("r" + std::to_string(i), effects[r.effect], "d" + std::to_string(r.resource),
                               "local", r.related ? "agent" : "other"));
    }
    return encoded;
}
}

TEST(PolicyProperties, SeededReferenceAndMetamorphicInvariants) {
    std::mt19937 rng(seed);
    for (int n = 0; n < cases; ++n) {
        SCOPED_TRACE(::testing::Message() << "seed=" << seed << " case=" << n);
        std::vector<GeneratedRule> rules;
        const auto count = rng() % 31U;
        for (unsigned i = 0; i < count; ++i) {
            rules.push_back({static_cast<int>(rng() % 6U), static_cast<int>(rng() % 3U), rng() % 4U != 0});
        }
        std::vector<int> ids{0, 1, 2, 3, 4, 5};
        std::shuffle(ids.begin(), ids.end(), rng);
        ids.resize(1U + rng() % 6U);
        std::vector<Resource> resources;
        for (int id : ids) resources.push_back({"document_id", "d" + std::to_string(id)});
        auto req = request(resources);
        const auto p = snapshot(encode(rules));
        const auto actual = evaluate(p, req);
        EXPECT_EQ(actual.reason, reference(rules, ids));
        EXPECT_EQ(evaluate(p, req), actual);

        auto reordered = encode(rules);
        std::shuffle(reordered.begin(), reordered.end(), rng);
        EXPECT_EQ(evaluate(snapshot(reordered), req), actual);
        std::shuffle(req.resources.begin(), req.resources.end(), rng);
        EXPECT_EQ(evaluate(p, req), actual);

        auto with_unrelated = rules;
        with_unrelated.push_back({ids.front(), 0, false});
        EXPECT_EQ(evaluate(snapshot(encode(with_unrelated)), req), actual);
        auto with_deny = rules;
        with_deny.push_back({ids.front(), 0, true});
        EXPECT_EQ(evaluate(snapshot(encode(with_deny)), req).reason, Reason::explicit_deny);
        auto without_grants = rules;
        std::erase_if(without_grants, [&](const auto& r) { return r.related && r.resource == ids.front() && r.effect != 0; });
        EXPECT_EQ(evaluate(snapshot(encode(without_grants)), req).decision, Decision::deny);
    }
}
