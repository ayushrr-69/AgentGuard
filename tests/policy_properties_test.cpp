#include "policy_test_helpers.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include <random>
#include <set>

using namespace policy_test;
namespace {
struct ToolCase { const char* tool; const char* action; const char* type; };
// Independent test-domain definitions, deliberately not obtained from find_tool.
constexpr std::array<ToolCase, 3> tools{{
    {"document.read", "read", "document_id"},
    {"document.write", "write", "document_id"},
    {"email.send", "send", "email_recipient"},
}};
constexpr std::array<const char*, 2> issuers{"local", "partner"};
constexpr std::array<const char*, 2> subjects{"agent", "peer"};
constexpr std::array<const char*, 3> effects{"deny", "allow", "require_approval"};
constexpr std::array<unsigned, 2> seeds{0xA61E2027U, 0x5EED2027U};
constexpr int cases_per_seed = 300;

struct Identity { int issuer; int subject; };
struct GeneratedRule { int tool; Identity principal; int resource; int effect; };
struct Query { int tool; Identity principal; std::vector<int> resources; };

std::string resource_id(int tool, int id) {
    return tool == 2 ? "user" + std::to_string(id) + "@example.test" : "doc" + std::to_string(id);
}

bool same_identity(Identity a, Identity b) {
    return a.issuer == b.issuer && a.subject == b.subject;
}

// Set algebra over the generated domain is independent of the production scan.
Result reference(const std::vector<GeneratedRule>& rules, const Query& query) {
    std::set<int> denied, allowed, approval;
    for (const auto& r : rules) {
        if (r.tool != query.tool || !same_identity(r.principal, query.principal)) continue;
        if (r.effect == 0) denied.insert(r.resource);
        if (r.effect == 1) allowed.insert(r.resource);
        if (r.effect == 2) approval.insert(r.resource);
    }
    const std::set<int> requested(query.resources.begin(), query.resources.end());
    if (std::any_of(requested.begin(), requested.end(), [&](int id) { return denied.contains(id); }))
        return {Decision::deny, Reason::explicit_deny, "test-v1"};
    if (std::any_of(requested.begin(), requested.end(), [&](int id) { return !allowed.contains(id) && !approval.contains(id); }))
        return {Decision::deny, Reason::no_match, "test-v1"};
    if (std::any_of(requested.begin(), requested.end(), [&](int id) { return approval.contains(id); }))
        return {Decision::require_approval, Reason::approval_required, "test-v1"};
    return {Decision::allow, Reason::permitted, "test-v1"};
}

std::vector<std::string> encode(const std::vector<GeneratedRule>& rules) {
    std::vector<std::string> encoded;
    for (std::size_t i = 0; i < rules.size(); ++i) {
        const auto& r = rules[i];
        const auto& tool = tools[static_cast<std::size_t>(r.tool)];
        encoded.push_back(rule("r" + std::to_string(i), effects[static_cast<std::size_t>(r.effect)], resource_id(r.tool, r.resource),
                               issuers[static_cast<std::size_t>(r.principal.issuer)], subjects[static_cast<std::size_t>(r.principal.subject)],
                               tool.tool, tool.action, tool.type));
    }
    return encoded;
}

Request request_for(const Query& q) {
    const auto& tool = tools[static_cast<std::size_t>(q.tool)];
    Request req{{issuers[static_cast<std::size_t>(q.principal.issuer)], subjects[static_cast<std::size_t>(q.principal.subject)]}, tool.tool, {}};
    for (int id : q.resources) req.resources.push_back({tool.type, resource_id(q.tool, id)});
    return req;
}
}  // namespace

TEST(PolicyProperties, SeededMultiToolReferenceAndMetamorphicInvariants) {
    for (unsigned seed : seeds) {
        std::mt19937 rng(seed);
        for (int n = 0; n < cases_per_seed; ++n) {
            SCOPED_TRACE(::testing::Message() << "seed=" << seed << " case=" << n);
            auto pick = [&](unsigned bound) { return static_cast<int>(rng() % bound); };
            Query query{pick(3), {pick(2), pick(2)}, {0, 1, 2, 3, 4, 5}};
            std::shuffle(query.resources.begin(), query.resources.end(), rng);
            query.resources.resize(1U + static_cast<unsigned>(pick(6)));
            std::vector<GeneratedRule> rules;
            const int count = pick(31);
            for (int i = 0; i < count; ++i) rules.push_back({pick(3), {pick(2), pick(2)}, pick(6), pick(3)});
            // Include matching rules as well as the independently generated domain.
            for (int id : query.resources) {
                const int matches = pick(4);
                for (int i = 0; i < matches; ++i) rules.push_back({query.tool, query.principal, id, pick(3)});
            }
            SCOPED_TRACE(policy(encode(rules)));
            auto req = request_for(query);
            const auto p = snapshot(encode(rules));
            const auto actual = evaluate(p, req);
            EXPECT_EQ(actual, reference(rules, query));
            EXPECT_EQ(evaluate(p, req), actual);

            auto reordered = encode(rules);
            std::shuffle(reordered.begin(), reordered.end(), rng);
            EXPECT_EQ(evaluate(snapshot(reordered), req), actual);
            std::shuffle(req.resources.begin(), req.resources.end(), rng);
            EXPECT_EQ(evaluate(p, req), actual);

            const int id = query.resources.front();
            auto unrelated = rules;
            unrelated.push_back({query.tool, {1 - query.principal.issuer, query.principal.subject}, id, 0});
            EXPECT_EQ(evaluate(snapshot(encode(unrelated)), req), actual);
            auto denied = rules;
            denied.push_back({query.tool, query.principal, id, 0});
            EXPECT_EQ(evaluate(snapshot(encode(denied)), req).reason, Reason::explicit_deny);

            auto no_grants = rules;
            std::erase_if(no_grants, [&](const auto& r) {
                return r.tool == query.tool && same_identity(r.principal, query.principal) && r.resource == id && r.effect != 0;
            });
            EXPECT_EQ(evaluate(snapshot(encode(no_grants)), req).decision, Decision::deny);

            std::vector<GeneratedRule> grants;
            for (int resource : query.resources) grants.push_back({query.tool, query.principal, resource, 1});
            grants.push_back({query.tool, query.principal, id, 2});
            EXPECT_EQ(evaluate(snapshot(encode(grants)), req).reason, Reason::approval_required);
            grants.push_back({query.tool, query.principal, id, 0});
            EXPECT_EQ(evaluate(snapshot(encode(grants)), req).reason, Reason::explicit_deny);
        }
    }
}
