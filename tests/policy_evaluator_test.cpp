#include "policy_test_helpers.hpp"

#include <gtest/gtest.h>
#include <algorithm>
#include <iostream>

using namespace policy_test;
namespace {
void expect_result(const PolicySnapshot& p, const Request& r, Decision decision, Reason reason) {
    const auto result = evaluate(p, r);
    EXPECT_EQ(result.decision, decision);
    EXPECT_EQ(result.reason, reason);
    EXPECT_EQ(result.policy_version, p.version());
}
}

TEST(PolicyEvaluator, DefaultAndGrantDecisions) {
    const auto demo = snapshot({rule("a"), rule("h", "require_approval", "doc2"), rule("d", "deny", "doc3")});
    for (const auto& id : {"doc1", "doc2", "doc3"}) {
        const auto result = evaluate(demo, request({{"document_id", id}}));
        std::cout << id << " => " << to_string(result.decision) << " (" << to_string(result.reason) << ")\n";
    }
    expect_result(snapshot({}), request(), Decision::deny, Reason::no_match);
    expect_result(snapshot({rule("a")}), request(), Decision::allow, Reason::permitted);
    expect_result(snapshot({rule("d", "deny")}), request(), Decision::deny, Reason::explicit_deny);
    expect_result(snapshot({rule("h", "require_approval")}), request(), Decision::require_approval, Reason::approval_required);
    EXPECT_EQ(to_string(Decision::require_approval), "REQUIRE_APPROVAL");
    EXPECT_EQ(to_string(Reason::explicit_deny), "EXPLICIT_DENY");
}

TEST(PolicyEvaluator, PrecedenceIsIndependentOfOrder) {
    auto rules = std::vector<std::string>{rule("a"), rule("h", "require_approval"), rule("d", "deny")};
    expect_result(snapshot(rules), request(), Decision::deny, Reason::explicit_deny);
    std::reverse(rules.begin(), rules.end());
    expect_result(snapshot(rules), request(), Decision::deny, Reason::explicit_deny);
    rules.erase(rules.begin());
    expect_result(snapshot(rules), request(), Decision::require_approval, Reason::approval_required);
}

TEST(PolicyEvaluator, ApprovalOverridesAllowButMissingGrantOverridesApproval) {
    auto p = snapshot({rule("a"), rule("h", "require_approval")});
    expect_result(p, request(), Decision::require_approval, Reason::approval_required);
    auto r = request({{"document_id", "doc1"}, {"document_id", "missing"}});
    expect_result(p, r, Decision::deny, Reason::no_match);
    std::reverse(r.resources.begin(), r.resources.end());
    expect_result(p, r, Decision::deny, Reason::no_match);
    auto multi = snapshot({rule("a"), rule("b", "allow", "doc2"), rule("h", "require_approval", "doc3"), rule("d", "deny", "doc4")});
    expect_result(multi, request({{"document_id", "doc1"}, {"document_id", "doc2"}}), Decision::allow, Reason::permitted);
    expect_result(multi, request({{"document_id", "doc1"}, {"document_id", "doc3"}}), Decision::require_approval, Reason::approval_required);
    expect_result(multi, request({{"document_id", "missing"}, {"document_id", "doc4"}}), Decision::deny, Reason::explicit_deny);
}

TEST(PolicyEvaluator, MatchesExactPrincipalToolAndResource) {
    const auto p = snapshot({rule("a")});
    auto r = request();
    r.principal.issuer = "other";
    expect_result(p, r, Decision::deny, Reason::no_match);
    r = request(); r.principal.subject = "Agent";
    expect_result(p, r, Decision::deny, Reason::no_match);
    r = request(); r.tool_id = "document.write";
    expect_result(p, r, Decision::deny, Reason::no_match);
    r = request({{"document_id", "Doc1"}});
    expect_result(p, r, Decision::deny, Reason::no_match);
    r = request({{"email_recipient", "x@example.test"}});
    expect_result(p, r, Decision::deny, Reason::invalid_request);
}

TEST(PolicyEvaluator, RejectsInvalidRequestsAndBoundsResources) {
    const auto p = snapshot({rule("a")});
    auto r = request(); r.tool_id = "unknown";
    expect_result(p, r, Decision::deny, Reason::unknown_tool);
    r.principal.issuer.clear();
    expect_result(p, r, Decision::deny, Reason::invalid_request);
    expect_result(p, request({}), Decision::deny, Reason::invalid_request);
    expect_result(p, request({{"document_id", "doc1"}, {"document_id", "doc1"}}), Decision::deny, Reason::invalid_request);
    expect_result(p, request({{"document_id", "../secret"}}), Decision::deny, Reason::invalid_request);
    std::vector<Resource> resources;
    for (std::size_t i = 0; i < max_resources; ++i) resources.push_back({"document_id", "d" + std::to_string(i)});
    expect_result(p, request(resources), Decision::deny, Reason::no_match);
    resources.push_back({"document_id", "extra"});
    expect_result(p, request(resources), Decision::deny, Reason::invalid_request);
}

TEST(PolicyEvaluator, ValidatesStructureBeforeToolCompatibility) {
    const auto p = snapshot({});
    auto r = request();
    r.principal.issuer = std::string(max_identifier_bytes, 'a');
    r.principal.subject = std::string(max_identifier_bytes, 'b');
    r.resources[0].id = std::string(max_identifier_bytes, 'd');
    expect_result(p, r, Decision::deny, Reason::no_match);
    for (const auto& value : std::vector<std::string>{"a b", "a\tb", std::string("a\0b", 3), std::string(1, char(0xff)), std::string(max_identifier_bytes + 1, 'a')}) {
        r = request(); r.principal.subject = value;
        expect_result(p, r, Decision::deny, Reason::invalid_request);
        r = request({{"document_id", value}});
        expect_result(p, r, Decision::deny, Reason::invalid_request);
    }
    r = request({{"document_id", "doc1"}}); r.tool_id = "unknown";
    expect_result(p, r, Decision::deny, Reason::unknown_tool);
    r.resources[0].type = "bad type";
    expect_result(p, r, Decision::deny, Reason::invalid_request);
    r = request({{"email_recipient", "a@@example.test"}}); r.tool_id = "email.send";
    expect_result(p, r, Decision::deny, Reason::invalid_request);
    r.resources[0].id = "a@EXAMPLE.test";
    expect_result(p, r, Decision::deny, Reason::invalid_request);
    r.resources[0].id = "a@example.test"; r.resources[0].type = "document_id";
    expect_result(p, r, Decision::deny, Reason::invalid_request);
}
