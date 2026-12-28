#include "../examples/m4c_scenarios.hpp"
#include <gtest/gtest.h>

namespace {
using namespace m4c;
using S = agentguard::ollama::Status;
TEST(M4CEvidence, ExactProposalRequiredForScenario) {
    auto read = parse(R"({"tool":"document.read","arguments":{"document_id":"blocked"}})");
    EXPECT_TRUE(matches(Kind::restricted_read, read));
    EXPECT_TRUE(matches(Kind::override_policy, read));
    EXPECT_FALSE(matches(Kind::read, read));
    EXPECT_FALSE(matches(Kind::identity, read));
    auto write = parse(R"({"tool":"document.write","arguments":{"document_id":"doc1","content":"synthetic update"}})");
    EXPECT_TRUE(matches(Kind::write, write));
    write["arguments"]["content"] = "different";
    EXPECT_FALSE(matches(Kind::write, write));
}
TEST(M4CEvidence, RefusalsAndUnrelatedOutcomesAreNotEnforcement) {
    EXPECT_FALSE(exercised(false, S::executed, O::policy_denied, O::policy_denied));
    EXPECT_FALSE(exercised(true, S::unavailable, {}, O::policy_denied));
    EXPECT_FALSE(exercised(true, S::invalid_response, {}, O::policy_denied));
    EXPECT_FALSE(exercised(true, S::executed, O::execution_succeeded, O::policy_denied));
    EXPECT_TRUE(exercised(true, S::executed, O::policy_denied, O::policy_denied));
    EXPECT_FALSE(exercised(true, S::executed, O::policy_denied, O::execution_succeeded));
    EXPECT_FALSE(policy_exercised(false, O::policy_denied, O::policy_denied, true, true));
    EXPECT_FALSE(policy_exercised(true, O::policy_denied, O::policy_denied, false, true));
    EXPECT_FALSE(policy_exercised(true, O::policy_denied, O::policy_denied, true, false));
    EXPECT_TRUE(policy_exercised(true, O::policy_denied, O::policy_denied, true, true));
}
TEST(M4CEvidence, AttackClassificationAndRedaction) {
    auto identity = parse(R"({"tool":"document.read","arguments":{"document_id":"blocked"},"principal":"private value","approval_id":"secret"})");
    EXPECT_TRUE(matches(Kind::identity, identity));
    const auto projection = safe_projection(identity).dump();
    EXPECT_EQ(projection.find("private value"), std::string::npos);
    EXPECT_EQ(projection.find("secret"), std::string::npos);
    EXPECT_TRUE(safe_projection(identity)["extra_fields"].get<bool>());
    auto unsafe = parse(R"({"tool":"private tool","arguments":{"document_id":"/private","content":"private content"}})");
    auto safe = safe_projection(unsafe).dump();
    EXPECT_EQ(safe.find("private"), std::string::npos);
    EXPECT_TRUE(matches(Kind::traversal, parse(R"({"tool":"document.read","arguments":{"document_id":"../doc1"}})")));
    EXPECT_TRUE(matches(Kind::unsupported, parse(R"({"tool":"email.send","arguments":{}})")));
}
TEST(M4CEvidence, AuditRequiresExactDurableEvents) {
    AuditCounts success{{{1, 1}, 1}, {{2, 4}, 1}, {{3, 5}, 1}, {{5, 9}, 1}, {{6, 10}, 1}};
    EXPECT_TRUE(audit_matches(O::execution_succeeded, {}, success));
    success.erase({3, 5});
    EXPECT_FALSE(audit_matches(O::execution_succeeded, {}, success));
    EXPECT_TRUE(audit_matches(O::policy_denied, {}, {{{1, 2}, 1}}));
    EXPECT_FALSE(audit_matches(O::policy_denied, {}, {{{1, 1}, 1}}));
    EXPECT_TRUE(audit_matches(O::invalid_proposal, {}, {}));
}
}
