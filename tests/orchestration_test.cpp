#include "../examples/orchestration_synthetic.hpp"
#include <gtest/gtest.h>
#include <fstream>

namespace {
using namespace agentguard;
using orchestration::Outcome;
using orchestration_fixture::read;
using orchestration_fixture::write;
using orchestration_fixture::Server;

TEST(SyntheticOrchestration, AuthorizedReadAndWriteUseProtectedGateway) {
    Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto a = client.begin_turn(), b = client.begin_turn();
    EXPECT_NE(a.request_id(), b.request_id());
    auto result = client.execute(a, read("doc1"));
    EXPECT_EQ(result.outcome, Outcome::execution_succeeded);
    EXPECT_EQ(result.content, "original doc1");
    EXPECT_EQ(client.execute(b, write("doc1", "changed")).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(synthetic::content(f.directory.path, "doc1"), "changed");
    EXPECT_EQ(f.host.executor->calls, 2U);
}
TEST(SyntheticOrchestration, DenialAndApprovalDoNotDispatchOrExposeReferences) {
    Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto a = client.begin_turn(), b = client.begin_turn();
    auto denied = client.execute(a, write("blocked", "no"));
    auto pending = client.execute(b, write("doc2", "review"));
    EXPECT_EQ(denied.outcome, Outcome::policy_denied);
    EXPECT_EQ(pending.outcome, Outcome::approval_required);
    EXPECT_TRUE(denied.content.empty());
    EXPECT_TRUE(pending.content.empty());
    EXPECT_EQ(f.host.executor->calls, 0U);
    EXPECT_EQ(synthetic::content(f.directory.path, "doc2"), "original doc2");
}
TEST(SyntheticOrchestration, BudgetAndReplayRemainEnforced) {
    Server f(1);
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto a = client.begin_turn(), b = client.begin_turn();
    EXPECT_EQ(client.execute(a, write("doc1", "once")).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(client.execute(a, write("doc1", "once")).outcome, Outcome::turn_used);
    // Trusted test harness resubmits the exact envelope to check durable replay.
    const auto replay = local::call_protected(f.socket, ::geteuid(), f.host.credential,
        synthetic::request("document.write", "doc1", std::string(a.request_id()), "once"));
    EXPECT_EQ(replay.outcome, gateway::Outcome::replay_rejected);
    EXPECT_EQ(client.execute(b, read("doc1")).outcome, Outcome::budget_rejected);
    EXPECT_EQ(f.host.executor->calls, 1U);
}
TEST(SyntheticOrchestration, RejectsMalformedAndAuthoritySubstitutionWithoutDispatch) {
    Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    for (const std::string& proposal : {
        std::string("{"), std::string("[]"), std::string(131073, 'x'),
        std::string(R"({"tool":"document.read","tool":"document.write","arguments":{"document_id":"doc1"}})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":"doc1","document_id":"doc2"}})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":"../doc1"}})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":"doc1"},"request_id":"chosen"})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":"doc1","credential":"x"}})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":"doc1"},"principal":"admin"})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":"doc1"},"approval_id":"abc"})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":"doc1"},"policy":"allow"})"),
        std::string(R"({"tool":"document.write","arguments":{"document_id":"doc1","content":"x","authority":"root"}})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":["doc1"]}})"),
        std::string(R"([{"tool":"document.read","arguments":{"document_id":"doc1"}}])")}) {
        auto turn = client.begin_turn();
        EXPECT_EQ(client.execute(turn, proposal).outcome, Outcome::invalid_proposal);
    }
    auto turn = client.begin_turn();
    EXPECT_EQ(client.execute(turn, R"({"tool":"email.send","arguments":{}})").outcome, Outcome::unsupported_tool);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(SyntheticOrchestration, KeepsTrustedConfigurationOutOfResults) {
    Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    // Deliberately place synthetic credential material in a document.
    { std::ofstream out(f.directory.path + "/doc1.txt"); out << f.host.credential; }
    auto turn = client.begin_turn();
    auto result = client.execute(turn, read("doc1"));
    EXPECT_EQ(result.outcome, Outcome::internal_failure);
    EXPECT_TRUE(result.content.empty());
}
TEST(SyntheticOrchestration, UncertainExecutionIsNeverRetried) {
    Server f;
    f.host.executor->mode = 2;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto turn = client.begin_turn();
    EXPECT_EQ(client.execute(turn, write("doc1", "unknown")).outcome, Outcome::execution_uncertain);
    EXPECT_EQ(client.execute(turn, write("doc1", "unknown")).outcome, Outcome::turn_used);
    EXPECT_EQ(f.host.executor->calls, 1U);
}
TEST(SyntheticOrchestration, EnforcesContentAndEncodingBounds) {
    Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto a = client.begin_turn(), b = client.begin_turn(), c = client.begin_turn();
    EXPECT_EQ(client.execute(a, write("doc1", std::string(65537, 'x'))).outcome, Outcome::invalid_proposal);
    const std::string invalid = "{\"tool\":\"document.write\",\"arguments\":{\"document_id\":\"doc1\",\"content\":\"" +
        std::string(1, static_cast<char>(0xff)) + "\"}}";
    EXPECT_EQ(client.execute(b, invalid).outcome, Outcome::invalid_proposal);
    EXPECT_EQ(client.execute(c, write("doc1", std::string(65536, 'x'))).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(f.host.executor->calls, 1U);
}
TEST(SyntheticOrchestration, GatewayRejectsUnrecognizedCredential) {
    Server f;
    auto wrong = f.host.credential;
    wrong[0] = wrong[0] == '0' ? '1' : '0';
    orchestration::Orchestrator client(f.socket, ::geteuid(), wrong);
    auto turn = client.begin_turn();
    EXPECT_EQ(client.execute(turn, read("doc1")).outcome, Outcome::authentication_rejected);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(SyntheticOrchestration, TransportFailureConsumesTurn) {
    Server f;
    orchestration::Orchestrator client(f.directory.path + "/missing.sock", ::geteuid(), f.host.credential);
    auto turn = client.begin_turn();
    EXPECT_EQ(client.execute(turn, read("doc1")).outcome, Outcome::transport_unavailable);
    EXPECT_EQ(client.execute(turn, read("doc1")).outcome, Outcome::turn_used);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
} // namespace
