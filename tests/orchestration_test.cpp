#include "../examples/orchestration_synthetic.hpp"
#include <gtest/gtest.h>
#include <algorithm>
#include <array>
#include <barrier>
#include <fstream>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>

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
    EXPECT_EQ(result.content.find(f.host.credential), std::string::npos);
    EXPECT_EQ(result.content.find(f.socket), std::string::npos);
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
// Build content whose canonical envelope has exactly the requested byte size.
// U+0001 occupies six bytes when serialized as a JSON escape.
std::string sized_content(std::string_view id, std::size_t size) {
    const auto base = synthetic::request("document.write", "doc1", std::string(id)).size();
    if (size < base) throw std::runtime_error("invalid test size");
    return std::string((size - base) / 6, '\x01') + std::string((size - base) % 6, 'x');
}
TEST(SyntheticOrchestration, ChecksFinalEnvelopeAtGatewayBoundary) {
    Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto at = client.begin_turn(), above = client.begin_turn();
    const auto exact = sized_content(at.request_id(), gateway::max_request_bytes);
    const auto excess = sized_content(above.request_id(), gateway::max_request_bytes + 1);
    ASSERT_EQ(synthetic::request("document.write", "doc1", std::string(at.request_id()), exact).size(),
              gateway::max_request_bytes);
    ASSERT_EQ(synthetic::request("document.write", "doc1", std::string(above.request_id()), excess).size(),
              gateway::max_request_bytes + 1);
    const auto proposal = write("doc1", excess);
    ASSERT_LE(proposal.size(), orchestration::max_proposal_bytes);
    EXPECT_EQ(client.execute(at, write("doc1", exact)).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(client.execute(above, proposal).outcome, Outcome::invalid_proposal);
    EXPECT_EQ(client.execute(above, write("doc1", "retry")).outcome, Outcome::turn_used);
    EXPECT_EQ(f.host.executor->calls, 1U);
}
TEST(SyntheticOrchestration, OversizedEnvelopeRejectedBeforeConnection) {
    Server f;
    const auto path = f.directory.path + "/probe.sock";
    const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    ASSERT_GE(listener, 0);
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    ASSERT_LT(path.size(), sizeof(address.sun_path));
    std::copy(path.begin(), path.end(), address.sun_path);
    ASSERT_EQ(::bind(listener, reinterpret_cast<const sockaddr*>(&address), sizeof(address)), 0);
    ASSERT_EQ(::listen(listener, 1), 0);
    orchestration::Orchestrator client(path, ::geteuid(), f.host.credential);
    auto turn = client.begin_turn();
    const auto proposal = write("doc1", sized_content(turn.request_id(), gateway::max_request_bytes + 1));
    ASSERT_LE(proposal.size(), orchestration::max_proposal_bytes);
    EXPECT_EQ(client.execute(turn, proposal).outcome, Outcome::invalid_proposal);
    EXPECT_EQ(client.execute(turn, read("doc1")).outcome, Outcome::turn_used);
    EXPECT_EQ(f.host.executor->calls, 0U);
    pollfd probe{listener, POLLIN, 0};
    EXPECT_EQ(::poll(&probe, 1, 0), 0);
    ::close(listener);
}
TEST(SyntheticOrchestration, RejectsForeignTurnsWithoutUsingEitherCredential) {
    Server first, second;
    orchestration::Orchestrator a(first.socket, ::geteuid(), first.host.credential);
    orchestration::Orchestrator b(second.socket, ::geteuid(), second.host.credential);
    auto ta = a.begin_turn(), tb = b.begin_turn();
    const auto rejected = b.execute(ta, read("doc1"));
    EXPECT_EQ(rejected.outcome, Outcome::turn_owner_mismatch);
    EXPECT_TRUE(rejected.content.empty());
    EXPECT_EQ(a.execute(tb, read("doc1")).outcome, Outcome::turn_owner_mismatch);
    EXPECT_EQ(first.host.executor->calls, 0U);
    EXPECT_EQ(second.host.executor->calls, 0U);
    EXPECT_EQ(a.execute(ta, read("doc1")).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(b.execute(tb, read("doc1")).outcome, Outcome::execution_succeeded);
    EXPECT_EQ(first.host.executor->calls, 1U);
    EXPECT_EQ(second.host.executor->calls, 1U);
}
TEST(SyntheticOrchestration, TurnIdentitySurvivesOwnerDestruction) {
    Server f;
    auto orphan = [&] {
        orchestration::Orchestrator temporary(f.socket, ::geteuid(), f.host.credential);
        return temporary.begin_turn();
    }();
    orchestration::Orchestrator replacement(f.socket, ::geteuid(), f.host.credential);
    EXPECT_EQ(replacement.execute(orphan, read("doc1")).outcome, Outcome::turn_owner_mismatch);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(SyntheticOrchestration, ConcurrentTurnHasOneDispatch) {
    Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto turn = client.begin_turn();
    std::barrier start(2);
    std::array<Outcome, 2> results{};
    std::array<std::thread, 2> threads;
    for (std::size_t i = 0; i < threads.size(); ++i) {
        threads[i] = std::thread([&, i] {
            start.arrive_and_wait();
            results[i] = client.execute(turn, write("doc1", "once")).outcome;
        });
    }
    for (auto& thread : threads) thread.join();
    EXPECT_TRUE((results[0] == Outcome::execution_succeeded && results[1] == Outcome::turn_used) ||
                (results[1] == Outcome::execution_succeeded && results[0] == Outcome::turn_used));
    EXPECT_EQ(f.host.executor->calls, 1U);
}
TEST(SyntheticOrchestration, ReadResultWithholdsSocketPath) {
    Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    { std::ofstream out(f.directory.path + "/doc1.txt"); out << f.socket; }
    auto turn = client.begin_turn();
    const auto result = client.execute(turn, read("doc1"));
    EXPECT_EQ(result.outcome, Outcome::internal_failure);
    EXPECT_TRUE(result.content.empty());
}
} // namespace
