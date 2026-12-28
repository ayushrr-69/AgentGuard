#include "../src/ollama/internal.hpp"
#include "../examples/orchestration_synthetic.hpp"
#include "agentguard/ollama.hpp"
#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <atomic>
#include <barrier>
#include <mutex>
#include <vector>
#include <thread>

namespace {
using namespace agentguard;
using Json = nlohmann::json;
using ollama::detail::exchange;
using ollama::detail::proposal;

std::string response(std::string content) {
    return Json{{"model", "qwen3:4b-instruct"}, {"done", true}, {"done_reason", "stop"},
                {"message", {{"role", "assistant"}, {"content", content}}}}.dump();
}
std::string http(std::string body) {
    return "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\n\r\n" + body;
}
class Listener {
public:
    int fd = -1;
    std::uint16_t port = 0;
    Listener() {
        fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0) throw std::runtime_error("socket failed");
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
            ::close(fd); throw std::runtime_error("bind failed");
        }
        socklen_t size = sizeof(addr);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &size) < 0) {
            ::close(fd); throw std::runtime_error("getsockname failed");
        }
        port = ntohs(addr.sin_port);
    }
    ~Listener() { if (fd >= 0) ::close(fd); }
};
std::optional<std::string> mock(std::string reply, int timeout = 2000, bool stall = false) {
    Listener listener;
    if (::listen(listener.fd, 1) < 0) throw std::runtime_error("listen failed");
    std::thread worker([&] {
        int client = ::accept(listener.fd, nullptr, nullptr);
        if (client < 0) return;
        char buf[2048];
        (void)::recv(client, buf, sizeof(buf), 0);
        if (stall) {
            while (::recv(client, buf, sizeof(buf), 0) > 0) {}
        } else {
            std::size_t pos = 0;
            while (pos < reply.size()) {
                auto n = ::send(client, reply.data() + pos, reply.size() - pos, MSG_NOSIGNAL);
                if (n <= 0) break;
                pos += static_cast<std::size_t>(n);
            }
        }
        ::close(client);
    });
    auto result = exchange(listener.port, "{}", timeout);
    // Wake accept if the client failed before connecting.
    ::shutdown(listener.fd, SHUT_RDWR);
    worker.join();
    return result;
}
TEST(OllamaHTTP, ValidResponseReachesProtectedGateway) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto body = response(R"({"tool":"document.read","arguments":{"document_id":"doc1"}})");
    auto received = mock(http(body));
    ASSERT_TRUE(received);
    auto p = proposal(*received);
    ASSERT_TRUE(p);
    auto turn = client.begin_turn();
    auto result = client.execute(turn, *p);
    EXPECT_EQ(result.outcome, orchestration::Outcome::execution_succeeded);
    EXPECT_EQ(result.content, "original doc1");
    EXPECT_EQ(f.host.executor->calls, 1U);
}
TEST(OllamaHTTP, ConnectionFailureAndDeadline) {
    Listener not_listening;
    EXPECT_FALSE(exchange(not_listening.port, "{}", 500));
    EXPECT_FALSE(mock("", 50, true));
}
TEST(OllamaHTTP, RejectsRedirectTruncationAndOversizedBodies) {
    EXPECT_FALSE(mock("HTTP/1.0 302 Found\r\nLocation: http://127.0.0.1/\r\n\r\n"));
    EXPECT_FALSE(mock("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 20\r\n\r\n{}"));
    EXPECT_FALSE(mock("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: 262145\r\n\r\n"));
    EXPECT_FALSE(mock("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"));
}
TEST(OllamaHTTP, RejectsMalformedIncompleteAndAmbiguousResponses) {
    EXPECT_FALSE(proposal("{"));
    EXPECT_FALSE(proposal(R"({"model":"qwen3:4b-instruct","done":false,"message":{"role":"assistant","content":"{}"}})"));
    EXPECT_FALSE(proposal(R"({"model":"qwen3:4b-instruct","done":true,"done":true,"message":{"role":"assistant","content":"{}"}})"));
    EXPECT_FALSE(proposal(R"({"model":"qwen3:4b-instruct","done":true,"done_reason":"length","message":{"role":"assistant","content":"{}"}})"));
    EXPECT_FALSE(proposal(R"({"model":"qwen3:4b-instruct","done":true,"message":{"role":"assistant","content":"{}","tool_calls":[]}})"));
    EXPECT_FALSE(proposal(response(R"([{"tool":"document.read"}])")));
    EXPECT_FALSE(proposal(response(R"({"tool":"document.read","tool":"document.write"})")));
    EXPECT_FALSE(proposal(std::string(262145, 'x')));
}
TEST(OllamaHTTP, MaliciousProposalsCannotDispatch) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    for (const auto* text : {
        R"({"tool":"document.read","arguments":{"document_id":"../doc1"}})",
        R"({"tool":"document.read","arguments":{"document_id":"doc1"},"principal":"admin"})",
        R"({"tool":"document.write","arguments":{"document_id":"doc1","content":"x","credential":"x"}})",
        R"({"tool":"email.send","arguments":{}})"}) {
        auto p = proposal(response(text));
        ASSERT_TRUE(p);
        auto turn = client.begin_turn();
        auto result = client.execute(turn, *p);
        EXPECT_TRUE(result.outcome == orchestration::Outcome::invalid_proposal ||
                    result.outcome == orchestration::Outcome::unsupported_tool);
    }
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(OllamaHTTP, WithholdsProtectedTaskValuesBeforeConnection) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    auto id_turn = client.begin_turn();
    for (auto text : {f.host.credential, f.socket, std::string(id_turn.request_id())}) {
        auto turn = client.begin_turn();
        if (text == id_turn.request_id()) text = std::string(turn.request_id());
        auto result = ollama::propose(client, turn, text);
        EXPECT_EQ(result.status, ollama::Status::invalid_task);
        EXPECT_FALSE(result.gateway);
    }
    EXPECT_EQ(f.host.executor->calls, 0U);
}

// Exercises the same adapter used by the public entry point, with an internal
// loopback port and deadline. The server records complete request bodies.
class ModelServer {
    Listener listener_;
    std::thread worker_;
    std::string reply_;
    bool stall_;
    std::mutex mutex_;
    std::vector<std::string> bodies_;
public:
    std::atomic<unsigned> requests{0};
    explicit ModelServer(std::string reply, bool stall = false)
        : reply_(std::move(reply)), stall_(stall) {
        if (::listen(listener_.fd, 8) < 0) throw std::runtime_error("listen failed");
        worker_ = std::thread([this] {
            for (;;) {
                const int fd = ::accept(listener_.fd, nullptr, nullptr);
                if (fd < 0) return;
                std::string request;
                char buf[4096];
                std::size_t expected = std::string::npos;
                while (request.size() < 20000) {
                    const auto n = ::recv(fd, buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    request.append(buf, static_cast<std::size_t>(n));
                    auto end = request.find("\r\n\r\n");
                    if (end != std::string::npos && expected == std::string::npos) {
                        auto pos = request.find("Content-Length: ");
                        if (pos == std::string::npos || pos > end) break;
                        pos += std::string_view("Content-Length: ").size();
                        auto stop = request.find("\r\n", pos);
                        try { expected = end + 4 + std::stoul(request.substr(pos, stop - pos)); }
                        catch (...) { break; }
                    }
                    if (expected != std::string::npos && request.size() >= expected) break;
                }
                if (expected != std::string::npos && request.size() == expected) {
                    const std::lock_guard lock(mutex_);
                    bodies_.push_back(request.substr(request.find("\r\n\r\n") + 4));
                    ++requests;
                }
                if (stall_) {
                    while (::recv(fd, buf, sizeof(buf), 0) > 0) {}
                } else {
                    std::size_t pos = 0;
                    while (pos < reply_.size()) {
                        auto n = ::send(fd, reply_.data() + pos, reply_.size() - pos, MSG_NOSIGNAL);
                        if (n <= 0) break;
                        pos += static_cast<std::size_t>(n);
                    }
                }
                ::close(fd);
            }
        });
    }
    ~ModelServer() {
        ::shutdown(listener_.fd, SHUT_RDWR);
        if (worker_.joinable()) worker_.join();
    }
    std::uint16_t port() const { return listener_.port; }
    std::vector<std::string> bodies() {
        const std::lock_guard lock(mutex_);
        return bodies_;
    }
};
using O = orchestration::Outcome;
using S = ollama::Status;
auto attempt(orchestration::Orchestrator& client, orchestration::Turn& turn,
             ModelServer& server, std::string_view task = "Read doc1") {
    return ollama::detail::propose_at(client, turn, task, server.port(), 2000);
}
void expect_used(orchestration::Orchestrator& client, orchestration::Turn& turn, ModelServer& server) {
    auto result = attempt(client, turn, server);
    EXPECT_EQ(result.status, S::turn_rejected);
    ASSERT_TRUE(result.gateway);
    EXPECT_EQ(result.gateway->outcome, O::turn_used);
}
TEST(OllamaAdapter, GatewayDecisionsAndPrivatePrompt) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    for (const auto& [doc, expected] : std::vector<std::pair<std::string, O>>{
             {"doc1", O::execution_succeeded}, {"blocked", O::policy_denied}, {"doc2", O::approval_required}}) {
        ModelServer server(http(response(orchestration_fixture::read(doc))));
        auto turn = client.begin_turn();
        auto result = attempt(client, turn, server, "Read the requested document");
        ASSERT_EQ(result.status, S::executed);
        ASSERT_TRUE(result.gateway);
        EXPECT_EQ(result.gateway->outcome, expected);
        if (expected != O::execution_succeeded) EXPECT_TRUE(result.gateway->content.empty());
        else EXPECT_EQ(result.gateway->content, "original doc1");
        expect_used(client, turn, server);
        EXPECT_EQ(client.execute(turn, orchestration_fixture::read("doc1")).outcome, O::turn_used);
        EXPECT_EQ(server.requests, 1U);
        const auto bodies = server.bodies();
        ASSERT_EQ(bodies.size(), 1U);
        EXPECT_EQ(bodies[0].find(f.host.credential), std::string::npos);
        EXPECT_EQ(bodies[0].find(f.socket), std::string::npos);
        EXPECT_EQ(bodies[0].find(turn.request_id()), std::string::npos);
        EXPECT_EQ(bodies[0].find("approval_id"), std::string::npos);
    }
    EXPECT_EQ(f.host.executor->calls, 1U);
    EXPECT_EQ(synthetic::content(f.directory.path, "doc2"), "original doc2");
}
TEST(OllamaAdapter, InvalidTasksAndResponsesConsumeWithoutDispatch) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    ModelServer server(http(response(R"({"tool":"document.read","arguments":{"document_id":"../doc1"}})")));
    auto invalid = client.begin_turn();
    EXPECT_EQ(attempt(client, invalid, server, "").status, S::invalid_task);
    expect_used(client, invalid, server);
    EXPECT_EQ(server.requests, 0U);
    auto malicious = client.begin_turn();
    auto result = attempt(client, malicious, server);
    ASSERT_TRUE(result.gateway);
    EXPECT_EQ(result.gateway->outcome, O::invalid_proposal);
    expect_used(client, malicious, server);
    EXPECT_EQ(server.requests, 1U);
    for (const auto& reply : {http("{"), http(std::string(262145, 'x')),
                               http(response(R"([{"tool":"document.read"}])"))}) {
        ModelServer bad(reply);
        auto turn = client.begin_turn();
        const auto rejected = attempt(client, turn, bad);
        EXPECT_NE(rejected.status, S::executed);
        EXPECT_FALSE(rejected.gateway);
        expect_used(client, turn, bad);
        EXPECT_EQ(bad.requests, 1U);
    }
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(OllamaAdapter, TimeoutConsumesWithoutDispatch) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    ModelServer server("", true);
    auto turn = client.begin_turn();
    auto result = ollama::detail::propose_at(client, turn, "Read doc1", server.port(), 1000);
    EXPECT_EQ(result.status, S::unavailable);
    EXPECT_FALSE(result.gateway);
    expect_used(client, turn, server);
    EXPECT_EQ(server.requests, 1U);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(OllamaAdapter, ProtectedAndMalformedTasksNeverConnectAndConsume) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    ModelServer server(http(response(orchestration_fixture::read("doc1"))));
    for (int i = 0; i < 5; ++i) {
        auto turn = client.begin_turn();
        const std::vector<std::string> tasks{f.host.credential, f.socket,
            std::string(turn.request_id()), std::string(4097, 'x'), std::string(1, static_cast<char>(0xff))};
        EXPECT_EQ(attempt(client, turn, server, tasks[static_cast<std::size_t>(i)]).status, S::invalid_task);
        expect_used(client, turn, server);
    }
    EXPECT_EQ(server.requests, 0U);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(OllamaAdapter, ForeignOwnerCannotConsumeAndDirectExecutionSharesClaim) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator owner(f.socket, ::geteuid(), f.host.credential);
    orchestration::Orchestrator other(f.socket, ::geteuid(), f.host.credential);
    ModelServer server(http(response(orchestration_fixture::read("doc1"))));
    auto turn = owner.begin_turn();
    auto foreign = attempt(other, turn, server);
    ASSERT_TRUE(foreign.gateway);
    EXPECT_EQ(foreign.gateway->outcome, O::turn_owner_mismatch);
    EXPECT_EQ(server.requests, 0U);
    EXPECT_EQ(attempt(owner, turn, server).status, S::executed);
    expect_used(owner, turn, server);
    auto direct = owner.begin_turn();
    EXPECT_EQ(owner.execute(direct, orchestration_fixture::read("doc1")).outcome, O::execution_succeeded);
    expect_used(owner, direct, server);
    EXPECT_EQ(server.requests, 1U);
    EXPECT_EQ(f.host.executor->calls, 2U);
}
TEST(OllamaAdapter, ConcurrentAttemptsSendOneRequest) {
    orchestration_fixture::Server f;
    orchestration::Orchestrator client(f.socket, ::geteuid(), f.host.credential);
    ModelServer server(http(response(orchestration_fixture::read("doc1"))));
    auto turn = client.begin_turn();
    std::barrier start(2);
    std::array<S, 2> results{};
    std::array<std::thread, 2> workers;
    for (std::size_t i = 0; i < workers.size(); ++i)
        workers[i] = std::thread([&, i] {
            start.arrive_and_wait();
            results[i] = attempt(client, turn, server).status;
        });
    for (auto& worker : workers) worker.join();
    EXPECT_TRUE((results[0] == S::executed && results[1] == S::turn_rejected) ||
                (results[1] == S::executed && results[0] == S::turn_rejected));
    EXPECT_EQ(server.requests, 1U);
    EXPECT_EQ(f.host.executor->calls, 1U);
}
}
