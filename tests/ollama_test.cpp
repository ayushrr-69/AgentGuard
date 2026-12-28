#include "../src/ollama/internal.hpp"
#include "../examples/orchestration_synthetic.hpp"
#include "agentguard/ollama.hpp"
#include <gtest/gtest.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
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
    auto turn = client.begin_turn();
    for (auto text : {f.host.credential, f.socket, std::string(turn.request_id())}) {
        auto result = ollama::propose(client, turn, text);
        EXPECT_EQ(result.status, ollama::Status::invalid_task);
        EXPECT_FALSE(result.gateway);
    }
    EXPECT_EQ(f.host.executor->calls, 0U);
}
}
