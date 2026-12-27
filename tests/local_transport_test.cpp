#include "agentguard/local_transport.hpp"
#include "../src/local/internal.hpp"
#include "gateway_test_helpers.hpp"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <map>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>

namespace {
using namespace agentguard::local;
using namespace gateway_test;
using agentguard::local::detail::Fd;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

struct Pair {
    Fd a, b;
    Pair() {
        int fds[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, fds) != 0)
            throw std::runtime_error("socketpair failed");
        a = Fd(fds[0]); b = Fd(fds[1]);
    }
};
struct Directory {
    std::string path;
    Directory() {
        char name[] = "/tmp/agentguard-local-XXXXXX";
        const auto* p = ::mkdtemp(name);
        if (!p) throw std::runtime_error("temporary directory failed");
        path = p;
    }
    ~Directory() { std::error_code ignored; std::filesystem::remove_all(path, ignored); }
};
struct Running {
    Server& server;
    Fd stop{::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)};
    std::thread thread;
    std::atomic_bool failed{false};
    explicit Running(Server& s) : server(s) {
        if (!stop) throw std::runtime_error("eventfd failed");
        thread = std::thread([this] { try { server.run(stop.get()); } catch (...) { failed = true; } });
    }
    ~Running() {
        const std::uint64_t one = 1;
        (void)::write(stop.get(), &one, sizeof(one));
        if (thread.joinable()) thread.join();
    }
};
Fd connect_socket(const std::string& path) {
    Fd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (!fd || path.size() >= sizeof(addr.sun_path)) throw std::runtime_error("socket failed");
    std::copy(path.begin(), path.end(), addr.sun_path);
    if (::connect(fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0)
        throw std::runtime_error("connect failed");
    return fd;
}

TEST(LocalProtocol, EncodesBoundedRequestsAndResponses) {
    const auto bytes = encode_request(token('a'), read("public"));
    agentguard::local::Request request;
    ASSERT_TRUE(decode_request(bytes, request));
    EXPECT_EQ(request.credential, token('a'));
    EXPECT_EQ(request.json, read("public"));
    EXPECT_FALSE(decode_request("", request));
    auto invalid = bytes;
    invalid[0] = 9;
    EXPECT_FALSE(decode_request(invalid, request));
    invalid = bytes; invalid[1] = 'z';
    EXPECT_FALSE(decode_request(invalid, request));
    EXPECT_THROW((void)encode_request("bad", read("public")), std::invalid_argument);
    EXPECT_THROW((void)encode_request(token('a'), std::string(agentguard::gateway::max_request_bytes + 1, 'x')), std::invalid_argument);
    const Response success{Error::none, Outcome::execution_succeeded, "content"};
    Response decoded;
    ASSERT_TRUE(decode_response(encode_response(success), decoded));
    EXPECT_EQ(decoded.content, "content");
    EXPECT_EQ(decoded.outcome, Outcome::execution_succeeded);
    EXPECT_FALSE(decode_response(std::string(3, '\xff'), decoded));
    EXPECT_THROW((void)encode_response({Error::none, Outcome::policy_denied, "secret"}), std::invalid_argument);
}

TEST(LocalProtocol, ReadsFragmentedHeaderAndPayload) {
    Pair pair;
    const std::string payload = "fragmented payload";
    const auto length = htonl(static_cast<std::uint32_t>(payload.size()));
    std::string frame(reinterpret_cast<const char*>(&length), sizeof(length));
    frame += payload;
    std::thread writer([&] {
        for (const char c : frame) {
            while (::send(pair.a.get(), &c, 1, MSG_NOSIGNAL) < 0 && (errno == EAGAIN || errno == EINTR)) {}
        }
    });
    std::string received;
    const auto result = read_frame(pair.b.get(), max_request_frame, Clock::now() + 2s, nullptr, received);
    writer.join();
    EXPECT_EQ(result, Error::none);
    EXPECT_EQ(received, payload);
}

TEST(LocalProtocol, RejectsLengthsAndIncompleteFrames) {
    for (const auto size : {0U, static_cast<unsigned>(max_request_frame + 1), 0xffffffffU}) {
        Pair pair;
        const auto header = htonl(size);
        ASSERT_EQ(::send(pair.a.get(), &header, sizeof(header), MSG_NOSIGNAL), 4);
        std::string result;
        EXPECT_EQ(read_frame(pair.b.get(), max_request_frame, Clock::now() + 1s, nullptr, result), Error::invalid_frame);
    }
    Pair pair;
    const auto header = htonl(20);
    ASSERT_EQ(::send(pair.a.get(), &header, sizeof(header), MSG_NOSIGNAL), 4);
    ASSERT_EQ(::send(pair.a.get(), "abc", 3, MSG_NOSIGNAL), 3);
    ::shutdown(pair.a.get(), SHUT_WR);
    std::string result;
    EXPECT_EQ(read_frame(pair.b.get(), max_request_frame, Clock::now() + 1s, nullptr, result), Error::unavailable);
}

TEST(LocalProtocol, EnforcesReadWriteDeadlinesAndSuppressesSigpipe) {
    Pair pair;
    const auto header = htonl(8);
    ASSERT_EQ(::send(pair.a.get(), &header, sizeof(header), MSG_NOSIGNAL), 4);
    ASSERT_EQ(::send(pair.a.get(), "x", 1, MSG_NOSIGNAL), 1);
    std::string result;
    EXPECT_EQ(read_frame(pair.b.get(), max_request_frame, Clock::now() + 30ms, nullptr, result), Error::timeout);
    const std::string fill(4096, 'x');
    while (::send(pair.a.get(), fill.data(), fill.size(), MSG_NOSIGNAL) > 0) {}
    EXPECT_EQ(write_frame(pair.a.get(), "blocked", max_request_frame, Clock::now() + 30ms, nullptr), Error::timeout);
    Pair closed;
    closed.b = Fd{};
    EXPECT_EQ(write_frame(closed.a.get(), "x", max_request_frame, Clock::now() + 1s, nullptr), Error::unavailable);
    std::atomic_bool stop{true};
    EXPECT_EQ(read_frame(pair.b.get(), max_request_frame, Clock::now() + 1s, &stop, result), Error::unavailable);
}

TEST(LocalServer, BindsPeerIdentityToAuthenticatedPrincipal) {
    Directory directory;
    const auto path = directory.path + "/gateway.sock";
    const auto executor = std::make_shared<RecordingExecutor>();
    const auto uid = ::geteuid();
    ASSERT_NE(uid, 0U) << "Local server tests require a non-root user";
    {
        Server server(Server::LegacyTestOnly{}, path, authenticator(), gateway_policy(), executor,
                      {{uid, {"local", "agent"}}, {static_cast<uid_t>(uid + 1), {"local", "peer"}}});
        EXPECT_THROW((Server(Server::LegacyTestOnly{}, path, authenticator(), gateway_policy(), executor, {{uid, {"local", "agent"}}})), std::runtime_error);
        {
            Running running(server);
            const auto ok = call(path, uid, token('a'), read("public"));
            EXPECT_EQ(ok.error, Error::none);
            EXPECT_EQ(ok.outcome, Outcome::execution_succeeded);
            EXPECT_EQ(ok.content, "synthetic read result");
            EXPECT_EQ(call(path, uid, token('b'), read("peer-doc")).outcome, Outcome::authentication_rejected);
            EXPECT_EQ(call(path, uid, token('c'), read("public")).outcome, Outcome::authentication_rejected);
            EXPECT_EQ(call(path, static_cast<uid_t>(uid + 1), token('a'), read("public")).error, Error::unauthorized_peer);
            EXPECT_EQ(call(path, uid, token('a'), read("restricted")).outcome, Outcome::policy_denied);
            EXPECT_EQ(executor->calls().size(), 1U);
            EXPECT_FALSE(running.failed.load());
        }
    }
    EXPECT_FALSE(std::filesystem::exists(path));
}

TEST(LocalServer, DoesNotRemoveReplacementEndpoint) {
    Directory directory;
    const auto path = directory.path + "/gateway.sock";
    {
        Server server(Server::LegacyTestOnly{}, path, authenticator(), gateway_policy(), std::make_shared<RecordingExecutor>(),
                      {{::geteuid(), {"local", "agent"}}});
        std::filesystem::rename(path, directory.path + "/old.sock");
        std::ofstream(path) << "unrelated";
    }
    std::ifstream replacement(path);
    std::string text;
    replacement >> text;
    EXPECT_EQ(text, "unrelated");
    EXPECT_THROW((Server(Server::LegacyTestOnly{}, path, authenticator(), gateway_policy(), std::make_shared<RecordingExecutor>(),
                         {{::geteuid(), {"local", "agent"}}})), std::runtime_error);
}

TEST(LocalServer, RejectsMalformedEnvelopesAndStopsWithIncompleteClients) {
    Directory directory;
    const auto path = directory.path + "/gateway.sock";
    const auto executor = std::make_shared<RecordingExecutor>();
    Server server(Server::LegacyTestOnly{}, path, authenticator(), gateway_policy(), executor, {{::geteuid(), {"local", "agent"}}});
    Fd slow;
    {
        Running running(server);
        for (const auto version : {1, 2}) {
            auto fd = connect_socket(path);
            std::string payload(1, static_cast<char>(version));
            payload += "malformed";
            ASSERT_EQ(write_frame(fd.get(), payload, max_request_frame, Clock::now() + 1s, nullptr), Error::none);
            std::string bytes;
            ASSERT_EQ(read_frame(fd.get(), max_response_frame, Clock::now() + 1s, nullptr, bytes), Error::none);
            Response response;
            ASSERT_TRUE(decode_response(bytes, response));
            EXPECT_EQ(response.error, version == 1 ? Error::invalid_frame : Error::unsupported_version);
        }
        auto spoof = encode_request(token('a'), R"({"tool":"document.read","arguments":{"document_id":"public"},"subject":"peer"})");
        auto fd = connect_socket(path);
        ASSERT_EQ(write_frame(fd.get(), spoof, max_request_frame, Clock::now() + 1s, nullptr), Error::none);
        std::string bytes;
        ASSERT_EQ(read_frame(fd.get(), max_response_frame, Clock::now() + 1s, nullptr, bytes), Error::none);
        Response response;
        ASSERT_TRUE(decode_response(bytes, response));
        EXPECT_EQ(response.outcome, Outcome::request_invalid);
        EXPECT_TRUE(executor->calls().empty());
        // Leave a partial header open while the server is stopped.
        slow = connect_socket(path);
        ASSERT_EQ(::send(slow.get(), "x", 1, MSG_NOSIGNAL), 1);
    }
    EXPECT_TRUE(executor->calls().empty());
}

TEST(LocalServer, RejectsUnboundPeerBeforeDispatch) {
    Directory directory;
    const auto path = directory.path + "/gateway.sock";
    const auto executor = std::make_shared<RecordingExecutor>();
    Server server(Server::LegacyTestOnly{}, path, authenticator(), gateway_policy(), executor,
                  {{static_cast<uid_t>(::geteuid() + 1), {"local", "agent"}}});
    Running running(server);
    EXPECT_EQ(call(path, ::geteuid(), token('a'), read("public")).error, Error::unauthorized_peer);
    EXPECT_TRUE(executor->calls().empty());
}

TEST(LocalServer, ConcurrentCallsKeepResponsesAssociated) {
    Directory directory;
    const auto path = directory.path + "/gateway.sock";
    const auto executor = std::make_shared<RecordingExecutor>();
    Server server(Server::LegacyTestOnly{}, path, authenticator(), gateway_policy(), executor, {{::geteuid(), {"local", "agent"}}});
    {
        Running running(server);
        std::atomic<unsigned> failures{0};
        std::vector<std::thread> clients;
        // Limit simultaneous connections below the server's admission bound.
        for (int t = 0; t < 4; ++t) clients.emplace_back([&, t] {
            for (int n = 0; n < 10; ++n) {
                const auto payload = "client-" + std::to_string(t) + "-" + std::to_string(n);
                const auto result = call(path, ::geteuid(), token('a'), write("writable", payload));
                if (result.error != Error::none || result.outcome != Outcome::execution_succeeded) ++failures;
            }
        });
        for (auto& client : clients) client.join();
        EXPECT_EQ(failures.load(), 0U);
    }
    std::map<std::string, unsigned> counts;
    for (const auto& c : executor->calls()) {
        EXPECT_TRUE(c.write);
        EXPECT_EQ(c.id, "writable");
        ++counts[c.content];
    }
    EXPECT_EQ(counts.size(), 40U);
    for (int t = 0; t < 4; ++t) for (int n = 0; n < 10; ++n)
        EXPECT_EQ(counts["client-" + std::to_string(t) + "-" + std::to_string(n)], 1U);
}
}  // namespace
