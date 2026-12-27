#pragma once

#include "agentguard/gateway.hpp"
#include "agentguard/durable.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <vector>

namespace agentguard::local {

inline constexpr std::size_t max_request_frame = 1 + gateway::credential_bytes + gateway::max_request_bytes;
inline constexpr std::size_t max_response_frame = 36 + gateway::max_content_bytes;
inline constexpr std::size_t worker_count = 4;
inline constexpr std::size_t queue_limit = 8;
inline constexpr std::size_t connection_limit = worker_count + queue_limit;
inline constexpr auto request_timeout = std::chrono::seconds(5);
inline constexpr auto response_timeout = std::chrono::seconds(5);

enum class Error : std::uint8_t {
    none, invalid_frame, unsupported_version, unauthorized_peer, timeout, unavailable, internal, outcome_unknown
};
struct Response {
    Error error = Error::none;
    gateway::Outcome outcome = gateway::Outcome::internal_failure;
    std::string content;
    std::string approval_reference{};
};
struct Request {
    std::string credential;
    std::string json;
};

// Wire payloads exclude the four-byte network-order frame length.
[[nodiscard]] std::string encode_request(std::string_view credential, std::string_view json);
[[nodiscard]] bool decode_request(std::string_view bytes, Request& request);
[[nodiscard]] std::string encode_response(const Response& response);
[[nodiscard]] bool decode_response(std::string_view bytes, Response& response);
[[nodiscard]] std::string encode_protected_request(std::string_view credential, std::string_view json);
[[nodiscard]] bool decode_protected_request(std::string_view bytes, Request& request);
[[nodiscard]] std::string encode_protected_response(const Response& response);
[[nodiscard]] bool decode_protected_response(std::string_view bytes, Response& response);

// fd must be nonblocking. Deadlines cover the entire frame.
using Deadline = std::chrono::steady_clock::time_point;
[[nodiscard]] Error read_frame(int fd, std::size_t limit, Deadline deadline,
                               const std::atomic_bool* stopping, std::string& payload);
[[nodiscard]] Error write_frame(int fd, std::string_view payload, std::size_t limit, Deadline deadline,
                                const std::atomic_bool* stopping);

struct PeerBinding {
    uid_t uid;
    policy::Principal principal;
};

// Trusted host constructs the server. run() waits on a readable shutdown fd.
class Server {
public:
    Server(std::string socket_path, std::shared_ptr<durable::Gateway>, std::vector<PeerBinding> bindings);
#ifdef AGENTGUARD_LEGACY_TESTS
    struct LegacyTestOnly {};
    Server(LegacyTestOnly, std::string socket_path, std::shared_ptr<const gateway::Authenticator> authenticator,
           policy::PolicySnapshot snapshot, std::shared_ptr<gateway::DocumentExecutor> executor,
           std::vector<PeerBinding> bindings);
#endif
    ~Server();
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;
    void run(int shutdown_fd);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// One request per connection. Never retries a dispatched request.
[[nodiscard]] Response call(std::string_view socket_path, uid_t expected_server_uid,
                            std::string_view credential, std::string_view json);
[[nodiscard]] Response call_protected(std::string_view socket_path, uid_t expected_server_uid,
                                      std::string_view credential, std::string_view json);

}  // namespace agentguard::local
