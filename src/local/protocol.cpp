#include "agentguard/local_transport.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <climits>
#include <cstring>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>

namespace agentguard::local {
namespace {
constexpr unsigned char version = 1;
constexpr gateway::Outcome outcomes[]{
    gateway::Outcome::authentication_rejected, gateway::Outcome::request_invalid,
    gateway::Outcome::tool_unsupported, gateway::Outcome::policy_denied,
    gateway::Outcome::approval_required, gateway::Outcome::execution_succeeded,
    gateway::Outcome::execution_failed_no_effect, gateway::Outcome::execution_uncertain,
    gateway::Outcome::internal_failure, gateway::Outcome::budget_rejected, gateway::Outcome::replay_rejected};
bool reference_format(std::string_view s) {
    return s.size() == 32 && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
bool credential_format(std::string_view s) {
    return s.size() == gateway::credential_bytes && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
Error transfer(int fd, char* data, std::size_t size, bool sending, Deadline deadline,
               const std::atomic_bool* stopping) {
    std::size_t done = 0;
    while (done < size) {
        if (stopping && stopping->load()) return Error::unavailable;
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return Error::timeout;
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
        const int wait = static_cast<int>(std::min<std::int64_t>(remaining, 50));
        pollfd p{fd, static_cast<short>(sending ? POLLOUT : POLLIN), 0};
        const int ready = ::poll(&p, 1, wait);
        if (ready < 0) { if (errno == EINTR) continue; return Error::unavailable; }
        if (ready == 0) continue;
        if (p.revents & POLLNVAL) return Error::unavailable;
        const auto n = sending ? ::send(fd, data + done, size - done, MSG_NOSIGNAL | MSG_DONTWAIT)
                               : ::recv(fd, data + done, size - done, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return Error::unavailable;
        }
        if (n == 0) return Error::unavailable;
        done += static_cast<std::size_t>(n);
    }
    return Error::none;
}
}

std::string encode_request(std::string_view credential, std::string_view json) {
    if (!credential_format(credential) || json.empty() || json.size() > gateway::max_request_bytes)
        throw std::invalid_argument("invalid request");
    std::string bytes(1, static_cast<char>(version));
    bytes.append(credential);
    bytes.append(json);
    return bytes;
}
bool decode_request(std::string_view bytes, Request& request) {
    if (bytes.size() <= 1 + gateway::credential_bytes || bytes.size() > max_request_frame ||
        static_cast<unsigned char>(bytes[0]) != version ||
        !credential_format(bytes.substr(1, gateway::credential_bytes))) return false;
    request = {std::string(bytes.substr(1, gateway::credential_bytes)),
               std::string(bytes.substr(1 + gateway::credential_bytes))};
    return true;
}
std::string encode_protected_request(std::string_view credential, std::string_view json) {
    auto bytes = encode_request(credential, json);
    bytes[0] = 2;
    return bytes;
}
bool decode_protected_request(std::string_view bytes, Request& request) {
    if (bytes.empty() || bytes[0] != 2) return false;
    std::string legacy(bytes);
    legacy[0] = 1;
    return decode_request(legacy, request);
}
std::string encode_protected_response(const Response& response) {
    if (!response.approval_reference.empty() &&
        (response.error != Error::none || response.outcome != gateway::Outcome::approval_required ||
         !reference_format(response.approval_reference))) throw std::invalid_argument("invalid response");
    auto bytes = encode_response(response);
    bytes[0] = 2;
    bytes.insert(3, response.approval_reference);
    bytes.insert(3, 1, static_cast<char>(response.approval_reference.size()));
    return bytes;
}
bool decode_protected_response(std::string_view bytes, Response& response) {
    if (bytes.size() < 4 || bytes.size() > max_response_frame || bytes[0] != 2) return false;
    const auto length = static_cast<unsigned char>(bytes[3]);
    if ((length != 0 && length != 32) || bytes.size() < 4U + length) return false;
    const auto ref = bytes.substr(4, length);
    if (length && !reference_format(ref)) return false;
    std::string legacy(bytes.substr(0, 3));
    legacy[0] = 1;
    legacy.append(bytes.substr(4 + length));
    Response result;
    if (!decode_response(legacy, result) || (length && (result.error != Error::none ||
        result.outcome != gateway::Outcome::approval_required))) return false;
    result.approval_reference = ref;
    response = std::move(result);
    return true;
}
std::string encode_response(const Response& response) {
    const auto it = std::find(std::begin(outcomes), std::end(outcomes), response.outcome);
    if (it == std::end(outcomes) || response.content.size() > gateway::max_content_bytes ||
        (!response.content.empty() && (response.error != Error::none ||
         response.outcome != gateway::Outcome::execution_succeeded)))
        throw std::invalid_argument("invalid response");
    std::string bytes{static_cast<char>(version), static_cast<char>(response.error),
                      static_cast<char>(it - std::begin(outcomes))};
    bytes += response.content;
    return bytes;
}
bool decode_response(std::string_view bytes, Response& response) {
    if (bytes.size() < 3 || bytes.size() > max_response_frame ||
        static_cast<unsigned char>(bytes[0]) != version ||
        static_cast<unsigned char>(bytes[1]) > static_cast<unsigned char>(Error::outcome_unknown) ||
        static_cast<unsigned char>(bytes[2]) >= std::size(outcomes)) return false;
    const auto error = static_cast<Error>(bytes[1]);
    const auto outcome = outcomes[static_cast<unsigned char>(bytes[2])];
    if (bytes.size() > 3 && (error != Error::none || outcome != gateway::Outcome::execution_succeeded)) return false;
    response = {error, outcome, std::string(bytes.substr(3))};
    return true;
}
Error read_frame(int fd, std::size_t limit, Deadline deadline, const std::atomic_bool* stopping, std::string& payload) {
    std::uint32_t length = 0;
    auto result = transfer(fd, reinterpret_cast<char*>(&length), sizeof(length), false, deadline, stopping);
    if (result != Error::none) return result;
    const auto size = static_cast<std::size_t>(ntohl(length));
    if (size == 0 || size > limit || size > max_request_frame) return Error::invalid_frame;
    std::string buffer(size, '\0');
    result = transfer(fd, buffer.data(), size, false, deadline, stopping);
    if (result == Error::none) payload = std::move(buffer);
    return result;
}
Error write_frame(int fd, std::string_view payload, std::size_t limit, Deadline deadline,
                  const std::atomic_bool* stopping) {
    if (payload.empty() || payload.size() > limit || payload.size() > max_request_frame) return Error::invalid_frame;
    auto length = htonl(static_cast<std::uint32_t>(payload.size()));
    auto result = transfer(fd, reinterpret_cast<char*>(&length), sizeof(length), true, deadline, stopping);
    if (result != Error::none) return result;
    // send() does not modify the input buffer.
    return transfer(fd, const_cast<char*>(payload.data()), payload.size(), true, deadline, stopping);
}
}  // namespace agentguard::local
