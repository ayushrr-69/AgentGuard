#include "internal.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cctype>
#include <limits>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace agentguard::ollama::detail {
namespace {
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
constexpr std::size_t header_limit = 16384;
constexpr std::size_t body_limit = 262144;
struct Socket {
    int fd;
    ~Socket() { if (fd >= 0) ::close(fd); }
};
bool ready(int fd, short events, Deadline deadline) {
    for (;;) {
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (remaining <= 0) return false;
        pollfd p{fd, events, 0};
        int rc = ::poll(&p, 1, static_cast<int>(std::min<long long>(remaining, 300000)));
        if (rc < 0 && errno == EINTR) continue;
        return rc > 0 && (p.revents & (events | POLLHUP)) != 0 && !(p.revents & POLLNVAL);
    }
}
std::string lower(std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    return s;
}
std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
    return s;
}
}

std::optional<std::string> exchange(std::uint16_t port, std::string_view body, int timeout_ms) {
    if (timeout_ms <= 0 || timeout_ms > 300000 || body.size() > 16384) return {};
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    Socket sock{::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)};
    if (sock.fd < 0) return {};
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::connect(sock.fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        if (errno != EINPROGRESS || !ready(sock.fd, POLLOUT, std::min(deadline, Clock::now() + std::chrono::seconds(2)))) return {};
        int error = 0;
        socklen_t len = sizeof(error);
        if (::getsockopt(sock.fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error != 0) return {};
    }
    std::string request = "POST /api/chat HTTP/1.0\r\nHost: 127.0.0.1:" + std::to_string(port) +
        "\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " +
        std::to_string(body.size()) + "\r\n\r\n";
    request += body;
    std::size_t sent = 0;
    while (sent < request.size()) {
        if (!ready(sock.fd, POLLOUT, deadline)) return {};
        auto n = ::send(sock.fd, request.data() + sent, request.size() - sent, MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) return {};
        sent += static_cast<std::size_t>(n);
    }
    std::string response;
    std::optional<std::size_t> start, length;
    for (;;) {
        if (!ready(sock.fd, POLLIN, deadline)) return {};
        char buffer[8192];
        auto n = ::recv(sock.fd, buffer, sizeof(buffer), 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n < 0) return {};
        if (n == 0) {
            if (!start || (length && response.size() - *start != *length)) return {};
            return response.substr(*start);
        }
        response.append(buffer, static_cast<std::size_t>(n));
        if (!start) {
            auto end = response.find("\r\n\r\n");
            if (end == std::string::npos) {
                if (response.size() > header_limit) return {};
                continue;
            }
            if (end + 4 > header_limit) return {};
            auto line_end = response.find("\r\n");
            if (line_end == std::string::npos) return {};
            auto status = std::string_view(response).substr(0, line_end);
            if (!(status.starts_with("HTTP/1.0 200 ") || status.starts_with("HTTP/1.1 200 "))) return {};
            bool json = false;
            std::size_t pos = line_end + 2;
            while (pos < end) {
                auto next = response.find("\r\n", pos);
                if (next == std::string::npos || next > end) return {};
                auto line = std::string_view(response).substr(pos, next - pos);
                auto colon = line.find(':');
                if (colon == line.npos || colon == 0) return {};
                auto name = lower(std::string(line.substr(0, colon)));
                auto value = trim(line.substr(colon + 1));
                if (name == "transfer-encoding" || name == "content-encoding") return {};
                if (name == "content-type") {
                    if (json || !(value == "application/json" || value.starts_with("application/json;"))) return {};
                    json = true;
                }
                if (name == "content-length") {
                    if (length || value.empty()) return {};
                    std::size_t size = 0;
                    auto parsed = std::from_chars(value.data(), value.data() + value.size(), size);
                    if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || size > body_limit) return {};
                    length = size;
                }
                pos = next + 2;
            }
            if (!json) return {};
            start = end + 4;
        }
        const auto count = response.size() - *start;
        if (count > body_limit || (length && count > *length)) return {};
        if (length && count == *length) return response.substr(*start);
    }
}
} // namespace agentguard::ollama::detail
