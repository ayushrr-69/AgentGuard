#include "agentguard/local_transport.hpp"
#include "internal.hpp"

#include <nlohmann/json.hpp>
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <sys/stat.h>

namespace {
using namespace agentguard;
std::string credential_file(const char* path, bool root_fixture) {
    if (root_fixture && std::string_view(path) != "/var/lib/agentguard-m2c/fixture/stolen")
        throw std::runtime_error("invalid credential fixture");
    local::detail::Fd fd(::open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    struct stat st{};
    if (!fd || ::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode) ||
        (root_fixture ? (st.st_uid != 0 || (st.st_mode & 07777) != 0440) :
         (st.st_uid != ::geteuid() || ((st.st_mode & 07777) != 0600 && (st.st_mode & 07777) != 0400))) ||
        st.st_nlink != 1 || st.st_size != gateway::credential_bytes)
        throw std::runtime_error("invalid credential file");
    std::string result;
    char buffer[64];
    while (result.size() < gateway::credential_bytes) {
        const auto n = ::read(fd.get(), buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0 || result.size() + static_cast<std::size_t>(n) > gateway::credential_bytes)
            throw std::runtime_error("invalid credential file");
        result.append(buffer, static_cast<std::size_t>(n));
    }
    return result;
}
const char* outcome_name(gateway::Outcome outcome) {
    using O = gateway::Outcome;
    switch (outcome) {
    case O::authentication_rejected: return "authentication_rejected";
    case O::request_invalid: return "request_invalid";
    case O::tool_unsupported: return "tool_unsupported";
    case O::policy_denied: return "policy_denied";
    case O::approval_required: return "approval_required";
    case O::execution_succeeded: return "execution_succeeded";
    case O::execution_failed_no_effect: return "execution_failed_no_effect";
    case O::execution_uncertain: return "execution_uncertain";
    case O::internal_failure: return "internal_failure";
    case O::budget_rejected: return "budget_rejected";
    case O::replay_rejected: return "replay_rejected";
    }
    return "internal_failure";
}
const char* error_name(local::Error error) {
    using E = local::Error;
    switch (error) {
    case E::none: return "none";
    case E::invalid_frame: return "invalid_frame";
    case E::unsupported_version: return "unsupported_version";
    case E::unauthorized_peer: return "unauthorized_peer";
    case E::timeout: return "timeout";
    case E::unavailable: return "unavailable";
    case E::internal: return "internal";
    case E::outcome_unknown: return "outcome_unknown";
    }
    return "internal";
}
}
int main(int argc, char** argv) {
    try {
        const bool fixture = argc > 7 && std::string_view(argv[argc - 1]) == "--root-fixture";
        const int count = argc - (fixture ? 1 : 0);
        if (::geteuid() == 0 || (count != 7 && count != 8)) throw std::runtime_error("invalid invocation");
        uid_t uid{};
        const std::string_view number(argv[3]);
        const auto parsed = std::from_chars(number.data(), number.data() + number.size(), uid);
        if (parsed.ec != std::errc{} || parsed.ptr != number.data() + number.size() || uid == 0)
            throw std::runtime_error("invalid invocation");
        const std::string_view action(argv[4]);
        if (action != "read" && action != "write") throw std::runtime_error("invalid invocation");
        nlohmann::json args{{"document_id", argv[5]}};
        if (action == "write") {
            std::string content;
            char buffer[4096];
            while (std::cin) {
                std::cin.read(buffer, sizeof(buffer));
                const auto n = static_cast<std::size_t>(std::cin.gcount());
                if (n > gateway::max_content_bytes - content.size()) throw std::runtime_error("invalid input");
                content.append(buffer, n);
            }
            if (!std::cin.eof()) throw std::runtime_error("invalid input");
            args["content"] = content;
        }
        nlohmann::json envelope{{"tool", action == "read" ? "document.read" : "document.write"},
                                {"arguments", args}, {"request_id", argv[6]}};
        if (count == 8) envelope["approval_id"] = argv[7];
        const auto request = envelope.dump();
        const auto credential = credential_file(argv[2], fixture);
        const auto response = local::call_protected(argv[1], uid, credential, request);
        if (response.error != local::Error::none) {
            std::cerr << "transport: " << error_name(response.error) << '\n';
            return 2;
        }
        std::cout << outcome_name(response.outcome) << '\n';
        if (!response.approval_reference.empty()) std::cout << "approval_id " << response.approval_reference << '\n';
        if (response.outcome == gateway::Outcome::execution_succeeded && action == "read") std::cout << response.content << '\n';
        return response.outcome == gateway::Outcome::execution_succeeded ? 0 : 3;
    } catch (...) {
        std::cerr << "Invalid invocation, input or credential file\n";
        return 1;
    }
}
