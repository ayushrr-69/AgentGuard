#include "agentguard/mcp.hpp"
#include <cerrno>
#include <charconv>
#include <fcntl.h>
#include <iostream>
#include <openssl/crypto.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
std::string credential_file(const char* path) {
    const int fd = ::open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) throw std::runtime_error("configuration");
    struct stat st{};
    if (::fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() ||
        ((st.st_mode & 07777) != 0400 && (st.st_mode & 07777) != 0600) ||
        st.st_nlink != 1 || st.st_size != agentguard::gateway::credential_bytes) {
        ::close(fd); throw std::runtime_error("configuration");
    }
    std::string value(agentguard::gateway::credential_bytes, '\0');
    std::size_t pos = 0;
    while (pos < value.size()) {
        const auto n = ::read(fd, value.data() + pos, value.size() - pos);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { ::close(fd); OPENSSL_cleanse(value.data(), value.size()); throw std::runtime_error("configuration"); }
        pos += static_cast<std::size_t>(n);
    }
    ::close(fd);
    return value;
}
}
int main(int argc, char** argv) {
    try {
        if (argc != 4 || ::geteuid() == 0) throw std::runtime_error("configuration");
        uid_t uid{};
        std::string_view text(argv[2]);
        auto p = std::from_chars(text.data(), text.data() + text.size(), uid);
        if (p.ec != std::errc{} || p.ptr != text.data() + text.size() || uid == 0)
            throw std::runtime_error("configuration");
        const agentguard::orchestration::Orchestrator client(argv[1], uid, credential_file(argv[3]));
        agentguard::mcp::serve(std::cin, std::cout, client);
        return std::cout ? 0 : 1;
    } catch (...) {
        std::cerr << "AgentGuard MCP configuration or stream failure\n";
        return 1;
    }
}
