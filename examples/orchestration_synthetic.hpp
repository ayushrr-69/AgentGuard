#pragma once
// Same-UID synthetic fixture for tests and the demonstration only.
#include "durable_synthetic.hpp"
#include "agentguard/local_transport.hpp"
#include "agentguard/orchestration.hpp"
#include <sys/eventfd.h>
#include <thread>

namespace orchestration_fixture {
struct Server {
    synthetic::Directory directory;
    synthetic::Host host;
    const std::string socket = directory.path + "/gateway.sock";
    std::unique_ptr<agentguard::local::Server> server;
    int stop_fd = -1;
    std::thread worker;
    std::atomic_bool failed{false};
    explicit Server(int limit = 10, std::shared_ptr<const agentguard::durable::Hooks> hooks = {},
                    std::optional<agentguard::policy::PolicySnapshot> snapshot = {})
        : host(directory.path, limit, std::move(hooks), true, std::move(snapshot)) {
        if (::geteuid() == 0) throw std::runtime_error("run synthetic transport as a non-root user");
        auto gateway = std::shared_ptr<agentguard::durable::Gateway>(host.gateway.get(),
            [](agentguard::durable::Gateway*) {});
        server = std::make_unique<agentguard::local::Server>(socket, gateway,
            std::vector<agentguard::local::PeerBinding>{{::geteuid(), {"demo", "agent"}}});
        stop_fd = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (stop_fd < 0) throw std::runtime_error("eventfd failed");
        try {
            worker = std::thread([this] {
                try { server->run(stop_fd); } catch (...) { failed = true; }
            });
        } catch (...) { ::close(stop_fd); throw; }
    }
    ~Server() {
        const std::uint64_t signal = 1;
        (void)::write(stop_fd, &signal, sizeof(signal));
        if (worker.joinable()) worker.join();
        ::close(stop_fd);
    }
};
inline std::string read(std::string_view doc) {
    return synthetic::Json{{"tool", "document.read"}, {"arguments", {{"document_id", doc}}}}.dump();
}
inline std::string write(std::string_view doc, std::string_view content) {
    return synthetic::Json{{"tool", "document.write"},
        {"arguments", {{"document_id", doc}, {"content", content}}}}.dump();
}
} // namespace orchestration_fixture
