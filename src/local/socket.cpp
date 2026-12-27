#include "agentguard/local_transport.hpp"
#include "internal.hpp"

#include <algorithm>
#include <cerrno>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <thread>

namespace agentguard::local {
namespace {
using detail::Fd;
bool valid_path(std::string_view path) {
    if (path.empty() || path.front() != '/' || path.size() >= sizeof(sockaddr_un::sun_path) ||
        path.find('\0') != path.npos || path.back() == '/') return false;
    std::size_t start = 1;
    while (start < path.size()) {
        const auto end = path.find('/', start);
        const auto part = path.substr(start, end == path.npos ? path.npos : end - start);
        if (part.empty() || part == "." || part == "..") return false;
        if (end == path.npos) break;
        start = end + 1;
    }
    return true;
}
sockaddr_un address(std::string_view path) {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.data(), path.size());
    return addr;
}
Fd open_parent(std::string_view path) {
    Fd dir(::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    std::size_t start = 1;
    while (dir && start < path.size()) {
        const auto end = path.find('/', start);
        const std::string part(path.substr(start, end == path.npos ? path.npos : end - start));
        dir = Fd(::openat(dir.get(), part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (end == path.npos) break;
        start = end + 1;
    }
    return dir;
}
struct Endpoint {
    Fd directory, listener;
    std::string name;
    dev_t device{};
    ino_t inode{};
    bool owned = false;
    ~Endpoint() {
        if (!owned) return;
        struct stat st{};
        if (::fstatat(directory.get(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(st.st_mode) && st.st_dev == device && st.st_ino == inode)
            ::unlinkat(directory.get(), name.c_str(), 0);
    }
    void setup(const std::string& path) {
        if (!valid_path(path)) throw std::invalid_argument("invalid socket path");
        const auto slash = path.rfind('/');
        if (slash == 0) throw std::invalid_argument("invalid socket parent");
        name = path.substr(slash + 1);
        if (!name.ends_with(".sock") || name.size() > 64 ||
            !std::all_of(name.begin(), name.end() - 5, [](char c) {
                return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            }) || name.size() == 5) throw std::invalid_argument("invalid socket name");
        directory = open_parent(std::string_view(path).substr(0, slash));
        struct stat st{};
        if (!directory || ::fstat(directory.get(), &st) != 0 || st.st_uid != ::geteuid() ||
            (st.st_mode & 0022) != 0 || (st.st_mode & 0700) != 0700)
            throw std::runtime_error("invalid socket parent");
        listener = Fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
        const auto addr = address(path);
        // bind fails if any entry already exists. Never remove a stale entry here.
        if (!listener || ::bind(listener.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0)
            throw std::runtime_error("socket unavailable");
        if (::fstatat(directory.get(), name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISSOCK(st.st_mode) ||
            st.st_uid != ::geteuid()) throw std::runtime_error("socket validation failed");
        device = st.st_dev; inode = st.st_ino; owned = true;
        if (::fchmodat(directory.get(), name.c_str(), 0660, 0) != 0 || ::listen(listener.get(), connection_limit) != 0)
            throw std::runtime_error("socket setup failed");
    }
};
class PeerAuthenticator final : public gateway::Authenticator {
public:
    PeerAuthenticator(std::shared_ptr<const gateway::Authenticator> auth, uid_t uid,
                      const std::vector<PeerBinding>& bindings)
        : auth_(std::move(auth)), uid_(uid), bindings_(bindings) {}
    std::optional<policy::Principal> authenticate(std::string_view credential) const override {
        auto principal = auth_->authenticate(credential);
        if (!principal) return {};
        for (const auto& binding : bindings_)
            if (binding.uid == uid_ && binding.principal == *principal) return principal;
        return {};
    }
private:
    const std::shared_ptr<const gateway::Authenticator> auth_;
    const uid_t uid_;
    const std::vector<PeerBinding>& bindings_;
};
}  // namespace

struct Server::Impl {
    Endpoint endpoint;
    const std::shared_ptr<const gateway::Authenticator> auth;
    const std::optional<policy::PolicySnapshot> snapshot;
    const std::shared_ptr<gateway::DocumentExecutor> executor;
    const std::shared_ptr<durable::Gateway> durable_gateway;
    const std::vector<PeerBinding> bindings;
    std::atomic_bool stopping{false};
    struct Job { Fd fd; Deadline deadline; };
    std::mutex mutex;
    std::condition_variable ready;
    std::deque<Job> queue;
    std::vector<std::thread> workers;
    bool started = false;

    Impl(const std::string& path, std::shared_ptr<const gateway::Authenticator> a, policy::PolicySnapshot p,
         std::shared_ptr<gateway::DocumentExecutor> e, std::vector<PeerBinding> b)
        : auth(std::move(a)), snapshot(std::move(p)), executor(std::move(e)), bindings(std::move(b)) {
        if (!auth || !executor || bindings.empty() || bindings.size() > gateway::max_credentials)
            throw std::invalid_argument("invalid server configuration");
        for (std::size_t i = 0; i < bindings.size(); ++i) {
            if (bindings[i].principal.issuer.empty() || bindings[i].principal.subject.empty())
                throw std::invalid_argument("invalid peer binding");
            for (std::size_t j = 0; j < i; ++j)
                if (bindings[i].principal == bindings[j].principal)
                    throw std::invalid_argument("ambiguous peer binding");
        }
        endpoint.setup(path);
    }
    Impl(const std::string& path, std::shared_ptr<durable::Gateway> gateway, std::vector<PeerBinding> b)
        : durable_gateway(std::move(gateway)), bindings(std::move(b)) {
        if (!durable_gateway || bindings.empty() || bindings.size() > gateway::max_credentials)
            throw std::invalid_argument("invalid server configuration");
        for (std::size_t i = 0; i < bindings.size(); ++i) {
            if (!bindings[i].uid || bindings[i].principal.issuer.empty() || bindings[i].principal.subject.empty())
                throw std::invalid_argument("invalid peer binding");
            for (std::size_t j = 0; j < i; ++j)
                if (bindings[i].principal == bindings[j].principal)
                    throw std::invalid_argument("ambiguous peer binding");
        }
        endpoint.setup(path);
    }
    void serve(Job job) noexcept {
        try {
            ucred peer{};
            socklen_t size = sizeof(peer);
            if (::getsockopt(job.fd.get(), SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 || size != sizeof(peer)) return;
            Response response;
            std::string bytes;
            const auto error = read_frame(job.fd.get(), max_request_frame, job.deadline, &stopping, bytes);
            if (error != Error::none) response.error = error;
            else if (std::none_of(bindings.begin(), bindings.end(), [&](const auto& b) { return b.uid == peer.uid; }))
                response.error = Error::unauthorized_peer;
            else if (static_cast<unsigned char>(bytes[0]) != (durable_gateway ? 2 : 1)) response.error = Error::unsupported_version;
            else if (durable_gateway) {
                Request request;
                if (!decode_protected_request(bytes, request)) response.error = Error::invalid_frame;
                else {
                    const auto principal = durable_gateway->authenticate(request.credential);
                    const bool bound = principal && std::any_of(bindings.begin(), bindings.end(), [&](const auto& b) {
                        return b.uid == peer.uid && b.principal == *principal;
                    });
                    if (!bound) response.outcome = gateway::Outcome::authentication_rejected;
                    else {
                        auto result = durable_gateway->handle(request.credential, request.json);
                        response.outcome = result.outcome;
                        response.content = std::move(result.content);
                        response.approval_reference = std::move(result.approval_reference);
                    }
                }
            }
            else {
                Request request;
                if (!decode_request(bytes, request)) response.error = Error::invalid_frame;
                else {
                    auto peer_auth = std::make_shared<PeerAuthenticator>(auth, peer.uid, bindings);
                    const gateway::Gateway gateway(peer_auth, *snapshot, executor);
                    auto result = gateway.handle(request.credential, request.json);
                    response.outcome = result.outcome;
                    if (result.outcome == gateway::Outcome::execution_succeeded) response.content = std::move(result.content);
                }
            }
            const auto encoded = durable_gateway ? encode_protected_response(response) : encode_response(response);
            (void)write_frame(job.fd.get(), encoded, max_response_frame,
                              std::chrono::steady_clock::now() + response_timeout, &stopping);
        } catch (...) {
            // Close the connection. A dispatched operation may already have completed.
        }
    }
    void worker() {
        for (;;) {
            std::unique_lock lock(mutex);
            ready.wait(lock, [&] { return stopping.load() || !queue.empty(); });
            if (stopping.load()) return;
            auto job = std::move(queue.front());
            queue.pop_front();
            lock.unlock();
            serve(std::move(job));
        }
    }
    void stop() noexcept {
        stopping.store(true);
        { const std::lock_guard lock(mutex); queue.clear(); }
        ready.notify_all();
        for (auto& worker_thread : workers) if (worker_thread.joinable()) worker_thread.join();
    }
    void run(int shutdown_fd) {
        if (started || shutdown_fd < 0) throw std::invalid_argument("invalid server lifecycle");
        started = true;
        try {
            for (std::size_t i = 0; i < worker_count; ++i) workers.emplace_back([this] { worker(); });
            for (;;) {
                pollfd fds[]{{endpoint.listener.get(), POLLIN, 0}, {shutdown_fd, POLLIN, 0}};
                const int n = ::poll(fds, 2, -1);
                if (n < 0) { if (errno == EINTR) continue; throw std::runtime_error("server unavailable"); }
                if (fds[1].revents) break;
                if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) throw std::runtime_error("server unavailable");
                if (!(fds[0].revents & POLLIN)) continue;
                Fd client(::accept4(endpoint.listener.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
                if (!client) {
                    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                    throw std::runtime_error("accept failed");
                }
                const std::lock_guard lock(mutex);
                if (queue.size() >= queue_limit) continue; // Close immediately under backpressure.
                queue.push_back({std::move(client), std::chrono::steady_clock::now() + request_timeout});
                ready.notify_one();
            }
        } catch (...) { stop(); throw; }
        stop();
    }
    ~Impl() { stop(); }
};

#ifdef AGENTGUARD_LEGACY_TESTS
Server::Server(LegacyTestOnly, std::string path, std::shared_ptr<const gateway::Authenticator> auth, policy::PolicySnapshot snapshot,
               std::shared_ptr<gateway::DocumentExecutor> executor, std::vector<PeerBinding> bindings)
    : impl_(std::make_unique<Impl>(path, std::move(auth), std::move(snapshot), std::move(executor), std::move(bindings))) {}
#endif
Server::Server(std::string path, std::shared_ptr<durable::Gateway> gateway, std::vector<PeerBinding> bindings)
    : impl_(std::make_unique<Impl>(path, std::move(gateway), std::move(bindings))) {}
Server::~Server() = default;
void Server::run(int shutdown_fd) { impl_->run(shutdown_fd); }

static Response call_impl(std::string_view path, uid_t expected_server_uid, std::string_view credential,
                          std::string_view json, bool protected_request) {
    if (!valid_path(path)) return {Error::invalid_frame, {}, {}};
    std::string request;
    try { request = protected_request ? encode_protected_request(credential, json) : encode_request(credential, json); }
    catch (const std::invalid_argument&) { return {Error::invalid_frame, {}, {}}; }
    Fd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!fd) return {Error::unavailable, {}, {}};
    const auto addr = address(path);
    const auto deadline = std::chrono::steady_clock::now() + request_timeout;
    if (::connect(fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
        if (errno != EINPROGRESS) return {Error::unavailable, {}, {}};
        for (;;) {
            if (std::chrono::steady_clock::now() >= deadline) return {Error::timeout, {}, {}};
            pollfd p{fd.get(), POLLOUT, 0};
            const int n = ::poll(&p, 1, 50);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) return {Error::unavailable, {}, {}};
            if (n == 0) continue;
            int error = 0;
            socklen_t size = sizeof(error);
            if (::getsockopt(fd.get(), SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0)
                return {Error::unavailable, {}, {}};
            break;
        }
    }
    ucred peer{};
    socklen_t peer_size = sizeof(peer);
    if (::getsockopt(fd.get(), SOL_SOCKET, SO_PEERCRED, &peer, &peer_size) != 0 ||
        peer_size != sizeof(peer) || peer.uid != expected_server_uid || peer.uid == 0)
        return {Error::unauthorized_peer, {}, {}};
    const auto written = write_frame(fd.get(), request, max_request_frame, deadline, nullptr);
    if (written != Error::none) return {written, {}, {}};
    std::string response;
    if (read_frame(fd.get(), max_response_frame, std::chrono::steady_clock::now() + response_timeout,
                   nullptr, response) != Error::none) return {Error::outcome_unknown, {}, {}};
    Response decoded;
    if (!(protected_request ? decode_protected_response(response, decoded) : decode_response(response, decoded)))
        return {Error::outcome_unknown, {}, {}};
    return decoded;
}
Response call(std::string_view path, uid_t uid, std::string_view credential, std::string_view json) {
    return call_impl(path, uid, credential, json, false);
}
Response call_protected(std::string_view path, uid_t uid, std::string_view credential, std::string_view json) {
    return call_impl(path, uid, credential, json, true);
}
}  // namespace agentguard::local
