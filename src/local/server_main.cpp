#include "agentguard/filesystem_executor.hpp"
#include "agentguard/local_transport.hpp"
#include "internal.hpp"

#include <nlohmann/json.hpp>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <fcntl.h>
#include <iostream>
#include <limits>
#include <pthread.h>
#include <set>
#include <sys/signalfd.h>
#include <sys/stat.h>

namespace {
using namespace agentguard;
struct Clock final : approval::Clock {
    std::int64_t now_ms() const override {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
    }
};
// No human approval or reconciliation endpoint is installed by this server.
struct NoApprover final : approval::ApproverAuthority {
    std::optional<policy::Principal> authorize(std::string_view, std::string_view, bool) const override { return {}; }
};
struct NoSettlement final : budget::SettlementAuthority {
    bool authorize(std::string_view, std::string_view, budget::Outcome, bool) const override { return false; }
};
using local::detail::Fd;
using Json = nlohmann::json;
std::string config_file(const char* path) {
    Fd fd(::open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK));
    struct stat st{};
    if (!fd || ::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != ::geteuid() ||
        (st.st_mode & 07777) != 0600 || st.st_nlink != 1 || st.st_size < 0 || st.st_size > 1048576)
        throw std::runtime_error("invalid configuration");
    std::string data;
    char buffer[4096];
    for (;;) {
        const auto n = ::read(fd.get(), buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) throw std::runtime_error("invalid configuration");
        if (n == 0) break;
        if (data.size() + static_cast<std::size_t>(n) > 1048576) throw std::runtime_error("invalid configuration");
        data.append(buffer, static_cast<std::size_t>(n));
    }
    return data;
}
Json parse_config(const std::string& text) {
    std::vector<std::set<std::string>> keys;
    auto callback = [&keys](int depth, Json::parse_event_t event, Json& value) {
        if (depth > 12) throw std::runtime_error("invalid configuration");
        using E = Json::parse_event_t;
        if (event == E::object_start) keys.emplace_back();
        if (event == E::key && !keys.back().insert(value.get<std::string>()).second)
            throw std::runtime_error("invalid configuration");
        if (event == E::object_end) keys.pop_back();
        return true;
    };
    return Json::parse(text, callback);
}
void fields(const Json& value, std::initializer_list<const char*> names) {
    if (!value.is_object() || value.size() != names.size()) throw std::runtime_error("invalid configuration");
    for (auto name : names) if (!value.contains(name)) throw std::runtime_error("invalid configuration");
}
void generate_pipe(const char* number) {
    int fd = -1;
    const std::string_view text(number);
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), fd);
    struct stat st{};
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || fd < 3 ||
        ::fstat(fd, &st) != 0 || !S_ISFIFO(st.st_mode)) throw std::runtime_error("invalid credential pipe");
    const auto credential = gateway::generate_credential();
    std::size_t offset = 0;
    while (offset < credential.size()) {
        const auto n = ::write(fd, credential.data() + offset, credential.size() - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) throw std::runtime_error("credential generation failed");
        offset += static_cast<std::size_t>(n);
    }
}
}

int main(int argc, char** argv) {
    try {
        if (::geteuid() == 0) throw std::runtime_error("root execution refused");
        if (argc == 3 && std::string_view(argv[1]) == "--generate-credential-fd") {
            generate_pipe(argv[2]);
            return 0;
        }
        if (argc != 2) throw std::runtime_error("invalid invocation");
        sigset_t signals;
        ::sigemptyset(&signals);
        ::sigaddset(&signals, SIGINT);
        ::sigaddset(&signals, SIGTERM);
        if (::pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) throw std::runtime_error("signal setup failed");
        Fd shutdown(::signalfd(-1, &signals, SFD_CLOEXEC | SFD_NONBLOCK));
        if (!shutdown) throw std::runtime_error("signal setup failed");
        const auto config = parse_config(config_file(argv[1]));
        fields(config, {"socket_path", "storage_path", "documents", "principals", "policy", "database_path", "budget"});
        std::vector<gateway::DocumentRegistration> documents;
        const auto& docs = config.at("documents");
        if (!docs.is_array() || docs.size() > 4096) throw std::runtime_error("invalid configuration");
        for (const auto& doc : docs) {
            fields(doc, {"id", "filename"});
            documents.push_back({doc.at("id").get<std::string>(), doc.at("filename").get<std::string>()});
        }
        std::vector<gateway::CredentialRegistration> credentials;
        std::vector<local::PeerBinding> bindings;
        const auto& principals = config.at("principals");
        if (!principals.is_array() || principals.size() > gateway::max_credentials) throw std::runtime_error("invalid configuration");
        for (const auto& principal : principals) {
            fields(principal, {"uid", "issuer", "subject", "credential"});
            const auto& uid = principal.at("uid");
            if (!uid.is_number_unsigned() || uid.get<std::uint64_t>() == 0 ||
                uid.get<std::uint64_t>() >= std::numeric_limits<uid_t>::max()) throw std::runtime_error("invalid configuration");
            policy::Principal p{principal.at("issuer").get<std::string>(), principal.at("subject").get<std::string>()};
            credentials.push_back({principal.at("credential").get<std::string>(), p});
            bindings.push_back({static_cast<uid_t>(uid.get<std::uint64_t>()), std::move(p)});
        }
        auto auth = gateway::BearerAuthenticator::create(credentials);
        auto snapshot = policy::PolicySnapshot::parse(config.at("policy").dump());
        auto storage = gateway::FilesystemExecutor::create(config.at("storage_path").get<std::string>(), documents);
        if (!std::holds_alternative<std::shared_ptr<const gateway::BearerAuthenticator>>(auth) ||
            !std::holds_alternative<policy::PolicySnapshot>(snapshot) ||
            !std::holds_alternative<std::shared_ptr<gateway::FilesystemExecutor>>(storage))
            throw std::runtime_error("invalid configuration");
        const auto& limits = config.at("budget");
        fields(limits, {"principals", "documents", "permitted_documents"});
        budget::Configuration budget_config;
        for (const auto* name : {"principals", "documents", "permitted_documents"})
            if (!limits.at(name).is_array() || limits.at(name).size() > budget::max_accounts)
                throw std::runtime_error("invalid configuration");
        for (const auto& item : limits.at("principals")) {
            fields(item, {"issuer", "subject", "limit"});
            budget_config.principals.push_back({{item.at("issuer").get<std::string>(),
                item.at("subject").get<std::string>()}, item.at("limit").get<std::int64_t>()});
        }
        for (const auto& item : limits.at("documents")) {
            fields(item, {"id", "limit"});
            budget_config.documents.push_back({item.at("id").get<std::string>(), item.at("limit").get<std::int64_t>()});
        }
        budget_config.permitted_documents = limits.at("permitted_documents").get<std::vector<std::string>>();
        Clock clock;
        NoApprover approver;
        NoSettlement settlement;
        storage::Store store(config.at("database_path").get<std::string>());
        approval::Service approvals(store, clock, approver);
        budget::Service budgets(store, clock, settlement, std::move(budget_config));
        auto durable_gateway = std::make_shared<durable::Gateway>(store, budgets, approvals,
            std::get<std::shared_ptr<const gateway::BearerAuthenticator>>(auth),
            std::get<policy::PolicySnapshot>(snapshot), std::get<std::shared_ptr<gateway::FilesystemExecutor>>(storage));
        local::Server server(config.at("socket_path").get<std::string>(), durable_gateway, std::move(bindings));
        std::cout << "AgentGuard local server ready" << std::endl;
        server.run(shutdown.get());
    } catch (...) {
        std::cerr << "AgentGuard server initialization or operation failed\n";
        return 1;
    }
}
