#pragma once
// Synthetic-only host for the demonstration and integration tests.
#include "agentguard/durable.hpp"
#include "agentguard/filesystem_executor.hpp"
#include <nlohmann/json.hpp>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <functional>
#include <mutex>
#include <sys/stat.h>
#include <unistd.h>

namespace synthetic {
using namespace agentguard;
using O = gateway::Outcome;
using Json = nlohmann::json;
struct Directory {
    std::string path;
    Directory() {
        char name[] = "/tmp/agentguard-durable-XXXXXX";
        if (!::mkdtemp(name)) throw std::runtime_error("temporary directory failed");
        path = name;
        try {
            for (auto doc : {"doc1", "doc2", "blocked"}) {
                std::string file = path + "/" + doc + ".txt";
                std::ofstream out(file, std::ios::binary);
                out << "original " << doc;
                out.close();
                if (!out || ::chmod(file.c_str(), 0600) != 0) throw std::runtime_error("fixture failed");
            }
        } catch (...) { std::filesystem::remove_all(path); throw; }
    }
    ~Directory() { std::error_code ec; std::filesystem::remove_all(path, ec); }
    Directory(const Directory&) = delete;
};
inline std::string content(const std::string& path, const std::string& doc) {
    std::ifstream in(path + "/" + doc + ".txt", std::ios::binary);
    if (!in) throw std::runtime_error("fixture read failed");
    return {std::istreambuf_iterator<char>(in), {}};
}
inline std::string request(std::string tool, std::string doc, std::string id,
                           std::string payload = {}, std::string approval = {}) {
    Json args{{"document_id", doc}};
    if (tool == "document.write") args["content"] = payload;
    Json envelope{{"tool", tool}, {"arguments", args}, {"request_id", id}};
    if (!approval.empty()) envelope["approval_id"] = approval;
    return envelope.dump();
}
inline policy::PolicySnapshot policy() {
    Json rules = Json::array();
    int id = 0;
    for (auto tool : {"document.read", "document.write"}) {
        for (auto doc : {"doc1", "doc2", "blocked"}) {
            rules.push_back({{"rule_id", "rule" + std::to_string(++id)},
                {"effect", std::string_view(doc) == "doc1" ? "allow" :
                           std::string_view(doc) == "doc2" ? "require_approval" : "deny"},
                {"principal", {{"issuer", "demo"}, {"subject", "agent"}}},
                {"tool_id", tool}, {"action_id", std::string_view(tool) == "document.read" ? "read" : "write"},
                {"resource", {{"type", "document_id"}, {"id", doc}}}});
        }
    }
    auto parsed = policy::PolicySnapshot::parse(Json{{"schema_version", 1}, {"policy_version", "demo-v1"},
        {"rules", rules}}.dump());
    return std::get<policy::PolicySnapshot>(parsed);
}
struct Clock final : approval::Clock {
    std::atomic<std::int64_t> time{1000};
    std::int64_t now_ms() const override { return time.load(); }
};
struct Reviewer final : approval::ApproverAuthority {
    std::optional<policy::Principal> authorize(std::string_view proof, std::string_view id, bool yes) const override {
        if (proof == std::string(yes ? "approve-" : "reject-") + std::string(id))
            return policy::Principal{"demo", "reviewer"};
        return {};
    }
};
struct Settlement final : budget::SettlementAuthority {
    bool authorize(std::string_view proof, std::string_view reservation, budget::Outcome outcome, bool recovery) const override {
        return recovery && proof == std::string(reservation) + "-" + std::to_string(static_cast<int>(outcome));
    }
};
struct Recorder final : gateway::DocumentExecutor {
    std::shared_ptr<gateway::FilesystemExecutor> fs;
    std::atomic<unsigned> calls{0};
    // Set before starting a request. 0 executes, 1 fails without effect,
    // 2 returns uncertainty, 3 throws after executing.
    std::atomic<int> mode{0};
    std::mutex mutex;
    std::vector<std::pair<std::string, std::string>> writes;
    explicit Recorder(const std::string& path) {
        const std::vector<gateway::DocumentRegistration> docs{
            {"doc1", "doc1.txt"}, {"doc2", "doc2.txt"}, {"blocked", "blocked.txt"}};
        fs = std::get<std::shared_ptr<gateway::FilesystemExecutor>>(gateway::FilesystemExecutor::create(path, docs));
    }
    gateway::ExecutionResult read(const gateway::DocumentRead& op) override {
        ++calls;
        if (mode == 1) return {gateway::ExecutionStatus::failed_no_effect, {}};
        if (mode == 2) return {gateway::ExecutionStatus::uncertain, "must not leak"};
        auto result = fs->read(op);
        if (mode == 3) throw std::runtime_error("synthetic failure");
        return result;
    }
    gateway::ExecutionResult write(const gateway::DocumentWrite& op) override {
        ++calls;
        { const std::lock_guard lock(mutex); writes.emplace_back(op.document_id(), op.content()); }
        if (mode == 1) return {gateway::ExecutionStatus::failed_no_effect, {}};
        if (mode == 2) return {gateway::ExecutionStatus::uncertain, {}};
        auto result = fs->write(op);
        if (mode == 3) throw std::runtime_error("synthetic failure");
        return result;
    }
};
struct Hook final : durable::Hooks {
    std::function<void(durable::Checkpoint)> fn;
    explicit Hook(std::function<void(durable::Checkpoint)> f) : fn(std::move(f)) {}
    void reached(durable::Checkpoint point) const override { fn(point); }
};
struct Host {
    std::string credential = gateway::generate_credential();
    Clock clock;
    Reviewer reviewer;
    Settlement settlement;
    storage::Store store;
    approval::Service approvals;
    budget::Service budgets;
    std::shared_ptr<Recorder> executor;
    std::shared_ptr<const gateway::BearerAuthenticator> auth;
    std::unique_ptr<durable::Gateway> gateway;
    Host(const std::string& path, int limit = 100, std::shared_ptr<const durable::Hooks> hooks = {}, bool permit = true,
         std::optional<policy::PolicySnapshot> snapshot = {})
        : store(path + "/ledger.db"), approvals(store, clock, reviewer),
          budgets(store, clock, settlement, {{{{"demo", "agent"}, limit}},
              {{"doc1", limit}, {"doc2", limit}, {"blocked", limit}},
              permit ? std::vector<std::string>{"doc1", "doc2", "blocked"} : std::vector<std::string>{"blocked"}}),
          executor(std::make_shared<Recorder>(path)) {
        const std::vector<gateway::CredentialRegistration> registrations{{credential, {"demo", "agent"}}};
        auth = std::get<std::shared_ptr<const gateway::BearerAuthenticator>>(gateway::BearerAuthenticator::create(registrations));
        gateway = std::make_unique<durable::Gateway>(store, budgets, approvals, auth,
            snapshot ? *snapshot : policy(), executor, std::move(hooks));
    }
    durable::Result call(const std::string& json) const { return gateway->handle(credential, json); }
    void stop() { gateway.reset(); }
};
} // namespace synthetic
