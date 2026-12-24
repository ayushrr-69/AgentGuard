#pragma once

#include "agentguard/gateway.hpp"
#include "policy_test_helpers.hpp"

#include <mutex>
#include <stdexcept>

namespace gateway_test {
using namespace agentguard::gateway;
using namespace policy_test;

// Deterministic synthetic fixtures. Runtime credentials must use generate_credential().
inline std::string token(char c) { return std::string(credential_bytes, c); }
inline std::shared_ptr<const BearerAuthenticator> authenticator() {
    const std::vector<CredentialRegistration> registrations{{token('a'), {"local", "agent"}}, {token('b'), {"local", "peer"}}};
    return std::get<std::shared_ptr<const BearerAuthenticator>>(BearerAuthenticator::create(registrations));
}
inline std::string read(std::string id) {
    return "{\"tool\":\"document.read\",\"arguments\":{\"document_id\":\"" + id + "\"}}";
}
inline std::string write(std::string id, std::string content = "synthetic") {
    return "{\"tool\":\"document.write\",\"arguments\":{\"document_id\":\"" + id + "\",\"content\":\"" + content + "\"}}";
}
inline PolicySnapshot gateway_policy() {
    return snapshot({rule("read", "allow", "public"), rule("review", "require_approval", "reviewed"),
        rule("deny", "deny", "restricted"), rule("write", "allow", "writable", "local", "agent", "document.write", "write"),
        rule("peer", "allow", "peer-doc", "local", "peer")});
}
struct Call { bool write; std::string id; std::string content; };
class RecordingExecutor final : public DocumentExecutor {
public:
    enum class Mode { success, failed, uncertain, throws };
    explicit RecordingExecutor(Mode mode = Mode::success) : mode_(mode) {}
    ExecutionResult read(const DocumentRead& op) override { return record({false, op.document_id(), {}}); }
    ExecutionResult write(const DocumentWrite& op) override { return record({true, op.document_id(), op.content()}); }
    std::vector<Call> calls() const { std::lock_guard lock(mutex_); return calls_; }
private:
    ExecutionResult record(Call call) {
        std::lock_guard lock(mutex_);
        calls_.push_back(std::move(call));
        if (mode_ == Mode::throws) throw std::runtime_error("sensitive executor detail");
        if (mode_ == Mode::failed) return {ExecutionStatus::failed_no_effect, "sensitive detail"};
        if (mode_ == Mode::uncertain) return {ExecutionStatus::uncertain, "sensitive detail"};
        return {ExecutionStatus::succeeded, "synthetic read result"};
    }
    const Mode mode_;
    mutable std::mutex mutex_;
    std::vector<Call> calls_;
};
}  // namespace gateway_test
