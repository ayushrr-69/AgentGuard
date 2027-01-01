#pragma once

#include "agentguard/budget.hpp"
#include "agentguard/gateway.hpp"

#include <memory>

namespace agentguard::durable {
class Journal;
// Acquire before opening Store in an operational host. Keep alive until all
// gateway/recovery work and database connections have stopped.
class DatabaseOwner {
public:
    explicit DatabaseOwner(const std::string& absolute_path);
    ~DatabaseOwner();
    DatabaseOwner(const DatabaseOwner&) = delete;
    DatabaseOwner& operator=(const DatabaseOwner&) = delete;
    [[nodiscard]] const std::string& path() const noexcept;
private:
    friend class Gateway;
    friend class Recovery;
    void attach(const std::string&);
    void detach() noexcept;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
enum class State : int { pending = 1, success = 2, no_effect = 3, uncertain = 4 };
struct Status {
    std::string intent, reservation, request_id;
    policy::Principal principal;
    State state;
};
struct Result {
    gateway::Outcome outcome;
    std::string content;
    std::string approval_reference;
};
// Optional trusted host instrumentation. Implementations must be thread-safe.
enum class Checkpoint { before_authorization_commit, after_intent_commit, after_execution, after_outcome_commit };
enum class OperationPhase { authentication, admission, policy, validation, approval, reservation, execution, settlement };
// Trusted host diagnostics only. Never included in gateway responses.
struct StorageFailure {
    OperationPhase phase;
    storage::ErrorCode code;
    int sqlite_primary;
    std::int64_t local_lock_wait_us;
    std::int64_t phase_elapsed_us;
    std::int64_t transaction_us;
};
class Hooks {
public:
    virtual ~Hooks() = default;
    virtual void reached(Checkpoint) const = 0;
    // Trusted diagnostic observation of the actual policy evaluation.
    virtual void evaluated(const policy::Result&) const {}
    virtual void storage_failed(const StorageFailure&) const {}
};
class Gateway {
public:
    Gateway(storage::Store&, budget::Service&, approval::Service&,
            std::shared_ptr<const gateway::Authenticator>, policy::PolicySnapshot,
            std::shared_ptr<gateway::DocumentExecutor>, std::shared_ptr<const Hooks> = {},
            std::shared_ptr<DatabaseOwner> = {}, std::shared_ptr<const policy::Admission> = {});
    ~Gateway();
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;
    [[nodiscard]] Result handle(std::string_view credential, std::string_view json) const;
    [[nodiscard]] std::optional<policy::Principal> authenticate(std::string_view credential) const;
    [[nodiscard]] std::optional<Status> status(std::string_view credential, std::string_view request_id) const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
// Exclusive offline owner. Opening fails while a gateway owns the database.
class Recovery {
public:
    Recovery(storage::Store&, budget::Service&, std::shared_ptr<DatabaseOwner> = {});
    ~Recovery();
    Recovery(const Recovery&) = delete;
    Recovery& operator=(const Recovery&) = delete;
    [[nodiscard]] std::vector<Status> unresolved(std::string_view after = {}, std::size_t limit = 128) const;
    void reconcile(std::string_view intent, budget::Outcome, std::string_view proof);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace agentguard::durable
