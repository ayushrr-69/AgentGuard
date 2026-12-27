#include "agentguard/durable.hpp"
#include "../gateway/internal.hpp"
#include "../storage/durable_internal.hpp"

#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace agentguard::durable {
namespace {
class Owner {
    int fd_ = -1;
public:
    explicit Owner(const storage::Store& store) {
        const std::filesystem::path path(store.path());
        const auto parent = path.parent_path().string(), name = path.filename().string();
        const int dir = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct stat directory{}, database{}, lock{};
        if (dir < 0) throw std::runtime_error("private database directory required");
        const bool valid = ::fstat(dir, &directory) == 0 && directory.st_uid == ::geteuid() &&
            !(directory.st_mode & 0077) && ::fstatat(dir, name.c_str(), &database, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISREG(database.st_mode) && database.st_uid == ::geteuid() && database.st_nlink == 1 &&
            !(database.st_mode & 0022);
        if (valid) fd_ = ::openat(dir, (name + ".gateway-lock").c_str(),
                                 O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
        ::close(dir);
        if (fd_ < 0) throw std::runtime_error("gateway ownership unavailable");
        if (::fstat(fd_, &lock) != 0 || !S_ISREG(lock.st_mode) || lock.st_uid != ::geteuid() ||
            lock.st_nlink != 1 || (lock.st_mode & 0077) || ::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
            ::close(fd_); fd_ = -1;
            throw std::runtime_error("gateway ownership unavailable");
        }
    }
    ~Owner() { if (fd_ >= 0) ::close(fd_); }
    Owner(const Owner&) = delete;
    Owner& operator=(const Owner&) = delete;
};
using O = gateway::Outcome;
}
struct Gateway::Impl {
    Owner owner;
    Journal journal;
    approval::Service& approvals;
    std::shared_ptr<const gateway::Authenticator> auth;
    const policy::PolicySnapshot snapshot;
    const std::shared_ptr<gateway::DocumentExecutor> executor;
    const std::shared_ptr<const Hooks> hooks;
    Impl(storage::Store& store, budget::Service& budget, approval::Service& a,
         std::shared_ptr<const gateway::Authenticator> identity, policy::PolicySnapshot policy,
         std::shared_ptr<gateway::DocumentExecutor> e, std::shared_ptr<const Hooks> h)
        : owner(store), journal(budget), approvals(a), auth(std::move(identity)),
          snapshot(std::move(policy)), executor(std::move(e)), hooks(std::move(h)) {
        if (!budget.uses(store) || !a.uses(store) || !auth || !executor)
            throw std::invalid_argument("invalid durable gateway dependencies");
    }
    void checkpoint(Checkpoint point) const { if (hooks) hooks->reached(point); }
};
Gateway::Gateway(storage::Store& store, budget::Service& budget, approval::Service& approvals,
                 std::shared_ptr<const gateway::Authenticator> auth, policy::PolicySnapshot policy,
                 std::shared_ptr<gateway::DocumentExecutor> executor, std::shared_ptr<const Hooks> hooks)
    : impl_(std::make_unique<Impl>(store, budget, approvals, std::move(auth), std::move(policy),
                                  std::move(executor), std::move(hooks))) {}
Gateway::~Gateway() = default;
std::optional<policy::Principal> Gateway::authenticate(std::string_view credential) const {
    return impl_->auth->authenticate(credential);
}
Result Gateway::handle(std::string_view credential, std::string_view json) const {
    bool dispatched = false;
    try {
        auto principal = impl_->auth->authenticate(credential);
        if (!principal) return {O::authentication_rejected, {}, {}};
        auto parsed = gateway::detail::RequestParser::parse_envelope(json, true);
        using RequestError = gateway::detail::RequestError;
        if (const auto* e = std::get_if<RequestError>(&parsed))
            return {*e == RequestError::unsupported ? O::tool_unsupported : O::request_invalid, {}, {}};
        auto& envelope = std::get<gateway::detail::Envelope>(parsed);
        auto* read = std::get_if<gateway::DocumentRead>(&envelope.operation);
        auto* write = std::get_if<gateway::DocumentWrite>(&envelope.operation);
        if (!read && !write) return {O::request_invalid, {}, {}};
        const auto& doc = read ? read->document_id() : write->document_id();
        approval::Action action{*principal, read ? "document.read" : "document.write", read ? "read" : "write",
            {{"document_id", doc}}, {{"document_id", doc}}, std::string(impl_->snapshot.version())};
        if (write) action.arguments.emplace_back("content", write->content());
        const auto decision = policy::evaluate(impl_->snapshot, {*principal, action.tool_id, action.resources}).decision;
        if (decision == policy::Decision::deny) return {O::policy_denied, {}, {}};
        if (decision == policy::Decision::require_approval && envelope.approval_id.empty()) {
            const auto id = impl_->approvals.request_or_get(action, envelope.request_id, impl_->snapshot, 300000);
            return {O::approval_required, {}, id};
        }
        auto ticket = impl_->journal.prepare(action, envelope.request_id, impl_->snapshot, envelope.approval_id,
            [&] { impl_->checkpoint(Checkpoint::before_authorization_commit); });
        impl_->checkpoint(Checkpoint::after_intent_commit);
        gateway::ExecutionResult result{gateway::ExecutionStatus::uncertain, {}};
        dispatched = true;
        try { result = read ? impl_->executor->read(*read) : impl_->executor->write(*write); }
        catch (...) { result = {gateway::ExecutionStatus::uncertain, {}}; }
        impl_->checkpoint(Checkpoint::after_execution);
        auto outcome = result.status == gateway::ExecutionStatus::succeeded ? budget::Outcome::success :
                       result.status == gateway::ExecutionStatus::failed_no_effect ? budget::Outcome::no_effect :
                       budget::Outcome::uncertain;
        if (read && result.content.size() > gateway::max_content_bytes) outcome = budget::Outcome::uncertain;
        impl_->journal.complete(ticket, outcome);
        impl_->checkpoint(Checkpoint::after_outcome_commit);
        if (outcome == budget::Outcome::success)
            return {O::execution_succeeded, read ? std::move(result.content) : std::string{}, {}};
        return {outcome == budget::Outcome::no_effect ? O::execution_failed_no_effect : O::execution_uncertain, {}, {}};
    } catch (const budget::Error& e) {
        if (dispatched) return {O::execution_uncertain, {}, {}};
        switch (e.code()) {
        case budget::ErrorCode::policy_denied: return {O::policy_denied, {}, {}};
        case budget::ErrorCode::replay: case budget::ErrorCode::request_conflict: return {O::replay_rejected, {}, {}};
        case budget::ErrorCode::data_rejected: return {O::request_invalid, {}, {}};
        default: return {O::budget_rejected, {}, {}};
        }
    } catch (const approval::Error& e) {
        if (dispatched) return {O::execution_uncertain, {}, {}};
        return {e.code() == approval::ErrorCode::replay || e.code() == approval::ErrorCode::request_conflict
            ? O::replay_rejected : O::policy_denied, {}, {}};
    } catch (...) {
        // A failed commit can be uncertain even before execution. No call is made.
        return {dispatched ? O::execution_uncertain : O::internal_failure, {}, {}};
    }
}
std::optional<Status> Gateway::status(std::string_view credential, std::string_view request) const {
    const auto principal = impl_->auth->authenticate(credential);
    return principal ? impl_->journal.status(*principal, request) : std::nullopt;
}
struct Recovery::Impl {
    Owner owner;
    Journal journal;
    Impl(storage::Store& store, budget::Service& budget) : owner(store), journal(budget) {
        if (!budget.uses(store)) throw std::invalid_argument("invalid recovery dependencies");
    }
};
Recovery::Recovery(storage::Store& store, budget::Service& budget) : impl_(std::make_unique<Impl>(store, budget)) {}
Recovery::~Recovery() = default;
std::vector<Status> Recovery::unresolved(std::string_view after, std::size_t limit) const {
    return impl_->journal.unresolved(after, limit);
}
void Recovery::reconcile(std::string_view intent, budget::Outcome outcome, std::string_view proof) {
    impl_->journal.reconcile(intent, outcome, proof);
}
} // namespace agentguard::durable
