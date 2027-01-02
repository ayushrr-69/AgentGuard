#include "agentguard/durable.hpp"
#include "../gateway/internal.hpp"
#include "../storage/durable_internal.hpp"
#include "../storage/timing.hpp"

#include <cerrno>
#include <chrono>
#include <atomic>
#include <fcntl.h>
#include <filesystem>
#include <linux/magic.h>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/vfs.h>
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

class SecureOwner {
    int lock_ = -1;
public:
    explicit SecureOwner(const std::string& input) {
        const std::filesystem::path path(input);
        const auto name = path.filename().string();
        if (!path.is_absolute() || path.lexically_normal() != path || name.empty() ||
            name == "." || name == ".." || input.find('\0') != input.npos)
            throw std::invalid_argument("invalid database path");
        int dir = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir < 0) throw std::runtime_error("database directory unavailable");
        try {
            for (const auto& component : path.parent_path().relative_path()) {
                const auto part = component.string();
                int next = ::openat(dir, part.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (next < 0) throw std::runtime_error("invalid database ancestor");
                ::close(dir); dir = next;
                struct stat st{};
                if (::fstat(dir, &st) != 0 || (st.st_uid != 0 && st.st_uid != ::geteuid()) ||
                    ((st.st_mode & 0022) && !(st.st_uid == 0 && (st.st_mode & S_ISVTX))))
                    throw std::runtime_error("untrusted database ancestor");
            }
            struct stat directory{};
            struct statfs fs{};
            if (::fstat(dir, &directory) != 0 || directory.st_uid != ::geteuid() ||
                (directory.st_mode & 0077) || ::fstatfs(dir, &fs) != 0 ||
                !(fs.f_type == EXT4_SUPER_MAGIC || fs.f_type == XFS_SUPER_MAGIC ||
                  fs.f_type == BTRFS_SUPER_MAGIC || fs.f_type == TMPFS_MAGIC ||
                  fs.f_type == OVERLAYFS_SUPER_MAGIC))
                throw std::runtime_error("private native database directory required");
            auto check_file = [&](const char* file) {
                struct stat st{};
                if (::fstatat(dir, file, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                    if (errno == ENOENT) return false;
                    throw std::runtime_error("invalid database file");
                }
                if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid() || st.st_nlink != 1 ||
                    (st.st_mode & 07777) != 0600 || st.st_dev != directory.st_dev)
                    throw std::runtime_error("invalid database file");
                return true;
            };
            const bool exists = check_file(name.c_str());
            for (const auto& suffix : {"-journal", "-wal", "-shm"})
                (void)check_file((name + suffix).c_str());
            const auto lock_name = name + ".gateway-lock";
            (void)check_file(lock_name.c_str());
            lock_ = ::openat(dir, lock_name.c_str(), O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
            struct stat lock_stat{};
            if (lock_ < 0 || ::fstat(lock_, &lock_stat) != 0 || !S_ISREG(lock_stat.st_mode) ||
                lock_stat.st_uid != ::geteuid() || lock_stat.st_nlink != 1 ||
                (lock_stat.st_mode & 07777) != 0600 || ::flock(lock_, LOCK_EX | LOCK_NB) != 0)
                throw std::runtime_error("database ownership unavailable");
            int file = ::openat(dir, name.c_str(), O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC |
                                (exists ? 0 : O_CREAT | O_EXCL), 0600);
            struct stat opened{}, current{};
            const bool valid = file >= 0 && ::fstat(file, &opened) == 0 &&
                ::fstatat(dir, name.c_str(), &current, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISREG(opened.st_mode) && opened.st_uid == ::geteuid() && opened.st_nlink == 1 &&
                (opened.st_mode & 07777) == 0600 && opened.st_dev == directory.st_dev &&
                opened.st_dev == current.st_dev && opened.st_ino == current.st_ino;
            if (file >= 0) ::close(file);
            if (!valid) throw std::runtime_error("invalid database file");
            ::close(dir);
        } catch (...) {
            ::close(dir);
            if (lock_ >= 0) { ::close(lock_); lock_ = -1; }
            throw;
        }
    }
    ~SecureOwner() { if (lock_ >= 0) ::close(lock_); }
};
}
struct DatabaseOwner::Impl {
    const std::string path;
    SecureOwner owner;
    std::atomic_bool attached{false};
    explicit Impl(const std::string& p) : path(p), owner(p) {}
};
DatabaseOwner::DatabaseOwner(const std::string& path) : impl_(std::make_unique<Impl>(path)) {}
DatabaseOwner::~DatabaseOwner() = default;
const std::string& DatabaseOwner::path() const noexcept { return impl_->path; }
void DatabaseOwner::attach(const std::string& path) {
    if (path != impl_->path || impl_->attached.exchange(true))
        throw std::runtime_error("database owner already attached or mismatched");
}
void DatabaseOwner::detach() noexcept { impl_->attached.store(false); }
struct Gateway::Impl {
    std::shared_ptr<DatabaseOwner> database_owner;
    std::unique_ptr<Owner> owner;
    Journal journal;
    approval::Service& approvals;
    std::shared_ptr<const gateway::Authenticator> auth;
    const policy::PolicySnapshot snapshot;
    const std::shared_ptr<gateway::DocumentExecutor> executor;
    const std::shared_ptr<const Hooks> hooks;
    const std::shared_ptr<const policy::Admission> admission;
    Impl(storage::Store& store, budget::Service& budget, approval::Service& a,
         std::shared_ptr<const gateway::Authenticator> identity, policy::PolicySnapshot policy,
         std::shared_ptr<gateway::DocumentExecutor> e, std::shared_ptr<const Hooks> h, std::shared_ptr<DatabaseOwner> o,
         std::shared_ptr<const policy::Admission> fence)
        : database_owner(std::move(o)), owner(database_owner ? nullptr : std::make_unique<Owner>(store)),
          journal(budget), approvals(a), auth(std::move(identity)),
          snapshot(std::move(policy)), executor(std::move(e)), hooks(std::move(h)), admission(std::move(fence)) {
        if ((database_owner && database_owner->path() != store.path()) ||
            !budget.uses(store) || !a.uses(store) || !auth || !executor)
            throw std::invalid_argument("invalid durable gateway dependencies");
        if (database_owner) database_owner->attach(store.path());
    }
    ~Impl() { if (database_owner) database_owner->detach(); }
    void checkpoint(Checkpoint point) const { if (hooks) hooks->reached(point); }
};
Gateway::Gateway(storage::Store& store, budget::Service& budget, approval::Service& approvals,
                 std::shared_ptr<const gateway::Authenticator> auth, policy::PolicySnapshot policy,
                 std::shared_ptr<gateway::DocumentExecutor> executor, std::shared_ptr<const Hooks> hooks,
                 std::shared_ptr<DatabaseOwner> owner, std::shared_ptr<const policy::Admission> admission)
    : impl_(std::make_unique<Impl>(store, budget, approvals, std::move(auth), std::move(policy),
                                  std::move(executor), std::move(hooks), std::move(owner), std::move(admission))) {}
Gateway::~Gateway() = default;
std::optional<policy::Principal> Gateway::authenticate(std::string_view credential) const {
    return impl_->auth->authenticate(credential);
}
Result Gateway::handle(std::string_view credential, std::string_view json) const {
    struct PhaseScope {
        unsigned previous = storage::detail::gateway_phase;
        ~PhaseScope() { storage::detail::gateway_phase = previous; }
    } phase_scope;
    storage::detail::gateway_phase = 0;
    bool dispatched = false;
    auto phase = OperationPhase::authentication;
    auto since = std::chrono::steady_clock::now();
    storage::detail::reset_transaction_timing();
    const auto enter = [&](OperationPhase next) {
        phase = next; since = std::chrono::steady_clock::now();
        storage::detail::gateway_phase = static_cast<unsigned>(next);
        storage::detail::reset_transaction_timing();
    };
    try {
        auto principal = impl_->auth->authenticate(credential);
        if (!principal) return {O::authentication_rejected, {}, {}};
        enter(OperationPhase::admission);
        // This check is the admission point. A request admitted before a
        // later stage retains this gateway's immutable snapshot.
        if (impl_->admission && !impl_->admission->permits(impl_->snapshot))
            return {O::internal_failure, {}, {}};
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
        enter(OperationPhase::policy);
        const auto evaluation = policy::evaluate(impl_->snapshot, {*principal, action.tool_id, action.resources});
        if (impl_->hooks) impl_->hooks->evaluated(evaluation);
        const auto decision = evaluation.decision;
        if (decision == policy::Decision::deny) {
            impl_->journal.denied(action, envelope.request_id, impl_->snapshot);
            return {O::policy_denied, {}, {}};
        }
        enter(OperationPhase::validation);
        impl_->journal.validate(action, impl_->snapshot);
        if (decision == policy::Decision::require_approval && envelope.approval_id.empty()) {
            enter(OperationPhase::approval);
            const auto id = impl_->journal.request_approval(impl_->approvals, action, envelope.request_id, impl_->snapshot);
            return {O::approval_required, {}, id};
        }
        enter(OperationPhase::reservation);
        auto ticket = impl_->journal.prepare(action, envelope.request_id, impl_->snapshot, envelope.approval_id,
            [&] { impl_->checkpoint(Checkpoint::before_authorization_commit); });
        impl_->checkpoint(Checkpoint::after_intent_commit);
        gateway::ExecutionResult result{gateway::ExecutionStatus::uncertain, {}};
        enter(OperationPhase::execution);
        dispatched = true;
        try { result = read ? impl_->executor->read(*read) : impl_->executor->write(*write); }
        catch (...) { result = {gateway::ExecutionStatus::uncertain, {}}; }
        impl_->checkpoint(Checkpoint::after_execution);
        auto outcome = result.status == gateway::ExecutionStatus::succeeded ? budget::Outcome::success :
                       result.status == gateway::ExecutionStatus::failed_no_effect ? budget::Outcome::no_effect :
                       budget::Outcome::uncertain;
        if (read && result.content.size() > gateway::max_content_bytes) outcome = budget::Outcome::uncertain;
        enter(OperationPhase::settlement);
        impl_->journal.complete(ticket, outcome);
        impl_->checkpoint(Checkpoint::after_outcome_commit);
        if (outcome == budget::Outcome::success)
            return {O::execution_succeeded, read ? std::move(result.content) : std::string{}, {}};
        return {outcome == budget::Outcome::no_effect ? O::execution_failed_no_effect : O::execution_uncertain, {}, {}};
    } catch (const storage::Error& e) {
        try {
            if (impl_->hooks) impl_->hooks->storage_failed({phase, e.code(), e.sqlite_code(), e.lock_wait_us(),
                std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - since).count(),
                storage::detail::last_transaction_us});
        } catch (...) {}
        return {dispatched ? O::execution_uncertain : O::internal_failure, {}, {}};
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
    std::shared_ptr<DatabaseOwner> database_owner;
    std::unique_ptr<Owner> owner;
    Journal journal;
    Impl(storage::Store& store, budget::Service& budget, std::shared_ptr<DatabaseOwner> o)
        : database_owner(std::move(o)), owner(database_owner ? nullptr : std::make_unique<Owner>(store)), journal(budget) {
        if ((database_owner && database_owner->path() != store.path()) || !budget.uses(store))
            throw std::invalid_argument("invalid recovery dependencies");
        if (database_owner) database_owner->attach(store.path());
    }
    ~Impl() { if (database_owner) database_owner->detach(); }
};
Recovery::Recovery(storage::Store& store, budget::Service& budget, std::shared_ptr<DatabaseOwner> owner)
    : impl_(std::make_unique<Impl>(store, budget, std::move(owner))) {}
Recovery::~Recovery() = default;
std::vector<Status> Recovery::unresolved(std::string_view after, std::size_t limit) const {
    return impl_->journal.unresolved(after, limit);
}
void Recovery::reconcile(std::string_view intent, budget::Outcome outcome, std::string_view proof) {
    impl_->journal.reconcile(intent, outcome, proof);
}
} // namespace agentguard::durable
