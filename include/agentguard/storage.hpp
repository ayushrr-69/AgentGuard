#pragma once

#include <cstddef>
#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace agentguard::approval { class Service; }
namespace agentguard::budget { class Service; }
namespace agentguard::durable { class Journal; }
namespace agentguard::publication { class Service; }
namespace agentguard::storage {

inline constexpr std::size_t max_state_key = 64;
inline constexpr std::size_t max_state_value = 1024;
inline constexpr std::size_t max_audit_page = 128;

enum class ErrorCode {
    invalid_input, unsupported_schema, busy, constraint, operation_limit,
    storage_failure, audit_write_failed, transaction_failed, commit_uncertain
};
[[nodiscard]] std::string_view to_string(ErrorCode) noexcept;

class Error final : public std::runtime_error {
public:
    explicit Error(ErrorCode code, int sqlite_code = 0, std::int64_t lock_wait_us = 0);
    [[nodiscard]] ErrorCode code() const noexcept { return code_; }
    [[nodiscard]] int sqlite_code() const noexcept { return sqlite_code_; }
    [[nodiscard]] std::int64_t lock_wait_us() const noexcept { return lock_wait_us_; }
private:
    ErrorCode code_;
    int sqlite_code_;
    std::int64_t lock_wait_us_;
};

// Numeric values are persisted and must never be reassigned.
enum class AuditKind : int { decision = 1, dispatch_intent = 2, execution_result = 3, approval_claim = 4,
                             budget_reservation = 5, budget_settlement = 6, policy_publication = 7,
                             approval_decision = 8 };
enum class AuditOutcome : int {
    allowed = 1, denied = 2, approval_required = 3, pending = 4,
    succeeded = 5, failed_no_effect = 6, uncertain = 7, claimed = 8,
    reserved = 9, confirmed_success = 10, confirmed_no_effect = 11, retained_uncertain = 12,
    published = 13, approved = 14, rejected = 15
};
[[nodiscard]] std::string_view to_string(AuditKind) noexcept;
[[nodiscard]] std::string_view to_string(AuditOutcome) noexcept;
// Shared wire names and valid persisted pairs. Header-only so read-only consumers
// need not link the writable storage implementation.
[[nodiscard]] constexpr std::string_view audit_name(AuditKind k) noexcept {
    constexpr std::string_view names[] = {"DECISION","DISPATCH_INTENT","EXECUTION_RESULT",
        "APPROVAL_CLAIM","BUDGET_RESERVATION","BUDGET_SETTLEMENT","POLICY_PUBLICATION","APPROVAL_DECISION"};
    const auto n = static_cast<int>(k);
    return n >= 1 && n <= 8 ? names[n-1] : "UNKNOWN";
}
[[nodiscard]] constexpr std::string_view audit_name(AuditOutcome o) noexcept {
    constexpr std::string_view names[] = {"ALLOWED","DENIED","APPROVAL_REQUIRED","PENDING",
        "SUCCEEDED","FAILED_NO_EFFECT","UNCERTAIN","CLAIMED","RESERVED","CONFIRMED_SUCCESS",
        "CONFIRMED_NO_EFFECT","RETAINED_UNCERTAIN","PUBLISHED","APPROVED","REJECTED"};
    const auto n = static_cast<int>(o);
    return n >= 1 && n <= 15 ? names[n-1] : "UNKNOWN";
}
[[nodiscard]] constexpr bool valid_audit_pair(std::int64_t k, std::int64_t o) noexcept {
    return (k == 1 && o >= 1 && o <= 3) || (k == 2 && o == 4) ||
           (k == 3 && o >= 5 && o <= 7) || (k == 4 && o == 8) ||
           (k == 5 && o == 9) || (k == 6 && o >= 10 && o <= 12) || (k == 7 && o == 13) ||
           (k == 8 && (o == 14 || o == 15));
}

// Correlation is an opaque, non-secret 32-character lowercase hex identifier.
// The API has no free-text message, credential or document payload field.
struct AuditEvent {
    std::string correlation;
    AuditKind kind;
    AuditOutcome outcome;
    std::int64_t timestamp_ms;
    bool operator==(const AuditEvent&) const = default;
};
struct AuditRecord {
    std::int64_t sequence;
    AuditEvent event;
};
struct AuditPage {
    std::vector<AuditRecord> records;
    // Present when another record existed at the time this page was read.
    std::optional<std::int64_t> next_cursor;
};

// One serialized connection per Store. Separate stores may open the same
// trusted local file. Transactions are thread-affine and must be destroyed on
// the creating thread. Do not call Store methods while holding its transaction.
class Store {
    struct Impl;
public:
    // Opt-in aggregate diagnostics for a trusted host. No request data is recorded.
    struct LockDiagnostics {
        std::uint64_t acquisitions = 0, timeouts = 0, queue_rejected = 0, waiting = 0, peak_waiting = 0;
        std::uint64_t transaction_acquisitions = 0, read_acquisitions = 0;
        std::uint64_t max_wait_us = 0, max_hold_us = 0, total_hold_us = 0;
        std::uint64_t begin_us = 0, body_us = 0, commit_us = 0, rollback_us = 0;
        std::uint64_t consecutive_acquisitions = 0, sqlite_busy = 0, sqlite_other_errors = 0;
        // Gateway phase 0..7, or 8 for operations outside a gateway.
        std::array<std::uint64_t, 9> phase_acquisitions{};
    };
    struct LockEvent {
        // Monotonic microseconds, with zero for an absent acquisition or release.
        std::uint64_t wait_start_us = 0, acquired_us = 0, released_us = 0;
        unsigned phase = 8;
        std::size_t queued = 0;
        bool transaction = false, timed_out = false;
    };
    void enable_lock_diagnostics() noexcept;
    [[nodiscard]] LockDiagnostics lock_diagnostics() const noexcept;
    // At most the most recent 64 completed or timed-out admissions.
    [[nodiscard]] std::vector<LockEvent> lock_events() const;
    // The transaction retains exclusive Store ownership until destruction, even
    // after commit or a failed commit. End its scope before calling Store again.
    class Transaction {
    public:
        ~Transaction();
        Transaction(const Transaction&) = delete;
        Transaction& operator=(const Transaction&) = delete;
        Transaction(Transaction&&) = delete;
        Transaction& operator=(Transaction&&) = delete;
        void put_state(std::string_view key, std::string_view value);
        [[nodiscard]] std::optional<std::string> get_state(std::string_view key);
        void append_audit(const AuditEvent& event);
        void commit();
    private:
        friend class Store;
        friend class agentguard::approval::Service;
        friend class agentguard::budget::Service;
        friend class agentguard::durable::Journal;
        friend class agentguard::publication::Service;
        struct Scope;
        explicit Transaction(std::shared_ptr<Impl> impl);
        std::unique_ptr<Scope> scope_;
    };

    // Parent directory and existing file must be trusted and private.
    explicit Store(const std::string& absolute_path);
    ~Store();
    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;
    Store(Store&&) = delete;
    Store& operator=(Store&&) = delete;
    [[nodiscard]] Transaction begin();
    [[nodiscard]] std::string path() const;
    [[nodiscard]] std::optional<std::string> get_state(std::string_view key);
    [[nodiscard]] std::vector<AuditRecord> read_audit(std::string_view correlation,
                                                     std::size_t limit = max_audit_page);
    // Zero starts the scan. Continue with the returned sequence cursor.
    [[nodiscard]] AuditPage read_audit_page(std::string_view correlation, std::size_t limit = max_audit_page,
                                            std::int64_t after_sequence = 0);
private:
    friend class agentguard::approval::Service;
    friend class agentguard::budget::Service;
    friend class agentguard::durable::Journal;
    friend class agentguard::publication::Service;
    std::shared_ptr<Impl> impl_;
};

}  // namespace agentguard::storage
