#pragma once

#include "agentguard/policy.hpp"
#include "agentguard/storage.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace agentguard::management {

// Construct only from server-side authorization. This library does not
// authenticate callers. No client-supplied principal is accepted.
struct Permissions {
    bool global_audit = false;
    bool global_approvals = false;
    bool global_budgets = false;
    bool policy_read = false;
    // Trusted management sessions only. Read access does not imply this grant.
    bool approval_decide = false;
    bool policy_publish = false;
    bool lab_run = false;
};

enum class Availability { available, forbidden, invalid_query, unavailable, incompatible_schema };
template<class T> struct Observation {
    Availability availability;
    std::optional<T> data;
    // Time of observation, not the time of the underlying event.
    std::int64_t observed_ms;
};

inline constexpr std::size_t max_page = storage::max_audit_page;
struct AuditCursor {
    std::int64_t after = 0, upper = 0;
    std::optional<std::string> correlation;
};
struct AuditPage {
    std::vector<storage::AuditRecord> records;
    std::optional<AuditCursor> next;
    std::int64_t upper;
};
struct PendingApproval {
    policy::Principal principal;
    std::string request_id;
    std::int64_t expires_ms;
};
struct BudgetAccount {
    // 1 denotes a principal account, 2 a document account.
    int scope;
    policy::Principal principal;
    std::string document;
    std::int64_t limit, spent, reserved;
};
struct ReservationCounts {
    std::int64_t pending = 0, succeeded = 0, no_effect = 0, uncertain = 0;
};
template<class T> struct BoundedList {
    std::vector<T> items;
    bool truncated = false;
};
struct PolicySummary {
    std::string version;
    std::size_t rules, allow, deny, require_approval;
    std::int64_t activated_ms;
};
// Supply only a snapshot acknowledged by the running gateway's trusted host.
// Absence means runtime policy is unavailable.
struct ActivePolicy {
    policy::PolicySnapshot snapshot;
    std::int64_t activated_ms;
};
class Reader {
public:
    // Trusted absolute database path supplied by the host. Each query opens
    // an independent read-only connection and a bounded read transaction.
    explicit Reader(std::string path);
    [[nodiscard]] Observation<AuditPage> audit(Permissions, std::size_t limit = max_page,
                                               std::optional<AuditCursor> = {},
                                               std::optional<std::string> correlation = {}) const;
    [[nodiscard]] Observation<BoundedList<PendingApproval>> pending(Permissions) const;
    [[nodiscard]] Observation<BoundedList<BudgetAccount>> accounts(Permissions) const;
    [[nodiscard]] Observation<ReservationCounts> reservations(Permissions) const;
    [[nodiscard]] static Observation<PolicySummary> policy_summary(
        Permissions, const std::optional<ActivePolicy>&);
private:
    std::string path_;
};
} // namespace agentguard::management
