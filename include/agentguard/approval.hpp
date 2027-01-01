#pragma once

#include "agentguard/policy.hpp"
#include "agentguard/storage.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace agentguard::review { class Service; }
namespace agentguard::approval {

inline constexpr std::int64_t max_ttl_ms = 86400000;
inline constexpr std::size_t max_request_id = 64;
inline constexpr std::size_t max_bindings = 10000;
inline constexpr std::size_t max_content_bytes = 65536;

enum class State { pending = 1, approved = 2, rejected = 3, expired = 4, consumed = 5 };
enum class ErrorCode {
    invalid_input, policy_denied, approval_not_required, unauthorized_approver,
    self_approval, not_found, invalid_transition, expired, binding_mismatch,
    request_conflict, replay, clock_rollback, exhausted, crypto_failure
};
[[nodiscard]] std::string_view to_string(ErrorCode) noexcept;
class Error final : public std::runtime_error {
public:
    explicit Error(ErrorCode code);
    [[nodiscard]] ErrorCode code() const noexcept { return code_; }
private:
    ErrorCode code_;
};

// Supplied by a trusted host after authentication and argument validation.
// Argument order is insignificant. Duplicate names are rejected.
struct Action {
    policy::Principal principal;
    std::string tool_id;
    std::string action_id;
    std::vector<policy::Resource> resources;
    std::vector<std::pair<std::string, std::string>> arguments;
    std::string policy_version;
};
struct ReviewBinding {
    policy::Principal principal;
    std::string request_id, action_digest;
    std::int64_t expires_ms;
};

class Clock {
public:
    virtual ~Clock() = default;
    [[nodiscard]] virtual std::int64_t now_ms() const = 0;
};
// Authenticate a human and authorize this exact approval ID and decision.
// The host must present the bound action to the reviewer and verify that the
// proof covers this ID and decision. A supplied name alone is never evidence.
// Proofs are not persisted or logged by this service.
class ApproverAuthority {
public:
    virtual ~ApproverAuthority() = default;
    [[nodiscard]] virtual std::optional<policy::Principal> authorize(
        std::string_view proof, std::string_view approval_id, bool approve) const = 0;
};

// All dependencies must outlive the service and be safe for concurrent calls.
// No method dispatches a tool. Storage errors, including COMMIT_UNCERTAIN,
// propagate to the caller. A claim is returned only after confirmed commit.
class Service {
public:
    Service(storage::Store& store, const Clock& clock, const ApproverAuthority& authority)
        : store_(store), clock_(clock), authority_(authority) {}
    [[nodiscard]] bool uses(const storage::Store& store) const noexcept { return &store_ == &store; }
    [[nodiscard]] std::string request(const Action&, std::string_view request_id,
                                      const policy::PolicySnapshot&, std::int64_t ttl_ms);
    [[nodiscard]] std::string request_or_get(const Action&, std::string_view request_id,
                                             const policy::PolicySnapshot&, std::int64_t ttl_ms);
    void decide(std::string_view approval_id, bool approve, std::string_view proof);
    void consume(std::string_view approval_id, std::string_view request_id,
                 const Action&, const policy::PolicySnapshot&);
private:
    friend class agentguard::durable::Journal;
    friend class agentguard::review::Service;
    // Only the authenticated review coordinator can call this. A decision
    // revalidates all bindings inside the same transaction as the audit.
    [[nodiscard]] ReviewBinding review_bound(std::string_view approval_id, const Action&,
        const policy::PolicySnapshot&, const policy::Principal& reviewer, std::optional<bool> decision,
        std::int64_t deadline_ms, const std::function<bool()>& session_valid,
        const ReviewBinding* expected = nullptr, const std::function<void()>& authorized = {});
    [[nodiscard]] std::string request_impl(const Action&, std::string_view,
        const policy::PolicySnapshot&, std::int64_t, bool);
    [[nodiscard]] std::string request_or_get_impl(const Action&, std::string_view,
        const policy::PolicySnapshot&, std::int64_t, bool);
    storage::Store& store_;
    const Clock& clock_;
    const ApproverAuthority& authority_;
};

} // namespace agentguard::approval
