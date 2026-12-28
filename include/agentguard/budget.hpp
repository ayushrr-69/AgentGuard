#pragma once

#include "agentguard/approval.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include <functional>

namespace agentguard::durable { class Journal; }

namespace agentguard::budget {
inline constexpr std::int64_t max_limit = 1000000000;
inline constexpr std::size_t max_accounts = 1024;

struct PrincipalLimit { policy::Principal principal; std::int64_t limit; };
struct DocumentLimit { std::string document; std::int64_t limit; };
// Trusted host configuration, installed once per database. Never populate
// from an execution request. Changes require an administrative migration.
struct Configuration {
    std::vector<PrincipalLimit> principals;
    std::vector<DocumentLimit> documents;
    std::vector<std::string> permitted_documents;
};
// Validate trusted configuration without opening or modifying a database.
void validate_configuration(Configuration);
enum class Outcome { success = 2, no_effect = 3, uncertain = 4 };
struct Balance { std::int64_t limit, spent, reserved; };
struct Reservation { std::string id; std::string intent; };
enum class ErrorCode {
    invalid_configuration, configuration_mismatch, missing_budget, exhausted,
    data_rejected, policy_denied, binding_mismatch, replay, request_conflict,
    invalid_transition, unauthorized_settlement
};
[[nodiscard]] std::string_view to_string(ErrorCode) noexcept;
class Error final : public std::runtime_error {
public:
    explicit Error(ErrorCode);
    [[nodiscard]] ErrorCode code() const noexcept { return code_; }
private:
    ErrorCode code_;
};
// Authenticate and authorize the exact reservation, outcome and operation.
// Reconciliation may resolve an uncertain reservation.
class SettlementAuthority {
public:
    virtual ~SettlementAuthority() = default;
    [[nodiscard]] virtual bool authorize(std::string_view proof, std::string_view reservation,
                                         Outcome outcome, bool reconciliation) const = 0;
};
class Service {
public:
    Service(storage::Store&, const approval::Clock&, const SettlementAuthority&, Configuration);
    [[nodiscard]] bool uses(const storage::Store& store) const noexcept { return &store_ == &store; }
    // Empty approval ID is required for ALLOW. An approved ID is required
    // for REQUIRE_APPROVAL. No tool is dispatched.
    [[nodiscard]] Reservation reserve(const approval::Action&, std::string_view request_id,
                                      const policy::PolicySnapshot&, std::string_view approval_id = {});
    void settle(std::string_view reservation, Outcome, std::string_view proof);
    void reconcile(std::string_view reservation, Outcome, std::string_view proof);
    [[nodiscard]] Balance principal_balance(const policy::Principal&);
    [[nodiscard]] Balance document_balance(std::string_view);
private:
    friend class agentguard::durable::Journal;
    void validate_admission(const approval::Action&, const policy::PolicySnapshot&);
    [[nodiscard]] Reservation reserve_impl(const approval::Action&, std::string_view,
        const policy::PolicySnapshot&, std::string_view, bool, const std::function<void()>&);
    void finish(std::string_view, Outcome, std::string_view, bool,
                std::string_view intent = {}, bool execution = false);
    storage::Store& store_;
    const approval::Clock& clock_;
    const SettlementAuthority& authority_;
    Configuration config_;
};
} // namespace agentguard::budget
