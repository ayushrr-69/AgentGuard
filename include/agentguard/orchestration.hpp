#pragma once

#include "agentguard/local_transport.hpp"

#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace agentguard::ollama { class Adapter; }
namespace agentguard::orchestration {

inline constexpr std::size_t max_proposal_bytes = gateway::max_request_bytes;

enum class Outcome {
    invalid_proposal, unsupported_tool, turn_used, transport_unavailable,
    outcome_unknown, authentication_rejected, request_invalid, tool_unsupported,
    policy_denied, approval_required, execution_succeeded, execution_failed_no_effect,
    execution_uncertain, internal_failure, budget_rejected, replay_rejected, turn_owner_mismatch
};

// Only successful reads carry content. Gateway approval references and internal
// transport details never cross this model-facing boundary.
struct Result {
    Outcome outcome;
    std::string content;
};

// Trusted host receipt. Never serialize its approval reference or accept its
// envelope from a caller. A receipt can be resumed at most once.
class ReviewTicket final {
public:
    ~ReviewTicket();
    ReviewTicket(const ReviewTicket&) = delete;
    ReviewTicket& operator=(const ReviewTicket&) = delete;
    [[nodiscard]] const std::string& approval_id() const noexcept { return approval_; }
    [[nodiscard]] const std::string& request_id() const noexcept { return request_; }
private:
    friend class Orchestrator;
    ReviewTicket(std::shared_ptr<const void> owner, std::string envelope, std::string approval, std::string request)
        : owner_(std::move(owner)), envelope_(std::move(envelope)), approval_(std::move(approval)), request_(std::move(request)) {}
    const std::shared_ptr<const void> owner_;
    std::string envelope_, approval_, request_;
    std::atomic_bool used_{false};
};
struct ReviewedResult { Result result; std::unique_ptr<ReviewTicket> ticket; };
[[nodiscard]] std::string_view to_string(Outcome) noexcept;

// A trusted host creates one turn per model proposal. IDs are never model input.
class Turn final {
public:
    Turn(const Turn&) = delete;
    Turn& operator=(const Turn&) = delete;
    [[nodiscard]] std::string_view request_id() const noexcept { return id_; }
private:
    friend class Orchestrator;
    struct Identity {};
    Turn(std::shared_ptr<const Identity> owner, std::string id)
        : owner_(std::move(owner)), id_(std::move(id)) {}
    const std::shared_ptr<const Identity> owner_;
    const std::string id_;
    std::atomic_bool used_{false};
};

// Construct only in the trusted client process. Never provide these arguments
// or this object to a model. The sole dispatch path is the protected socket.
class Orchestrator final {
public:
    Orchestrator(std::string socket_path, uid_t server_uid, std::string credential);
    ~Orchestrator();
    Orchestrator(const Orchestrator&) = delete;
    Orchestrator& operator=(const Orchestrator&) = delete;
    [[nodiscard]] Turn begin_turn() const;
    // Trusted host checks model-visible text for literal protected values.
    [[nodiscard]] bool model_text_safe(const Turn&, std::string_view) const noexcept;
    [[nodiscard]] Result execute(Turn&, std::string_view model_output) const;
    [[nodiscard]] ReviewedResult execute_for_review(Turn&, std::string_view model_output) const;
    [[nodiscard]] Result resume(ReviewTicket&) const;
private:
    friend class agentguard::ollama::Adapter;
    // Only the adapter may continue a claimed turn. Public execute claims its own turn.
    [[nodiscard]] std::optional<Outcome> claim(Turn&) const noexcept;
    [[nodiscard]] bool protected_text_safe(const Turn&, std::string_view) const noexcept;
    [[nodiscard]] Result execute_claimed(Turn&, std::string_view, std::unique_ptr<ReviewTicket>* = nullptr) const;
    const std::string socket_path_;
    const uid_t server_uid_;
    const std::shared_ptr<const Turn::Identity> identity_;
    std::string credential_;
};

} // namespace agentguard::orchestration
