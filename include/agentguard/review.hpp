#pragma once

#include "agentguard/approval.hpp"
#include "agentguard/publication.hpp"

namespace agentguard::management::web { class Authority; }
namespace agentguard::review {
inline constexpr std::size_t max_material = 128;
inline constexpr std::size_t max_handles = 128;
inline constexpr std::int64_t handle_ttl_ms = 60000;
enum class ErrorCode { unauthorized, unavailable, invalid_handle, capacity, stale_policy, invalid_material };
class Error final : public std::runtime_error {
public:
    explicit Error(ErrorCode code) : std::runtime_error("REVIEW_REJECTED"), code_(code) {}
    [[nodiscard]] ErrorCode code() const noexcept { return code_; }
private:
    ErrorCode code_;
};
struct Inspection {
    approval::Action action; // Untrusted display text, for a synthetic fixture only.
    std::string request_id, action_digest, policy_digest, handle;
    std::int64_t expires_ms, handle_expires_ms;
};
// Optional trusted synchronization points for deterministic synthetic tests.
enum class Checkpoint { before_storage, authorized };
using Observer = std::function<void(Checkpoint)>;
// Trusted in-process coordinator. No HTTP routes or general proof minting.
// Dependencies must outlive the service. Registration is host-only.
class Service {
public:
    Service(management::web::Authority&, publication::Activation&, approval::Service&, const approval::Clock&,
            Observer observer = {});
    ~Service();
    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;
    void register_synthetic(std::string approval_id, const approval::Action&);
    [[nodiscard]] Inspection inspect(const std::string& session, const std::string& approval_id, bool decision);
    void decide(const std::string& session, const std::string& handle, bool decision);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace agentguard::review
