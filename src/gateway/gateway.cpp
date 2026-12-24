#include "internal.hpp"

#include <stdexcept>

namespace agentguard::gateway {

Gateway::Gateway(std::shared_ptr<const Authenticator> authenticator, policy::PolicySnapshot snapshot,
                 std::shared_ptr<DocumentExecutor> executor)
    : authenticator_(std::move(authenticator)), snapshot_(std::move(snapshot)), executor_(std::move(executor)) {
    if (!authenticator_ || !executor_) throw std::invalid_argument("invalid gateway dependencies");
}

GatewayResult Gateway::handle(std::string_view credential, std::string_view request_json) const {
    std::optional<policy::Result> authorization;
    bool dispatched = false;
    try {
        if (request_json.size() > max_request_bytes) return {Outcome::request_invalid, {}, {}};
        auto principal = authenticator_->authenticate(credential);
        if (!principal) return {Outcome::authentication_rejected, {}, {}};
        auto parsed = detail::RequestParser::parse(request_json);
        if (const auto* error = std::get_if<detail::RequestError>(&parsed)) {
            return {*error == detail::RequestError::unsupported ? Outcome::tool_unsupported : Outcome::request_invalid, {}, {}};
        }
        const auto* read = std::get_if<DocumentRead>(&parsed);
        const auto* write = std::get_if<DocumentWrite>(&parsed);
        const auto& id = read ? read->document_id() : write->document_id();
        policy::Request request{std::move(*principal), read ? "document.read" : "document.write", {{"document_id", id}}};
        authorization = policy::evaluate(snapshot_, request);
        if (authorization->decision == policy::Decision::deny) return {Outcome::policy_denied, std::move(authorization), {}};
        if (authorization->decision == policy::Decision::require_approval) return {Outcome::approval_required, std::move(authorization), {}};
        if (authorization->decision != policy::Decision::allow) return {Outcome::internal_failure, {}, {}};

        // Dispatch the same owned operation from which the policy resource was derived.
        dispatched = true;
        auto result = read ? executor_->read(*read) : executor_->write(*write);
        switch (result.status) {
        case ExecutionStatus::succeeded:
            return {Outcome::execution_succeeded, std::move(authorization), read ? std::move(result.content) : std::string{}};
        case ExecutionStatus::failed_no_effect:
            return {Outcome::execution_failed_no_effect, std::move(authorization), {}};
        case ExecutionStatus::uncertain:
            return {Outcome::execution_uncertain, std::move(authorization), {}};
        }
        return {Outcome::execution_uncertain, std::move(authorization), {}};
    } catch (...) {
        // A thrown executor may already have produced a side effect. Never retry.
        return {dispatched ? Outcome::execution_uncertain : Outcome::internal_failure, std::move(authorization), {}};
    }
}
}  // namespace agentguard::gateway
