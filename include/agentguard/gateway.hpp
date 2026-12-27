#pragma once

#include "agentguard/policy.hpp"

#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace agentguard::gateway {

inline constexpr std::size_t credential_bytes = 64; // lowercase hex of 32 random bytes
inline constexpr std::size_t max_credentials = 64;
inline constexpr std::size_t max_request_bytes = 131072;
inline constexpr std::size_t max_content_bytes = 65536;

// Provisioning is a trusted host operation. The caller owns and must erase
// plaintext copies after registration.
struct CredentialRegistration {
    std::string credential;
    policy::Principal principal;
};
enum class AuthError { empty_registry, too_many, invalid_credential, invalid_principal, duplicate_credential, duplicate_principal, crypto_failure };

class Authenticator {
public:
    virtual ~Authenticator() = default;
    // Implementations must support concurrent calls and keep identity mappings stable.
    [[nodiscard]] virtual std::optional<policy::Principal> authenticate(std::string_view credential) const = 0;
};

class BearerAuthenticator final : public Authenticator {
public:
    using RegistrationResult = std::variant<std::shared_ptr<const BearerAuthenticator>, AuthError>;
    [[nodiscard]] static RegistrationResult create(std::span<const CredentialRegistration> registrations);
    BearerAuthenticator(const BearerAuthenticator&) = delete;
    BearerAuthenticator& operator=(const BearerAuthenticator&) = delete;
    [[nodiscard]] std::optional<policy::Principal> authenticate(std::string_view credential) const override;
private:
    struct Data;
    const std::shared_ptr<const Data> data_;
    explicit BearerAuthenticator(std::shared_ptr<const Data> data);
};

// Returns a new runtime credential from OpenSSL's CSPRNG. May throw on failure.
[[nodiscard]] std::string generate_credential();

namespace detail { class RequestParser; }

class DocumentRead {
public:
    DocumentRead(const DocumentRead&) = default;
    DocumentRead(DocumentRead&&) noexcept = default;
    [[nodiscard]] const std::string& document_id() const noexcept { return id_; }
private:
    friend class detail::RequestParser;
    explicit DocumentRead(std::string id) : id_(std::move(id)) {}
    std::string id_;
};

class DocumentWrite {
public:
    DocumentWrite(const DocumentWrite&) = default;
    DocumentWrite(DocumentWrite&&) noexcept = default;
    [[nodiscard]] const std::string& document_id() const noexcept { return id_; }
    [[nodiscard]] const std::string& content() const noexcept { return content_; }
private:
    friend class detail::RequestParser;
    DocumentWrite(std::string id, std::string content) : id_(std::move(id)), content_(std::move(content)) {}
    std::string id_;
    std::string content_;
};

enum class ExecutionStatus { succeeded, failed_no_effect, uncertain };
struct ExecutionResult {
    ExecutionStatus status;
    std::string content; // read result on success only
};

// Trusted implementations must synchronize their own mutable state.
class DocumentExecutor {
public:
    virtual ~DocumentExecutor() = default;
    [[nodiscard]] virtual ExecutionResult read(const DocumentRead& operation) = 0;
    [[nodiscard]] virtual ExecutionResult write(const DocumentWrite& operation) = 0;
};

enum class Outcome {
    authentication_rejected, request_invalid, tool_unsupported, policy_denied,
    approval_required, execution_succeeded, execution_failed_no_effect,
    execution_uncertain, internal_failure, budget_rejected, replay_rejected
};
struct GatewayResult {
    Outcome outcome;
    std::optional<policy::Result> authorization;
    std::string content;
};

// Construction is a trusted host operation. Dependencies are held alive by
// shared ownership. External callers must only have access to handle().
class Gateway {
public:
    Gateway(std::shared_ptr<const Authenticator> authenticator, policy::PolicySnapshot snapshot,
            std::shared_ptr<DocumentExecutor> executor);
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;
    Gateway(Gateway&&) = delete;
    Gateway& operator=(Gateway&&) = delete;
    [[nodiscard]] GatewayResult handle(std::string_view credential, std::string_view request_json) const;
private:
    const std::shared_ptr<const Authenticator> authenticator_;
    const policy::PolicySnapshot snapshot_;
    const std::shared_ptr<DocumentExecutor> executor_;
};

}  // namespace agentguard::gateway
