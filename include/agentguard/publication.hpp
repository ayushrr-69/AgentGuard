#pragma once

#include "agentguard/approval.hpp"
#include <cstdint>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <functional>

namespace agentguard::publication {
inline constexpr std::size_t max_bytes = 65536;
inline constexpr std::size_t max_versions = 128;

enum class ErrorCode {
    invalid_policy, unauthorized, conflict, version_exists, version_conflict,
    capacity, crypto_failure, invalid_acknowledgement
};
class Error final : public std::runtime_error {
public:
    explicit Error(ErrorCode code);
    [[nodiscard]] ErrorCode code() const noexcept { return code_; }
private:
    ErrorCode code_;
};

// The host authenticates and authorizes this exact publication, independently
// of agent and reviewer credentials. Proofs are never stored or audited.
class PublisherAuthority {
public:
    virtual ~PublisherAuthority() = default;
    [[nodiscard]] virtual std::optional<policy::Principal> authorize(
        std::string_view proof, std::string_view version, std::string_view digest,
        std::string_view expected_version) const = 0;
};
struct Validation {
    std::string version, digest;
    std::size_t added = 0, removed = 0, changed = 0;
};
class Published {
public:
    [[nodiscard]] const policy::PolicySnapshot& snapshot() const noexcept { return snapshot_; }
    [[nodiscard]] const std::string& digest() const noexcept { return digest_; }
private:
    friend class Service;
    Published(policy::PolicySnapshot snapshot, std::string digest)
        : snapshot_(std::move(snapshot)), digest_(std::move(digest)) {}
    policy::PolicySnapshot snapshot_;
    std::string digest_;
};

// Dependencies outlive the service. Empty expected_version means no head.
// Storage errors, especially commit_uncertain, propagate without retry.
class Service {
public:
    Service(storage::Store& store, const approval::Clock& clock, const PublisherAuthority& authority)
        : store_(store), clock_(clock), authority_(authority) {}
    [[nodiscard]] Validation validate(std::string_view json);
    [[nodiscard]] Published publish(std::string_view json, std::string_view expected_version,
                                    std::string_view proof, const std::function<bool()>& authorized = {});
    [[nodiscard]] std::optional<Published> current();
private:
    [[nodiscard]] std::optional<Published> load(storage::Store::Transaction&);
    storage::Store& store_;
    const approval::Clock& clock_;
    const PublisherAuthority& authority_;
};

// Separate trusted gateway acknowledgement authority. It must authenticate
// the intended gateway and bind the proof to all supplied fields.
class ActivationAuthority {
public:
    virtual ~ActivationAuthority() = default;
    [[nodiscard]] virtual bool authorize(std::string_view proof, const policy::Principal& gateway,
        std::uint64_t generation, std::string_view incarnation, std::string_view version, std::string_view digest) const = 0;
};
enum class ActivationState { unavailable, suspended, pending, acknowledged, uncertain };
struct ActivationContext {
    std::string incarnation;
    std::uint64_t generation;
    bool operator==(const ActivationContext&) const = default;
};

// Synthetic host-side admission contract. No live gateway is reconfigured.
// A returned snapshot is immutable and remains bound for the request lifetime.
class Activation : public policy::Admission {
public:
    Activation(policy::Principal gateway, const ActivationAuthority& authority);
    ~Activation();
    Activation(const Activation&) = delete;
    Activation& operator=(const Activation&) = delete;
    [[nodiscard]] std::uint64_t stage(Published);
    // Close admission before publication or reconciliation begins.
    void suspend();
    void acknowledge(std::uint64_t generation, std::string_view proof);
    void uncertain(std::uint64_t generation);
    [[nodiscard]] ActivationState state() const;
    [[nodiscard]] std::optional<policy::PolicySnapshot> acquire() const;
    [[nodiscard]] bool permits(const policy::PolicySnapshot&) const override;
    // Trusted management operation. Suspension waits for the callback to finish.
    [[nodiscard]] bool with_current(
        const std::function<void(const policy::PolicySnapshot&, const ActivationContext&)>&) const;
    [[nodiscard]] bool accepts_approval_version(std::string_view version) const;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace agentguard::publication
