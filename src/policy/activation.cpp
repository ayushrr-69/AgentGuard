#include "agentguard/publication.hpp"
#include "../storage/validation.hpp"

#include <limits>
#include <array>
#include <openssl/rand.h>
#include <mutex>
#include <algorithm>
#include <utility>

namespace agentguard::publication {
struct Activation::Impl {
    const std::string incarnation = [] {
        std::array<unsigned char, 32> bytes{};
        if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) throw Error(ErrorCode::crypto_failure);
        constexpr char hex[] = "0123456789abcdef";
        std::string out;
        for (auto b : bytes) { out += hex[b >> 4]; out += hex[b & 15]; }
        return out;
    }();
    const policy::Principal gateway;
    const ActivationAuthority& authority;
    mutable std::mutex mutex;
    std::optional<Published> candidate;
    std::uint64_t generation = 0;
    ActivationState state = ActivationState::unavailable;
    Impl(policy::Principal g, const ActivationAuthority& a) : gateway(std::move(g)), authority(a) {
        if (!storage::validation::principal_part(gateway.issuer) ||
            !storage::validation::principal_part(gateway.subject))
            throw Error(ErrorCode::invalid_acknowledgement);
    }
};
Activation::Activation(policy::Principal gateway, const ActivationAuthority& authority)
    : impl_(std::make_unique<Impl>(std::move(gateway), authority)) {}
Activation::~Activation() = default;

std::uint64_t Activation::stage(Published policy) {
    const auto& digest = policy.digest();
    if (digest.size() != 64 || !std::all_of(digest.begin(), digest.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    })) throw Error(ErrorCode::invalid_acknowledgement);
    std::lock_guard lock(impl_->mutex);
    if (impl_->generation == std::numeric_limits<std::uint64_t>::max())
        throw Error(ErrorCode::capacity);
    impl_->candidate = std::move(policy);
    impl_->state = ActivationState::pending;
    return ++impl_->generation;
}
void Activation::suspend() {
    std::lock_guard lock(impl_->mutex);
    impl_->state = ActivationState::suspended;
    impl_->candidate.reset();
    // State also invalidates any outstanding acknowledgement. stage() will
    // advance the generation before a new acknowledgement is accepted.
}
void Activation::acknowledge(std::uint64_t generation, std::string_view proof) {
    std::string version, digest;
    {
        std::lock_guard lock(impl_->mutex);
        if (impl_->state != ActivationState::pending || generation != impl_->generation ||
            proof.empty() || proof.size() > 1024) throw Error(ErrorCode::invalid_acknowledgement);
        version = impl_->candidate->snapshot().version();
        digest = impl_->candidate->digest();
    }
    const bool authorized = impl_->authority.authorize(proof, impl_->gateway, generation, impl_->incarnation, version, digest);
    std::lock_guard lock(impl_->mutex);
    if (!authorized || impl_->state != ActivationState::pending || generation != impl_->generation)
        throw Error(ErrorCode::invalid_acknowledgement);
    impl_->state = ActivationState::acknowledged;
}
void Activation::uncertain(std::uint64_t generation) {
    std::lock_guard lock(impl_->mutex);
    if (generation != impl_->generation || impl_->state != ActivationState::pending)
        throw Error(ErrorCode::invalid_acknowledgement);
    impl_->state = ActivationState::uncertain;
}
ActivationState Activation::state() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->state;
}
std::optional<policy::PolicySnapshot> Activation::acquire() const {
    std::lock_guard lock(impl_->mutex);
    if (impl_->state != ActivationState::acknowledged) return {};
    return impl_->candidate->snapshot();
}
bool Activation::permits(const policy::PolicySnapshot& snapshot) const {
    std::lock_guard lock(impl_->mutex);
    return impl_->state == ActivationState::acknowledged &&
           impl_->candidate->snapshot().same_instance(snapshot);
}
bool Activation::with_current(
    const std::function<void(const policy::PolicySnapshot&, const ActivationContext&)>& fn) const {
    std::lock_guard lock(impl_->mutex);
    if (impl_->state != ActivationState::acknowledged || !impl_->candidate) return false;
    fn(impl_->candidate->snapshot(), {impl_->incarnation, impl_->generation});
    return true;
}
bool Activation::accepts_approval_version(std::string_view version) const {
    const auto active = acquire();
    return active && active->version() == version;
}
} // namespace agentguard::publication
