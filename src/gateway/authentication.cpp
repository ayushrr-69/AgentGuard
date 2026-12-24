#include "agentguard/gateway.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <stdexcept>
#include <vector>

namespace agentguard::gateway {
namespace {
using Digest = std::array<unsigned char, 32>;

bool valid_credential(std::string_view token) noexcept {
    if (token.size() != credential_bytes) return false;
    for (char c : token) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    return true;
}

bool valid_principal(const policy::Principal& principal) noexcept {
    const auto valid = [](std::string_view s) {
        if (s.empty() || s.size() > policy::max_identifier_bytes) return false;
        for (char c : s) if (c < '!' || c > '~') return false;
        return true;
    };
    return valid(principal.issuer) && valid(principal.subject);
}

bool digest(std::string_view token, Digest& out) noexcept {
    unsigned int size = 0;
    return EVP_Digest(token.data(), token.size(), out.data(), &size, EVP_sha256(), nullptr) == 1 && size == out.size();
}

bool equal(const Digest& a, const Digest& b) noexcept {
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
}  // namespace

struct BearerAuthenticator::Data {
    struct Entry { Digest digest; policy::Principal principal; };
    std::vector<Entry> entries;
};

BearerAuthenticator::BearerAuthenticator(std::shared_ptr<const Data> data) : data_(std::move(data)) {}

BearerAuthenticator::RegistrationResult BearerAuthenticator::create(std::span<const CredentialRegistration> registrations) {
    if (registrations.empty()) return AuthError::empty_registry;
    if (registrations.size() > max_credentials) return AuthError::too_many;
    Data data;
    data.entries.reserve(registrations.size());
    for (const auto& registration : registrations) {
        if (!valid_credential(registration.credential)) return AuthError::invalid_credential;
        if (!valid_principal(registration.principal)) return AuthError::invalid_principal;
        Digest hashed{};
        if (!digest(registration.credential, hashed)) return AuthError::crypto_failure;
        for (const auto& entry : data.entries) {
            if (equal(entry.digest, hashed)) return AuthError::duplicate_credential;
            if (entry.principal == registration.principal) return AuthError::duplicate_principal;
        }
        data.entries.push_back({hashed, registration.principal});
    }
    auto owned = std::make_shared<const Data>(std::move(data));
    return std::shared_ptr<const BearerAuthenticator>(new BearerAuthenticator(std::move(owned)));
}

std::optional<policy::Principal> BearerAuthenticator::authenticate(std::string_view credential) const {
    if (!valid_credential(credential)) return std::nullopt;
    Digest hashed{};
    if (!digest(credential, hashed)) throw std::runtime_error("credential verification failed");
    const Data::Entry* match = nullptr;
    // Compare every fixed-size digest, including after a match.
    for (const auto& entry : data_->entries) if (equal(entry.digest, hashed)) match = &entry;
    if (!match) return std::nullopt;
    return match->principal;
}

std::string generate_credential() {
    struct RandomBytes {
        std::array<unsigned char, 32> bytes{};
        ~RandomBytes() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
    } random;
    if (RAND_bytes(random.bytes.data(), static_cast<int>(random.bytes.size())) != 1)
        throw std::runtime_error("credential generation failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string result(credential_bytes, '0');
    for (std::size_t i = 0; i < random.bytes.size(); ++i) {
        result[2 * i] = hex[random.bytes[i] >> 4];
        result[2 * i + 1] = hex[random.bytes[i] & 15];
    }
    return result;
}
}  // namespace agentguard::gateway
