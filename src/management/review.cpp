#include "agentguard/review.hpp"
#include "security.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <sodium.h>

namespace agentguard::review {
namespace {
[[noreturn]] void reject(ErrorCode code) { throw Error(code); }
std::string random_handle() {
    std::array<unsigned char, 32> bytes{};
    std::array<char, 65> hex{};
    randombytes_buf(bytes.data(), bytes.size());
    sodium_bin2hex(hex.data(), hex.size(), bytes.data(), bytes.size());
    sodium_memzero(bytes.data(), bytes.size());
    return hex.data();
}
bool id_valid(const std::string& id) {
    return id.size() == 32 && std::all_of(id.begin(), id.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
void synthetic_only(const approval::Action& a) {
    if (a.tool_id != "document.read" && a.tool_id != "document.write") reject(ErrorCode::invalid_material);
    if (a.arguments.size() > 2) reject(ErrorCode::invalid_material);
    for (const auto& [name, value] : a.arguments) {
        if (name == "content" && (!value.starts_with("synthetic:") || value.size() > 4096))
            reject(ErrorCode::invalid_material);
    }
}
}
struct Service::Impl {
    management::web::Authority& sessions;
    publication::Activation& activation;
    approval::Service& approvals;
    const approval::Clock& clock;
    Observer observer;
    std::mutex mutex;
    std::map<std::string, approval::Action> material;
    std::set<std::string> quarantined;
    struct Handle {
        std::string session, approval, policy_digest;
        approval::ReviewBinding inspected;
        publication::ActivationContext activation;
        bool decision;
        std::int64_t expires;
    };
    std::map<std::string, Handle> handles;
    Impl(management::web::Authority& s, publication::Activation& a, approval::Service& p,
         const approval::Clock& c, Observer o) : sessions(s), activation(a), approvals(p), clock(c),
         observer(std::move(o)) {}
    void prune(std::int64_t now) {
        for (auto it = handles.begin(); it != handles.end();)
            if (now >= it->second.expires) it = handles.erase(it); else ++it;
    }
};
Service::Service(management::web::Authority& s, publication::Activation& a, approval::Service& p,
                 const approval::Clock& c, Observer o) : impl_(std::make_unique<Impl>(s, a, p, c, std::move(o))) {}
Service::~Service() = default;
void Service::register_synthetic(std::string id, const approval::Action& action) {
    if (!id_valid(id)) reject(ErrorCode::invalid_material);
    synthetic_only(action);
    if (!impl_->activation.with_current([&](const auto& snapshot, const auto&) {
        std::lock_guard lock(impl_->mutex);
        if (impl_->material.contains(id) || impl_->quarantined.contains(id) ||
            impl_->material.size() + impl_->quarantined.size() >= max_material) reject(ErrorCode::capacity);
        (void)impl_->approvals.review_bound(id, action, snapshot, {"review", "registration"}, {},
                                           std::numeric_limits<std::int64_t>::max(), [] { return true; });
        impl_->material.emplace(id, action);
    })) reject(ErrorCode::stale_policy);
}
Inspection Service::inspect(const std::string& token, const std::string& id, bool decision) {
    if (!id_valid(id)) reject(ErrorCode::invalid_material);
    std::optional<Inspection> result;
    const bool authenticated = impl_->sessions.with_reviewer(token, [&](const auto& operator_id, const auto& session,
                                                                      const auto& valid) {
        if (!impl_->activation.with_current([&](const auto& snapshot, const auto& context) {
            std::lock_guard lock(impl_->mutex);
            auto it = impl_->material.find(id);
            if (it == impl_->material.end()) reject(ErrorCode::unavailable);
            const auto bound = impl_->approvals.review_bound(id, it->second, snapshot, {"operator", operator_id}, {},
                                                              std::numeric_limits<std::int64_t>::max(), valid);
            const auto now = impl_->clock.now_ms();
            if (now <= 0 || now > std::numeric_limits<std::int64_t>::max() - handle_ttl_ms)
                reject(ErrorCode::unavailable);
            impl_->prune(now);
            if (impl_->handles.size() >= max_handles) reject(ErrorCode::capacity);
            auto handle = random_handle();
            const auto deadline = std::min(bound.expires_ms, now + handle_ttl_ms);
            if (!impl_->handles.emplace(handle, Impl::Handle{session, id, std::string(snapshot.managed_digest()),
                    bound, context, decision, deadline}).second)
                reject(ErrorCode::capacity);
            result = Inspection{it->second, bound.request_id, bound.action_digest,
                                std::string(snapshot.managed_digest()), std::move(handle), bound.expires_ms, deadline};
        })) reject(ErrorCode::stale_policy);
    });
    if (!authenticated || !result) reject(ErrorCode::unauthorized);
    return std::move(*result);
}
void Service::decide(const std::string& token, const std::string& handle, bool decision) {
    if (handle.size() != 64) reject(ErrorCode::invalid_handle);
    const bool authenticated = impl_->sessions.with_reviewer(token, [&](const auto& operator_id, const auto& session,
                                                                      const auto& valid) {
        if (!impl_->activation.with_current([&](const auto& snapshot, const auto& context) {
            std::lock_guard lock(impl_->mutex);
            const auto now = impl_->clock.now_ms();
            impl_->prune(now);
            auto it = impl_->handles.find(handle);
            if (it == impl_->handles.end() || it->second.session != session || it->second.decision != decision ||
                it->second.policy_digest != snapshot.managed_digest() || it->second.activation != context)
                reject(ErrorCode::invalid_handle);
            auto bound = it->second;
            impl_->handles.erase(it); // Single attempt, including uncertain commits.
            auto material = impl_->material.find(bound.approval);
            if (material == impl_->material.end()) reject(ErrorCode::unavailable);
            // Fail closed after any attempted decision, including uncertain commits.
            impl_->quarantined.insert(bound.approval);
            auto action = std::move(material->second);
            impl_->material.erase(material);
            if (impl_->observer) impl_->observer(Checkpoint::before_storage);
            (void)impl_->approvals.review_bound(bound.approval, action, snapshot,
                {"operator", operator_id}, decision, bound.expires, valid, &bound.inspected, [&] {
                    if (impl_->observer) impl_->observer(Checkpoint::authorized);
                });
            impl_->quarantined.erase(bound.approval);
            for (auto h = impl_->handles.begin(); h != impl_->handles.end();)
                if (h->second.approval == bound.approval) h = impl_->handles.erase(h); else ++h;
        })) reject(ErrorCode::stale_policy);
    });
    if (!authenticated) reject(ErrorCode::unauthorized);
}
} // namespace agentguard::review
