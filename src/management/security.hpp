#pragma once
// Internal management authority. No gateway credentials or execution interfaces.
#include "agentguard/management_read.hpp"
#include <sodium.h>
#include <nlohmann/json.hpp>
#include <array>
#include <chrono>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace agentguard::management::web {
using Json = nlohmann::json;
using Clock = std::function<std::int64_t()>;
struct Operator { std::string id, verifier; Permissions permissions; };
struct Session { std::string operator_id, csrf_digest; Permissions permissions; std::int64_t created, touched; unsigned requests; std::int64_t window; };
struct Issued { std::string token, csrf; };
class Authority {
public:
    explicit Authority(std::vector<Operator> operators, Clock clock = {}, std::size_t session_cap = 128);
    ~Authority();
    Authority(const Authority&) = delete;
    Authority& operator=(const Authority&) = delete;
    Issued prelogin();
    std::optional<Issued> login(const std::string& pre, const std::string& csrf,
                               const std::string& id, const std::string& password,
                               const std::string& source, const std::string& old_token,
                               bool* limited = nullptr);
    std::optional<Session> authenticate(const std::string& token, bool* limited = nullptr,
                                        bool* expired = nullptr, bool revoke_only = false);
    std::optional<std::string> restore_csrf(const std::string& token);
    bool csrf(const std::string& token, const std::string& value);
    std::optional<Issued> rotate(const std::string& token, const std::string& csrf);
    bool logout(const std::string& token, const std::string& csrf);
    // Holds the session lock through the trusted callback. Revocation and
    // rotation linearize before or after the callback, never during it.
    bool with_reviewer(const std::string& token,
        const std::function<void(const std::string& operator_id, const std::string& session_id,
                                 const std::function<bool()>& still_valid)>&);
    bool with_publisher(const std::string& token, const std::string& csrf,
        const std::function<void(const std::string&, const std::function<bool()>&)>&);
    std::string seal(const std::string& token, const std::string& value) const;
    std::optional<std::string> unseal(const std::string& token, const std::string& value) const;
    static bool verifier_valid(const std::string&);
    static std::vector<Operator> load_operators(const std::string& path);
private:
    struct Pre { std::string csrf; std::int64_t expires; };
    struct Rate { std::int64_t start; unsigned count, failures; std::int64_t cooldown; };
    mutable std::mutex mutex_;
    std::array<unsigned char, crypto_generichash_KEYBYTES> key_{};
    std::vector<Operator> operators_;
    Clock clock_;
    std::string dummy_;
    std::map<std::string, Session> sessions_;
    std::map<std::string, std::int64_t> expired_;
    std::map<std::string, Pre> pre_;
    std::map<std::string, Rate> rates_;
    unsigned verifying_ = 0;
    const std::size_t session_cap_;
    std::string digest(const std::string&) const;
    std::string csrf_value(const std::string&) const;
    void prune(std::int64_t);
    bool valid_session(const Session&, std::int64_t) const;
    Issued issue(const Operator&, std::int64_t);
};
Json parse_bounded(const std::string&, std::size_t maximum);
std::string random_token();
std::string cookie_value(const std::string&, const std::string&);
} // namespace agentguard::management::web
