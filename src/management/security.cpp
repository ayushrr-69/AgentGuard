#include "security.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace agentguard::management::web {
namespace {
std::int64_t steady_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
bool id_ok(const std::string& s) {
    return !s.empty() && s.size() <= 64 && std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    });
}
bool token_ok(const std::string& s) {
    return s.size() == 64 && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
bool equal(const std::string& a, const std::string& b) {
    return a.size() == b.size() && sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}
[[noreturn]] void invalid() { throw std::invalid_argument("invalid input"); }
}
Json parse_bounded(const std::string& s, std::size_t maximum) {
    if (s.size() > maximum) invalid();
    std::map<int, std::set<std::string>> keys;
    auto callback = [&](int depth, Json::parse_event_t event, Json& value) {
        if (depth > 12) invalid();
        if (event == Json::parse_event_t::object_start) keys[depth+1].clear();
        if (event == Json::parse_event_t::key &&
            !keys[depth].insert(value.get<std::string>()).second) invalid();
        if (event == Json::parse_event_t::object_end) keys.erase(depth+1);
        return true;
    };
    return Json::parse(s, callback);
}
std::string random_token() {
    std::array<unsigned char,32> b{};
    std::array<char,65> hex{};
    randombytes_buf(b.data(), b.size());
    sodium_bin2hex(hex.data(), hex.size(), b.data(), b.size());
    sodium_memzero(b.data(), b.size());
    return hex.data();
}
std::string cookie_value(const std::string& header, const std::string& name) {
    std::string result;
    std::size_t pos = 0;
    while (pos < header.size()) {
        auto end = header.find(';', pos);
        auto part = header.substr(pos, end == header.npos ? header.size()-pos : end-pos);
        while (!part.empty() && part.front() == ' ') part.erase(0,1);
        auto eq = part.find('=');
        if (eq != part.npos && part.substr(0,eq) == name) {
            if (!result.empty() || !token_ok(part.substr(eq+1))) return {};
            result = part.substr(eq+1);
        }
        if (end == header.npos) break;
        pos = end+1;
    }
    return result;
}
bool Authority::verifier_valid(const std::string& s) {
    const std::string prefix = "$argon2id$v=19$m=65536,t=2,p=1$";
    if (s.size() != prefix.size()+22+1+43 || s.compare(0,prefix.size(),prefix) != 0 ||
        s[prefix.size()+22] != '$') return false;
    for (std::size_t i = prefix.size(); i < s.size(); ++i) {
        if (i == prefix.size()+22) continue;
        const char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '/')) return false;
    }
    return true;
}
std::vector<Operator> Authority::load_operators(const std::string& path) {
    if (path.empty() || path.front() != '/') invalid();
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) invalid();
    struct stat st{};
    if (fstat(fd,&st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) != 0 || st.st_nlink != 1 || st.st_size <= 0 || st.st_size > 65536) {
        close(fd); invalid();
    }
    std::string data(static_cast<std::size_t>(st.st_size), '\0');
    std::size_t offset = 0;
    while (offset < data.size()) {
        auto n = ::read(fd, data.data()+offset, data.size()-offset);
        if (n <= 0) { close(fd); invalid(); }
        offset += static_cast<std::size_t>(n);
    }
    close(fd);
    auto j = parse_bounded(data,65536);
    sodium_memzero(data.data(), data.size());
    if (!j.is_array() || j.empty() || j.size() > 64) invalid();
    std::vector<Operator> ops;
    std::set<std::string> ids;
    for (const auto& x : j) {
        if (!x.is_object() || x.size() != 3 || !x.contains("id") ||
            !x.contains("verifier") || !x.contains("permissions")) invalid();
        Operator op{x.at("id").get<std::string>(),x.at("verifier").get<std::string>(),{}};
        if (!id_ok(op.id) || !ids.insert(op.id).second || !verifier_valid(op.verifier)) invalid();
        const auto& p = x.at("permissions");
        if (!p.is_array() || p.size() > 7) invalid();
        std::set<std::string> seen;
        for (const auto& entry : p) {
            auto name = entry.get<std::string>();
            if (!seen.insert(name).second) invalid();
            if (name == "audit.global.read") op.permissions.global_audit = true;
            else if (name == "approvals.global.read") op.permissions.global_approvals = true;
            else if (name == "budgets.global.read") op.permissions.global_budgets = true;
            else if (name == "policy.read") op.permissions.policy_read = true;
            else if (name == "approval.decide") op.permissions.approval_decide = true;
            else if (name == "policy.publish") op.permissions.policy_publish = true;
            else if (name == "lab.run") op.permissions.lab_run = true;
            else invalid();
        }
        ops.push_back(std::move(op));
    }
    return ops;
}
Authority::Authority(std::vector<Operator> operators, Clock clock, std::size_t session_cap)
    : operators_(std::move(operators)), clock_(clock ? std::move(clock) : Clock(steady_ms)),
      session_cap_(std::min<std::size_t>(session_cap,128)) {
    if (sodium_init() < 0) invalid();
    randombytes_buf(key_.data(),key_.size());
    auto password = random_token();
    std::array<char,crypto_pwhash_STRBYTES> hash{};
    if (crypto_pwhash_str_alg(hash.data(),password.data(),password.size(),
        2,65536ULL*1024,crypto_pwhash_ALG_ARGON2ID13) != 0) invalid();
    dummy_ = hash.data();
    sodium_memzero(password.data(),password.size());
    sodium_memzero(hash.data(),hash.size());
}
Authority::~Authority() { sodium_memzero(key_.data(),key_.size()); }
std::string Authority::digest(const std::string& value) const {
    std::array<unsigned char,32> out{};
    std::array<char,65> hex{};
    crypto_generichash(out.data(),out.size(),reinterpret_cast<const unsigned char*>(value.data()),
                       value.size(),key_.data(),key_.size());
    sodium_bin2hex(hex.data(),hex.size(),out.data(),out.size());
    sodium_memzero(out.data(),out.size());
    return hex.data();
}
std::string Authority::csrf_value(const std::string& token) const {
    return digest("agentguard:session-csrf:v1:"+token);
}
bool Authority::valid_session(const Session& s, std::int64_t t) const {
    return t >= s.created && t >= s.touched && t-s.created < 8*60*60*1000LL &&
           t-s.touched < 15*60*1000LL;
}
void Authority::prune(std::int64_t t) {
    for (auto it = expired_.begin(); it != expired_.end();)
        if (t >= it->second) it = expired_.erase(it); else ++it;
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        if (!valid_session(it->second,t)) {
            if (expired_.size() >= 256) expired_.erase(expired_.begin());
            expired_[it->first] = t+900000;
            it = sessions_.erase(it);
        } else ++it;
    }
    for (auto it = pre_.begin(); it != pre_.end();)
        if (t >= it->second.expires) it = pre_.erase(it); else ++it;
    for (auto it = rates_.begin(); it != rates_.end();)
        if (t-it->second.start >= 60000 && t >= it->second.cooldown) it = rates_.erase(it); else ++it;
}
Issued Authority::prelogin() {
    std::lock_guard lock(mutex_);
    auto t = clock_(); prune(t);
    if (pre_.size() >= 128) return {};
    Issued out{random_token(),random_token()};
    pre_.emplace(digest(out.token),Pre{digest(out.csrf),t+120000});
    return out;
}
Issued Authority::issue(const Operator& op, std::int64_t t) {
    if (sessions_.size() >= session_cap_) return {};
    Issued out{random_token(),{}};
    out.csrf = csrf_value(out.token);
    sessions_.emplace(digest(out.token), Session{op.id,digest("csrf-check:"+out.csrf),op.permissions,t,t,0,t});
    return out;
}
std::optional<Issued> Authority::login(const std::string& pre, const std::string& csrf,
    const std::string& id, const std::string& password, const std::string& source, const std::string& old,
    bool* limited) {
    if (limited) *limited = false;
    std::unique_lock lock(mutex_);
    auto t = clock_(); prune(t);
    if (!token_ok(pre) || !token_ok(csrf)) return {};
    auto it = pre_.find(digest(pre));
    if (it == pre_.end() || !equal(it->second.csrf,digest(csrf))) return {};
    pre_.erase(it);
    // Both keys are bounded and keyed; unknown IDs consume the same limiter.
    if (source.size() > 64 || id.size() > 64 || password.size() > 256 || !id_ok(id)) return {};
    if (verifying_ >= 2) { if (limited) *limited = true; return {}; }
    auto source_key = digest("source:"+source);
    auto account_key = digest("account:"+id);
    auto blocked = [&](const std::string& key) {
        auto r = rates_.find(key);
        return r != rates_.end() && (r->second.count >= 5 || t < r->second.cooldown);
    };
    const auto needed = static_cast<std::size_t>(!rates_.contains(source_key)) +
                        static_cast<std::size_t>(!rates_.contains(account_key));
    if (blocked(source_key) || blocked(account_key) || rates_.size()+needed > 256) {
        if (limited) *limited = true;
        return {};
    }
    auto source_it = rates_.try_emplace(source_key,Rate{t,0,0,0}).first;
    auto account_it = rates_.try_emplace(account_key,Rate{t,0,0,0}).first;
    ++source_it->second.count; ++account_it->second.count;
    const auto source_start = source_it->second.start, account_start = account_it->second.start;
    auto op = std::find_if(operators_.begin(),operators_.end(),[&](const Operator& x){ return x.id == id; });
    bool known = op != operators_.end();
    std::string verifier = known ? op->verifier : dummy_;
    ++verifying_; lock.unlock();
    int rc = crypto_pwhash_str_verify(verifier.c_str(),password.data(),password.size());
    sodium_memzero(verifier.data(),verifier.size());
    lock.lock(); --verifying_;
    if (!known || rc != 0) {
        auto failed = [&](const std::string& key, std::int64_t start) {
            auto r = rates_.find(key);
            if (r != rates_.end() && r->second.start == start && ++r->second.failures >= 5)
                r->second.cooldown = clock_()+900000;
        };
        failed(source_key,source_start); failed(account_key,account_start);
        return {};
    }
    t = clock_(); prune(t);
    if (token_ok(old)) sessions_.erase(digest(old));
    auto result = issue(*op,t);
    if (result.token.empty()) return {};
    return result;
}
std::optional<Session> Authority::authenticate(const std::string& token, bool* limited,
                                              bool* expired, bool revoke_only) {
    if (limited) *limited = false;
    if (expired) *expired = false;
    if (!token_ok(token)) return {};
    std::lock_guard lock(mutex_);
    auto t = clock_(); prune(t);
    auto it = sessions_.find(digest(token));
    if (it == sessions_.end()) {
        if (expired) *expired = expired_.contains(digest(token));
        return {};
    }
    auto& s = it->second;
    if (revoke_only) return s; // logout still requires a valid CSRF value
    if (t-s.window >= 60000) { s.window = t; s.requests = 0; }
    if (s.requests >= 60) { if (limited) *limited = true; return {}; }
    ++s.requests; s.touched = t;
    return s;
}
std::optional<std::string> Authority::restore_csrf(const std::string& token) {
    if (!token_ok(token)) return {};
    std::lock_guard lock(mutex_);
    prune(clock_());
    if (!sessions_.contains(digest(token))) return {};
    return csrf_value(token);
}
bool Authority::csrf(const std::string& token, const std::string& value) {
    if (!token_ok(token) || !token_ok(value)) return false;
    std::lock_guard lock(mutex_);
    auto t = clock_(); prune(t);
    auto it = sessions_.find(digest(token));
    return it != sessions_.end() && equal(it->second.csrf_digest,digest("csrf-check:"+value));
}
std::optional<Issued> Authority::rotate(const std::string& token, const std::string& value) {
    if (!token_ok(token) || !token_ok(value)) return {};
    std::lock_guard lock(mutex_);
    auto t = clock_(); prune(t);
    auto it = sessions_.find(digest(token));
    if (it == sessions_.end() || !equal(it->second.csrf_digest,digest("csrf-check:"+value))) return {};
    Session previous = it->second;
    previous.touched = t;
    sessions_.erase(it);
    Issued result{random_token(),{}};
    result.csrf = csrf_value(result.token);
    previous.csrf_digest = digest("csrf-check:"+result.csrf);
    sessions_.emplace(digest(result.token),std::move(previous));
    return result;
}
bool Authority::with_reviewer(const std::string& token,
    const std::function<void(const std::string&, const std::string&, const std::function<bool()>&)>& fn) {
    if (!token_ok(token)) return false;
    std::lock_guard lock(mutex_);
    const auto t = clock_(); prune(t);
    const auto id = digest(token);
    auto it = sessions_.find(id);
    if (it == sessions_.end() || !it->second.permissions.approval_decide ||
        !valid_session(it->second, t)) return false;
    const auto still_valid = [&] { return valid_session(it->second, clock_()); };
    fn(it->second.operator_id, id, still_valid);
    return true;
}
bool Authority::with_publisher(const std::string& token, const std::string& csrf,
    const std::function<void(const std::string&, const std::function<bool()>&)>& fn) {
    if (!token_ok(token) || !token_ok(csrf)) return false;
    std::lock_guard lock(mutex_);
    const auto t = clock_(); prune(t);
    auto it = sessions_.find(digest(token));
    if (it == sessions_.end() || !it->second.permissions.policy_publish ||
        !equal(it->second.csrf_digest,digest("csrf-check:"+csrf)) || !valid_session(it->second,t)) return false;
    const auto valid = [&] { return valid_session(it->second,clock_()); };
    fn(it->second.operator_id, valid);
    return true;
}
bool Authority::logout(const std::string& token, const std::string& value) {
    if (!token_ok(token) || !token_ok(value)) return false;
    std::lock_guard lock(mutex_);
    auto t = clock_(); prune(t);
    auto it = sessions_.find(digest(token));
    if (it == sessions_.end() || !equal(it->second.csrf_digest,digest("csrf-check:"+value))) return false;
    sessions_.erase(it); return true;
}
std::string Authority::seal(const std::string& token, const std::string& value) const {
    if (!token_ok(token) || value.size() > 256) return {};
    std::string hex(value.size()*2+1,'\0');
    sodium_bin2hex(hex.data(),hex.size(),reinterpret_cast<const unsigned char*>(value.data()),value.size());
    hex.pop_back();
    return hex+"."+digest("cursor:"+token+":"+hex);
}
std::optional<std::string> Authority::unseal(const std::string& token, const std::string& value) const {
    if (!token_ok(token) || value.size() < 65 || value.size() > 577) return {};
    auto dot = value.find('.');
    if (dot == value.npos || dot%2 != 0 || value.size()-dot-1 != 64) return {};
    auto hex = value.substr(0,dot);
    if (!equal(value.substr(dot+1),digest("cursor:"+token+":"+hex))) return {};
    std::string decoded(hex.size()/2,'\0');
    std::size_t n = 0;
    if (sodium_hex2bin(reinterpret_cast<unsigned char*>(decoded.data()),decoded.size(),
        hex.data(),hex.size(),nullptr,&n,nullptr) != 0 || n != decoded.size()) return {};
    return decoded;
}
} // namespace agentguard::management::web
