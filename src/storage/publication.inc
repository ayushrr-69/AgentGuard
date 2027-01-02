#include "../policy/internal.hpp"

namespace agentguard::publication {
namespace {
const char* message(ErrorCode c) {
    switch (c) {
    case ErrorCode::invalid_policy: return "INVALID_POLICY";
    case ErrorCode::unauthorized: return "PUBLISHER_UNAUTHORIZED";
    case ErrorCode::conflict: return "EXPECTED_VERSION_CONFLICT";
    case ErrorCode::version_exists: return "VERSION_EXISTS";
    case ErrorCode::version_conflict: return "VERSION_CONTENT_CONFLICT";
    case ErrorCode::capacity: return "PUBLICATION_CAPACITY";
    case ErrorCode::crypto_failure: return "PUBLICATION_CRYPTO_FAILURE";
    case ErrorCode::invalid_acknowledgement: return "INVALID_ACKNOWLEDGEMENT";
    }
    return "PUBLICATION_FAILURE";
}
[[noreturn]] void reject(ErrorCode code) { throw Error(code); }
std::string sha256(std::string_view bytes) {
    unsigned char out[32]{};
    unsigned int length = 0;
    if (EVP_Digest(bytes.data(), bytes.size(), out, &length, EVP_sha256(), nullptr) != 1 || length != 32)
        reject(ErrorCode::crypto_failure);
    return {reinterpret_cast<const char*>(out), 32};
}
std::string hex(std::string_view bytes) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (unsigned char c : bytes) { out += digits[c >> 4]; out += digits[c & 15]; }
    return out;
}
struct Prepared {
    policy::PolicySnapshot snapshot;
    std::string canonical, hash;
};
Prepared prepare(std::string_view input) {
    if (input.empty() || input.size() > max_bytes) reject(ErrorCode::invalid_policy);
    auto parsed = policy::PolicySnapshot::parse(input);
    auto* snapshot = std::get_if<policy::PolicySnapshot>(&parsed);
    if (!snapshot) reject(ErrorCode::invalid_policy);
    try {
        auto canonical = nlohmann::json::parse(input.begin(), input.end()).dump();
        if (canonical.size() > max_bytes) reject(ErrorCode::invalid_policy);
        auto hash = sha256(canonical);
        return {*snapshot, std::move(canonical), std::move(hash)};
    } catch (const nlohmann::json::exception&) { reject(ErrorCode::invalid_policy); }
}
bool same_rule(const policy::Rule& a, const policy::Rule& b) {
    return a.effect == b.effect && a.principal == b.principal && a.tool_id == b.tool_id &&
           a.action_id == b.action_id && a.resource == b.resource;
}
Validation difference(const Prepared& p, const std::optional<Published>& previous) {
    Validation out{std::string(p.snapshot.version()), hex(p.hash)};
    std::map<std::string, const policy::Rule*> old;
    if (previous) for (const auto& r : previous->snapshot().rules()) old.emplace(r.rule_id, &r);
    for (const auto& r : p.snapshot.rules()) {
        auto it = old.find(r.rule_id);
        if (it == old.end()) ++out.added;
        else {
            if (!same_rule(r, *it->second)) ++out.changed;
            old.erase(it);
        }
    }
    out.removed = old.size();
    return out;
}
[[noreturn]] void corrupt() { throw storage::Error(storage::ErrorCode::storage_failure); }
}
Error::Error(ErrorCode code) : std::runtime_error(message(code)), code_(code) {}

std::optional<Published> Service::load(storage::Store::Transaction& tx) {
    auto& db = *tx.scope_->impl;
    const auto count = db.scalar("SELECT count(*) FROM policy_versions");
    if (count < 0 || count > static_cast<std::int64_t>(max_versions)) corrupt();
    auto head = db.statement("SELECT singleton,version FROM policy_head");
    if (!head.row()) {
        if (count != 0) corrupt();
        return {};
    }
    if (head.number(0) != 1) corrupt();
    const auto version = head.text_value(1, policy::max_identifier_bytes);
    head.done();
    if (!policy::detail::identifier(version)) corrupt();
    auto row = db.statement("SELECT digest,canonical,published_ms,issuer,subject FROM policy_versions WHERE version=?1");
    row.text(1, version);
    if (!row.row()) corrupt();
    const auto hash = row.blob_value(0, 32);
    const auto canonical = row.blob_value(1, max_bytes);
    const auto timestamp = row.number(2);
    const auto issuer = row.text_value(3, 128), subject = row.text_value(4, 128);
    row.done();
    if (hash.size() != 32 || timestamp <= 0 || !storage::validation::principal_part(issuer) ||
        !storage::validation::principal_part(subject) || sha256(canonical) != hash) corrupt();
    Prepared p = [&] {
        try { return prepare(canonical); }
        catch (const Error&) { corrupt(); }
    }();
    if (p.canonical != canonical || p.snapshot.version() != version) corrupt();
    return Published(p.snapshot.with_managed_digest(hex(hash)), hex(hash));
}
std::optional<Published> Service::current() {
    auto tx = store_.begin();
    return load(tx);
}
Validation Service::validate(std::string_view json) {
    auto p = prepare(json);
    return difference(p, current());
}
Published Service::publish(std::string_view json, std::string_view expected, std::string_view proof,
                           const std::function<bool()>& authorized) {
    auto p = prepare(json);
    if ((!expected.empty() && !policy::detail::identifier(expected)) || proof.empty() || proof.size() > 1024)
        reject(ErrorCode::unauthorized);
    const auto version = std::string(p.snapshot.version());
    const auto hash = hex(p.hash);
    const auto publisher = authority_.authorize(proof, version, hash, expected);
    if (!publisher || !storage::validation::principal_part(publisher->issuer) ||
        !storage::validation::principal_part(publisher->subject)) reject(ErrorCode::unauthorized);
    const auto now = clock_.now_ms();
    if (now <= 0) reject(ErrorCode::invalid_policy);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    const auto current = load(tx);
    const auto actual = current ? current->snapshot().version() : std::string_view{};
    if (actual != expected) reject(ErrorCode::conflict);
    {
        auto existing = db.statement("SELECT digest FROM policy_versions WHERE version=?1");
        existing.text(1, version);
        if (existing.row()) reject(existing.blob_value(0, 32) == p.hash ?
                                   ErrorCode::version_exists : ErrorCode::version_conflict);
    }
    if (db.scalar("SELECT count(*) FROM policy_versions") >= static_cast<std::int64_t>(max_versions))
        reject(ErrorCode::capacity);
    // Trusted host check under the storage transaction, immediately before writes.
    if (authorized && !authorized()) reject(ErrorCode::unauthorized);
    {
        auto insert = db.statement("INSERT INTO policy_versions(version,digest,canonical,published_ms,issuer,subject) "
                                   "VALUES(?1,?2,?3,?4,?5,?6)");
        insert.text(1, version); insert.blob(2, p.hash); insert.blob(3, p.canonical);
        insert.integer(4, now); insert.text(5, publisher->issuer); insert.text(6, publisher->subject); insert.done();
    }
    {
        auto head = db.statement(current ? "UPDATE policy_head SET version=?1 WHERE singleton=1 AND version=?2" :
                                           "INSERT INTO policy_head(singleton,version) VALUES(1,?1)");
        head.text(1, version);
        if (current) head.text(2, actual);
        head.done();
        if (sqlite3_changes(db.db) != 1) reject(ErrorCode::conflict);
    }
    tx.append_audit({hash.substr(0, 32), storage::AuditKind::policy_publication,
                     storage::AuditOutcome::published, now});
    Published result(p.snapshot.with_managed_digest(hash), hash);
    tx.commit();
    return result;
}
} // namespace agentguard::publication
