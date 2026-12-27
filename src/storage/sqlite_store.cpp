#include "agentguard/storage.hpp"
#include "agentguard/approval.hpp"

#include <sqlite3.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <limits>
#include <mutex>
#include <thread>
#include <utility>

namespace agentguard::storage {
namespace {
constexpr int application_id = 0x41474744;
constexpr int schema_version = 2;
constexpr auto lock_timeout = std::chrono::milliseconds(250);
constexpr char state_sql[] =
    "CREATE TABLE state_records (key TEXT PRIMARY KEY NOT NULL CHECK(length(key) BETWEEN 1 AND 64),"
    "value BLOB NOT NULL CHECK(length(value)<=1024)) STRICT";
constexpr char audit_sql[] =
    "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
    "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
    "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
    "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
    "(kind=3 AND outcome IN (5,6,7)))) STRICT";
constexpr char index_sql[] = "CREATE INDEX audit_correlation ON audit_events(correlation,sequence)";
constexpr char audit_v2_sql[] =
    "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
    "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
    "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
    "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
    "(kind=3 AND outcome IN (5,6,7)) OR (kind=4 AND outcome=8))) STRICT";
constexpr char requests_sql[] =
    "CREATE TABLE approval_requests (issuer TEXT NOT NULL,subject TEXT NOT NULL,request_id TEXT NOT NULL,"
    "digest BLOB NOT NULL CHECK(length(digest)=32),claimed INTEGER NOT NULL CHECK(claimed IN (0,1)),"
    "PRIMARY KEY(issuer,subject,request_id)) STRICT";
constexpr char approvals_sql[] =
    "CREATE TABLE approvals (id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),"
    "issuer TEXT NOT NULL,subject TEXT NOT NULL,request_id TEXT NOT NULL,"
    "digest BLOB NOT NULL CHECK(length(digest)=32),state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 5),"
    "expires INTEGER NOT NULL CHECK(expires>0),approver_issuer TEXT NOT NULL,approver_subject TEXT NOT NULL,"
    "UNIQUE(issuer,subject,request_id)) STRICT";
constexpr char clock_sql[] =
    "CREATE TABLE approval_clock (singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
    "last_ms INTEGER NOT NULL CHECK(last_ms>=0)) STRICT";

[[noreturn]] void fail(int rc) {
    const int primary = rc & 0xff;
    const auto code = primary == SQLITE_BUSY || primary == SQLITE_LOCKED ? ErrorCode::busy :
                      primary == SQLITE_CONSTRAINT ? ErrorCode::constraint :
                      primary == SQLITE_INTERRUPT || primary == SQLITE_TOOBIG ? ErrorCode::operation_limit :
                      ErrorCode::storage_failure;
    throw Error(code, primary);
}
void check(int rc) { if (rc != SQLITE_OK) fail(rc); }
bool valid_key(std::string_view s) {
    return !s.empty() && s.size() <= max_state_key &&
        std::all_of(s.begin(), s.end(), [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
        });
}
bool valid_correlation(std::string_view s) {
    return s.size() == 32 && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
bool valid_event(const AuditEvent& e) {
    if (!valid_correlation(e.correlation) || e.timestamp_ms <= 0) return false;
    switch (e.kind) {
    case AuditKind::decision:
        return e.outcome == AuditOutcome::allowed || e.outcome == AuditOutcome::denied ||
               e.outcome == AuditOutcome::approval_required;
    case AuditKind::dispatch_intent: return e.outcome == AuditOutcome::pending;
    case AuditKind::execution_result:
        return e.outcome == AuditOutcome::succeeded || e.outcome == AuditOutcome::failed_no_effect ||
               e.outcome == AuditOutcome::uncertain;
    case AuditKind::approval_claim: return e.outcome == AuditOutcome::claimed;
    }
    return false;
}
class Statement {
public:
    Statement(sqlite3* db, const char* sql, int& budget) : db_(db), budget_(budget) {
        budget_ = 100;
        check(sqlite3_prepare_v2(db_, sql, -1, &stmt_, nullptr));
    }
    ~Statement() { if (stmt_) sqlite3_finalize(stmt_); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    void text(int i, std::string_view value) {
        check(sqlite3_bind_text(stmt_, i, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT));
    }
    void blob(int i, std::string_view value) {
        const char* data = value.empty() ? "" : value.data();
        check(sqlite3_bind_blob(stmt_, i, data, static_cast<int>(value.size()), SQLITE_TRANSIENT));
    }
    void integer(int i, std::int64_t value) { check(sqlite3_bind_int64(stmt_, i, value)); }
    bool row() {
        budget_ = 100;
        const int rc = sqlite3_step(stmt_);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        fail(rc);
    }
    void done() { if (row()) throw Error(ErrorCode::storage_failure); }
    std::int64_t number(int col) const {
        require_type(col, SQLITE_INTEGER);
        return sqlite3_column_int64(stmt_, col);
    }
    std::string text_value(int col, std::size_t limit) const { return value(col, SQLITE_TEXT, limit); }
    std::string blob_value(int col, std::size_t limit) const { return value(col, SQLITE_BLOB, limit); }
private:
    void require_type(int col, int expected) const {
        if (sqlite3_column_type(stmt_, col) != expected) throw Error(ErrorCode::storage_failure, SQLITE_CORRUPT);
    }
    std::string value(int col, int type, std::size_t limit) const {
        require_type(col, type);
        // Request the representation first, then its byte count. Check NOMEM
        // immediately on a suspect result before any other SQLite call.
        const void* p = type == SQLITE_TEXT ? static_cast<const void*>(sqlite3_column_text(stmt_, col))
                                            : sqlite3_column_blob(stmt_, col);
        if (!p) {
            const int rc = sqlite3_errcode(db_);
            if ((rc & 0xff) == SQLITE_NOMEM) fail(rc);
            if (type == SQLITE_TEXT) throw Error(ErrorCode::storage_failure, SQLITE_CORRUPT);
        }
        const int size = sqlite3_column_bytes(stmt_, col);
        if (size == 0) {
            const int rc = sqlite3_errcode(db_);
            if ((rc & 0xff) == SQLITE_NOMEM) fail(rc);
            return {};
        }
        if (!p || size < 0 || static_cast<std::size_t>(size) > limit)
            throw Error(ErrorCode::storage_failure, SQLITE_CORRUPT);
        return {static_cast<const char*>(p), static_cast<std::size_t>(size)};
    }
    sqlite3* db_;
    int& budget_;
    sqlite3_stmt* stmt_ = nullptr;
};
}  // namespace

std::string_view to_string(ErrorCode c) noexcept {
    switch (c) {
    case ErrorCode::invalid_input: return "INVALID_INPUT";
    case ErrorCode::unsupported_schema: return "UNSUPPORTED_SCHEMA";
    case ErrorCode::busy: return "STORE_BUSY";
    case ErrorCode::constraint: return "STORE_CONSTRAINT";
    case ErrorCode::operation_limit: return "STORE_LIMIT";
    case ErrorCode::storage_failure: return "STORE_FAILURE";
    case ErrorCode::audit_write_failed: return "AUDIT_WRITE_FAILED";
    case ErrorCode::transaction_failed: return "TRANSACTION_FAILED";
    case ErrorCode::commit_uncertain: return "COMMIT_UNCERTAIN";
    }
    return "UNKNOWN";
}
Error::Error(ErrorCode code, int sqlite_code)
    : std::runtime_error(std::string(to_string(code))), code_(code), sqlite_code_(sqlite_code) {}
std::string_view to_string(AuditKind k) noexcept {
    switch (k) {
    case AuditKind::decision: return "DECISION";
    case AuditKind::dispatch_intent: return "DISPATCH_INTENT";
    case AuditKind::execution_result: return "EXECUTION_RESULT";
    case AuditKind::approval_claim: return "APPROVAL_CLAIM";
    }
    return "UNKNOWN";
}
std::string_view to_string(AuditOutcome o) noexcept {
    switch (o) {
    case AuditOutcome::allowed: return "ALLOWED";
    case AuditOutcome::denied: return "DENIED";
    case AuditOutcome::approval_required: return "APPROVAL_REQUIRED";
    case AuditOutcome::pending: return "PENDING";
    case AuditOutcome::succeeded: return "SUCCEEDED";
    case AuditOutcome::failed_no_effect: return "FAILED_NO_EFFECT";
    case AuditOutcome::uncertain: return "UNCERTAIN";
    case AuditOutcome::claimed: return "CLAIMED";
    }
    return "UNKNOWN";
}

struct Store::Impl {
    sqlite3* db = nullptr;
    int budget = 100;
    std::mutex mutex;
    bool healthy = true;

    ~Impl() { if (db) sqlite3_close_v2(db); }
    void exec(const char* sql) {
        budget = 100;
        check(sqlite3_exec(db, sql, nullptr, nullptr, nullptr));
    }
    Statement statement(const char* sql) { return Statement(db, sql, budget); }
    std::int64_t scalar(const char* sql) {
        auto s = statement(sql);
        if (!s.row()) throw Error(ErrorCode::storage_failure);
        const auto value = s.number(0);
        s.done();
        return value;
    }
    void rollback() noexcept {
        if (db && !sqlite3_get_autocommit(db)) {
            budget = 100;
            if (sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr) != SQLITE_OK ||
                !sqlite3_get_autocommit(db)) healthy = false;
        }
    }
    std::unique_lock<std::mutex> lock() {
        std::unique_lock<std::mutex> guard(mutex, std::defer_lock);
        const auto deadline = std::chrono::steady_clock::now() + lock_timeout;
        while (!guard.try_lock()) {
            if (std::chrono::steady_clock::now() >= deadline) throw Error(ErrorCode::busy);
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (!healthy) throw Error(ErrorCode::storage_failure);
        return guard;
    }
    void verify_schema(int version) {
        constexpr std::array<std::pair<const char*, const char*>, 3> expected{{
            {"state_records", state_sql}, {"audit_events", audit_sql}, {"audit_correlation", index_sql}}};
        if (scalar("SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'") != (version == 1 ? 3 : 6))
            throw Error(ErrorCode::unsupported_schema);
        for (const auto& [name, sql] : expected) {
            auto s = statement("SELECT sql FROM sqlite_schema WHERE name=?1");
            s.text(1, name);
            const auto* wanted = version == 2 && std::string_view(name) == "audit_events" ? audit_v2_sql : sql;
            if (!s.row() || s.text_value(0, 4096) != wanted) throw Error(ErrorCode::unsupported_schema);
            s.done();
        }
        if (version == 2) {
            constexpr std::array<std::pair<const char*, const char*>, 3> extra{{
                {"approval_requests", requests_sql}, {"approvals", approvals_sql}, {"approval_clock", clock_sql}}};
            for (const auto& [name, sql] : extra) {
                auto s = statement("SELECT sql FROM sqlite_schema WHERE name=?1");
                s.text(1, name);
                if (!s.row() || s.text_value(0, 4096) != sql) throw Error(ErrorCode::unsupported_schema);
                s.done();
            }
            if (scalar("SELECT count(*) FROM approval_clock WHERE singleton=1 AND last_ms>=0") != 1)
                throw Error(ErrorCode::unsupported_schema);
        }
    }
    void initialize() {
        exec("BEGIN IMMEDIATE");
        try {
            const auto app = scalar("PRAGMA application_id");
            const auto version = scalar("PRAGMA user_version");
            if (app == 0 && version == 0 &&
                scalar("SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'") == 0) {
                exec(state_sql);
                exec(audit_sql);
                exec(index_sql);
                exec("PRAGMA application_id=0x41474744");
                exec("PRAGMA user_version=1");
            } else if (app != application_id || (version != 1 && version != schema_version)) {
                throw Error(ErrorCode::unsupported_schema);
            }
            if (version != schema_version) {
                verify_schema(1);
                exec("DROP INDEX audit_correlation");
                exec("ALTER TABLE audit_events RENAME TO audit_events_v1");
                exec(audit_v2_sql);
                // Build the index incrementally. Each keyset batch is a bounded
                // statement inside this single migration transaction.
                exec(index_sql);
                std::optional<std::int64_t> after;
                for (;;) {
                    std::optional<std::int64_t> last;
                    {
                        auto rows = statement(after
                            ? "SELECT sequence FROM audit_events_v1 WHERE sequence>?1 ORDER BY sequence LIMIT 256"
                            : "SELECT sequence FROM audit_events_v1 ORDER BY sequence LIMIT 256");
                        if (after) rows.integer(1, *after);
                        while (rows.row()) last = rows.number(0);
                    }
                    if (!last) break;
                    auto copy = statement(after
                        ? "INSERT INTO audit_events SELECT * FROM audit_events_v1 WHERE sequence>?1 AND sequence<=?2"
                        : "INSERT INTO audit_events SELECT * FROM audit_events_v1 WHERE sequence<=?1");
                    if (after) { copy.integer(1, *after); copy.integer(2, *last); }
                    else copy.integer(1, *last);
                    copy.done();
                    after = last;
                }
                exec("DROP TABLE audit_events_v1");
                exec(requests_sql);
                exec(approvals_sql);
                exec(clock_sql);
                exec("INSERT INTO approval_clock VALUES(1,0)");
                exec("PRAGMA user_version=2");
            }
            verify_schema(schema_version);
            exec("COMMIT");
        } catch (...) { rollback(); throw; }
    }
    std::optional<std::string> get(std::string_view key) {
        if (!valid_key(key)) throw Error(ErrorCode::invalid_input);
        auto s = statement("SELECT value FROM state_records WHERE key=?1");
        s.text(1, key);
        if (!s.row()) return {};
        auto value = s.blob_value(0, max_state_value);
        s.done();
        return value;
    }
};

Store::Store(const std::string& path) : impl_(std::make_shared<Impl>()) {
    if (path.empty() || path.size() > 1024 || path.find('\0') != std::string::npos ||
        !std::filesystem::path(path).is_absolute()) throw Error(ErrorCode::invalid_input);
    if (!sqlite3_threadsafe()) throw Error(ErrorCode::storage_failure);
    const int rc = sqlite3_open_v2(path.c_str(), &impl_->db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW, nullptr);
    if (rc != SQLITE_OK) fail(rc);
    auto* db = impl_->db;
    check(sqlite3_busy_timeout(db, static_cast<int>(lock_timeout.count())));
    check(sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr));
    check(sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr));
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 4096);
    sqlite3_limit(db, SQLITE_LIMIT_SQL_LENGTH, 8192);
    sqlite3_limit(db, SQLITE_LIMIT_COLUMN, 16);
    sqlite3_limit(db, SQLITE_LIMIT_VARIABLE_NUMBER, 16);
    sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0);
    sqlite3_progress_handler(db, 1000, [](void* p) {
        return --*static_cast<int*>(p) <= 0 ? 1 : 0;
    }, &impl_->budget);
    {
        auto mode = impl_->statement("PRAGMA journal_mode");
        if (!mode.row() || mode.text_value(0, 32) != "delete") throw Error(ErrorCode::unsupported_schema);
    }
    impl_->exec("PRAGMA synchronous=EXTRA");
    if (impl_->scalar("PRAGMA synchronous") != 3 || impl_->scalar("PRAGMA page_size") != 4096)
        throw Error(ErrorCode::unsupported_schema);
    impl_->exec("PRAGMA max_page_count=16384");
    if (impl_->scalar("PRAGMA max_page_count") > 16384) throw Error(ErrorCode::operation_limit);
    impl_->initialize();
}
Store::~Store() = default;

struct Store::Transaction::Scope {
    std::shared_ptr<Impl> impl;
    std::unique_lock<std::mutex> lock;
    bool active = false;
    bool failed = false;
    explicit Scope(std::shared_ptr<Impl> p) : impl(std::move(p)), lock(impl->lock()) {
        impl->exec("BEGIN IMMEDIATE");
        active = true;
    }
    ~Scope() { if (active) impl->rollback(); }
    void require_active() const {
        if (!active || failed) throw Error(ErrorCode::transaction_failed);
    }
};
Store::Transaction::Transaction(std::shared_ptr<Impl> impl) : scope_(std::make_unique<Scope>(std::move(impl))) {}
Store::Transaction::~Transaction() = default;
Store::Transaction Store::begin() { return Transaction(impl_); }
void Store::Transaction::put_state(std::string_view key, std::string_view value) {
    scope_->require_active();
    try {
        if (!valid_key(key) || value.size() > max_state_value) throw Error(ErrorCode::invalid_input);
        auto s = scope_->impl->statement(
            "INSERT INTO state_records(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value");
        s.text(1, key);
        s.blob(2, value);
        s.done();
    } catch (...) { scope_->failed = true; throw; }
}
std::optional<std::string> Store::Transaction::get_state(std::string_view key) {
    scope_->require_active();
    try { return scope_->impl->get(key); }
    catch (...) { scope_->failed = true; throw; }
}
void Store::Transaction::append_audit(const AuditEvent& event) {
    scope_->require_active();
    try {
        if (!valid_event(event)) throw Error(ErrorCode::invalid_input);
        // BEGIN IMMEDIATE excludes other writers. Avoid SQLite's random
        // rowid fallback when the maximum signed rowid has been reached.
        const auto last = scope_->impl->scalar("SELECT coalesce(max(sequence),0) FROM audit_events");
        if (last < 0) throw Error(ErrorCode::storage_failure, SQLITE_CORRUPT);
        if (last == std::numeric_limits<std::int64_t>::max()) throw Error(ErrorCode::operation_limit);
        auto s = scope_->impl->statement(
            "INSERT INTO audit_events(sequence,correlation,kind,outcome,timestamp_ms) VALUES(?1,?2,?3,?4,?5)");
        s.integer(1, last + 1);
        s.text(2, event.correlation);
        s.integer(3, static_cast<int>(event.kind));
        s.integer(4, static_cast<int>(event.outcome));
        s.integer(5, event.timestamp_ms);
        s.done();
    } catch (const Error& e) {
        scope_->failed = true;
        if (e.code() == ErrorCode::invalid_input) throw;
        throw Error(ErrorCode::audit_write_failed, e.sqlite_code());
    } catch (...) { scope_->failed = true; throw; }
}
void Store::Transaction::commit() {
    if (!scope_->active) throw Error(ErrorCode::transaction_failed);
    if (scope_->failed) {
        scope_->impl->rollback();
        scope_->active = false;
        scope_->lock.unlock();
        throw Error(ErrorCode::transaction_failed);
    }
    try { scope_->impl->exec("COMMIT"); }
    catch (const Error& e) {
        scope_->impl->rollback();
        scope_->active = false;
        scope_->lock.unlock();
        throw Error(ErrorCode::commit_uncertain, e.sqlite_code());
    }
    scope_->active = false;
    scope_->lock.unlock();
}
std::optional<std::string> Store::get_state(std::string_view key) {
    auto lock = impl_->lock();
    return impl_->get(key);
}
std::vector<AuditRecord> Store::read_audit(std::string_view correlation, std::size_t limit) {
    return read_audit_page(correlation, limit).records;
}
AuditPage Store::read_audit_page(std::string_view correlation, std::size_t limit, std::int64_t after_sequence) {
    if (!valid_correlation(correlation) || limit == 0 || limit > max_audit_page || after_sequence < 0)
        throw Error(ErrorCode::invalid_input);
    auto lock = impl_->lock();
    auto s = impl_->statement(
        "SELECT sequence,correlation,kind,outcome,timestamp_ms FROM audit_events "
        "WHERE correlation=?1 AND sequence>?2 ORDER BY sequence LIMIT ?3");
    s.text(1, correlation);
    s.integer(2, after_sequence);
    s.integer(3, static_cast<std::int64_t>(limit + 1));
    AuditPage page;
    auto previous = after_sequence;
    while (s.row()) {
        const auto sequence = s.number(0);
        const auto kind = s.number(2);
        const auto outcome = s.number(3);
        if (sequence <= previous || kind < 1 || kind > 4 || outcome < 1 || outcome > 8)
            throw Error(ErrorCode::storage_failure, SQLITE_CORRUPT);
        AuditEvent event{s.text_value(1, 32), static_cast<AuditKind>(kind),
                         static_cast<AuditOutcome>(outcome), s.number(4)};
        if (!valid_event(event)) throw Error(ErrorCode::storage_failure, SQLITE_CORRUPT);
        if (page.records.size() == limit) {
            page.next_cursor = previous;
            break;
        }
        page.records.push_back({sequence, std::move(event)});
        previous = sequence;
    }
    return page;
}
}  // namespace agentguard::storage

namespace agentguard::approval {
namespace {
using Code = approval::ErrorCode;
using storage::valid_correlation;

[[noreturn]] void invalid() { throw Error(Code::invalid_input); }
bool identifier(std::string_view s, std::size_t max) {
    if (s.empty() || s.size() > max) return false;
    for (char c : s)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-')) return false;
    return true;
}
bool principal_part(std::string_view s) {
    return !s.empty() && s.size() <= policy::max_identifier_bytes &&
        std::all_of(s.begin(), s.end(), [](char c) { return c >= '!' && c <= '~'; });
}
bool policy_version(std::string_view s) {
    auto alnum = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    };
    if (s.empty() || s.size() > policy::max_identifier_bytes || !alnum(s.front())) return false;
    for (char c : s) if (!alnum(c) && c != '.' && c != '_' && c != ':' && c != '-') return false;
    return true;
}
bool document_id(std::string_view s) {
    auto alnum = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    };
    if (!identifier(s, policy::max_identifier_bytes) || !alnum(s.front()) ||
        s.find('.') != std::string_view::npos) return false;
    std::string upper(s);
    for (auto& c : upper) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    return upper != "CON" && upper != "PRN" && upper != "AUX" && upper != "NUL" &&
        !(upper.size() == 4 && (upper.starts_with("COM") || upper.starts_with("LPT")) &&
          upper[3] >= '1' && upper[3] <= '9');
}
void field(std::string& out, std::string_view value) {
    const auto n = static_cast<std::uint32_t>(value.size());
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(static_cast<char>((n >> shift) & 0xffU));
    out.append(value);
}
// Version 1 has a single canonical resource and a fixed argument schema for
// each supported tool. All values are bounded before encoding.
std::string digest(const Action& a) {
    const auto* tool = policy::find_tool(a.tool_id);
    if (!tool || a.action_id != tool->action_id || !principal_part(a.principal.issuer) ||
        !principal_part(a.principal.subject) || !policy_version(a.policy_version) ||
        a.resources.size() != 1 || a.arguments.size() > 2) invalid();
    const auto& resource = a.resources.front();
    if (resource.type != tool->resource_type || resource.id.empty() ||
        resource.id.size() > policy::max_identifier_bytes) invalid();
    for (const auto& [name, value] : a.arguments)
        if (!identifier(name, 32) || value.size() > max_content_bytes) invalid();
    auto args = a.arguments;
    std::sort(args.begin(), args.end());
    for (std::size_t i = 0; i < args.size(); ++i)
        if (!identifier(args[i].first, 32) || args[i].second.size() > max_content_bytes ||
            (i && args[i-1].first == args[i].first)) invalid();
    auto arg = [&](std::string_view key) -> const std::string& {
        for (const auto& [name, value] : args) if (name == key) return value;
        invalid();
    };
    const bool email = a.tool_id == "email.send";
    const bool write = a.tool_id == "document.write";
    if (args.size() != (a.tool_id == "document.read" ? 1U : 2U)) invalid();
    if (arg(email ? "recipient" : "document_id") != resource.id ||
        (!email && !document_id(resource.id))) invalid();
    if (email || write) {
        const auto& content = arg(email ? "body" : "content");
        if (content.find('\0') != std::string::npos) invalid();
        try { (void)nlohmann::json(content).dump(); }
        catch (const nlohmann::json::exception&) { invalid(); }
    }
    std::string encoded;
    field(encoded, "agentguard-action-v1");
    field(encoded, a.principal.issuer); field(encoded, a.principal.subject);
    field(encoded, a.tool_id); field(encoded, a.action_id);
    field(encoded, resource.type); field(encoded, resource.id);
    field(encoded, a.policy_version);
    for (const auto& [key, value] : args) { field(encoded, key); field(encoded, value); }
    std::array<unsigned char, 32> hash{};
    unsigned int size = 0;
    if (EVP_Digest(encoded.data(), encoded.size(), hash.data(), &size, EVP_sha256(), nullptr) != 1 ||
        size != hash.size()) throw Error(Code::crypto_failure);
    return {reinterpret_cast<const char*>(hash.data()), hash.size()};
}
std::string new_id() {
    std::array<unsigned char, 16> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) throw Error(Code::crypto_failure);
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    for (auto byte : bytes) { out += hex[byte >> 4]; out += hex[byte & 15]; }
    return out;
}
void require_policy(const Action& a, const policy::PolicySnapshot& snapshot) {
    if (a.policy_version != snapshot.version()) throw Error(Code::binding_mismatch);
    const auto result = policy::evaluate(snapshot, {a.principal, a.tool_id, a.resources});
    if (result.decision == policy::Decision::deny) throw Error(Code::policy_denied);
    if (result.decision != policy::Decision::require_approval) throw Error(Code::approval_not_required);
}
template<class Db> std::int64_t advance_clock(Db& db, const Clock& clock) {
    const auto now = clock.now_ms();
    if (now <= 0 || now < db.scalar("SELECT last_ms FROM approval_clock WHERE singleton=1"))
        throw Error(Code::clock_rollback);
    auto s = db.statement("UPDATE approval_clock SET last_ms=?1 WHERE singleton=1");
    s.integer(1, now); s.done();
    return now;
}
template<class Db> void set_state(Db& db, std::string_view id, State state,
                                   const policy::Principal& approver = {}) {
    if (approver.issuer.empty()) {
        auto s = db.statement("UPDATE approvals SET state=?1 WHERE id=?2");
        s.integer(1, static_cast<int>(state)); s.text(2, id); s.done();
    } else {
        auto s = db.statement("UPDATE approvals SET state=?1,approver_issuer=?2,approver_subject=?3 WHERE id=?4");
        s.integer(1, static_cast<int>(state)); s.text(2, approver.issuer);
        s.text(3, approver.subject); s.text(4, id); s.done();
    }
}
struct Record {
    policy::Principal principal;
    std::string request_id, hash;
    State state;
    std::int64_t expires;
};
template<class Db> Record read_record(Db& db, std::string_view id) {
    if (!valid_correlation(id)) invalid();
    auto s = db.statement("SELECT issuer,subject,request_id,digest,state,expires,approver_issuer,approver_subject FROM approvals WHERE id=?1");
    s.text(1, id);
    if (!s.row()) throw Error(Code::not_found);
    const auto raw_state = s.number(4);
    if (raw_state < 1 || raw_state > 5) throw storage::Error(storage::ErrorCode::storage_failure);
    Record r{{s.text_value(0, 128), s.text_value(1, 128)}, s.text_value(2, max_request_id),
             s.blob_value(3, 32), static_cast<State>(raw_state), s.number(5)};
    const policy::Principal reviewer{s.text_value(6, 128), s.text_value(7, 128)};
    s.done();
    const bool no_reviewer = reviewer.issuer.empty() && reviewer.subject.empty();
    const bool valid_reviewer = principal_part(reviewer.issuer) && principal_part(reviewer.subject) &&
                                reviewer != r.principal;
    const bool reviewer_ok = r.state == State::pending ? no_reviewer :
                             r.state == State::expired ? no_reviewer || valid_reviewer : valid_reviewer;
    if (!principal_part(r.principal.issuer) || !principal_part(r.principal.subject) ||
        !identifier(r.request_id, max_request_id) || r.hash.size() != 32 ||
        !reviewer_ok || r.expires <= 0)
        throw storage::Error(storage::ErrorCode::storage_failure);
    return r;
}
template<class Db> std::pair<std::string, bool> read_binding(Db& db, const policy::Principal& p,
                                                              std::string_view request_id) {
    auto s = db.statement("SELECT digest,claimed FROM approval_requests WHERE issuer=?1 AND subject=?2 AND request_id=?3");
    s.text(1, p.issuer); s.text(2, p.subject); s.text(3, request_id);
    if (!s.row()) throw Error(Code::not_found);
    auto hash = s.blob_value(0, 32);
    const auto claimed = s.number(1);
    s.done();
    if (hash.size() != 32 || (claimed != 0 && claimed != 1))
        throw storage::Error(storage::ErrorCode::storage_failure);
    return {std::move(hash), claimed == 1};
}
template<class Db> void validate_binding(Db& db, const Record& record) {
    try {
        const auto [hash, claimed] = read_binding(db, record.principal, record.request_id);
        if (hash != record.hash || claimed != (record.state == State::consumed))
            throw storage::Error(storage::ErrorCode::storage_failure);
    } catch (const Error& e) {
        if (e.code() != Code::not_found) throw;
        throw storage::Error(storage::ErrorCode::storage_failure);
    }
}
template<class Db> bool expire_if_due(Db& db, std::string_view id, const Record& record,
                                      const Clock& clock, std::int64_t& now) {
    now = advance_clock(db, clock);
    if (now < record.expires) return false;
    set_state(db, id, State::expired);
    return true;
}
} // namespace

std::string_view to_string(Code c) noexcept {
    switch (c) {
    case Code::invalid_input: return "INVALID_APPROVAL_INPUT";
    case Code::policy_denied: return "POLICY_DENIED";
    case Code::approval_not_required: return "APPROVAL_NOT_REQUIRED";
    case Code::unauthorized_approver: return "UNAUTHORIZED_APPROVER";
    case Code::self_approval: return "SELF_APPROVAL";
    case Code::not_found: return "APPROVAL_NOT_FOUND";
    case Code::invalid_transition: return "INVALID_APPROVAL_TRANSITION";
    case Code::expired: return "APPROVAL_EXPIRED";
    case Code::binding_mismatch: return "ACTION_BINDING_MISMATCH";
    case Code::request_conflict: return "REQUEST_ID_CONFLICT";
    case Code::replay: return "REQUEST_REPLAY";
    case Code::clock_rollback: return "CLOCK_ROLLBACK";
    case Code::exhausted: return "APPROVAL_CAPACITY_EXHAUSTED";
    case Code::crypto_failure: return "APPROVAL_CRYPTO_FAILURE";
    }
    return "UNKNOWN";
}
Error::Error(Code code) : std::runtime_error(std::string(to_string(code))), code_(code) {}

std::string Service::request(const Action& action, std::string_view request_id,
                             const policy::PolicySnapshot& snapshot, std::int64_t ttl_ms) {
    if (!identifier(request_id, max_request_id) || ttl_ms <= 0 || ttl_ms > max_ttl_ms) invalid();
    const auto hash = digest(action);
    require_policy(action, snapshot);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    const auto now = advance_clock(db, clock_);
    if (now > std::numeric_limits<std::int64_t>::max() - ttl_ms) invalid();
    {
        auto s = db.statement("SELECT digest,claimed FROM approval_requests WHERE issuer=?1 AND subject=?2 AND request_id=?3");
        s.text(1, action.principal.issuer); s.text(2, action.principal.subject); s.text(3, request_id);
        if (s.row()) {
            const auto previous = s.blob_value(0, 32);
            if (previous.size() != 32) throw storage::Error(storage::ErrorCode::storage_failure);
            throw Error(previous == hash ? Code::replay : Code::request_conflict);
        }
    }
    if (db.scalar("SELECT count(*) FROM approval_requests") >= static_cast<std::int64_t>(max_bindings))
        throw Error(Code::exhausted);
    const auto id = new_id();
    {
        auto s = db.statement("INSERT INTO approval_requests(issuer,subject,request_id,digest,claimed) VALUES(?1,?2,?3,?4,0)");
        s.text(1, action.principal.issuer); s.text(2, action.principal.subject);
        s.text(3, request_id); s.blob(4, hash); s.done();
    }
    {
        auto s = db.statement("INSERT INTO approvals(id,issuer,subject,request_id,digest,state,expires,approver_issuer,approver_subject) "
                              "VALUES(?1,?2,?3,?4,?5,1,?6,'','')");
        s.text(1, id); s.text(2, action.principal.issuer); s.text(3, action.principal.subject);
        s.text(4, request_id); s.blob(5, hash); s.integer(6, now + ttl_ms); s.done();
    }
    tx.commit();
    return id;
}
void Service::decide(std::string_view approval_id, bool approve, std::string_view proof) {
    if (proof.empty() || proof.size() > 4096) throw Error(Code::unauthorized_approver);
    if (!valid_correlation(approval_id)) invalid();
    const auto approver = authority_.authorize(proof, approval_id, approve);
    if (!approver || !principal_part(approver->issuer) || !principal_part(approver->subject))
        throw Error(Code::unauthorized_approver);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    const auto record = read_record(db, approval_id);
    if (*approver == record.principal) throw Error(Code::self_approval);
    validate_binding(db, record);
    if (record.state != State::pending && record.state != State::approved) throw Error(Code::invalid_transition);
    std::int64_t now = 0;
    if (expire_if_due(db, approval_id, record, clock_, now)) {
        tx.commit();
        throw Error(Code::expired);
    }
    if (record.state != State::pending) throw Error(Code::invalid_transition);
    set_state(db, approval_id, approve ? State::approved : State::rejected, *approver);
    tx.commit();
}
void Service::consume(std::string_view approval_id, std::string_view request_id,
                      const Action& action, const policy::PolicySnapshot& snapshot) {
    if (!identifier(request_id, max_request_id)) invalid();
    const auto hash = digest(action);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    const auto record = read_record(db, approval_id);
    if (record.principal != action.principal || record.request_id != request_id || record.hash != hash)
        throw Error(Code::binding_mismatch);
    validate_binding(db, record);
    if (record.state == State::consumed) throw Error(Code::replay);
    if (record.state == State::expired) throw Error(Code::expired);
    if (record.state != State::approved && record.state != State::pending) throw Error(Code::invalid_transition);
    std::optional<Code> policy_error;
    try { require_policy(action, snapshot); }
    catch (const Error& e) {
        if (e.code() != Code::policy_denied && e.code() != Code::approval_not_required) throw;
        policy_error = e.code();
    }
    std::int64_t now = 0;
    if (expire_if_due(db, approval_id, record, clock_, now)) {
        tx.commit();
        if (policy_error) throw Error(*policy_error);
        throw Error(Code::expired);
    }
    if (policy_error) throw Error(*policy_error);
    if (record.state != State::approved) throw Error(Code::invalid_transition);
    {
        auto s = db.statement("UPDATE approval_requests SET claimed=1 WHERE issuer=?1 AND subject=?2 AND request_id=?3 AND claimed=0");
        s.text(1, action.principal.issuer); s.text(2, action.principal.subject); s.text(3, request_id); s.done();
        if (sqlite3_changes(db.db) != 1) throw Error(Code::replay);
    }
    set_state(db, approval_id, State::consumed);
    tx.append_audit({std::string(approval_id), storage::AuditKind::approval_claim, storage::AuditOutcome::claimed, now});
    tx.commit();
}
} // namespace agentguard::approval
