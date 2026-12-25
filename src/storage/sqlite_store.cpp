#include "agentguard/storage.hpp"

#include <sqlite3.h>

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
constexpr int schema_version = 1;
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
    void verify_schema() {
        constexpr std::array<std::pair<const char*, const char*>, 3> expected{{
            {"state_records", state_sql}, {"audit_events", audit_sql}, {"audit_correlation", index_sql}}};
        if (scalar("SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'") != 3)
            throw Error(ErrorCode::unsupported_schema);
        for (const auto& [name, sql] : expected) {
            auto s = statement("SELECT sql FROM sqlite_schema WHERE name=?1");
            s.text(1, name);
            if (!s.row() || s.text_value(0, 4096) != sql) throw Error(ErrorCode::unsupported_schema);
            s.done();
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
            } else if (app != application_id || version != schema_version) {
                throw Error(ErrorCode::unsupported_schema);
            }
            verify_schema();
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
    impl_->initialize();
    impl_->exec("PRAGMA max_page_count=16384");
    if (impl_->scalar("PRAGMA max_page_count") > 16384) throw Error(ErrorCode::operation_limit);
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
        if (sequence <= previous || kind < 1 || kind > 3 || outcome < 1 || outcome > 7)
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
