#include "agentguard/storage.hpp"
#include "agentguard/approval.hpp"
#include "agentguard/budget.hpp"
#include "agentguard/publication.hpp"
#include "durable_internal.hpp"
#include "schema.hpp"
#include "timing.hpp"
#include "validation.hpp"

#include <sqlite3.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <array>
#include <chrono>
#include <condition_variable>
#include <system_error>
#ifdef __linux__
#include <cerrno>
#include <pthread.h>
#include <time.h>
#endif
#include <filesystem>
#include <limits>
#include <map>
#include <mutex>
#include <thread>
#include <tuple>
#include <utility>

namespace agentguard::storage {
namespace {
using namespace schema;
constexpr auto lock_timeout = std::chrono::milliseconds(250);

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
    case AuditKind::budget_reservation: return e.outcome == AuditOutcome::reserved;
    case AuditKind::budget_settlement:
        return e.outcome == AuditOutcome::confirmed_success || e.outcome == AuditOutcome::confirmed_no_effect ||
               e.outcome == AuditOutcome::retained_uncertain;
    case AuditKind::policy_publication: return e.outcome == AuditOutcome::published;
    case AuditKind::approval_decision: return e.outcome == AuditOutcome::approved || e.outcome == AuditOutcome::rejected;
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
        check(sqlite3_bind_text(stmt_, i, value.empty() ? "" : value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT));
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
Error::Error(ErrorCode code, int sqlite_code, std::int64_t lock_wait_us)
    : std::runtime_error(std::string(to_string(code))), code_(code), sqlite_code_(sqlite_code), lock_wait_us_(lock_wait_us) {}
std::string_view to_string(AuditKind k) noexcept {
    return audit_name(k);
}
std::string_view to_string(AuditOutcome o) noexcept {
    return audit_name(o);
}

struct Store::Impl {
    using Clock = std::chrono::steady_clock;
    sqlite3* db = nullptr;
    std::string path;
    int budget = 100;
    // The gate protects admission only. Database work runs under logical
    // ownership, outside the gate. Release/acquire on the gate publishes it.
    std::mutex gate;
    // On Linux use a monotonic pthread condition variable. Older sanitizer
    // runtimes intercept timedwait but do not intercept cond_clockwait.
    struct Condition {
#ifdef __linux__
        pthread_cond_t cv{};
        Condition() {
            pthread_condattr_t attr;
            int rc = pthread_condattr_init(&attr);
            if (rc) throw std::system_error(rc, std::generic_category());
            rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
            if (!rc) rc = pthread_cond_init(&cv, &attr);
            pthread_condattr_destroy(&attr);
            if (rc) throw std::system_error(rc, std::generic_category());
        }
        ~Condition() { pthread_cond_destroy(&cv); }
        void notify_all() noexcept { pthread_cond_broadcast(&cv); }
        bool wait_until(std::unique_lock<std::mutex>& lock, Clock::time_point deadline) {
            timespec now{};
            if (::clock_gettime(CLOCK_MONOTONIC, &now) != 0)
                throw std::system_error(errno, std::generic_category());
            auto remaining = std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - Clock::now()).count();
            if (remaining <= 0) return true;
            const auto ns = static_cast<std::int64_t>(now.tv_nsec) + remaining;
            timespec until{now.tv_sec + static_cast<time_t>(ns / 1000000000), static_cast<long>(ns % 1000000000)};
            const int rc = pthread_cond_timedwait(&cv, lock.mutex()->native_handle(), &until);
            if (rc && rc != ETIMEDOUT) throw std::system_error(rc, std::generic_category());
            return rc == ETIMEDOUT;
        }
#else
        std::condition_variable cv;
        void notify_all() noexcept { cv.notify_all(); }
        bool wait_until(std::unique_lock<std::mutex>& lock, Clock::time_point deadline) {
            return cv.wait_until(lock, deadline) == std::cv_status::timeout;
        }
#endif
    } changed;
    struct Waiter { Waiter* next = nullptr; };
    Waiter* first = nullptr;
    Waiter* tail_waiter = nullptr;
    std::size_t queued = 0;
    bool occupied = false;
    static constexpr std::size_t max_waiters = 256;
    bool healthy = true;
    static std::uint64_t elapsed(Clock::time_point from) noexcept {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - from).count());
    }
    struct Stats {
        std::atomic_bool enabled{false};
        std::atomic_uint64_t acquisitions{0}, timeouts{0}, queue_rejected{0}, waiting{0}, peak_waiting{0};
        std::atomic_uint64_t transactions{0}, reads{0};
        std::atomic_uint64_t max_wait_us{0}, max_hold_us{0}, total_hold_us{0};
        std::atomic_uint64_t begin_us{0}, body_us{0}, commit_us{0}, rollback_us{0};
        std::atomic_uint64_t consecutive_acquisitions{0}, sqlite_busy{0}, sqlite_other_errors{0};
        std::array<std::atomic_uint64_t, 9> phases{};
        mutable std::mutex events_mutex;
        std::array<Store::LockEvent, 64> events{};
        std::size_t event_count = 0;
        std::thread::id last_owner; // accessed only by the logical owner
        static void maximum(std::atomic_uint64_t& slot, std::uint64_t value) noexcept {
            auto old = slot.load(std::memory_order_relaxed);
            while (old < value && !slot.compare_exchange_weak(old, value, std::memory_order_relaxed)) {}
        }
    } stats;
    bool measuring() const noexcept { return stats.enabled.load(std::memory_order_relaxed); }
    static std::uint64_t tick(Clock::time_point t) noexcept {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(t.time_since_epoch()).count());
    }
    void record_event(Store::LockEvent event) noexcept {
        std::lock_guard lock(stats.events_mutex);
        stats.events[stats.event_count % stats.events.size()] = event;
        ++stats.event_count;
    }
    void record_error(int rc) noexcept {
        if (!measuring() || rc == SQLITE_OK) return;
        const auto primary = rc & 0xff;
        if (primary == SQLITE_BUSY || primary == SQLITE_LOCKED) ++stats.sqlite_busy;
        else ++stats.sqlite_other_errors;
    }
    struct Lease {
        Impl* impl;
        bool owns = true;
        Clock::time_point acquired;
        bool measured;
        Store::LockEvent event;
        Lease(Impl& p, Clock::time_point start, bool transaction, std::size_t queued_count)
            : impl(&p), acquired(Clock::now()), measured(p.measuring()),
              event{tick(start), tick(acquired), 0, std::min(detail::gateway_phase, 8U), queued_count, transaction, false} {
            if (measured) {
                ++p.stats.acquisitions;
                if (transaction) { ++p.stats.transactions; } else { ++p.stats.reads; }
                Stats::maximum(p.stats.max_wait_us, elapsed(start));
                ++p.stats.phases[std::min(detail::gateway_phase, 8U)];
                if (p.stats.last_owner == std::this_thread::get_id()) ++p.stats.consecutive_acquisitions;
                p.stats.last_owner = std::this_thread::get_id();
            }
        }
        Lease(Lease&& other) noexcept : impl(other.impl), owns(std::exchange(other.owns, false)),
            acquired(other.acquired), measured(other.measured), event(other.event) {}
        Lease(const Lease&) = delete;
        ~Lease() {
            if (!owns) return;
            if (measured) {
                const auto hold = elapsed(acquired);
                impl->stats.total_hold_us += hold;
                Stats::maximum(impl->stats.max_hold_us, hold);
                event.released_us = tick(Clock::now());
                impl->record_event(event);
            }
            {
                std::lock_guard gate_lock(impl->gate);
                impl->occupied = false;
                owns = false;
            }
            impl->changed.notify_all();
        }
    };

    ~Impl() { if (db) sqlite3_close_v2(db); }
    void exec(const char* sql) {
        budget = 100;
        const int rc = sqlite3_exec(db, sql, nullptr, nullptr, nullptr);
        record_error(rc);
        check(rc);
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
        const auto started = Clock::now();
        if (db && !sqlite3_get_autocommit(db)) {
            budget = 100;
            const int rc = sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
            record_error(rc);
            if (rc != SQLITE_OK ||
                !sqlite3_get_autocommit(db)) healthy = false;
        }
        if (measuring()) stats.rollback_us += elapsed(started);
    }
    Lease lock(bool transaction = false) {
        const auto started = Clock::now();
        const bool measured = measuring();
        const auto deadline = started + lock_timeout;
        std::unique_lock admission(gate);
        if (occupied || first) {
            if (queued == max_waiters) {
                if (measured) {
                    ++stats.queue_rejected;
                    record_event({tick(started), 0, 0, std::min(detail::gateway_phase, 8U), queued, transaction, false});
                }
                throw Error(ErrorCode::busy, 0, static_cast<std::int64_t>(elapsed(started)));
            }
            Waiter waiter;
            if (tail_waiter) tail_waiter->next = &waiter;
            else first = &waiter;
            tail_waiter = &waiter;
            ++queued;
            if (measured) Stats::maximum(stats.peak_waiting, ++stats.waiting);
            // Unlink on timeout or exception while the admission gate is held.
            const auto remove = [&] {
                Waiter* prev = nullptr;
                for (auto* p = first; p && p != &waiter; p = p->next) prev = p;
                if (prev) prev->next = waiter.next;
                else first = waiter.next;
                if (tail_waiter == &waiter) tail_waiter = prev;
                --queued;
                if (measured) --stats.waiting;
            };
            try {
                while (occupied || first != &waiter) {
                    if (changed.wait_until(admission, deadline) && Clock::now() >= deadline) break;
                }
            } catch (...) {
                remove();
                changed.notify_all();
                throw;
            }
            const bool expired = Clock::now() >= deadline;
            remove();
            if (expired) {
                if (measured) {
                    ++stats.timeouts; Stats::maximum(stats.max_wait_us, elapsed(started));
                    record_event({tick(started), 0, 0, std::min(detail::gateway_phase, 8U), queued, transaction, true});
                }
                changed.notify_all();
                throw Error(ErrorCode::busy, 0, static_cast<std::int64_t>(elapsed(started)));
            }
        } else if (Clock::now() >= deadline) {
            if (measured) {
                ++stats.timeouts;
                record_event({tick(started), 0, 0, std::min(detail::gateway_phase, 8U), queued, transaction, true});
            }
            throw Error(ErrorCode::busy, 0, static_cast<std::int64_t>(elapsed(started)));
        }
        occupied = true;
        const auto queued_count = queued;
        admission.unlock();
        Lease lease(*this, started, transaction, queued_count);
        if (!healthy) throw Error(ErrorCode::storage_failure);
        return lease;
    }
    void verify_schema(int version) {
        constexpr std::array<std::pair<const char*, const char*>, 3> expected{{
            {"state_records", state_sql}, {"audit_events", audit_sql}, {"audit_correlation", index_sql}}};
        if (scalar("SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'") !=
            (version == 1 ? 3 : version == 2 ? 6 : version == 3 ? 9 : version == 4 ? 11 : version == 5 ? 13 : version == 6 ? 18 : 19))
            throw Error(ErrorCode::unsupported_schema);
        for (const auto& [name, sql] : expected) {
            auto s = statement("SELECT sql FROM sqlite_schema WHERE name=?1");
            s.text(1, name);
            const auto* wanted = version >= 2 && std::string_view(name) == "audit_events"
                ? (version == 2 ? audit_v2_sql : version >= 7 ? audit_v7_sql : version == 6 ? audit_v6_sql : audit_v3_sql) : sql;
            if (!s.row() || s.text_value(0, 4096) != wanted) throw Error(ErrorCode::unsupported_schema);
            s.done();
        }
        if (version >= 2) {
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
        if (version >= 3) {
            constexpr std::array<std::pair<const char*, const char*>, 3> extra{{
                {"budget_config", config_sql}, {"budget_accounts", accounts_sql}, {"reservations", reservations_sql}}};
            for (const auto& [name, sql] : extra) {
                auto s = statement("SELECT sql FROM sqlite_schema WHERE name=?1");
                s.text(1, name);
                if (!s.row() || s.text_value(0, 4096) != sql) throw Error(ErrorCode::unsupported_schema);
                s.done();
            }
        }
        if (version >= 4) {
            constexpr std::array<std::pair<const char*, const char*>, 2> indexes{{
                {"reservation_principal", principal_index_sql}, {"reservation_document", document_index_sql}}};
            for (const auto& [name, sql] : indexes) {
                auto s = statement("SELECT sql FROM sqlite_schema WHERE name=?1");
                s.text(1, name);
                if (!s.row() || s.text_value(0, 4096) != sql) throw Error(ErrorCode::unsupported_schema);
                s.done();
            }
        }
        if (version >= 5) {
            constexpr std::array<std::pair<const char*, const char*>, 2> objects{{
                {"dispatch_intents", intents_sql}, {"unresolved_intents", intent_index_sql}}};
            for (const auto& [name, sql] : objects) {
                auto s = statement("SELECT sql FROM sqlite_schema WHERE name=?1");
                s.text(1, name);
                if (!s.row() || s.text_value(0, 4096) != sql) throw Error(ErrorCode::unsupported_schema);
                s.done();
            }
        }
        if (version >= 6) {
            const std::pair<const char*, const char*> objects[] = {
                {"policy_versions", versions_sql}, {"policy_head", head_sql},
                {"policy_versions_no_update", immutable_update_sql},
                {"policy_versions_no_delete", immutable_delete_sql},
                {"policy_versions_no_replace", immutable_insert_sql}};
            for (const auto& [name, sql] : objects) {
                auto s = statement("SELECT sql FROM sqlite_schema WHERE name=?1");
                s.text(1, name);
                if (!s.row() || s.text_value(0, 4096) != sql) throw Error(ErrorCode::unsupported_schema);
                s.done();
            }
        }
        if (version >= 7) {
            auto s = statement("SELECT sql FROM sqlite_schema WHERE name='approval_authority_modes'");
            if (!s.row() || s.text_value(0, 4096) != approval_modes_sql) throw Error(ErrorCode::unsupported_schema);
            s.done();
        }
    }
    void migrate_audit(const char* new_sql, int source_version) {
        exec("DROP INDEX audit_correlation");
        exec("ALTER TABLE audit_events RENAME TO audit_events_old");
        exec(new_sql);
        exec(index_sql);
        std::optional<std::int64_t> after;
        for (;;) {
            std::optional<std::int64_t> last;
            {
                auto rows = statement(after
                    ? "SELECT sequence,correlation,kind,outcome,timestamp_ms FROM audit_events_old WHERE sequence>?1 ORDER BY sequence LIMIT 256"
                    : "SELECT sequence,correlation,kind,outcome,timestamp_ms FROM audit_events_old ORDER BY sequence LIMIT 256");
                if (after) rows.integer(1, *after);
                while (rows.row()) {
                    const auto sequence = rows.number(0);
                    const auto correlation = rows.text_value(1, 32);
                    const auto kind = rows.number(2), outcome = rows.number(3), timestamp = rows.number(4);
                    if (sequence <= 0 || (last && sequence <= *last) ||
                        kind < 1 || kind > (source_version == 1 ? 3 : source_version == 2 ? 4 : source_version == 6 ? 7 : 6) ||
                        outcome < 1 || outcome > (source_version == 1 ? 7 : source_version == 2 ? 8 : source_version == 6 ? 13 : 12) ||
                        !valid_event({correlation, static_cast<AuditKind>(kind),
                                      static_cast<AuditOutcome>(outcome), timestamp}))
                        throw Error(ErrorCode::constraint, SQLITE_CONSTRAINT);
                    last = sequence;
                }
            }
            if (!last) break;
            auto copy = statement(after
                ? "INSERT INTO audit_events SELECT * FROM audit_events_old WHERE sequence>?1 AND sequence<=?2"
                : "INSERT INTO audit_events SELECT * FROM audit_events_old WHERE sequence<=?1");
            if (after) { copy.integer(1, *after); copy.integer(2, *last); }
            else copy.integer(1, *last);
            copy.done();
            after = last;
        }
        exec("DROP TABLE audit_events_old");
    }
    void create_reservation_indexes() {
        // Index construction is a one-time scan. Bound its input first and
        // retain a separate finite VM budget for SQLite's index sorter.
        if (scalar("SELECT count(*) FROM reservations") > 10000)
            throw Error(ErrorCode::operation_limit);
        for (const auto* sql : {principal_index_sql, document_index_sql}) {
            budget = 1000;
            const int rc = sqlite3_exec(db, sql, nullptr, nullptr, nullptr);
            budget = 100;
            check(rc);
        }
    }
    void validate_migration_data() {
        // SQLite checks table/index consistency, storage types and declared
        // constraints. The page cap is already applied. Retain a finite
        // migration-only VM budget and restore the ordinary budget on exit.
        bool ok = false;
        budget = 100000;
        const int rc = sqlite3_exec(db, "PRAGMA integrity_check(1)",
            [](void* p, int n, char** values, char**) {
                *static_cast<bool*>(p) = n == 1 && values[0] && std::string_view(values[0]) == "ok";
                return 0;
            }, &ok, nullptr);
        budget = 100;
        check(rc);
        if (!ok) throw Error(ErrorCode::constraint, SQLITE_CONSTRAINT);
    }
    void initialize() {
        exec("BEGIN IMMEDIATE");
        try {
            const auto app = scalar("PRAGMA application_id");
            auto version = scalar("PRAGMA user_version");
            const bool legacy_before_managed = version <= 5;
            if (app == 0 && version == 0 &&
                scalar("SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'") == 0) {
                exec(state_sql);
                exec(audit_sql);
                exec(index_sql);
                exec("PRAGMA application_id=0x41474744");
                exec("PRAGMA user_version=1");
                version = 1;
            } else if (app != application_id || version < 1 || version > schema_version) {
                throw Error(ErrorCode::unsupported_schema);
            }
            if (version == 1) {
                verify_schema(1);
                migrate_audit(audit_v2_sql, 1);
                exec(requests_sql);
                exec(approvals_sql);
                exec(clock_sql);
                exec("INSERT INTO approval_clock VALUES(1,0)");
                exec("PRAGMA user_version=2");
                version = 2;
            }
            if (version == 2) {
                verify_schema(2);
                migrate_audit(audit_v3_sql, 2);
                exec(config_sql);
                exec(accounts_sql);
                exec(reservations_sql);
                exec("PRAGMA user_version=3");
                version = 3;
            }
            if (version == 3) {
                verify_schema(3);
                create_reservation_indexes();
                exec("PRAGMA user_version=4");
                version = 4;
            }
            if (version == 4) {
                verify_schema(4);
                exec(intents_sql);
                exec(intent_index_sql);
                exec("PRAGMA user_version=5");
                version = 5;
            }
            if (version == 5) {
                verify_schema(5);
                validate_migration_data();
                migrate_audit(audit_v6_sql, 5);
                exec(versions_sql);
                exec(head_sql);
                exec(immutable_update_sql);
                exec(immutable_delete_sql);
                exec(immutable_insert_sql);
                exec("PRAGMA user_version=6");
                version = 6;
            }
            if (version == 6) {
                verify_schema(6);
                migrate_audit(audit_v7_sql, 6);
                exec(approval_modes_sql);
                // Schemas through v5 predate managed policy snapshots.
                // v6 records are ambiguous and deliberately remain unmarked.
                if (legacy_before_managed) {
                    if (scalar("SELECT count(*) FROM approvals") > 10000) throw Error(ErrorCode::operation_limit);
                    std::string after;
                    for (;;) {
                        std::string last;
                        {
                            auto rows = statement("SELECT id FROM approvals WHERE id>?1 ORDER BY id LIMIT 256");
                            rows.text(1, after);
                            while (rows.row()) {
                                last = rows.text_value(0, 32);
                                if (!valid_correlation(last)) throw Error(ErrorCode::constraint, SQLITE_CONSTRAINT);
                            }
                        }
                        if (last.empty()) break;
                        auto copy = statement("INSERT INTO approval_authority_modes SELECT id,1,'' FROM approvals "
                                              "WHERE id>?1 AND id<=?2");
                        copy.text(1, after); copy.text(2, last); copy.done();
                        after = std::move(last);
                    }
                }
                exec("PRAGMA user_version=7");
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
    impl_->path = path;
    if (!sqlite3_threadsafe()) throw Error(ErrorCode::storage_failure);
    const int rc = sqlite3_open_v2(path.c_str(), &impl_->db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW, nullptr);
    if (rc != SQLITE_OK) fail(rc);
    auto* db = impl_->db;
    check(sqlite3_busy_timeout(db, static_cast<int>(lock_timeout.count())));
    check(sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr));
    check(sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr));
    // Canonical policies may occupy up to 64 KiB; other fields retain
    // their smaller application-level bounds.
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 131072);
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
std::string Store::path() const { return impl_->path; }
void Store::enable_lock_diagnostics() noexcept { impl_->stats.enabled.store(true, std::memory_order_relaxed); }
Store::LockDiagnostics Store::lock_diagnostics() const noexcept {
    const auto& s = impl_->stats;
    LockDiagnostics out;
    out.acquisitions = s.acquisitions; out.timeouts = s.timeouts; out.queue_rejected = s.queue_rejected;
    out.transaction_acquisitions = s.transactions; out.read_acquisitions = s.reads;
    out.waiting = s.waiting; out.peak_waiting = s.peak_waiting;
    out.max_wait_us = s.max_wait_us; out.max_hold_us = s.max_hold_us; out.total_hold_us = s.total_hold_us;
    out.begin_us = s.begin_us; out.body_us = s.body_us; out.commit_us = s.commit_us; out.rollback_us = s.rollback_us;
    out.consecutive_acquisitions = s.consecutive_acquisitions;
    out.sqlite_busy = s.sqlite_busy; out.sqlite_other_errors = s.sqlite_other_errors;
    for (std::size_t i = 0; i < out.phase_acquisitions.size(); ++i) out.phase_acquisitions[i] = s.phases[i];
    return out;
}
std::vector<Store::LockEvent> Store::lock_events() const {
    const auto& stats = impl_->stats;
    std::vector<LockEvent> result;
    result.reserve(stats.events.size());
    std::lock_guard lock(stats.events_mutex);
    const auto count = std::min(stats.event_count, stats.events.size());
    const auto start = stats.event_count - count;
    for (std::size_t i = start; i < stats.event_count; ++i)
        result.push_back(stats.events[i % stats.events.size()]);
    return result;
}

struct Store::Transaction::Scope {
    std::shared_ptr<Impl> impl;
    // Released after the destructor body, including any rollback. Statements
    // associated with this transaction must be finalized before Scope ends.
    Impl::Lease lock;
    const std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point body_started;
    bool body_finished = false;
    bool timed = false;
    bool active = false;
    bool failed = false;
    explicit Scope(std::shared_ptr<Impl> p) : impl(std::move(p)), lock(impl->lock(true)) {
        const auto begin = Impl::Clock::now();
        try { impl->exec("BEGIN IMMEDIATE"); }
        catch (...) {
            if (impl->measuring()) impl->stats.begin_us += Impl::elapsed(begin);
            finish_timing(); throw;
        }
        if (impl->measuring()) impl->stats.begin_us += Impl::elapsed(begin);
        body_started = Impl::Clock::now();
        active = true;
    }
    void finish_body() noexcept {
        if (!body_finished && active) {
            if (impl->measuring()) impl->stats.body_us += Impl::elapsed(body_started);
            body_finished = true;
        }
    }
    void finish_timing() noexcept {
        if (!timed) {
            detail::last_transaction_us = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - started).count();
            timed = true;
        }
    }
    ~Scope() { if (active) { finish_body(); impl->rollback(); } finish_timing(); }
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
    scope_->finish_body();
    if (scope_->failed) {
        scope_->impl->rollback();
        scope_->active = false;
        scope_->finish_timing();
        throw Error(ErrorCode::transaction_failed);
    }
    const auto commit = Impl::Clock::now();
    try { scope_->impl->exec("COMMIT"); }
    catch (const Error& e) {
        if (scope_->impl->measuring()) scope_->impl->stats.commit_us += Impl::elapsed(commit);
        scope_->impl->rollback();
        scope_->active = false;
        scope_->finish_timing();
        throw Error(ErrorCode::commit_uncertain, e.sqlite_code());
    }
    if (scope_->impl->measuring()) scope_->impl->stats.commit_us += Impl::elapsed(commit);
    scope_->active = false;
    scope_->finish_timing();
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
        if (sequence <= previous || kind < 1 || kind > 8 || outcome < 1 || outcome > 15)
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
using storage::validation::identifier;
using storage::validation::principal_part;
using storage::validation::policy_version;
using storage::validation::document_id;
void field(std::string& out, std::string_view value) {
    const auto n = static_cast<std::uint32_t>(value.size());
    for (int shift = 24; shift >= 0; shift -= 8)
        out.push_back(static_cast<char>((n >> shift) & 0xffU));
    out.append(value);
}
// Version 1 has a single canonical resource and a fixed argument schema for
// each supported tool. All values are bounded before encoding.
std::string digest(const Action& a, const policy::PolicySnapshot& snapshot) {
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
    field(encoded, snapshot.managed_digest().empty() ? "agentguard-action-v1" : "agentguard-action-v2");
    field(encoded, a.principal.issuer); field(encoded, a.principal.subject);
    field(encoded, a.tool_id); field(encoded, a.action_id);
    field(encoded, resource.type); field(encoded, resource.id);
    field(encoded, a.policy_version);
    if (!snapshot.managed_digest().empty()) field(encoded, snapshot.managed_digest());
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

// Separate correlation from dispatch/reservation ledgers. Repeated admission
// for the same correlation is idempotent, including concurrent requests.
template<class Db> void admission_audit(storage::Store::Transaction& tx, Db& db,
    std::string_view correlation, storage::AuditOutcome outcome, std::int64_t now) {
    auto s = db.statement("SELECT outcome FROM audit_events WHERE correlation=?1 AND kind=1 LIMIT 2");
    s.text(1, correlation);
    if (s.row()) {
        if (s.number(0) != static_cast<int>(outcome)) throw storage::Error(storage::ErrorCode::storage_failure);
        s.done();
        return;
    }
    // Bound new admission events even when request IDs continually change.
    if (db.scalar("SELECT coalesce(max(sequence),0) FROM audit_events") >= 1000000)
        throw storage::Error(storage::ErrorCode::operation_limit);
    tx.append_audit({std::string(correlation), storage::AuditKind::decision, outcome, now});
}

std::string Service::request(const Action& action, std::string_view request_id,
                             const policy::PolicySnapshot& snapshot, std::int64_t ttl_ms) {
    return request_impl(action, request_id, snapshot, ttl_ms, false);
}
std::string Service::request_impl(const Action& action, std::string_view request_id,
    const policy::PolicySnapshot& snapshot, std::int64_t ttl_ms, bool audited) {
    if (!identifier(request_id, max_request_id) || ttl_ms <= 0 || ttl_ms > max_ttl_ms) invalid();
    const auto hash = digest(action, snapshot);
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
    {
        auto s = db.statement("INSERT INTO approval_authority_modes VALUES(?1,?2,?3)");
        s.text(1, id); s.integer(2, snapshot.managed_digest().empty() ? 1 : 2);
        s.text(3, snapshot.managed_digest()); s.done();
    }
    if (audited) admission_audit(tx, db, id, storage::AuditOutcome::approval_required, now);
    tx.commit();
    return id;
}
std::string Service::request_or_get(const Action& action, std::string_view request_id,
                                    const policy::PolicySnapshot& snapshot, std::int64_t ttl_ms) {
    return request_or_get_impl(action, request_id, snapshot, ttl_ms, false);
}
std::string Service::request_or_get_impl(const Action& action, std::string_view request_id,
    const policy::PolicySnapshot& snapshot, std::int64_t ttl_ms, bool audited) {
    try { return request_impl(action, request_id, snapshot, ttl_ms, audited); }
    catch (const Error& e) { if (e.code() != Code::replay) throw; }
    const auto hash = digest(action, snapshot);
    require_policy(action, snapshot);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    auto s = db.statement("SELECT id FROM approvals WHERE issuer=?1 AND subject=?2 AND request_id=?3");
    s.text(1, action.principal.issuer); s.text(2, action.principal.subject); s.text(3, request_id);
    if (!s.row()) throw Error(Code::replay);
    const auto id = s.text_value(0, 32); s.done();
    const auto record = read_record(db, id);
    validate_binding(db, record);
    if (record.hash != hash) throw Error(Code::request_conflict);
    if (record.state == State::expired) throw Error(Code::expired);
    if (record.state != State::pending && record.state != State::approved) throw Error(Code::replay);
    std::int64_t now = 0;
    if (expire_if_due(db, id, record, clock_, now)) { tx.commit(); throw Error(Code::expired); }
    if (audited) admission_audit(tx, db, id, storage::AuditOutcome::approval_required, now);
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
    {
        auto mode = db.statement("SELECT mode,policy_digest FROM approval_authority_modes WHERE approval_id=?1");
        mode.text(1, approval_id);
        if (!mode.row() || mode.number(0) != 1 || !mode.text_value(1, 64).empty())
            throw Error(Code::unauthorized_approver);
        mode.done();
    }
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
    const auto hash = digest(action, snapshot);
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
ReviewBinding Service::review_bound(std::string_view id, const Action& action,
    const policy::PolicySnapshot& snapshot, const policy::Principal& reviewer, std::optional<bool> decision,
    std::int64_t deadline_ms, const std::function<bool()>& session_valid, const ReviewBinding* expected,
    const std::function<void()>& authorized) {
    if (snapshot.managed_digest().size() != 64 || !principal_part(reviewer.issuer) ||
        !principal_part(reviewer.subject)) throw Error(Code::binding_mismatch);
    const auto hash = digest(action, snapshot);
    require_policy(action, snapshot);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    const auto record = read_record(db, id);
    validate_binding(db, record);
    if (record.principal == reviewer) throw Error(Code::self_approval);
    if (record.principal != action.principal || record.hash != hash) throw Error(Code::binding_mismatch);
    constexpr char hex[] = "0123456789abcdef";
    std::string hash_hex;
    for (unsigned char b : hash) { hash_hex += hex[b >> 4]; hash_hex += hex[b & 15]; }
    if (expected && (expected->principal != record.principal || expected->request_id != record.request_id ||
                     expected->action_digest != hash_hex || expected->expires_ms != record.expires))
        throw Error(Code::binding_mismatch);
    {
        auto mode = db.statement("SELECT mode,policy_digest FROM approval_authority_modes WHERE approval_id=?1");
        mode.text(1, id);
        if (!mode.row() || mode.number(0) != 2 || mode.text_value(1, 64) != snapshot.managed_digest())
            throw Error(Code::binding_mismatch);
        mode.done();
    }
    {
        auto head = db.statement("SELECT v.version,lower(hex(v.digest)) FROM policy_head h "
                                 "JOIN policy_versions v ON v.version=h.version WHERE h.singleton=1");
        if (!head.row() || head.text_value(0, 128) != snapshot.version() ||
            head.text_value(1, 64) != snapshot.managed_digest()) throw Error(Code::binding_mismatch);
        head.done();
    }
    if (record.state == State::expired) throw Error(Code::expired);
    if (record.state != State::pending) throw Error(Code::invalid_transition);
    std::int64_t now = 0;
    if (expire_if_due(db, id, record, clock_, now)) {
        tx.commit();
        throw Error(Code::expired);
    }
    if (now >= deadline_ms) throw Error(Code::expired);
    if (!session_valid()) throw Error(Code::unauthorized_approver);
    if (decision) {
        if (authorized) authorized();
        set_state(db, id, *decision ? State::approved : State::rejected, reviewer);
        tx.append_audit({std::string(id), storage::AuditKind::approval_decision,
                         *decision ? storage::AuditOutcome::approved : storage::AuditOutcome::rejected, now});
    }
    tx.commit();
    return {record.principal, record.request_id, std::move(hash_hex), record.expires};
}
} // namespace agentguard::approval

namespace agentguard::budget {
namespace {
using Code = ErrorCode;
[[noreturn]] void reject(Code code) { throw Error(code); }
[[noreturn]] void corrupt() { throw storage::Error(storage::ErrorCode::storage_failure); }
void normalize(Configuration& c) {
    if (c.principals.empty() || c.documents.empty() || c.permitted_documents.empty() ||
        c.principals.size() > max_accounts || c.documents.size() > max_accounts - c.principals.size() ||
        c.permitted_documents.size() > max_accounts) reject(Code::invalid_configuration);
    auto principal_less = [](const PrincipalLimit& a, const PrincipalLimit& b) {
        return std::tie(a.principal.issuer, a.principal.subject) < std::tie(b.principal.issuer, b.principal.subject);
    };
    std::sort(c.principals.begin(), c.principals.end(), principal_less);
    std::sort(c.documents.begin(), c.documents.end(), [](const auto& a, const auto& b) { return a.document < b.document; });
    std::sort(c.permitted_documents.begin(), c.permitted_documents.end());
    for (std::size_t i = 0; i < c.principals.size(); ++i) {
        const auto& p = c.principals[i];
        if (!approval::principal_part(p.principal.issuer) || !approval::principal_part(p.principal.subject) ||
            p.limit < 1 || p.limit > max_limit || (i && p.principal == c.principals[i-1].principal))
            reject(Code::invalid_configuration);
    }
    for (std::size_t i = 0; i < c.documents.size(); ++i) {
        const auto& d = c.documents[i];
        if (!approval::document_id(d.document) || d.limit < 1 || d.limit > max_limit ||
            (i && d.document == c.documents[i-1].document)) reject(Code::invalid_configuration);
    }
    for (std::size_t i = 0; i < c.permitted_documents.size(); ++i)
        if (!approval::document_id(c.permitted_documents[i]) ||
            (i && c.permitted_documents[i] == c.permitted_documents[i-1])) reject(Code::invalid_configuration);
}
std::string hash_bytes(std::string_view data) {
    std::array<unsigned char, 32> hash{};
    unsigned int size = 0;
    if (EVP_Digest(data.data(), data.size(), hash.data(), &size, EVP_sha256(), nullptr) != 1 || size != hash.size())
        throw approval::Error(approval::ErrorCode::crypto_failure);
    return {reinterpret_cast<const char*>(hash.data()), hash.size()};
}
std::string config_hash(const Configuration& c) {
    std::string data;
    approval::field(data, "agentguard-budget-v1");
    for (const auto& p : c.principals) {
        approval::field(data, "principal"); approval::field(data, p.principal.issuer);
        approval::field(data, p.principal.subject); approval::field(data, std::to_string(p.limit));
    }
    for (const auto& d : c.documents) {
        approval::field(data, "document"); approval::field(data, d.document);
        approval::field(data, std::to_string(d.limit));
    }
    for (const auto& d : c.permitted_documents) { approval::field(data, "permit"); approval::field(data, d); }
    return hash_bytes(data);
}
std::string reservation_hash(std::string_view id, const policy::Principal& p, std::string_view request,
                             std::string_view hash, std::string_view doc, std::int64_t created) {
    std::string data;
    for (auto field : {std::string_view("agentguard-reservation-v1"), id, std::string_view(p.issuer),
                       std::string_view(p.subject), request, hash, doc}) approval::field(data, field);
    approval::field(data, std::to_string(created));
    return hash_bytes(data);
}
std::int64_t principal_limit(const Configuration& c, const policy::Principal& p) {
    for (const auto& entry : c.principals) if (entry.principal == p) return entry.limit;
    reject(Code::missing_budget);
}
std::int64_t document_limit(const Configuration& c, std::string_view d) {
    for (const auto& entry : c.documents) if (entry.document == d) return entry.limit;
    reject(Code::missing_budget);
}
template<class Db> Balance account(Db& db, int scope, std::string_view issuer, std::string_view subject,
                                    std::string_view document, std::int64_t limit) {
    auto s = db.statement("SELECT limit_units,spent,reserved FROM budget_accounts WHERE scope=?1 AND issuer=?2 AND subject=?3 AND document=?4");
    s.integer(1, scope); s.text(2, issuer); s.text(3, subject); s.text(4, document);
    if (!s.row()) corrupt();
    Balance b{s.number(0), s.number(1), s.number(2)};
    s.done();
    if (b.limit != limit || b.spent < 0 || b.spent > b.limit || b.reserved < 0 || b.reserved > b.limit - b.spent)
        corrupt();
    return b;
}
// Verify the two affected accounts against their indexed ledger ranges.
// Batches bound each statement; the permanent binding cap bounds total work.
template<class Db> Balance checked_account(Db& db, const Configuration& config, int scope,
    std::string_view issuer, std::string_view subject, std::string_view document, std::int64_t limit) {
    const auto balance = account(db, scope, issuer, subject, document, limit);
    std::int64_t spent = 0, reserved = 0;
    std::size_t seen = 0;
    std::string cursor;
    bool first = true;
    for (;;) {
        std::string sql =
            "SELECT r.id,r.issuer,r.subject,r.request_id,r.digest,r.document,r.state,r.created_ms,"
            "r.binding_hash,q.digest,q.claimed FROM reservations r ";
        sql += scope == 1 ? "INDEXED BY reservation_principal " : "INDEXED BY reservation_document ";
        sql += "LEFT JOIN approval_requests q ON q.issuer=r.issuer AND q.subject=r.subject AND q.request_id=r.request_id WHERE ";
        sql += scope == 1 ? "r.issuer=?1 AND r.subject=?2 " : "r.document=?1 ";
        sql += first ? "AND r.id>=?3 " : "AND r.id>?3 ";
        sql += "ORDER BY r.id LIMIT 256";
        auto s = db.statement(sql.c_str());
        s.text(1, scope == 1 ? issuer : document);
        if (scope == 1) s.text(2, subject);
        s.text(3, cursor);
        std::size_t batch = 0;
        while (s.row()) {
            const auto id = s.text_value(0, 32);
            const policy::Principal p{s.text_value(1, 128), s.text_value(2, 128)};
            const auto request = s.text_value(3, approval::max_request_id);
            const auto hash = s.blob_value(4, 32), doc = s.text_value(5, 128);
            const auto state = s.number(6), created = s.number(7);
            const auto seal = s.blob_value(8, 32), linked_hash = s.blob_value(9, 32);
            const auto claimed = s.number(10);
            const auto pi = std::lower_bound(config.principals.begin(), config.principals.end(), p,
                [](const auto& entry, const auto& key) {
                    return std::tie(entry.principal.issuer, entry.principal.subject) < std::tie(key.issuer, key.subject);
                });
            const auto di = std::lower_bound(config.documents.begin(), config.documents.end(), doc,
                [](const auto& entry, const auto& key) { return entry.document < key; });
            const bool known_principal = pi != config.principals.end() && pi->principal == p;
            const bool known_document = di != config.documents.end() && di->document == doc;
            if (!storage::valid_correlation(id) || (!first && id <= cursor) ||
                !approval::principal_part(p.issuer) || !approval::principal_part(p.subject) ||
                !approval::identifier(request, approval::max_request_id) || hash.size() != 32 ||
                !known_principal || !known_document ||
                !std::binary_search(config.permitted_documents.begin(), config.permitted_documents.end(), doc) ||
                state < 1 || state > 4 || created <= 0 || claimed != 1 || linked_hash != hash ||
                seal != reservation_hash(id, p, request, hash, doc, created) ||
                ++seen > approval::max_bindings) corrupt();
            if (state == 2) ++spent;
            if (state == 1 || state == 4) ++reserved;
            cursor = id;
            first = false;
            ++batch;
        }
        if (batch < 256) break;
    }
    if (spent != balance.spent || reserved != balance.reserved) corrupt();
    return balance;
}
template<class Db> void update_account(Db& db, int scope, std::string_view issuer, std::string_view subject,
                                       std::string_view document, const Balance& b) {
    auto s = db.statement("UPDATE budget_accounts SET spent=?1,reserved=?2 WHERE scope=?3 AND issuer=?4 AND subject=?5 AND document=?6");
    s.integer(1, b.spent); s.integer(2, b.reserved); s.integer(3, scope);
    s.text(4, issuer); s.text(5, subject); s.text(6, document); s.done();
    if (sqlite3_changes(db.db) != 1) corrupt();
}
template<class Db> void insert_account(Db& db, int scope, std::string_view issuer, std::string_view subject,
                                       std::string_view document, std::int64_t limit) {
    auto s = db.statement("INSERT INTO budget_accounts VALUES(?1,?2,?3,?4,?5,0,0)");
    s.integer(1, scope); s.text(2, issuer); s.text(3, subject); s.text(4, document); s.integer(5, limit); s.done();
}
template<class Db> std::optional<std::pair<std::string, bool>> binding(Db& db, const policy::Principal& p,
                                                                      std::string_view id) {
    try { return approval::read_binding(db, p, id); }
    catch (const approval::Error& e) {
        if (e.code() == approval::ErrorCode::not_found) return {};
        throw;
    }
}
storage::AuditOutcome audit_outcome(Outcome outcome) {
    switch (outcome) {
    case Outcome::success: return storage::AuditOutcome::confirmed_success;
    case Outcome::no_effect: return storage::AuditOutcome::confirmed_no_effect;
    case Outcome::uncertain: return storage::AuditOutcome::retained_uncertain;
    }
    reject(Code::invalid_transition);
}
template<class Db> void validate_reservation_audit(Db& db, std::string_view id, std::int64_t state) {
    auto s = db.statement("SELECT kind,outcome FROM audit_events WHERE correlation=?1 ORDER BY sequence LIMIT 4");
    s.text(1, id);
    std::vector<std::pair<std::int64_t, std::int64_t>> events;
    while (s.row()) events.emplace_back(s.number(0), s.number(1));
    if (events.empty() || events[0] != std::pair<std::int64_t, std::int64_t>{5, 9}) corrupt();
    if (state == 1 && events.size() == 1) return;
    if (state == 4 && events.size() == 2 && events[1] == std::pair<std::int64_t, std::int64_t>{6, 12}) return;
    if (state == 2 || state == 3) {
        const auto expected = std::pair<std::int64_t, std::int64_t>{6, state == 2 ? 10 : 11};
        if (events.size() == 2 && events[1] == expected) return;
        if (events.size() == 3 && events[1] == std::pair<std::int64_t, std::int64_t>{6, 12} && events[2] == expected) return;
    }
    corrupt();
}
std::string intent_seal(std::string_view id, std::string_view reservation, const policy::Principal& p,
                        std::string_view request, std::string_view hash, std::int64_t created) {
    std::string data;
    for (auto field : {std::string_view("agentguard-intent-v1"), id, reservation,
                       std::string_view(p.issuer), std::string_view(p.subject), request, hash})
        approval::field(data, field);
    approval::field(data, std::to_string(created));
    return hash_bytes(data);
}
struct Intent {
    durable::Status status;
    std::string hash;
    std::int64_t created;
};
template<class Db> Intent read_intent(Db& db, std::string_view id) {
    if (!storage::valid_correlation(id)) reject(Code::binding_mismatch);
    auto s = db.statement("SELECT reservation,issuer,subject,request_id,digest,state,created_ms,seal FROM dispatch_intents WHERE id=?1");
    s.text(1, id);
    if (!s.row()) reject(Code::binding_mismatch);
    auto reservation = s.text_value(0, 32);
    policy::Principal p{s.text_value(1, 128), s.text_value(2, 128)};
    auto request = s.text_value(3, approval::max_request_id), hash = s.blob_value(4, 32);
    const auto state = s.number(5), created = s.number(6);
    auto seal = s.blob_value(7, 32); s.done();
    if (!storage::valid_correlation(reservation) || !approval::principal_part(p.issuer) ||
        !approval::principal_part(p.subject) || !approval::identifier(request, approval::max_request_id) ||
        hash.size() != 32 || state < 1 || state > 4 || created <= 0 ||
        seal != intent_seal(id, reservation, p, request, hash, created)) corrupt();
    {
        auto r = db.statement("SELECT issuer,subject,request_id,digest,state,created_ms,document,binding_hash FROM reservations WHERE id=?1");
        r.text(1, reservation);
        if (!r.row() || r.text_value(0, 128) != p.issuer || r.text_value(1, 128) != p.subject ||
            r.text_value(2, approval::max_request_id) != request || r.blob_value(3, 32) != hash ||
            r.number(4) != state || r.number(5) != created) corrupt();
        const auto doc = r.text_value(6, 128), reservation_seal = r.blob_value(7, 32);
        if (!approval::document_id(doc) || reservation_seal != reservation_hash(reservation, p, request, hash, doc, created)) corrupt();
        r.done();
    }
    const auto link = binding(db, p, request);
    if (!link || !link->second || link->first != hash) corrupt();
    validate_reservation_audit(db, reservation, state);
    {
        auto a = db.statement("SELECT kind,outcome,timestamp_ms FROM audit_events WHERE correlation=?1 ORDER BY sequence LIMIT 5");
        a.text(1, id);
        std::vector<std::pair<std::int64_t, std::int64_t>> events;
        while (a.row()) {
            if (a.number(2) <= 0) corrupt();
            events.emplace_back(a.number(0), a.number(1));
        }
        if (events.size() < 2 || events[0].first != 1 || (events[0].second != 1 && events[0].second != 3) ||
            events[1] != std::pair<std::int64_t, std::int64_t>{2, 4}) corrupt();
        const auto result = std::pair<std::int64_t, std::int64_t>{3, state == 2 ? 5 : state == 3 ? 6 : 7};
        const bool valid = state == 1 ? events.size() == 2 :
            state == 4 ? events.size() == 3 && events[2] == result :
            (events.size() == 3 && events[2] == result) ||
            (events.size() == 4 && events[2] == std::pair<std::int64_t, std::int64_t>{3, 7} && events[3] == result);
        if (!valid) corrupt();
    }
    return {{std::string(id), std::move(reservation), std::move(request), std::move(p),
             static_cast<durable::State>(state)}, std::move(hash), created};
}
} // namespace

void validate_configuration(Configuration config) { normalize(config); }

namespace {
std::string document_action_hash(const approval::Action& action, const policy::PolicySnapshot& snapshot) {
    if (action.tool_id != "document.read" && action.tool_id != "document.write") reject(Code::data_rejected);
    try { return approval::digest(action, snapshot); }
    catch (const approval::Error& e) {
        if (e.code() == approval::ErrorCode::invalid_input) reject(Code::data_rejected);
        throw;
    }
}
void validate_boundary(const Configuration& config, const approval::Action& action,
                       const policy::PolicySnapshot& snapshot) {
    if (action.policy_version != snapshot.version()) reject(Code::binding_mismatch);
    if (!std::binary_search(config.permitted_documents.begin(), config.permitted_documents.end(),
                            action.resources.front().id)) reject(Code::data_rejected);
    (void)principal_limit(config, action.principal);
    (void)document_limit(config, action.resources.front().id);
}
}

std::string_view to_string(Code c) noexcept {
    switch (c) {
    case Code::invalid_configuration: return "INVALID_BUDGET_CONFIGURATION";
    case Code::configuration_mismatch: return "BUDGET_CONFIGURATION_MISMATCH";
    case Code::missing_budget: return "MISSING_BUDGET";
    case Code::exhausted: return "BUDGET_EXHAUSTED";
    case Code::data_rejected: return "DATA_CONTROL_REJECTED";
    case Code::policy_denied: return "POLICY_DENIED";
    case Code::binding_mismatch: return "ACTION_BINDING_MISMATCH";
    case Code::replay: return "REQUEST_REPLAY";
    case Code::request_conflict: return "REQUEST_ID_CONFLICT";
    case Code::invalid_transition: return "INVALID_RESERVATION_TRANSITION";
    case Code::unauthorized_settlement: return "UNAUTHORIZED_SETTLEMENT";
    }
    return "UNKNOWN";
}
Error::Error(Code c) : std::runtime_error(std::string(to_string(c))), code_(c) {}

Service::Service(storage::Store& store, const approval::Clock& clock, const SettlementAuthority& authority,
                 Configuration config)
    : store_(store), clock_(clock), authority_(authority), config_(std::move(config)) {
    normalize(config_);
    const auto hash = config_hash(config_);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    bool installed = false;
    {
        auto s = db.statement("SELECT digest FROM budget_config WHERE singleton=1");
        if (s.row()) {
            if (s.blob_value(0, 32) != hash) reject(Code::configuration_mismatch);
            s.done(); installed = true;
        }
    }
    if (!installed) {
        if (db.scalar("SELECT count(*) FROM budget_accounts") || db.scalar("SELECT count(*) FROM reservations")) corrupt();
        for (const auto& p : config_.principals) insert_account(db, 1, p.principal.issuer, p.principal.subject, "", p.limit);
        for (const auto& d : config_.documents) insert_account(db, 2, "", "", d.document, d.limit);
        auto s = db.statement("INSERT INTO budget_config VALUES(1,?1)");
        s.blob(1, hash); s.done();
    }
    if (db.scalar("SELECT count(*) FROM budget_accounts") !=
        static_cast<std::int64_t>(config_.principals.size() + config_.documents.size())) corrupt();
    for (const auto& p : config_.principals) (void)account(db, 1, p.principal.issuer, p.principal.subject, "", p.limit);
    for (const auto& d : config_.documents) (void)account(db, 2, "", "", d.document, d.limit);
    tx.commit();
}
void Service::validate_admission(const approval::Action& action, const policy::PolicySnapshot& snapshot) {
    (void)document_action_hash(action, snapshot);
    validate_boundary(config_, action, snapshot);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    const auto& doc = action.resources.front().id;
    (void)checked_account(db, config_, 1, action.principal.issuer, action.principal.subject, "",
                          principal_limit(config_, action.principal));
    (void)checked_account(db, config_, 2, "", "", doc, document_limit(config_, doc));
}
Reservation Service::reserve(const approval::Action& action, std::string_view request_id,
                             const policy::PolicySnapshot& snapshot, std::string_view approval_id) {
    return reserve_impl(action, request_id, snapshot, approval_id, false, {});
}
Reservation Service::reserve_impl(const approval::Action& action, std::string_view request_id,
    const policy::PolicySnapshot& snapshot, std::string_view approval_id, bool dispatch,
    const std::function<void()>& before_commit) {
    if (!approval::identifier(request_id, approval::max_request_id)) reject(Code::data_rejected);
    const auto hash = document_action_hash(action, snapshot);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    if (action.policy_version != snapshot.version()) reject(Code::binding_mismatch);
    const auto decision = policy::evaluate(snapshot, {action.principal, action.tool_id, action.resources}).decision;
    const bool denied = decision == policy::Decision::deny;
    if (denied && approval_id.empty()) reject(Code::policy_denied);
    const auto& doc = action.resources.front().id;
    validate_boundary(config_, action, snapshot);
    const bool needs_approval = decision == policy::Decision::require_approval || denied;
    if (needs_approval != !approval_id.empty()) reject(Code::binding_mismatch);
    const auto existing = binding(db, action.principal, request_id);
    std::optional<approval::Record> record;
    std::int64_t now = 0;
    if (needs_approval) {
        record = approval::read_record(db, approval_id);
        if (record->principal != action.principal || record->request_id != request_id || record->hash != hash)
            reject(Code::binding_mismatch);
        approval::validate_binding(db, *record);
        if (record->state == approval::State::consumed) reject(Code::replay);
        if (record->state == approval::State::expired) throw approval::Error(approval::ErrorCode::expired);
        if (record->state != approval::State::approved && record->state != approval::State::pending)
            reject(Code::invalid_transition);
        if (approval::expire_if_due(db, approval_id, *record, clock_, now)) {
            tx.commit();
            if (denied) reject(Code::policy_denied);
            throw approval::Error(approval::ErrorCode::expired);
        }
        if (denied) reject(Code::policy_denied);
        if (record->state != approval::State::approved) reject(Code::invalid_transition);
    } else {
        if (existing) reject(existing->first == hash ? Code::replay : Code::request_conflict);
        now = approval::advance_clock(db, clock_);
    }
    if (!existing && db.scalar("SELECT count(*) FROM approval_requests") >=
        static_cast<std::int64_t>(approval::max_bindings)) reject(Code::exhausted);
    const auto pl = principal_limit(config_, action.principal);
    const auto dl = document_limit(config_, doc);
    auto p = checked_account(db, config_, 1, action.principal.issuer, action.principal.subject, "", pl);
    auto d = checked_account(db, config_, 2, "", "", doc, dl);
    if (p.reserved == p.limit - p.spent || d.reserved == d.limit - d.spent) reject(Code::exhausted);
    // All checks precede any replay, approval or accounting changes.
    if (needs_approval) {
        auto s = db.statement("UPDATE approval_requests SET claimed=1 WHERE issuer=?1 AND subject=?2 AND request_id=?3 AND claimed=0");
        s.text(1, action.principal.issuer); s.text(2, action.principal.subject); s.text(3, request_id); s.done();
        if (sqlite3_changes(db.db) != 1) reject(Code::replay);
        approval::set_state(db, approval_id, approval::State::consumed);
        tx.append_audit({std::string(approval_id), storage::AuditKind::approval_claim, storage::AuditOutcome::claimed, now});
    } else {
        auto s = db.statement("INSERT INTO approval_requests VALUES(?1,?2,?3,?4,1)");
        s.text(1, action.principal.issuer); s.text(2, action.principal.subject);
        s.text(3, request_id); s.blob(4, hash); s.done();
    }
    ++p.reserved; ++d.reserved;
    update_account(db, 1, action.principal.issuer, action.principal.subject, "", p);
    update_account(db, 2, "", "", doc, d);
    const auto id = approval::new_id();
    {
        auto s = db.statement("INSERT INTO reservations VALUES(?1,?2,?3,?4,?5,?6,1,?7,?8)");
        s.text(1, id); s.text(2, action.principal.issuer); s.text(3, action.principal.subject);
        s.text(4, request_id); s.blob(5, hash); s.text(6, doc); s.integer(7, now);
        s.blob(8, reservation_hash(id, action.principal, request_id, hash, doc, now)); s.done();
    }
    tx.append_audit({id, storage::AuditKind::budget_reservation, storage::AuditOutcome::reserved, now});
    std::string intent;
    if (dispatch) {
        intent = approval::new_id();
        auto s = db.statement("INSERT INTO dispatch_intents VALUES(?1,?2,?3,?4,?5,?6,1,?7,?8)");
        s.text(1, intent); s.text(2, id); s.text(3, action.principal.issuer); s.text(4, action.principal.subject);
        s.text(5, request_id); s.blob(6, hash); s.integer(7, now);
        s.blob(8, intent_seal(intent, id, action.principal, request_id, hash, now)); s.done();
        tx.append_audit({intent, storage::AuditKind::decision,
                         needs_approval ? storage::AuditOutcome::approval_required : storage::AuditOutcome::allowed, now});
        tx.append_audit({intent, storage::AuditKind::dispatch_intent, storage::AuditOutcome::pending, now});
    }
    if (before_commit) before_commit();
    tx.commit();
    return {id, intent};
}
void Service::settle(std::string_view id, Outcome outcome, std::string_view proof) {
    finish(id, outcome, proof, false);
}
void Service::reconcile(std::string_view id, Outcome outcome, std::string_view proof) {
    finish(id, outcome, proof, true);
}
void Service::finish(std::string_view id, Outcome outcome, std::string_view proof, bool reconciliation,
                     std::string_view intent, bool execution) {
    const auto event = audit_outcome(outcome);
    if (!storage::valid_correlation(id) || (!execution && (proof.empty() || proof.size() > 4096 ||
        !authority_.authorize(proof, id, outcome, reconciliation)))) reject(Code::unauthorized_settlement);
    if (reconciliation && outcome == Outcome::uncertain) reject(Code::invalid_transition);
    auto tx = store_.begin();
    auto& db = *tx.scope_->impl;
    policy::Principal principal;
    std::string request, hash, doc, seal;
    std::int64_t state = 0, created = 0;
    {
        auto s = db.statement("SELECT issuer,subject,request_id,digest,document,state,created_ms,binding_hash FROM reservations WHERE id=?1");
        s.text(1, id);
        if (!s.row()) reject(Code::invalid_transition);
        principal = {s.text_value(0, 128), s.text_value(1, 128)};
        request = s.text_value(2, approval::max_request_id); hash = s.blob_value(3, 32);
        doc = s.text_value(4, 128); state = s.number(5); created = s.number(6);
        seal = s.blob_value(7, 32); s.done();
    }
    if (!approval::principal_part(principal.issuer) || !approval::principal_part(principal.subject) ||
        !approval::identifier(request, approval::max_request_id) || hash.size() != 32 ||
        !approval::document_id(doc) || state < 1 || state > 4 || created <= 0 ||
        seal != reservation_hash(id, principal, request, hash, doc, created)) corrupt();
    const auto link = binding(db, principal, request);
    if (!link || link->first != hash || !link->second) corrupt();
    validate_reservation_audit(db, id, state);
    {
        auto s = db.statement("SELECT id FROM dispatch_intents WHERE reservation=?1");
        s.text(1, id);
        if (s.row()) {
            const auto linked = s.text_value(0, 32); s.done();
            if (intent != linked) reject(Code::invalid_transition);
            const auto row = read_intent(db, linked);
            if (row.status.reservation != id || static_cast<int>(row.status.state) != state) corrupt();
        } else if (!intent.empty()) corrupt();
    }
    const auto pl = principal_limit(config_, principal);
    const auto dl = document_limit(config_, doc);
    auto p = checked_account(db, config_, 1, principal.issuer, principal.subject, "", pl);
    auto d = checked_account(db, config_, 2, "", "", doc, dl);
    if (state == static_cast<int>(outcome)) return;
    if ((!reconciliation && state != 1) || (reconciliation && state != 4 && !(state == 1 && !intent.empty())))
        reject(Code::invalid_transition);
    if (p.reserved < 1 || d.reserved < 1) corrupt();
    const auto now = approval::advance_clock(db, clock_);
    if (now < created) corrupt();
    if (outcome != Outcome::uncertain) {
        --p.reserved; --d.reserved;
        if (outcome == Outcome::success) { ++p.spent; ++d.spent; }
        update_account(db, 1, principal.issuer, principal.subject, "", p);
        update_account(db, 2, "", "", doc, d);
    }
    {
        auto s = db.statement("UPDATE reservations SET state=?1 WHERE id=?2");
        s.integer(1, static_cast<int>(outcome)); s.text(2, id); s.done();
    }
    tx.append_audit({std::string(id), storage::AuditKind::budget_settlement, event, now});
    if (!intent.empty()) {
        auto s = db.statement("UPDATE dispatch_intents SET state=?1 WHERE id=?2");
        s.integer(1, static_cast<int>(outcome)); s.text(2, intent); s.done();
        const auto result = outcome == Outcome::success ? storage::AuditOutcome::succeeded :
                            outcome == Outcome::no_effect ? storage::AuditOutcome::failed_no_effect : storage::AuditOutcome::uncertain;
        tx.append_audit({std::string(intent), storage::AuditKind::execution_result, result, now});
    }
    tx.commit();
}
Balance Service::principal_balance(const policy::Principal& principal) {
    const auto limit = principal_limit(config_, principal);
    auto tx = store_.begin();
    return checked_account(*tx.scope_->impl, config_, 1, principal.issuer, principal.subject, "", limit);
}
Balance Service::document_balance(std::string_view doc) {
    const auto limit = document_limit(config_, doc);
    auto tx = store_.begin();
    return checked_account(*tx.scope_->impl, config_, 2, "", "", doc, limit);
}
} // namespace agentguard::budget

namespace agentguard::durable {
void Journal::validate(const approval::Action& action, const policy::PolicySnapshot& snapshot) {
    budget_.validate_admission(action, snapshot);
}
std::string Journal::request_approval(approval::Service& service, const approval::Action& action,
    std::string_view request, const policy::PolicySnapshot& snapshot) {
    if (!service.uses(budget_.store_)) throw std::invalid_argument("approval store mismatch");
    return service.request_or_get_impl(action, request, snapshot, 300000, true);
}
void Journal::denied(const approval::Action& action, std::string_view request,
                     const policy::PolicySnapshot& snapshot) {
    (void)budget::document_action_hash(action, snapshot);
    if (action.policy_version != snapshot.version() || !approval::identifier(request, approval::max_request_id) ||
        policy::evaluate(snapshot, {action.principal, action.tool_id, action.resources}).decision != policy::Decision::deny)
        throw std::invalid_argument("invalid denial");
    std::string data;
    approval::field(data, "agentguard-denial-v1");
    approval::field(data, approval::digest(action, snapshot));
    approval::field(data, request);
    const auto hash = budget::hash_bytes(data);
    constexpr char hex[] = "0123456789abcdef";
    std::string correlation;
    for (std::size_t i = 0; i < 16; ++i) {
        const auto byte = static_cast<unsigned char>(hash[i]);
        correlation += hex[byte >> 4]; correlation += hex[byte & 15];
    }
    auto tx = budget_.store_.begin();
    auto& db = *tx.scope_->impl;
    const auto now = approval::advance_clock(db, budget_.clock_);
    approval::admission_audit(tx, db, correlation, storage::AuditOutcome::denied, now);
    tx.commit();
}
budget::Reservation Journal::prepare(const approval::Action& action, std::string_view request,
    const policy::PolicySnapshot& snapshot, std::string_view approval, const std::function<void()>& checkpoint) {
    return budget_.reserve_impl(action, request, snapshot, approval, true, checkpoint);
}
void Journal::complete(const budget::Reservation& ticket, budget::Outcome outcome) {
    budget_.finish(ticket.id, outcome, {}, false, ticket.intent, true);
}
void Journal::reconcile(std::string_view intent, budget::Outcome outcome, std::string_view proof) {
    std::string reservation;
    {
        auto tx = budget_.store_.begin();
        reservation = budget::read_intent(*tx.scope_->impl, intent).status.reservation;
    }
    budget_.finish(reservation, outcome, proof, true, intent);
}
std::optional<Status> Journal::status(const policy::Principal& principal, std::string_view request) {
    if (!approval::principal_part(principal.issuer) || !approval::principal_part(principal.subject) ||
        !approval::identifier(request, approval::max_request_id)) return {};
    auto tx = budget_.store_.begin();
    auto& db = *tx.scope_->impl;
    auto s = db.statement("SELECT id FROM dispatch_intents WHERE issuer=?1 AND subject=?2 AND request_id=?3");
    s.text(1, principal.issuer); s.text(2, principal.subject); s.text(3, request);
    if (!s.row()) return {};
    const auto id = s.text_value(0, 32); s.done();
    return budget::read_intent(db, id).status;
}
std::vector<Status> Journal::unresolved(std::string_view after, std::size_t limit) {
    if ((!after.empty() && !storage::valid_correlation(after)) || limit == 0 || limit > 128)
        throw storage::Error(storage::ErrorCode::invalid_input);
    auto tx = budget_.store_.begin();
    auto& db = *tx.scope_->impl;
    std::vector<std::string> ids;
    for (int state : {1, 4}) {
        auto s = db.statement("SELECT id FROM dispatch_intents INDEXED BY unresolved_intents WHERE state=?1 AND id>?2 ORDER BY id LIMIT ?3");
        s.integer(1, state); s.text(2, after); s.integer(3, static_cast<std::int64_t>(limit));
        while (s.row()) ids.push_back(s.text_value(0, 32));
    }
    std::sort(ids.begin(), ids.end());
    if (ids.size() > limit) ids.resize(limit);
    std::vector<Status> result;
    for (const auto& id : ids) result.push_back(budget::read_intent(db, id).status);
    return result;
}
} // namespace agentguard::durable

// Shares the private transaction adapter without exposing arbitrary SQL.
#include "publication.inc"
