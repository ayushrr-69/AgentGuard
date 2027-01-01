#include "agentguard/management_read.hpp"
#include "agentguard/approval.hpp"
#include "../storage/schema.hpp"
#include "../storage/validation.hpp"

#include <sqlite3.h>
#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstring>
#include <memory>
#include <string_view>
#include <utility>

namespace agentguard::management {
namespace {
using A = Availability;
struct Failure { A code; };
[[noreturn]] void fail(A code = A::unavailable) { throw Failure{code}; }
std::int64_t now() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
namespace validation = storage::validation;
void valid(bool condition) { if (!condition) fail(A::incompatible_schema); }
struct Database {
    sqlite3* db = nullptr;
    int steps = 0;
    int step_limit = 1000;
    static int progress(void* p) {
        auto& db = *static_cast<Database*>(p);
        return ++db.steps > db.step_limit;
    }
    explicit Database(const std::string& path) {
        if (path.empty() || path.front() != '/' || path.find('\0') != path.npos) fail();
        if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX |
                            SQLITE_OPEN_NOFOLLOW, nullptr) != SQLITE_OK) {
            if (db) sqlite3_close(db);
            db = nullptr;
            fail();
        }
        sqlite3_busy_timeout(db, 50);
        if (sqlite3_db_config(db, SQLITE_DBCONFIG_DEFENSIVE, 1, nullptr) != SQLITE_OK ||
            sqlite3_db_config(db, SQLITE_DBCONFIG_TRUSTED_SCHEMA, 0, nullptr) != SQLITE_OK) {
            sqlite3_close(db); db = nullptr; fail();
        }
        sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 8192);
        sqlite3_limit(db, SQLITE_LIMIT_SQL_LENGTH, 8192);
        sqlite3_limit(db, SQLITE_LIMIT_ATTACHED, 0);
        // Match the durable store's rollback-journal contract.
        sqlite3_stmt* mode = nullptr;
        const bool supported = sqlite3_prepare_v2(db, "PRAGMA journal_mode", -1, &mode, nullptr) == SQLITE_OK
            && sqlite3_step(mode) == SQLITE_ROW && sqlite3_column_type(mode, 0) == SQLITE_TEXT
            && sqlite3_column_text(mode, 0) != nullptr
            && std::strcmp(reinterpret_cast<const char*>(sqlite3_column_text(mode, 0)), "delete") == 0;
        sqlite3_finalize(mode);
        if (!supported) { sqlite3_close(db); db = nullptr; fail(A::incompatible_schema); }
        sqlite3_progress_handler(db, 100, progress, this);
        if (sqlite3_exec(db, "BEGIN", nullptr, nullptr, nullptr) != SQLITE_OK) {
            sqlite3_close(db); db = nullptr; fail();
        }
    }
    ~Database() {
        if (db) {
            sqlite3_progress_handler(db, 0, nullptr, nullptr);
            sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr);
            sqlite3_close(db);
        }
    }
    Database(const Database&) = delete;
};
struct Statement {
    sqlite3_stmt* s = nullptr;
    Statement(Database& db, const char* sql) {
        if (sqlite3_prepare_v2(db.db, sql, -1, &s, nullptr) != SQLITE_OK) fail();
        if (!sqlite3_stmt_readonly(s)) { sqlite3_finalize(s); s = nullptr; fail(); }
    }
    ~Statement() { sqlite3_finalize(s); }
    Statement(const Statement&) = delete;
    void number(int i, std::int64_t n) {
        if (sqlite3_bind_int64(s, i, n) != SQLITE_OK) fail();
    }
    void text(int i, const char* value) {
        if (sqlite3_bind_text(s, i, value, -1, SQLITE_STATIC) != SQLITE_OK) fail();
    }
    bool row() {
        const int rc = sqlite3_step(s);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        fail();
    }
    std::int64_t integer(int i) {
        valid(sqlite3_column_type(s, i) == SQLITE_INTEGER);
        return sqlite3_column_int64(s, i);
    }
    std::string string(int i, std::size_t max = 128) {
        valid(sqlite3_column_type(s, i) == SQLITE_TEXT);
        const auto* p = sqlite3_column_text(s, i);
        if (!p) fail();
        const int n = sqlite3_column_bytes(s, i);
        valid(n >= 0 && static_cast<std::size_t>(n) <= max);
        return {reinterpret_cast<const char*>(p), static_cast<std::size_t>(n)};
    }
};
std::int64_t scalar(Database& db, const char* sql) {
    Statement s(db, sql);
    if (!s.row()) fail(A::incompatible_schema);
    auto value = s.integer(0);
    valid(!s.row());
    return value;
}
using Column = std::pair<const char*, const char*>;
void table(Database& db, const char* name, std::initializer_list<Column> columns) {
    Statement strict(db, "SELECT strict FROM pragma_table_list WHERE schema='main' AND name=?1 AND type='table'");
    strict.text(1, name);
    valid(strict.row() && strict.integer(0) == 1 && !strict.row());
    Statement s(db, "SELECT name,type,hidden FROM pragma_table_xinfo(?1) ORDER BY cid");
    s.text(1, name);
    for (const auto& [column, type] : columns) {
        valid(s.row() && s.string(0) == column && s.string(1) == type && s.integer(2) == 0);
    }
    valid(!s.row());
}
void schema(Database& db) {
    namespace ddl = storage::schema;
    valid(scalar(db, "PRAGMA application_id") == ddl::application_id &&
          scalar(db, "PRAGMA user_version") == ddl::schema_version);
    // Match the same exact DDL as Store, including constraints and indexes.
    valid(scalar(db, "SELECT count(*) FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'") == 19);
    const std::pair<const char*, const char*> expected[] = {
        {"state_records", ddl::state_sql}, {"audit_events", ddl::audit_v7_sql},
        {"audit_correlation", ddl::index_sql}, {"approval_requests", ddl::requests_sql},
        {"approvals", ddl::approvals_sql}, {"approval_clock", ddl::clock_sql},
        {"budget_config", ddl::config_sql}, {"budget_accounts", ddl::accounts_sql},
        {"reservations", ddl::reservations_sql}, {"reservation_principal", ddl::principal_index_sql},
        {"reservation_document", ddl::document_index_sql}, {"dispatch_intents", ddl::intents_sql},
        {"unresolved_intents", ddl::intent_index_sql}, {"policy_versions", ddl::versions_sql},
        {"policy_head", ddl::head_sql}, {"policy_versions_no_update", ddl::immutable_update_sql},
        {"policy_versions_no_delete", ddl::immutable_delete_sql},
        {"policy_versions_no_replace", ddl::immutable_insert_sql}, {"approval_authority_modes", ddl::approval_modes_sql}
    };
    for (const auto& [name, sql] : expected) {
        Statement s(db, "SELECT sql FROM sqlite_schema WHERE name=?1");
        s.text(1, name);
        valid(s.row() && s.string(0, 4096) == sql && !s.row());
    }
    valid(scalar(db, "PRAGMA page_count") <= 16384);
}
void audit_schema(Database& db) {
    table(db, "audit_events", {{"sequence","INTEGER"},{"correlation","TEXT"},{"kind","INTEGER"},
                               {"outcome","INTEGER"},{"timestamp_ms","INTEGER"}});
}
bool event_valid(std::int64_t k, std::int64_t o) {
    return (k == 1 && o >= 1 && o <= 3) || (k == 2 && o == 4) ||
           (k == 3 && o >= 5 && o <= 7) || (k == 4 && o == 8) ||
           (k == 5 && o == 9) || (k == 6 && o >= 10 && o <= 12) || (k == 7 && o == 13) ||
           (k == 8 && (o == 14 || o == 15));
}
bool hex_id(std::string_view s) {
    return s.size() == 32 && std::all_of(s.begin(), s.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
template<class T, class F> Observation<T> observe(bool permitted, F&& fn) {
    if (!permitted) return {A::forbidden, {}, now()};
    try { return {A::available, fn(), now()}; }
    catch (const Failure& e) { return {e.code, {}, now()}; }
    catch (...) { return {A::unavailable, {}, now()}; }
}
} // namespace

Reader::Reader(std::string path) : path_(std::move(path)) {}

Observation<AuditPage> Reader::audit(Permissions p, std::size_t limit,
                                     std::optional<AuditCursor> cursor,
                                     std::optional<std::string> correlation_filter) const {
    return observe<AuditPage>(p.global_audit, [&] {
        if (limit == 0 || limit > max_page || (correlation_filter && !hex_id(*correlation_filter)) ||
            (cursor && (cursor->after <= 0 || cursor->upper <= cursor->after ||
                        cursor->correlation != correlation_filter))) fail(A::invalid_query);
        Database db(path_); schema(db); audit_schema(db);
        const auto maximum = scalar(db, "SELECT coalesce(max(sequence),0) FROM audit_events");
        valid(maximum >= 0);
        const auto upper = cursor ? cursor->upper : maximum;
        if (upper > maximum) fail(A::invalid_query);
        Statement s(db, correlation_filter ?
            "SELECT sequence,correlation,kind,outcome,timestamp_ms FROM audit_events "
            "WHERE sequence>?1 AND sequence<=?2 AND correlation=?4 ORDER BY sequence LIMIT ?3" :
            "SELECT sequence,correlation,kind,outcome,timestamp_ms FROM audit_events "
            "WHERE sequence>?1 AND sequence<=?2 ORDER BY sequence LIMIT ?3");
        s.number(1, cursor ? cursor->after : 0); s.number(2, upper);
        s.number(3, static_cast<std::int64_t>(limit + 1));
        if (correlation_filter) s.text(4, correlation_filter->c_str());
        AuditPage page{{}, {}, upper};
        while (s.row()) {
            const auto seq = s.integer(0);
            auto correlation = s.string(1, 32);
            const auto k = s.integer(2), o = s.integer(3), t = s.integer(4);
            valid(seq > (page.records.empty() ? (cursor ? cursor->after : 0) : page.records.back().sequence)
                  && seq <= upper && hex_id(correlation) && event_valid(k, o) && t > 0);
            if (page.records.size() == limit) {
                page.next = AuditCursor{page.records.back().sequence, upper, correlation_filter};
                break;
            }
            page.records.push_back({seq, {std::move(correlation), static_cast<storage::AuditKind>(k),
                                          static_cast<storage::AuditOutcome>(o), t}});
        }
        return page;
    });
}

Observation<BoundedList<PendingApproval>> Reader::pending(Permissions p) const {
    return observe<BoundedList<PendingApproval>>(p.global_approvals, [&] {
        Database db(path_); schema(db);
        table(db, "approvals", {{"id","TEXT"},{"issuer","TEXT"},{"subject","TEXT"},
              {"request_id","TEXT"},{"digest","BLOB"},{"state","INTEGER"},{"expires","INTEGER"},
              {"approver_issuer","TEXT"},{"approver_subject","TEXT"}});
        Statement s(db, "SELECT issuer,subject,request_id,expires,approver_issuer,approver_subject "
                        "FROM approvals WHERE state=1 ORDER BY id LIMIT 129");
        BoundedList<PendingApproval> out;
        while (s.row()) {
            if (out.items.size() == max_page) { out.truncated = true; break; }
            auto issuer = s.string(0), subject = s.string(1), request = s.string(2, 64);
            const auto expires = s.integer(3);
            valid(validation::principal_part(issuer) && validation::principal_part(subject) &&
                  validation::identifier(request, approval::max_request_id) && expires > 0
                  && s.string(4).empty() && s.string(5).empty());
            out.items.push_back({{std::move(issuer), std::move(subject)}, std::move(request), expires});
        }
        return out;
    });
}

Observation<BoundedList<BudgetAccount>> Reader::accounts(Permissions p) const {
    return observe<BoundedList<BudgetAccount>>(p.global_budgets, [&] {
        Database db(path_); schema(db);
        table(db, "budget_accounts", {{"scope","INTEGER"},{"issuer","TEXT"},{"subject","TEXT"},
              {"document","TEXT"},{"limit_units","INTEGER"},{"spent","INTEGER"},{"reserved","INTEGER"}});
        Statement s(db, "SELECT scope,issuer,subject,document,limit_units,spent,reserved FROM budget_accounts "
                        "ORDER BY scope,issuer,subject,document LIMIT 129");
        BoundedList<BudgetAccount> out;
        while (s.row()) {
            if (out.items.size() == max_page) { out.truncated = true; break; }
            const auto scope = s.integer(0);
            auto issuer = s.string(1), subject = s.string(2), doc = s.string(3);
            const auto limit = s.integer(4), spent = s.integer(5), reserved = s.integer(6);
            valid(((scope == 1 && validation::principal_part(issuer) && validation::principal_part(subject) && doc.empty()) ||
                   (scope == 2 && issuer.empty() && subject.empty() && validation::document_id(doc))) &&
                  limit > 0 && limit <= 1000000000 && spent >= 0 && spent <= limit &&
                  reserved >= 0 && reserved <= limit - spent);
            out.items.push_back({static_cast<int>(scope), {std::move(issuer), std::move(subject)},
                                 std::move(doc), limit, spent, reserved});
        }
        return out;
    });
}

Observation<ReservationCounts> Reader::reservations(Permissions p) const {
    return observe<ReservationCounts>(p.global_budgets, [&] {
        Database db(path_); schema(db);
        table(db, "reservations", {{"id","TEXT"},{"issuer","TEXT"},{"subject","TEXT"},{"request_id","TEXT"},
              {"digest","BLOB"},{"document","TEXT"},{"state","INTEGER"},{"created_ms","INTEGER"},
              {"binding_hash","BLOB"}});
        // The store caps the ledger at 10,000 rows. Allow a separately bounded
        // scan for this query only; ordinary queries retain their smaller budget.
        valid(scalar(db, "SELECT count(*) FROM reservations") <= 10000);
        db.step_limit = 10000;
        Statement s(db, "SELECT state,count(*) FROM reservations GROUP BY state ORDER BY state");
        ReservationCounts counts;
        while (s.row()) {
            const auto state = s.integer(0), count = s.integer(1);
            valid(state >= 1 && state <= 4 && count >= 0);
            if (state == 1) counts.pending = count;
            if (state == 2) counts.succeeded = count;
            if (state == 3) counts.no_effect = count;
            if (state == 4) counts.uncertain = count;
        }
        return counts;
    });
}

Observation<PolicySummary> Reader::policy_summary(Permissions p, const std::optional<ActivePolicy>& active) {
    return observe<PolicySummary>(p.policy_read, [&] {
        if (!active || active->activated_ms <= 0) fail();
        PolicySummary out{std::string(active->snapshot.version()), active->snapshot.rules().size(),
                          0, 0, 0, active->activated_ms};
        for (const auto& r : active->snapshot.rules()) {
            if (r.effect == policy::Effect::allow) ++out.allow;
            if (r.effect == policy::Effect::deny) ++out.deny;
            if (r.effect == policy::Effect::require_approval) ++out.require_approval;
        }
        return out;
    });
}
} // namespace agentguard::management
