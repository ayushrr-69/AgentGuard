#include "agentguard/management_read.hpp"
#include "agentguard/budget.hpp"

#include <gtest/gtest.h>
#include <sqlite3.h>
#include <filesystem>
#include <fstream>
#include <thread>
#include <unistd.h>

namespace {
using namespace agentguard;
using namespace management;
struct Fixture {
    std::filesystem::path directory;
    std::string path;
    Fixture() {
        auto name = (std::filesystem::temp_directory_path() / "agentguard-management-XXXXXX").string();
        if (!::mkdtemp(name.data())) throw std::runtime_error("private fixture unavailable");
        directory = name;
        path = (directory / "test.db").string();
    }
    ~Fixture() { std::error_code ec; std::filesystem::remove_all(directory, ec); }
    void initialize() { storage::Store store(path); }
    void sql(const char* text) {
        sqlite3* db = nullptr;
        if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
            if (db) sqlite3_close(db);
            throw std::runtime_error("fixture open");
        }
        const auto rc = sqlite3_exec(db, text, nullptr, nullptr, nullptr);
        sqlite3_close(db);
        if (rc != SQLITE_OK) throw std::runtime_error("fixture SQL");
    }
};
constexpr Permissions all{true, true, true, true};
const std::string correlation = "00112233445566778899aabbccddeeff";
storage::AuditEvent event() {
    return {correlation, storage::AuditKind::decision, storage::AuditOutcome::allowed, 123};
}
std::string bytes(const std::string& path) {
    std::ifstream file(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
TEST(ManagementRead, PermissionsAndMissingDatabaseFailClosed) {
    Fixture f;
    Reader r(f.path);
    EXPECT_EQ(r.audit({}).availability, Availability::forbidden);
    EXPECT_EQ(r.pending({}).availability, Availability::forbidden);
    EXPECT_EQ(r.accounts({}).availability, Availability::forbidden);
    EXPECT_EQ(r.reservations({}).availability, Availability::forbidden);
    EXPECT_EQ(r.audit(all).availability, Availability::unavailable);
    EXPECT_FALSE(std::filesystem::exists(f.path));
    EXPECT_EQ(Reader::policy_summary(all, {}).availability, Availability::unavailable);
}
TEST(ManagementRead, BoundedSnapshotPagination) {
    Fixture f;
    storage::Store store(f.path);
    for (int i = 0; i < 5; ++i) {
        auto tx = store.begin(); tx.append_audit(event()); tx.commit();
    }
    Reader r(f.path);
    auto first = r.audit(all, 2);
    ASSERT_EQ(first.availability, Availability::available);
    ASSERT_TRUE(first.data && first.data->next);
    ASSERT_EQ(first.data->records.size(), 2U);
    { auto tx = store.begin(); tx.append_audit(event()); tx.commit(); }
    auto second = r.audit(all, 2, first.data->next);
    ASSERT_TRUE(second.data && second.data->next);
    auto last = r.audit(all, 2, second.data->next);
    ASSERT_TRUE(last.data);
    EXPECT_FALSE(last.data->next);
    ASSERT_EQ(last.data->records.size(), 1U);
    EXPECT_EQ(last.data->upper, first.data->upper);
    EXPECT_LT(first.data->records.back().sequence, second.data->records.front().sequence);
    EXPECT_LT(second.data->records.back().sequence, last.data->records.front().sequence);
    EXPECT_EQ(r.audit(all, 0).availability, Availability::invalid_query);
    EXPECT_EQ(r.audit(all, max_page + 1).availability, Availability::invalid_query);
    EXPECT_EQ(r.audit(all, 1, AuditCursor{-1, 5, {}}).availability, Availability::invalid_query);
    EXPECT_EQ(r.audit(all, 1, AuditCursor{2, 2, {}}).availability, Availability::invalid_query);
    EXPECT_EQ(r.audit(all, 1, AuditCursor{2, 999, {}}).availability, Availability::invalid_query);
    EXPECT_EQ(r.audit(all, 1, {}, "bad").availability, Availability::invalid_query);
    auto filtered = r.audit(all, 1, {}, correlation);
    ASSERT_TRUE(filtered.data && filtered.data->next);
    EXPECT_EQ(r.audit(all, 1, filtered.data->next).availability, Availability::invalid_query);
    EXPECT_EQ(r.audit(all, 1, filtered.data->next, correlation).availability, Availability::available);
}
TEST(ManagementRead, ReadsDoNotModifyDatabaseOrExposePayloads) {
    Fixture f; f.initialize();
    f.sql("INSERT INTO state_records VALUES('secret',x'736563726574');"
          "INSERT INTO approvals VALUES('00112233445566778899aabbccddeeff','local','agent','req',"
          "zeroblob(32),1,123,'','');"
          "INSERT INTO budget_accounts VALUES(2,'','','doc',10,2,1)");
    const auto before = bytes(f.path);
    Reader r(f.path);
    auto pending = r.pending(all);
    ASSERT_TRUE(pending.data);
    ASSERT_EQ(pending.data->items.size(), 1U);
    EXPECT_EQ(pending.data->items[0].request_id, "req");
    auto accounts = r.accounts(all);
    ASSERT_TRUE(accounts.data);
    ASSERT_EQ(accounts.data->items.size(), 1U);
    EXPECT_EQ(accounts.data->items[0].reserved, 1);
    auto reservations = r.reservations(all);
    ASSERT_TRUE(reservations.data);
    EXPECT_EQ(reservations.data->pending, 0);
    EXPECT_EQ(r.audit(all).availability, Availability::available);
    EXPECT_EQ(bytes(f.path), before);
    EXPECT_FALSE(std::filesystem::exists(f.path + "-journal"));
}
TEST(ManagementRead, RejectsIncompatibleSchemaAndMalformedRows) {
    Fixture f; f.initialize();
    f.sql("PRAGMA user_version=99");
    Reader r(f.path);
    EXPECT_EQ(r.audit(all).availability, Availability::incompatible_schema);
    f.sql("PRAGMA user_version=7; PRAGMA ignore_check_constraints=ON;"
          "INSERT INTO audit_events VALUES(1,'invalid',1,1,123)");
    EXPECT_EQ(r.audit(all).availability, Availability::incompatible_schema);
}
TEST(ManagementRead, ConcurrentAppendDoesNotChangeCapturedUpper) {
    Fixture f;
    storage::Store store(f.path);
    { auto tx = store.begin(); tx.append_audit(event()); tx.append_audit(event()); tx.commit(); }
    Reader r(f.path);
    auto first = r.audit(all, 1);
    ASSERT_TRUE(first.data && first.data->next);
    std::thread writer([&] { auto tx = store.begin(); tx.append_audit(event()); tx.commit(); });
    auto second = r.audit(all, 1, first.data->next);
    writer.join();
    ASSERT_TRUE(second.data);
    EXPECT_EQ(second.data->upper, first.data->upper);
    EXPECT_FALSE(second.data->next);
}
TEST(ManagementRead, PolicyRequiresAcknowledgedRuntimeSnapshot) {
    EXPECT_EQ(Reader::policy_summary(all, {}).availability, Availability::unavailable);
    EXPECT_EQ(Reader::policy_summary({}, {}).availability, Availability::forbidden);
    auto parsed = policy::PolicySnapshot::parse(R"({
        "schema_version":1,"policy_version":"synthetic-v1","rules":[
        {"rule_id":"r1","effect":"allow","principal":{"issuer":"local","subject":"agent"},
         "tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"public"}}]
    })");
    ASSERT_TRUE(std::holds_alternative<policy::PolicySnapshot>(parsed));
    auto summary = Reader::policy_summary(all, ActivePolicy{std::get<policy::PolicySnapshot>(parsed), 123});
    ASSERT_TRUE(summary.data);
    EXPECT_EQ(summary.data->version, "synthetic-v1");
    EXPECT_EQ(summary.data->allow, 1U);
    EXPECT_EQ(summary.data->activated_ms, 123);
}
TEST(ManagementRead, RejectsUnsupportedJournalMode) {
    Fixture f; f.initialize();
    sqlite3* writer = nullptr;
    ASSERT_EQ(sqlite3_open_v2(f.path.c_str(), &writer, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);
    const auto rc = sqlite3_exec(writer, "PRAGMA journal_mode=WAL", nullptr, nullptr, nullptr);
    EXPECT_EQ(rc, SQLITE_OK);
    EXPECT_EQ(Reader(f.path).audit(all).availability, Availability::incompatible_schema);
    sqlite3_close(writer);
}
TEST(ManagementRead, RejectsMissingConstraintsAndIndexes) {
    Fixture f; f.initialize();
    f.sql("DROP INDEX audit_correlation");
    EXPECT_EQ(Reader(f.path).audit(all).availability, Availability::incompatible_schema);
    Fixture altered; altered.initialize();
    altered.sql("DROP TABLE audit_events;"
                "CREATE TABLE audit_events(sequence INTEGER,correlation TEXT NOT NULL,kind INTEGER NOT NULL,"
                "outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL) STRICT;"
                "CREATE INDEX audit_correlation ON audit_events(correlation,sequence);"
                "INSERT INTO audit_events VALUES(1,'00112233445566778899aabbccddeeff',1,1,123),"
                "(1,'00112233445566778899aabbccddeeff',1,1,124)");
    EXPECT_EQ(Reader(altered.path).audit(all, 1).availability, Availability::incompatible_schema);
}
TEST(ManagementRead, ValidatesLookaheadBeforeReturningPage) {
    Fixture f; f.initialize();
    f.sql("PRAGMA ignore_check_constraints=ON;"
          "INSERT INTO audit_events VALUES(1,'00112233445566778899aabbccddeeff',1,1,123),"
          "(2,'00112233445566778899aabbccddeeff',1,99,124)");
    auto page = Reader(f.path).audit(all, 1);
    EXPECT_EQ(page.availability, Availability::incompatible_schema);
    EXPECT_FALSE(page.data);
}
TEST(ManagementRead, UsesDurableCanonicalIdentifiers) {
    Fixture f; f.initialize();
    f.sql("INSERT INTO approvals VALUES('00112233445566778899aabbccddeeff','issuer:local','agent:one',"
          "'request',zeroblob(32),1,123,'','');"
          "INSERT INTO budget_accounts VALUES(1,'issuer:local','agent:one','',10,0,0),"
          "(2,'','','doc-one',10,0,0)");
    Reader r(f.path);
    EXPECT_EQ(r.pending(all).availability, Availability::available);
    EXPECT_EQ(r.accounts(all).availability, Availability::available);
    f.sql("UPDATE approvals SET request_id='bad request'");
    EXPECT_EQ(r.pending(all).availability, Availability::incompatible_schema);
    f.sql("UPDATE approvals SET request_id=printf('%065d',1)");
    EXPECT_EQ(r.pending(all).availability, Availability::incompatible_schema);
    f.sql("UPDATE approvals SET request_id=printf('%064d',1)");
    EXPECT_EQ(r.pending(all).availability, Availability::available);
    f.sql("UPDATE budget_accounts SET document='CON' WHERE scope=2");
    EXPECT_EQ(r.accounts(all).availability, Availability::incompatible_schema);
    f.sql("UPDATE budget_accounts SET document=printf('%0128d',1) WHERE scope=2");
    EXPECT_EQ(r.accounts(all).availability, Availability::available);
    f.sql("UPDATE budget_accounts SET document=printf('%0129d',1) WHERE scope=2");
    EXPECT_EQ(r.accounts(all).availability, Availability::incompatible_schema);
    f.sql("UPDATE budget_accounts SET document='doc',issuer=char(32) WHERE scope=2;"
          "UPDATE approvals SET issuer=printf('%0129d',1)");
    EXPECT_EQ(r.pending(all).availability, Availability::incompatible_schema);
}
TEST(ManagementRead, CountsAllStatesAtMaximumLedgerCapacity) {
    Fixture f; f.initialize();
    f.sql("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<10000) "
          "INSERT INTO reservations SELECT printf('%032x',i),'local','agent',printf('r%d',i),"
          "zeroblob(32),'doc',1+(i%4),123,zeroblob(32) FROM n");
    auto counts = Reader(f.path).reservations(all);
    ASSERT_TRUE(counts.data);
    EXPECT_EQ(counts.data->pending, 2500);
    EXPECT_EQ(counts.data->succeeded, 2500);
    EXPECT_EQ(counts.data->no_effect, 2500);
    EXPECT_EQ(counts.data->uncertain, 2500);
}
struct TestClock final : approval::Clock {
    std::int64_t time = 1000;
    std::int64_t now_ms() const override { return time; }
};
struct TestReviewer final : approval::ApproverAuthority {
    std::optional<policy::Principal> authorize(std::string_view, std::string_view, bool) const override {
        return policy::Principal{"local", "reviewer"};
    }
};
struct TestSettlement final : budget::SettlementAuthority {
    bool authorize(std::string_view, std::string_view, budget::Outcome, bool) const override { return true; }
};
TEST(ManagementRead, ProjectsRealApprovalAndBudgetRecordsWithoutMutation) {
    Fixture f;
    storage::Store store(f.path);
    TestClock clock; TestReviewer reviewer; TestSettlement settlement;
    auto parsed = policy::PolicySnapshot::parse(R"({"schema_version":1,"policy_version":"v1","rules":[
        {"rule_id":"allow","effect":"allow","principal":{"issuer":"local:issuer","subject":"agent:one"},
         "tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"public"}},
        {"rule_id":"review","effect":"require_approval","principal":{"issuer":"local:issuer","subject":"agent:one"},
         "tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"review"}}]})");
    ASSERT_TRUE(std::holds_alternative<policy::PolicySnapshot>(parsed));
    const auto& policy = std::get<policy::PolicySnapshot>(parsed);
    approval::Service approvals(store, clock, reviewer);
    budget::Service budgets(store, clock, settlement,
        {{{{"local:issuer","agent:one"}, 10}}, {{"public",10},{"review",10}}, {"public","review"}});
    approval::Action action{{"local:issuer","agent:one"},"document.read","read",
        {{"document_id","public"}},{{"document_id","public"}},"v1"};
    auto a = budgets.reserve(action, "r1", policy);
    auto b = budgets.reserve(action, "r2", policy);
    auto c = budgets.reserve(action, "r3", policy);
    auto d = budgets.reserve(action, "r4", policy);
    budgets.settle(b.id, budget::Outcome::success, "test");
    budgets.settle(c.id, budget::Outcome::no_effect, "test");
    budgets.settle(d.id, budget::Outcome::uncertain, "test");
    action.resources[0].id = "review"; action.arguments[0].second = "review";
    for (int i = 0; i < 129; ++i)
        (void)approvals.request(action, "review" + std::to_string(i), policy, 10);
    clock.time = 2000; // Persisted pending records remain visible after their deadline.
    const auto before = bytes(f.path);
    Reader r(f.path);
    auto pending = r.pending(Permissions{false,true,false,false});
    ASSERT_TRUE(pending.data);
    EXPECT_EQ(pending.data->items.size(), 128U);
    EXPECT_TRUE(pending.data->truncated);
    EXPECT_LT(pending.data->items[0].expires_ms, clock.time);
    auto counts = r.reservations(Permissions{false,false,true,false});
    ASSERT_TRUE(counts.data);
    EXPECT_EQ(counts.data->pending, 1);
    EXPECT_EQ(counts.data->succeeded, 1);
    EXPECT_EQ(counts.data->no_effect, 1);
    EXPECT_EQ(counts.data->uncertain, 1);
    EXPECT_EQ(r.audit(Permissions{false,true,true,true}).availability, Availability::forbidden);
    EXPECT_EQ(r.pending(Permissions{true,false,true,true}).availability, Availability::forbidden);
    EXPECT_EQ(r.accounts(Permissions{true,true,false,true}).availability, Availability::forbidden);
    EXPECT_EQ(Reader::policy_summary(Permissions{true,true,true,false}, {}).availability, Availability::forbidden);
    EXPECT_EQ(bytes(f.path), before);
    (void)a;
}
} // namespace
