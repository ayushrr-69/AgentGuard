#include "agentguard/storage.hpp"
#include "agentguard/approval.hpp"
#include "agentguard/budget.hpp"
#include "policy_test_helpers.hpp"
#include "storage_legacy_fixture.hpp"

#include <gtest/gtest.h>
#include <sqlite3.h>
#include <openssl/evp.h>

#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <memory>
#include <random>
#include <thread>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#endif

namespace {
using namespace agentguard::storage;
const std::string correlation = "00112233445566778899aabbccddeeff";
AuditEvent decision() { return {correlation, AuditKind::decision, AuditOutcome::allowed, 123}; }

struct Temporary {
    std::filesystem::path directory;
    Temporary() {
#ifndef _WIN32
        auto pattern = (std::filesystem::temp_directory_path() / "agentguard-storage-XXXXXX").string();
        if (!::mkdtemp(pattern.data())) throw std::runtime_error("cannot create private synthetic directory");
        directory = pattern;
#else
        std::random_device random;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        // Protected DACL granting full access to the directory owner only.
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;OICI;FA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr))
            throw std::runtime_error("cannot create private directory ACL");
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        for (int i = 0; i < 100; ++i) {
            directory = std::filesystem::temp_directory_path() / ("agentguard-storage-" + std::to_string(random()));
            const bool created = CreateDirectoryW(directory.c_str(), &attributes) != 0;
            const auto error = GetLastError();
            if (created) {
                LocalFree(descriptor);
                return;
            }
            if (error != ERROR_ALREADY_EXISTS) break;
        }
        LocalFree(descriptor);
        throw std::runtime_error("cannot create synthetic directory");
#endif
    }
    ~Temporary() { std::error_code ignored; std::filesystem::remove_all(directory, ignored); }
    std::string path() const { return (directory / "test.db").string(); }
};
struct Raw {
    sqlite3* db = nullptr;
    explicit Raw(const std::string& path) {
        if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
            if (db) sqlite3_close(db);
            throw std::runtime_error("synthetic database open failed");
        }
    }
    ~Raw() { sqlite3_close(db); }
    void exec(const char* sql) {
        if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("synthetic SQL failed");
    }
};
template<class F> void expect_error(ErrorCode code, F&& f) {
    try { f(); FAIL() << "expected storage error"; }
    catch (const Error& e) { EXPECT_EQ(e.code(), code); }
}

TEST(Storage, InitializesAndPersistsAcrossReopen) {
    Temporary temp;
    {
        Store store(temp.path());
        auto tx = store.begin();
        tx.put_state("example", std::string_view("a\0b", 3));
        tx.append_audit(decision());
        tx.commit();
    }
    Store reopened(temp.path());
    EXPECT_EQ(reopened.get_state("example"), std::optional<std::string>(std::string("a\0b", 3)));
    const auto events = reopened.read_audit(correlation);
    ASSERT_EQ(events.size(), 1U);
    EXPECT_EQ(events[0].event, decision());
    EXPECT_GT(events[0].sequence, 0);
}
TEST(Storage, RejectsForeignAndUnsupportedSchemas) {
    Temporary foreign;
    { Raw raw(foreign.path()); raw.exec("CREATE TABLE unrelated(x)"); }
    expect_error(ErrorCode::unsupported_schema, [&] { Store store(foreign.path()); });
    Temporary future;
    { Store store(future.path()); }
    { Raw raw(future.path()); raw.exec("PRAGMA user_version=99"); }
    expect_error(ErrorCode::unsupported_schema, [&] { Store store(future.path()); });
}
TEST(Storage, RejectsAlteredSchema) {
    Temporary temp;
    { Store store(temp.path()); }
    { Raw raw(temp.path()); raw.exec("DROP INDEX audit_correlation"); }
    expect_error(ErrorCode::unsupported_schema, [&] { Store store(temp.path()); });
}
TEST(Storage, ReportsOpenFailureWithoutCreatingParent) {
    Temporary temp;
    const auto missing = temp.directory / "missing" / "test.db";
    expect_error(ErrorCode::storage_failure, [&] { Store store(missing.string()); });
    EXPECT_FALSE(std::filesystem::exists(missing.parent_path()));
    expect_error(ErrorCode::invalid_input, [&] { Store store("relative.db"); });
}
TEST(Storage, RollbackAndCommitAreAtomic) {
    Temporary temp;
    Store store(temp.path());
    {
        auto tx = store.begin();
        tx.put_state("abandoned", "value");
        tx.append_audit(decision());
    }
    EXPECT_FALSE(store.get_state("abandoned"));
    EXPECT_TRUE(store.read_audit(correlation).empty());
    {
        auto tx = store.begin();
        tx.put_state("committed", "value");
        EXPECT_EQ(tx.get_state("committed"), std::optional<std::string>("value"));
        tx.append_audit(decision());
        tx.commit();
        expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    }
    EXPECT_EQ(store.get_state("committed"), std::optional<std::string>("value"));
    EXPECT_EQ(store.read_audit(correlation).size(), 1U);
}
TEST(Storage, InvalidInputsPoisonTransaction) {
    Temporary temp;
    Store store(temp.path());
    expect_error(ErrorCode::invalid_input, [&] { (void)store.get_state("bad key"); });
    expect_error(ErrorCode::invalid_input, [&] { (void)store.read_audit(correlation, max_audit_page + 1); });
    {
        auto tx = store.begin();
        tx.put_state("before", "value");
        expect_error(ErrorCode::invalid_input, [&] { tx.put_state("key", std::string(max_state_value + 1, 'x')); });
        expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    }
    EXPECT_FALSE(store.get_state("before"));
}
TEST(Storage, AuditRejectsSecretsAndInvalidTransitions) {
    Temporary temp;
    Store store(temp.path());
    auto event = decision();
    event.correlation = std::string(64, 'a');
    {
        auto tx = store.begin();
        expect_error(ErrorCode::invalid_input, [&] { tx.append_audit(event); });
        expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    }
    event = decision();
    event.outcome = AuditOutcome::succeeded;
    {
        auto second = store.begin();
        expect_error(ErrorCode::invalid_input, [&] { second.append_audit(event); });
        expect_error(ErrorCode::transaction_failed, [&] { second.commit(); });
    }
    EXPECT_TRUE(store.read_audit(correlation).empty());
}
TEST(Storage, AuditFailureRollsBackStateEvenIfCaught) {
    Temporary temp;
    Store store(temp.path());
    Raw raw(temp.path());
    raw.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'synthetic'); END");
    {
        auto tx = store.begin();
        tx.put_state("before", "value");
        expect_error(ErrorCode::audit_write_failed, [&] { tx.append_audit(decision()); });
        expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    }
    raw.exec("DROP TRIGGER fail_audit");
    EXPECT_FALSE(store.get_state("before"));
    EXPECT_TRUE(store.read_audit(correlation).empty());
}
TEST(Storage, LockContentionFailsWithinBound) {
    Temporary temp;
    Store store(temp.path());
    Raw raw(temp.path());
    raw.exec("BEGIN IMMEDIATE");
    const auto start = std::chrono::steady_clock::now();
    expect_error(ErrorCode::busy, [&] { auto tx = store.begin(); });
    EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(10));
    raw.exec("ROLLBACK");
    auto tx = store.begin();
    tx.commit();
}
TEST(Storage, ConcurrentTransactionsSerializeAndPersist) {
    Temporary temp;
    Store store(temp.path());
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) threads.emplace_back([&, i] {
        for (int j = 0; j < 8; ++j) {
            bool completed = false;
            for (int attempt = 0; attempt < 20 && !completed; ++attempt) {
                try {
                    auto tx = store.begin();
                    tx.put_state("worker" + std::to_string(i), std::to_string(j));
                    tx.append_audit(decision());
                    tx.commit();
                    completed = true;
                } catch (const Error& e) {
                    if (e.code() != ErrorCode::busy) break;
                } catch (...) { break; }
            }
            if (!completed) ++failures;
        }
    });
    for (auto& thread : threads) thread.join();
    EXPECT_EQ(failures.load(), 0);
    EXPECT_EQ(store.read_audit(correlation).size(), 32U);
    for (int i = 0; i < 4; ++i)
        EXPECT_EQ(store.get_state("worker" + std::to_string(i)), std::optional<std::string>("7"));
}
TEST(Storage, BoundedAuditPagesAndTypedOutcomes) {
    Temporary temp;
    Store store(temp.path());
    {
        auto tx = store.begin();
        tx.append_audit(decision());
        tx.append_audit({correlation, AuditKind::dispatch_intent, AuditOutcome::pending, 124});
        tx.append_audit({correlation, AuditKind::execution_result, AuditOutcome::uncertain, 125});
        tx.commit();
    }
    EXPECT_EQ(store.read_audit(correlation, 2).size(), 2U);
    const auto all = store.read_audit(correlation);
    ASSERT_EQ(all.size(), 3U);
    EXPECT_EQ(all.back().event.outcome, AuditOutcome::uncertain);
    EXPECT_EQ(to_string(all.back().event.outcome), "UNCERTAIN");
}
TEST(Storage, AuditSchemaExcludesFreeTextAndSecrets) {
    Temporary temp;
    Store store(temp.path());
    const std::string payload = "synthetic private document";
    const std::string credential(64, 'a');
    {
        auto tx = store.begin();
        tx.put_state("synthetic", payload);
        auto event = decision();
        event.correlation = credential;
        expect_error(ErrorCode::invalid_input, [&] { tx.append_audit(event); });
        expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    }
    {
        auto valid = store.begin();
        valid.append_audit(decision());
        valid.commit();
    }
    Raw raw(temp.path());
    sqlite3_stmt* statement = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(raw.db, "SELECT * FROM audit_events", -1, &statement, nullptr), SQLITE_OK);
    EXPECT_EQ(sqlite3_column_count(statement), 5);
    const char* names[] = {"sequence", "correlation", "kind", "outcome", "timestamp_ms"};
    for (int i = 0; i < 5; ++i) EXPECT_STREQ(sqlite3_column_name(statement, i), names[i]);
    EXPECT_EQ(sqlite3_step(statement), SQLITE_ROW);
    EXPECT_STREQ(reinterpret_cast<const char*>(sqlite3_column_text(statement, 1)), correlation.c_str());
    EXPECT_EQ(sqlite3_step(statement), SQLITE_DONE);
    sqlite3_finalize(statement);
}
TEST(Storage, AuditCursorTraversesAppendsWithoutGaps) {
    Temporary temp;
    Store store(temp.path());
    const std::string other(32, 'f');
    {
        auto tx = store.begin();
        for (int i = 1; i <= 170; ++i) {
            auto event = decision();
            event.timestamp_ms = i;
            tx.append_audit(event);
            event.correlation = other;
            tx.append_audit(event);
        }
        tx.commit();
    }
    auto page = store.read_audit_page(correlation);
    ASSERT_EQ(page.records.size(), max_audit_page);
    ASSERT_TRUE(page.next_cursor);
    EXPECT_EQ(*page.next_cursor, page.records.back().sequence);
    {
        auto tx = store.begin();
        for (int i = 171; i <= 190; ++i) {
            auto event = decision();
            event.timestamp_ms = i;
            tx.append_audit(event);
        }
        tx.commit();
    }
    std::vector<AuditRecord> records = page.records;
    while (page.next_cursor) {
        page = store.read_audit_page(correlation, 31, *page.next_cursor);
        records.insert(records.end(), page.records.begin(), page.records.end());
    }
    ASSERT_EQ(records.size(), 190U);
    for (std::size_t i = 0; i < records.size(); ++i) {
        EXPECT_EQ(records[i].event.timestamp_ms, static_cast<std::int64_t>(i + 1));
        if (i) { EXPECT_GT(records[i].sequence, records[i - 1].sequence); }
    }
    EXPECT_TRUE(store.read_audit_page(correlation, 1, records.back().sequence).records.empty());
    EXPECT_TRUE(store.read_audit_page(correlation, 1, std::numeric_limits<std::int64_t>::max()).records.empty());
    expect_error(ErrorCode::invalid_input, [&] { (void)store.read_audit_page(correlation, 1, -1); });
    expect_error(ErrorCode::invalid_input, [&] { (void)store.read_audit_page(correlation, 0); });
    expect_error(ErrorCode::invalid_input, [&] { (void)store.read_audit_page(correlation, max_audit_page + 1); });
}
TEST(Storage, CommitBusyRollsBackWithoutRetry) {
    Temporary temp;
    Store store(temp.path());
    { auto tx = store.begin(); tx.put_state("baseline", "original"); tx.commit(); }
    Raw reader(temp.path());
    reader.exec("BEGIN; SELECT value FROM state_records WHERE key='baseline'");
    {
        auto tx = store.begin();
        tx.put_state("baseline", "changed");
        tx.put_state("partial", "value");
        tx.append_audit(decision());
        try {
            tx.commit();
            FAIL() << "commit unexpectedly succeeded while reader held a shared lock";
        } catch (const Error& e) {
            EXPECT_EQ(e.code(), ErrorCode::commit_uncertain);
            EXPECT_EQ(e.sqlite_code(), SQLITE_BUSY);
        }
        expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    }
    reader.exec("ROLLBACK");
    {
        Store inspection(temp.path());
        EXPECT_EQ(inspection.get_state("baseline"), std::optional<std::string>("original"));
        EXPECT_FALSE(inspection.get_state("partial"));
        EXPECT_TRUE(inspection.read_audit(correlation).empty());
    }
    // A new explicit transaction is usable after the confirmed rollback.
    { auto next = store.begin(); next.put_state("explicit", "new"); next.commit(); }
    EXPECT_EQ(store.get_state("explicit"), std::optional<std::string>("new"));
}

// SQLite's extension hook captures only this test's newly opened connection.
// It lets the test hold a real prepared statement across transaction completion
// without adding a production escape hatch to Store.
thread_local sqlite3* captured_connection = nullptr;
int capture_connection(sqlite3* db, char**, const sqlite3_api_routines*) {
    captured_connection = db;
    return SQLITE_OK;
}
enum class Completion { commit, busy, abandon };
void check_transaction_ownership(Completion completion) {
    Temporary temp;
    const auto hook = reinterpret_cast<void (*)()>(capture_connection);
    ASSERT_EQ(sqlite3_auto_extension(hook), SQLITE_OK);
    std::unique_ptr<Store> store;
    try { store = std::make_unique<Store>(temp.path()); }
    catch (...) { sqlite3_cancel_auto_extension(hook); throw; }
    sqlite3_cancel_auto_extension(hook);
    ASSERT_NE(captured_connection, nullptr);
    auto* connection = captured_connection;
    captured_connection = nullptr;
    store->enable_lock_diagnostics();
    { auto tx = store->begin(); tx.put_state("baseline", "original"); tx.commit(); }
    std::unique_ptr<Raw> reader;
    if (completion == Completion::busy) {
        reader = std::make_unique<Raw>(temp.path());
        reader->exec("BEGIN; SELECT value FROM state_records WHERE key='baseline'");
    }
    std::atomic<bool> entered{false}, failed{false};
    std::thread contender;
    {
        auto tx = store->begin();
        sqlite3_stmt* raw_statement = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(connection, "SELECT value FROM state_records", -1, &raw_statement, nullptr), SQLITE_OK);
        std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> statement(raw_statement, sqlite3_finalize);
        tx.put_state("owned", "value");
        if (completion == Completion::commit) {
            tx.commit();
        } else if (completion == Completion::busy) {
            expect_error(ErrorCode::commit_uncertain, [&] { tx.commit(); });
            reader->exec("ROLLBACK");
        }
        contender = std::thread([&] {
            try { (void)store->get_state("baseline"); entered = true; }
            catch (...) { failed = true; }
        });
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
        while (!entered && !failed && store->lock_diagnostics().waiting == 0 &&
               std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
        EXPECT_EQ(store->lock_diagnostics().waiting, 1U);
        EXPECT_FALSE(entered.load());
        EXPECT_EQ(sqlite3_finalize(statement.release()), SQLITE_OK);
        EXPECT_EQ(store->lock_diagnostics().waiting, 1U);
        EXPECT_FALSE(entered.load());
        // Scope destruction rolls back if needed, then releases the lease.
    }
    contender.join();
    EXPECT_TRUE(entered.load());
    EXPECT_FALSE(failed.load());
    EXPECT_EQ(store->get_state("owned"), completion == Completion::commit
        ? std::optional<std::string>("value") : std::nullopt);
}
TEST(StoreContention, CommittedScopeOwnsConnectionThroughStatementCleanup) {
    check_transaction_ownership(Completion::commit);
}
TEST(StoreContention, FailedCommitOwnsConnectionThroughStatementCleanup) {
    check_transaction_ownership(Completion::busy);
}
TEST(StoreContention, AbandonedScopeOwnsConnectionThroughStatementCleanup) {
    check_transaction_ownership(Completion::abandon);
}
TEST(Storage, MultipleStoresSerializeIndependentWriters) {
    Temporary temp;
    std::array<std::unique_ptr<Store>, 3> stores;
    for (auto& store : stores) store = std::make_unique<Store>(temp.path());
    std::barrier start(3);
    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (std::size_t i = 0; i < stores.size(); ++i) threads.emplace_back([&, i] {
        start.arrive_and_wait();
        for (int j = 0; j < 8; ++j) {
            bool complete = false;
            for (int attempt = 0; attempt < 10 && !complete; ++attempt) {
                bool began = false;
                try {
                    auto tx = stores[i]->begin();
                    began = true;
                    tx.put_state("worker" + std::to_string(i), std::to_string(j));
                    tx.append_audit(decision());
                    tx.commit();
                    complete = true;
                } catch (const Error& e) {
                    // Only a failed BEGIN may be retried in this test.
                    if (began || e.code() != ErrorCode::busy) break;
                } catch (...) { break; }
            }
            if (!complete) ++failures;
        }
    });
    for (auto& thread : threads) thread.join();
    EXPECT_EQ(failures.load(), 0);
    EXPECT_EQ(stores[0]->read_audit(correlation).size(), 24U);
    for (std::size_t i = 0; i < stores.size(); ++i)
        EXPECT_EQ(stores[0]->get_state("worker" + std::to_string(i)), std::optional<std::string>("7"));
}
TEST(Storage, ExtractsEmptyAndBinaryBlobsAndRejectsWrongTypes) {
    Temporary temp;
    Store store(temp.path());
    {
        auto tx = store.begin();
        tx.put_state("empty", "");
        tx.put_state("binary", std::string_view("a\0b", 3));
        tx.commit();
    }
    EXPECT_EQ(store.get_state("empty"), std::optional<std::string>(""));
    EXPECT_EQ(store.get_state("binary"), std::optional<std::string>(std::string("a\0b", 3)));
    Raw raw(temp.path());
    // Simulate malformed storage in this synthetic database without changing
    // SQLite globally or using writable_schema.
    raw.exec("DROP TABLE state_records; CREATE TABLE state_records(key TEXT PRIMARY KEY,value);"
             "INSERT INTO state_records VALUES('null',NULL),('text','wrong'),('number',42),('large',zeroblob(1025))");
    for (const auto key : {"null", "text", "number", "large"})
        expect_error(ErrorCode::storage_failure, [&] { (void)store.get_state(key); });
}
TEST(Storage, RejectsMalformedStoredAuditFields) {
    Temporary temp;
    Store store(temp.path());
    Raw raw(temp.path());
    raw.exec("DROP TABLE audit_events; CREATE TABLE audit_events(sequence,correlation,kind,outcome,timestamp_ms)");
    const std::string prefix = "INSERT INTO audit_events VALUES(";
    for (const auto values : {"1,'00112233445566778899aabbccddeeff',NULL,1,1)",
                              "1,'00112233445566778899aabbccddeeff','1',1,1)",
                              "1,'00112233445566778899aabbccddeeff',99,1,1)",
                              "1,'00112233445566778899aabbccddeeff',1,1,0)",
                              "1,'00112233445566778899aabbccddeeff',1,'1',1)"}) {
        raw.exec("DELETE FROM audit_events");
        raw.exec((prefix + values).c_str());
        expect_error(ErrorCode::storage_failure, [&] { (void)store.read_audit_page(correlation); });
    }
}
TEST(Storage, FixtureDirectoryIsPrivate) {
    Temporary temp;
#ifndef _WIN32
    const auto permissions = std::filesystem::status(temp.directory).permissions();
    EXPECT_EQ(permissions & (std::filesystem::perms::group_all | std::filesystem::perms::others_all),
              std::filesystem::perms::none);
#else
    EXPECT_TRUE(std::filesystem::is_directory(temp.directory));
#endif
}

namespace ap = agentguard::approval;
namespace pol = agentguard::policy;
struct TestClock final : ap::Clock {
    std::atomic<std::int64_t> time{1000};
    std::int64_t now_ms() const override { return time.load(); }
};
struct Authority final : ap::ApproverAuthority {
    std::optional<pol::Principal> authorize(std::string_view proof, std::string_view, bool) const override {
        if (proof == "synthetic-human-proof") return pol::Principal{"local", "human"};
        if (proof == "synthetic-self-proof") return pol::Principal{"local", "agent"};
        return {};
    }
};
ap::Action write_action(std::string subject = "agent", std::string id = "doc1") {
    return {{ "local", std::move(subject) }, "document.write", "write", {{"document_id", id}},
            {{"document_id", id}, {"content", "synthetic private content"}}, "test-v1"};
}
pol::PolicySnapshot approval_policy() {
    using namespace policy_test;
    return snapshot({rule("a", "require_approval", "doc1", "local", "agent", "document.write", "write"),
                     rule("b", "require_approval", "doc1", "local", "other", "document.write", "write")});
}
template<class F> void approval_error(ap::ErrorCode code, F&& f) {
    try { f(); FAIL() << "expected approval error"; }
    catch (const ap::Error& e) { EXPECT_EQ(e.code(), code); }
}
struct ApprovalFixture {
    Temporary temp;
    Store store{temp.path()};
    TestClock clock;
    Authority authority;
    ap::Service service{store, clock, authority};
    pol::PolicySnapshot policy = approval_policy();
    ap::Action action = write_action();
    std::string approved(std::string_view request = "req1") {
        auto id = service.request(action, request, policy, 100);
        service.decide(id, true, "synthetic-human-proof");
        return id;
    }
};
TEST(Approval, LifecyclePersistsClaimAndRejectsReplay) {
    ApprovalFixture f;
    const auto id = f.approved();
    f.service.consume(id, "req1", f.action, f.policy);
    const auto events = f.store.read_audit(id);
    ASSERT_EQ(events.size(), 1U);
    EXPECT_EQ(events[0].event.kind, AuditKind::approval_claim);
    EXPECT_EQ(events[0].event.outcome, AuditOutcome::claimed);
    Store reopened(f.temp.path());
    ap::Service again(reopened, f.clock, f.authority);
    approval_error(ap::ErrorCode::replay, [&] { again.consume(id, "req1", f.action, f.policy); });
    approval_error(ap::ErrorCode::invalid_transition, [&] { again.decide(id, true, "synthetic-human-proof"); });
    EXPECT_EQ(reopened.read_audit(id).size(), 1U);
}
TEST(Approval, RequiresTrustedHumanAndRejectsSelfApproval) {
    ApprovalFixture f;
    const auto id = f.service.request(f.action, "req1", f.policy, 100);
    approval_error(ap::ErrorCode::unauthorized_approver, [&] { f.service.decide(id, true, "human"); });
    approval_error(ap::ErrorCode::self_approval, [&] { f.service.decide(id, true, "synthetic-self-proof"); });
    approval_error(ap::ErrorCode::invalid_transition, [&] { f.service.consume(id, "req1", f.action, f.policy); });
    f.service.decide(id, true, "synthetic-human-proof");
    approval_error(ap::ErrorCode::invalid_transition, [&] { f.service.decide(id, false, "synthetic-human-proof"); });
}
TEST(Approval, AuthorityReceivesExactApprovalAndDecision) {
    struct ScopedAuthority final : ap::ApproverAuthority {
        std::string reviewed;
        std::optional<pol::Principal> authorize(std::string_view proof, std::string_view id, bool approve) const override {
            if (proof == "synthetic-review" && id == reviewed && approve)
                return pol::Principal{"local", "human"};
            return {};
        }
    } authority;
    ApprovalFixture f;
    ap::Service service(f.store, f.clock, authority);
    const auto first = service.request(f.action, "first", f.policy, 100);
    const auto second = service.request(f.action, "second", f.policy, 100);
    authority.reviewed = first;
    approval_error(ap::ErrorCode::unauthorized_approver, [&] { service.decide(second, true, "synthetic-review"); });
    approval_error(ap::ErrorCode::unauthorized_approver, [&] { service.decide(first, false, "synthetic-review"); });
    service.decide(first, true, "synthetic-review");
    service.consume(first, "first", f.action, f.policy);
}
TEST(Approval, RejectionIsTerminal) {
    ApprovalFixture f;
    const auto id = f.service.request(f.action, "req1", f.policy, 100);
    f.service.decide(id, false, "synthetic-human-proof");
    approval_error(ap::ErrorCode::invalid_transition, [&] { f.service.decide(id, true, "synthetic-human-proof"); });
    approval_error(ap::ErrorCode::invalid_transition, [&] { f.service.consume(id, "req1", f.action, f.policy); });
    EXPECT_TRUE(f.store.read_audit(id).empty());
}
TEST(Approval, ExpiryIsExclusiveAndClockRollbackFailsClosed) {
    for (const auto time : {1099, 1100, 1101}) {
        ApprovalFixture f;
        const auto id = f.approved();
        f.clock.time = time;
        if (time < 1100) f.service.consume(id, "req1", f.action, f.policy);
        else {
            approval_error(ap::ErrorCode::expired, [&] { f.service.consume(id, "req1", f.action, f.policy); });
            f.clock.time = 1000;
            approval_error(ap::ErrorCode::expired, [&] { f.service.consume(id, "req1", f.action, f.policy); });
            approval_error(ap::ErrorCode::clock_rollback, [&] { (void)f.service.request(f.action, "new", f.policy, 100); });
            EXPECT_TRUE(f.store.read_audit(id).empty());
        }
    }
}
TEST(Approval, PendingExpiresAtDecision) {
    ApprovalFixture f;
    const auto id = f.service.request(f.action, "req1", f.policy, 100);
    f.clock.time = 1100;
    approval_error(ap::ErrorCode::expired, [&] { f.service.decide(id, true, "synthetic-human-proof"); });
    approval_error(ap::ErrorCode::invalid_transition, [&] { f.service.decide(id, true, "synthetic-human-proof"); });
}
TEST(Approval, PendingConsumptionAndRepeatedDecisionPersistExpiration) {
    for (const bool approved : {false, true}) {
        ApprovalFixture f;
        const auto id = f.service.request(f.action, "req", f.policy, 100);
        if (approved) f.service.decide(id, true, "synthetic-human-proof");
        f.clock.time = 1100;
        approval_error(ap::ErrorCode::expired, [&] {
            if (approved) f.service.decide(id, false, "synthetic-human-proof");
            else f.service.consume(id, "req", f.action, f.policy);
        });
        f.clock.time = 1000;
        Store reopened(f.temp.path());
        ap::Service service(reopened, f.clock, f.authority);
        approval_error(ap::ErrorCode::expired, [&] { service.consume(id, "req", f.action, f.policy); });
        approval_error(ap::ErrorCode::invalid_transition, [&] { service.decide(id, true, "synthetic-human-proof"); });
        approval_error(ap::ErrorCode::clock_rollback, [&] { (void)service.request(f.action, "new", f.policy, 100); });
        EXPECT_TRUE(reopened.read_audit(id).empty());
    }
}
TEST(Approval, UnauthorizedAndMismatchedCallsCannotExpireRecords) {
    ApprovalFixture f;
    const auto id = f.service.request(f.action, "req", f.policy, 100);
    f.clock.time = 1100;
    approval_error(ap::ErrorCode::unauthorized_approver, [&] { f.service.decide(id, true, "unknown"); });
    approval_error(ap::ErrorCode::self_approval, [&] { f.service.decide(id, true, "synthetic-self-proof"); });
    auto changed = f.action;
    changed.arguments[1].second = "different";
    approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(id, "req", changed, f.policy); });
    // No failed caller advanced the clock or changed the pending state.
    f.clock.time = 1000;
    f.service.decide(id, true, "synthetic-human-proof");
    f.service.consume(id, "req", f.action, f.policy);
}
TEST(Approval, DenyPrecedenceStillPersistsObservedExpiration) {
    ApprovalFixture f;
    const auto id = f.approved();
    using namespace policy_test;
    const auto denied = snapshot({rule("d", "deny", "doc1", "local", "agent", "document.write", "write")});
    f.clock.time = 1100;
    approval_error(ap::ErrorCode::policy_denied, [&] { f.service.consume(id, "req1", f.action, denied); });
    f.clock.time = 1000;
    approval_error(ap::ErrorCode::expired, [&] { f.service.consume(id, "req1", f.action, f.policy); });
}
TEST(Approval, BindsEveryActionField) {
    ApprovalFixture f;
    const auto id = f.approved();
    std::vector<ap::Action> variants;
    auto a = f.action; a.principal.issuer = "other-issuer"; variants.push_back(a);
    a = f.action; a.principal.subject = "other"; variants.push_back(a);
    a = f.action; a.tool_id = "document.read"; a.action_id = "read"; a.arguments.pop_back(); variants.push_back(a);
    a = f.action; a.resources[0].id = "doc2"; a.arguments[0].second = "doc2"; variants.push_back(a);
    a = f.action; a.arguments[1].second = "substituted"; variants.push_back(a);
    a = f.action; a.policy_version = "test-v2"; variants.push_back(a);
    for (const auto& variant : variants)
        approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(id, "req1", variant, f.policy); });
    approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(id, "different", f.action, f.policy); });
    a = f.action; a.action_id = "read";
    approval_error(ap::ErrorCode::invalid_input, [&] { f.service.consume(id, "req1", a, f.policy); });
    a = f.action; a.resources[0].type = "email_recipient";
    approval_error(ap::ErrorCode::invalid_input, [&] { f.service.consume(id, "req1", a, f.policy); });
    f.service.consume(id, "req1", f.action, f.policy);
}
TEST(Approval, CanonicalArgumentsAreOrderedAndUnambiguous) {
    ApprovalFixture f;
    const auto id = f.approved();
    auto a = f.action;
    std::reverse(a.arguments.begin(), a.arguments.end());
    f.service.consume(id, "req1", a, f.policy);
    const auto second = f.approved("req2");
    a = f.action; a.arguments[1] = a.arguments[0];
    approval_error(ap::ErrorCode::invalid_input, [&] { f.service.consume(second, "req2", a, f.policy); });
    a = f.action; a.arguments[1].second = "a|b:1";
    approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(second, "req2", a, f.policy); });
}
TEST(Approval, ExplicitDenyCannotBeOverridden) {
    ApprovalFixture f;
    const auto id = f.approved();
    using namespace policy_test;
    const auto denied = snapshot({rule("a", "require_approval", "doc1", "local", "agent", "document.write", "write"),
                                  rule("d", "deny", "doc1", "local", "agent", "document.write", "write")});
    approval_error(ap::ErrorCode::policy_denied, [&] { f.service.consume(id, "req1", f.action, denied); });
    approval_error(ap::ErrorCode::policy_denied, [&] { (void)f.service.request(f.action, "new", denied, 100); });
    EXPECT_TRUE(f.store.read_audit(id).empty());
}
TEST(Approval, RejectsStaleSnapshotAndAcceptsCanonicalVersionIdentifiers) {
    ApprovalFixture f;
    const auto id = f.approved();
    using namespace policy_test;
    auto json = policy({rule("a", "require_approval", "doc1", "local", "agent", "document.write", "write")});
    json.replace(json.find("test-v1"), 7, "release:v2");
    const auto newer = std::get<pol::PolicySnapshot>(pol::PolicySnapshot::parse(json));
    approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(id, "req1", f.action, newer); });
    auto action = f.action;
    action.policy_version = "release:v2";
    approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(id, "req1", action, newer); });
    const auto next = f.service.request(action, "req2", newer, 100);
    f.service.decide(next, true, "synthetic-human-proof");
    f.service.consume(next, "req2", action, newer);
}
TEST(Approval, RequestIdsAreScopedAndConflictsRetained) {
    ApprovalFixture f;
    const auto id = f.approved();
    approval_error(ap::ErrorCode::replay, [&] { (void)f.service.request(f.action, "req1", f.policy, 100); });
    auto changed = f.action; changed.arguments[1].second = "different";
    approval_error(ap::ErrorCode::request_conflict, [&] { (void)f.service.request(changed, "req1", f.policy, 100); });
    auto other = write_action("other");
    const auto other_id = f.service.request(other, "req1", f.policy, 100);
    f.service.decide(other_id, true, "synthetic-human-proof");
    f.service.consume(other_id, "req1", other, f.policy);
    f.service.consume(id, "req1", f.action, f.policy);
    approval_error(ap::ErrorCode::request_conflict, [&] { (void)f.service.request(changed, "req1", f.policy, 100); });
}
TEST(Approval, RejectsInvalidAndOversizedInputsWithoutTruncation) {
    ApprovalFixture f;
    for (const auto id : {"", "bad id"}) approval_error(ap::ErrorCode::invalid_input, [&] {
        (void)f.service.request(f.action, id, f.policy, 100);
    });
    approval_error(ap::ErrorCode::invalid_input, [&] { (void)f.service.request(f.action, std::string(65, 'x'), f.policy, 100); });
    approval_error(ap::ErrorCode::invalid_input, [&] { (void)f.service.request(f.action, "req", f.policy, 0); });
    approval_error(ap::ErrorCode::invalid_input, [&] { (void)f.service.request(f.action, "req", f.policy, ap::max_ttl_ms + 1); });
    auto a = f.action; a.arguments[1].second = std::string(ap::max_content_bytes + 1, 'x');
    approval_error(ap::ErrorCode::invalid_input, [&] { (void)f.service.request(a, "req", f.policy, 100); });
    a.arguments[1].second = std::string(1, '\xff');
    approval_error(ap::ErrorCode::invalid_input, [&] { (void)f.service.request(a, "req", f.policy, 100); });
    a.arguments[1].second = std::string("a\0b", 3);
    approval_error(ap::ErrorCode::invalid_input, [&] { (void)f.service.request(a, "req", f.policy, 100); });
}
void concurrent_claim(bool independent) {
    ApprovalFixture f;
    const auto id = f.approved();
    Store second(f.temp.path());
    ap::Service other(second, f.clock, f.authority);
    std::barrier start(4);
    std::atomic<int> successes{0}, rejected{0}, unexpected{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) threads.emplace_back([&, i] {
        start.arrive_and_wait();
        try {
            (independent && i % 2 ? other : f.service).consume(id, "req1", f.action, f.policy);
            ++successes;
        } catch (const ap::Error& e) {
            if (e.code() == ap::ErrorCode::replay) ++rejected; else ++unexpected;
        } catch (...) { ++unexpected; }
    });
    for (auto& thread : threads) thread.join();
    EXPECT_EQ(successes.load(), 1);
    EXPECT_EQ(rejected.load(), 3);
    EXPECT_EQ(unexpected.load(), 0);
    EXPECT_EQ(f.store.read_audit(id).size(), 1U);
}
TEST(Approval, ConcurrentConsumptionOneStore) { concurrent_claim(false); }
TEST(Approval, ConcurrentConsumptionIndependentStores) { concurrent_claim(true); }
TEST(Approval, AuditFailureRollsBackClaimAndConsumption) {
    ApprovalFixture f;
    const auto id = f.approved();
    Raw raw(f.temp.path());
    raw.exec("CREATE TRIGGER fail_claim BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'synthetic'); END");
    expect_error(ErrorCode::audit_write_failed, [&] { f.service.consume(id, "req1", f.action, f.policy); });
    EXPECT_TRUE(f.store.read_audit(id).empty());
    raw.exec("DROP TRIGGER fail_claim");
    // An explicit new attempt succeeds only after the failed transaction rolled back.
    f.service.consume(id, "req1", f.action, f.policy);
    EXPECT_EQ(f.store.read_audit(id).size(), 1U);
}
TEST(Approval, CommitUncertainDoesNotRetryOrPersistPartialClaim) {
    ApprovalFixture f;
    const auto id = f.approved();
    Raw reader(f.temp.path());
    reader.exec("BEGIN; SELECT state FROM approvals");
    expect_error(ErrorCode::commit_uncertain, [&] { f.service.consume(id, "req1", f.action, f.policy); });
    reader.exec("ROLLBACK");
    EXPECT_TRUE(f.store.read_audit(id).empty());
    // Inspect durable state after the uncertain result. No automatic retry occurred.
    sqlite3_stmt* stmt = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(reader.db, "SELECT state,claimed FROM approvals JOIN approval_requests USING(issuer,subject,request_id)", -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    EXPECT_EQ(sqlite3_column_int(stmt, 0), static_cast<int>(ap::State::approved));
    EXPECT_EQ(sqlite3_column_int(stmt, 1), 0);
    sqlite3_finalize(stmt);
}
TEST(Approval, AcceptsBoundaryContentAndRequestId) {
    ApprovalFixture f;
    f.action.arguments[1].second = std::string(ap::max_content_bytes, 'x');
    const std::string request(ap::max_request_id, 'r');
    const auto id = f.approved(request);
    f.service.consume(id, request, f.action, f.policy);
    EXPECT_EQ(f.store.read_audit(id).size(), 1U);
}
TEST(Approval, CapacityExhaustionNeverEvictsReplayRecords) {
    ApprovalFixture f;
    const auto id = f.approved();
    Raw raw(f.temp.path());
    raw.exec("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<9999) "
             "INSERT INTO approval_requests SELECT 'synthetic','subject',printf('r%d',x),zeroblob(32),1 FROM n");
    approval_error(ap::ErrorCode::exhausted, [&] { (void)f.service.request(f.action, "new", f.policy, 100); });
    f.service.consume(id, "req1", f.action, f.policy);
    approval_error(ap::ErrorCode::replay, [&] { (void)f.service.request(f.action, "req1", f.policy, 100); });
}
void create_v1(Raw& raw, bool corrupt = false) {
    raw.exec("PRAGMA application_id=0x41474744; PRAGMA user_version=1;"
             "CREATE TABLE state_records (key TEXT PRIMARY KEY NOT NULL CHECK(length(key) BETWEEN 1 AND 64),"
             "value BLOB NOT NULL CHECK(length(value)<=1024)) STRICT;"
             "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
             "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
             "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
             "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
             "(kind=3 AND outcome IN (5,6,7)))) STRICT;"
             "CREATE INDEX audit_correlation ON audit_events(correlation,sequence);"
             "INSERT INTO state_records VALUES('baseline',x'616263');");
    if (corrupt) raw.exec("PRAGMA ignore_check_constraints=ON");
    raw.exec("INSERT INTO audit_events VALUES(1,'00112233445566778899aabbccddeeff',1,1,123)");
    if (corrupt) raw.exec("UPDATE audit_events SET kind=99");
}
int raw_scalar(Raw& raw, const char* sql) {
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(raw.db, sql, -1, &stmt, nullptr) != SQLITE_OK) throw std::runtime_error("prepare failed");
    const int rc = sqlite3_step(stmt);
    const int result = rc == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : -1;
    sqlite3_finalize(stmt);
    return result;
}
TEST(Approval, MigratesV1WithoutLosingStateOrAudit) {
    Temporary temp;
    { Raw raw(temp.path()); create_v1(raw); }
    {
        Store store(temp.path());
        EXPECT_EQ(store.get_state("baseline"), std::optional<std::string>("abc"));
        EXPECT_EQ(store.read_audit(correlation).size(), 1U);
    }
    Store reopened(temp.path());
    EXPECT_EQ(reopened.read_audit(correlation).size(), 1U);
    Raw raw(temp.path());
    EXPECT_EQ(raw_scalar(raw, "PRAGMA user_version"), 7);
}
TEST(Approval, FailedMigrationLeavesOriginalDatabaseIntact) {
    Temporary temp;
    { Raw raw(temp.path()); create_v1(raw, true); }
    expect_error(ErrorCode::constraint, [&] { Store store(temp.path()); });
    Raw raw(temp.path());
    EXPECT_EQ(raw_scalar(raw, "PRAGMA user_version"), 1);
    EXPECT_EQ(raw_scalar(raw, "SELECT kind FROM audit_events"), 99);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM sqlite_schema WHERE name='approvals'"), 0);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM state_records"), 1);
}
void populate_v1(Raw& raw) {
    raw.exec("DELETE FROM audit_events;"
             "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<20000) "
             "INSERT INTO audit_events SELECT x*3,'00112233445566778899aabbccddeeff',1,1,x FROM n");
}
TEST(Approval, MigratesLargeV1WithExactSequencesAndReopens) {
    Temporary temp;
    { Raw raw(temp.path()); create_v1(raw); populate_v1(raw); }
    { Store migrated(temp.path()); EXPECT_EQ(migrated.get_state("baseline"), std::optional<std::string>("abc")); }
    { Store reopened(temp.path()); EXPECT_EQ(reopened.get_state("baseline"), std::optional<std::string>("abc")); }
    Raw raw(temp.path());
    EXPECT_EQ(raw_scalar(raw, "PRAGMA user_version"), 7);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM audit_events"), 20000);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM audit_events WHERE sequence!=timestamp_ms*3 OR "
                              "timestamp_ms NOT BETWEEN 1 AND 20000 OR kind!=1 OR outcome!=1 OR "
                              "correlation!='00112233445566778899aabbccddeeff'"), 0);
}
TEST(Approval, LateMigrationFailureRollsBackAllBatches) {
    Temporary temp;
    {
        Raw raw(temp.path());
        create_v1(raw); populate_v1(raw);
        raw.exec("PRAGMA ignore_check_constraints=ON; UPDATE audit_events SET kind=99 WHERE sequence=60000");
    }
    expect_error(ErrorCode::constraint, [&] { Store store(temp.path()); });
    Raw raw(temp.path());
    EXPECT_EQ(raw_scalar(raw, "PRAGMA user_version"), 1);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM audit_events"), 20000);
    EXPECT_EQ(raw_scalar(raw, "SELECT kind FROM audit_events WHERE sequence=60000"), 99);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM sqlite_schema WHERE name='audit_correlation'"), 1);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM sqlite_schema WHERE name IN ('audit_events_v1','approvals')"), 0);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM state_records WHERE key='baseline' AND value=x'616263'"), 1);
}
TEST(Approval, OversizedDatabaseIsRejectedBeforeMigration) {
    Temporary temp;
    {
        Raw raw(temp.path());
        create_v1(raw);
        raw.exec("WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<55000) "
                 "INSERT INTO state_records SELECT printf('key%d',x),zeroblob(1024) FROM n");
        ASSERT_GT(raw_scalar(raw, "PRAGMA page_count"), 16384);
    }
    expect_error(ErrorCode::operation_limit, [&] { Store store(temp.path()); });
    Raw raw(temp.path());
    EXPECT_EQ(raw_scalar(raw, "PRAGMA user_version"), 1);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM state_records"), 55001);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM sqlite_schema WHERE name='approvals'"), 0);
}
TEST(Approval, AuditAndApprovalRowsContainNoPlaintextPayloadOrProof) {
    ApprovalFixture f;
    const auto id = f.approved();
    f.service.consume(id, "req1", f.action, f.policy);
    Raw raw(f.temp.path());
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM approvals WHERE instr(hex(digest),hex('synthetic private content'))>0"), 0);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM approvals WHERE approver_subject='human'"), 1);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM audit_events WHERE kind=4 AND outcome=8"), 1);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM approval_requests WHERE length(digest)=32"), 1);
}
TEST(Approval, MalformedPersistedRecordsCannotClaim) {
    for (const auto mutation : {
            "UPDATE approvals SET state=4294967298",
            "UPDATE approvals SET state=1",
            "UPDATE approvals SET approver_issuer='',approver_subject=''",
            "UPDATE approvals SET approver_subject='agent'",
            "UPDATE approvals SET approver_subject='bad reviewer'",
            "UPDATE approvals SET state=3,approver_subject=''",
            "UPDATE approvals SET state=4,approver_subject=''",
            "UPDATE approvals SET state=5",
            "UPDATE approval_requests SET claimed=1",
            "UPDATE approval_requests SET digest=zeroblob(32)",
            "DELETE FROM approval_requests"}) {
        ApprovalFixture f;
        const auto id = f.approved();
        Raw raw(f.temp.path());
        raw.exec("PRAGMA ignore_check_constraints=ON");
        raw.exec(mutation);
        expect_error(ErrorCode::storage_failure, [&] { f.service.consume(id, "req1", f.action, f.policy); });
        expect_error(ErrorCode::storage_failure, [&] { f.service.decide(id, true, "synthetic-human-proof"); });
        EXPECT_TRUE(f.store.read_audit(id).empty());
    }
}
TEST(Approval, DocumentReadBindsExactResourceAndArguments) {
    ApprovalFixture f;
    using namespace policy_test;
    const auto policy = snapshot({rule("read", "require_approval")});
    ap::Action action{{"local", "agent"}, "document.read", "read",
                      {{"document_id", "doc1"}}, {{"document_id", "doc1"}}, "test-v1"};
    const auto id = f.service.request(action, "read1", policy, 100);
    f.service.decide(id, true, "synthetic-human-proof");
    auto changed = action;
    changed.resources[0].id = "doc2"; changed.arguments[0].second = "doc2";
    approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(id, "read1", changed, policy); });
    changed = action; changed.arguments.emplace_back("content", "extra");
    approval_error(ap::ErrorCode::invalid_input, [&] { f.service.consume(id, "read1", changed, policy); });
    changed = action; changed.arguments[0].second = "doc2";
    approval_error(ap::ErrorCode::invalid_input, [&] { f.service.consume(id, "read1", changed, policy); });
    f.service.consume(id, "read1", action, policy);
    EXPECT_EQ(f.store.read_audit(id).size(), 1U);
}
TEST(Approval, SyntheticEmailSchemaBindsRecipientBodyAndIdentity) {
    ApprovalFixture f;
    using namespace policy_test;
    const auto policy = snapshot({rule("mail", "require_approval", "person@example.test", "local",
                                       "agent", "email.send", "send", "email_recipient")});
    ap::Action action{{"local", "agent"}, "email.send", "send",
                      {{"email_recipient", "person@example.test"}},
                      {{"recipient", "person@example.test"}, {"body", "synthetic message"}}, "test-v1"};
    const auto id = f.service.request(action, "mail1", policy, 100);
    f.service.decide(id, true, "synthetic-human-proof");
    auto changed = action; changed.arguments[1].second = "changed";
    approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(id, "mail1", changed, policy); });
    changed = action; changed.resources[0].id = "other@example.test"; changed.arguments[0].second = "other@example.test";
    approval_error(ap::ErrorCode::binding_mismatch, [&] { f.service.consume(id, "mail1", changed, policy); });
    changed = action; changed.action_id = "read";
    approval_error(ap::ErrorCode::invalid_input, [&] { f.service.consume(id, "mail1", changed, policy); });
    changed = action; changed.resources[0].id = "person@EXAMPLE.test"; changed.arguments[0].second = changed.resources[0].id;
    approval_error(ap::ErrorCode::policy_denied, [&] { (void)f.service.request(changed, "mail2", policy, 100); });
    f.service.consume(id, "mail1", action, policy);
    EXPECT_EQ(f.store.read_audit(id).size(), 1U);
}

namespace bu = agentguard::budget;
struct Settlement final : bu::SettlementAuthority {
    bool authorize(std::string_view proof, std::string_view, bu::Outcome, bool) const override {
        return proof == "synthetic-outcome-proof";
    }
};
bu::Configuration budget_config(std::int64_t principal = 3, std::int64_t document = 2) {
    return {{{{"local", "agent"}, principal}, {{"local", "other"}, 3}},
            {{"doc1", document}, {"doc2", 2}}, {"doc1", "doc2"}};
}
pol::PolicySnapshot budget_policy(std::string effect = "allow") {
    using namespace policy_test;
    return snapshot({rule("a", effect, "doc1", "local", "agent", "document.write", "write"),
                     rule("b", effect, "doc1", "local", "other", "document.write", "write"),
                     rule("c", effect, "doc2", "local", "agent", "document.write", "write"),
                     rule("d", effect, "doc1", "local", "agent", "document.read", "read")});
}
template<class F> void budget_error(bu::ErrorCode code, F&& f) {
    try { f(); FAIL() << "expected budget error"; }
    catch (const bu::Error& e) { EXPECT_EQ(e.code(), code); }
}
struct BudgetFixture {
    ApprovalFixture f;
    Settlement authority;
    bu::Service service{f.store, f.clock, authority, budget_config()};
    pol::PolicySnapshot policy = budget_policy();
    bu::Reservation reserve(std::string_view request) { return service.reserve(f.action, request, policy); }
};
TEST(Budget, AccountsForPrincipalAndDocumentTogether) {
    BudgetFixture f;
    const auto first = f.reserve("one");
    f.service.settle(first.id, bu::Outcome::success, "synthetic-outcome-proof");
    const auto second = f.reserve("two");
    EXPECT_EQ(f.service.principal_balance({"local", "agent"}).spent, 1);
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 1);
    budget_error(bu::ErrorCode::exhausted, [&] { (void)f.reserve("three"); });
    auto other = write_action("agent", "doc2");
    const auto third = f.service.reserve(other, "three", f.policy);
    budget_error(bu::ErrorCode::exhausted, [&] { (void)f.service.reserve(other, "four", f.policy); });
    f.service.settle(second.id, bu::Outcome::no_effect, "synthetic-outcome-proof");
    f.service.settle(third.id, bu::Outcome::uncertain, "synthetic-outcome-proof");
    EXPECT_EQ(f.service.principal_balance({"local", "agent"}).reserved, 1);
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 0);
}
TEST(Budget, PrincipalLimitAndIndependentPrincipals) {
    ApprovalFixture f;
    Settlement authority;
    bu::Service service(f.store, f.clock, authority, budget_config(1, 2));
    const auto policy = budget_policy();
    (void)service.reserve(f.action, "one", policy);
    auto doc2 = write_action("agent", "doc2");
    budget_error(bu::ErrorCode::exhausted, [&] { (void)service.reserve(doc2, "two", policy); });
    auto other = write_action("other");
    (void)service.reserve(other, "one", policy);
    EXPECT_EQ(service.principal_balance({"local", "other"}).reserved, 1);
    EXPECT_EQ(service.document_balance("doc1").reserved, 2);
}
TEST(Budget, TrustedConfigurationIsBoundAndValidated) {
    BudgetFixture f;
    auto changed = budget_config(4, 2);
    budget_error(bu::ErrorCode::configuration_mismatch, [&] { bu::Service s(f.f.store, f.f.clock, f.authority, changed); });
    for (const auto limit : {std::int64_t{0}, std::int64_t{-1}, bu::max_limit + 1}) {
        auto invalid = budget_config(limit, 2);
        budget_error(bu::ErrorCode::invalid_configuration, [&] { bu::Service s(f.f.store, f.f.clock, f.authority, invalid); });
    }
    auto duplicate = budget_config(); duplicate.documents.push_back(duplicate.documents.front());
    budget_error(bu::ErrorCode::invalid_configuration, [&] { bu::Service s(f.f.store, f.f.clock, f.authority, duplicate); });
    auto reordered = budget_config(); std::reverse(reordered.principals.begin(), reordered.principals.end());
    bu::Service same(f.f.store, f.f.clock, f.authority, reordered);
    EXPECT_EQ(same.document_balance("doc1").limit, 2);
}
TEST(Budget, MissingAccountAndMaximumIntegerLimit) {
    ApprovalFixture f;
    Settlement authority;
    auto config = budget_config(bu::max_limit, bu::max_limit);
    config.documents.pop_back();
    bu::Service service(f.store, f.clock, authority, config);
    const auto policy = budget_policy();
    (void)service.reserve(f.action, "one", policy);
    EXPECT_EQ(service.document_balance("doc1").limit, bu::max_limit);
    auto action = write_action("agent", "doc2");
    budget_error(bu::ErrorCode::missing_budget, [&] { (void)service.reserve(action, "two", policy); });
}
TEST(Budget, DirectReplayConflictAndReopen) {
    BudgetFixture f;
    const auto id = f.reserve("one").id;
    budget_error(bu::ErrorCode::replay, [&] { (void)f.reserve("one"); });
    auto changed = f.f.action; changed.arguments[1].second = "different";
    budget_error(bu::ErrorCode::request_conflict, [&] { (void)f.service.reserve(changed, "one", f.policy); });
    Store reopened(f.f.temp.path());
    bu::Service service(reopened, f.f.clock, f.authority, budget_config());
    budget_error(bu::ErrorCode::replay, [&] { (void)service.reserve(f.f.action, "one", f.policy); });
    service.settle(id, bu::Outcome::success, "synthetic-outcome-proof");
    EXPECT_EQ(service.document_balance("doc1").spent, 1);
}
TEST(Budget, ApprovalIsConsumedOnlyWithBudgetAndAudit) {
    BudgetFixture f;
    const auto id = f.f.approved();
    const auto first = f.reserve("direct");
    (void)f.reserve("second");
    budget_error(bu::ErrorCode::exhausted, [&] { (void)f.service.reserve(f.f.action, "req1", f.f.policy, id); });
    EXPECT_TRUE(f.f.store.read_audit(id).empty());
    f.service.settle(first.id, bu::Outcome::no_effect, "synthetic-outcome-proof");
    const auto reserved = f.service.reserve(f.f.action, "req1", f.f.policy, id);
    EXPECT_EQ(f.f.store.read_audit(id).size(), 1U);
    EXPECT_EQ(f.f.store.read_audit(reserved.id).size(), 1U);
    budget_error(bu::ErrorCode::replay, [&] { (void)f.service.reserve(f.f.action, "req1", f.f.policy, id); });
}
TEST(Budget, DenyBindingAndExpirationFailClosed) {
    BudgetFixture f;
    const auto id = f.f.approved();
    budget_error(bu::ErrorCode::policy_denied, [&] { (void)f.service.reserve(f.f.action, "req1", budget_policy("deny"), id); });
    auto changed = f.f.action; changed.arguments[1].second = "changed";
    budget_error(bu::ErrorCode::binding_mismatch, [&] { (void)f.service.reserve(changed, "req1", f.f.policy, id); });
    f.f.clock.time = 1100;
    approval_error(ap::ErrorCode::expired, [&] { (void)f.service.reserve(f.f.action, "req1", f.f.policy, id); });
    f.f.clock.time = 1000;
    approval_error(ap::ErrorCode::expired, [&] { (void)f.service.reserve(f.f.action, "req1", f.f.policy, id); });
    approval_error(ap::ErrorCode::clock_rollback, [&] { (void)f.reserve("new"); });
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 0);
}
TEST(Budget, DeniedMatchingApprovalStillPersistsExpiration) {
    BudgetFixture f;
    const auto id = f.f.approved();
    f.f.clock.time = 1100;
    budget_error(bu::ErrorCode::policy_denied, [&] { (void)f.service.reserve(f.f.action, "req1", budget_policy("deny"), id); });
    f.f.clock.time = 1000;
    approval_error(ap::ErrorCode::expired, [&] { f.f.service.consume(id, "req1", f.f.action, f.f.policy); });
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 0);
}
TEST(Budget, ExistingM3BReplayCannotBeBypassed) {
    BudgetFixture f;
    const auto id = f.f.approved();
    budget_error(bu::ErrorCode::replay, [&] { (void)f.reserve("req1"); });
    f.f.service.consume(id, "req1", f.f.action, f.f.policy);
    budget_error(bu::ErrorCode::replay, [&] { (void)f.reserve("req1"); });
    (void)f.reserve("direct");
    approval_error(ap::ErrorCode::replay, [&] { (void)f.f.service.request(f.f.action, "direct", f.f.policy, 100); });
}
TEST(Budget, SettlementIsAuthorizedIdempotentAndTerminal) {
    BudgetFixture f;
    const auto id = f.reserve("one").id;
    budget_error(bu::ErrorCode::unauthorized_settlement, [&] { f.service.settle(id, bu::Outcome::success, "untrusted"); });
    f.service.settle(id, bu::Outcome::success, "synthetic-outcome-proof");
    f.service.settle(id, bu::Outcome::success, "synthetic-outcome-proof");
    budget_error(bu::ErrorCode::invalid_transition, [&] { f.service.settle(id, bu::Outcome::no_effect, "synthetic-outcome-proof"); });
    EXPECT_EQ(f.service.document_balance("doc1").spent, 1);
    EXPECT_EQ(f.f.store.read_audit(id).size(), 2U);
}
TEST(Budget, UncertainRetainsUntilTrustedReconciliation) {
    BudgetFixture f;
    const auto id = f.reserve("one").id;
    f.service.settle(id, bu::Outcome::uncertain, "synthetic-outcome-proof");
    f.service.settle(id, bu::Outcome::uncertain, "synthetic-outcome-proof");
    f.f.clock.time = 999999;
    Store reopened(f.f.temp.path());
    bu::Service service(reopened, f.f.clock, f.authority, budget_config());
    EXPECT_EQ(service.document_balance("doc1").reserved, 1);
    budget_error(bu::ErrorCode::invalid_transition, [&] { service.settle(id, bu::Outcome::no_effect, "synthetic-outcome-proof"); });
    service.reconcile(id, bu::Outcome::no_effect, "synthetic-outcome-proof");
    service.reconcile(id, bu::Outcome::no_effect, "synthetic-outcome-proof");
    EXPECT_EQ(service.document_balance("doc1").reserved, 0);
    EXPECT_EQ(reopened.read_audit(id).size(), 3U);
    budget_error(bu::ErrorCode::replay, [&] { (void)service.reserve(f.f.action, "one", f.policy); });
}
TEST(Budget, DataControlsRejectInvalidFlowsBeforeReservation) {
    BudgetFixture f;
    for (const auto& content : {std::string(65537, 'x'), std::string(1, char(0xff)), std::string("a\0b", 3)}) {
        auto a = f.f.action; a.arguments[1].second = content;
        budget_error(bu::ErrorCode::data_rejected, [&] { (void)f.service.reserve(a, "bad", f.policy); });
    }
    auto a = f.f.action; a.arguments[0].second = "doc2";
    budget_error(bu::ErrorCode::data_rejected, [&] { (void)f.service.reserve(a, "bad", f.policy); });
    a = f.f.action; a.tool_id = "email.send"; a.action_id = "send";
    budget_error(bu::ErrorCode::data_rejected, [&] { (void)f.service.reserve(a, "bad", f.policy); });
    a = f.f.action; a.tool_id = "document.delete";
    budget_error(bu::ErrorCode::data_rejected, [&] { (void)f.service.reserve(a, "bad", f.policy); });
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 0);
}
TEST(Budget, PermittedDocumentBoundaryAndValidReadWrite) {
    ApprovalFixture f;
    Settlement authority;
    auto config = budget_config(); config.permitted_documents = {"doc1"};
    bu::Service service(f.store, f.clock, authority, config);
    const auto policy = budget_policy();
    auto read = f.action; read.tool_id = "document.read"; read.action_id = "read"; read.arguments.pop_back();
    (void)service.reserve(read, "read", policy);
    auto write = f.action; write.arguments[1].second = std::string(65536, 'x');
    (void)service.reserve(write, "write", policy);
    auto blocked = write_action("agent", "doc2");
    budget_error(bu::ErrorCode::data_rejected, [&] { (void)service.reserve(blocked, "blocked", policy); });
}
TEST(Budget, AuthorizationAuditFailureRollsBackAllClaims) {
    BudgetFixture f;
    const auto approval = f.f.approved();
    Raw raw(f.f.temp.path());
    raw.exec("CREATE TRIGGER fail_budget BEFORE INSERT ON audit_events WHEN NEW.kind=5 "
             "BEGIN SELECT RAISE(ABORT,'synthetic'); END");
    expect_error(ErrorCode::audit_write_failed, [&] { (void)f.service.reserve(f.f.action, "req1", f.f.policy, approval); });
    expect_error(ErrorCode::audit_write_failed, [&] { (void)f.reserve("direct"); });
    EXPECT_TRUE(f.f.store.read_audit(approval).empty());
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 0);
    raw.exec("DROP TRIGGER fail_budget");
    (void)f.service.reserve(f.f.action, "req1", f.f.policy, approval);
    (void)f.reserve("direct");
}
TEST(Budget, SettlementAuditFailureRollsBackAccounting) {
    BudgetFixture f;
    const auto id = f.reserve("one").id;
    Raw raw(f.f.temp.path());
    raw.exec("CREATE TRIGGER fail_settle BEFORE INSERT ON audit_events WHEN NEW.kind=6 "
             "BEGIN SELECT RAISE(ABORT,'synthetic'); END");
    expect_error(ErrorCode::audit_write_failed, [&] { f.service.settle(id, bu::Outcome::success, "synthetic-outcome-proof"); });
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 1);
    EXPECT_EQ(f.service.document_balance("doc1").spent, 0);
    raw.exec("DROP TRIGGER fail_settle");
    f.service.settle(id, bu::Outcome::success, "synthetic-outcome-proof");
    EXPECT_EQ(f.service.document_balance("doc1").spent, 1);
}
TEST(Budget, StorageFailureAndUncertainCommitDoNotClaim) {
    BudgetFixture f;
    const auto approval = f.f.approved();
    Raw raw(f.f.temp.path());
    raw.exec("CREATE TRIGGER fail_reservation BEFORE INSERT ON reservations BEGIN SELECT RAISE(ABORT,'synthetic'); END");
    expect_error(ErrorCode::constraint, [&] { (void)f.service.reserve(f.f.action, "req1", f.f.policy, approval); });
    raw.exec("DROP TRIGGER fail_reservation; BEGIN; SELECT state FROM approvals");
    expect_error(ErrorCode::commit_uncertain, [&] { (void)f.service.reserve(f.f.action, "req1", f.f.policy, approval); });
    raw.exec("ROLLBACK");
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 0);
    EXPECT_TRUE(f.f.store.read_audit(approval).empty());
    // Explicit attempt after inspection of the confirmed rollback.
    (void)f.service.reserve(f.f.action, "req1", f.f.policy, approval);
}
TEST(Budget, MalformedAccountsAndReservationsFailClosed) {
    for (const auto mutation : {"UPDATE reservations SET state=4294967297",
                                 "UPDATE reservations SET state=2",
                                 "UPDATE reservations SET document='doc2'",
                                 "UPDATE reservations SET binding_hash=zeroblob(32)",
                                 "UPDATE approval_requests SET claimed=0"}) {
        BudgetFixture f;
        const auto id = f.reserve("one").id;
        Raw raw(f.f.temp.path());
        raw.exec("PRAGMA ignore_check_constraints=ON"); raw.exec(mutation);
        expect_error(ErrorCode::storage_failure, [&] { f.service.settle(id, bu::Outcome::success, "synthetic-outcome-proof"); });
        EXPECT_EQ(raw_scalar(raw, "SELECT reserved FROM budget_accounts WHERE scope=2 AND document='doc1'"), 1);
    }
    BudgetFixture f;
    Raw raw(f.f.temp.path());
    raw.exec("PRAGMA ignore_check_constraints=ON; UPDATE budget_accounts SET reserved=-1 WHERE scope=1");
    expect_error(ErrorCode::storage_failure, [&] { (void)f.reserve("bad"); });
}
void budget_concurrency(bool independent) {
    ApprovalFixture f;
    Settlement authority;
    auto config = budget_config(1, 1);
    bu::Service first(f.store, f.clock, authority, config);
    Store other_store(f.temp.path());
    bu::Service second(other_store, f.clock, authority, config);
    const auto policy = budget_policy();
    std::barrier start(4);
    std::atomic<int> wins{0}, exhausted{0}, failures{0};
    std::array<std::string, 4> ids;
    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) threads.emplace_back([&, i] {
        start.arrive_and_wait();
        try {
            ids[static_cast<std::size_t>(i)] = (independent && i % 2 ? second : first)
                .reserve(f.action, "req" + std::to_string(i), policy).id;
            ++wins;
        } catch (const bu::Error& e) { if (e.code() == bu::ErrorCode::exhausted) ++exhausted; else ++failures; }
        catch (...) { ++failures; }
    });
    for (auto& thread : threads) thread.join();
    EXPECT_EQ(wins.load(), 1); EXPECT_EQ(exhausted.load(), 3); EXPECT_EQ(failures.load(), 0);
    const auto it = std::find_if(ids.begin(), ids.end(), [](const auto& id) { return !id.empty(); });
    ASSERT_NE(it, ids.end());
    threads.clear();
    std::barrier settle_start(4);
    for (int i = 0; i < 4; ++i) threads.emplace_back([&, i] {
        settle_start.arrive_and_wait();
        try { (independent && i % 2 ? second : first).settle(*it, bu::Outcome::success, "synthetic-outcome-proof"); }
        catch (...) { ++failures; }
    });
    for (auto& thread : threads) thread.join();
    EXPECT_EQ(failures.load(), 0);
    EXPECT_EQ(first.document_balance("doc1").spent, 1);
    EXPECT_EQ(first.document_balance("doc1").reserved, 0);
    EXPECT_EQ(f.store.read_audit(*it).size(), 2U);
}
TEST(Budget, FinalUnitContentionOneStore) { budget_concurrency(false); }
TEST(Budget, FinalUnitContentionIndependentStores) { budget_concurrency(true); }
TEST(Budget, ConcurrentReleaseAndReservationRemainBounded) {
    ApprovalFixture f;
    Settlement authority;
    auto config = budget_config(1, 1);
    bu::Service first(f.store, f.clock, authority, config);
    Store second_store(f.temp.path());
    bu::Service second(second_store, f.clock, authority, config);
    const auto policy = budget_policy();
    const auto id = first.reserve(f.action, "first", policy).id;
    std::barrier start(2);
    std::atomic<int> result{0};
    std::thread release([&] {
        start.arrive_and_wait();
        try { first.settle(id, bu::Outcome::no_effect, "synthetic-outcome-proof"); }
        catch (...) { result = -1; }
    });
    std::thread reserve([&] {
        start.arrive_and_wait();
        try { (void)second.reserve(f.action, "second", policy); if (result != -1) result = 1; }
        catch (const bu::Error& e) { if (e.code() != bu::ErrorCode::exhausted) result = -1; }
        catch (...) { result = -1; }
    });
    release.join(); reserve.join();
    EXPECT_GE(result.load(), 0);
    const auto balance = first.document_balance("doc1");
    EXPECT_EQ(balance.reserved, result == 1 ? 1 : 0);
    EXPECT_EQ(balance.spent, 0);
}
TEST(Budget, SettlementAuthorityMustBindIdOutcomeAndReconciliation) {
    struct Scoped final : bu::SettlementAuthority {
        std::string id;
        bool authorize(std::string_view proof, std::string_view reservation, bu::Outcome outcome, bool reconcile) const override {
            return proof == "review" && reservation == id && outcome == bu::Outcome::success && reconcile;
        }
    } authority;
    ApprovalFixture f;
    bu::Service service(f.store, f.clock, authority, budget_config());
    const auto id = service.reserve(f.action, "one", budget_policy()).id;
    authority.id = id;
    budget_error(bu::ErrorCode::unauthorized_settlement, [&] { service.settle(id, bu::Outcome::success, "review"); });
    budget_error(bu::ErrorCode::unauthorized_settlement, [&] { service.reconcile(id, bu::Outcome::no_effect, "review"); });
    budget_error(bu::ErrorCode::unauthorized_settlement, [&] { service.reconcile(std::string(32, 'a'), bu::Outcome::success, "review"); });
    EXPECT_EQ(service.document_balance("doc1").reserved, 1);
}
void downgrade_synthetic_v2(Raw& raw) {
    raw.exec(synthetic_v5_downgrade().c_str());
    raw.exec("BEGIN; DROP TABLE dispatch_intents; DROP TABLE reservations; DROP TABLE budget_accounts; DROP TABLE budget_config;"
             "DROP INDEX audit_correlation; ALTER TABLE audit_events RENAME TO old_audit;"
             "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
             "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
             "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
             "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
             "(kind=3 AND outcome IN (5,6,7)) OR (kind=4 AND outcome=8))) STRICT;"
             "INSERT INTO audit_events SELECT * FROM old_audit; DROP TABLE old_audit;"
             "CREATE INDEX audit_correlation ON audit_events(correlation,sequence); PRAGMA user_version=2; COMMIT");
}
TEST(Budget, MigratesV2PreservingApprovalsReplayAuditAndClock) {
    Temporary temp;
    TestClock clock;
    Authority authority;
    const auto policy = approval_policy();
    const auto action = write_action();
    std::string consumed, pending;
    std::int64_t sequence = 0;
    {
        Store store(temp.path());
        ap::Service approvals(store, clock, authority);
        consumed = approvals.request(action, "old", policy, 100);
        approvals.decide(consumed, true, "synthetic-human-proof");
        approvals.consume(consumed, "old", action, policy);
        sequence = store.read_audit(consumed).at(0).sequence;
        pending = approvals.request(action, "pending", policy, 100);
        auto tx = store.begin(); tx.put_state("baseline", "preserved"); tx.commit();
    }
    { Raw raw(temp.path()); downgrade_synthetic_v2(raw); }
    Store migrated(temp.path());
    EXPECT_EQ(migrated.get_state("baseline"), std::optional<std::string>("preserved"));
    EXPECT_EQ(migrated.read_audit(consumed).at(0).sequence, sequence);
    ap::Service approvals(migrated, clock, authority);
    approval_error(ap::ErrorCode::replay, [&] { approvals.consume(consumed, "old", action, policy); });
    clock.time = 999;
    approval_error(ap::ErrorCode::clock_rollback, [&] { approvals.decide(pending, true, "synthetic-human-proof"); });
    clock.time = 1000;
    approvals.decide(pending, true, "synthetic-human-proof");
    Settlement settlement;
    bu::Service budgets(migrated, clock, settlement, budget_config());
    (void)budgets.reserve(action, "pending", policy, pending);
    Store reopened(temp.path());
    EXPECT_EQ(reopened.read_audit(pending).size(), 1U);
}
TEST(Budget, FailedV2MigrationLeavesOriginalIntact) {
    Temporary temp;
    { Store store(temp.path()); auto tx = store.begin(); tx.put_state("baseline", "preserved");
      tx.append_audit(decision()); tx.commit(); }
    {
        Raw raw(temp.path()); downgrade_synthetic_v2(raw);
        raw.exec("PRAGMA ignore_check_constraints=ON; UPDATE audit_events SET kind=99");
    }
    expect_error(ErrorCode::constraint, [&] { Store store(temp.path()); });
    Raw raw(temp.path());
    EXPECT_EQ(raw_scalar(raw, "PRAGMA user_version"), 2);
    EXPECT_EQ(raw_scalar(raw, "SELECT kind FROM audit_events"), 99);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM state_records WHERE key='baseline'"), 1);
    EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM sqlite_schema WHERE name='budget_accounts'"), 0);
}
TEST(Budget, InRangeInconsistentBalancesRejectReservationAndSettlementAfterReopen) {
    for (const auto mutation : {
            "UPDATE budget_accounts SET reserved=0 WHERE scope=1",
            "UPDATE budget_accounts SET reserved=0 WHERE scope=2 AND document='doc1'",
            "UPDATE budget_accounts SET spent=1 WHERE scope=1",
            "UPDATE budget_accounts SET spent=1 WHERE scope=2 AND document='doc1'",
            "UPDATE budget_accounts SET reserved=0 WHERE scope=2 AND document='doc1';"
            "UPDATE budget_accounts SET reserved=0 WHERE scope=1"}) {
        BudgetFixture f;
        const auto id = f.reserve("one").id;
        f.service.settle(id, bu::Outcome::uncertain, "synthetic-outcome-proof");
        { Raw raw(f.f.temp.path()); raw.exec(mutation); }
        expect_error(ErrorCode::storage_failure, [&] { (void)f.reserve("two"); });
        expect_error(ErrorCode::storage_failure, [&] { f.service.reconcile(id, bu::Outcome::success, "synthetic-outcome-proof"); });
        Store reopened(f.f.temp.path());
        bu::Service service(reopened, f.f.clock, f.authority, budget_config());
        expect_error(ErrorCode::storage_failure, [&] { (void)service.reserve(f.f.action, "two", f.policy); });
        expect_error(ErrorCode::storage_failure, [&] { service.reconcile(id, bu::Outcome::success, "synthetic-outcome-proof"); });
        EXPECT_EQ(reopened.read_audit(id).size(), 2U);
    }
}
TEST(Budget, HealthyLedgerCountsSuccessUncertainAndNoEffect) {
    ApprovalFixture f;
    Settlement authority;
    bu::Service service(f.store, f.clock, authority, budget_config(5, 5));
    const auto policy = budget_policy();
    const auto a = service.reserve(f.action, "a", policy);
    const auto b = service.reserve(f.action, "b", policy);
    const auto c = service.reserve(f.action, "c", policy);
    service.settle(a.id, bu::Outcome::success, "synthetic-outcome-proof");
    service.settle(b.id, bu::Outcome::uncertain, "synthetic-outcome-proof");
    service.settle(c.id, bu::Outcome::no_effect, "synthetic-outcome-proof");
    for (const auto balance : {service.document_balance("doc1"), service.principal_balance({"local", "agent"})}) {
        EXPECT_EQ(balance.spent, 1);
        EXPECT_EQ(balance.reserved, 1);
    }
    service.reconcile(b.id, bu::Outcome::success, "synthetic-outcome-proof");
    EXPECT_EQ(service.document_balance("doc1").spent, 2);
    EXPECT_EQ(service.document_balance("doc1").reserved, 0);
}
TEST(Budget, SettlementCommitBusyRollsBackAndRequiresExplicitRetry) {
    BudgetFixture f;
    const auto id = f.reserve("one").id;
    Raw reader(f.f.temp.path());
    reader.exec("BEGIN; SELECT state FROM reservations");
    expect_error(ErrorCode::commit_uncertain, [&] { f.service.settle(id, bu::Outcome::success, "synthetic-outcome-proof"); });
    reader.exec("ROLLBACK");
    EXPECT_EQ(raw_scalar(reader, "SELECT state FROM reservations"), 1);
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 1);
    EXPECT_EQ(f.service.document_balance("doc1").spent, 0);
    EXPECT_EQ(f.f.store.read_audit(id).size(), 1U);
    f.service.settle(id, bu::Outcome::success, "synthetic-outcome-proof");
    f.service.settle(id, bu::Outcome::success, "synthetic-outcome-proof");
    EXPECT_EQ(f.f.store.read_audit(id).size(), 2U);
    EXPECT_EQ(f.service.document_balance("doc1").spent, 1);
}
TEST(Budget, ReconciliationCommitBusyRetainsUncertainHold) {
    BudgetFixture f;
    const auto id = f.reserve("one").id;
    f.service.settle(id, bu::Outcome::uncertain, "synthetic-outcome-proof");
    Raw reader(f.f.temp.path());
    reader.exec("BEGIN; SELECT state FROM reservations");
    expect_error(ErrorCode::commit_uncertain, [&] { f.service.reconcile(id, bu::Outcome::no_effect, "synthetic-outcome-proof"); });
    reader.exec("ROLLBACK");
    EXPECT_EQ(raw_scalar(reader, "SELECT state FROM reservations"), 4);
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 1);
    EXPECT_EQ(f.f.store.read_audit(id).size(), 2U);
    f.service.reconcile(id, bu::Outcome::no_effect, "synthetic-outcome-proof");
    f.service.reconcile(id, bu::Outcome::no_effect, "synthetic-outcome-proof");
    EXPECT_EQ(f.service.document_balance("doc1").reserved, 0);
    EXPECT_EQ(f.f.store.read_audit(id).size(), 3U);
}
void test_seal(sqlite3_context* ctx, int argc, sqlite3_value** values) {
    if (argc != 7) { sqlite3_result_error(ctx, "arguments", -1); return; }
    try {
        std::string encoded;
        auto field = [&](std::string_view value) {
            const auto n = static_cast<std::uint32_t>(value.size());
            for (int shift = 24; shift >= 0; shift -= 8)
                encoded.push_back(static_cast<char>((n >> shift) & 255U));
            encoded.append(value);
        };
        field("agentguard-reservation-v1");
        for (int i = 0; i < 6; ++i) {
            const auto* bytes = static_cast<const char*>(sqlite3_value_blob(values[i]));
            const int size = sqlite3_value_bytes(values[i]);
            if (!bytes || size <= 0) { sqlite3_result_error(ctx, "empty", -1); return; }
            field({bytes, static_cast<std::size_t>(size)});
        }
        field(std::to_string(sqlite3_value_int64(values[6])));
        std::array<unsigned char, 32> hash{};
        unsigned int size = 0;
        if (EVP_Digest(encoded.data(), encoded.size(), hash.data(), &size, EVP_sha256(), nullptr) != 1 || size != 32) {
            sqlite3_result_error(ctx, "hash", -1); return;
        }
        sqlite3_result_blob(ctx, hash.data(), 32, SQLITE_TRANSIENT);
    } catch (...) { sqlite3_result_error(ctx, "fixture", -1); }
}
TEST(Budget, FullValidLedgerMigratesIndexesAndValidatesAtCapacity) {
    ApprovalFixture f;
    Settlement authority;
    const auto config = budget_config(10000, 10000);
    bu::Service service(f.store, f.clock, authority, config);
    const auto policy = budget_policy();
    const auto original = service.reserve(f.action, "original", policy).id;
    {
        Raw raw(f.temp.path());
        raw.exec(synthetic_v5_downgrade().c_str());
        ASSERT_EQ(sqlite3_create_function_v2(raw.db, "test_seal", 7, SQLITE_UTF8 | SQLITE_DETERMINISTIC,
                                             nullptr, test_seal, nullptr, nullptr, nullptr), SQLITE_OK);
        raw.exec("BEGIN;"
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<9999) "
            "INSERT INTO approval_requests SELECT 'local','agent',printf('seed%d',x),digest,1 "
            "FROM n CROSS JOIN (SELECT digest FROM reservations WHERE issuer='local' AND subject='agent' AND request_id='original');"
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<9999) "
            "INSERT INTO reservations SELECT printf('%032x',x),'local','agent',printf('seed%d',x),digest,'doc1',1,1000,"
            "test_seal(printf('%032x',x),'local','agent',printf('seed%d',x),digest,'doc1',1000) "
            "FROM n CROSS JOIN (SELECT digest FROM reservations WHERE issuer='local' AND subject='agent' AND request_id='original');"
            "INSERT INTO audit_events(correlation,kind,outcome,timestamp_ms) "
            "SELECT id,5,9,1000 FROM reservations WHERE request_id LIKE 'seed%';"
            "UPDATE budget_accounts SET reserved=10000 WHERE scope=1 AND subject='agent';"
            "UPDATE budget_accounts SET reserved=10000 WHERE scope=2 AND document='doc1';"
            "DROP TABLE dispatch_intents; DROP INDEX reservation_principal; DROP INDEX reservation_document; PRAGMA user_version=3; COMMIT");
    }
    Store migrated(f.temp.path());
    bu::Service again(migrated, f.clock, authority, config);
    EXPECT_EQ(again.document_balance("doc1").reserved, 10000);
    budget_error(bu::ErrorCode::exhausted, [&] { (void)again.reserve(f.action, "extra", policy); });
    again.settle(original, bu::Outcome::success, "synthetic-outcome-proof");
    EXPECT_EQ(again.principal_balance({"local", "agent"}).spent, 1);
    EXPECT_EQ(again.document_balance("doc1").reserved, 9999);
}
TEST(Budget, MigrationRejectsEventsInvalidInTheirSourceVersion) {
    for (int version : {1, 2}) {
        Temporary temp;
        {
            Raw raw(temp.path());
            create_v1(raw);
            if (version == 2) {
                { Store upgraded(temp.path()); }
                downgrade_synthetic_v2(raw);
            }
            raw.exec("WITH RECURSIVE n(x) AS (SELECT 2 UNION ALL SELECT x+1 FROM n WHERE x<800) "
                     "INSERT INTO audit_events SELECT x,'00112233445566778899aabbccddeeff',1,1,x FROM n;"
                     "PRAGMA ignore_check_constraints=ON");
            raw.exec(version == 1 ? "UPDATE audit_events SET kind=4,outcome=8 WHERE sequence=800"
                                  : "UPDATE audit_events SET kind=5,outcome=9 WHERE sequence=800");
        }
        expect_error(ErrorCode::constraint, [&] { Store store(temp.path()); });
        Raw raw(temp.path());
        EXPECT_EQ(raw_scalar(raw, "PRAGMA user_version"), version);
        EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM audit_events"), 800);
        EXPECT_EQ(raw_scalar(raw, "SELECT kind FROM audit_events WHERE sequence=800"), version == 1 ? 4 : 5);
        EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM sqlite_schema WHERE name='budget_accounts'"), 0);
        EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM sqlite_schema WHERE name='audit_correlation'"), 1);
    }
}
TEST(Budget, MigrationRejectsNonpositiveSequenceAndInvalidAuditFields) {
    for (const auto mutation : {"UPDATE audit_events SET sequence=0",
                                 "UPDATE audit_events SET timestamp_ms=0",
                                 "UPDATE audit_events SET correlation='invalid'"}) {
        Temporary temp;
        { Raw raw(temp.path()); create_v1(raw); raw.exec("PRAGMA ignore_check_constraints=ON"); raw.exec(mutation); }
        expect_error(ErrorCode::constraint, [&] { Store store(temp.path()); });
        Raw raw(temp.path());
        EXPECT_EQ(raw_scalar(raw, "PRAGMA user_version"), 1);
        EXPECT_EQ(raw_scalar(raw, "SELECT count(*) FROM audit_events"), 1);
    }
}
}  // namespace
