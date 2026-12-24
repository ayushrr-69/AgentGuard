#include "agentguard/storage.hpp"

#include <gtest/gtest.h>
#include <sqlite3.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <random>
#include <thread>

namespace {
using namespace agentguard::storage;
const std::string correlation = "00112233445566778899aabbccddeeff";
AuditEvent decision() { return {correlation, AuditKind::decision, AuditOutcome::allowed, 123}; }

struct Temporary {
    std::filesystem::path directory;
    Temporary() {
        std::random_device random;
        for (int i = 0; i < 100; ++i) {
            directory = std::filesystem::temp_directory_path() / ("agentguard-storage-" + std::to_string(random()));
            if (std::filesystem::create_directory(directory)) return;
        }
        throw std::runtime_error("cannot create synthetic directory");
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
    auto tx = store.begin();
    tx.put_state("before", "value");
    expect_error(ErrorCode::invalid_input, [&] { tx.put_state("key", std::string(max_state_value + 1, 'x')); });
    expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    EXPECT_FALSE(store.get_state("before"));
}
TEST(Storage, AuditRejectsSecretsAndInvalidTransitions) {
    Temporary temp;
    Store store(temp.path());
    auto tx = store.begin();
    auto event = decision();
    event.correlation = std::string(64, 'a');
    expect_error(ErrorCode::invalid_input, [&] { tx.append_audit(event); });
    expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    auto second = store.begin();
    event = decision();
    event.outcome = AuditOutcome::succeeded;
    expect_error(ErrorCode::invalid_input, [&] { second.append_audit(event); });
    expect_error(ErrorCode::transaction_failed, [&] { second.commit(); });
    EXPECT_TRUE(store.read_audit(correlation).empty());
}
TEST(Storage, AuditFailureRollsBackStateEvenIfCaught) {
    Temporary temp;
    Store store(temp.path());
    Raw raw(temp.path());
    raw.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'synthetic'); END");
    auto tx = store.begin();
    tx.put_state("before", "value");
    expect_error(ErrorCode::audit_write_failed, [&] { tx.append_audit(decision()); });
    expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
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
    auto tx = store.begin();
    tx.append_audit(decision());
    tx.append_audit({correlation, AuditKind::dispatch_intent, AuditOutcome::pending, 124});
    tx.append_audit({correlation, AuditKind::execution_result, AuditOutcome::uncertain, 125});
    tx.commit();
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
    auto tx = store.begin();
    tx.put_state("synthetic", payload);
    auto event = decision();
    event.correlation = credential;
    expect_error(ErrorCode::invalid_input, [&] { tx.append_audit(event); });
    expect_error(ErrorCode::transaction_failed, [&] { tx.commit(); });
    auto valid = store.begin();
    valid.append_audit(decision());
    valid.commit();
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
}  // namespace
