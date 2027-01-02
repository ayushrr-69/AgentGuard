#include "../examples/durable_synthetic.hpp"
#include "storage_legacy_fixture.hpp"
#include "agentguard/local_transport.hpp"
#include <gtest/gtest.h>
#include <sqlite3.h>
#include <barrier>
#include <array>
#include <csignal>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <algorithm>
#include <chrono>
#include <iostream>

namespace {
using namespace synthetic;
struct Raw {
    sqlite3* db = nullptr;
    explicit Raw(const std::string& path) {
        if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) throw std::runtime_error("open failed");
    }
    ~Raw() { sqlite3_close(db); }
    void exec(const char* sql) {
        if (sqlite3_exec(db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) throw std::runtime_error("SQL failed");
    }
    int number(const char* sql) {
        int result = -1;
        auto callback = [](void* p, int, char** values, char**) {
            *static_cast<int*>(p) = std::stoi(values[0]); return 0;
        };
        if (sqlite3_exec(db, sql, callback, &result, nullptr) != SQLITE_OK) throw std::runtime_error("query failed");
        return result;
    }
};
std::string db(const Directory& d) { return d.path + "/ledger.db"; }
std::string write(std::string id, std::string payload = "changed", std::string doc = "doc1", std::string approval = {}) {
    return request("document.write", doc, id, payload, approval);
}
TEST(DurableValidation, RejectsForgedMalformedAndUnsupportedRequestsWithoutDispatch) {
    Directory dir; Host host(dir.path);
    const auto valid = write("one");
    EXPECT_EQ(host.gateway->handle("bad", valid).outcome, O::authentication_rejected);
    for (const auto& json : {
        std::string(R"({"tool":"document.read","arguments":{"document_id":"doc1"},"request_id":"a","subject":"agent"})"),
        std::string(R"({"tool":"document.read","arguments":{"document_id":"doc1","document_id":"doc2"},"request_id":"a"})"),
        request("document.read", "../doc1", "a"), request("document.read", "doc1", "bad id"),
        request("document.read", "doc1", std::string(65, 'x')), write("large", std::string(65537, 'x')),
        write("bad", "x", "doc1", "not-an-id"), std::string("{")})
        EXPECT_EQ(host.call(json).outcome, O::request_invalid);
    EXPECT_EQ(host.call(request("email.send", "doc1", "email")).outcome, O::tool_unsupported);
    EXPECT_EQ(host.executor->calls, 0U);
}
TEST(DurableFlow, ReadsWritesDenialsAndScopedStatus) {
    Directory dir; Host host(dir.path);
    EXPECT_EQ(host.call(request("document.read", "doc1", "read")).content, "original doc1");
    EXPECT_EQ(host.call(write("write", "new bytes")).outcome, O::execution_succeeded);
    EXPECT_EQ(content(dir.path, "doc1"), "new bytes");
    EXPECT_EQ(host.call(write("deny", "bad", "blocked")).outcome, O::policy_denied);
    EXPECT_EQ(content(dir.path, "blocked"), "original blocked");
    EXPECT_EQ(host.call(write("write", "new bytes")).outcome, O::replay_rejected);
    EXPECT_EQ(host.call(write("write", "different")).outcome, O::replay_rejected);
    EXPECT_FALSE(host.gateway->status("bad", "write"));
    EXPECT_EQ(host.executor->calls, 2U);
    auto status = host.gateway->status(host.credential, "write");
    ASSERT_TRUE(status);
    EXPECT_EQ(status->state, durable::State::success);
    EXPECT_EQ(host.store.read_audit(status->intent).size(), 3U);
}
TEST(DurableApproval, ExactBindingExpirationAndSingleConsumption) {
    Directory dir; Host host(dir.path);
    auto pending = host.call(write("review", "approved", "doc2"));
    ASSERT_EQ(pending.outcome, O::approval_required);
    ASSERT_FALSE(pending.approval_reference.empty());
    EXPECT_EQ(host.budgets.document_balance("doc2").reserved, 0);
    EXPECT_EQ(host.executor->calls, 0U);
    host.approvals.decide(pending.approval_reference, true, "approve-" + pending.approval_reference);
    EXPECT_NE(host.call(write("review", "substituted", "doc2", pending.approval_reference)).outcome, O::execution_succeeded);
    auto approved = write("review", "approved", "doc2", pending.approval_reference);
    EXPECT_EQ(host.call(approved).outcome, O::execution_succeeded);
    EXPECT_EQ(host.call(approved).outcome, O::replay_rejected);
    EXPECT_EQ(content(dir.path, "doc2"), "approved");
    EXPECT_EQ(host.executor->calls, 1U);
    auto expired = host.call(request("document.read", "doc2", "expired"));
    host.approvals.decide(expired.approval_reference, true, "approve-" + expired.approval_reference);
    host.clock.time = 301001;
    EXPECT_NE(host.call(request("document.read", "doc2", "expired", {}, expired.approval_reference)).outcome, O::execution_succeeded);
    EXPECT_EQ(host.executor->calls, 1U);
}
TEST(DurableStorage, DoesNotPersistCredentialsProofsOrDocumentPayloads) {
    Directory dir;
    std::string credential, proof;
    const std::string payload = "unique-sensitive-synthetic-payload-01928";
    {
        Host host(dir.path);
        credential = host.credential;
        auto pending = host.call(write("private", payload, "doc2"));
        ASSERT_EQ(pending.outcome, O::approval_required);
        proof = "approve-" + pending.approval_reference;
        host.approvals.decide(pending.approval_reference, true, proof);
        EXPECT_EQ(host.call(write("private", payload, "doc2", pending.approval_reference)).outcome,
                  O::execution_succeeded);
    }
    std::ifstream in(db(dir), std::ios::binary);
    ASSERT_TRUE(in);
    const std::string bytes{std::istreambuf_iterator<char>(in), {}};
    EXPECT_EQ(bytes.find(credential), std::string::npos);
    EXPECT_EQ(bytes.find(proof), std::string::npos);
    EXPECT_EQ(bytes.find(payload), std::string::npos);
}
TEST(DurableFlow, BudgetExhaustionAndDataControl) {
    Directory dir;
    { Host host(dir.path, 1);
      EXPECT_EQ(host.call(write("one")).outcome, O::execution_succeeded);
      EXPECT_EQ(host.call(write("two", "bad")).outcome, O::budget_rejected);
      EXPECT_EQ(content(dir.path, "doc1"), "changed");
      EXPECT_EQ(host.executor->calls, 1U); }
}
TEST(DurableFlow, DataControlRejectsOtherwiseAllowedDocument) {
    Directory dir; Host host(dir.path, 10, {}, false);
    EXPECT_EQ(host.call(write("blocked-data")).outcome, O::request_invalid);
    EXPECT_EQ(host.executor->calls, 0U);
    EXPECT_EQ(content(dir.path, "doc1"), "original doc1");
    EXPECT_EQ(host.budgets.document_balance("doc1").reserved, 0);
}
TEST(DurableFlow, DisallowedApprovalDoesNotCreateBindingsOrReservations) {
    Directory dir; Host host(dir.path, 10, {}, false);
    Raw raw(db(dir));
    EXPECT_EQ(host.call(write("review", "data", "doc2")).outcome, O::request_invalid);
    EXPECT_EQ(host.executor->calls, 0U);
    for (auto sql : {"SELECT count(*) FROM approvals", "SELECT count(*) FROM approval_requests",
                     "SELECT count(*) FROM reservations", "SELECT count(*) FROM audit_events"})
        EXPECT_EQ(raw.number(sql), 0);
}
TEST(DurableAudit, DenialsAndPendingApprovalsAreDurableAndDeduplicated) {
    Directory dir; Host host(dir.path); Raw raw(db(dir));
    auto denied = write("deny", "forbidden", "blocked");
    EXPECT_EQ(host.call(denied).outcome, O::policy_denied);
    EXPECT_EQ(host.call(denied).outcome, O::policy_denied);
    auto pending = host.call(write("review", "private", "doc2"));
    ASSERT_EQ(pending.outcome, O::approval_required);
    EXPECT_EQ(host.call(write("review", "private", "doc2")).approval_reference, pending.approval_reference);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=1 AND outcome=2"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=1 AND outcome=3"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM approvals"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM reservations"), 0);
    EXPECT_EQ(host.gateway->handle("invalid", denied).outcome, O::authentication_rejected);
    EXPECT_EQ(host.call("{").outcome, O::request_invalid);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events"), 2);
    EXPECT_EQ(host.executor->calls, 0U);
}
TEST(DurableAudit, AdmissionAuditFailureRollsBackApprovalAndDenial) {
    Directory dir; Host host(dir.path); Raw raw(db(dir));
    raw.exec("CREATE TRIGGER fail BEFORE INSERT ON audit_events WHEN NEW.kind=1 BEGIN SELECT RAISE(ABORT,'test'); END");
    EXPECT_EQ(host.call(write("review", "private", "doc2")).outcome, O::internal_failure);
    EXPECT_EQ(host.call(write("deny", "private", "blocked")).outcome, O::internal_failure);
    EXPECT_EQ(raw.number("SELECT count(*) FROM approvals"), 0);
    EXPECT_EQ(raw.number("SELECT count(*) FROM approval_requests"), 0);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events"), 0);
    EXPECT_EQ(host.executor->calls, 0U);
}
TEST(DurableAudit, AdmissionCapacityFailsClosed) {
    Directory dir; Host host(dir.path); Raw raw(db(dir));
    raw.exec("INSERT INTO audit_events VALUES(1000000,'00112233445566778899aabbccddeeff',1,1,1000)");
    EXPECT_EQ(host.call(write("review", "private", "doc2")).outcome, O::internal_failure);
    EXPECT_EQ(host.call(write("deny", "private", "blocked")).outcome, O::internal_failure);
    EXPECT_EQ(raw.number("SELECT count(*) FROM approvals"), 0);
    EXPECT_EQ(raw.number("SELECT count(*) FROM approval_requests"), 0);
    EXPECT_EQ(host.executor->calls, 0U);
}
TEST(DurableAtomicity, RequiredWritesRollbackBeforeDispatch) {
    for (const auto* trigger : {
        "CREATE TRIGGER fail BEFORE INSERT ON audit_events WHEN NEW.kind=2 BEGIN SELECT RAISE(ABORT,'test'); END",
        "CREATE TRIGGER fail BEFORE INSERT ON dispatch_intents BEGIN SELECT RAISE(ABORT,'test'); END",
        "CREATE TRIGGER fail BEFORE UPDATE ON budget_accounts BEGIN SELECT RAISE(ABORT,'test'); END"}) {
        Directory dir; Host host(dir.path); Raw raw(db(dir)); raw.exec(trigger);
        EXPECT_NE(host.call(write("one")).outcome, O::execution_succeeded);
        EXPECT_EQ(host.executor->calls, 0U);
        EXPECT_EQ(raw.number("SELECT count(*) FROM dispatch_intents"), 0);
        EXPECT_EQ(raw.number("SELECT count(*) FROM reservations"), 0);
        EXPECT_EQ(raw.number("SELECT count(*) FROM approval_requests"), 0);
        EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events"), 0);
        EXPECT_EQ(host.budgets.document_balance("doc1").reserved, 0);
        EXPECT_EQ(content(dir.path, "doc1"), "original doc1");
    }
}
TEST(DurableAtomicity, ApprovalConsumptionFailureRollsBackClaimAndBudgets) {
    Directory dir; Host host(dir.path);
    auto p = host.call(write("review", "new", "doc2"));
    host.approvals.decide(p.approval_reference, true, "approve-" + p.approval_reference);
    Raw raw(db(dir));
    raw.exec("CREATE TRIGGER fail BEFORE UPDATE ON approvals WHEN NEW.state=5 BEGIN SELECT RAISE(ABORT,'test'); END");
    auto req = write("review", "new", "doc2", p.approval_reference);
    EXPECT_NE(host.call(req).outcome, O::execution_succeeded);
    EXPECT_EQ(host.executor->calls, 0U);
    EXPECT_EQ(host.budgets.document_balance("doc2").reserved, 0);
    raw.exec("DROP TRIGGER fail");
    EXPECT_EQ(host.call(req).outcome, O::execution_succeeded);
}
TEST(DurableAtomicity, RealAuthorizationCommitContentionDoesNotDispatch) {
    Directory dir; Raw reader(db(dir));
    auto hook = std::make_shared<Hook>([&](durable::Checkpoint p) {
        if (p == durable::Checkpoint::before_authorization_commit)
            reader.exec("BEGIN; SELECT count(*) FROM audit_events");
    });
    Host host(dir.path, 10, hook);
    EXPECT_NE(host.call(write("busy")).outcome, O::execution_succeeded);
    reader.exec("ROLLBACK");
    EXPECT_EQ(host.executor->calls, 0U);
    EXPECT_FALSE(host.gateway->status(host.credential, "busy"));
    EXPECT_EQ(content(dir.path, "doc1"), "original doc1");
}
TEST(DurableSettlement, NoEffectUncertaintyAndExceptionsRetainCorrectAccounting) {
    Directory dir; Host host(dir.path);
    host.executor->mode = 1;
    EXPECT_EQ(host.call(write("noeffect")).outcome, O::execution_failed_no_effect);
    EXPECT_EQ(host.budgets.document_balance("doc1").reserved, 0);
    host.executor->mode = 2;
    auto read = host.call(request("document.read", "doc1", "uncertain"));
    EXPECT_EQ(read.outcome, O::execution_uncertain);
    EXPECT_TRUE(read.content.empty());
    host.executor->mode = 3;
    EXPECT_EQ(host.call(write("exception")).outcome, O::execution_uncertain);
    EXPECT_EQ(content(dir.path, "doc1"), "changed");
    EXPECT_EQ(host.budgets.document_balance("doc1").reserved, 2);
    EXPECT_EQ(host.call(write("exception")).outcome, O::replay_rejected);
    EXPECT_EQ(host.executor->calls, 3U);
}
TEST(DurableSettlement, ResultAuditAndSettlementFailuresNeverExposeReadOrRetry) {
    for (auto trigger : {
        "CREATE TRIGGER fail BEFORE INSERT ON audit_events WHEN NEW.kind=3 BEGIN SELECT RAISE(ABORT,'test'); END",
        "CREATE TRIGGER fail BEFORE INSERT ON audit_events WHEN NEW.kind=6 BEGIN SELECT RAISE(ABORT,'test'); END"}) {
        Directory dir; Host host(dir.path); Raw raw(db(dir)); raw.exec(trigger);
        auto result = host.call(request("document.read", "doc1", "read"));
        EXPECT_EQ(result.outcome, O::execution_uncertain);
        EXPECT_TRUE(result.content.empty());
        auto status = host.gateway->status(host.credential, "read");
        ASSERT_TRUE(status); EXPECT_EQ(status->state, durable::State::pending);
        EXPECT_EQ(host.budgets.document_balance("doc1").reserved, 1);
        EXPECT_EQ(host.call(request("document.read", "doc1", "read")).outcome, O::replay_rejected);
        EXPECT_EQ(host.executor->calls, 1U);
    }
}
TEST(DurableSettlement, RealOutcomeCommitContentionLeavesPending) {
    Directory dir; Raw reader(db(dir));
    auto hook = std::make_shared<Hook>([&](durable::Checkpoint p) {
        if (p == durable::Checkpoint::after_execution) reader.exec("BEGIN; SELECT count(*) FROM audit_events");
    });
    Host host(dir.path, 10, hook);
    auto result = host.call(write("busy"));
    reader.exec("ROLLBACK");
    EXPECT_EQ(result.outcome, O::execution_uncertain);
    EXPECT_EQ(content(dir.path, "doc1"), "changed");
    auto status = host.gateway->status(host.credential, "busy");
    ASSERT_TRUE(status); EXPECT_EQ(status->state, durable::State::pending);
    EXPECT_EQ(host.budgets.document_balance("doc1").reserved, 1);
    EXPECT_EQ(host.executor->calls, 1U);
}
TEST(DurableRecovery, ExclusiveOwnershipAndTrustedReconciliation) {
    Directory dir; Host host(dir.path);
    host.executor->mode = 2;
    EXPECT_EQ(host.call(write("uncertain")).outcome, O::execution_uncertain);
    auto status = host.gateway->status(host.credential, "uncertain");
    ASSERT_TRUE(status);
    EXPECT_THROW((durable::Recovery(host.store, host.budgets)), std::runtime_error);
    host.stop();
    durable::Recovery recovery(host.store, host.budgets);
    EXPECT_EQ(recovery.unresolved().size(), 1U);
    EXPECT_EQ(recovery.unresolved().size(), 1U);
    EXPECT_THROW(recovery.reconcile(status->intent, budget::Outcome::success, "wrong"), budget::Error);
    auto proof = status->reservation + "-2";
    recovery.reconcile(status->intent, budget::Outcome::success, proof);
    EXPECT_TRUE(recovery.unresolved().empty());
    recovery.reconcile(status->intent, budget::Outcome::success, proof);
    EXPECT_THROW(recovery.reconcile(status->intent, budget::Outcome::no_effect, status->reservation + "-3"), budget::Error);
    EXPECT_EQ(host.executor->calls, 1U);
    EXPECT_EQ(host.budgets.document_balance("doc1").spent, 1);
}
TEST(DurableConcurrency, SingleClaimAndFinalBudgetUnitAcrossThreads) {
    for (bool same : {false, true}) {
        Directory dir; Host host(dir.path, 1);
        constexpr int count = 8;
        std::barrier start(count);
        std::atomic<int> success{0};
        std::vector<std::thread> threads;
        for (int i = 0; i < count; ++i) threads.emplace_back([&, i] {
            start.arrive_and_wait();
            if (host.call(write(same ? "shared" : "id" + std::to_string(i))).outcome == O::execution_succeeded) ++success;
        });
        for (auto& thread : threads) thread.join();
        EXPECT_EQ(success, 1);
        EXPECT_EQ(host.executor->calls, 1U);
        EXPECT_EQ(host.budgets.document_balance("doc1").spent, 1);
    }
}
TEST(DurableConcurrency, ApprovedActionCanBeClaimedOnlyOnce) {
    Directory dir; Host host(dir.path);
    auto p = host.call(write("review", "new", "doc2"));
    host.approvals.decide(p.approval_reference, true, "approve-" + p.approval_reference);
    auto req = write("review", "new", "doc2", p.approval_reference);
    std::barrier start(8);
    std::atomic<int> success{0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) threads.emplace_back([&] {
        start.arrive_and_wait();
        if (host.call(req).outcome == O::execution_succeeded) ++success;
    });
    for (auto& t : threads) t.join();
    EXPECT_EQ(success, 1); EXPECT_EQ(host.executor->calls, 1U);
    EXPECT_EQ(content(dir.path, "doc2"), "new");
}
// Gateway hooks run synchronously on the calling thread. Each worker owns
// one slot and the test reads the slots only after joining all workers.
thread_local std::size_t diagnostic_worker = 0;
struct ConcurrentTrace final : durable::Hooks {
    mutable std::array<unsigned, 8> stages{};
    mutable std::array<std::optional<durable::StorageFailure>, 8> failures{};
    void storage_failed(const durable::StorageFailure& failure) const override {
        failures[diagnostic_worker] = failure;
    }
    void evaluated(const policy::Result&) const override {
        stages[diagnostic_worker] |= 1U;
    }
    void reached(durable::Checkpoint point) const override {
        stages[diagnostic_worker] |=
            2U << static_cast<unsigned>(point);
    }
};
const char* outcome_label(O outcome) {
    switch (outcome) {
    case O::authentication_rejected: return "authentication_rejected";
    case O::request_invalid: return "request_invalid";
    case O::tool_unsupported: return "tool_unsupported";
    case O::policy_denied: return "policy_denied";
    case O::approval_required: return "approval_required";
    case O::execution_succeeded: return "execution_succeeded";
    case O::execution_failed_no_effect: return "execution_failed_no_effect";
    case O::execution_uncertain: return "execution_uncertain";
    case O::internal_failure: return "internal_failure";
    case O::budget_rejected: return "budget_rejected";
    case O::replay_rejected: return "replay_rejected";
    }
    return "unknown";
}
TEST(DurableConcurrency, DistinctPayloadsStayAssociatedAndIndependentStoreCanInspect) {
    Directory dir; auto trace = std::make_shared<ConcurrentTrace>(); Host host(dir.path, 100, trace);
    host.store.enable_lock_diagnostics();
    storage::Store other(db(dir));
    std::barrier start(8);
    std::atomic<int> success{0};
    std::array<O, 8> outcomes{};
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i) threads.emplace_back([&, i] {
        diagnostic_worker = static_cast<std::size_t>(i);
        start.arrive_and_wait();
        const auto id = "request" + std::to_string(i);
        const auto payload = "payload" + std::to_string(i);
        const auto outcome = host.call(write(id, payload, i % 2 ? "doc1" : "doc2")).outcome;
        outcomes[static_cast<std::size_t>(i)] = outcome;
        if (outcome == O::execution_succeeded) ++success;
    });
    for (auto& t : threads) t.join();
    std::string observed;
    for (std::size_t i = 0; i < outcomes.size(); ++i) {
        if (!observed.empty()) observed += ",";
        observed += std::to_string(i) + ":" + outcome_label(outcomes[i]) + ":" + std::to_string(trace->stages[i]);
        const auto expected = i % 2 ? O::execution_succeeded : O::approval_required;
        EXPECT_EQ(outcomes[i], expected) << "worker=" << i << " outcome=" << outcome_label(outcomes[i])
            << " stage_mask=" << trace->stages[i]
            << (trace->failures[i] ? " storage_code=" + std::string(storage::to_string(trace->failures[i]->code)) +
                " phase=" + std::to_string(static_cast<int>(trace->failures[i]->phase)) +
                " sqlite=" + std::to_string(trace->failures[i]->sqlite_primary) +
                " local_lock_us=" + std::to_string(trace->failures[i]->local_lock_wait_us) +
                " phase_us=" + std::to_string(trace->failures[i]->phase_elapsed_us) +
                " transaction_us=" + std::to_string(trace->failures[i]->transaction_us) : "");
    }
    ::testing::Test::RecordProperty("worker_outcomes_and_stage_masks", observed);
    EXPECT_EQ(success, 4); // doc2 requires approval
    EXPECT_EQ(host.executor->calls, 4U);
    std::sort(host.executor->writes.begin(), host.executor->writes.end());
    const std::vector<std::pair<std::string, std::string>> expected{
        {"doc1", "payload1"}, {"doc1", "payload3"}, {"doc1", "payload5"}, {"doc1", "payload7"}};
    EXPECT_EQ(host.executor->writes, expected);
    EXPECT_TRUE(content(dir.path, "doc1").starts_with("payload"));
    EXPECT_EQ(content(dir.path, "doc2"), "original doc2");
    Raw raw(db(dir));
    EXPECT_EQ(raw.number("SELECT count(*) FROM dispatch_intents WHERE state=2"), 4);
    EXPECT_NO_THROW((void)other.get_state("inspection"));
    const auto d = host.store.lock_diagnostics();
    std::cout << "gateway_store acquisitions=" << d.acquisitions << " timeouts=" << d.timeouts
              << " max_wait_us=" << d.max_wait_us << " max_hold_us=" << d.max_hold_us
              << " begin_us=" << d.begin_us << " body_us=" << d.body_us
              << " commit_us=" << d.commit_us << " rollback_us=" << d.rollback_us
              << " sqlite_busy=" << d.sqlite_busy << " consecutive=" << d.consecutive_acquisitions << "\n";
}

TEST(StoreContention, HeldTransactionTimesOutAndReleases) {
    Directory dir; storage::Store store(db(dir)); store.enable_lock_diagnostics();
    std::atomic<unsigned> busy{0};
    {
        auto held = store.begin();
        auto wait = [&] {
            try { auto tx = store.begin(); }
            catch (const storage::Error& e) {
                if (e.code() == storage::ErrorCode::busy && e.sqlite_code() == 0) ++busy;
            }
        };
        std::thread first(wait), second(wait);
        first.join(); second.join();
        EXPECT_EQ(busy, 2U);
        held.commit();
    }
    { auto tx = store.begin(); tx.put_state("after", "ok"); tx.commit(); }
    EXPECT_EQ(store.get_state("after"), "ok");
    auto d = store.lock_diagnostics();
    EXPECT_EQ(d.timeouts, 2U);
    EXPECT_EQ(d.waiting, 0U);
    EXPECT_GE(d.max_hold_us, 200000U);
    const auto events = store.lock_events();
    ASSERT_LE(events.size(), 64U);
    EXPECT_EQ(std::count_if(events.begin(), events.end(), [](const auto& e) { return e.timed_out; }), 2);
    for (const auto& e : events) {
        EXPECT_GT(e.wait_start_us, 0U);
        if (!e.timed_out) {
            EXPECT_GE(e.acquired_us, e.wait_start_us);
            EXPECT_GE(e.released_us, e.acquired_us);
        }
    }
    std::cout << "store_held wait_max_us=" << d.max_wait_us << " hold_max_us=" << d.max_hold_us
              << " begin_us=" << d.begin_us << " body_us=" << d.body_us << " commit_us=" << d.commit_us << "\n";
}

TEST(StoreContention, QueuedContendersAndRepeatedAcquisitions) {
    Directory dir; storage::Store store(db(dir)); store.enable_lock_diagnostics();
    constexpr int contenders = 6, rounds = 3;
    std::vector<int> order;
    std::vector<std::thread> workers;
    bool queued = true;
    {
        auto held = store.begin();
        for (int i = 0; i < contenders; ++i) {
            workers.emplace_back([&, i] {
                try {
                    for (int n = 0; n < rounds; ++n) {
                        auto tx = store.begin();
                        // The Store lock serializes this test-only observation.
                        order.push_back(i);
                        tx.put_state("worker" + std::to_string(i), std::to_string(n));
                        tx.commit();
                    }
                } catch (const storage::Error&) {}
            });
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
            while (store.lock_diagnostics().waiting < static_cast<unsigned>(i + 1) &&
                   std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
            if (store.lock_diagnostics().waiting < static_cast<unsigned>(i + 1)) { queued = false; break; }
        }
        held.commit();
    }
    for (auto& t : workers) t.join();
    EXPECT_TRUE(queued);
    EXPECT_EQ(order.size(), static_cast<std::size_t>(contenders * rounds));
    if (order.size() >= contenders) {
        for (int i = 0; i < contenders; ++i) { EXPECT_EQ(order[static_cast<std::size_t>(i)], i); }
    }
    auto d = store.lock_diagnostics();
    std::cout << "store_queue order=";
    for (int i : order) std::cout << i;
    std::cout << " max_wait_us=" << d.max_wait_us << " max_hold_us=" << d.max_hold_us
              << " peak_waiters=" << d.peak_waiting << " consecutive=" << d.consecutive_acquisitions
              << " timeouts=" << d.timeouts << " body_us=" << d.body_us << " commit_us=" << d.commit_us << "\n";
    EXPECT_EQ(d.waiting, 0U);
}

TEST(StoreContention, RollbackAndIndependentSqliteBusyRemainDistinct) {
    Directory dir; storage::Store store(db(dir)); store.enable_lock_diagnostics();
    {
        auto tx = store.begin();
        tx.put_state("partial", "no");
        EXPECT_THROW(tx.put_state("", "bad"), storage::Error);
    }
    EXPECT_FALSE(store.get_state("partial"));
    Raw other(db(dir)); other.exec("BEGIN IMMEDIATE");
    try { auto tx = store.begin(); FAIL() << "expected SQLite busy"; }
    catch (const storage::Error& e) {
        EXPECT_EQ(e.code(), storage::ErrorCode::busy);
        EXPECT_EQ(e.sqlite_code(), SQLITE_BUSY);
        EXPECT_EQ(e.lock_wait_us(), 0);
    }
    other.exec("ROLLBACK");
    { auto tx = store.begin(); tx.put_state("recovered", "yes"); tx.commit(); }
    EXPECT_EQ(store.get_state("recovered"), "yes");
    const auto d = store.lock_diagnostics();
    EXPECT_EQ(d.timeouts, 0U);
    EXPECT_GE(d.sqlite_busy, 1U);
    EXPECT_GT(d.rollback_us, 0U);
    std::cout << "sqlite_busy=" << d.sqlite_busy << " begin_us=" << d.begin_us
              << " rollback_us=" << d.rollback_us << " local_timeouts=" << d.timeouts << "\n";
}
TEST(DurableConcurrency, IndependentStoreTransactionsShareReplayAndBudget) {
    Directory dir; Host host(dir.path, 2);
    storage::Store other(db(dir));
    budget::Service second(other, host.clock, host.settlement,
        {{{{"demo", "agent"}, 2}}, {{"doc1", 2}, {"doc2", 2}, {"blocked", 2}}, {"doc1", "doc2", "blocked"}});
    approval::Action action{{"demo", "agent"}, "document.write", "write", {{"document_id", "doc1"}},
        {{"document_id", "doc1"}, {"content", "same"}}, "demo-v1"};
    std::barrier start(2);
    std::atomic<int> claims{0};
    auto claim = [&](budget::Service& service) {
        start.arrive_and_wait();
        try { (void)service.reserve(action, "same", synthetic::policy()); ++claims; }
        catch (const budget::Error&) {}
    };
    std::thread a([&] { claim(host.budgets); }), b([&] { claim(second); });
    a.join(); b.join();
    EXPECT_EQ(claims, 1);
    EXPECT_EQ(second.document_balance("doc1").reserved, 1);
    EXPECT_EQ(host.call(write("same", "same")).outcome, O::replay_rejected);
    EXPECT_EQ(host.executor->calls, 0U);
}
TEST(DurableStorage, RejectsMalformedIntentAndBoundsRecoveryPages) {
    Directory dir; Host host(dir.path);
    host.executor->mode = 2;
    for (int i = 0; i < 4; ++i) EXPECT_EQ(host.call(write("r" + std::to_string(i))).outcome, O::execution_uncertain);
    auto status = host.gateway->status(host.credential, "r0");
    ASSERT_TRUE(status);
    host.stop();
    durable::Recovery recovery(host.store, host.budgets);
    auto first = recovery.unresolved({}, 2);
    ASSERT_EQ(first.size(), 2U);
    auto second = recovery.unresolved(first.back().intent, 2);
    ASSERT_EQ(second.size(), 2U);
    EXPECT_LT(first.back().intent, second.front().intent);
    EXPECT_THROW((void)recovery.unresolved("bad", 1), storage::Error);
    EXPECT_THROW((void)recovery.unresolved({}, 129), storage::Error);
    Raw raw(db(dir));
    raw.exec("UPDATE dispatch_intents SET state=2");
    EXPECT_THROW((void)recovery.reconcile(status->intent, budget::Outcome::success, status->reservation + "-2"), storage::Error);
}
TEST(DurableStorage, MigratesV4WithoutReinterpretingLegacyReservation) {
    Directory dir;
    std::string reservation;
    {
        Host host(dir.path);
        approval::Action action{{"demo", "agent"}, "document.write", "write", {{"document_id", "doc1"}},
            {{"document_id", "doc1"}, {"content", "legacy"}}, "demo-v1"};
        reservation = host.budgets.reserve(action, "legacy", synthetic::policy()).id;
    }
    {
        Raw raw(db(dir));
        raw.exec(synthetic_v5_downgrade().c_str());
        raw.exec("BEGIN; DROP TABLE dispatch_intents; PRAGMA user_version=4; COMMIT");
    }
    Host migrated(dir.path);
    Raw raw(db(dir));
    EXPECT_EQ(raw.number("PRAGMA user_version"), 7);
    EXPECT_EQ(raw.number("SELECT count(*) FROM dispatch_intents"), 0);
    EXPECT_EQ(migrated.budgets.document_balance("doc1").reserved, 1);
    EXPECT_EQ(migrated.store.read_audit(reservation).size(), 1U);
    EXPECT_EQ(migrated.call(write("legacy", "legacy")).outcome, O::replay_rejected);
}
TEST(DurableStorage, FailedMigrationLeavesV4Intact) {
    Directory dir;
    { Host host(dir.path); }
    Raw raw(db(dir));
    raw.exec(synthetic_v5_downgrade().c_str());
    raw.exec("BEGIN; DROP TABLE dispatch_intents; PRAGMA user_version=4; CREATE TABLE conflicting(x); COMMIT");
    EXPECT_THROW((storage::Store(db(dir))), storage::Error);
    EXPECT_EQ(raw.number("PRAGMA user_version"), 4);
    EXPECT_EQ(raw.number("SELECT count(*) FROM sqlite_schema WHERE name='dispatch_intents'"), 0);
}
TEST(DurableTransport, ProtectedOnlyAndPeerBound) {
    Directory dir; Host host(dir.path);
    const auto path = dir.path + "/gateway.sock";
    const auto uid = ::geteuid();
    EXPECT_THROW((local::Server(path, nullptr, {{uid, {"demo", "agent"}}})), std::invalid_argument);
    auto gateway = std::shared_ptr<durable::Gateway>(host.gateway.get(), [](durable::Gateway*) {});
    local::Server server(path, gateway, {{uid, {"demo", "agent"}}});
    const int stop = ::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    ASSERT_GE(stop, 0);
    std::thread thread([&] { server.run(stop); });
    auto result = local::call_protected(path, uid, host.credential, request("document.read", "doc1", "wire"));
    EXPECT_EQ(result.error, local::Error::none);
    EXPECT_EQ(result.content, "original doc1");
    // A v1 client cannot decode a v2 error response and must not downgrade.
    EXPECT_EQ(local::call(path, uid, host.credential, request("document.read", "doc1", "legacy")).error,
              local::Error::outcome_unknown);
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    sockaddr_un addr{}; addr.sun_family = AF_UNIX;
    std::copy(path.begin(), path.end(), addr.sun_path);
    EXPECT_EQ(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    EXPECT_EQ(local::write_frame(fd, local::encode_request(host.credential, "{}"), local::max_request_frame,
                                 deadline, nullptr), local::Error::none);
    std::string bytes;
    EXPECT_EQ(local::read_frame(fd, local::max_response_frame, deadline, nullptr, bytes), local::Error::none);
    local::Response rejection;
    EXPECT_TRUE(local::decode_protected_response(bytes, rejection));
    EXPECT_EQ(rejection.error, local::Error::unsupported_version);
    ::close(fd);
    auto pending = local::call_protected(path, uid, host.credential, request("document.read", "doc2", "review"));
    EXPECT_EQ(pending.outcome, O::approval_required);
    EXPECT_EQ(pending.approval_reference.size(), 32U);
    EXPECT_EQ(local::call_protected(path, uid, "bad", "{}").error, local::Error::invalid_frame);
    EXPECT_EQ(host.executor->calls, 1U);
    const std::uint64_t one = 1;
    (void)::write(stop, &one, sizeof(one)); thread.join(); ::close(stop);
}
TEST(DurableTransport, LostResponseIsUncertainAndDoesNotRetry) {
    Directory dir;
    const auto path = dir.path + "/fake.sock";
    int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(listener, 0);
    sockaddr_un addr{}; addr.sun_family = AF_UNIX;
    std::copy(path.begin(), path.end(), addr.sun_path);
    ASSERT_EQ(::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
    ASSERT_EQ(::listen(listener, 1), 0);
    std::atomic<int> received{0};
    std::thread server([&] {
        int client = ::accept(listener, nullptr, nullptr);
        if (client >= 0) {
            std::string frame;
            if (local::read_frame(client, local::max_request_frame, std::chrono::steady_clock::now() + std::chrono::seconds(5),
                                  nullptr, frame) == local::Error::none) ++received;
            ::close(client);
        }
    });
    auto result = local::call_protected(path, ::geteuid(), gateway::generate_credential(),
                                        request("document.read", "doc1", "loss"));
    server.join(); ::close(listener);
    EXPECT_EQ(result.error, local::Error::outcome_unknown);
    EXPECT_EQ(received, 1);
}
TEST(DurableRecovery, RealProcessTerminationAtEachBoundary) {
    using P = durable::Checkpoint;
    for (auto point : {P::before_authorization_commit, P::after_intent_commit,
                       P::after_execution, P::after_outcome_commit}) {
        Directory dir;
        int pipefd[2];
        ASSERT_EQ(::pipe(pipefd), 0);
        const pid_t child = ::fork();
        ASSERT_GE(child, 0);
        if (child == 0) {
            ::close(pipefd[0]);
            try {
                auto hook = std::make_shared<Hook>([&](P p) {
                    if (p == point) {
                        const char ready = 'R';
                        if (::write(pipefd[1], &ready, 1) != 1) ::_exit(4);
                        ::pause();
                    }
                });
                Host host(dir.path, 10, hook);
                (void)host.call(write("crash", "effect"));
            } catch (...) {}
            ::_exit(5);
        }
        ::close(pipefd[1]);
        pollfd pfd{pipefd[0], POLLIN, 0};
        int ready = ::poll(&pfd, 1, 15000);
        char signal = 0;
        const auto n = ready > 0 ? ::read(pipefd[0], &signal, 1) : 0;
        ::close(pipefd[0]);
        // Only this test's own child is ever signalled.
        const int killed = ::kill(child, SIGKILL);
        int status = 0;
        ASSERT_EQ(::waitpid(child, &status, 0), child);
        ASSERT_EQ(n, 1); ASSERT_EQ(signal, 'R'); ASSERT_EQ(killed, 0);
        ASSERT_TRUE(WIFSIGNALED(status)); ASSERT_EQ(WTERMSIG(status), SIGKILL);
        Host reopened(dir.path, 10);
        auto record = reopened.gateway->status(reopened.credential, "crash");
        const bool before = point == P::before_authorization_commit;
        const bool complete = point == P::after_outcome_commit;
        const bool effect = point == P::after_execution || complete;
        EXPECT_EQ(content(dir.path, "doc1"), effect ? "effect" : "original doc1");
        if (before) { EXPECT_FALSE(record); EXPECT_EQ(reopened.budgets.document_balance("doc1").reserved, 0); }
        else {
            ASSERT_TRUE(record);
            EXPECT_EQ(record->state, complete ? durable::State::success : durable::State::pending);
            EXPECT_EQ(reopened.call(write("crash", "effect")).outcome, O::replay_rejected);
            EXPECT_EQ(reopened.executor->calls, 0U);
            EXPECT_EQ(reopened.budgets.document_balance("doc1").reserved, complete ? 0 : 1);
        }
        reopened.stop();
        durable::Recovery recovery(reopened.store, reopened.budgets);
        EXPECT_EQ(recovery.unresolved().size(), before || complete ? 0U : 1U);
    }
}
} // namespace
