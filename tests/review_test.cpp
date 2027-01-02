#include "../examples/review_synthetic.hpp"
#include "../src/storage/schema.hpp"
#include <gtest/gtest.h>
#include <sqlite3.h>
#include <atomic>
#include <barrier>
#include <chrono>
#include <future>
#include <fstream>
#include <thread>

namespace {
using namespace agentguard;
using Fixture = synthetic::review_fixture::Fixture;
using O = gateway::Outcome;
struct Raw {
    sqlite3* db = nullptr;
    explicit Raw(const std::string& path) {
        if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) throw std::runtime_error("fixture open");
    }
    ~Raw() { sqlite3_close(db); }
    void exec(const std::string& sql) {
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("fixture SQL");
    }
    int number(const char* sql) {
        sqlite3_stmt* s = nullptr;
        if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) != SQLITE_OK) throw std::runtime_error("fixture query");
        int n = sqlite3_step(s) == SQLITE_ROW ? sqlite3_column_int(s, 0) : -1;
        sqlite3_finalize(s); return n;
    }
};
TEST(Review, PermissionsAndSessionSubstitution) {
    Fixture f;
    auto id = f.propose("permissions");
    auto reader = f.login("reader"), publisher = f.login("publisher"), reviewer = f.login("reviewer");
    EXPECT_THROW((void)f.reviews.inspect(f.host.credential, id, true), review::Error);
    EXPECT_THROW((void)f.reviews.inspect(reader.token, id, true), review::Error);
    EXPECT_THROW((void)f.reviews.inspect(publisher.token, id, true), review::Error);
    EXPECT_THROW((void)f.reviews.inspect("forged", id, true), review::Error);
    auto view = f.reviews.inspect(reviewer.token, id, true);
    EXPECT_EQ(view.request_id, "permissions"); EXPECT_EQ(view.policy_digest.size(), 64U);
    EXPECT_EQ(view.action_digest.size(), 64U); EXPECT_EQ(view.action.principal, (policy::Principal{"demo", "agent"}));
    auto other = f.login("reviewer");
    EXPECT_THROW(f.reviews.decide(other.token, view.handle, true), review::Error);
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, false), review::Error);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(Review, DecisionAndReplayRequireMatchingGatewayAction) {
    Fixture f; auto reviewer = f.login("reviewer"); auto id = f.propose("approved");
    auto view = f.reviews.inspect(reviewer.token, id, true);
    EXPECT_THROW(f.host.approvals.decide(id, true, "legacy-proof"), approval::Error);
    f.reviews.decide(reviewer.token, view.handle, true);
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), review::Error);
    EXPECT_EQ(f.host.executor->calls, 0U);
    EXPECT_EQ(f.host.call(synthetic::request("document.write", "doc2", "approved", "synthetic:substitute", id)).outcome,
              O::budget_rejected);
    auto request = synthetic::request("document.write", "doc2", "approved", "synthetic:changed", id);
    EXPECT_EQ(f.host.call(request).outcome, O::execution_succeeded);
    EXPECT_NE(f.host.call(request).outcome, O::execution_succeeded);
    EXPECT_EQ(f.host.executor->calls, 1U);
    EXPECT_EQ(synthetic::content(f.dir.path, "doc2"), "synthetic:changed");
    Raw raw(f.host.store.path());
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=8 AND outcome=14"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM approvals WHERE state=5"), 1);
}
TEST(Review, RejectionNeverDispatches) {
    Fixture f; auto reviewer = f.login("reviewer"); auto id = f.propose("rejected");
    auto view = f.reviews.inspect(reviewer.token, id, false);
    f.reviews.decide(reviewer.token, view.handle, false);
    EXPECT_NE(f.host.call(synthetic::request("document.write", "doc2", "rejected", "synthetic:changed", id)).outcome,
              O::execution_succeeded);
    EXPECT_EQ(f.host.executor->calls, 0U);
    EXPECT_EQ(synthetic::content(f.dir.path, "doc2"), "original doc2");
    Raw raw(f.host.store.path());
    EXPECT_EQ(raw.number("SELECT count(*) FROM approvals WHERE state=3"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=8 AND outcome=15"), 1);
}
TEST(Review, SelfApprovalIsRejected) {
    Fixture f; auto reviewer = f.login("reviewer");
    auto action = Fixture::action(); action.principal = {"operator", "reviewer"};
    auto snapshot = f.activation.acquire(); ASSERT_TRUE(snapshot);
    auto id = f.host.approvals.request(action, "self", *snapshot, 10000);
    f.reviews.register_synthetic(id, action);
    EXPECT_THROW((void)f.reviews.inspect(reviewer.token, id, true), approval::Error);
}
TEST(Review, MaterialMustMatchAndBeSynthetic) {
    Fixture f; auto r = f.host.call(synthetic::request("document.write", "doc2", "material", "synthetic:changed"));
    ASSERT_EQ(r.outcome, O::approval_required);
    auto a = Fixture::action("not-synthetic");
    EXPECT_THROW(f.reviews.register_synthetic(r.approval_reference, a), review::Error);
    a = Fixture::action("synthetic:other");
    EXPECT_THROW(f.reviews.register_synthetic(r.approval_reference, a), approval::Error);
    a = Fixture::action(); a.principal.subject = "other";
    EXPECT_THROW(f.reviews.register_synthetic(r.approval_reference, a), approval::Error);
    a = Fixture::action(); a.resources[0].id = "doc1";
    EXPECT_THROW(f.reviews.register_synthetic(r.approval_reference, a), approval::Error);
    a = Fixture::action(); a.policy_version = "v2";
    EXPECT_THROW(f.reviews.register_synthetic(r.approval_reference, a), approval::Error);
    auto reviewer = f.login("reviewer");
    EXPECT_THROW((void)f.reviews.inspect(reviewer.token, r.approval_reference, true), review::Error);
}
TEST(Review, SessionExpiryRotationAndRevocation) {
    Fixture f; auto id = f.propose("session"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true);
    auto rotated = f.sessions.rotate(reviewer.token, reviewer.csrf); ASSERT_TRUE(rotated);
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), review::Error);
    EXPECT_THROW(f.reviews.decide(rotated->token, view.handle, true), review::Error);
    auto next = f.reviews.inspect(rotated->token, id, true);
    EXPECT_TRUE(f.sessions.logout(rotated->token, rotated->csrf));
    EXPECT_THROW(f.reviews.decide(rotated->token, next.handle, true), review::Error);
    auto expired = f.login("reviewer"); auto last = f.reviews.inspect(expired.token, id, true);
    f.session_time += 15 * 60 * 1000;
    EXPECT_THROW(f.reviews.decide(expired.token, last.handle, true), review::Error);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(Review, ExpiryAndClockRollbackRemainFailClosed) {
    Fixture f; auto id = f.propose("expiry"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true);
    f.host.clock.time = view.expires_ms;
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), review::Error);
    EXPECT_THROW((void)f.reviews.inspect(reviewer.token, id, true), approval::Error);
    f.host.clock.time = 1000;
    EXPECT_THROW((void)f.reviews.inspect(reviewer.token, id, true), approval::Error);
}
TEST(Review, SuspensionAndNewPolicyInvalidateOldReview) {
    Fixture f; auto id = f.propose("stale"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true);
    auto approved = f.propose("stale-approved");
    auto approval = f.reviews.inspect(reviewer.token, approved, true);
    f.reviews.decide(reviewer.token, approval.handle, true);
    f.activation.suspend();
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), review::Error);
    auto next = f.publications.publish(synthetic::review_fixture::policy_text("v2"), "v1", "synthetic-publish");
    auto gen = f.activation.stage(next); f.activation.acknowledge(gen, "synthetic-ack");
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), review::Error);
    EXPECT_THROW((void)f.reviews.inspect(reviewer.token, id, true), approval::Error);
    f.host.stop(); // Release the exclusive owner before constructing its replacement.
    durable::Gateway newer(f.host.store, f.host.budgets, f.host.approvals, f.host.auth,
        *f.activation.acquire(), f.host.executor, {}, {},
        std::shared_ptr<const policy::Admission>(&f.activation, [](const policy::Admission*) {}));
    EXPECT_NE(newer.handle(f.host.credential, synthetic::request("document.write", "doc2",
        "stale-approved", "synthetic:changed", approved)).outcome, O::execution_succeeded);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(Review, ConcurrentConflictingDecisionsHaveOneWinner) {
    Fixture f; auto id = f.propose("race"); auto reviewer = f.login("reviewer");
    auto yes = f.reviews.inspect(reviewer.token, id, true);
    auto no = f.reviews.inspect(reviewer.token, id, false);
    std::barrier start(3); std::atomic<int> wins{0}, failures{0};
    auto run = [&](const std::string& handle, bool decision) {
        start.arrive_and_wait();
        try { f.reviews.decide(reviewer.token, handle, decision); ++wins; }
        catch (const std::exception&) { ++failures; }
    };
    std::thread a(run, yes.handle, true), b(run, no.handle, false);
    start.arrive_and_wait(); a.join(); b.join();
    EXPECT_EQ(wins, 1); EXPECT_EQ(failures, 1);
    Raw raw(f.host.store.path());
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=8"), 1);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(Review, AuditFailureRollsBackDecision) {
    Fixture f; auto id = f.propose("audit"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true); Raw raw(f.host.store.path());
    raw.exec("CREATE TRIGGER fail_review BEFORE INSERT ON audit_events WHEN NEW.kind=8 "
             "BEGIN SELECT RAISE(ABORT,'synthetic'); END");
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), storage::Error);
    raw.exec("DROP TRIGGER fail_review");
    EXPECT_EQ(raw.number("SELECT count(*) FROM approvals WHERE state=1"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=8"), 0);
    EXPECT_THROW((void)f.reviews.inspect(reviewer.token, id, true), review::Error);
}
TEST(Review, IndependentReaderCommitContentionIsUncertain) {
    Fixture f; auto id = f.propose("busy"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true); Raw raw(f.host.store.path());
    raw.exec("BEGIN; SELECT * FROM approvals");
    try { f.reviews.decide(reviewer.token, view.handle, true); FAIL() << "expected uncertain commit"; }
    catch (const storage::Error& e) { EXPECT_EQ(e.code(), storage::ErrorCode::commit_uncertain); }
    raw.exec("ROLLBACK");
    EXPECT_EQ(raw.number("SELECT count(*) FROM approvals WHERE state=1"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=8"), 0);
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), review::Error);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(Review, DurableDecisionAndNoPayloadInDatabase) {
    Fixture f; auto id = f.propose("persist", "synthetic:private-marker"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true);
    f.reviews.decide(reviewer.token, view.handle, true);
    storage::Store reopened(f.host.store.path());
    auto events = reopened.read_audit(id);
    EXPECT_TRUE(std::any_of(events.begin(), events.end(), [](const auto& r) {
        return r.event.kind == storage::AuditKind::approval_decision && r.event.outcome == storage::AuditOutcome::approved;
    }));
    std::ifstream in(f.host.store.path(), std::ios::binary);
    std::string bytes{std::istreambuf_iterator<char>(in), {}};
    EXPECT_EQ(bytes.find("synthetic:private-marker"), std::string::npos);
    EXPECT_EQ(bytes.find(reviewer.token), std::string::npos);
    EXPECT_EQ(bytes.find(view.handle), std::string::npos);
}
TEST(Review, LegacyMaterialCannotBeUpgraded) {
    Fixture f;
    auto action = Fixture::action(); action.policy_version = "demo-v1";
    auto legacy = synthetic::policy();
    auto id = f.host.approvals.request(action, "legacy", legacy, 10000);
    EXPECT_THROW(f.reviews.register_synthetic(id, action), approval::Error);
    auto reviewer = f.login("reviewer");
    EXPECT_THROW((void)f.reviews.inspect(reviewer.token, id, true), review::Error);
}
TEST(Review, CapacityAndInvalidHandles) {
    Fixture f; auto id = f.propose("capacity"); auto reviewer = f.login("reviewer");
    for (std::size_t i = 0; i < review::max_handles; ++i)
        (void)f.reviews.inspect(reviewer.token, id, true);
    EXPECT_THROW((void)f.reviews.inspect(reviewer.token, id, true), review::Error);
    EXPECT_THROW(f.reviews.decide(reviewer.token, "invalid", true), review::Error);
    EXPECT_THROW(f.reviews.register_synthetic(id, Fixture::action()), review::Error);
}
TEST(Review, TamperedApprovalCannotUseInspectedHandle) {
    Fixture f; auto id = f.propose("tampered"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true);
    Raw raw(f.host.store.path());
    raw.exec("UPDATE approvals SET digest=zeroblob(32)");
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), storage::Error);
    EXPECT_EQ(raw.number("SELECT count(*) FROM approvals WHERE state=1"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=8"), 0);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
void check_decision(Fixture& f, const std::string& request, int state, int decisions) {
    Raw raw(f.host.store.path());
    const auto binding = "SELECT count(*) FROM approvals a JOIN approval_requests r "
        "ON a.issuer=r.issuer AND a.subject=r.subject AND a.request_id=r.request_id "
        "AND a.digest=r.digest WHERE a.issuer='demo' AND a.subject='agent' AND r.claimed=0 "
        "AND a.request_id='" + request + "' AND a.state=" + std::to_string(state);
    EXPECT_EQ(raw.number(binding.c_str()), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=8"), decisions);
    EXPECT_EQ(raw.number("SELECT coalesce(sum(spent+reserved),0) FROM budget_accounts"), 0);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(Review, CoordinatedRequestIdentityChangeRejectsInspectedHandle) {
    Fixture f; auto id = f.propose("identity"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true);
    Raw raw(f.host.store.path());
    raw.exec("BEGIN; UPDATE approvals SET request_id='substituted' WHERE request_id='identity'; "
             "UPDATE approval_requests SET request_id='substituted' WHERE request_id='identity'; COMMIT");
    try { f.reviews.decide(reviewer.token, view.handle, true); FAIL() << "expected binding rejection"; }
    catch (const approval::Error& e) { EXPECT_EQ(e.code(), approval::ErrorCode::binding_mismatch); }
    check_decision(f, "substituted", 1, 0);
}
TEST(Review, SamePolicyReactivationRequiresFreshInspection) {
    Fixture f; auto id = f.propose("reactivate"); auto reviewer = f.login("reviewer");
    auto old = f.reviews.inspect(reviewer.token, id, true);
    auto published = f.publications.current(); ASSERT_TRUE(published);
    f.activation.suspend();
    EXPECT_THROW(f.reviews.decide(reviewer.token, old.handle, true), review::Error);
    auto generation = f.activation.stage(*published);
    EXPECT_THROW(f.reviews.decide(reviewer.token, old.handle, true), review::Error);
    f.activation.uncertain(generation);
    EXPECT_THROW(f.reviews.decide(reviewer.token, old.handle, true), review::Error);
    generation = f.activation.stage(*published);
    f.activation.acknowledge(generation, "synthetic-ack");
    EXPECT_THROW(f.reviews.decide(reviewer.token, old.handle, true), review::Error);
    check_decision(f, "reactivate", 1, 0);
    auto fresh = f.reviews.inspect(reviewer.token, id, true);
    f.reviews.decide(reviewer.token, fresh.handle, true);
    check_decision(f, "reactivate", 2, 1);
}
TEST(Review, DurableHeadChangeRejectsOldInspection) {
    Fixture f; auto id = f.propose("head"); auto reviewer = f.login("reviewer");
    auto old = f.reviews.inspect(reviewer.token, id, true);
    (void)f.publications.publish(synthetic::review_fixture::policy_text("v2"), "v1", "synthetic-publish");
    EXPECT_THROW(f.reviews.decide(reviewer.token, old.handle, true), approval::Error);
    check_decision(f, "head", 1, 0);
}
TEST(Review, PublisherExpiryDuringStorageWaitCannotPublish) {
    using namespace std::chrono_literals;
    Fixture f; auto publisher = f.login("publisher");
    std::promise<void> entered, resume;
    auto entered_f = entered.get_future(); auto resume_f = resume.get_future().share();
    std::atomic<bool> rejected{false};
    std::thread worker;
    {
        auto held = f.host.store.begin();
        worker = std::thread([&] {
            try {
                f.sessions.with_publisher(publisher.token, publisher.csrf, [&](const auto&, const auto& valid) {
                    entered.set_value();
                    if (resume_f.wait_for(15s) != std::future_status::ready) throw std::runtime_error("test barrier");
                    (void)f.publications.publish(synthetic::review_fixture::policy_text("v2"), "v1",
                                                 "synthetic-publish", valid);
                });
            } catch (const publication::Error& e) { rejected = e.code() == publication::ErrorCode::unauthorized; }
            catch (...) {}
        });
        EXPECT_EQ(entered_f.wait_for(15s), std::future_status::ready);
        f.session_time += 15 * 60 * 1000;
        resume.set_value();
    }
    worker.join();
    EXPECT_TRUE(rejected);
    Raw raw(f.host.store.path());
    EXPECT_EQ(raw.number("SELECT count(*) FROM policy_versions"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=7"), 1);
    EXPECT_EQ(f.host.executor->calls, 0U);
}
TEST(Review, RevocationAndSuspensionBeforeAuthorization) {
    Fixture f; auto id = f.propose("before"); auto reviewer = f.login("reviewer");
    auto view = f.reviews.inspect(reviewer.token, id, true);
    ASSERT_TRUE(f.sessions.logout(reviewer.token, reviewer.csrf));
    EXPECT_THROW(f.reviews.decide(reviewer.token, view.handle, true), review::Error);
    auto another = f.login("reviewer");
    auto next = f.reviews.inspect(another.token, id, true);
    f.activation.suspend();
    EXPECT_THROW(f.reviews.decide(another.token, next.handle, true), review::Error);
    check_decision(f, "before", 1, 0);
}
TEST(Review, SessionExpiresWhileStorageIsHeld) {
    using namespace std::chrono_literals;
    Fixture f; auto id = f.propose("waiting"); auto reviewer = f.login("reviewer");
    std::promise<void> entered, resume;
    auto entered_f = entered.get_future(); auto resume_f = resume.get_future().share();
    review::Service service(f.sessions, f.activation, f.host.approvals, f.host.clock,
        [&](review::Checkpoint point) {
            if (point == review::Checkpoint::before_storage) {
                entered.set_value();
                if (resume_f.wait_for(15s) != std::future_status::ready) throw std::runtime_error("test barrier");
            }
        });
    service.register_synthetic(id, Fixture::action());
    auto view = service.inspect(reviewer.token, id, true);
    std::atomic<bool> rejected{false};
    std::thread worker;
    {
        auto held = f.host.store.begin();
        worker = std::thread([&] {
            try { service.decide(reviewer.token, view.handle, true); }
            catch (const approval::Error& e) { rejected = e.code() == approval::ErrorCode::unauthorized_approver; }
            catch (...) {}
        });
        EXPECT_EQ(entered_f.wait_for(15s), std::future_status::ready);
        f.session_time += 15 * 60 * 1000;
        resume.set_value();
    }
    worker.join();
    EXPECT_TRUE(rejected);
    check_decision(f, "waiting", 1, 0);
}
enum class CompetingAction { revoke, rotate, suspend };
void authorization_wins(CompetingAction action) {
    using namespace std::chrono_literals;
    Fixture f; auto id = f.propose("authorized"); auto reviewer = f.login("reviewer");
    std::promise<void> entered, resume, competing;
    auto entered_f = entered.get_future(); auto resume_f = resume.get_future().share();
    auto competing_f = competing.get_future();
    review::Service service(f.sessions, f.activation, f.host.approvals, f.host.clock,
        [&](review::Checkpoint point) {
            if (point == review::Checkpoint::authorized) {
                entered.set_value();
                if (resume_f.wait_for(15s) != std::future_status::ready) throw std::runtime_error("test barrier");
            }
        });
    service.register_synthetic(id, Fixture::action());
    auto view = service.inspect(reviewer.token, id, true);
    std::atomic<bool> decided{false}, completed{false};
    std::thread decision([&] { try { service.decide(reviewer.token, view.handle, true); decided = true; } catch (...) {} });
    EXPECT_EQ(entered_f.wait_for(15s), std::future_status::ready);
    std::thread competitor([&] {
        competing.set_value();
        if (action == CompetingAction::revoke) completed = f.sessions.logout(reviewer.token, reviewer.csrf);
        else if (action == CompetingAction::rotate) completed = f.sessions.rotate(reviewer.token, reviewer.csrf).has_value();
        else { f.activation.suspend(); completed = true; }
    });
    EXPECT_EQ(competing_f.wait_for(15s), std::future_status::ready);
    resume.set_value();
    decision.join(); competitor.join();
    EXPECT_TRUE(decided); EXPECT_TRUE(completed);
    check_decision(f, "authorized", 2, 1);
    EXPECT_THROW(service.decide(reviewer.token, view.handle, true), review::Error);
}
TEST(Review, DecisionAuthorizationPrecedesRevocation) { authorization_wins(CompetingAction::revoke); }
TEST(Review, DecisionAuthorizationPrecedesRotation) { authorization_wins(CompetingAction::rotate); }
TEST(Review, DecisionAuthorizationPrecedesSuspension) { authorization_wins(CompetingAction::suspend); }
TEST(Review, IndependentReviewersHaveOneDecision) {
    Fixture f; auto id = f.propose("independent");
    auto a = f.login("reviewer"), b = f.login("reviewer2");
    auto yes = f.reviews.inspect(a.token, id, true), no = f.reviews.inspect(b.token, id, false);
    std::barrier start(3); std::atomic<int> wins{0}, failures{0};
    auto run = [&](const std::string& token, const std::string& handle, bool decision) {
        start.arrive_and_wait();
        try { f.reviews.decide(token, handle, decision); ++wins; } catch (...) { ++failures; }
    };
    std::thread first(run, a.token, yes.handle, true), second(run, b.token, no.handle, false);
    start.arrive_and_wait(); first.join(); second.join();
    EXPECT_EQ(wins, 1); EXPECT_EQ(failures, 1);
    Raw raw(f.host.store.path());
    const int state = raw.number("SELECT state FROM approvals");
    EXPECT_TRUE(state == 2 || state == 3);
    EXPECT_EQ(raw.number(state == 2 ? "SELECT count(*) FROM approvals WHERE approver_subject='reviewer'" :
        "SELECT count(*) FROM approvals WHERE approver_subject='reviewer2'"), 1);
    check_decision(f, "independent", state, 1);
}
TEST(Review, V6MigrationIsAtomicAndDoesNotClassifyAmbiguousApprovals) {
    synthetic::Directory dir;
    const auto path = dir.path + "/ledger.db";
    std::string pending;
    {
        storage::Store store(path);
        synthetic::Clock clock; synthetic::Reviewer reviewer;
        approval::Service approvals(store, clock, reviewer);
        auto action = Fixture::action(); action.policy_version = "demo-v1";
        pending = approvals.request(action, "old-pending", synthetic::policy(), 10000);
        auto tx = store.begin();
        tx.append_audit({"00112233445566778899aabbccddeeff", storage::AuditKind::decision,
                         storage::AuditOutcome::allowed, 1000});
        tx.commit();
    }
    {
        Raw raw(path);
        using namespace storage::schema;
        raw.exec(std::string("BEGIN; DROP TABLE approval_authority_modes; DROP INDEX audit_correlation; "
            "ALTER TABLE audit_events RENAME TO previous;") + audit_v6_sql +
            "; INSERT INTO audit_events SELECT * FROM previous; DROP TABLE previous;" + index_sql +
            "; PRAGMA user_version=6; COMMIT");
        raw.exec("PRAGMA ignore_check_constraints=ON; UPDATE audit_events SET kind=99");
    }
    EXPECT_THROW((storage::Store(path)), storage::Error);
    {
        Raw raw(path);
        EXPECT_EQ(raw.number("PRAGMA user_version"), 6);
        EXPECT_EQ(raw.number("SELECT count(*) FROM sqlite_schema WHERE name='approval_authority_modes'"), 0);
        EXPECT_EQ(raw.number("SELECT kind FROM audit_events"), 99);
        raw.exec("PRAGMA ignore_check_constraints=ON; UPDATE audit_events SET kind=1");
    }
    {
        storage::Store migrated(path);
        auto audit = migrated.read_audit("00112233445566778899aabbccddeeff");
        ASSERT_EQ(audit.size(), 1U); EXPECT_EQ(audit[0].sequence, 1);
        synthetic::Clock clock; synthetic::Reviewer reviewer;
        approval::Service approvals(migrated, clock, reviewer);
        EXPECT_THROW(approvals.decide(pending, true, "approve-" + pending), approval::Error);
    }
    Raw raw(path);
    EXPECT_EQ(raw.number("PRAGMA user_version"), 7);
}
} // namespace
