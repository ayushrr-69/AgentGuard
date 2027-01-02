#include "agentguard/publication.hpp"
#include "agentguard/management_read.hpp"
#include "storage_legacy_fixture.hpp"
#include "../examples/durable_synthetic.hpp"

#include <gtest/gtest.h>
#include <sqlite3.h>
#include <atomic>
#include <barrier>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <thread>
#include <condition_variable>
#include <mutex>

namespace {
using namespace agentguard;
using P = publication::ErrorCode;
struct Fixture {
    std::string dir, path;
    Fixture() {
        auto p = (std::filesystem::temp_directory_path() / "agentguard-publish-XXXXXX").string();
        if (!::mkdtemp(p.data())) throw std::runtime_error("private fixture unavailable");
        dir = p; path = dir + "/ledger.db";
    }
    ~Fixture() { std::error_code ec; std::filesystem::remove_all(dir, ec); }
};
struct Clock final : approval::Clock {
    std::int64_t now_ms() const override { return 1000; }
};
struct Publisher final : publication::PublisherAuthority {
    std::optional<policy::Principal> authorize(std::string_view proof, std::string_view version,
        std::string_view digest, std::string_view) const override {
        if (proof == "synthetic-publisher" && !version.empty() && digest.size() == 64)
            return policy::Principal{"host", "publisher"};
        return {};
    }
};
struct GatewayAuthority final : publication::ActivationAuthority {
    bool authorize(std::string_view proof, const policy::Principal& gateway, std::uint64_t generation, std::string_view incarnation,
                   std::string_view version, std::string_view digest) const override {
        return proof == "synthetic-ack" && gateway == policy::Principal{"host", "gateway"} &&
               generation > 0 && incarnation.size() == 64 && !version.empty() && digest.size() == 64;
    }
};
std::string policy_json(std::string version, std::string effect = "allow") {
    return R"({"schema_version":1,"policy_version":")" + version +
        R"(","rules":[{"rule_id":"r","effect":")" + effect +
        R"(","principal":{"issuer":"local","subject":"agent"},"tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"doc"}}]})";
}
template<class F> void error(P code, F&& fn) {
    try { fn(); FAIL() << "expected publication rejection"; }
    catch (const publication::Error& e) { EXPECT_EQ(e.code(), code); }
}
struct Raw {
    sqlite3* db = nullptr;
    explicit Raw(const std::string& path) {
        if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) throw std::runtime_error("open");
    }
    ~Raw() { sqlite3_close(db); }
    void exec(const std::string& sql) {
        if (sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr) != SQLITE_OK)
            throw std::runtime_error("fixture SQL");
    }
    int number(const char* sql) {
        sqlite3_stmt* s = nullptr;
        if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) != SQLITE_OK) throw std::runtime_error("prepare");
        int n = sqlite3_step(s) == SQLITE_ROW ? sqlite3_column_int(s, 0) : -1;
        sqlite3_finalize(s); return n;
    }
};
TEST(Publication, ValidatesCanonicalContentAndBoundedDifferences) {
    Fixture f; storage::Store store(f.path); Clock clock; Publisher authority;
    publication::Service service(store, clock, authority);
    const auto json = policy_json("v1");
    auto v = service.validate(json);
    EXPECT_EQ(v.version, "v1"); EXPECT_EQ(v.digest.size(), 64U); EXPECT_EQ(v.added, 1U);
    EXPECT_EQ(service.validate("  " + json).digest, v.digest);
    error(P::invalid_policy, [&] { (void)service.validate("{\"a\":1,\"a\":2}"); });
    error(P::invalid_policy, [&] { (void)service.validate(json + std::string(publication::max_bytes, ' ')); });
    EXPECT_EQ(service.validate(json + std::string(publication::max_bytes - json.size(), ' ')).digest, v.digest);
    (void)service.publish(json, "", "synthetic-publisher");
    auto diff = service.validate(policy_json("v2", "deny"));
    EXPECT_EQ(diff.changed, 1U); EXPECT_EQ(diff.added, 0U); EXPECT_EQ(diff.removed, 0U);
}
TEST(Publication, AuthorityVersionAndExpectedHeadAreIndependent) {
    Fixture f; storage::Store store(f.path); Clock clock; Publisher authority;
    publication::Service service(store, clock, authority);
    error(P::unauthorized, [&] { (void)service.publish(policy_json("v1"), "", "agent"); });
    EXPECT_FALSE(service.current());
    auto first = service.publish(policy_json("v1"), "", "synthetic-publisher");
    EXPECT_EQ(first.snapshot().version(), "v1");
    error(P::version_exists, [&] { (void)service.publish(policy_json("v1"), "v1", "synthetic-publisher"); });
    error(P::version_conflict, [&] { (void)service.publish(policy_json("v1", "deny"), "v1", "synthetic-publisher"); });
    error(P::conflict, [&] { (void)service.publish(policy_json("v2"), "", "synthetic-publisher"); });
    EXPECT_EQ(store.read_audit(first.digest().substr(0, 32)).size(), 1U);
}
TEST(Publication, FinalAuthorizationRejectsWithoutWriting) {
    Fixture f; storage::Store store(f.path); Clock clock; Publisher publisher;
    publication::Service service(store, clock, publisher);
    (void)service.publish(policy_json("v1"), "", "synthetic-publisher");
    int checks = 0;
    error(P::unauthorized, [&] {
        (void)service.publish(policy_json("v2"), "v1", "synthetic-publisher", [&] { ++checks; return false; });
    });
    EXPECT_EQ(checks, 1);
    EXPECT_EQ(service.current()->snapshot().version(), "v1");
    Raw raw(f.path);
    EXPECT_EQ(raw.number("SELECT count(*) FROM policy_versions"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=7"), 1);
}
TEST(Publication, PublisherProofMustBindVersionDigestAndExpectedHead) {
    struct Scoped final : publication::PublisherAuthority {
        std::string version, digest, expected;
        std::optional<policy::Principal> authorize(std::string_view proof, std::string_view v,
            std::string_view d, std::string_view e) const override {
            if (proof == "bound-proof" && v == version && d == digest && e == expected)
                return policy::Principal{"host", "publisher"};
            return {};
        }
    } authority;
    Fixture f; storage::Store store(f.path); Clock clock;
    publication::Service service(store, clock, authority);
    auto validated = service.validate(policy_json("v1"));
    authority.version = validated.version; authority.digest = validated.digest;
    error(P::unauthorized, [&] { (void)service.publish(policy_json("v2"), "", "bound-proof"); });
    error(P::unauthorized, [&] { (void)service.publish(policy_json("v1", "deny"), "", "bound-proof"); });
    error(P::unauthorized, [&] { (void)service.publish(policy_json("v1"), "v0", "bound-proof"); });
    EXPECT_FALSE(service.current());
    EXPECT_EQ(service.publish(policy_json("v1"), "", "bound-proof").digest(), validated.digest);
}
TEST(Publication, ConcurrentExpectedHeadHasOneWinner) {
    Fixture f; storage::Store a(f.path), b(f.path); Clock clock; Publisher authority;
    publication::Service one(a, clock, authority), two(b, clock, authority);
    std::barrier start(3); std::atomic<int> wins{0}, conflicts{0}, other{0};
    auto run = [&](publication::Service& s, const char* v) {
        start.arrive_and_wait();
        try { (void)s.publish(policy_json(v), "", "synthetic-publisher"); ++wins; }
        catch (const publication::Error& e) { if (e.code() == P::conflict) ++conflicts; else ++other; }
        catch (...) { ++other; }
    };
    std::thread x(run, std::ref(one), "v1"), y(run, std::ref(two), "v2");
    start.arrive_and_wait(); x.join(); y.join();
    EXPECT_EQ(wins, 1); EXPECT_EQ(conflicts, 1); EXPECT_EQ(other, 0);
    Raw raw(f.path);
    EXPECT_EQ(raw.number("SELECT count(*) FROM policy_versions"), 1);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=7 AND outcome=13"), 1);
}
TEST(Publication, AuditFailureRollsBackHeadAndVersion) {
    Fixture f; storage::Store store(f.path); Clock clock; Publisher authority;
    publication::Service service(store, clock, authority); Raw raw(f.path);
    raw.exec("CREATE TRIGGER synthetic_fail BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'test'); END");
    EXPECT_THROW((void)service.publish(policy_json("v1"), "", "synthetic-publisher"), storage::Error);
    raw.exec("DROP TRIGGER synthetic_fail");
    EXPECT_FALSE(service.current());
    EXPECT_EQ(raw.number("SELECT count(*) FROM policy_versions"), 0);
    EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events"), 0);
}
TEST(Publication, BusyCommitIsUncertainAndNeverRetried) {
    Fixture f; storage::Store store(f.path); Clock clock; Publisher authority;
    publication::Service service(store, clock, authority); Raw reader(f.path);
    reader.exec("BEGIN; SELECT * FROM state_records");
    try { (void)service.publish(policy_json("v1"), "", "synthetic-publisher"); FAIL() << "expected busy commit"; }
    catch (const storage::Error& e) { EXPECT_EQ(e.code(), storage::ErrorCode::commit_uncertain); }
    reader.exec("ROLLBACK");
    EXPECT_FALSE(service.current());
    EXPECT_EQ(reader.number("SELECT count(*) FROM policy_versions"), 0);
    EXPECT_EQ(reader.number("SELECT count(*) FROM audit_events"), 0);
}
TEST(Publication, RestartVerifiesImmutableVersionsAndExcludesProof) {
    Fixture f; Clock clock; Publisher authority; std::string digest;
    { storage::Store store(f.path); publication::Service service(store, clock, authority);
      digest = service.publish(policy_json("v1"), "", "synthetic-publisher").digest(); }
    { storage::Store store(f.path); publication::Service service(store, clock, authority);
      auto current = service.current(); ASSERT_TRUE(current); EXPECT_EQ(current->digest(), digest);
      Raw raw(f.path);
      EXPECT_THROW(raw.exec("UPDATE policy_versions SET published_ms=2"), std::runtime_error);
      EXPECT_THROW(raw.exec("DELETE FROM policy_versions"), std::runtime_error);
      EXPECT_THROW(raw.exec("INSERT OR REPLACE INTO policy_versions SELECT * FROM policy_versions"), std::runtime_error);
      EXPECT_EQ(raw.number("SELECT count(*) FROM audit_events WHERE kind=7 AND outcome=13"), 1);
      management::Reader reader(f.path);
      EXPECT_EQ(reader.audit({true, false, false, false}).availability, management::Availability::available);
      EXPECT_EQ(reader.policy_summary({false, false, false, true}, {}).availability, management::Availability::unavailable);
    }
    std::ifstream in(f.path, std::ios::binary);
    std::string bytes{std::istreambuf_iterator<char>(in), {}};
    EXPECT_EQ(bytes.find("synthetic-publisher"), std::string::npos);
}
TEST(Publication, ActivationFencesNewBindingsAndRejectsStaleAcknowledgements) {
    Fixture f; storage::Store store(f.path); Clock clock; Publisher authority; GatewayAuthority gateway;
    publication::Service service(store, clock, authority);
    auto v1 = service.publish(policy_json("v1"), "", "synthetic-publisher");
    publication::Activation gate({"host", "gateway"}, gateway);
    EXPECT_FALSE(gate.acquire());
    auto generation = gate.stage(v1);
    EXPECT_EQ(gate.state(), publication::ActivationState::pending); EXPECT_FALSE(gate.acquire());
    error(P::invalid_acknowledgement, [&] { gate.acknowledge(generation, "agent"); });
    gate.acknowledge(generation, "synthetic-ack");
    auto in_flight = gate.acquire(); ASSERT_TRUE(in_flight);
    EXPECT_TRUE(gate.accepts_approval_version("v1"));
    auto v2 = service.publish(policy_json("v2", "deny"), "v1", "synthetic-publisher");
    auto next = gate.stage(v2);
    EXPECT_FALSE(gate.acquire()); EXPECT_FALSE(gate.accepts_approval_version("v1"));
    error(P::invalid_acknowledgement, [&] { gate.acknowledge(generation, "synthetic-ack"); });
    gate.uncertain(next);
    EXPECT_EQ(gate.state(), publication::ActivationState::uncertain);
    error(P::invalid_acknowledgement, [&] { gate.acknowledge(next, "synthetic-ack"); });
    EXPECT_EQ(in_flight->version(), "v1");
    auto explicit_stage = gate.stage(v2);
    gate.acknowledge(explicit_stage, "synthetic-ack");
    EXPECT_TRUE(gate.accepts_approval_version("v2")); EXPECT_FALSE(gate.accepts_approval_version("v1"));
    publication::Activation restarted({"host", "gateway"}, gateway);
    EXPECT_FALSE(restarted.acquire());
}
TEST(Publication, MigrationFailurePreservesV5AndSuccessfulMigrationPreservesState) {
    Fixture f; { storage::Store store(f.path); auto tx = store.begin();
      tx.put_state("sentinel", "value"); tx.append_audit({"00112233445566778899aabbccddeeff",
          storage::AuditKind::decision, storage::AuditOutcome::allowed, 123}); tx.commit(); }
    { Raw raw(f.path); raw.exec(synthetic_v5_downgrade());
      raw.exec("PRAGMA ignore_check_constraints=ON; UPDATE audit_events SET kind=99"); }
    EXPECT_THROW((storage::Store(f.path)), storage::Error);
    { Raw raw(f.path); EXPECT_EQ(raw.number("PRAGMA user_version"), 5);
      EXPECT_EQ(raw.number("SELECT kind FROM audit_events"), 99);
      EXPECT_EQ(raw.number("SELECT count(*) FROM sqlite_schema WHERE name='policy_versions'"), 0);
      raw.exec("PRAGMA ignore_check_constraints=ON; UPDATE audit_events SET kind=1"); }
    { storage::Store store(f.path); EXPECT_EQ(store.get_state("sentinel"), std::optional<std::string>("value"));
      auto records = store.read_audit("00112233445566778899aabbccddeeff");
      ASSERT_EQ(records.size(), 1U); EXPECT_EQ(records[0].sequence, 1); }
    Raw raw(f.path); EXPECT_EQ(raw.number("PRAGMA user_version"), 7);
}
TEST(Publication, OldApprovalCannotBindToNewPolicy) {
    struct Reviewer final : approval::ApproverAuthority {
        std::optional<policy::Principal> authorize(std::string_view proof, std::string_view id, bool approve) const override {
            if (proof == id && approve) return policy::Principal{"host", "reviewer"};
            return {};
        }
    } reviewer;
    Fixture f; storage::Store store(f.path); Clock clock; Publisher authority;
    publication::Service service(store, clock, authority);
    auto old = service.publish(policy_json("v1", "require_approval"), "", "synthetic-publisher");
    approval::Service approvals(store, clock, reviewer);
    approval::Action action{{"local", "agent"}, "document.read", "read",
        {{"document_id", "doc"}}, {{"document_id", "doc"}}, "v1"};
    const auto id = approvals.request(action, "request", old.snapshot(), 1000);
    EXPECT_THROW(approvals.decide(id, true, id), approval::Error); // Managed decisions require review authority.
    auto next = service.publish(policy_json("v2", "require_approval"), "v1", "synthetic-publisher");
    EXPECT_THROW(approvals.consume(id, "request", action, next.snapshot()), approval::Error);
    action.policy_version = "v2";
    EXPECT_THROW(approvals.consume(id, "request", action, next.snapshot()), approval::Error);
    action.policy_version = "v1";
    GatewayAuthority gateway;
    publication::Activation gate({"host", "gateway"}, gateway);
    const auto generation = gate.stage(next);
    gate.acknowledge(generation, "synthetic-ack");
    EXPECT_FALSE(gate.accepts_approval_version(action.policy_version));
}
TEST(Publication, GatewayAdmissionFencesPendingAndStaleSnapshots) {
    synthetic::Directory dir;
    synthetic::Host host(dir.path);
    host.stop();
    Publisher publisher; GatewayAuthority gateway_authority;
    publication::Service service(host.store, host.clock, publisher);
    const std::string first = R"({"schema_version":1,"policy_version":"v1","rules":[{"rule_id":"r","effect":"allow","principal":{"issuer":"demo","subject":"agent"},"tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"doc1"}}]})";
    auto v1 = service.publish(first, "", "synthetic-publisher");
    auto gate = std::make_shared<publication::Activation>(policy::Principal{"host", "gateway"}, gateway_authority);
    auto generation = gate->stage(v1);
    gate->acknowledge(generation, "synthetic-ack");
    auto snapshot = gate->acquire(); ASSERT_TRUE(snapshot);
    durable::Gateway live(host.store, host.budgets, host.approvals, host.auth, *snapshot, host.executor, {}, {}, gate);
    const auto request = synthetic::request("document.read", "doc1", "first");
    EXPECT_EQ(live.handle(host.credential, request).outcome, gateway::Outcome::execution_succeeded);
    auto second = first;
    second.replace(second.find("v1"), 2, "v2");
    gate->suspend();
    EXPECT_EQ(live.handle(host.credential, synthetic::request("document.read", "doc1", "suspended")).outcome,
              gateway::Outcome::internal_failure);
    auto v2 = service.publish(second, "v1", "synthetic-publisher");
    auto next = gate->stage(v2);
    EXPECT_EQ(live.handle(host.credential, synthetic::request("document.read", "doc1", "pending")).outcome,
              gateway::Outcome::internal_failure);
    gate->acknowledge(next, "synthetic-ack");
    EXPECT_EQ(live.handle(host.credential, synthetic::request("document.read", "doc1", "stale")).outcome,
              gateway::Outcome::internal_failure);
    EXPECT_EQ(host.executor->calls, 1U);
    EXPECT_EQ(snapshot->version(), "v1");
    auto independently_parsed = policy::PolicySnapshot::parse(second);
    EXPECT_FALSE(gate->permits(std::get<policy::PolicySnapshot>(independently_parsed)));
}
TEST(Publication, LegacyApprovalCannotCrossIntoSameNamedManagedPolicy) {
    synthetic::Directory dir;
    synthetic::Host host(dir.path);
    auto legacy = host.call(synthetic::request("document.write", "doc2", "legacy", "changed"));
    ASSERT_EQ(legacy.outcome, gateway::Outcome::approval_required);
    host.approvals.decide(legacy.approval_reference, true, "approve-" + legacy.approval_reference);
    host.stop();
    Publisher publisher;
    publication::Service service(host.store, host.clock, publisher);
    const std::string json = R"({"schema_version":1,"policy_version":"demo-v1","rules":[{"rule_id":"review","effect":"require_approval","principal":{"issuer":"demo","subject":"agent"},"tool_id":"document.write","action_id":"write","resource":{"type":"document_id","id":"doc2"}}]})";
    auto published = service.publish(json, "", "synthetic-publisher");
    auto reopened = service.current();
    ASSERT_TRUE(reopened);
    EXPECT_EQ(reopened->snapshot().managed_digest(), published.digest());
    durable::Gateway managed(host.store, host.budgets, host.approvals, host.auth, reopened->snapshot(), host.executor);
    const auto old_request = synthetic::request("document.write", "doc2", "legacy", "changed", legacy.approval_reference);
    EXPECT_NE(managed.handle(host.credential, old_request).outcome, gateway::Outcome::execution_succeeded);
    EXPECT_EQ(host.executor->calls, 0U);
    EXPECT_EQ(synthetic::content(dir.path, "doc2"), "original doc2");
    auto fresh = managed.handle(host.credential, synthetic::request("document.write", "doc2", "fresh", "changed"));
    ASSERT_EQ(fresh.outcome, gateway::Outcome::approval_required);
    EXPECT_THROW(host.approvals.decide(fresh.approval_reference, true, "approve-" + fresh.approval_reference), approval::Error);
    EXPECT_EQ(host.executor->calls, 0U);
}
TEST(Publication, AcknowledgementBindsFreshIncarnationAndAllFields) {
    struct Bound final : publication::ActivationAuthority {
        mutable std::string incarnation, version, digest;
        mutable std::uint64_t generation = 0;
        bool authorize(std::string_view proof, const policy::Principal& gateway, std::uint64_t g,
                       std::string_view i, std::string_view v, std::string_view d) const override {
            if (gateway != policy::Principal{"host", "gateway"}) return false;
            if (proof == "register" && incarnation.empty()) {
                incarnation = i; version = v; digest = d; generation = g; return true;
            }
            return proof == "bound" && i == incarnation && v == version && d == digest && g == generation;
        }
    } authority;
    Fixture f; storage::Store store(f.path); Clock clock; Publisher publisher;
    publication::Service service(store, clock, publisher);
    auto published = service.publish(policy_json("v1"), "", "synthetic-publisher");
    publication::Activation first({"host", "gateway"}, authority);
    auto g = first.stage(published);
    first.acknowledge(g, "register");
    EXPECT_TRUE(authority.authorize("bound", {"host", "gateway"}, g, authority.incarnation, authority.version, authority.digest));
    EXPECT_FALSE(authority.authorize("bound", {"host", "other"}, g, authority.incarnation, authority.version, authority.digest));
    EXPECT_FALSE(authority.authorize("bound", {"host", "gateway"}, g + 1, authority.incarnation, authority.version, authority.digest));
    EXPECT_FALSE(authority.authorize("bound", {"host", "gateway"}, g, authority.incarnation, authority.version, "wrong"));
    EXPECT_FALSE(authority.authorize("bound", {"host", "gateway"}, g, "wrong", authority.version, authority.digest));
    publication::Activation restarted({"host", "gateway"}, authority);
    auto again = restarted.stage(published);
    EXPECT_EQ(again, g);
    error(P::invalid_acknowledgement, [&] { restarted.acknowledge(again, "bound"); });
    EXPECT_FALSE(restarted.acquire());
    first.suspend();
    error(P::invalid_acknowledgement, [&] { first.acknowledge(g, "bound"); });
    auto next = first.stage(published);
    first.uncertain(next);
    error(P::invalid_acknowledgement, [&] { first.acknowledge(next, "bound"); });
    EXPECT_FALSE(first.acquire());
}
TEST(Publication, SuspensionDuringAcknowledgementCannotReopenAdmission) {
    struct Blocking final : publication::ActivationAuthority {
        mutable std::mutex mutex;
        mutable std::condition_variable cv;
        mutable bool entered = false, release = false;
        bool authorize(std::string_view, const policy::Principal&, std::uint64_t, std::string_view,
                       std::string_view, std::string_view) const override {
            std::unique_lock lock(mutex); entered = true; cv.notify_all();
            cv.wait(lock, [&] { return release; }); return true;
        }
    } authority;
    Fixture f; storage::Store store(f.path); Clock clock; Publisher publisher;
    publication::Service service(store, clock, publisher);
    auto p = service.publish(policy_json("v1"), "", "synthetic-publisher");
    publication::Activation gate({"host", "gateway"}, authority);
    auto generation = gate.stage(p);
    std::atomic<bool> rejected{false};
    std::thread worker([&] { try { gate.acknowledge(generation, "proof"); }
        catch (const publication::Error&) { rejected = true; } });
    { std::unique_lock lock(authority.mutex); authority.cv.wait(lock, [&] { return authority.entered; }); }
    gate.suspend();
    const auto newer_generation = gate.stage(p);
    EXPECT_GT(newer_generation, generation);
    { std::lock_guard lock(authority.mutex); authority.release = true; }
    authority.cv.notify_all(); worker.join();
    EXPECT_TRUE(rejected); EXPECT_FALSE(gate.acquire());
    EXPECT_EQ(gate.state(), publication::ActivationState::pending);
}
TEST(Publication, RegistryCapacityAndCorruptionFailClosed) {
    Fixture f; Clock clock; Publisher publisher;
    {
        storage::Store store(f.path); publication::Service service(store, clock, publisher);
        std::string previous;
        for (std::size_t i = 0; i < publication::max_versions; ++i) {
            auto version = "v" + std::to_string(i);
            (void)service.publish(policy_json(version), previous, "synthetic-publisher");
            previous = version;
        }
        error(P::capacity, [&] { (void)service.publish(policy_json("overflow"), previous, "synthetic-publisher"); });
        EXPECT_EQ(service.current()->snapshot().version(), previous);
        Raw raw(f.path);
        raw.exec("DROP TRIGGER policy_versions_no_update; UPDATE policy_versions SET canonical=x'00' WHERE version='v127'");
        EXPECT_THROW((void)service.current(), storage::Error);
        raw.exec("UPDATE policy_versions SET canonical=x'00',digest=zeroblob(32) WHERE version='v127'");
        EXPECT_THROW((void)service.current(), storage::Error);
    }
    // Reopening the Store also rejects the missing integrity trigger.
    EXPECT_THROW((storage::Store(f.path)), storage::Error);
}
TEST(Publication, MissingHeadCannotBeInferredFromVersions) {
    Fixture f; Clock clock; Publisher publisher;
    storage::Store store(f.path); publication::Service service(store, clock, publisher);
    (void)service.publish(policy_json("v1"), "", "synthetic-publisher");
    Raw raw(f.path); raw.exec("DELETE FROM policy_head");
    EXPECT_THROW((void)service.current(), storage::Error);
}
TEST(Publication, AdmittedRequestKeepsSnapshotDuringSuspension) {
    struct Blocking final : durable::Hooks {
        mutable std::mutex mutex;
        mutable std::condition_variable cv;
        mutable bool entered = false, release = false;
        void reached(durable::Checkpoint) const override {}
        void evaluated(const policy::Result&) const override {
            std::unique_lock lock(mutex); entered = true; cv.notify_all();
            cv.wait(lock, [&] { return release; });
        }
    };
    synthetic::Directory dir; synthetic::Host host(dir.path); host.stop();
    Publisher publisher; GatewayAuthority authority;
    publication::Service service(host.store, host.clock, publisher);
    auto p = service.publish(R"({"schema_version":1,"policy_version":"v1","rules":[{"rule_id":"r","effect":"allow","principal":{"issuer":"demo","subject":"agent"},"tool_id":"document.read","action_id":"read","resource":{"type":"document_id","id":"doc1"}}]})",
                             "", "synthetic-publisher");
    auto gate = std::make_shared<publication::Activation>(policy::Principal{"host", "gateway"}, authority);
    auto generation = gate->stage(p); gate->acknowledge(generation, "synthetic-ack");
    auto hook = std::make_shared<Blocking>();
    durable::Gateway gateway(host.store, host.budgets, host.approvals, host.auth, *gate->acquire(), host.executor, hook, {}, gate);
    gateway::Outcome outcome = gateway::Outcome::internal_failure;
    std::thread worker([&] { outcome = gateway.handle(host.credential, synthetic::request("document.read", "doc1", "before")).outcome; });
    { std::unique_lock lock(hook->mutex); hook->cv.wait(lock, [&] { return hook->entered; }); }
    gate->suspend();
    EXPECT_EQ(gateway.handle(host.credential, synthetic::request("document.read", "doc1", "after")).outcome,
              gateway::Outcome::internal_failure);
    { std::lock_guard lock(hook->mutex); hook->release = true; }
    hook->cv.notify_all(); worker.join();
    EXPECT_EQ(outcome, gateway::Outcome::execution_succeeded);
    EXPECT_EQ(host.executor->calls, 1U);
}
TEST(Publication, HeldStoreLockReportsBoundedFailureWithoutDispatch) {
    struct Trace final : durable::Hooks {
        std::optional<durable::StorageFailure> failure;
        void reached(durable::Checkpoint) const override {}
        void storage_failed(const durable::StorageFailure& f) const override {
            const_cast<Trace*>(this)->failure = f;
        }
    };
    synthetic::Directory dir; synthetic::Host host(dir.path); host.stop();
    auto trace = std::make_shared<Trace>();
    durable::Gateway gateway(host.store, host.budgets, host.approvals, host.auth, synthetic::policy(), host.executor, trace);
    auto held = host.store.begin();
    gateway::Outcome outcome = gateway::Outcome::execution_succeeded;
    std::thread worker([&] { outcome = gateway.handle(host.credential, synthetic::request("document.read", "doc1", "locked")).outcome; });
    worker.join();
    held.commit();
    EXPECT_EQ(outcome, gateway::Outcome::internal_failure);
    ASSERT_TRUE(trace->failure);
    EXPECT_EQ(trace->failure->phase, durable::OperationPhase::validation);
    EXPECT_EQ(trace->failure->code, storage::ErrorCode::busy);
    EXPECT_EQ(trace->failure->sqlite_primary, 0);
    EXPECT_GE(trace->failure->local_lock_wait_us, 250000);
    EXPECT_EQ(host.executor->calls, 0U);
}
} // namespace
