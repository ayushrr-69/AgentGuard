#include "review_synthetic.hpp"
#include <iostream>

namespace {
using namespace agentguard;
void check(bool value) { if (!value) throw std::runtime_error("synthetic review check failed"); }
template<class F> void rejected(F&& fn) {
    bool denied = false;
    try { fn(); } catch (const std::exception&) { denied = true; }
    check(denied);
}
}
int main() {
    try {
        synthetic::review_fixture::Fixture f;
        auto id = f.propose("demo-approved");
        check(f.host.executor->calls == 0);
        std::cout << "Agent paused for approval; executor calls 0\n";
        auto reader = f.login("reader"), reviewer = f.login("reviewer");
        rejected([&] { (void)f.reviews.inspect(reader.token, id, true); });
        std::cout << "Read-only operator rejected\n";
        auto view = f.reviews.inspect(reviewer.token, id, true);
        check(view.action.principal == policy::Principal{"demo", "agent"} &&
              view.action.tool_id == "document.write" && view.request_id == "demo-approved");
        std::cout << "Reviewer inspected verified synthetic action\n";
        f.reviews.decide(reviewer.token, view.handle, true);
        check(f.host.executor->calls == 0);
        auto audit = f.host.store.read_audit(id);
        check(std::any_of(audit.begin(), audit.end(), [](const auto& e) {
            return e.event.kind == storage::AuditKind::approval_decision &&
                   e.event.outcome == storage::AuditOutcome::approved;
        }));
        std::cout << "Approval and audit committed; executor calls 0\n";
        auto request = synthetic::request("document.write", "doc2", "demo-approved", "synthetic:changed", id);
        check(f.host.call(request).outcome == gateway::Outcome::execution_succeeded);
        check(f.host.executor->calls == 1 && synthetic::content(f.dir.path, "doc2") == "synthetic:changed");
        check(f.host.call(request).outcome != gateway::Outcome::execution_succeeded);
        check(f.host.call(synthetic::request("document.write", "doc2", "demo-approved", "synthetic:other", id)).outcome
              != gateway::Outcome::execution_succeeded);
        std::cout << "Matching request executed once; replay and substitution rejected\n";
        auto rejected_id = f.propose("demo-rejected");
        auto no = f.reviews.inspect(reviewer.token, rejected_id, false);
        f.reviews.decide(reviewer.token, no.handle, false);
        check(f.host.call(synthetic::request("document.write", "doc2", "demo-rejected",
              "synthetic:changed", rejected_id)).outcome != gateway::Outcome::execution_succeeded);
        auto stale = f.propose("demo-stale");
        auto pending = f.reviews.inspect(reviewer.token, stale, true);
        auto approved_stale = f.propose("demo-old-approved");
        auto old_view = f.reviews.inspect(reviewer.token, approved_stale, true);
        f.reviews.decide(reviewer.token, old_view.handle, true);
        f.activation.suspend();
        auto next = f.publications.publish(synthetic::review_fixture::policy_text("v2"), "v1", "synthetic-publish");
        auto gen = f.activation.stage(next); f.activation.acknowledge(gen, "synthetic-ack");
        rejected([&] { f.reviews.decide(reviewer.token, pending.handle, true); });
        f.host.stop(); // Release the exclusive database owner before replacing the gateway.
        durable::Gateway newer(f.host.store, f.host.budgets, f.host.approvals, f.host.auth,
            *f.activation.acquire(), f.host.executor, {}, {},
            std::shared_ptr<const policy::Admission>(&f.activation, [](const policy::Admission*) {}));
        check(newer.handle(f.host.credential, synthetic::request("document.write", "doc2",
              "demo-old-approved", "synthetic:changed", approved_stale)).outcome != gateway::Outcome::execution_succeeded);
        check(f.host.executor->calls == 1 && synthetic::content(f.dir.path, "doc2") == "synthetic:changed");
        std::cout << "Rejection and stale policy caused no execution\n";
        return 0;
    } catch (const std::exception&) {
        std::cerr << "Synthetic review demonstration failed\n"; return 1;
    }
}
