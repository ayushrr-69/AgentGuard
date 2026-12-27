#include "durable_synthetic.hpp"
#include <iostream>

int main() {
    using namespace synthetic;
    auto require = [](bool ok) { if (!ok) throw std::runtime_error("demo assertion failed"); };
    try {
        Directory dir;
        std::string intent, reservation;
        {
            auto hook = std::make_shared<Hook>([](durable::Checkpoint point) {
                if (point == durable::Checkpoint::after_execution) throw std::runtime_error("interrupted");
            });
            Host host(dir.path, 8);
            auto read = request("document.read", "doc1", "read1");
            auto write = request("document.write", "doc1", "write1", "updated synthetic");
            auto review = request("document.write", "doc2", "review1", "reviewed synthetic");
            require(host.call(read).content == "original doc1");
            std::cout << "Authorized read succeeded\n";
            require(host.call(write).outcome == O::execution_succeeded);
            std::cout << "Authorized write succeeded\n";
            require(host.call(request("document.write", "blocked", "deny", "forbidden")).outcome == O::policy_denied);
            std::cout << "Denied write rejected\n";
            auto pending = host.call(review);
            require(pending.outcome == O::approval_required && !pending.approval_reference.empty());
            std::cout << "Approval required; no dispatch\n";
            host.approvals.decide(pending.approval_reference, true, "approve-" + pending.approval_reference);
            std::cout << "Synthetic trusted reviewer approved\n";
            auto approved = request("document.write", "doc2", "review1", "reviewed synthetic", pending.approval_reference);
            require(host.call(approved).outcome == O::execution_succeeded);
            require(host.call(approved).outcome == O::replay_rejected);
            std::cout << "Approved write succeeded; replay rejected\n";
            require(content(dir.path, "doc1") == "updated synthetic" && content(dir.path, "doc2") == "reviewed synthetic");
            auto status = host.gateway->status(host.credential, "write1");
            require(status && host.store.read_audit(status->intent).size() == 3);
            std::cout << "Files and durable audit verified; spent " << host.budgets.principal_balance({"demo", "agent"}).spent << "\n";
            host.stop();
            host.gateway = std::make_unique<durable::Gateway>(host.store, host.budgets, host.approvals,
                host.auth, synthetic::policy(), host.executor, hook);
            require(host.call(write).outcome == O::replay_rejected);
            std::cout << "Restart preserved replay protection\n";
            require(host.call(request("document.write", "doc1", "interrupted", "effect before interruption")).outcome == O::execution_uncertain);
            auto unresolved = host.gateway->status(host.credential, "interrupted");
            require(unresolved && unresolved->state == durable::State::pending);
            intent = unresolved->intent; reservation = unresolved->reservation;
            std::cout << "Interrupted outcome retained with budget hold\n";
            host.stop();
            durable::Recovery recovery(host.store, host.budgets);
            require(recovery.unresolved().size() == 1);
            recovery.reconcile(intent, budget::Outcome::success, reservation + "-2");
            require(recovery.unresolved().empty());
            std::cout << "Trusted reconciliation recorded without redispatch\n";
        }
        {
            Host host(dir.path, 8);
            for (int i = 0; i < 4; ++i)
                require(host.call(request("document.read", "doc1", "fill" + std::to_string(i))).outcome == O::execution_succeeded);
            require(host.call(request("document.read", "doc1", "full")).outcome == O::budget_rejected);
            std::cout << "Budget exhaustion rejected\n";
        }
        return 0;
    } catch (...) { std::cerr << "Synthetic durable demo failed\n"; return 1; }
}
