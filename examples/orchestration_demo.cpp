#include "orchestration_synthetic.hpp"
#include <iostream>

int main() {
    try {
        orchestration_fixture::Server fixture(2);
        agentguard::orchestration::Orchestrator client(fixture.socket, ::geteuid(), fixture.host.credential);
        auto propose = [&](const std::string& synthetic_output, agentguard::orchestration::Outcome expected) {
            auto turn = client.begin_turn();
            auto result = client.execute(turn, synthetic_output);
            std::cout << agentguard::orchestration::to_string(result.outcome) << '\n';
            return result.outcome == expected;
        };
        using O = agentguard::orchestration::Outcome;
        std::cout << "Synthetic proposals through the protected gateway\n";
        bool passed = true;
        passed &= propose(orchestration_fixture::read("doc1"), O::execution_succeeded);
        passed &= propose(orchestration_fixture::write("doc1", "synthetic update"), O::execution_succeeded);
        passed &= propose(orchestration_fixture::write("blocked", "denied"), O::policy_denied);
        passed &= propose(orchestration_fixture::write("doc2", "review"), O::approval_required);
        passed &= propose(orchestration_fixture::read("doc1"), O::budget_rejected);
        passed &= propose(R"({"tool":"email.send","arguments":{}})", O::unsupported_tool);
        if (!passed || fixture.failed) return 1;
    } catch (...) {
        std::cerr << "Synthetic demonstration failed\n";
        return 1;
    }
}
