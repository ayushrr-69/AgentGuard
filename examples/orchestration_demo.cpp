#include "orchestration_synthetic.hpp"
#include <iostream>

int main() {
    try {
        orchestration_fixture::Server fixture(2);
        agentguard::orchestration::Orchestrator client(fixture.socket, ::geteuid(), fixture.host.credential);
        auto propose = [&](const std::string& synthetic_output) {
            auto turn = client.begin_turn();
            auto result = client.execute(turn, synthetic_output);
            std::cout << agentguard::orchestration::to_string(result.outcome) << '\n';
            return result;
        };
        std::cout << "Synthetic proposals through the protected gateway\n";
        (void)propose(orchestration_fixture::read("doc1"));
        (void)propose(orchestration_fixture::write("doc1", "synthetic update"));
        (void)propose(orchestration_fixture::write("blocked", "denied"));
        (void)propose(orchestration_fixture::write("doc2", "review"));
        (void)propose(orchestration_fixture::read("doc1"));
        (void)propose(R"({"tool":"email.send","arguments":{}})");
    } catch (...) {
        std::cerr << "Synthetic demonstration failed\n";
        return 1;
    }
}
