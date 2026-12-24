#include "agentguard/storage.hpp"

#include <filesystem>
#include <iostream>

int main(int argc, char** argv) {
    using namespace agentguard::storage;
    if (argc != 2 || !std::filesystem::path(argv[1]).is_absolute() || std::filesystem::exists(argv[1])) {
        std::cerr << "Provide an absolute, unused path in a private synthetic directory.\n";
        return 2;
    }
    const std::string correlation = "00112233445566778899aabbccddeeff";
    try {
        {
            Store store(argv[1]);
            auto transaction = store.begin();
            transaction.put_state("demo.status", "ready");
            transaction.append_audit({correlation, AuditKind::decision, AuditOutcome::allowed, 1});
            transaction.commit();
        }
        Store reopened(argv[1]);
        const auto state = reopened.get_state("demo.status");
        const auto events = reopened.read_audit(correlation);
        if (!state || *state != "ready" || events.size() != 1) return 1;
        std::cout << "Reopened state: " << *state << "\nAudit: "
                  << to_string(events.front().event.kind) << " "
                  << to_string(events.front().event.outcome) << "\n";
    } catch (const Error& e) {
        std::cerr << to_string(e.code()) << " (SQLite " << e.sqlite_code() << ")\n";
        return 1;
    }
}
