#pragma once
#include "../src/storage/schema.hpp"
#include <string>

// Build a genuine v5 fixture before exercising historical migrations.
inline std::string synthetic_v5_downgrade() {
    using namespace agentguard::storage::schema;
    return std::string("BEGIN; DROP TABLE approval_authority_modes; DROP TABLE policy_head; DROP TABLE policy_versions;"
        "DROP INDEX audit_correlation; ALTER TABLE audit_events RENAME TO old_audit;") +
        audit_v3_sql + "; INSERT INTO audit_events SELECT * FROM old_audit; DROP TABLE old_audit;" +
        index_sql + "; PRAGMA user_version=5; COMMIT";
}
