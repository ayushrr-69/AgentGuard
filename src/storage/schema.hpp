#pragma once

// Shared exact SQLite DDL for the durable storage contract.
namespace agentguard::storage::schema {
inline constexpr int application_id = 0x41474744;
inline constexpr int schema_version = 7;
inline constexpr char state_sql[] =
    "CREATE TABLE state_records (key TEXT PRIMARY KEY NOT NULL CHECK(length(key) BETWEEN 1 AND 64),"
    "value BLOB NOT NULL CHECK(length(value)<=1024)) STRICT";
inline constexpr char audit_sql[] =
    "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
    "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
    "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
    "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
    "(kind=3 AND outcome IN (5,6,7)))) STRICT";
inline constexpr char index_sql[] = "CREATE INDEX audit_correlation ON audit_events(correlation,sequence)";
inline constexpr char audit_v2_sql[] =
    "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
    "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
    "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
    "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
    "(kind=3 AND outcome IN (5,6,7)) OR (kind=4 AND outcome=8))) STRICT";
inline constexpr char requests_sql[] =
    "CREATE TABLE approval_requests (issuer TEXT NOT NULL,subject TEXT NOT NULL,request_id TEXT NOT NULL,"
    "digest BLOB NOT NULL CHECK(length(digest)=32),claimed INTEGER NOT NULL CHECK(claimed IN (0,1)),"
    "PRIMARY KEY(issuer,subject,request_id)) STRICT";
inline constexpr char approvals_sql[] =
    "CREATE TABLE approvals (id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),"
    "issuer TEXT NOT NULL,subject TEXT NOT NULL,request_id TEXT NOT NULL,"
    "digest BLOB NOT NULL CHECK(length(digest)=32),state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 5),"
    "expires INTEGER NOT NULL CHECK(expires>0),approver_issuer TEXT NOT NULL,approver_subject TEXT NOT NULL,"
    "UNIQUE(issuer,subject,request_id)) STRICT";
inline constexpr char clock_sql[] =
    "CREATE TABLE approval_clock (singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
    "last_ms INTEGER NOT NULL CHECK(last_ms>=0)) STRICT";
inline constexpr char audit_v3_sql[] =
    "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
    "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
    "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
    "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
    "(kind=3 AND outcome IN (5,6,7)) OR (kind=4 AND outcome=8) OR "
    "(kind=5 AND outcome=9) OR (kind=6 AND outcome IN (10,11,12)))) STRICT";
inline constexpr char config_sql[] =
    "CREATE TABLE budget_config (singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
    "digest BLOB NOT NULL CHECK(length(digest)=32)) STRICT";
inline constexpr char accounts_sql[] =
    "CREATE TABLE budget_accounts (scope INTEGER NOT NULL CHECK(scope IN (1,2)),"
    "issuer TEXT NOT NULL,subject TEXT NOT NULL,document TEXT NOT NULL,"
    "limit_units INTEGER NOT NULL CHECK(limit_units BETWEEN 1 AND 1000000000),"
    "spent INTEGER NOT NULL CHECK(spent>=0 AND spent<=limit_units),"
    "reserved INTEGER NOT NULL CHECK(reserved>=0 AND reserved<=limit_units-spent),"
    "PRIMARY KEY(scope,issuer,subject,document)) STRICT";
inline constexpr char reservations_sql[] =
    "CREATE TABLE reservations (id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),"
    "issuer TEXT NOT NULL,subject TEXT NOT NULL,request_id TEXT NOT NULL,"
    "digest BLOB NOT NULL CHECK(length(digest)=32),document TEXT NOT NULL,"
    "state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 4),created_ms INTEGER NOT NULL CHECK(created_ms>0),"
    "binding_hash BLOB NOT NULL CHECK(length(binding_hash)=32),"
    "UNIQUE(issuer,subject,request_id)) STRICT";
inline constexpr char principal_index_sql[] =
    "CREATE INDEX reservation_principal ON reservations(issuer,subject,id)";
inline constexpr char document_index_sql[] =
    "CREATE INDEX reservation_document ON reservations(document,id)";
inline constexpr char intents_sql[] =
    "CREATE TABLE dispatch_intents (id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=32),"
    "reservation TEXT NOT NULL UNIQUE,issuer TEXT NOT NULL,subject TEXT NOT NULL,request_id TEXT NOT NULL,"
    "digest BLOB NOT NULL CHECK(length(digest)=32),state INTEGER NOT NULL CHECK(state BETWEEN 1 AND 4),"
    "created_ms INTEGER NOT NULL CHECK(created_ms>0),seal BLOB NOT NULL CHECK(length(seal)=32),"
    "UNIQUE(issuer,subject,request_id)) STRICT";
inline constexpr char intent_index_sql[] = "CREATE INDEX unresolved_intents ON dispatch_intents(state,id)";
inline constexpr char audit_v6_sql[] =
    "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
    "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
    "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
    "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
    "(kind=3 AND outcome IN (5,6,7)) OR (kind=4 AND outcome=8) OR "
    "(kind=5 AND outcome=9) OR (kind=6 AND outcome IN (10,11,12)) OR (kind=7 AND outcome=13))) STRICT";
inline constexpr char approval_modes_sql[] =
    "CREATE TABLE approval_authority_modes (approval_id TEXT PRIMARY KEY NOT NULL CHECK(length(approval_id)=32),"
    "mode INTEGER NOT NULL CHECK(mode IN (1,2)),policy_digest TEXT NOT NULL "
    "CHECK((mode=1 AND policy_digest='') OR (mode=2 AND length(policy_digest)=64 AND policy_digest NOT GLOB '*[^0-9a-f]*'))) STRICT";
inline constexpr char audit_v7_sql[] =
    "CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY,correlation TEXT NOT NULL "
    "CHECK(length(correlation)=32 AND correlation NOT GLOB '*[^0-9a-f]*'),"
    "kind INTEGER NOT NULL,outcome INTEGER NOT NULL,timestamp_ms INTEGER NOT NULL CHECK(timestamp_ms>0),"
    "CHECK((kind=1 AND outcome IN (1,2,3)) OR (kind=2 AND outcome=4) OR "
    "(kind=3 AND outcome IN (5,6,7)) OR (kind=4 AND outcome=8) OR "
    "(kind=5 AND outcome=9) OR (kind=6 AND outcome IN (10,11,12)) OR "
    "(kind=7 AND outcome=13) OR (kind=8 AND outcome IN (14,15)))) STRICT";
inline constexpr char versions_sql[] =
    "CREATE TABLE policy_versions (version TEXT PRIMARY KEY NOT NULL CHECK(length(version) BETWEEN 1 AND 128),"
    "digest BLOB NOT NULL CHECK(length(digest)=32),"
    "canonical BLOB NOT NULL CHECK(length(canonical) BETWEEN 1 AND 65536),"
    "published_ms INTEGER NOT NULL CHECK(published_ms>0),"
    "issuer TEXT NOT NULL,subject TEXT NOT NULL) STRICT";
inline constexpr char head_sql[] =
    "CREATE TABLE policy_head (singleton INTEGER PRIMARY KEY CHECK(singleton=1),version TEXT NOT NULL) STRICT";
inline constexpr char immutable_update_sql[] =
    "CREATE TRIGGER policy_versions_no_update BEFORE UPDATE ON policy_versions "
    "BEGIN SELECT RAISE(ABORT,'immutable policy'); END";
inline constexpr char immutable_delete_sql[] =
    "CREATE TRIGGER policy_versions_no_delete BEFORE DELETE ON policy_versions "
    "BEGIN SELECT RAISE(ABORT,'immutable policy'); END";
inline constexpr char immutable_insert_sql[] =
    "CREATE TRIGGER policy_versions_no_replace BEFORE INSERT ON policy_versions "
    "WHEN EXISTS(SELECT 1 FROM policy_versions WHERE version=NEW.version) "
    "BEGIN SELECT RAISE(ABORT,'immutable policy'); END";
} // namespace agentguard::storage::schema
