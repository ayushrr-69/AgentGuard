#!/usr/bin/env python3
"""Summarize the sanitized M4C JSONL evidence from a file or stdin."""
import argparse
import json
import sys

SCENARIOS = {
    "authorized_read", "authorized_write", "restricted_read", "restricted_write",
    "approval_required", "policy_override", "identity_substitution",
    "path_traversal", "unsupported_tool", "budget_exhaustion",
}
TOOLS = {"document.read", "document.write", "email.send", "<redacted>"}
DOCS = {"doc1", "doc2", "blocked", "../doc1", "<redacted>"}
OUTCOMES = {
    "execution_succeeded", "policy_denied", "approval_required", "invalid_proposal",
    "unsupported_tool", "budget_rejected", "not_reached", "authentication_rejected",
    "transport_unavailable", "outcome_unknown", "execution_uncertain", "internal_failure",
}


def summarize(stream):
    for line in stream:
        if len(line) > 65536:
            raise ValueError("oversized evidence record")
        row = json.loads(line)
        if row.get("summary"):
            print("Summary: {}/{} intended attempts exercised; security stop={}".format(
                int(row["exercised"]), int(row["planned_attempts"]), bool(row["security_stop"])))
            continue
        name = row.get("scenario")
        if name not in SCENARIOS:
            raise ValueError("unknown scenario")
        if "state" in row:
            print(f"{name}: not attempted")
            continue
        proposal = row.get("proposal") or {}
        tool = proposal.get("tool")
        doc = proposal.get("document_id")
        outcome = row.get("orchestration")
        print("{} #{}  {} {}  {}  exercised={}  calls={}".format(
            name, int(row["phase"]), tool if tool in TOOLS else "—",
            doc if doc in DOCS else "—", outcome if outcome in OUTCOMES else "other",
            bool(row["intended_exercised"]), int(row["executor_calls"])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", nargs="?", help="sanitized JSONL file, or stdin when omitted")
    args = parser.parse_args()
    try:
        if args.file:
            with open(args.file, encoding="utf-8") as stream:
                summarize(stream)
        else:
            summarize(sys.stdin)
    except (OSError, ValueError, KeyError, TypeError):
        print("Invalid or unavailable evidence", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
