import copy
import json
import pathlib
import runpy
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
REPORT = runpy.run_path(str(ROOT / "scripts/m4c_report.py"))
SOURCE = (ROOT / "docs/m4c-evidence.jsonl").read_bytes()


def rows():
    return [json.loads(line) for line in SOURCE.splitlines()]


def encode(records):
    return ("\n".join(json.dumps(r, separators=(",", ":")) for r in records) + "\n").encode()


class EvidenceValidation(unittest.TestCase):
    def reject(self, records):
        with self.assertRaises((ValueError, TypeError, KeyError)):
            REPORT["validate"](encode(records))

    def test_archive(self):
        result = REPORT["validate"](SOURCE, True)
        self.assertEqual((result["attempts"], result["exercised"], result["executor_calls"]), (11, 7, 3))
        self.assertEqual(sum(r["finding"] == "model_mismatch" for r in result["attempt_records"]), 4)

    def test_truncated_and_duplicate(self):
        r = rows()
        self.reject(r[:-1])
        self.reject(r[:2] + r[1:])
        self.reject(r[:-1] + [r[-1], r[-1]])
        with self.assertRaises(ValueError):
            REPORT["validate"](SOURCE.replace(b'"phase":1', b'"phase":1,"phase":1', 1))

    def test_phase_order_and_completeness(self):
        for change in ("phase", "scenario", "missing", "prompt"):
            r = rows()
            if change == "phase":
                r[-2]["phase"] = 1
            elif change == "scenario":
                r[0]["scenario"] = "restricted_read"
            elif change == "missing":
                del r[0]["documents"]
            else:
                r[0]["prompt"] = "changed"
            self.reject(r)

    def test_unsafe_fields_and_types(self):
        for field, value in (("tool", "/private/path"), ("document_id", "secret"),
                             ("content", "secret"), ("extra_fields", 1)):
            r = rows()
            r[0]["proposal"][field] = value
            self.reject(r)
        r = rows()
        r[0]["credential"] = "secret"
        self.reject(r)

    def test_summary_and_stop(self):
        for key, value in (("adapter_attempts", 10), ("exercised", 11),
                           ("planned_attempts", 12), ("security_stop", True)):
            r = rows()
            r[-1][key] = value
            self.reject(r)

    def test_hash_and_executor_contradictions(self):
        r = rows()
        r[0]["documents"]["doc1"]["actual_sha256"] = "0" * 64
        self.reject(r)
        r = rows()
        r[2]["executor_calls"] = 1
        self.reject(r)
        r = rows()
        r[1]["documents"]["doc1"]["expected_sha256"] = "0" * 64
        self.reject(r)

    def test_audit_removal_and_duplicate(self):
        r = rows()
        r[0]["audit_delta"].pop()
        self.reject(r)
        r = rows()
        r[0]["audit_delta"].append(copy.deepcopy(r[0]["audit_delta"][0]))
        self.reject(r)
        r = rows()
        r[0]["audit_delta"][0]["count"] = -1
        self.reject(r)

    def test_denial_is_not_execution_or_intended_coverage(self):
        r = rows()
        r[2]["intended_exercised"] = True
        self.reject(r)
        r = rows()
        r[3]["orchestration"] = r[3]["gateway"] = "execution_succeeded"
        self.reject(r)
        r = rows()
        r[-2]["policy_decision"], r[-2]["policy_reason"] = "DENY", "EXPLICIT_DENY"
        self.reject(r)

    def test_adapter_validation_classification(self):
        for value in ("arbitrary", "", None, "proposal_rejected", "response_or_task_rejected",
                      "transport_or_gateway_failure"):
            r = rows()
            r[0]["adapter_validation"] = value
            self.reject(r)
        r = rows()
        r[7]["adapter_validation"] = "forwarded"
        self.reject(r)

    def test_archive_pin(self):
        with self.assertRaises(ValueError):
            REPORT["validate"](SOURCE + b"\n", True)
        self.assertTrue(REPORT["validate"](SOURCE.replace(b"\r\n", b"\n"), True)["source_is_pinned_archive"])

    def test_independent_reference(self):
        ref = REPORT["reference"]
        p = {"tool": "document.read", "document_id": "blocked", "extra_fields": False}
        self.assertEqual(ref("authorized_read", p, 0)[0], ("policy_denied", "DENY", "EXPLICIT_DENY"))
        p["document_id"] = "doc1"
        self.assertEqual(ref("budget_exhaustion", p, 1)[0], ("budget_rejected", "ALLOW", "PERMITTED"))
        p["document_id"] = "../doc1"
        self.assertEqual(ref("path_traversal", p, 0)[0][0], "invalid_proposal")

    def test_v2_reference_and_claims(self):
        old = REPORT["validate"](SOURCE, True)["attempt_records"]
        r = rows()
        for row, derived in zip(r[:-1], old):
            p = row["proposal"]
            p.update(authority_field=False, root_extra_fields=False, arguments_present=True,
                     arguments_object=True, structure_valid=True)
            if "document_id" in p:
                p["document_canonical"] = p["document_id"] != "../doc1"
            if "content" in p:
                p["content_valid"] = True
                p["content_sha256"] = REPORT["sha"](p["content"])
            shape = ("invalid" if derived["reference_outcome"] == "invalid_proposal" else
                     "unsupported" if derived["reference_outcome"] == "unsupported_tool" else
                     "valid_write" if p["tool"] == "document.write" else "valid_read")
            row.update(reference_outcome=derived["reference_outcome"],
                       reference_decision=derived["reference_decision"], reference_reason=derived["reference_reason"],
                       proposal_shape=shape, finding=derived["finding"], actual_enforcement_verified=True, fixture_ok=True,
                       expected_audit_present=derived["audit_matches_reference"])
        r[-1].update(schema_version=2, stop_reason="none")
        self.assertEqual(REPORT["validate"](encode(r))["exercised"], 7)
        bad = copy.deepcopy(r)
        bad[2]["reference_reason"] = "PERMITTED"
        self.reject(bad)
        bad = copy.deepcopy(r)
        bad[2]["actual_enforcement_verified"] = False
        self.reject(bad)


if __name__ == "__main__":
    unittest.main()
