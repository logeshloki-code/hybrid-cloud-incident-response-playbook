import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cloud_ir.detector import analyze
from cloud_ir.normalizers import normalize


class DetectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sample = json.loads((ROOT / "data/sample_events.json").read_text(encoding="utf-8"))["events"]

    def test_sample_triggers_three_scenario_types(self):
        report = analyze(self.sample)
        rule_ids = {alert["rule_id"] for alert in report["alerts"]}
        self.assertIn("ANOMALOUS_SIGN_IN", rule_ids)
        self.assertIn("CLOUD_PRIVILEGE_CHANGE", rule_ids)
        self.assertIn("SUSPICIOUS_STORAGE_ACCESS", rule_ids)
        self.assertEqual(report["events_processed"], len(self.sample))

    def test_cloudtrail_normalization(self):
        storage_item = next(item for item in self.sample if item["provider"] == "cloudtrail" and item["record"].get("eventID") == "ct-read-001")
        event = normalize("cloudtrail", storage_item["record"], 2)
        self.assertEqual(event["principal"], "arn:aws:iam::111122223333:user/lab-reader")
        self.assertEqual(event["details"]["bucket_name"], "demo-sensitive-bucket")
        self.assertEqual(event["action"], "GetObject")

    def test_aws_iam_change_triggers_privilege_alert(self):
        aws_iam = next(item for item in self.sample if item["provider"] == "cloudtrail" and item["record"].get("eventName") == "AttachRolePolicy")
        report = analyze([aws_iam])
        self.assertEqual(report["alert_count"], 1)
        self.assertEqual(report["alerts"][0]["rule_id"], "CLOUD_PRIVILEGE_CHANGE")

    def test_guardduty_finding_normalization(self):
        record = next(item["record"] for item in self.sample if item["provider"] == "guardduty")
        event = normalize("guardduty", record, 0)
        self.assertEqual(event["principal"], "deployment-operator")
        self.assertEqual(event["source_ip"], "203.0.113.19")
        self.assertGreaterEqual(event["severity"], 7)

    def test_rejects_unknown_provider(self):
        with self.assertRaises(ValueError):
            normalize("unknown", {}, 0)

    def test_rejects_bad_envelope(self):
        with self.assertRaises(ValueError):
            analyze([{"provider": "entra_id"}])


if __name__ == "__main__":
    unittest.main()
