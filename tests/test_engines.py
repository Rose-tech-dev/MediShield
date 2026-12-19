"""Regression tests cross the same interfaces used by the CLI and backend."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engines.injection.detector import InjectionDetector
from engines.phishing.analyzer import PhishingAnalyzer
from engines.data_protection.protector import DataProtector, DataClassification


class EngineRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((ROOT / "evaluation/cases.json").read_text(encoding="utf-8"))["cases"]

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.protector = DataProtector(log_dir=self.temp.name)

    def test_labeled_injection_cases(self):
        detector = InjectionDetector()
        for case in self.cases:
            if case["module"] == "injection":
                with self.subTest(case=case["id"]):
                    self.assertEqual(bool(detector.scan(case["input"])), case["expected"])

    def test_labeled_phishing_cases(self):
        analyzer = PhishingAnalyzer()
        for case in self.cases:
            if case["module"] == "phishing":
                with self.subTest(case=case["id"]):
                    report = analyzer.analyze_url(case["url"]) if "url" in case else analyzer.analyze_text(case["input"])
                    self.assertEqual(report.risk_score >= 25, case["expected"])

    def test_labeled_data_cases(self):
        for case in self.cases:
            if case["module"] == "data":
                with self.subTest(case=case["id"]):
                    report = self.protector.scan_text(case["input"])
                    self.assertEqual(bool(report.sensitive_items), case["expected"])
                    types = {item.data_type for item in report.sensitive_items}
                    for required in case.get("types", []):
                        self.assertIn(required, types)

    def test_patient_identifier_is_restricted_and_preview_redacted(self):
        report = self.protector.scan_text("Patient MRN: PAT-12345 DOB: 12/05/1990")
        self.assertEqual(report.classification, DataClassification.RESTRICTED)
        self.assertNotIn("PAT-12345", report.scanned_text_preview)
        self.assertNotIn("12/05/1990", report.scanned_text_preview)

    def test_nested_structured_input_is_scanned(self):
        findings = InjectionDetector().scan_dict({"visits": [{"note": "../../etc/passwd"}]})
        self.assertTrue(findings)
        self.assertEqual(findings[0].location, "visits[0].note")

    def test_data_scan_handles_empty_input(self):
        report = self.protector.scan_text("")
        self.assertEqual(report.classification, DataClassification.PUBLIC)
        self.assertEqual(report.sensitive_items, [])


if __name__ == "__main__":
    unittest.main()
