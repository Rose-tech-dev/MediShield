"""Reproducible metrics for the checked-in synthetic corpus, without network I/O."""
import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engines.injection.detector import InjectionDetector
from engines.phishing.analyzer import PhishingAnalyzer
from engines.data_protection.protector import DataProtector


def evaluate():
    source = (ROOT / "evaluation/cases.json").read_bytes()
    dataset = json.loads(source)
    injection, phishing, data = InjectionDetector(), PhishingAnalyzer(), DataProtector()
    metrics = {}
    for module in ("injection", "phishing", "data"):
        counts = dict(tp=0, tn=0, fp=0, fn=0)
        failures = []
        cases = [case for case in dataset["cases"] if case["module"] == module]
        started = time.perf_counter()
        for case in cases:
            if module == "injection":
                detected = bool(injection.scan(case["input"]))
            elif module == "phishing":
                report = phishing.analyze_url(case["url"]) if "url" in case else phishing.analyze_text(case["input"])
                detected = report.risk_score >= 25
            else:
                detected = bool(data.scan_text(case["input"]).sensitive_items)
            expected = case["expected"]
            counts["tp" if detected and expected else "fp" if detected else "fn" if expected else "tn"] += 1
            if detected != expected:
                failures.append(case["id"])
        precision = counts["tp"] / (counts["tp"] + counts["fp"]) if counts["tp"] + counts["fp"] else 0
        recall = counts["tp"] / (counts["tp"] + counts["fn"]) if counts["tp"] + counts["fn"] else 0
        metrics[module] = {
            "cases": len(cases), **counts, "precision": round(precision, 4), "recall": round(recall, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4) if precision + recall else 0,
            "false_positive_rate": round(counts["fp"] / (counts["fp"] + counts["tn"]), 4),
            "mean_ms": round((time.perf_counter() - started) * 1000 / len(cases), 3),
            "failed_case_ids": failures,
        }
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_version": dataset["version"], "dataset_sha256": hashlib.sha256(source).hexdigest(),
        "scope": dataset["description"], "phishing_positive_threshold": 25,
        "total_cases": len(dataset["cases"]), "modules": metrics,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for module, metrics in report["modules"].items():
        print(f"{module}: {metrics['cases']} cases | precision={metrics['precision']:.1%} recall={metrics['recall']:.1%} | FP={metrics['fp']} FN={metrics['fn']}")
    print("Scope: synthetic regression corpus only. Scores are heuristic, not probabilities.")


if __name__ == "__main__":
    main()
