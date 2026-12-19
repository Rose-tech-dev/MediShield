#!/usr/bin/env python3
"""
MediShield Toolkit - Command Line Interface
Hospital-focused security toolkit for Injection detection, Phishing analysis, and Data Protection.
"""

import argparse
import json
import sys
from pathlib import Path

# Add engines to path
sys.path.insert(0, str(Path(__file__).parent))

from engines.injection.detector import InjectionDetector, Severity
from engines.phishing.analyzer import PhishingAnalyzer, report_to_dict as phishing_to_dict
from engines.data_protection.protector import DataProtector, report_to_dict as data_to_dict
from engines.sbom.analyzer import analyze_sbom


def cmd_inject(args):
    detector = InjectionDetector()
    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="ignore")
    else:
        text = args.input or ""

    findings = detector.scan(text, context=args.context or "cli")
    summary = detector.get_summary(findings)

    if args.json:
        output = {
            "summary": summary,
            "findings": [
                {
                    "attack_type": f.attack_type,
                    "severity": f.severity.value,
                    "matched": f.matched_pattern,
                    "description": f.description,
                    "recommendation": f.recommendation,
                    "location": f.location
                } for f in findings
            ]
        }
        print(json.dumps(output, indent=2))
    else:
        print("\nMediShield Injection Scan")
        print("=" * 50)
        print(f"Total findings: {summary['total']}")
        print(f"Critical: {summary['critical']} | High: {summary['high']} | Medium: {summary['medium']}")
        print("-" * 50)
        for f in findings:
            print(f"[{f.severity.value:8}] {f.attack_type}")
            print(f"           {f.description}")
            print(f"           → {f.recommendation}")
            print()


def cmd_phish(args):
    analyzer = PhishingAnalyzer()

    if args.url:
        report = analyzer.analyze_url(args.url)
    elif args.file:
        content = Path(args.file).read_text(encoding="utf-8", errors="ignore")
        report = analyzer.analyze_text(content, input_type="file")
    else:
        report = analyzer.analyze_text(args.input or "", input_type="text")

    if args.json:
        print(json.dumps(phishing_to_dict(report), indent=2))
    else:
        print("\nMediShield Phishing Analysis")
        print("=" * 50)
        print(f"Risk Level : {report.risk_level.value}")
        print(f"Risk Score : {report.risk_score}/100")
        print("-" * 50)
        if report.indicators:
            print("Indicators:")
            for i in report.indicators:
                print(f"  [{i.risk.value}] {i.name}: {i.description}")
        else:
            print("No strong indicators found.")
        print("\nRecommendations:")
        for r in report.recommendations:
            print(f"  • {r}")


def cmd_data(args):
    protector = DataProtector(log_dir=args.log_dir or "logs")

    if args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="ignore")
    else:
        text = args.input or ""

    report = protector.scan_text(text)

    if args.json:
        print(json.dumps(data_to_dict(report), indent=2))
    else:
        print("\nMediShield Data Protection Scan")
        print("=" * 50)
        print(f"Classification : {report.classification.value}")
        print(f"Risk Score     : {report.risk_score}/100")
        print("-" * 50)
        if report.sensitive_items:
            print("Sensitive items:")
            for item in report.sensitive_items:
                print(f"  • {item.data_type}: {item.value_preview} [{item.sensitivity.value}]")
        else:
            print("No sensitive patterns detected.")
        print("\nRecommendations:")
        for r in report.recommendations:
            print(f"  • {r}")


def cmd_audit(args):
    protector = DataProtector(log_dir=args.log_dir or "logs")
    log_path = protector.log_access(
        user=args.user,
        resource=args.resource,
        action=args.action,
        success=not args.failed,
        details=args.details
    )
    print(f"Access logged → {log_path}")


def cmd_sbom(args):
    if args.file:
        if Path(args.file).stat().st_size > 512000:
            raise ValueError("SBOM exceeds the 512 KB analysis limit.")
        text = Path(args.file).read_text(encoding="utf-8")
    else:
        text = getattr(args, "sbom", None) or args.input or ""
    report = analyze_sbom(text, args.criticality)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("\nMediShield SBOM Risk Review")
        print("=" * 50)
        print(f"Format: {report['format']} | Components: {report['component_count']}")
        print(f"Device context: {report['device_criticality_label']}")
        print(f"Embedded findings: {report['vulnerability_count']}")
        print("-" * 50)
        for finding in report["findings"]:
            print(f"[{finding['priority']:12}] {finding['id']} · {finding['component']['name']}@{finding['component']['version']}")
            print(f"               Severity: {finding['severity']} · CVSS: {finding['cvss_score']}")
            print(f"               {finding['description']}")
        print("\nCoverage: " + report["advisory_coverage"])
        print(report["limitations"])


def main():
    parser = argparse.ArgumentParser(
        description="MediShield Toolkit - Hospital Security Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python medishield_cli.py inject --input "admin' OR 1=1--"
  python medishield_cli.py phish --url "http://hospital-login.tk/verify"
  python medishield_cli.py data --input "Patient MRN: PAT-12345 DOB: 01/02/1990"
  python medishield_cli.py sbom --file device.cdx.json --criticality life_sustaining
  python medishield_cli.py audit --user dr.smith --resource patient/123 --action VIEW
        """
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # inject
    p_inj = sub.add_parser("inject", help="Scan for injection attacks")
    p_inj.add_argument("--input", "-i", help="Text to scan")
    p_inj.add_argument("--file", "-f", help="File to scan")
    p_inj.add_argument("--context", default="cli", help="Context label")
    p_inj.add_argument("--json", action="store_true", help="Output JSON")
    p_inj.set_defaults(func=cmd_inject)

    # phish
    p_phish = sub.add_parser("phish", help="Analyze for phishing")
    p_phish.add_argument("--input", "-i", help="Text / email body")
    p_phish.add_argument("--url", "-u", help="URL to analyze")
    p_phish.add_argument("--file", "-f", help="File containing text/email")
    p_phish.add_argument("--json", action="store_true")
    p_phish.set_defaults(func=cmd_phish)

    # data
    p_data = sub.add_parser("data", help="Scan for sensitive data / PHI")
    p_data.add_argument("--input", "-i", help="Text to scan")
    p_data.add_argument("--file", "-f", help="File to scan")
    p_data.add_argument("--log-dir", default="logs")
    p_data.add_argument("--json", action="store_true")
    p_data.set_defaults(func=cmd_data)

    p_sbom = sub.add_parser("sbom", help="Review CycloneDX or SPDX JSON software inventories")
    p_sbom.add_argument("--input", help="SBOM JSON content")
    p_sbom.add_argument("--file", "-f", help="Path to a CycloneDX or SPDX JSON file")
    p_sbom.add_argument("--criticality", choices=["life_sustaining", "clinical", "clinical_support", "administrative"], default="clinical")
    p_sbom.add_argument("--json", action="store_true")
    p_sbom.set_defaults(func=cmd_sbom)

    # audit
    p_audit = sub.add_parser("audit", help="Write an access audit log entry")
    p_audit.add_argument("--user", required=True)
    p_audit.add_argument("--resource", required=True)
    p_audit.add_argument("--action", required=True)
    p_audit.add_argument("--failed", action="store_true")
    p_audit.add_argument("--details", default="")
    p_audit.add_argument("--log-dir", default="logs")
    p_audit.set_defaults(func=cmd_audit)

    for scan_parser in (p_inj, p_phish, p_data, p_sbom):
        scan_parser.add_argument("--request-stdin", action="store_true", help="Read a bounded JSON scan request from standard input")

    args = parser.parse_args()
    if getattr(args, "request_stdin", False):
        if args.input or args.file or getattr(args, "url", None):
            parser.error("Do not combine --request-stdin with input, URL, or file arguments.")
        try:
            raw = sys.stdin.read(2_097_153)
            if len(raw) > 2_097_152:
                raise ValueError("Request is too large.")
            request = json.loads(raw)
            allowed = {"input", "context"} if args.command == "inject" else {"input", "url"} if args.command == "phish" else {"sbom", "device_criticality"} if args.command == "sbom" else {"input"}
            if not isinstance(request, dict) or set(request) - allowed:
                raise ValueError("Request contains unsupported fields.")
            for key, value in request.items():
                limit = 2048 if key == "url" else 64 if key in {"context", "device_criticality"} else 512000 if key == "sbom" else 12000
                if not isinstance(value, str) or not value.strip() or len(value) > limit:
                    raise ValueError(f"Invalid {key} field.")
                setattr(args, key, value)
            if not request.get("input") and not request.get("url") and not request.get("sbom"):
                raise ValueError("Input or URL is required.")
            if args.command == "sbom" and request.get("device_criticality") not in {None, "life_sustaining", "clinical", "clinical_support", "administrative"}:
                raise ValueError("Invalid device criticality.")
            if args.command == "sbom" and request.get("device_criticality"):
                args.criticality = request["device_criticality"]
        except ValueError as error:
            parser.error(str(error))
    try:
        args.func(args)
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
