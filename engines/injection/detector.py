"""Bounded, syntax-based indicators for manual injection analysis.

A finding identifies a recognizable pattern. It does not prove that an
application executes the input or that an exploit is possible.
"""
import html
import re
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List
from urllib.parse import unquote

MAX_INPUT = 12000


class Severity(Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


@dataclass
class Finding:
    attack_type: str
    severity: Severity
    matched_pattern: str
    description: str
    recommendation: str
    location: str = "input"


class InjectionDetector:
    def __init__(self):
        # Require combinations of syntax, not punctuation or command words alone.
        definitions = [
            ("Sql Injection", Severity.CRITICAL,
             r"\bunion\s+(?:all\s+)?select\b|['\"]\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|'[^'\n]{0,80}'\s*=\s*'[^'\n]{0,80}')",
             "SQL union or quoted boolean expression detected.",
             "Use parameterized queries and keep query structure separate from input."),
            ("Sql Injection", Severity.HIGH,
             r"['\"]\s*(?:--|/\*)|\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\s+'",
             "Query termination or database delay syntax detected.",
             "Review the query context and use parameterized database operations."),
            ("Xss", Severity.HIGH,
             r"<\s*script\b|<[^>\n]{0,300}\s+on(?:error|load|click|focus|mouseover)\s*=|\bjavascript\s*:",
             "Executable HTML or JavaScript URL syntax detected.",
             "Apply context-aware output encoding and a restrictive Content Security Policy."),
            ("Command Injection", Severity.CRITICAL,
             r"(?:;|\|\|?|&&|\$\()\s*(?:cat|ls|whoami|id|uname|wget|curl|nc|netcat|bash|sh|powershell|cmd|ping|nslookup)\b",
             "A shell separator is followed by a recognizable command.",
             "Avoid shell execution. Pass validated arguments directly to a safe API."),
            ("Command Injection", Severity.HIGH,
             r"\b(?:bash|sh|powershell|cmd)(?:\.exe)?\s+(?:-[a-z]+\s+|/c\s+)",
             "Explicit command interpreter invocation detected.",
             "Keep user input out of command interpreter invocations."),
            ("Path Traversal", Severity.HIGH,
             r"(?:\.\.[/\\])|/(?:etc/(?:passwd|shadow)|proc/self)\b|\\windows\\system32\\",
             "Parent-directory traversal or a sensitive system path detected.",
             "Resolve paths against an allowed root and verify containment before opening a file."),
            ("Ldap Injection", Severity.MEDIUM,
             r"\)\s*\(\s*[|&]\s*\(\s*[a-z][a-z0-9_-]*\s*=|\*\)\s*\([a-z][a-z0-9_-]*=",
             "An LDAP filter termination and additional filter clause were detected.",
             "Escape LDAP filter values with a library designed for the target context."),
            ("Nosql Injection", Severity.HIGH,
             r"[\"']?\$(?:ne|gt|lt|regex|where|exists|in)[\"']?\s*:",
             "A database query operator appears in supplied data.",
             "Validate request schemas and construct database filters from allowed fields."),
            ("Ssti", Severity.HIGH,
             r"\{\{[^{}\n]{0,160}(?:\*|__|config|request)[^{}\n]{0,160}\}\}|\$\{\s*\d+\s*[*+]\s*\d+\s*\}",
             "An executable-looking template expression was detected.",
             "Render input as data rather than compiling it into a template."),
            ("Header Injection", Severity.HIGH,
             r"(?:%0d%0a|\\r\\n)[a-z][a-z0-9-]{0,40}\s*:",
             "Encoded line breaks are followed by header-like syntax.",
             "Reject line breaks in values used to construct HTTP headers."),
        ]
        self.rules = [(kind, severity, re.compile(pattern, re.I), description, recommendation)
                      for kind, severity, pattern, description, recommendation in definitions]

    def scan(self, user_input: str, context: str = "general") -> List[Finding]:
        if not isinstance(user_input, str) or not user_input:
            return []
        if len(user_input) > MAX_INPUT:
            raise ValueError(f"Input must contain at most {MAX_INPUT} characters.")
        # Preserve an encoded view for CRLF signatures and a decoded view for
        # traversal/HTML. Decoding is bounded to two passes and never executes input.
        normalized = html.unescape(user_input)
        views = [normalized]
        for _ in range(2):
            decoded = unquote(normalized)
            if decoded == normalized:
                break
            views.append(decoded)
            normalized = decoded
        findings = []
        for kind, severity, pattern, description, recommendation in self.rules:
            match = next((found for view in views if (found := pattern.search(view))), None)
            if match:
                findings.append(Finding(kind, severity, match.group(0)[:200], description,
                                        recommendation, context))
        return findings

    def scan_dict(self, data: Dict, parent_key: str = "") -> List[Finding]:
        findings = []

        def visit(value, location, depth):
            if depth > 16:
                return
            if isinstance(value, dict):
                for key, item in value.items():
                    visit(item, f"{location}.{key}" if location else str(key), depth + 1)
            elif isinstance(value, list):
                for index, item in enumerate(value):
                    visit(item, f"{location}[{index}]", depth + 1)
            elif value is not None:
                findings.extend(self.scan(str(value), location))

        visit(data, parent_key, 0)
        return findings

    def get_summary(self, findings: List[Finding]) -> Dict:
        summary = {"total": len(findings), "critical": 0, "high": 0, "medium": 0,
                   "low": 0, "info": 0, "by_type": {}}
        for finding in findings:
            summary[finding.severity.value.lower()] += 1
            summary["by_type"][finding.attack_type] = summary["by_type"].get(finding.attack_type, 0) + 1
        return summary
