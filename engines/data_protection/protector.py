"""Labeled identifier detection and redacted previews; no encryption claims."""
import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional


class DataClassification(Enum):
    PUBLIC = "Public"
    INTERNAL = "Internal"
    CONFIDENTIAL = "Confidential"
    RESTRICTED = "Restricted"


class Sensitivity(Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


@dataclass
class SensitiveMatch:
    data_type: str
    value_preview: str
    sensitivity: Sensitivity
    recommendation: str


@dataclass
class ProtectionReport:
    scanned_text_preview: str
    classification: DataClassification
    sensitive_items: List[SensitiveMatch]
    risk_score: int
    recommendations: List[str]
    timestamp: str


class DataProtector:
    def __init__(self, log_dir: str = "logs"):
        self.log_dir = Path(log_dir)
        identifier = r"(?P<value>[A-Z0-9][A-Z0-9/_-]{3,30}[A-Z0-9])\b"
        self.patterns = {
            "email": (r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,63}\b", Sensitivity.MEDIUM, "Mask email addresses in unnecessary displays and exports.", None),
            "phone": (r"(?<!\w)(?:(?:\+?254|0)[17]\d{8}|\d{3}[-.]\d{3}[-.]\d{4})(?!\d)", Sensitivity.MEDIUM, "Minimize access to full contact numbers.", None),
            "national_id_ke": (r"\b(?:national\s*(?:id|identity)|kenyan\s*id|id\s*(?:number|no))\s*[:#-]?\s*(?P<value>\d{7,8})\b", Sensitivity.HIGH, "Restrict access to national identifiers and redact unnecessary copies.", None),
            "credit_card": (r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", Sensitivity.CRITICAL, "Use a payment provider and tokenization rather than retaining card numbers.", "luhn"),
            "patient_id": (r"\b(?:mrn|patient[\s_-]*(?:id|number|no\.?|#)|medical[\s_-]*record(?:[\s_-]*(?:id|number|no\.?|#))?|hosp(?:ital)?[\s_-]*(?:id|no\.?|number))\s*[:#=-]?\s*" + identifier, Sensitivity.CRITICAL, "Restrict patient identifier access and audit authorized use.", "identifier"),
            "date_of_birth": (r"\b(?:dob|date\s+of\s+birth|born\s+on)\s*[:=-]?\s*(?P<value>\d{2}[-/.]\d{2}[-/.](?:19|20)\d{2})\b", Sensitivity.HIGH, "Redact dates of birth when the exact date is unnecessary.", "date"),
            "diagnosis_or_condition": (r"\b(?:diagnosis\s*:?|diagnosed\s+with|suffering\s+from|history\s+of)\s+(?P<value>[A-Z][A-Z ,'-]{4,59})", Sensitivity.CRITICAL, "Limit clinical details to authorized care workflows.", None),
            "prescription": (r"\b(?:prescribed|rx\s*:?|medication\s*:|drug\s*:)\s+(?P<value>[A-Z0-9][A-Z0-9 -]{2,39})", Sensitivity.HIGH, "Restrict prescription information to authorized users.", None),
            "nhif_or_insurance": (r"\b(?:nhif|sha|insurance[\s_-]*(?:no|number|id)|member[\s_-]*no)\s*[:#=-]?\s*" + identifier, Sensitivity.HIGH, "Protect insurance identifiers from unnecessary disclosure.", "identifier"),
            "staff_credentials": (r"\b(?:staff[\s_-]*id|employee[\s_-]*(?:no|number|id)|payroll[\s_-]*no)\s*[:#=-]?\s*" + identifier, Sensitivity.HIGH, "Restrict staff identifier access.", "identifier"),
            "ip_address": (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", Sensitivity.LOW, "Retain network identifiers only for a defined operational purpose.", "ip"),
        }

    @staticmethod
    def _valid(value, validator):
        if validator == "identifier":
            return any(char.isdigit() for char in value)
        if validator == "date":
            try:
                datetime.strptime(re.sub(r"[/.]", "-", value), "%d-%m-%Y")
                return True
            except ValueError:
                return False
        if validator == "luhn":
            digits = [int(char) for char in value if char.isdigit()]
            if len(digits) < 13 or len(digits) > 19 or len(set(digits)) == 1:
                return False
            checksum = 0
            for index, digit in enumerate(reversed(digits)):
                if index % 2:
                    digit = digit * 2
                    digit = digit - 9 if digit > 9 else digit
                checksum += digit
            return checksum % 10 == 0
        if validator == "ip":
            try:
                ipaddress.ip_address(value)
                return True
            except ValueError:
                return False
        return True

    @staticmethod
    def _mask(value):
        return "[REDACTED]" if len(value) <= 4 else value[:2] + "*" * min(len(value) - 4, 24) + value[-2:]

    @staticmethod
    def _redact(text, spans):
        merged = []
        for start, end in sorted(spans):
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((start, end))
        for start, end in reversed(merged):
            text = text[:start] + "[REDACTED]" + text[end:]
        return text

    def scan_text(self, text: str) -> ProtectionReport:
        if not isinstance(text, str):
            raise ValueError("Input must be a string.")
        if len(text) > 12000:
            raise ValueError("Input must contain at most 12000 characters.")
        matches, spans, score = [], [], 0
        weights = {Sensitivity.CRITICAL: 30, Sensitivity.HIGH: 20, Sensitivity.MEDIUM: 10, Sensitivity.LOW: 3}
        for name, (pattern, sensitivity, recommendation, validator) in self.patterns.items():
            kept = 0
            for match in re.finditer(pattern, text, re.I):
                group = "value" if "value" in match.groupdict() else 0
                value = match.group(group)
                if not self._valid(value, validator):
                    continue
                # Redact all matches, even when the displayed finding list is capped.
                spans.append(match.span(group))
                if kept < 5:
                    matches.append(SensitiveMatch(name.replace("_", " ").title(), self._mask(value), sensitivity, recommendation))
                    score += weights[sensitivity]
                    kept += 1
        classification = DataClassification.PUBLIC
        if any(item.sensitivity == Sensitivity.CRITICAL for item in matches):
            classification, score = DataClassification.RESTRICTED, max(score, 70)
        elif any(item.sensitivity == Sensitivity.HIGH for item in matches):
            classification, score = DataClassification.CONFIDENTIAL, max(score, 45)
        elif matches:
            classification = DataClassification.INTERNAL
        recommendations = list(dict.fromkeys(item.recommendation for item in matches))
        if not recommendations:
            recommendations = ["No configured sensitive patterns matched. This does not establish that the text is safe to publish."]
        preview = self._redact(text, spans)
        return ProtectionReport(preview[:150] + ("..." if len(preview) > 150 else ""), classification, matches,
                                min(score, 100), recommendations, datetime.now(timezone.utc).isoformat())

    def log_access(self, user: str, resource: str, action: str, success: bool = True,
                   details: Optional[str] = None) -> str:
        """Explicit CLI audit helper. Scans never write their input to a log."""
        self.log_dir.mkdir(parents=True, exist_ok=True)
        destination = self.log_dir / "access_audit.jsonl"
        entry = {"timestamp": datetime.now(timezone.utc).isoformat(), "user": user,
                 "resource": resource, "action": action, "success": success, "details": details or ""}
        with destination.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry) + "\n")
        return str(destination)


def report_to_dict(report: ProtectionReport) -> Dict:
    result = asdict(report)
    result["classification"] = report.classification.value
    result["sensitive_items"] = [{**asdict(item), "sensitivity": item.sensitivity.value} for item in report.sensitive_items]
    return result
