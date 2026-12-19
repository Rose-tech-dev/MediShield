"""Offline, explainable phishing indicators. Never visits supplied URLs."""
import ipaddress
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
from urllib.parse import urlsplit


class RiskLevel(Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    SAFE = "Safe"


@dataclass
class PhishingIndicator:
    name: str
    risk: RiskLevel
    description: str
    evidence: str


@dataclass
class PhishingReport:
    input_type: str
    original_input: str
    risk_score: int
    risk_level: RiskLevel
    indicators: List[PhishingIndicator]
    recommendations: List[str]
    analyzed_at: str


class PhishingAnalyzer:
    suspicious_tlds = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "icu", "sbs", "cfd"}
    brand_domains = {"microsoft": ("microsoft.com", "live.com", "office.com", "office365.com"),
                     "google": ("google.com",), "apple": ("apple.com",),
                     "amazon": ("amazon.com",), "paypal": ("paypal.com",), "nhs": ("nhs.uk",)}
    shorteners = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly"}

    def analyze_url(self, url: str) -> PhishingReport:
        if not isinstance(url, str) or not url.strip() or len(url) > 2048:
            raise ValueError("Provide a URL containing at most 2048 characters.")
        indicators, score = [], 0

        def add(name, risk, description, evidence, points):
            nonlocal score
            indicators.append(PhishingIndicator(name, risk, description, evidence[:180]))
            score += points

        try:
            parsed = urlsplit(url if "://" in url else "https://" + url)
            host = (parsed.hostname or "").lower().rstrip(".")
            host = host.encode("idna").decode("ascii")
            if not host or parsed.scheme.lower() not in ("http", "https") or any(char.isspace() for char in host):
                raise ValueError("Unsupported URL")
            _ = parsed.port
        except (ValueError, UnicodeError):
            return self._make_report("url", "[invalid URL]", 45, [PhishingIndicator("Invalid URL", RiskLevel.HIGH, "The value is not a supported HTTP(S) URL.", "Invalid address")])
        path = parsed.path.lower()
        unusual_tld = host.rsplit(".", 1)[-1] in self.suspicious_tlds
        credential_domain = bool(re.search(r"(?:^|[.-])(?:login|verify|account|secure)(?:[.-]|$)", host))
        verification_path = bool(re.search(r"/(?:verify|confirm|password|signin|login)(?:/|$)", path))
        try:
            ipaddress.ip_address(host)
            add("IP address link", RiskLevel.MEDIUM, "A raw IP address is used in place of an identifiable domain.", host, 30)
        except ValueError:
            pass
        if unusual_tld:
            add("Unusual domain suffix", RiskLevel.LOW, "This configured suffix is a weak signal and is insufficient on its own.", host.rsplit(".", 1)[-1], 15)
        if parsed.scheme.lower() == "http":
            add("Unencrypted link", RiskLevel.LOW, "The supplied address uses HTTP. This alone does not establish phishing.", "http://", 5)
        if parsed.username is not None:
            add("User information in URL", RiskLevel.HIGH, "An address containing user information can obscure the destination.", host, 35)
        if verification_path:
            add("Credential-related path", RiskLevel.LOW, "A verification or sign-in path is present; legitimate sites use these too.", path[:100], 5)
        if unusual_tld and credential_domain:
            add("Combined credential-link signals", RiskLevel.MEDIUM, "A credential-themed domain and unusual suffix occur together.", host, 20)
        if host in self.shorteners:
            add("Shortened destination", RiskLevel.LOW, "The final destination cannot be assessed from this short link. It was not expanded.", host, 15)
        for brand, domains in self.brand_domains.items():
            trusted = any(host == domain or host.endswith("." + domain) for domain in domains)
            if brand in re.split(r"[.-]", host) and not trusted:
                add("Unverified brand reference", RiskLevel.MEDIUM, "A configured brand name appears outside its configured domains.", host, 30)
                break
        if host.startswith("xn--") or ".xn--" in host:
            add("Internationalized domain", RiskLevel.LOW, "Check the displayed and encoded domain carefully; internationalized names can be legitimate.", host, 5)
        # Do not reflect URL user information or query values.
        preview = f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port else "") + parsed.path[:100]
        return self._make_report("url", preview, score, indicators)

    def analyze_text(self, text: str, input_type: str = "text") -> PhishingReport:
        if not isinstance(text, str) or len(text) > 12000:
            raise ValueError("Input must be a string containing at most 12000 characters.")
        lowered = text.lower()
        indicators, score = [], 0

        def add(name, risk, description, evidence, points):
            nonlocal score
            indicators.append(PhishingIndicator(name, risk, description, evidence))
            score += points

        credential = re.search(r"\b(?:enter|send|share|provide|confirm|submit|reply\s+with|re-enter)\b[^.!?\n]{0,90}\b(?:password|credentials|your\s+login|verification\s+code|one-time\s+(?:password|code)|staff\s+id\s+and\s+password)\b", lowered)
        sensitive = re.search(r"\b(?:send|share|provide|submit|upload)\b[^.!?\n]{0,70}\b(?:patient\s+records|national\s+id|medical\s+records|credit\s+card)\b", lowered)
        urgency = bool(re.search(r"\b(?:urgent|immediately|act\s+now|final\s+warning|within\s+24\s+hours)\b", lowered))
        threat = bool(re.search(r"\b(?:account|access|license)\b[^.!?\n]{0,30}\b(?:locked|revoked|suspended|disabled|terminated)\b", lowered))
        if credential:
            add("Credential disclosure request", RiskLevel.HIGH, "The message asks the recipient to disclose authentication information.", "Disclosure verb and credential phrase", 45)
        if sensitive:
            add("Sensitive data request", RiskLevel.MEDIUM, "The message asks for identifiable clinical or personal information.", "Disclosure verb and sensitive data phrase", 30)
        if urgency:
            add("Urgency language", RiskLevel.LOW, "Urgency is a weak signal on its own.", "Pressure-related phrase", 5)
        if threat:
            add("Access threat", RiskLevel.MEDIUM, "The message threatens an account or access restriction.", "Access restriction phrase", 20)
        if urgency and (credential or sensitive):
            add("Disclosure under pressure", RiskLevel.HIGH, "A sensitive disclosure request is combined with pressure.", "Combined independent signals", 15)
        for url in re.findall(r"https?://[^\s<>\"']+", text)[:3]:
            report = self.analyze_url(url.rstrip(".,)"))
            if report.risk_score >= 25:
                add("Link needs review", report.risk_level, "A supplied link contains multiple configured warning signals; it was not visited.", report.original_input, min(report.risk_score, 40))
        return self._make_report(input_type, "[Message content omitted from report]", score, indicators)

    def analyze_email(self, subject: str, body: str, sender: Optional[str] = None) -> PhishingReport:
        return self.analyze_text(f"{subject}\n{body}", input_type="email")

    @staticmethod
    def _score_to_level(score):
        return RiskLevel.CRITICAL if score >= 70 else RiskLevel.HIGH if score >= 45 else RiskLevel.MEDIUM if score >= 25 else RiskLevel.LOW if score >= 10 else RiskLevel.SAFE

    def _make_report(self, input_type, original, score, indicators):
        score = min(score, 100)
        level = self._score_to_level(score)
        recommendations = ["Verify unexpected requests using an independently known contact or bookmarked official portal."]
        if score >= 25:
            recommendations.append("Pause before sharing credentials, personal information, or clinical records; ask the responsible security team to review the request.")
        else:
            recommendations.append("No strong combination of configured signals matched. An unfamiliar message can still be malicious.")
        recommendations.append("This is an offline heuristic score, not a probability or a live reputation check.")
        return PhishingReport(input_type, original, score, level, indicators, recommendations, datetime.now(timezone.utc).isoformat())


def report_to_dict(report: PhishingReport) -> Dict:
    result = asdict(report)
    result["risk_level"] = report.risk_level.value
    result["indicators"] = [{**asdict(item), "risk": item.risk.value} for item in report.indicators]
    return result
