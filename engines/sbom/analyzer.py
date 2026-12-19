"""Analyze CycloneDX and SPDX JSON SBOMs with patient-safety context.

This engine only analyzes vulnerabilities already embedded in a CycloneDX BOM.
It does not query vulnerability feeds or claim that an inventory is clean.
"""

import json

MAX_SBOM_CHARS = 512_000
CRITICALITY = {
    "life_sustaining": (1.25, "Life-sustaining device"),
    "clinical": (1.15, "Clinical system"),
    "clinical_support": (1.0, "Clinical support system"),
    "administrative": (0.85, "Administrative system"),
}
SEVERITY_SCORE = {"critical": 9.5, "high": 8.0, "medium": 5.5, "moderate": 5.5, "low": 2.5}
IGNORED_STATES = {"resolved", "false_positive", "not_affected"}


def _flatten_components(components):
    flattened, pending = [], list(components)
    while pending:
        component = pending.pop()
        if not isinstance(component, dict):
            continue
        flattened.append(component)
        children = component.get("components")
        if isinstance(children, list):
            pending.extend(children)
        if len(flattened) + len(pending) > 20_000:
            raise ValueError("SBOM contains too many components.")
    return flattened


def _severity(vulnerability):
    ratings = vulnerability.get("ratings") or []
    if not isinstance(ratings, list):
        return "unknown", None
    for rating in ratings:
        if not isinstance(rating, dict):
            continue
        score = rating.get("score")
        try:
            value = float(score)
            if 0 <= value <= 10:
                label = str(rating.get("severity") or "").lower()
                if label not in SEVERITY_SCORE:
                    label = "critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4 else "low"
                return label, value
        except (TypeError, ValueError):
            pass
        severity = str(rating.get("severity") or "").lower()
        if severity in SEVERITY_SCORE:
            return severity, SEVERITY_SCORE[severity]
    return "unknown", None


def _risk(score, criticality_factor, exploited):
    if score is None:
        return None, "Needs triage"
    adjusted = min(100, round(score * 10 * criticality_factor * (1.2 if exploited else 1)))
    priority = "Urgent" if adjusted >= 80 else "High" if adjusted >= 60 else "Moderate" if adjusted >= 30 else "Low"
    return adjusted, priority


def analyze_sbom(sbom, device_criticality="clinical"):
    """Return inventory coverage and prioritized embedded vulnerability findings."""
    if device_criticality not in CRITICALITY:
        raise ValueError("Choose a supported device criticality.")
    if isinstance(sbom, str):
        if len(sbom) > MAX_SBOM_CHARS:
            raise ValueError("SBOM exceeds the 512 KB analysis limit.")
        try:
            document = json.loads(sbom)
        except json.JSONDecodeError as error:
            raise ValueError("SBOM must be valid JSON.") from error
    elif isinstance(sbom, dict):
        document = sbom
    else:
        raise ValueError("SBOM must be a JSON object.")
    if not isinstance(document, dict):
        raise ValueError("SBOM root must be a JSON object.")

    components = []
    if str(document.get("bomFormat", "")).lower() == "cyclonedx":
        components = document.get("components") or []
        metadata = document.get("metadata") or {}
        primary = metadata.get("component") if isinstance(metadata, dict) else None
        if isinstance(components, list) and isinstance(primary, dict):
            components = [primary, *components]
        format_name = "CycloneDX"
        vulnerabilities = document.get("vulnerabilities") or []
    elif document.get("spdxVersion"):
        components = document.get("packages") or []
        format_name = "SPDX"
        vulnerabilities = []
    else:
        raise ValueError("Unsupported SBOM. Supply CycloneDX JSON or SPDX JSON.")
    if not isinstance(components, list) or not isinstance(vulnerabilities, list):
        raise ValueError("SBOM components and vulnerabilities must be arrays.")
    components = _flatten_components(components)
    if len(components) > 20_000 or len(vulnerabilities) > 20_000:
        raise ValueError("SBOM contains too many components or findings.")

    components_by_ref = {}
    for component in components:
        if not isinstance(component, dict):
            continue
        name = str(component.get("name") or component.get("SPDXID") or "Unnamed component")[:180]
        purl = component.get("purl") or ""
        version = component.get("version") or component.get("versionInfo") or "unknown"
        if format_name == "SPDX":
            for external in component.get("externalRefs") or []:
                if not isinstance(external, dict):
                    continue
                locator = str((external or {}).get("referenceLocator") or "")
                kind = str((external or {}).get("referenceType") or "").lower()
                if locator.startswith("pkg:") or "purl" in kind:
                    purl = locator
                    break
        item = {"name": name, "version": str(version)[:100],
                "purl": str(purl)[:300], "type": str(component.get("type") or component.get("primaryPackagePurpose") or "package")[:40]}
        ref = component.get("bom-ref") or component.get("SPDXID")
        if ref:
            components_by_ref[str(ref)] = item

    criticality_factor, criticality_label = CRITICALITY[device_criticality]
    findings = []
    for vuln in vulnerabilities:
        if not isinstance(vuln, dict):
            continue
        analysis = vuln.get("analysis") or {}
        if not isinstance(analysis, dict):
            analysis = {}
        state = str(analysis.get("state") or "").lower()
        if state in IGNORED_STATES:
            continue
        severity, score = _severity(vuln)
        exploited = state == "exploitable"
        risk_score, priority = _risk(score, criticality_factor, exploited)
        affects = vuln.get("affects") or []
        targets = []
        for affected in affects:
            if not isinstance(affected, dict):
                continue
            ref = str((affected or {}).get("ref") or "")
            component = components_by_ref.get(ref)
            if component and component not in targets:
                targets.append(component)
        if not targets:
            targets = [{"name": "Component reference not resolved", "version": "unknown", "purl": "", "type": "package"}]
        identifier = str(vuln.get("id") or "Unspecified advisory")[:100]
        description = str(vuln.get("description") or vuln.get("detail") or "No advisory description supplied.")[:500]
        for component in targets:
            findings.append({"id": identifier, "component": component, "severity": severity.title(),
                             "cvss_score": score, "priority_score": risk_score, "priority": priority,
                             "exploitable": exploited, "description": description,
                             "recommendation": "Confirm affected and fixed versions with the advisory and device manufacturer. Coordinate remediation with clinical engineering, test care workflows, and follow the supported update process.",
                             "state": state or "unspecified"})
    findings.sort(key=lambda item: (item["priority_score"] is not None, item["priority_score"] or -1), reverse=True)
    counts = {label: sum(item["priority"] == label for item in findings) for label in ("Urgent", "High", "Moderate", "Low", "Needs triage")}
    return {
        "format": format_name,
        "component_count": len(components),
        "vulnerability_count": len(findings),
        "components_with_purls": sum(bool((component or {}).get("purl")) for component in components if isinstance(component, dict)),
        "device_criticality": device_criticality,
        "device_criticality_label": criticality_label,
        "priority_counts": counts,
        "scoring_method": "CVSS score × device-context factor; multiply by 1.2 when the SBOM marks the issue exploitable; cap at 100.",
        "findings": findings[:500],
        "findings_truncated": len(findings) > 500,
        "advisory_coverage": "embedded CycloneDX findings only" if format_name == "CycloneDX" else "no vulnerability data in SPDX inventory",
        "limitations": "No external advisory feed is queried. An SBOM without embedded findings is not evidence that components are vulnerability-free. Priority scores are heuristic triage aids, not clinical risk assessments.",
    }
