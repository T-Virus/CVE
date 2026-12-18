"""Single source for standard versions, severity mapping and shared code lists.

Detectors must not hardcode CWE/OWASP/ASVS numbers. Per-rule numbers live in
rules.yaml; every translation from severity/standard to report vocabulary lives
here.
"""

from typing import Any, Dict, List, Optional

STANDARD_VERSIONS = {
    "asvs": "4.0.3",
    "asvs5": "5.0.0",
    "owasp_top10": "2025",
    "cwe": "5.1",
    "sarif": "2.1.0",
    "cyclonedx": "1.6",
    "samm": "2.0",
    "ssdf": "SP 800-218",
    "ai_rmf": "1.0",
    "csaf_vex": "2.0",
}

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
}
SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.9, "medium": 0.65, "low": 0.4, "info": 0.2}
VERDICT_WEIGHT = {"confirmed": 1.0, "suspected": 0.6, "false_positive": 0.0}

# OWASP Top 10:2025 official names (https://owasp.org/Top10/2025/).
OWASP_NAMES = {
    "A01:2025": "Broken Access Control",
    "A02:2025": "Security Misconfiguration",
    "A03:2025": "Software Supply Chain Failures",
    "A04:2025": "Cryptographic Failures",
    "A05:2025": "Injection",
    "A06:2025": "Insecure Design",
    "A07:2025": "Authentication Failures",
    "A08:2025": "Software or Data Integrity Failures",
    "A09:2025": "Security Logging & Alerting Failures",
    "A10:2025": "Mishandling of Exceptional Conditions",
}

# Explicit slugs from the official category pages; the naive
# "A02:2025" -> "a02-2025" rewrite does not produce a valid helpUri.
OWASP_SLUGS = {
    "A01:2025": "A01_2025-Broken_Access_Control",
    "A02:2025": "A02_2025-Security_Misconfiguration",
    "A03:2025": "A03_2025-Software_Supply_Chain_Failures",
    "A04:2025": "A04_2025-Cryptographic_Failures",
    "A05:2025": "A05_2025-Injection",
    "A06:2025": "A06_2025-Insecure_Design",
    "A07:2025": "A07_2025-Authentication_Failures",
    "A08:2025": "A08_2025-Software_or_Data_Integrity_Failures",
    "A09:2025": "A09_2025-Security_Logging_and_Alerting_Failures",
    "A10:2025": "A10_2025-Mishandling_of_Exceptional_Conditions",
}

CWE_DEFAULT_CVSS = {
    "CWE-798": 9.1,
    "CWE-547": 5.5,
    "CWE-359": 5.3,
    "CWE-95": 8.8,
    "CWE-79": 8.2,
    "CWE-1321": 9.1,
    "CWE-346": 6.5,
    "CWE-425": 6.5,
    "CWE-540": 5.3,
    "CWE-200": 4.3,
    "CWE-16": 4.3,
    "CWE-1104": 7.5,
    "CWE-1395": 7.5,
}

CWE_URL = "https://cwe.mitre.org/data/definitions/{number}.html"
OWASP_URL = "https://owasp.org/Top10/2025/{slug}/"
ASVS_BASE_URL = "https://github.com/OWASP/ASVS/blob/v4.0.3/4.0/en/"
ASVS_FILES = {
    "V1": "0x10-V1-Architecture.md",
    "V2": "0x11-V2-Authentication.md",
    "V3": "0x12-V3-Session-management.md",
    "V4": "0x12-V4-Access-Control.md",
    "V5": "0x13-V5-Validation-Sanitization-Encoding.md",
    "V6": "0x14-V6-Cryptography.md",
    "V7": "0x15-V7-Error-Logging.md",
    "V8": "0x16-V8-Data-Protection.md",
    "V9": "0x17-V9-Communications.md",
    "V10": "0x18-V10-Malicious.md",
    "V11": "0x19-V11-BusLogic.md",
    "V12": "0x20-V12-Files-Resources.md",
    "V13": "0x21-V13-API.md",
    "V14": "0x22-V14-Config.md",
}

# ASVS 5.0.0 restructured 14 chapters into 17 and renumbered every requirement.
# Legacy Vx.y IDs are preserved for backward compatibility; asvs5 IDs use the
# current chapter numbering and link to the pinned v5.0.0 release.
ASVS5_BASE_URL = "https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/"
ASVS5_FILES = {
    "V1": "0x10-V1-Encoding-and-Sanitization.md",
    "V2": "0x11-V2-Validation-and-Business-Logic.md",
    "V3": "0x12-V3-Web-Frontend-Security.md",
    "V4": "0x13-V4-API-and-Web-Service.md",
    "V5": "0x14-V5-File-Handling.md",
    "V6": "0x15-V6-Authentication.md",
    "V7": "0x16-V7-Session-Management.md",
    "V8": "0x17-V8-Authorization.md",
    "V9": "0x18-V9-Self-contained-Tokens.md",
    "V10": "0x19-V10-OAuth-and-OIDC.md",
    "V11": "0x20-V11-Cryptography.md",
    "V12": "0x21-V12-Secure-Communication.md",
    "V13": "0x22-V13-Configuration.md",
    "V14": "0x23-V14-Data-Protection.md",
    "V15": "0x24-V15-Secure-Coding-and-Architecture.md",
    "V16": "0x25-V16-Security-Logging-and-Error-Handling.md",
    "V17": "0x26-V17-WebRTC.md",
}


def _chapter(control: str) -> str:
    return "V" + str(control).lstrip("V").split(".")[0]


def asvs_url(control: str) -> str:
    chapter = _chapter(control)
    return ASVS_BASE_URL + ASVS_FILES.get(chapter, "0x03-Using-ASVS.md")


def asvs5_url(control: str) -> str:
    chapter = _chapter(control)
    return ASVS5_BASE_URL + ASVS5_FILES.get(chapter, "0x02-Preface.md")


def severity_to_level(severity: str) -> str:
    return SEVERITY_TO_LEVEL.get(severity, "note")


def meets_threshold(severity: str, threshold: Optional[str]) -> bool:
    if not threshold or threshold not in SEVERITY_RANK:
        return False
    return SEVERITY_RANK.get(severity, -1) >= SEVERITY_RANK[threshold]


def default_cvss(cwe_ids: List[str]) -> Optional[float]:
    scores = [CWE_DEFAULT_CVSS[c] for c in cwe_ids if c in CWE_DEFAULT_CVSS]
    return max(scores) if scores else None


def confidence_of(rule_strength: float, severity: str, verdict: str) -> float:
    """confidence = 0.4 x rule + 0.3 x standard severity + 0.3 x AI verdict."""
    return round(
        0.4 * rule_strength
        + 0.3 * SEVERITY_WEIGHT.get(severity, 0.4)
        + 0.3 * VERDICT_WEIGHT.get(verdict, 0.0),
        3,
    )


def validate_standards(mapping: Dict[str, Any]) -> List[str]:
    """Return missing standard keys. Every rule needs CWE, OWASP and both ASVS views."""
    missing: List[str] = []
    for key in ("cwe", "owasp2025", "asvs", "asvs5"):
        values = mapping.get(key) or []
        if not isinstance(values, list) or not values:
            missing.append(key)
    return missing


def standard_tags(mapping: Dict[str, Any]) -> List[str]:
    tags: List[str] = []
    for key in ("cwe", "owasp2025", "asvs", "asvs5"):
        tags.extend(f"{key.upper()}:{value}" for value in (mapping.get(key) or []))
    return tags


def sarif_taxa(mapping: Dict[str, Any]) -> List[Dict[str, str]]:
    taxa = []
    for cwe in mapping.get("cwe", []):
        number = cwe.split("-")[-1]
        taxa.append({"id": cwe, "name": cwe, "helpUri": CWE_URL.format(number=number)})
    for owasp in mapping.get("owasp2025", []):
        slug = OWASP_SLUGS.get(owasp, owasp.replace(":", "-").lower())
        taxa.append(
            {
                "id": owasp,
                "name": OWASP_NAMES.get(owasp, owasp),
                "helpUri": OWASP_URL.format(slug=slug),
            }
        )
    for asvs in mapping.get("asvs", []):
        taxa.append({"id": asvs, "name": asvs, "helpUri": asvs_url(asvs)})
    for asvs5 in mapping.get("asvs5", []):
        taxa.append(
            {
                "id": f"ASVS5:{asvs5}",
                "name": f"ASVS 5.0.0 {asvs5}",
                "helpUri": asvs5_url(asvs5),
            }
        )
    return taxa
