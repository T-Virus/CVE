"""Risk scoring: CVSS x exploitability x exposure plus SSVC and MTTR SLA.

Design §11.2 / §9.3: severity alone overstates dependency findings that are
never reachable from the client. Exposure and SLA decisions are configuration,
not detector policy.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .models import Finding, ScanContext

EXPOSURE_DEFAULT = {
    "secrets": 1.0,
    "dangerous_api": 1.0,
    "endpoint": 1.0,
    "deps": 0.3,
}
SEVERITY_FALLBACK = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 3.0, "info": 0.0}
VERDICT_EXPLOITABILITY = {"confirmed": 1.0, "suspected": 0.6, "false_positive": 0.0}
SLA_SECONDS = {
    "24h": 24 * 3600,
    "72h": 72 * 3600,
    "14d": 14 * 24 * 3600,
    "next-iteration": None,
}


def _category(finding: Finding) -> str:
    return next(
        (tag.split(":", 1)[1] for tag in finding.tags if tag.startswith("category:")),
        "secrets",
    )


def _exposure(finding: Finding, config: Dict[str, Any]) -> float:
    override = (config.get("risk") or {}).get("exposure")
    if isinstance(override, dict):
        value = override.get(_category(finding))
    else:
        value = override
    if value is None:
        value = EXPOSURE_DEFAULT.get(_category(finding), 1.0)
    try:
        return max(0.0, min(1.0, float(value)))
    except (TypeError, ValueError):
        return EXPOSURE_DEFAULT.get(_category(finding), 1.0)


def _exploitability(finding: Finding) -> float:
    if finding.vex_status == "not_affected":
        return 0.0
    return VERDICT_EXPLOITABILITY.get(finding.ai_verdict, 0.6)


def _ssvc(finding: Finding, exposure: float) -> Dict[str, str]:
    epss = finding.epss or 0.0
    exploit = "active" if epss >= 0.5 else "poc" if epss >= 0.1 else "none"
    exposed = "client" if exposure >= 1.0 else "build" if exposure >= 0.3 else "tree-shaken"
    if finding.vex_status in {"not_affected", "fixed"}:
        decision = "defer"
    elif exploit == "active" and exposed == "client" and finding.ai_verdict == "confirmed":
        decision = "act"
    elif exploit in {"active", "poc"} or exposed == "client":
        decision = "track"
    else:
        decision = "defer"
    return {
        "Supplier": "confirmed" if finding.ai_verdict == "confirmed" else "suspected",
        "Exploit": exploit,
        "Exposure": exposed,
        "Impact": finding.severity,
        "cvssVersion": finding.cvss_version or "3.1",
        "decision": decision,
    }


def apply_risk(findings: List[Finding], config: Dict[str, Any]) -> List[Finding]:
    for finding in findings:
        finding.exposure = _exposure(finding, config)
        base = finding.cvss or SEVERITY_FALLBACK.get(finding.severity, 5.0)
        finding.risk_score = round(float(base) * _exploitability(finding) * finding.exposure, 3)
        finding.ssvc = _ssvc(finding, finding.exposure)
    return findings


def _deadline(first_seen: str, spec: str) -> Optional[datetime]:
    seconds = SLA_SECONDS.get(spec)
    if seconds is None:
        return None
    try:
        start = datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        start = datetime.now(timezone.utc)
    return start + timedelta(seconds=seconds)


def apply_sla(findings: List[Finding], ctx: ScanContext, config: Dict[str, Any]) -> List[Finding]:
    sla_cfg = (config.get("risk") or {}).get("sla") or {}
    now = datetime.now(timezone.utc)
    overdue = 0
    for finding in findings:
        if finding.suppressed or finding.vex_status == "fixed":
            continue
        first_seen = finding.first_seen or ctx.started_at
        if not first_seen:
            first_seen = now.isoformat()
        finding.first_seen = first_seen
        spec = str(sla_cfg.get(finding.severity, "next-iteration"))
        deadline = _deadline(first_seen, spec)
        finding.sla = {
            "sla": spec,
            "deadline": deadline.isoformat() if deadline else None,
            "overdue": bool(deadline and now > deadline),
        }
        if finding.sla["overdue"]:
            overdue += 1
    if overdue:
        ctx.stats["slaOverdue"] = overdue
        note = f"SLA 超时：{overdue} 条 finding 超过修复时限，报告已升级提示"
        if note not in ctx.notes:
            ctx.notes.append(note)
    return findings
