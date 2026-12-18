"""VEX / baseline / inline suppression applied after AI review."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .models import Finding, ScanContext, SourceFile
from .review import confidence_with_ai

INLINE = re.compile(r"//\s*scanner-ignore\[([^\]]+)\]\s*(.+)")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _load(path: Optional[str]) -> Dict[str, Any]:
    if not path:
        return {}
    target = Path(path)
    if not target.exists():
        raise FileNotFoundError(path)
    return json.loads(target.read_text(encoding="utf-8"))


def apply_inline_suppressions(findings: List[Finding], files: List[SourceFile]) -> List[Finding]:
    sources = {file.path: file for file in files}
    for finding in findings:
        source = sources.get(finding.path)
        if not source:
            continue
        lines = source.text.splitlines()
        # A suppression may sit on the finding line or up to three lines above it.
        candidates = lines[max(0, finding.line - 4) : finding.line]
        for line in candidates:
            match = INLINE.search(line)
            if not match:
                continue
            target = match.group(1).strip()
            identifiers = set(finding.standards.get("cwe", [])) | {finding.rule_id}
            if target in identifiers:
                finding.suppressed = True
                finding.blocks = False
                finding.level = "note"
                finding.kind = "pass"
                finding.review_note = f"行内抑制：{match.group(2).strip() or '未提供理由'}"
                break
    return findings


def _expired(entry: Dict[str, Any]) -> bool:
    value = entry.get("expiresAt")
    if not value:
        return False
    try:
        expires = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return True
    # A naive timestamp carries no offset; interpret it as UTC rather than
    # comparing an aware "now" against it (which raises TypeError).
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return _now() > expires


def apply_baseline(findings: List[Finding], baseline_path: Optional[str], ctx: ScanContext) -> List[Finding]:
    data = _load(baseline_path)
    entries = data.get("entries", []) if isinstance(data, dict) else data
    for finding in findings:
        for entry in entries:
            if _expired(entry):
                continue
            if entry.get("ruleId") != finding.rule_id or entry.get("path") != finding.path:
                continue
            if entry.get("line") is not None and int(entry["line"]) != finding.line:
                continue
            finding.suppressed = True
            finding.blocks = False
            finding.level = "note"
            finding.kind = "pass"
            finding.first_seen = str(entry.get("createdAt") or "")
            finding.sla = {"baselineOwner": entry.get("owner", "未指定"), "acceptedReason": entry.get("reason", "")}
            finding.review_note = f"基线接受：{entry.get('reason', '未提供理由')}（负责人 {entry.get('owner', '未指定')}）"
            break
    return findings


VEX_STATUS_LEVEL = {
    "not_affected": ("note", False),
    "fixed": ("none", False),
    # under_investigation keeps the original severity/level and stays suspected
    # until a human decision is recorded (design §9.2).
    "under_investigation": (None, None),
    "affected": (None, None),
}


def apply_vex(findings: List[Finding], vex_path: Optional[str], ctx: ScanContext) -> List[Finding]:
    data = _load(vex_path)
    statements = data.get("statements", []) if isinstance(data, dict) else data
    for finding in findings:
        for statement in statements:
            key = statement.get("ruleId") or statement.get("cve")
            identifiers = set(finding.standards.get("cwe", [])) | {finding.rule_id}
            identifiers |= {tag.split(":", 1)[1] for tag in finding.tags if tag.startswith("cve:")}
            if key not in identifiers:
                continue
            status = statement.get("status", "under_investigation")
            finding.vex_status = status
            if status == "under_investigation":
                finding.ai_verdict = "suspected"
                # Keep the score consistent with the verdict; level/blocks are
                # intentionally left untouched for this status (design §9.2).
                finding.confidence = confidence_with_ai(
                    finding.rule_strength, finding.severity, "suspected"
                )
            level, blocks = VEX_STATUS_LEVEL.get(status, (None, None))
            if level is not None:
                finding.level = level
                finding.blocks = bool(blocks)
                if status == "fixed":
                    finding.suppressed = True
                    finding.kind = "pass"
                    finding.resolved_at = _now().isoformat()
            finding.review_note = f"VEX {status}: {statement.get('justification', '')}".strip()
            break
    return findings


def apply_all(findings: List[Finding], ctx: ScanContext, config: Dict[str, Any]) -> List[Finding]:
    apply_inline_suppressions(findings, ctx.files)
    apply_baseline(findings, config.get("baseline"), ctx)
    apply_vex(findings, config.get("vex"), ctx)
    return findings


def create_baseline(
    findings: List[Finding],
    out_path: str,
    reason: str = "已接受风险",
    owner: str = "unknown",
    days: int = 90,
) -> Path:
    entries = [
        {
            "ruleId": finding.rule_id,
            "path": finding.path,
            "line": finding.line,
            "cwe": finding.standards.get("cwe", []),
            "reason": reason,
            "owner": owner,
            "createdAt": _now().isoformat(),
            "expiresAt": (_now() + timedelta(days=days)).isoformat(),
        }
        for finding in findings
    ]
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"schema": "scanner-baseline/1", "entries": entries}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target
