"""Structured audit events (design §21.2). Never records source snippets."""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import Finding, ScanContext


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _event_expired(event: Dict[str, Any], now: datetime, retention_days: int) -> bool:
    """Check an existing audit event against its retention window."""
    raw = event.get("retainUntil") or event.get("timestamp")
    if not raw:
        return True
    try:
        when = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return True
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    if event.get("retainUntil"):
        return now > when
    return now > when + timedelta(days=retention_days)


def build_events(
    ctx: ScanContext,
    findings: List[Finding],
    config: Dict[str, Any],
) -> List[Dict[str, Any]]:
    audit_cfg = config.get("audit") or {}
    retention = int(audit_cfg.get("retentionDays", 180))
    operator = os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"
    now = _now()
    expires = now + timedelta(days=retention)
    base = {
        "scanId": ctx.scan_id,
        "operator": operator,
        "timestamp": now.isoformat(),
        "retainUntil": expires.isoformat(),
    }
    events: List[Dict[str, Any]] = [
        {**base, "event": "scan.trigger", "target": ctx.target, "engine": ctx.engine},
        {
            **base,
            "event": "review.disposition",
            "verdicts": dict(Counter(f.ai_verdict for f in findings)),
            "vexStatuses": dict(Counter(f.vex_status for f in findings)),
        },
    ]
    if config.get("baseline"):
        events.append({**base, "event": "baseline.applied", "source": config["baseline"]})
    if config.get("vex"):
        events.append({**base, "event": "vex.declared", "source": config["vex"]})
    false_positives = [f.identity() for f in findings if f.ai_verdict == "false_positive"]
    if false_positives:
        events.append({**base, "event": "feedback.false_positive", "count": len(false_positives)})
    return events


def write_audit(events: List[Dict[str, Any]], out_dir: Optional[str], config: Dict[str, Any]) -> Optional[Path]:
    audit_cfg = config.get("audit") or {}
    if not audit_cfg.get("enabled", True) or not out_dir:
        return None
    target = Path(out_dir) / str(audit_cfg.get("file", "audit.jsonl"))
    target.parent.mkdir(parents=True, exist_ok=True)
    retention = int(audit_cfg.get("retentionDays", 180))
    now = _now()
    # Prune expired history first, then append this scan's events so repeated
    # scans accumulate instead of overwriting the previous audit log.
    if target.exists():
        survivors: List[str] = []
        for line in target.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                existing = json.loads(line)
            except (ValueError, TypeError):
                continue
            if not isinstance(existing, dict) or _event_expired(existing, now, retention):
                continue
            survivors.append(line)
        target.write_text(("\n".join(survivors) + "\n") if survivors else "", encoding="utf-8")
    with target.open("a", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
    return target
