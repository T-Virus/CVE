"""Rule library loading, integrity manifest and metModel validation."""

from __future__ import annotations

import hashlib
import json
import re
from bisect import bisect_right
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import yaml

from .standards import severity_to_level, validate_standards

HERE = Path(__file__).resolve().parent
DEFAULT_RULES = HERE / "rules.yaml"
DEFAULT_MANIFEST = HERE / "rules.manifest.json"

VALID_STATUS = {"stable", "experimental", "deprecated"}
VALID_TYPES = {"regex", "entropy", "ast", "cpe-version"}
VALID_AUTOMATABLE = {"A", "B", "C"}
VALID_SEVERITY = {"info", "low", "medium", "high", "critical"}
# Mirrors the line-boundary set used by Python's str.splitlines().
_LINE_BREAK = re.compile(r"\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]")


@dataclass
class Rule:
    id: str
    version: str
    status: str
    severity: str
    type: str
    category: str
    automatable: str
    confidence_base: float
    standards: Dict[str, List[str]]
    name: str = ""
    pattern: str = ""
    regex: Optional[re.Pattern] = None
    context_deny: List[str] = field(default_factory=list)
    context_allow: List[str] = field(default_factory=list)
    remediation: str = ""
    remediation_ex: Dict[str, Any] = field(default_factory=dict)
    references: List[str] = field(default_factory=list)
    entropy_threshold: float = 4.0
    i18n: Dict[str, Any] = field(default_factory=dict)
    mapping_note: str = ""

    @property
    def note_only(self) -> bool:
        """Experimental / deprecated / automation-C rules may only emit notes."""
        return self.status in {"experimental", "deprecated"} or self.automatable == "C"

    @property
    def level(self) -> str:
        # Experimental / deprecated / C rules never produce level=error or warning.
        if self.note_only:
            return "note" if self.severity != "info" else "none"
        return severity_to_level(self.severity)

    @property
    def blocks(self) -> bool:
        return self.status == "stable" and self.automatable != "C" and self.severity != "info"

    def fingerprint(self) -> str:
        # Hash the full rule metadata so manifest verification covers every
        # field that changes behaviour (design §5.3 / §8.4).
        payload = json.dumps(
            {
                "id": self.id,
                "name": self.name,
                "version": self.version,
                "status": self.status,
                "severity": self.severity,
                "type": self.type,
                "category": self.category,
                "automatable": self.automatable,
                "confidence_base": self.confidence_base,
                "standards": self.standards,
                "pattern": self.pattern,
                "context_deny": self.context_deny,
                "context_allow": self.context_allow,
                "remediation": self.remediation,
                "remediation_ex": self.remediation_ex,
                "references": self.references,
                "entropy_threshold": self.entropy_threshold,
                "i18n": self.i18n,
                "mapping_note": self.mapping_note,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def iter_matches(self, text: str) -> Iterator[Tuple[int, str, str]]:
        """Yield (line_number, matched_text, snippet) for pattern hits."""
        if not self.regex:
            return
        lines = text.splitlines()
        # splitlines() splits on more separators than "\n" (\v, \f, \x85,
        # \u2028, ...). Compute line starts from the same boundary set so the
        # line number, snippet and downstream evidence cannot drift apart.
        starts = [0]
        starts.extend(match.end() for match in _LINE_BREAK.finditer(text))
        for match in self.regex.finditer(text):
            matched = match.group(0)
            # Boundary alternatives such as (?:^|[^\w$.]) can consume the
            # preceding newline. Anchor the line number on the matched token
            # itself so the location and evidence point at the real hit.
            token_start = match.start() + (len(matched) - len(matched.lstrip()))
            line_no = bisect_right(starts, token_start)
            snippet = lines[line_no - 1].strip() if line_no <= len(lines) else matched
            yield line_no, matched, snippet[:300]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "version": self.version,
            "status": self.status,
            "severity": self.severity,
            "type": self.type,
            "category": self.category,
            "automatable": self.automatable,
            "confidence_base": self.confidence_base,
            "standards": self.standards,
            "remediation": self.remediation,
            "remediationEx": self.remediation_ex,
                "references": self.references,
                "i18n": self.i18n,
                "mapping_note": self.mapping_note,
            }


def _compile(pattern: str) -> re.Pattern:
    """Strip inline (?i) flags and compile once. Avoid PCRE-only syntax."""
    flags = 0
    if "(?i)" in pattern:
        flags |= re.IGNORECASE
        pattern = pattern.replace("(?i)", "")
    try:
        return re.compile(pattern, flags)
    except re.error as exc:  # malformed rule = configuration error, not a silent skip
        raise ValueError(f"invalid regex pattern {pattern!r}: {exc}") from exc


def _redos_risk(pattern: str) -> bool:
    """Conservative static check for nested unbounded quantifiers."""
    nested_group = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*]")
    nested_quantifier = re.compile(r"\([^)]*\{[0-9,]+\}[^)]*\)\s*[+*]")
    return bool(nested_group.search(pattern) or nested_quantifier.search(pattern))


def load_rules(path: Optional[Path] = None) -> List[Rule]:
    rules_path = Path(path or DEFAULT_RULES)
    data = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
    i18n_map = data.get("i18n") or {}
    rules: List[Rule] = []
    seen = set()
    for raw in data.get("rules", []):
        missing = validate_standards(raw.get("standards", {}))
        if missing:
            raise ValueError(f"rule {raw.get('id')} missing standards: {', '.join(missing)}")
        if raw.get("id") in seen:
            raise ValueError(f"duplicate rule id: {raw.get('id')}")
        seen.add(raw.get("id"))
        if raw.get("status") not in VALID_STATUS:
            raise ValueError(f"rule {raw.get('id')} has invalid status")
        if raw.get("severity") not in VALID_SEVERITY:
            raise ValueError(f"rule {raw.get('id')} has invalid severity: {raw.get('severity')}")
        if raw.get("type") not in VALID_TYPES:
            raise ValueError(f"rule {raw.get('id')} has invalid type")
        if raw.get("automatable") not in VALID_AUTOMATABLE:
            raise ValueError(f"rule {raw.get('id')} has invalid automatable")
        pattern = raw.get("pattern") or ""
        if raw.get("type") in {"regex", "entropy", "ast", "cpe-version"} and pattern and _redos_risk(pattern):
            raise ValueError(f"rule {raw.get('id')} has potential ReDoS pattern")
        remediation_raw = raw.get("remediation", "")
        if isinstance(remediation_raw, dict):
            remediation_ex = {
                key: str(remediation_raw.get(key) or "")
                for key in ("problem", "risk", "before", "after", "verification")
            }
            remediation_ex["standards"] = list(remediation_raw.get("standards") or [])
            remediation = remediation_ex["problem"] or str(remediation_raw)
        else:
            remediation = str(remediation_raw)
            remediation_ex = {"problem": remediation}
        rules.append(
            Rule(
                id=raw["id"],
                name=raw.get("name", raw["id"]),
                version=str(raw.get("version", "1.0.0")),
                status=raw["status"],
                severity=raw["severity"],
                type=raw["type"],
                category=raw["category"],
                automatable=raw["automatable"],
                confidence_base=float(raw.get("confidence_base", 0.5)),
                standards=raw["standards"],
                pattern=pattern,
                regex=_compile(pattern) if pattern else None,
                context_deny=list(raw.get("context_deny") or []),
                context_allow=list(raw.get("context_allow") or []),
                remediation=remediation,
                remediation_ex=remediation_ex,
                references=list(raw.get("references") or []),
                entropy_threshold=float(raw.get("entropy_threshold", 4.0)),
                i18n=dict(i18n_map.get(raw["id"]) or {}),
                mapping_note=str(raw.get("mapping_note") or ""),
            )
        )
    return rules


def rules_version(path: Optional[Path] = None) -> str:
    data = yaml.safe_load(Path(path or DEFAULT_RULES).read_text(encoding="utf-8")) or {}
    return str(data.get("version", "0.0.0"))


def build_manifest(path: Optional[Path] = None) -> Dict[str, Any]:
    rules_path = Path(path or DEFAULT_RULES)
    rules = load_rules(rules_path)
    blob = rules_path.read_bytes()
    return {
        "schema": "frontend-scanner-rules-manifest/1",
        "rules_file": rules_path.name,
        "rules_version": rules_version(rules_path),
        "rules_file_sha256": hashlib.sha256(blob).hexdigest(),
        "rule_count": len(rules),
        "rules": {rule.id: rule.fingerprint() for rule in rules},
    }


def write_manifest(path: Optional[Path] = None, manifest_path: Optional[Path] = None) -> Path:
    target = Path(manifest_path or DEFAULT_MANIFEST)
    target.write_text(json.dumps(build_manifest(path), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target


def verify_rules(path: Optional[Path] = None, manifest_path: Optional[Path] = None) -> Tuple[bool, List[str]]:
    """Verify rule library integrity (SLSA-style provenance, design §8.4)."""
    manifest_file = Path(manifest_path or DEFAULT_MANIFEST)
    if not manifest_file.exists():
        return False, [f"manifest missing: {manifest_file}"]
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    errors: List[str] = []
    rules_path = Path(path or DEFAULT_RULES).parent / manifest.get("rules_file", DEFAULT_RULES.name)
    if not rules_path.exists():
        return False, [f"rules file missing: {rules_path}"]
    actual_hash = hashlib.sha256(rules_path.read_bytes()).hexdigest()
    if actual_hash != manifest.get("rules_file_sha256"):
        errors.append("rules file hash mismatch")
    try:
        rules = load_rules(rules_path)
    except ValueError as exc:
        return False, [str(exc)]
    for rule in rules:
        expected = manifest.get("rules", {}).get(rule.id)
        if expected is None:
            errors.append(f"rule not in manifest: {rule.id}")
        elif expected != rule.fingerprint():
            errors.append(f"rule fingerprint mismatch: {rule.id}")
    if len(rules) != manifest.get("rule_count", -1):
        errors.append("rule count mismatch")
    return (not errors), errors
