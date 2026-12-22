"""Shared data contracts. All modules build/consume these objects, not ad-hoc dicts."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class SourceFile:
    path: str
    text: str
    quality: float = 1.0
    origin: str = "source"
    is_code: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {"path": self.path, "quality": self.quality, "origin": self.origin}


@dataclass
class Finding:
    rule_id: str
    name: str
    level: str
    severity: str
    automatable: str
    standards: Dict[str, List[str]]
    path: str
    line: int
    snippet: str
    remediation: str = ""
    remediation_ex: Dict[str, Any] = field(default_factory=dict)
    message: str = ""
    kind: str = "fail"
    confidence: float = 0.0
    rule_strength: float = 0.5
    blocks: bool = True
    ai_verdict: str = "suspected"
    review_note: str = ""
    vex_status: str = "affected"
    cvss: Optional[float] = None
    cvss_version: Optional[str] = None
    epss: Optional[float] = None
    recovery_quality: float = 1.0
    engine: str = "python-degraded"
    suppressed: bool = False
    tags: List[str] = field(default_factory=list)
    exposure: float = 1.0
    ssvc: Dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    first_seen: str = ""
    resolved_at: str = ""
    sla: Dict[str, Any] = field(default_factory=dict)

    @property
    def properties(self) -> Dict[str, Any]:
        props: Dict[str, Any] = {
            "cwe": self.standards.get("cwe", []),
            "owasp2025": self.standards.get("owasp2025", []),
            "asvs": self.standards.get("asvs", []),
            "asvs5": self.standards.get("asvs5", []),
            "confidence": round(self.confidence, 3),
            "blocks": self.blocks,
            "aiVerdict": self.ai_verdict,
            "vexStatus": self.vex_status,
            "automatable": self.automatable,
            "recoveryQuality": round(self.recovery_quality, 3),
            "remediation": self.remediation,
        }
        if self.remediation_ex:
            props["sarifEx"] = self.remediation_ex
        for key, value in {
            "cvss": self.cvss,
            "cvssVersion": self.cvss_version,
            "epss": self.epss,
            "exposure": self.exposure,
            "riskScore": round(self.risk_score, 3),
            "firstSeen": self.first_seen,
            "resolvedAt": self.resolved_at,
            "sla": self.sla,
            "ssvc": self.ssvc,
            "reviewNote": self.review_note,
            "engine": self.engine,
        }.items():
            if value is not None and value != "":
                props[key] = value
        if self.tags:
            props["tags"] = self.tags
        return props

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ruleId": self.rule_id,
            "name": self.name,
            "message": self.message or self.name,
            "level": self.level,
            "kind": self.kind,
            "severity": self.severity,
            "location": {"uri": self.path, "startLine": self.line, "snippet": self.snippet},
            "properties": self.properties,
            "tags": list(self.tags),
            "suppressed": self.suppressed,
        }

    def identity(self) -> str:
        return f"{self.rule_id}|{self.path}|{self.line}"


@dataclass
class Verdict:
    verdict: str  # confirmed | suspected | false_positive
    confidence: float
    note: str = ""


@dataclass
class Dependency:
    name: str
    version: str
    source: str
    path: str = ""
    direct: bool = True
    hash: Optional[str] = None
    hash_alg: Optional[str] = None
    hash_status: str = "missing"

    def purl(self) -> str:
        return f"pkg:npm/{self.name}@{self.version}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "purl": self.purl(),
            "source": self.source,
            "path": self.path,
            "direct": self.direct,
            "hash": self.hash,
            "hashAlg": self.hash_alg,
            "hashStatus": self.hash_status,
        }


@dataclass
class ScanContext:
    target: str
    root: str
    files: List[SourceFile] = field(default_factory=list)
    deps: List[Dependency] = field(default_factory=list)
    config: Dict[str, Any] = field(default_factory=dict)
    rules: List[Any] = field(default_factory=list)
    engine: str = "python-degraded"
    scan_id: str = ""
    started_at: str = ""
    notes: List[str] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
