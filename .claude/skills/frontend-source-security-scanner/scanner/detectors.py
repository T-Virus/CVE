"""Four detector families with standard mappings supplied by the rule library."""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .ast import RUST_AVAILABLE, rust_matches, structural_matches, tree_sitter_matches
from .cvss4 import score_vector
from .models import Dependency, Finding, ScanContext, SourceFile
from .plugins import CveSource, Detector, register
from .recover import shannon_entropy, strip_code, strip_comments
from .rules import Rule
from .standards import confidence_of, default_cvss, severity_to_level

HERE = Path(__file__).resolve().parent


def create_finding(
    rule: Rule,
    source: SourceFile,
    line: int,
    snippet: str,
    ctx: ScanContext,
    message: str = "",
    severity: Optional[str] = None,
    cvss: Optional[float] = None,
    cvss_version: Optional[str] = None,
    epss: Optional[float] = None,
) -> Finding:
    # Rule metadata decides the reporting ceiling. A CVSS-derived severity may
    # raise a normal rule's level, but experimental/deprecated/C rules stay note.
    level = rule.level
    if severity and severity != rule.severity:
        level = ("none" if severity == "info" else "note") if rule.note_only else severity_to_level(severity)
    return Finding(
        rule_id=rule.id,
        name=rule.name,
        level=level,
        severity=severity or rule.severity,
        automatable=rule.automatable,
        standards=dict(rule.standards),
        path=source.path,
        line=line,
        snippet=snippet[:300],
        remediation=rule.remediation,
        remediation_ex=dict(rule.remediation_ex),
        message=message or rule.name,
        confidence=confidence_of(rule.confidence_base, severity or rule.severity, "suspected"),
        rule_strength=rule.confidence_base,
        blocks=rule.blocks,
        recovery_quality=source.quality,
        engine=ctx.engine,
        cvss=cvss if cvss is not None else default_cvss(rule.standards.get("cwe", [])),
        cvss_version=cvss_version or "3.1",
        epss=epss,
        tags=[f"status:{rule.status}", f"category:{rule.category}"] + (["mapping:derived"] if rule.mapping_note else []),
    )


def _context_text(text: str, line: int, radius: int = 2) -> str:
    lines = text.splitlines()
    start = max(0, line - 1 - radius)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])


def _denied(rule: Rule, context: str) -> bool:
    lowered = context.lower()
    return any(token and token.lower() in lowered for token in rule.context_deny)


def _allowed(rule: Rule, context: str) -> bool:
    """context_allow gates a rule to explicit contexts when configured (design §8.1)."""
    if not rule.context_allow:
        return True
    lowered = context.lower()
    return any(token and token.lower() in lowered for token in rule.context_allow)


_VOWELS = frozenset("aeiouAEIOU")
_WORD_SEGMENT = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|\d+")
_OBFUSCATED_TOKEN = re.compile(r"(?<![A-Za-z0-9])_0x[0-9a-fA-F]{2,}")
_THIRD_PARTY_PATH = re.compile(
    r"(?:^|/)(?:node_modules|vendor|vendors|chunk-libs|polyfills?)(?:[._/-]|$)",
    re.IGNORECASE,
)
_SERVICE_EMAIL_LOCALS = frozenset({
    "git", "svn", "hg", "noreply", "no-reply", "donotreply", "do-not-reply",
    "postmaster", "mailer-daemon", "webmaster",
})
_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"


def is_entropy_candidate(value: str, threshold: float) -> bool:
    """Return True only for credential-like literals with mixed classes.

    Plain identifiers, API paths, locale strings, hex hashes, alphabets and
    word-like library constants all have enough Shannon entropy to pass a naive
    threshold; these structural checks reject them before reporting.
    """
    if not value or len(value) < 20:
        return False
    if shannon_entropy(value) < threshold:
        return False
    has_lower = any(ch.islower() for ch in value)
    has_upper = any(ch.isupper() for ch in value)
    has_digit = any(ch.isdigit() for ch in value)
    has_symbol = any(ch in "+/_-=" for ch in value)
    if not has_digit or not (has_lower or has_upper):
        return False
    if sum((has_lower, has_upper, has_digit, has_symbol)) < 3:
        return False
    lowered = value.lower()
    if lowered.startswith(("/", "./", "../")) or "://" in value:
        return False
    if any(
        token in lowered
        for token in (
            "/api/", ".js", ".css", ".json", ".png", ".jpg", ".jpeg",
            ".gif", ".svg", ".html", ".woff", ".ttf", ".map",
        )
    ):
        return False
    if _OBFUSCATED_TOKEN.search(value):
        return False
    if "abcdefghijklmnopqrstuvwxyz" in lowered or "0123456789" in lowered:
        return False
    wordy = 0
    for segment in _WORD_SEGMENT.findall(value):
        if len(segment) >= 3 and segment.isalpha():
            vowels = sum(ch in _VOWELS for ch in segment)
            if vowels / len(segment) >= 0.25:
                wordy += 1
    if wordy >= 2:
        return False
    return True


def is_third_party_path(path: str) -> bool:
    """True for bundled vendor/library files whose metadata is not app PII."""
    return bool(_THIRD_PARTY_PATH.search((path or "").replace("\\", "/")))


def _valid_cn_id(value: str) -> bool:
    if not re.fullmatch(r"\d{17}[\dXx]", value):
        return False
    if len(set(value[:17])) <= 1:
        return False
    try:
        datetime.strptime(value[6:14], "%Y%m%d")
    except ValueError:
        return False
    checksum = sum(int(value[i]) * _ID_WEIGHTS[i] for i in range(17)) % 11
    return value[17].upper() == _ID_CHECK[checksum]


def is_pii_candidate(value: str) -> bool:
    """Validate PII-shaped tokens so placeholders and service addresses drop out."""
    value = value.strip()
    if re.fullmatch(r"\d{17}[\dXx]", value):
        return _valid_cn_id(value)
    if re.fullmatch(r"1[3-9]\d{9}", value):
        return len(set(value)) >= 3 and not re.search(r"(\d)\1{6,}", value)
    if "@" in value:
        local, _, domain = value.partition("@")
        local_lower = local.lower()
        if local_lower in _SERVICE_EMAIL_LOCALS:
            return False
        if "noreply" in local_lower or "no-reply" in local_lower:
            return False
        if domain.lower().endswith((".invalid", ".localhost")):
            return False
        return bool(re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value))
    return False


def _is_proto_write_runtime_noise(snippet: str, context: str = "") -> bool:
    """Exclude generated runtime/obfuscator bootstrap code from proto-write hits."""
    line = snippet or ""
    lowered = line.lower()
    if "__proto__" in lowered:
        if "tostring" in lowered and "bind" in lowered:
            return True
        if len(_OBFUSCATED_TOKEN.findall(line)) >= 2:
            return True
    if re.search(r"\b(?:_setPrototypeOf|__extends|_inherits|_createSuper)\b", context or ""):
        return True
    return False


class RuleDetector(Detector):
    """Base for rule-driven detectors; detectors never own standard numbers."""

    category = "base"
    # config keys mirror .scanner.yml detectors section (camelCase for API).
    CONFIG_KEYS = {
        "secrets": "secrets",
        "dangerous_api": "dangerousApi",
        "endpoint": "endpoint",
        "deps": "deps",
    }

    def __init__(self, rules: Iterable[Rule], config: Optional[Dict[str, Any]] = None):
        self.rules = [rule for rule in rules if rule.category == self.category]
        self.config = config or {}
        self.id = f"{self.category}-detector"
        self.version = "1.0.0"
        self.automatable = "B"

    @property
    def config_key(self) -> str:
        """Configuration switch name; detector ids intentionally stay unchanged."""
        return self.CONFIG_KEYS.get(self.category, self.category)

    def _enabled(self) -> bool:
        section = (self.config.get("detectors") or {}).get(self.config_key) or {}
        return section.get("enabled", True) is not False

    def _entropy_threshold(self, rule: Rule) -> float:
        configured = (self.config.get("detectors") or {}).get(self.category, {}).get("entropyThreshold")
        return float(configured) if configured is not None else rule.entropy_threshold

    def _scan_rules(
        self,
        ctx: ScanContext,
        text_of=lambda source: source.text,
        skip_source=lambda source: False,
        context_of=_context_text,
    ) -> List[Finding]:
        if not self._enabled():
            return []
        findings: List[Finding] = []
        seen = set()
        for source in ctx.files:
            if skip_source(source):
                continue
            raw = text_of(source)
            if not raw:
                continue
            for rule in self.rules:
                if rule.type == "cpe-version" or not rule.regex:
                    continue
                for line, matched, snippet in rule.iter_matches(raw):
                    candidate = matched
                    if rule.type == "entropy":
                        # Use the current match only; searching `raw` again would
                        # score every hit with the first candidate in the file.
                        inner = rule.regex.search(matched)
                        candidate = inner.group(1) if inner and inner.lastindex else matched
                        if not is_entropy_candidate(candidate, self._entropy_threshold(rule)):
                            continue
                    elif rule.id == "pii-hardcoded":
                        if is_third_party_path(source.path) or not is_pii_candidate(candidate):
                            continue
                    context = context_of(source.text, line)
                    if _denied(rule, context + "\n" + candidate):
                        continue
                    if not _allowed(rule, context + "\n" + candidate):
                        continue
                    key = (rule.id, source.path, line, candidate)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(create_finding(rule, source, line, snippet, ctx))
        return findings

    def scan(self, ctx: ScanContext) -> List[Finding]:
        return self._scan_rules(ctx)


class SecretsDetector(RuleDetector):
    id = "secrets-detector"
    category = "secrets"


LITERAL_RULES = {"postmessage-no-origin", "target-origin-wildcard", "proto-write"}
AST_RULES = set(LITERAL_RULES) | {
    "eval-usage", "new-function", "innerHTML-assign", "v-html",
    "dangerously-set-inner-html", "document-write",
}


class DangerousApiDetector(RuleDetector):
    id = "dangerous-api-detector"
    category = "dangerous_api"

    @property
    def use_ast(self) -> bool:
        return bool((self.config.get("engine") or {}).get("ast", True))

    def scan(self, ctx: ScanContext) -> List[Finding]:
        return self._scan(ctx, structural_matches if self.use_ast else None)

    def _scan(self, ctx: ScanContext, grammar_matcher=None) -> List[Finding]:
        if not self._enabled():
            return []
        findings: List[Finding] = []
        seen = set()
        for source in ctx.files:
            raw_lines = source.text.splitlines()
            for rule in self.rules:
                if not rule.regex:
                    continue
                ast_path = grammar_matcher is not None and rule.id in AST_RULES
                if ast_path:
                    matches = [(line, snippet) for line, snippet in grammar_matcher(rule.id, source.text)]
                    context_lines = raw_lines
                elif self.use_ast and rule.id in AST_RULES:
                    matches = [(line, snippet) for line, snippet in structural_matches(rule.id, source.text)]
                    context_lines = raw_lines
                else:
                    stripped = strip_code(source.text)
                    literals = strip_comments(source.text)
                    text = literals if rule.id in LITERAL_RULES else stripped
                    matches = [(line, snippet) for line, _matched, snippet in rule.iter_matches(text)]
                    context_lines = text.splitlines()
                for line, snippet in matches:
                    window_start = max(0, line - 3)
                    window_end = min(len(context_lines), line + 15)
                    context = "\n".join(context_lines[window_start:window_end])
                    if _denied(rule, context) or not _allowed(rule, context):
                        continue
                    evidence = raw_lines[line - 1].strip() if 0 < line <= len(raw_lines) else snippet
                    if rule.id == "proto-write" and _is_proto_write_runtime_noise(evidence, context):
                        continue
                    key = (rule.id, source.path, line, evidence)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(create_finding(rule, source, line, evidence, ctx))
        return findings


class TreeSitterDangerousApiDetector(DangerousApiDetector):
    """Dangerous API detection backed by the tree-sitter JavaScript grammar."""

    id = "dangerous-api-tree-sitter"

    def scan(self, ctx: ScanContext) -> List[Finding]:
        return self._scan(ctx, tree_sitter_matches)


class RustDangerousApiDetector(DangerousApiDetector):
    """Dangerous API detection backed by the native tree-sitter extension."""

    id = "dangerous-api-rust"

    def scan(self, ctx: ScanContext) -> List[Finding]:
        return self._scan(ctx, rust_matches)


class EndpointDetector(RuleDetector):
    id = "endpoint-detector"
    category = "endpoint"


_WILDCARDS = {"x", "X", "*"}
VersionKey = Tuple[Tuple[int, int, int], Tuple[Tuple[int, Any], ...]]


def _prerelease(text: str) -> Tuple[Tuple[int, Any], ...]:
    """Numeric identifiers rank below alphanumeric ones; release > prerelease."""
    return tuple(
        (0, int(part)) if part.isdigit() else (1, part)
        for part in text.split(".") if part
    )


def _parse_semver(value: str) -> VersionKey:
    text = str(value).strip().lstrip("v").split("+", 1)[0]
    core, _, pre = text.partition("-")
    numbers: List[int] = []
    for part in core.split(".")[:3]:
        numbers.append(int(part) if part.isdigit() else 0)
    while len(numbers) < 3:
        numbers.append(0)
    return (numbers[0], numbers[1], numbers[2]), _prerelease(pre)


def _cmp_version(left: VersionKey, right: VersionKey) -> int:
    lc, lp = left
    rc, rp = right
    if lc != rc:
        return -1 if lc < rc else 1
    if not lp or not rp:
        if lp == rp:
            return 0
        return 1 if not lp else -1
    for a, b in zip(lp, rp):
        if a != b:
            return -1 if a < b else 1
    return (len(lp) > len(rp)) - (len(lp) < len(rp))


def _range_key(text: str) -> Tuple[List[Optional[int]], Tuple[Tuple[int, Any], ...]]:
    """Parse a range boundary; None marks an x/* wildcard component."""
    text = str(text).strip().lstrip("v").split("+", 1)[0]
    core, _, pre = text.partition("-")
    parts: List[Optional[int]] = []
    for part in core.split(".")[:3]:
        parts.append(None if part in _WILDCARDS or not part.isdigit() else int(part))
    while len(parts) < 3:
        parts.append(None)
    return parts, _prerelease(pre)


def _bound(parts: List[Optional[int]], pre: tuple, upper: bool = False) -> Optional[VersionKey]:
    """Concrete boundary; wildcard upper bounds exclude the next version."""
    major, minor, patch = parts
    if upper:
        if major is None:
            return None
        if minor is None:
            return (major + 1, 0, 0), ()
        if patch is None:
            return (major, minor + 1, 0), ()
    return (major or 0, minor or 0, patch or 0), pre


def _semver_clause(actual: VersionKey, clause: str) -> bool:
    clause = clause.strip()
    if not clause:
        return True
    hyphen = re.match(r"^(\S+)\s+-\s+(\S+)$", clause)
    if hyphen:
        low_parts, low_pre = _range_key(hyphen.group(1))
        high_parts, high_pre = _range_key(hyphen.group(2))
        low = _bound(low_parts, low_pre)
        high = _bound(high_parts, high_pre, upper=True)
        return (low is None or _cmp_version(actual, low) >= 0) and (
            high is None or _cmp_version(actual, high) <= 0
        )
    match = re.match(r"^(>=|<=|>|<|=|\^|~)?\s*(\S+)$", clause)
    if not match:
        return True
    operator = match.group(1) or "="
    parts, pre = _range_key(match.group(2))
    lower: Optional[VersionKey] = _bound(parts, pre)
    lower_strict = operator == ">"
    upper: Optional[VersionKey] = None
    upper_strict = True
    if operator in {"=", ""}:
        if None not in parts:
            upper, upper_strict = lower, False
        else:
            upper = _bound(parts, pre, upper=True)
    elif operator == "<":
        upper, lower = lower, None
    elif operator == "<=":
        upper = _bound(parts, pre) if None not in parts else _bound(parts, pre, upper=True)
        upper_strict = False
        lower = None
    elif operator == "^":
        major, minor, patch = parts
        if major is not None and major > 0:
            upper = (major + 1, 0, 0), ()
        elif major == 0 and minor is not None and minor > 0:
            upper = (0, minor + 1, 0), ()
        elif major == 0 and minor == 0 and patch is not None:
            upper = (0, 0, patch + 1), ()
    elif operator == "~":
        major, minor, _patch = parts
        if major is not None and minor is not None:
            upper = (major, minor + 1, 0), ()
        elif major is not None:
            upper = (major + 1, 0, 0), ()
    if lower is not None:
        result = _cmp_version(actual, lower)
        if result < 0 or (result == 0 and lower_strict):
            return False
    if upper is not None:
        result = _cmp_version(actual, upper)
        if result > 0 or (result == 0 and upper_strict):
            return False
    return True


def in_semver_range(version: str, spec: str) -> bool:
    """SemVer ranges: comma AND, `||` OR, x/* wildcards, hyphen spans, prereleases."""
    actual = _parse_semver(version)
    text = str(spec or "").strip()
    if not text or text in _WILDCARDS:
        return True
    for group in text.split("||"):
        if all(_semver_clause(actual, clause) for clause in group.split(",")):
            return True
    return False


class OfflineCveSource(CveSource):
    name = "offline"

    def __init__(self, path: Optional[Path] = None):
        self.records = json.loads((path or HERE / "cve_db.json").read_text(encoding="utf-8"))

    def query(self, cpe: str, version: str) -> List[Dict[str, Any]]:
        # Keep the full npm name, including @scope/pkg (design §9.4).
        name = cpe.rsplit(":", 1)[-1]
        return [
            record
            for record in self.records
            if record["component"] == name and in_semver_range(version, record["vulnerable_range"])
        ]


_CVSS3_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_CVSS3_PR = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS3_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}


def _cvss3_base_score(vector: str) -> Optional[float]:
    """Compute the CVSS v3.x base score from an official vector string."""
    metrics = dict(part.split(":", 1) for part in str(vector).split("/") if ":" in part)
    try:
        changed = metrics["S"] == "C"
        iss = 1.0 - (1.0 - _CVSS3_CIA[metrics["C"]]) * (1.0 - _CVSS3_CIA[metrics["I"]]) * (
            1.0 - _CVSS3_CIA[metrics["A"]]
        )
        impact = (
            7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
            if changed else 6.42 * iss
        )
        pr = (_CVSS3_PR_CHANGED if changed else _CVSS3_PR)[metrics["PR"]]
        exploitability = (
            8.22 * {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics["AV"]]
            * {"L": 0.77, "H": 0.44}[metrics["AC"]]
            * pr
            * {"N": 0.85, "R": 0.62}[metrics["UI"]]
        )
        if impact <= 0:
            return 0.0
        raw = min(1.08 * (impact + exploitability), 10.0) if changed else min(impact + exploitability, 10.0)
        return math.ceil(round(raw, 10) * 10) / 10
    except (KeyError, ValueError, TypeError):
        return None


def _extract_cvss(vuln: Dict[str, Any]) -> Tuple[float, str]:
    """Return (base score, cvss version) preferring v4, then computed v3 vectors."""
    specific = vuln.get("database_specific") or {}
    severities = vuln.get("severity") or []
    for severity in sorted(severities, key=lambda item: 0 if item.get("type") == "CVSS_V4" else 1):
        kind = str(severity.get("type", ""))
        if kind != "CVSS_V4" and not kind.startswith("CVSS_V3"):
            continue
        raw = severity.get("score")
        if isinstance(raw, (int, float)) and not isinstance(raw, bool):
            version = "4.0" if kind == "CVSS_V4" else ("3.0" if "V3_0" in kind else "3.1")
            return float(raw), version
        text = str(raw or "")
        match = re.search(r"CVSS:(\d+(?:\.\d+)?)", text)
        declared = match.group(1) if match else ("4.0" if kind == "CVSS_V4" else "3.1")
        if declared.startswith("4"):
            try:
                return score_vector(text), "4.0"
            except ValueError:
                return 7.5, "4.0"
        computed = _cvss3_base_score(text)
        version = "3.0" if declared.startswith("3.0") else "3.1"
        return (computed if computed is not None else 7.5), version
    numeric = specific.get("cvss_score")
    if numeric is not None:
        try:
            declared = str(specific.get("cvss_version") or "3.1")
            version = "4.0" if declared.startswith("4") else ("3.0" if declared.startswith("3.0") else "3.1")
            return float(numeric), version
        except (TypeError, ValueError):
            pass
    return 7.5, "3.1"


def _extract_epss(vuln: Dict[str, Any]) -> Optional[float]:
    value = (vuln.get("database_specific") or {}).get("epss")
    try:
        return float(value) if value is not None else None
    except (TypeError, ValueError):
        return None


class OsvCveSource(CveSource):
    name = "osv"

    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    def query(self, cpe: str, version: str) -> List[Dict[str, Any]]:
        # @scope/pkg must stay intact for the OSV npm ecosystem.
        name = cpe.rsplit(":", 1)[-1]
        payload = json.dumps({"package": {"name": name, "ecosystem": "npm"}, "version": version}).encode()
        request = Request(
            "https://api.osv.dev/v1/query?" + urlencode({}),
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urlopen(request, timeout=self.timeout) as response:  # noqa: S310 - explicit opt-in
            data = json.loads(response.read().decode("utf-8"))
        results = []
        for vuln in data.get("vulns", []):
            score, score_version = _extract_cvss(vuln)
            results.append(
                {
                    "id": vuln.get("id", "UNKNOWN"),
                    "component": name,
                    "vulnerable_range": "*",
                    "cvss": score,
                    "cvss_version": score_version,
                    "epss": _extract_epss(vuln),
                    "title": vuln.get("summary", ""),
                }
            )
        return results


def _parse_integrity(value: Any) -> Tuple[Optional[str], Optional[str], str]:
    """Validate lockfile SRI before emitting it as a CycloneDX hash."""
    raw = str(value or "")
    algorithm, separator, encoded = raw.partition("-")
    if not separator:
        return None, None, "missing"
    algorithms = {"sha256": ("SHA-256", 32), "sha512": ("SHA-512", 64)}
    entry = algorithms.get(algorithm.lower())
    if entry is None:
        return None, None, "unsupported-algorithm"
    name, length = entry
    try:
        digest = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error):
        return None, None, "invalid-or-placeholder"
    if len(digest) != length:
        return None, None, "invalid-or-placeholder"
    return encoded, name, "format-validated"


def parse_dependencies(files: List[SourceFile], ctx: ScanContext) -> List[Dependency]:
    """Build dependency graph from lockfiles, manifests and bundle banners."""
    deps: Dict[str, Dependency] = {}
    # Collect declared manifests first: lockfile order must not decide whether a
    # package is direct or transitive (design §9.4).
    direct_names = set()
    for source in files:
        if Path(source.path).name != "package.json":
            continue
        try:
            manifest = json.loads(source.text)
        except ValueError:
            continue
        for section in ("dependencies", "devDependencies"):
            direct_names.update((manifest.get(section) or {}).keys())

    for source in files:
        name = Path(source.path).name
        if name == "package-lock.json":
            try:
                data = json.loads(source.text)
            except ValueError:
                continue
            packages = data.get("packages") or {}
            root_deps = direct_names | set((data.get("packages", {}).get("") or {}).get("dependencies", {})) | set(
                (data.get("packages", {}).get("") or {}).get("devDependencies", {})
            )
            for key, value in packages.items():
                if not key.startswith("node_modules/") or not isinstance(value, dict):
                    continue
                component = key.split("node_modules/")[-1]
                version = str(value.get("version", ""))
                if not version:
                    continue
                digest, digest_alg, digest_status = _parse_integrity(value.get("integrity"))
                deps[f"{component}@{version}"] = Dependency(
                    component, version, "package-lock.json", source.path,
                    direct=component in root_deps,
                    hash=digest, hash_alg=digest_alg, hash_status=digest_status,
                )
        elif name in {"yarn.lock", "pnpm-lock.yaml"}:
            current: Optional[str] = None
            for line in source.text.splitlines():
                match = re.match(r'^"?([@A-Za-z0-9_./-]+)@[^:]*:"?\s*$', line)
                if match:
                    current = match.group(1).strip('"')  # preserve @scope/pkg
                version_match = re.match(r'\s+version\s*["\']?([0-9][^\s"\']*)', line)
                if current and version_match:
                    version = version_match.group(1)
                    deps.setdefault(
                        f"{current}@{version}",
                        Dependency(current, version, name, source.path, direct=current in direct_names),
                    )
                    current = None
        elif name == "package.json":
            try:
                data = json.loads(source.text)
            except ValueError:
                continue
            for section in ("dependencies", "devDependencies"):
                for component, version in (data.get(section) or {}).items():
                    version = str(version).lstrip("^~")
                    deps.setdefault(
                        f"{component}@{version}",
                        Dependency(component, version, "package.json", source.path),
                    )
        for component, version in re.findall(
            r"/\*!\s*([@A-Za-z0-9_.-]+)\s+v?([0-9][0-9A-Za-z.\-+]*)[^*]*\*/", source.text
        ):
            deps.setdefault(
                f"{component}@{version}",
                Dependency(component, version, "bundle-fingerprint", source.path, direct=False),
            )
    ctx.deps = list(deps.values())
    return ctx.deps


class DepsDetector(RuleDetector):
    id = "deps-detector"
    category = "deps"

    def __init__(
        self,
        rules: Iterable[Rule],
        cve_source: Optional[CveSource] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(rules, config)
        self.cve_source = cve_source or OfflineCveSource()

    def scan(self, ctx: ScanContext) -> List[Finding]:
        if not self._enabled():
            return []
        findings: List[Finding] = []
        rule_by_id = {rule.id: rule for rule in self.rules}
        deps_cfg = (ctx.config.get("detectors") or {}).get("deps", {})
        if deps_cfg.get("enabled", True):
            parse_dependencies(ctx.files, ctx)
            seen = set()
            for dep in ctx.deps:
                if not deps_cfg.get("transitive", True) and not dep.direct:
                    continue
                try:
                    records = self.cve_source.query(f"cpe:2.3:a:npm:{dep.name}", dep.version)
                except Exception as exc:  # online source failure degrades, never aborts
                    ctx.notes.append(f"CVE source unavailable: {exc}")
                    records = []
                for record in records:
                    key = (dep.name, record.get("id"))
                    if key in seen:
                        continue
                    seen.add(key)
                    rule = rule_by_id.get("known-cve")
                    if not rule:
                        continue
                    cvss = float(record.get("cvss") or 7.5)
                    severity = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
                    source = next((s for s in ctx.files if s.path == dep.path), None)
                    if source is None:
                        source = SourceFile(path=dep.path or "package-lock.json", text="", quality=1.0)
                    line = next(
                        (i for i, text in enumerate(source.text.splitlines(), 1) if dep.name in text),
                        1,
                    )
                    snippet = f"{dep.name}@{dep.version} — {record.get('id')} {record.get('title', '')}"
                    finding = create_finding(
                        rule, source, line, snippet, ctx,
                        message=f"{record.get('id')} 影响 {dep.name}@{dep.version}",
                        severity=severity,
                        cvss=cvss,
                        cvss_version=record.get("cvss_version", "3.1"),
                        epss=record.get("epss"),
                    )
                    finding.tags.append(f"cve:{record.get('id')}")
                    findings.append(finding)

        findings.extend(
            self._scan_rules(
                ctx,
                skip_source=lambda source: source.origin == "sourcemap" and source.path.endswith(".map"),
            )
        )
        return findings


def default_detectors(
    rules: Iterable[Rule],
    cve_source: Optional[CveSource] = None,
    config: Optional[Dict[str, Any]] = None,
) -> List[Detector]:
    engine = (config or {}).get("engine", {}) or {}
    use_rust = bool(engine.get("rust", False)) and RUST_AVAILABLE
    use_tree_sitter = bool(engine.get("treeSitter", False))
    if use_rust:
        api_detector = RustDangerousApiDetector(rules, config)
    elif use_tree_sitter:
        api_detector = TreeSitterDangerousApiDetector(rules, config)
    else:
        api_detector = DangerousApiDetector(rules, config)
    return [
        SecretsDetector(rules, config),
        api_detector,
        EndpointDetector(rules, config),
        DepsDetector(rules, cve_source, config),
    ]


for _detector in (
    SecretsDetector, DangerousApiDetector, TreeSitterDangerousApiDetector,
    RustDangerousApiDetector, EndpointDetector, DepsDetector,
):
    register("detector", _detector.id, _detector, builtin=True)
register("cve", "offline", OfflineCveSource, builtin=True)
register("cve", "osv", OsvCveSource, builtin=True)
