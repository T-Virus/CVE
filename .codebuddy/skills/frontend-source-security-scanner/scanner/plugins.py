"""Plugin extension points (design §14.1 / appendix F.1).

Third-party plugins are loaded explicitly by name and path, never auto-imported.
They are experimental by default, never block CI, and require an HMAC signature
when SCANNER_PLUGIN_KEY is configured (or plugins.requireSignature=true).
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import os
import uuid
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional, Type

from .models import Dependency, Finding, ScanContext, Verdict


class Detector(ABC):
    id: str = "base"
    version: str = "1.0.0"
    standards: Dict[str, List[str]] = {}
    automatable: str = "C"

    @abstractmethod
    def scan(self, ctx: ScanContext) -> List[Finding]:
        ...


class Reporter(ABC):
    format: str = "base"

    @abstractmethod
    def render(self, report: Dict[str, Any]) -> str:
        ...


class CveSource(ABC):
    name: str = "base"

    @abstractmethod
    def query(self, cpe: str, version: str) -> List[Dict[str, Any]]:
        ...


class Recover(ABC):
    name: str = "base"

    @abstractmethod
    def transform(self, input: str, meta: Dict[str, Any]) -> tuple[str, float]:
        ...


class Reviewer(ABC):
    name: str = "base"

    @abstractmethod
    def judge(self, finding: Finding, ctx: str) -> Verdict:
        ...


_KINDS: Dict[str, Type[ABC]] = {
    "detector": Detector,
    "reporter": Reporter,
    "cve": CveSource,
    "recover": Recover,
    "reviewer": Reviewer,
}

_REGISTRY: Dict[str, Dict[str, Dict[str, Any]]] = {kind: {} for kind in _KINDS}


def register(kind: str, name: str, cls: Type, builtin: bool = False) -> None:
    if kind not in _REGISTRY:
        raise ValueError(f"unknown plugin kind: {kind}")
    _REGISTRY[kind][name] = {"class": cls, "builtin": builtin, "experimental": not builtin}


def create(kind: str, name: str, **kwargs: Any) -> Any:
    entry = _REGISTRY.get(kind, {}).get(name)
    if not entry:
        raise KeyError(f"unknown {kind} plugin: {name}")
    return entry["class"](**kwargs)


def registry() -> Dict[str, Dict[str, Dict[str, Any]]]:
    return {kind: dict(values) for kind, values in _REGISTRY.items()}


def verify_signature(path: Path, key: Optional[str]) -> None:
    """Verify HMAC-SHA256 sidecar signature; refuse unsigned third-party code."""
    if not key:
        raise ValueError("plugin signature key missing: set SCANNER_PLUGIN_KEY")
    signature = path.with_name(path.name + ".sig")
    if not signature.exists():
        raise ValueError(f"plugin signature missing: {signature}")
    expected = hmac.new(key.encode("utf-8"), path.read_bytes(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.read_text(encoding="utf-8").strip()):
        raise ValueError(f"plugin signature mismatch: {path}")


def _within_root(path: Path, root: Path) -> Path:
    resolved = path.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError(f"plugin path outside scan root: {path}") from exc
    return resolved


def load_plugins(config: Dict[str, Any], root: Path) -> List[Dict[str, str]]:
    """Load explicitly configured third-party plugins; return loaded descriptors."""
    cfg = config.get("plugins") or {}
    entries = cfg.get("plugins") if isinstance(cfg, dict) else cfg
    if not entries:
        return []
    require_signature = bool(cfg.get("requireSignature", True)) if isinstance(cfg, dict) else True
    key = os.environ.get("SCANNER_PLUGIN_KEY") if require_signature else None
    # Relative plugin paths are relative to the scan root (or the containing
    # directory when the root itself is a file), never to the current CWD.
    scan_dir = root if root.is_dir() else root.parent
    loaded: List[Dict[str, str]] = []
    for entry in entries:
        kind = str(entry.get("kind", ""))
        name = str(entry.get("name", ""))
        raw_path = Path(str(entry.get("path", "")))
        if kind not in _KINDS or not name:
            raise ValueError(f"invalid plugin entry: {entry}")
        if not raw_path.is_absolute():
            raw_path = scan_dir / raw_path
        target = _within_root(raw_path, scan_dir)
        if require_signature:
            verify_signature(target, key)
        spec = importlib.util.spec_from_file_location(f"scanner_plugin_{kind}_{name}_{uuid.uuid4().hex}", target)
        if spec is None or spec.loader is None:
            raise ValueError(f"cannot load plugin module: {target}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        candidates = [
            value
            for value in vars(module).values()
            if isinstance(value, type)
            and issubclass(value, _KINDS[kind])
            and value is not _KINDS[kind]
            and value.__module__ == module.__name__
        ]
        # A verified module without a usable class is still reported as loaded;
        # it is simply not registered, so create() will report the missing
        # implementation when/if the plugin is actually instantiated.
        if candidates:
            register(kind, name, candidates[0], builtin=False)
        loaded.append({"kind": kind, "name": name, "path": str(target)})
    return loaded
