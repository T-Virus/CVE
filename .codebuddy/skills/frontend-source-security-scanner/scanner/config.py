"""Configuration as code. Precedence: CLI > environment > .scanner.yml > defaults."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

DEFAULT_CONFIG: Dict[str, Any] = {
    "version": 1,
    "scan": {
        "include": [],
        "exclude": [],
        "maxFileSizeBytes": 20 * 1024 * 1024,
        "fileTimeoutSeconds": 30,
        "urlDepth": 2,
        "urlTimeout": 10,
        "verifyRules": False,
    },
    "recover": {"sourcemap": True, "deobfuscate": True, "beautify": True, "plugin": None},
    "detectors": {
        "secrets": {"enabled": True, "entropyThreshold": 3.5},
        "dangerousApi": {"enabled": True},
        "endpoint": {"enabled": True},
        "deps": {"enabled": True, "transitive": True, "cvePlugin": None},
    },
    "review": {"ai": {"mode": "offline", "plugin": None}, "confidenceThreshold": 0.5, "redact": True},
    "report": {"format": ["sarif", "markdown"], "failOn": None, "lang": "zh-CN"},
    "sbom": {"format": "cyclonedx-1.6"},
    "engine": {"requireRust": False, "rust": False, "ast": True, "treeSitter": False},
    "plugins": {"requireSignature": True, "plugins": []},
    "risk": {"exposure": None, "sla": {"critical": "24h", "high": "72h", "medium": "14d", "low": "next-iteration"}},
    "audit": {"enabled": True, "retentionDays": 180, "file": "audit.jsonl"},
    "baseline": None,
    "vex": None,
}


def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    result = json.loads(json.dumps(base))
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def _env_overrides() -> Dict[str, Any]:
    overrides: Dict[str, Any] = {}
    for key in DEFAULT_CONFIG:
        raw = os.environ.get(f"SCANNER_{key.upper()}")
        if raw:
            try:
                overrides[key] = json.loads(raw)
            except ValueError:
                overrides[key] = raw
    for env_key, path in (
        ("SCANNER_AI_MODE", ("review", "ai", "mode")),
        ("SCANNER_FAIL_ON", ("report", "failOn")),
        ("SCANNER_REPORT_FORMAT", ("report", "format")),
        ("SCANNER_BASELINE", ("baseline",)),
        ("SCANNER_VEX", ("vex",)),
    ):
        value = os.environ.get(env_key)
        if value is None:
            continue
        if path[-1] == "format":
            value = [part.strip() for part in value.split(",") if part.strip()]
        node = overrides
        for part in path[:-1]:
            node = node.setdefault(part, {})
        node[path[-1]] = value
    return overrides


def load_config(path: Optional[str] = None, cli_overrides: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    config = json.loads(json.dumps(DEFAULT_CONFIG))
    if path:
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(path)
        file_config = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        if not isinstance(file_config, dict):
            raise ValueError("configuration root must be a mapping")
        config = deep_merge(config, file_config)
    config = deep_merge(config, _env_overrides())
    if cli_overrides:
        config = deep_merge(config, cli_overrides)
    return config
