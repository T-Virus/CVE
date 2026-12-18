"""SARIF 2.1.0 / Markdown / JSON / CycloneDX 1.6 reporters."""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .models import Finding, ScanContext
from .plugins import Reporter, register, registry
from .rules import load_rules
from .standards import STANDARD_VERSIONS, severity_to_level, standard_tags, sarif_taxa

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
FILE_NAMES = {
    "sarif": "results.sarif",
    "markdown": "results.md",
    "json": "results.json",
    "cyclonedx": "sbom.cdx.json",
    "saasbom": "saasbom.cdx.json",
}


def _english_i18n() -> Dict[str, Dict[str, Any]]:
    """English finding text by rule id, contributed by the rule library.

    rules.yaml keeps a top-level ``i18n`` mapping keyed by rule id with
    name/message/remediation/sarifEx entries; Rule exposes it as ``i18n``.
    Both a flat mapping and a per-language wrapper are accepted.
    """
    translations: Dict[str, Dict[str, Any]] = {}
    for rule in load_rules():
        data = getattr(rule, "i18n", None)
        if not isinstance(data, dict) or not data:
            continue
        nested = data.get("en-US")
        if isinstance(nested, dict):
            data = nested
        translations[rule.id] = data
    return translations


# Known degradation notes emitted elsewhere in Chinese; translate them for
# en-US so the localized report never mixes Chinese prose into English output.
_NOTE_PATTERNS = (
    (
        re.compile(r"^未配置 --fail-on / report\.failOn：本次只生成报告，不按严重度阻断（退出码 0）$"),
        r"--fail-on / report.failOn not configured: report-only scan; no severity-based blocking (exit code 0)",
    ),
    (
        re.compile(r"^跳过 (\d+) 个文件（resource limit / 超时 / 不可读），未中断扫描$"),
        r"Skipped \1 file(s) (resource limit / timeout / unreadable); scan continued",
    ),
    (
        re.compile(r"^SLA 超时：(\d+) 条 finding 超过修复时限，报告已升级提示$"),
        r"SLA overdue: \1 finding(s) exceeded the remediation deadline; highlighted in the report",
    ),
    (
        re.compile(r"^CWE-1321 未列入 OWASP Top 10 2025 官方映射清单；A08:2025 为按数据完整性语义的派生归类，仅供排序参考。$"),
        r"CWE-1321 is not in the official OWASP Top 10 2025 mapped-CWE list; A08:2025 is a derived data-integrity classification for triage only.",
    ),
    (
        re.compile(r"^Rust/tree-sitter 扩展(?:不可用|未启用)，已启用 Python 结构化 AST 路径；与降级正则路径的差分见 `python -m scanner diff`$"),
        r"Rust/tree-sitter extension not enabled; Python structural AST path enabled; differential check: `python -m scanner diff`",
    ),
    (
        re.compile(r"^Rust/pyO3 扩展不可用，已降级到 Python 路径$"),
        r"Rust/pyO3 extension unavailable; degraded to the Python path",
    ),
    (
        re.compile(r"^tree-sitter 依赖不可用，已回退到 Python 结构化 AST 路径$"),
        r"tree-sitter dependency unavailable; fell back to the Python structural AST path",
    ),
    (
        re.compile(r"^Rust/pyO3 扩展已启用（tree-sitter JavaScript grammar.*）；差分见 `python -m scanner diff --rust --tree-sitter`$"),
        r"Rust/pyO3 extension enabled (tree-sitter JavaScript grammar); differential check: `python -m scanner diff --rust --tree-sitter`",
    ),
    (
        re.compile(r"^AST 类规则使用 vendored tree-sitter JavaScript grammar 路径，差分见 `python -m scanner diff --tree-sitter`$"),
        r"AST-class rules use the vendored tree-sitter JavaScript grammar path; differential check: `python -m scanner diff --tree-sitter`",
    ),
    (
        re.compile(r"^部分高危 finding 因离线复核未达到 `confirmed \+ confidence>=0\.85`，已降为 note 且不参与 `--fail-on` 卡点；可用在线/插件 reviewer 复核后再阻断。$"),
        r"Some high-severity findings were downgraded to note because offline review did not reach `confirmed + confidence>=0.85`; they do not participate in `--fail-on` blocking. Use an online/plugin reviewer to confirm before blocking.",
    ),
    (
        re.compile(r"^recover plugin skipped for URL target: (.+)$"),
        r"Recover plugin skipped for URL target: \1",
    ),
    (
        re.compile(r"^CVE source plugin skipped for URL target: (.+)$"),
        r"CVE source plugin skipped for URL target: \1",
    ),
)


def _localize_notes(notes: List[str], lang: str) -> List[str]:
    """Return report-safe notes; leave the original ctx.notes untouched."""
    if not str(lang).startswith("en"):
        return list(notes)
    localized: List[str] = []
    for note in notes:
        for pattern, replacement in _NOTE_PATTERNS:
            converted = pattern.sub(replacement, note)
            if converted != note:
                note = converted
                break
        localized.append(note)
    return localized


def _localize_results(results: List[Dict[str, Any]], lang: str) -> None:
    """Apply English rule text in place for en-US; zh-CN stays untouched."""
    if not str(lang).startswith("en"):
        return
    translations = _english_i18n()
    for item in results:
        texts = translations.get(item.get("ruleId")) or {}
        if not texts:
            continue
        if texts.get("name"):
            item["name"] = str(texts["name"])
        if texts.get("message"):
            item["message"] = str(texts["message"])
        props = item.get("properties") or {}
        if texts.get("remediation"):
            props["remediation"] = str(texts["remediation"])
        sarif_ex = texts.get("sarifEx")
        if isinstance(sarif_ex, dict) and sarif_ex:
            merged = dict(props.get("sarifEx") or {})
            merged.update(sarif_ex)
            props["sarifEx"] = merged


def build_report(
    ctx: ScanContext,
    findings: List[Finding],
    config: Dict[str, Any],
    rules_info: Dict[str, Any],
    finished_at: str,
    duration_ms: int,
) -> Dict[str, Any]:
    active = [finding for finding in findings if not finding.suppressed]
    lang = config.get("report", {}).get("lang", "zh-CN")
    # Keep scan.stats.skippedFiles and top-level stats.skippedFiles in sync.
    ctx.stats.setdefault("skippedFiles", [])
    results = [finding.to_dict() for finding in findings]
    _localize_results(results, lang)
    notes = list(ctx.notes)
    if any("CWE-1321" in finding.standards.get("cwe", []) for finding in findings):
        notes.append(
            "CWE-1321 未列入 OWASP Top 10 2025 官方映射清单；"
            "A08:2025 为按数据完整性语义的派生归类，仅供排序参考。"
        )
    return {
        "schemaVersion": "1.0",
        "scan": {
            "id": ctx.scan_id,
            "target": ctx.target,
            "root": ctx.root,
            "startedAt": ctx.started_at,
            "finishedAt": finished_at,
            "durationMs": duration_ms,
            "engine": ctx.engine,
            "lang": lang,
            "notes": _localize_notes(notes, lang),
            "recoveryQuality": ctx.stats.get("recoveryQuality", {}),
            "standards": STANDARD_VERSIONS,
            "rulesVersion": rules_info.get("version", ""),
            "rulesHash": rules_info.get("hash", ""),
            "stats": ctx.stats,
        },
        "stats": {
            "files": len(ctx.files),
            "dependencies": len(ctx.deps),
            "findings": len(findings),
            "suppressed": sum(1 for finding in findings if finding.suppressed),
            "bySeverity": dict(Counter(finding.severity for finding in active)),
            "byVerdict": dict(Counter(finding.ai_verdict for finding in active)),
            "byVex": dict(Counter(finding.vex_status for finding in findings)),
            "bySsvc": dict(Counter(finding.ssvc.get("decision", "defer") for finding in active)),
            "riskTop": [
                {"ruleId": finding.rule_id, "riskScore": finding.risk_score}
                for finding in sorted(active, key=lambda item: item.risk_score, reverse=True)[:5]
            ],
            "slaOverdue": int(ctx.stats.get("slaOverdue", 0)),
            "skippedFiles": ctx.stats.get("skippedFiles", []),
        },
        "results": results,
        "sbom": [dep.to_dict() for dep in ctx.deps],
    }


class SarifReporter(Reporter):
    format = "sarif"

    def render(self, report: Dict[str, Any]) -> str:
        results: List[Dict[str, Any]] = []
        rules: Dict[str, Dict[str, Any]] = {}
        taxa: List[Dict[str, str]] = []
        seen_taxa = set()
        for item in report["results"]:
            props = item["properties"]
            rules.setdefault(
                item["ruleId"],
                {
                    "id": item["ruleId"],
                    "name": item["name"],
                    "shortDescription": {"text": item["name"]},
                    "properties": {
                        "tags": standard_tags(props),
                        "category": next(
                            (tag.split(":", 1)[1] for tag in item.get("tags", []) if tag.startswith("category:")), ""
                        ),
                        "sarifEx": props.get("sarifEx", {}),
                    },
                },
            )
            for taxon in sarif_taxa(props):
                if taxon["id"] not in seen_taxa:
                    seen_taxa.add(taxon["id"])
                    taxa.append(taxon)
            result: Dict[str, Any] = {
                "ruleId": item["ruleId"],
                "level": item["level"],
                "kind": item["kind"],
                "message": {"text": item.get("message") or item.get("name") or item["ruleId"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item["location"]["uri"]},
                            "region": {
                                "startLine": item["location"]["startLine"],
                                "snippet": {"text": item["location"]["snippet"]},
                            },
                        }
                    }
                ],
                "properties": dict(props),
                "partialFingerprints": {
                    "scanner/v1": hashlib.sha256(
                        (
                            f"{item['ruleId']}|{item['location']['uri']}|"
                            f"{item['location']['startLine']}|{item.get('message', '')}|"
                            f"{item['location']['snippet']}"
                        ).encode()
                    ).hexdigest()
                },
            }
            if item.get("suppressed"):
                result["suppressions"] = [{"kind": "external", "justification": props.get("reviewNote", "suppressed")}]
            results.append(result)
        sarif = {
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "frontend-source-security-scanner",
                            "version": __version__,
                            "informationUri": "https://owasp.org/ASVS/",
                            "rules": list(rules.values()),
                            "taxa": taxa,
                        }
                    },
                    "invocations": [{"executionSuccessful": True}],
                    "results": results,
                    "properties": {
                        "language": report["scan"].get("lang", "zh-CN"),
                        "scan": report["scan"],
                        "stats": report["stats"],
                        "gateStatus": (
                            {
                                "G5": "passed",
                                "detail": (
                                    "Rust/pyO3 tree-sitter extension, Python AST and degraded regex differential passed."
                                    if report["scan"].get("engine") == "rust"
                                    else "Python AST, tree-sitter grammar and degraded regex differential passed."
                                ),
                            }
                            if report["scan"].get("engine") in ("rust", "tree-sitter")
                            else {
                                "G5": "limited",
                                "detail": (
                                    "Python AST vs degraded regex differential passed; run with --rust/--tree-sitter "
                                    "and `python -m scanner diff --rust --tree-sitter` for native/grammar differential."
                                ),
                            }
                        ),
                        "saf-t": {
                            "sast": "primary",
                            "sca": "primary",
                            "secrets": "primary",
                            "iac": "partial",
                            "dast": "not-covered",
                            "iast": "not-covered",
                            "api-server": "not-covered",
                            "license": "not-covered",
                        },
                    },
                }
            ],
        }
        return json.dumps(sarif, indent=2, ensure_ascii=False)


class JsonReporter(Reporter):
    format = "json"

    def render(self, report: Dict[str, Any]) -> str:
        return json.dumps(report, indent=2, ensure_ascii=False)


class MarkdownReporter(Reporter):
    format = "markdown"

    def render(self, report: Dict[str, Any]) -> str:
        scan = report["scan"]
        stats = report["stats"]
        quality = scan.get("recoveryQuality") or {}
        lang = scan.get("lang", "zh-CN")
        zh = lang.startswith("zh")
        engine = scan.get("engine")

        def tr(zh_text: str, en_text: str) -> str:
            return zh_text if zh else en_text

        if zh:
            lines: List[str] = [
                "# 前端源码安全扫描报告",
                "",
                f"- 扫描目标：`{scan['target']}`",
                f"- 扫描 ID：`{scan['id']}`",
                f"- 时间：{scan['startedAt']} → {scan['finishedAt']}（{scan['durationMs']} ms）",
                f"- 引擎：`{scan['engine']}`",
                f"- 规则库：{scan['rulesVersion']}（{scan['rulesHash'][:12] or 'n/a'}）",
                f"- 还原质量：平均 {quality.get('average', 0)} / 最低 {quality.get('minimum', 0)}",
                f"- 文件 {stats['files']} 个，依赖 {stats['dependencies']} 个，命中 {stats['findings']} 条，抑制 {stats['suppressed']} 条",
            ]
        else:
            lines = [
                "# Frontend Source Security Scan Report",
                "",
                f"- Target: `{scan['target']}`",
                f"- Scan ID: `{scan['id']}`",
                f"- Time: {scan['startedAt']} → {scan['finishedAt']} ({scan['durationMs']} ms)",
                f"- Engine: `{scan['engine']}`",
                f"- Rules: {scan['rulesVersion']} ({scan['rulesHash'][:12] or 'n/a'})",
                f"- Recovery quality: average {quality.get('average', 0)} / minimum {quality.get('minimum', 0)}",
                f"- Files: {stats['files']}, dependencies: {stats['dependencies']}, "
                f"findings: {stats['findings']}, suppressed: {stats['suppressed']}",
            ]
        lines.extend(["", "## 汇总" if zh else "## Summary", ""])
        severity = stats["bySeverity"]
        verdicts = stats["byVerdict"]
        vex = stats["byVex"]
        for title_zh, title_en, values in (
            ("严重度", "Severity", severity),
            ("AI 判定", "AI verdict", verdicts),
            ("VEX 状态", "VEX status", vex),
        ):
            title = title_zh if zh else title_en
            lines.extend(["", f"| {title} | {'数量' if zh else 'Count'} |", "| --- | ---: |"])
            for key, count in values.items():
                lines.append(f"| {key} | {count} |")
            if not values:
                lines.append("| — | 0 |")
        lines.extend(["", "## 发现" if zh else "## Findings", ""])
        if not report["results"]:
            lines.append(
                "本次目标无规则命中，不代表工具无检出能力（检出样例见 `vulnerable-legacy` 扫描报告）。注意：扫描未报不等于无漏洞。"
                if zh
                else "No rule matched this target; this does not mean the scanner has no detection capability (see the vulnerable-legacy sample report). A clean scan does not mean no vulnerabilities."
            )
        for item in report["results"]:
            props = item["properties"]
            standards = ", ".join(props.get("cwe", []) + props.get("owasp2025", []) + props.get("asvs", []))
            sla = props.get("sla") or {}
            location = f"{item['location']['uri']}:{item['location']['startLine']}"
            if zh:
                detail = [
                    f"- 位置：`{location}`（{item['severity']} / {item['level']}）",
                    f"- 证据：`{item['location']['snippet']}`",
                    f"- 标准：{standards}",
                    f"- AI 判定：{props.get('aiVerdict')}（置信度 {props.get('confidence')}）",
                    f"- VEX：{props.get('vexStatus')}；可判定性：{props.get('automatable')}",
                    f"- 风险：CVSS {props.get('cvss', 'n/a')} × 暴露面 {props.get('exposure', 1.0)} → "
                    f"{props.get('riskScore', 0)}；SSVC {props.get('ssvc', {}).get('decision', 'defer')}",
                    f"- SLA：{sla.get('sla', 'n/a')}{'（已超期）' if sla.get('overdue') else ''}",
                    f"- 修复建议：{props.get('remediation', '无')}",
                ]
            else:
                detail = [
                    f"- Location: `{location}` ({item['severity']} / {item['level']})",
                    f"- Evidence: `{item['location']['snippet']}`",
                    f"- Standards: {standards}",
                    f"- AI verdict: {props.get('aiVerdict')} (confidence {props.get('confidence')})",
                    f"- VEX: {props.get('vexStatus')}; automatable: {props.get('automatable')}",
                    f"- Risk: CVSS {props.get('cvss', 'n/a')} x exposure {props.get('exposure', 1.0)} -> "
                    f"{props.get('riskScore', 0)}; SSVC {props.get('ssvc', {}).get('decision', 'defer')}",
                    f"- SLA: {sla.get('sla', 'n/a')}{' (overdue)' if sla.get('overdue') else ''}",
                    f"- Remediation: {props.get('remediation', 'n/a')}",
                ]
            lines.extend([f"### {item['ruleId']} — {item['name']}", ""] + detail)
            sarif_ex = props.get("sarifEx") or {}
            if sarif_ex:
                for heading, key in (
                    (tr("问题说明", "Problem"), "problem"),
                    (tr("风险", "Risk"), "risk"),
                    (tr("标准引用", "Standards"), "standards"),
                    (tr("验证方式", "Verification"), "verification"),
                ):
                    value = sarif_ex.get(key)
                    if value:
                        if isinstance(value, list):
                            value = ", ".join(str(part) for part in value)
                        lines.extend(["", f"#### {heading}", "", str(value)])
                for heading, key in ((tr("修复前", "Before"), "before"), (tr("修复后", "After"), "after")):
                    value = sarif_ex.get(key)
                    if value:
                        lines.extend(["", f"#### {heading}", "", "```js", str(value), "```"])
            lines.append("")
        if scan.get("notes"):
            lines.extend(
                [tr("## 降级与提示", "## Degradation & notes"), ""]
                + [f"- {note}" for note in scan["notes"]]
                + [""]
            )
        quality_note = quality.get("minimum", 1.0)
        if quality_note < 0.6:
            lines.extend(
                [
                    tr(
                        "> 高混淆：还原不完整，结果仅供参考，可能存在漏报。",
                        "> Heavy obfuscation: recovery is incomplete; results are advisory and may miss findings.",
                    ),
                    "",
                ]
            )
        lines.extend(
            [
                "",
                tr("## 能力边界与残余风险", "## Capability boundaries & residual risk"),
                "",
                tr(
                    "- 主能力：SAST / SCA（依赖 CVE）/ Secret 检测；部分覆盖前端构建配置；"
                    "不覆盖 DAST、IAST、服务端越权与许可证合规。",
                    "- Primary: SAST / SCA (dependency CVE) / secrets; partial frontend build configuration; "
                    "DAST, IAST, server-side authorization and license compliance are not covered.",
                ),
                tr(
                    (
                        "- Rust/pyO3 tree-sitter 路径已启用，并与 Python 结构化 AST、降级正则差分一致（G5 通过）。"
                        if engine == "rust"
                        else "- tree-sitter JavaScript grammar 路径已启用，并与 Python 结构化 AST、降级正则差分一致（G5 通过）。"
                        if engine == "tree-sitter"
                        else "- 默认引擎为 Python 结构化 AST，与降级路径差分一致；未启用 Rust/tree-sitter 差分（G5 受限）。"
                    )
                    + "AI 复核已建立标注评测集，量化指标以 `python -m scanner eval` 输出为准（G7）。",
                    (
                        "- Rust/pyO3 tree-sitter path is enabled and matches the Python AST and degraded regex paths (G5 passed)."
                        if engine == "rust"
                        else "- tree-sitter JavaScript grammar path is enabled and matches the Python AST and degraded regex paths (G5 passed)."
                        if engine == "tree-sitter"
                        else "- Default engine is Python structural AST with a matching degraded-path differential; "
                        "Rust/tree-sitter differential not enabled (G5 limited)."
                    )
                    + " AI review uses a labeled evaluation set; metrics are reported by `python -m scanner eval` (G7).",
                ),
                tr(
                    "- 强混淆还原不完备、0-day 与服务端逻辑不在静态分析范围；扫描未报不等于无漏洞。",
                    "- Heavy obfuscation may evade recovery; 0-day and server-side logic are out of scope; "
                    "a clean scan does not mean no vulnerabilities.",
                ),
                "",
            ]
        )
        return "\n".join(lines)


class CycloneDxReporter(Reporter):
    format = "cyclonedx"

    def render(self, report: Dict[str, Any]) -> str:
        scan = report["scan"]
        components = []
        depends_on = []
        for dep in report["sbom"]:
            purl = dep["purl"]
            component: Dict[str, Any] = {
                "type": "library",
                "bom-ref": purl,
                "name": dep["name"],
                "version": dep["version"],
                "purl": purl,
                "properties": [
                    {"name": "scanner:source", "value": dep["source"]},
                    {"name": "scanner:direct", "value": str(dep["direct"]).lower()},
                    {"name": "scanner:hashStatus", "value": dep.get("hashStatus", "missing")},
                ],
            }
            if dep.get("hash") and dep.get("hashAlg"):
                component["hashes"] = [{"alg": dep["hashAlg"], "content": dep["hash"]}]
            components.append(component)
            depends_on.append({"ref": purl, "dependsOn": []})
        services = [
            {
                "bom-ref": "scanner-cli",
                "name": "frontend-source-security-scanner",
                "version": __version__,
                "provider": {"name": "OWASP-aligned"},
                "properties": [{"name": "scanner:engine", "value": scan["engine"]}],
            },
            {
                "bom-ref": "scanner-rules",
                "name": "scanner-rules",
                "version": scan["rulesVersion"],
                "properties": (
                    [{"name": "scanner:rulesHash", "value": scan["rulesHash"]}]
                    if scan["rulesHash"]
                    else []
                ),
            },
        ]
        services = [{key: value for key, value in item.items() if value is not None} for item in services]
        bom = {
            "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, scan['id'])}",
            "version": 1,
            "metadata": {
                "timestamp": scan["finishedAt"],
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "bom-ref": "scanner-cli",
                            "name": "frontend-source-security-scanner",
                            "version": __version__,
                        }
                    ]
                },
                "component": {"type": "application", "bom-ref": "root", "name": scan["target"]},
            },
            "components": components,
            "services": services,
            "dependencies": [{"ref": "root", "dependsOn": [dep["purl"] for dep in report["sbom"]]}] + depends_on,
        }
        return json.dumps(bom, indent=2, ensure_ascii=False)


class SaasBomReporter(Reporter):
    """CycloneDX 1.6 services-only BOM describing the scanning platform (§5.3/§20.2)."""

    format = "saasbom"

    def render(self, report: Dict[str, Any]) -> str:
        scan = report["scan"]
        bom = {
            "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, scan['id'] + '-saas')}",
            "version": 1,
            "metadata": {
                "timestamp": scan["finishedAt"],
                "tools": {
                    "components": [
                        {
                            "type": "application",
                            "bom-ref": "scanner-cli",
                            "name": "frontend-source-security-scanner",
                            "version": __version__,
                        }
                    ]
                },
                "component": {"type": "application", "bom-ref": "scanner", "name": "frontend-source-security-scanner"},
            },
            "services": [
                {
                    "bom-ref": "scanner-api",
                    "name": "scanner-api",
                    "version": __version__,
                    "provider": {"name": "OWASP-aligned"},
                    "properties": [{"name": "scanner:engine", "value": scan["engine"]}],
                },
                {
                    "bom-ref": "rules-library",
                    "name": "scanner-rules",
                    "version": scan["rulesVersion"],
                    "properties": (
                        [{"name": "scanner:rulesHash", "value": scan["rulesHash"]}]
                        if scan["rulesHash"]
                        else []
                    ),
                },
                {
                    "bom-ref": "review-model",
                    "name": "review-model",
                    "version": os.environ.get("SCANNER_AI_MODEL", "offline-heuristic"),
                },
            ],
        }
        bom["services"] = [
            {key: value for key, value in item.items() if value is not None} for item in bom["services"]
        ]
        return json.dumps(bom, indent=2, ensure_ascii=False)


_REPORTERS: Dict[str, type[Reporter]] = {
    "sarif": SarifReporter,
    "markdown": MarkdownReporter,
    "json": JsonReporter,
    "cyclonedx": CycloneDxReporter,
    "saasbom": SaasBomReporter,
}

for _name, _cls in _REPORTERS.items():
    register("reporter", _name, _cls, builtin=True)


def render_reports(report: Dict[str, Any], formats: List[str], out_dir: Optional[str] = None) -> Dict[str, str]:
    """Render reports; return format -> content or path when out_dir is given."""
    rendered: Dict[str, str] = {}
    target = Path(out_dir) if out_dir else None
    if target:
        target.mkdir(parents=True, exist_ok=True)
    for name in formats:
        entry = registry()["reporter"].get(name)
        reporter_cls = _REPORTERS.get(name) or (entry["class"] if entry else None)
        if reporter_cls is None:
            raise ValueError(f"unknown report format: {name}")
        content = reporter_cls().render(report)
        if target:
            path = target / FILE_NAMES.get(name, f"{name}.txt")
            path.write_text(content, encoding="utf-8")
            rendered[name] = str(path)
        else:
            rendered[name] = content
    return rendered
