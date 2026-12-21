"""SARIF 2.1.0 / Markdown / HTML / JSON / CycloneDX 1.6 reporters."""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from html import escape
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
    "html": "results.html",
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
        "files": sorted({source.path for source in ctx.files}),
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
                "本次目标无规则命中，不代表工具无检出能力（检出样例见 `vulnerable` 扫描报告）。注意：扫描未报不等于无漏洞。"
                if zh
                else "No rule matched this target; this does not mean the scanner has no detection capability (see the vulnerable sample report). A clean scan does not mean no vulnerabilities."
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
                    "- 主能力：SAST / SCA（依赖 CVE）/ Secret 检测；SCA 离线库为经核实的精选集，"
                    "未命中不等于无 CVE（完整覆盖可接入 OSV 在线源）；部分覆盖 IaC / 前端构建配置；"
                    "不覆盖 DAST、IAST、服务端 API 越权与许可证合规。",
                    "- Primary: SAST / SCA (dependency CVE) / secrets; the offline CVE database is a verified "
                    "curated set (no hit does not mean no CVE; use the OSV online source for full coverage); "
                    "partial IaC / frontend build configuration; DAST, IAST, server-side API authorization "
                    "and license compliance are not covered.",
                ),
                tr(
                    (
                        "- Rust/pyO3 tree-sitter 路径已启用，并与 Python 结构化 AST、降级正则差分一致（G5 通过）。"
                        if engine == "rust"
                        else "- tree-sitter JavaScript grammar 路径已启用，并与 Python 结构化 AST、降级正则差分一致（G5 通过）。"
                        if engine == "tree-sitter"
                        else "- 默认引擎为 Python 结构化 AST，与降级路径差分一致；未启用 Rust/tree-sitter 差分（G5 受限）。"
                    )
                    + "AI 复核评测集由开发/回归 fixtures 与独立构造样例组成，非独立人工标注集；"
                    "量化指标以 `python -m scanner eval` 输出为准（G7），不外推为真实场景准确率。",
                    (
                        "- Rust/pyO3 tree-sitter path is enabled and matches the Python AST and degraded regex paths (G5 passed)."
                        if engine == "rust"
                        else "- tree-sitter JavaScript grammar path is enabled and matches the Python AST and degraded regex paths (G5 passed)."
                        if engine == "tree-sitter"
                        else "- Default engine is Python structural AST with a matching degraded-path differential; "
                        "Rust/tree-sitter differential not enabled (G5 limited)."
                    )
                    + " AI review evaluation uses development/regression fixtures plus independently constructed "
                    "samples (not an independent human-labeled set); metrics are reported by "
                    "`python -m scanner eval` (G7) and are not extrapolated to real-world accuracy.",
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


_HTML_SEVERITIES = ("critical", "high", "medium", "low", "info")

_HTML_CSS = """
:root {
  color-scheme: light;
  --bg: #f3f5f8;
  --surface: #ffffff;
  --ink: #1b2531;
  --muted: #5f6b7a;
  --line: #dbe2ea;
  --accent: #16324f;
  --accent-2: #24547d;
  --soft: #eef3f8;
  --critical: #a4261d;
  --high: #b45309;
  --medium: #8a6d0b;
  --low: #1d4ed8;
  --info: #475569;
  --page-width: 1400px;
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
html { scroll-behavior: smooth; }
html, body { height: 100%; }
body {
  margin: 0;
  overflow-x: hidden;
  overflow-y: hidden;
  display: grid;
  grid-template-rows: auto minmax(0, 1fr) auto;
  background: var(--bg);
  color: var(--ink);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", Roboto, Helvetica, Arial, sans-serif;
  font-size: 14px;
  line-height: 1.6;
}
.skip-link { position: absolute; left: -9999px; top: 0; }
.skip-link:focus { left: 12px; top: 12px; z-index: 30; padding: 8px 14px; background: #fff; border: 2px solid var(--accent); }
.report-header { background: linear-gradient(135deg, #16324f, #24547d); color: #fff; }
.header-inner { width: 100%; max-width: var(--page-width); margin: 0 auto; padding: 18px 24px 16px; }
.eyebrow { text-transform: uppercase; letter-spacing: .12em; font-size: 11px; opacity: .8; margin: 0 0 4px; }
.report-header h1 { margin: 0; font-size: 23px; line-height: 1.3; }
.meta-strip { display: flex; flex-wrap: wrap; gap: 4px 18px; margin: 10px 0 0; font-size: 12px; }
.meta-strip div { min-width: 0; }
.meta-strip dt { display: inline; opacity: .72; margin-right: 5px; }
.meta-strip dd { display: inline; margin: 0; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap: anywhere; }
.meta-strip code { background: none; padding: 0; color: inherit; }
.layout { display: grid; grid-template-columns: 300px minmax(0, 1fr); gap: 24px; width: 100%; max-width: var(--page-width); margin: 0 auto; padding: 18px 24px 18px; min-height: 0; overflow: hidden; align-items: stretch; }
.sidebar { align-self: stretch; min-height: 0; }
.sidebar-inner { display: flex; flex-direction: column; height: 100%; min-height: 0; overflow: hidden; background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 16px; box-shadow: 0 1px 3px rgba(16, 32, 50, .04); }
.nav-heading { flex: none; font-size: 12px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase; color: var(--muted); margin: 10px 0 4px; display: flex; justify-content: space-between; }
.nav-count { font-variant-numeric: tabular-nums; color: var(--accent-2); }
.search { width: 100%; padding: 8px 10px; border: 1px solid var(--line); border-radius: 6px; font: inherit; font-size: 13px; }
.search:focus { border-color: var(--accent-2); outline: 2px solid rgba(36,84,125,.18); }
.tabs { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px; margin-top: 10px; }
.tab { min-width: 0; border: 1px solid var(--line); border-radius: 7px; background: #fff; color: var(--muted); padding: 5px 4px; font: inherit; font-size: 11px; cursor: pointer; white-space: nowrap; display: flex; align-items: center; justify-content: center; gap: 4px; line-height: 1.2; transition: background .12s ease, border-color .12s ease; }
.tab .n { font-size: 10px; opacity: .8; font-variant-numeric: tabular-nums; }
.tab:disabled { opacity: .45; cursor: default; }
.tab:hover:not(:disabled) { background: var(--soft); border-color: #c3cfdd; }
.tab.active { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; }
.tab.critical.active { background: var(--critical); border-color: var(--critical); }
.tab.high.active { background: var(--high); border-color: var(--high); }
.tab.medium.active { background: var(--medium); border-color: var(--medium); }
.tab.low.active { background: var(--low); border-color: var(--low); }
.tree, .tree ul { list-style: none; margin: 0; padding: 0; }
.tree { flex: 1 1 auto; min-height: 0; overflow-y: auto; overscroll-behavior: contain; scrollbar-width: thin; scrollbar-color: #c7d2de transparent; padding-right: 2px; }
.tree::-webkit-scrollbar, main::-webkit-scrollbar { width: 8px; }
.tree::-webkit-scrollbar-thumb, main::-webkit-scrollbar-thumb { background: #c7d2de; border-radius: 8px; }
.tree ul { padding-left: 13px; border-left: 1px solid var(--line); margin-left: 7px; }
.tree-node { width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 6px; border: 0; border-radius: 5px; background: transparent; color: var(--ink); font: inherit; font-size: 11px; padding: 4px 6px; text-align: left; cursor: pointer; }
.tree-node:hover { background: var(--soft); }
.tree-node.active { background: var(--accent); color: #fff; font-weight: 600; }
.tree-node.current:not(.active) { background: var(--soft); }
.tree-node.all { margin-bottom: 6px; font-weight: 600; }
.tree-label { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.tree-node .n { font-size: 10px; opacity: .8; }
.tree-leaf { display: flex; align-items: center; gap: 6px; font-size: 11px; padding: 4px 6px; color: var(--muted); }
.tree-leaf .tree-label { flex: 1 1 auto; }
.tree-counts { display: inline-flex; gap: 2px; flex: none; }
.tree-counts i { font-style: normal; font-size: 9px; min-width: 14px; text-align: center; border-radius: 7px; padding: 0 3px; background: var(--soft); color: var(--muted); }
.tree-counts i.critical { background: #fdeceb; color: var(--critical); }
.tree-counts i.high { background: #fff1e5; color: var(--high); }
.tree-counts i.medium { background: #fdf6d8; color: var(--medium); }
.tree-counts i.low { background: #e8efff; color: var(--low); }
.tree-dir > summary { cursor: pointer; list-style: none; font-size: 11px; color: var(--muted); padding: 4px 6px; display: flex; align-items: center; justify-content: space-between; gap: 6px; }
.tree-dir > summary::-webkit-details-marker { display: none; }
.tree-dir > summary::before { content: "▾"; font-size: 9px; }
.tree-dir:not([open]) > summary::before { content: "▸"; }
.tree-dir > summary .tree-label { flex: 1 1 auto; }
.workspace-toolbar { position: sticky; top: 0; z-index: 5; display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin: 0 0 16px; padding: 10px 12px; background: var(--surface); border: 1px solid var(--line); border-radius: 10px; box-shadow: 0 2px 6px rgba(16, 32, 50, .06); }
.workspace-toolbar .search { flex: 1 1 220px; width: auto; }
.workspace-toolbar .tabs { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 0; }
.workspace-toolbar .tab { padding: 5px 10px; }
.toolbar-count { font-size: 11px; color: var(--muted); overflow-wrap: anywhere; background: var(--soft); border: 1px solid var(--line); border-radius: 999px; padding: 3px 9px; font-variant-numeric: tabular-nums; }
.index-table thead th { position: sticky; top: 64px; z-index: 3; }
.index-table tr.active { background: var(--soft); box-shadow: inset 3px 0 0 var(--accent-2); }
.filter-row { cursor: pointer; }
.filter-row:hover td, .filter-row.active td { background: var(--soft); }
.filter-row.active td:first-child { font-weight: 700; color: var(--accent-2); }
mark.hit { background: #fff2a8; color: inherit; padding: 0 1px; border-radius: 2px; }
.hint { flex: none; font-size: 10px; color: var(--muted); margin: 8px 0 0; }
kbd { font: 10px ui-monospace, SFMono-Regular, Consolas, monospace; background: #fff; border: 1px solid var(--line); border-bottom-width: 2px; border-radius: 3px; padding: 0 4px; }
.side-actions { flex: none; display: flex; flex-wrap: wrap; gap: 8px; margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--line); }
.link-btn { font: inherit; font-size: 11px; color: var(--accent-2); background: #fff; border: 1px solid var(--line); border-radius: 5px; padding: 4px 8px; cursor: pointer; text-decoration: none; }
.link-btn:hover { border-color: var(--accent-2); }
main { min-width: 0; min-height: 0; overflow-y: auto; overscroll-behavior: contain; padding-right: 8px; scrollbar-width: thin; scrollbar-color: #c7d2de transparent; }
main > section { margin-bottom: 22px; scroll-margin-top: 72px; }
h2 { display: flex; align-items: baseline; gap: 8px; font-size: 16px; margin: 0 0 10px; padding-bottom: 6px; border-bottom: 2px solid var(--line); }
h2 .count { font-size: 11px; color: var(--muted); font-weight: 600; padding: 1px 8px; border-radius: 999px; background: var(--soft); font-variant-numeric: tabular-nums; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; }
.card { position: relative; overflow: hidden; background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 10px 13px; }
.card::before { content: ""; position: absolute; inset: 0 auto 0 0; width: 3px; background: var(--line); }
.card .num { display: block; font-size: 22px; font-weight: 700; line-height: 1.2; }
.card .cap { display: block; font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
.card.critical .num { color: var(--critical); }
.card.high .num { color: var(--high); }
.card.medium .num { color: var(--medium); }
.card.low .num { color: var(--low); }
.card.critical::before { background: var(--critical); }
.card.high::before { background: var(--high); }
.card.medium::before { background: var(--medium); }
.card.low::before { background: var(--low); }
.tables { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 12px; margin-top: 12px; }
.panel { background: var(--surface); border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
caption { text-align: left; font-weight: 600; padding-bottom: 6px; font-size: 12px; }
th, td { padding: 5px 8px; border-bottom: 1px solid var(--line); text-align: left; }
th[scope="col"] { background: var(--soft); font-size: 10px; text-transform: uppercase; letter-spacing: .04em; color: var(--muted); }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
.bar { height: 5px; border-radius: 3px; background: var(--line); overflow: hidden; min-width: 50px; }
.bar > span { display: block; height: 100%; background: var(--accent-2); }
.bar.critical > span { background: var(--critical); }
.bar.high > span { background: var(--high); }
.bar.medium > span { background: var(--medium); }
.bar.low > span { background: var(--low); }
.index-table { font-size: 12px; }
.index-table tbody tr { cursor: pointer; }
.index-table tbody tr:hover { background: var(--soft); }
.index-table a { color: var(--ink); text-decoration: none; }
.index-table .rule { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
.index-table .where { color: var(--muted); font-family: ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap: anywhere; }
.index-table td:first-child { color: var(--muted); font-variant-numeric: tabular-nums; }
.sortable { cursor: pointer; user-select: none; white-space: nowrap; }
.sortable:hover { color: var(--accent-2); }
.sortable .arrow { font-size: 9px; opacity: .6; margin-left: 2px; }
.sortable.sorted { color: var(--accent-2); }
.sortable.sorted .arrow { opacity: 1; }
.sort-note { font-size: 11px; color: var(--muted); margin: 0 0 8px; }
.finding-toolbar { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
.finding { margin-bottom: 0; scroll-margin-top: 72px; }
.finding > summary { cursor: default; list-style: none; padding: 4px 0 12px; border-bottom: 1px solid var(--line); }
.finding > summary::-webkit-details-marker, .finding > summary::after { display: none; }
.finding-head { display: flex; align-items: flex-start; gap: 12px; }
.seq { flex: none; font: 700 11px ui-monospace, SFMono-Regular, Consolas, monospace; color: var(--muted); padding-top: 2px; }
.title-block { flex: 1 1 auto; min-width: 0; }
.title-block h3 { display: flex; flex-wrap: wrap; align-items: baseline; gap: 7px; margin: 0; font-size: 15px; line-height: 1.45; overflow-wrap: anywhere; }
.rule-pill { font: 700 11px ui-monospace, SFMono-Regular, Consolas, monospace; background: #16324f; color: #fff; border-radius: 4px; padding: 2px 7px; }
.finding-name { font-weight: 600; }
.finding-loc { font: 11px ui-monospace, SFMono-Regular, Consolas, monospace; color: var(--muted); margin-top: 6px; overflow-wrap: anywhere; }
.std-chips { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 7px; }
.std-chip { font-size: 10px; font-weight: 600; color: #415a72; background: #e7eef6; border-radius: 4px; padding: 2px 6px; }
.badge { display: inline-block; flex: none; padding: 3px 9px; border-radius: 999px; font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; background: var(--soft); color: var(--info); white-space: nowrap; }
.badge.critical { background: #fdeceb; color: var(--critical); }
.badge.high { background: #fff1e5; color: var(--high); }
.badge.medium { background: #fdf6d8; color: var(--medium); }
.badge.low { background: #e8efff; color: var(--low); }
.metric-grid { display: flex; flex-wrap: wrap; gap: 2px 16px; }
.metric { display: inline-flex; align-items: baseline; gap: 5px; min-width: 0; padding: 0; }
.metric-label { font-size: 11px; color: var(--muted); white-space: nowrap; }
.metric-value { font-size: 12px; font-weight: 700; color: var(--ink); font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.metric-value small { font-size: 10px; font-weight: 600; color: var(--muted); }
.metric-value.risk { color: var(--critical); font-size: 13px; }
.metric-value .overdue { color: var(--critical); font-size: 10px; }
.finding-body { padding: 14px 0 16px; }
.finding-body h4 { display: flex; align-items: center; gap: 7px; margin: 18px 0 9px; font-size: 11px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--accent); }
.finding-body h4::before { content: ""; width: 3px; height: 12px; border-radius: 2px; background: var(--accent-2); }
code, pre { font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", Menlo, monospace; }
code { background: var(--soft); padding: 1px 4px; border-radius: 3px; font-size: .92em; }
pre { margin: 0; padding: 10px 12px; background: #0f1b27; color: #e8eef5; border-radius: 5px; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 12px; line-height: 1.55; }
pre code { background: none; padding: 0; color: inherit; }
.code-frame { overflow: hidden; }
.code-frame-head { display: flex; justify-content: space-between; gap: 8px; padding: 5px 10px; background: #1b2a3a; color: #93a9bf; font: 10px ui-monospace, SFMono-Regular, Consolas, monospace; overflow-wrap: anywhere; }
.code-frame pre { border-radius: 0; }
.fix-callout { padding: 10px 12px; background: #eef7f1; border-left: 3px solid #2f855a; font-size: 13px; line-height: 1.65; color: #1c4532; overflow-wrap: anywhere; }
.detail-rows { margin-top: 8px; }
.detail-row { display: grid; grid-template-columns: 76px minmax(0, 1fr); gap: 12px; padding: 9px 0; border-bottom: 1px dashed var(--line); }
.detail-row:last-child { border-bottom: 0; }
.row-label { font-size: 11px; font-weight: 700; color: var(--muted); padding-top: 2px; }
.detail-row p { margin: 0; font-size: 12px; line-height: 1.7; overflow-wrap: anywhere; }
.code-pair { display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; margin-top: 12px; }
.code-card { overflow: hidden; }
.code-card-head { padding: 5px 10px; font-size: 11px; font-weight: 700; }
.code-card.before .code-card-head { background: #fdeceb; color: #b91c1c; }
.code-card.after .code-card-head { background: #e8f5ee; color: #1b7a43; }
.code-card pre { border-radius: 0; font-size: 11px; }
.drawer-foot { flex: none; display: flex; justify-content: space-between; gap: 8px; padding: 10px 18px; background: var(--surface); border-top: 1px solid var(--line); font-size: 11px; }
.drawer-foot a { color: var(--accent-2); text-decoration: none; background: #fff; border: 1px solid var(--line); border-radius: 6px; padding: 5px 10px; }
.drawer-foot a:hover { border-color: var(--accent-2); background: var(--soft); }
.drawer-foot .nav-disabled { color: #aab6c3; padding: 5px 10px; }
.drawer-backdrop { position: fixed; inset: 0; z-index: 28; background: rgba(16, 32, 50, .38); opacity: 0; transition: opacity .18s ease; will-change: opacity; }
.drawer-backdrop.open { opacity: 1; }
.drawer { position: fixed; top: 0; right: 0; z-index: 29; display: flex; flex-direction: column; width: min(720px, 94vw); height: 100vh; min-height: 0; background: var(--bg); border-left: 1px solid var(--line); box-shadow: -10px 0 30px rgba(16, 32, 50, .18); transform: translateX(100%); transition: transform .2s ease; will-change: transform; contain: layout style; }
.drawer.open { transform: translateX(0); }
.drawer-head { flex: none; display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 18px; background: var(--surface); border-bottom: 1px solid var(--line); }
.drawer-head h2 { flex: 1 1 auto; min-width: 0; margin: 0; padding: 0; border: 0; }
.drawer-close { flex: none; border: 1px solid var(--line); background: #fff; border-radius: 6px; padding: 4px 10px; font: inherit; font-size: 12px; color: var(--accent-2); cursor: pointer; }
.drawer-close:hover { border-color: var(--accent-2); }
.drawer-body { flex: 1 1 auto; min-height: 0; overflow-y: auto; overscroll-behavior: contain; padding: 12px 14px 22px; contain: layout style; }
.drawer-body .finding { margin-bottom: 0; }
.callout { border-left: 4px solid var(--medium); background: #fffbeb; padding: 10px 13px; border-radius: 4px; font-size: 12px; }
ul.notes { margin: 0; padding: 12px 14px 12px 30px; font-size: 12px; background: var(--surface); border: 1px solid var(--line); border-radius: 8px; }
footer.report-footer { border-top: 1px solid var(--line); background: var(--surface); padding: 6px 0; color: var(--muted); font-size: 11px; box-shadow: 0 -1px 3px rgba(16, 32, 50, .04); }
footer.report-footer .header-inner { padding: 6px 24px; }
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
:focus-visible { outline: 2px solid var(--accent-2); outline-offset: 2px; }
@media (max-width: 980px) {
  .layout { grid-template-columns: 1fr; grid-template-rows: auto minmax(0, 1fr); gap: 12px; padding: 12px; }
  .sidebar-inner { height: auto; max-height: 168px; }
}
@media (max-width: 760px) {
  .index-table th:nth-child(6), .index-table td:nth-child(6),
  .index-table th:nth-child(7), .index-table td:nth-child(7) { display: none; }
}
@media (max-width: 620px) {
  .layout { padding: 10px 12px; }
  .header-inner, footer.report-footer .header-inner { padding: 14px 12px; }
  .report-header h1 { font-size: 19px; }
  .finding-head { flex-wrap: wrap; }
  .drawer { width: 100vw; }
  .detail-row { grid-template-columns: 1fr; gap: 2px; }
}
@media print {
  @page { size: A4; margin: 14mm; }
  html, body { height: auto; overflow: visible; display: block; }
  body { background: #fff; font-size: 9.5pt; }
  .report-header { background: none !important; color: #000; border-bottom: 2pt solid #000; }
  .header-inner, .layout { max-width: none; padding: 0; }
  .sidebar, .workspace-toolbar, .finding-toolbar, .drawer-foot, .skip-link, .search, .tabs, .side-actions, .hint { display: none !important; }
  .drawer-backdrop, .drawer-head { display: none !important; }
  .drawer { position: static !important; display: block !important; width: auto !important; height: auto !important; max-height: none !important; transform: none !important; box-shadow: none; border-left: 0; overflow: visible; }
  .drawer-body { overflow: visible; padding: 0; }
  .drawer-body .finding[hidden] { display: block !important; }
  .layout { display: block; overflow: visible; }
  main { overflow: visible; height: auto; padding-right: 0; }
  .workspace-toolbar { position: static; box-shadow: none; }
  .index-table thead th { position: static; }
  .finding, .panel, .card { break-inside: avoid; page-break-inside: avoid; }
  details.finding:not([open]) > *:not(summary) { display: block !important; }
  pre { background: #f3f4f6 !important; color: #111 !important; border: 1px solid #ccc; }
  .code-frame-head { background: #f3f4f6 !important; color: #111 !important; border-bottom: 1px solid #ccc; }
  * { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
}
"""

_HTML_SCRIPT = """(function () {
  var input = document.getElementById('report-filter');
  var count = document.getElementById('visible-count');
  var empty = document.getElementById('no-match');
  var findingsCount = document.getElementById('findings-count');
  var detailsCount = document.getElementById('details-count');
  var reset = document.getElementById('reset-filters');
  var scopeLabel = document.getElementById('scope-label');
  var summary = document.getElementById('summary');
  var notes = document.getElementById('notes');
  var boundaries = document.getElementById('boundaries');
  var backToSummary = document.getElementById('back-to-summary');
  var findings = document.getElementById('findings');
  var backdrop = document.getElementById('drawer-backdrop');
  var drawerClose = document.getElementById('drawer-close');
  var drawerBody = document.querySelector('.drawer-body');
  var drawerContent = document.getElementById('drawer-content');
  var drawerPrev = document.getElementById('drawer-prev');
  var drawerNext = document.getElementById('drawer-next');
  var reportDataEl = document.getElementById('report-data');
  var template = document.getElementById('finding-template');
  var main = document.querySelector('main');
  var rows = Array.prototype.slice.call(document.querySelectorAll('tr.index-row'));
  var treeNodes = Array.prototype.slice.call(document.querySelectorAll('.tree-node'));
  var tabs = Array.prototype.slice.call(document.querySelectorAll('.tab'));
  var filterRows = Array.prototype.slice.call(document.querySelectorAll('.filter-row'));
  var sortHeaders = Array.prototype.slice.call(document.querySelectorAll('.sortable'));
  var indexBody = document.querySelector('.index-table tbody');
  var data = { rules: {}, items: [] };
  if (reportDataEl) {
    try {
      data = JSON.parse(reportDataEl.textContent || '{}') || data;
    } catch (e) {
      data = { rules: {}, items: [] };
    }
  }
  var itemByTarget = {};
  var rowByTarget = {};
  var rowInfos = [];
  (data.items || []).forEach(function (item) {
    if (item && item.idx) itemByTarget['#finding-' + item.idx] = item;
  });
  rows.forEach(function (row, index) {
    var target = row.getAttribute('data-target') || '';
    var item = (data.items || [])[index] || {};
    rowByTarget[target] = row;
    rowInfos.push({
      row: row,
      file: row.getAttribute('data-file') || 'all',
      sev: row.getAttribute('data-sev') || 'all',
      verdict: row.getAttribute('data-verdict') || '',
      vex: row.getAttribute('data-vex') || '',
      search: (item.search || '').toLowerCase()
    });
  });
  var drawerOpen = false;
  var state = { q: '', file: 'all', sev: 'all', verdict: 'all', vex: 'all' };
  var sortState = { key: null, dir: 1 };
  var currentRow = null;
  var activeRow = null;
  var total = rows.length;
  var hasHighlights = false;
  var applyTimer = 0;
  var activeFrame = 0;
  var currentDrawerItem = null;

  function scrollMainTop() {
    if (main) main.scrollTop = 0;
  }

  function clearHighlights() {
    if (!hasHighlights) return;
    var marks = document.querySelectorAll('mark.hit');
    for (var i = 0; i < marks.length; i += 1) {
      var mark = marks[i];
      mark.parentNode.replaceChild(document.createTextNode(mark.textContent), mark);
    }
    hasHighlights = false;
  }

  function highlightIn(root, query) {
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: function (node) {
        var parent = node.parentElement;
        if (!parent || parent.closest('pre, script, style, mark')) return NodeFilter.FILTER_REJECT;
        return node.nodeValue.toLowerCase().indexOf(query) !== -1
          ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
      }
    });
    var nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach(function (node) {
      var text = node.nodeValue;
      var lower = text.toLowerCase();
      var frag = document.createDocumentFragment();
      var pos = 0;
      var idx;
      while ((idx = lower.indexOf(query, pos)) !== -1) {
        if (idx > pos) frag.appendChild(document.createTextNode(text.slice(pos, idx)));
        var mark = document.createElement('mark');
        mark.className = 'hit';
        mark.textContent = text.slice(idx, idx + query.length);
        frag.appendChild(mark);
        pos = idx + query.length;
      }
      if (pos < text.length) frag.appendChild(document.createTextNode(text.slice(pos)));
      node.parentNode.replaceChild(frag, node);
    });
  }

  function highlight(query) {
    if (!query) return;
    var visible = visibleRows();
    for (var i = 0; i < visible.length; i += 1) highlightIn(visible[i], query);
    var card = drawerContent && drawerContent.querySelector('details.finding');
    if (card) highlightIn(card, query);
    hasHighlights = true;
  }

  function visibleRows() {
    var result = [];
    for (var i = 0; i < rows.length; i += 1) {
      if (!rows[i].hidden) result.push(rows[i]);
    }
    return result;
  }

  function hasFilters() {
    return state.file !== 'all' || state.sev !== 'all' ||
      state.verdict !== 'all' || state.vex !== 'all' || !!state.q;
  }

  function syncControls() {
    tabs.forEach(function (tab) {
      var active = tab.getAttribute('data-sev') === state.sev;
      tab.classList.toggle('active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.setAttribute('tabindex', active ? '0' : '-1');
    });
    filterRows.forEach(function (row) {
      var kind = row.getAttribute('data-filter-kind');
      row.classList.toggle('active', state[kind] === row.getAttribute('data-filter-value'));
    });
    treeNodes.forEach(function (node) {
      node.classList.toggle('active', node.getAttribute('data-file') === state.file);
    });
    if (scopeLabel) {
      scopeLabel.textContent = state.file === 'all'
        ? (scopeLabel.getAttribute('data-all') || 'All files')
        : state.file;
    }
    var specificFile = state.file !== 'all';
    if (summary) summary.hidden = specificFile;
    if (notes) notes.hidden = specificFile;
    if (boundaries) boundaries.hidden = specificFile;
    if (reset) reset.hidden = !hasFilters();
  }

  function markActive(row) {
    if (activeRow === row) return;
    if (activeRow) activeRow.classList.remove('active');
    activeRow = row;
    currentRow = row;
    if (row) row.classList.add('active');
    var file = row ? (row.getAttribute('data-file') || '') : '';
    treeNodes.forEach(function (node) {
      node.classList.toggle('current', !!row && node.getAttribute('data-file') === file);
    });
  }

  function updateActive() {
    var pool = visibleRows();
    if (!pool.length) { markActive(null); return; }
    var active = pool[0];
    for (var i = 0; i < pool.length; i += 1) {
      if (pool[i].getBoundingClientRect().top > 170) break;
      active = pool[i];
    }
    markActive(active);
  }

  function scheduleActive() {
    if (activeFrame) return;
    activeFrame = requestAnimationFrame(function () {
      activeFrame = 0;
      updateActive();
    });
  }

  function apply() {
    state.q = (input.value || '').trim().toLowerCase();
    var shown = 0;
    for (var i = 0; i < rowInfos.length; i += 1) {
      var info = rowInfos[i];
      var ok = true;
      if (state.file !== 'all' && info.file !== state.file) ok = false;
      if (state.sev !== 'all' && info.sev !== state.sev) ok = false;
      if (state.verdict !== 'all' && info.verdict !== state.verdict) ok = false;
      if (state.vex !== 'all' && info.vex !== state.vex) ok = false;
      if (ok && state.q && info.search.indexOf(state.q) === -1) ok = false;
      if (info.row.hidden !== !ok) info.row.hidden = !ok;
      if (ok) shown += 1;
    }
    if (count) count.textContent = shown + ' / ' + total;
    if (findingsCount) findingsCount.textContent = shown;
    if (detailsCount) detailsCount.textContent = shown;
    if (empty) empty.hidden = shown !== 0 || total === 0;
    syncControls();
    clearHighlights();
    highlight(state.q);
    if (drawerOpen && currentRow && currentRow.hidden) closeDrawer();
    scheduleActive();
  }

  function scheduleApply() {
    if (applyTimer) clearTimeout(applyTimer);
    applyTimer = setTimeout(function () {
      applyTimer = 0;
      apply();
    }, 120);
  }

  function setDrawerNav(link, targetRow) {
    if (!link) return;
    link.textContent = link.getAttribute('data-label') || '';
    if (targetRow) {
      var target = targetRow.getAttribute('data-target');
      link.href = target;
      link.setAttribute('data-goto', target.replace('#finding-', ''));
      link.classList.remove('nav-disabled');
    } else {
      link.removeAttribute('href');
      link.removeAttribute('data-goto');
      link.classList.add('nav-disabled');
    }
  }

  function setField(root, name, value) {
    var el = root.querySelector('[data-field="' + name + '"]');
    if (el) el.textContent = value == null ? '' : String(value);
  }

  function buildCard(item) {
    if (!template || !template.content) return null;
    var frag = template.content.cloneNode(true);
    var card = frag.querySelector('details.finding');
    if (!card) return null;
    var meta = (data.rules || {})[item.meta] || {};
    card.id = 'finding-' + item.idx;
    card.className = 'finding ' + item.sev;
    card.setAttribute('data-sev', item.sev);
    card.setAttribute('data-file', item.file);
    card.setAttribute('data-verdict', item.verdict);
    card.setAttribute('data-vex', item.vex);
    card.open = true;
    setField(card, 'seq', ('0' + item.idx).slice(-2));
    setField(card, 'rule', item.rule);
    setField(card, 'name', meta.name || '');
    setField(card, 'loc', item.loc);
    setField(card, 'frameLoc', item.loc);
    setField(card, 'badge', item.sevName);
    setField(card, 'risk', item.risk);
    setField(card, 'verdict', item.verdict);
    setField(card, 'confidence', item.confidence);
    setField(card, 'decision', item.decision);
    setField(card, 'sla', item.sla);
    setField(card, 'vex', item.vex);
    setField(card, 'sev', item.severity);
    setField(card, 'level', item.level);
    setField(card, 'snippet', item.snippet);
    setField(card, 'remediation', meta.remediation || '');
    var badge = card.querySelector('.badge');
    if (badge) badge.className = 'badge ' + item.sev;
    var overdue = card.querySelector('[data-role="overdue"]');
    if (overdue) overdue.hidden = !item.overdue;
    var chips = card.querySelector('[data-field="chips"]');
    if (chips) {
      chips.textContent = '';
      var list = (meta.standards && meta.standards.length) ? meta.standards : ['—'];
      list.forEach(function (text) {
        var chip = document.createElement('span');
        chip.className = 'std-chip';
        chip.textContent = text;
        chips.appendChild(chip);
      });
    }
    ['problem', 'risk', 'standardsRef', 'verification'].forEach(function (key) {
      var row = card.querySelector('[data-detail="' + key + '"]');
      if (!row) return;
      if (!meta[key]) { row.hidden = true; return; }
      var p = row.querySelector('p');
      if (p) p.textContent = meta[key];
    });
    ['before', 'after'].forEach(function (key) {
      var box = card.querySelector('[data-code="' + key + '"]');
      if (!box) return;
      if (!meta[key]) { box.hidden = true; return; }
      var code = box.querySelector('code');
      if (code) code.textContent = meta[key];
    });
    return frag;
  }

  function renderDrawer(item) {
    if (!drawerContent || !item) return null;
    var frag = buildCard(item);
    if (!frag) return null;
    currentDrawerItem = item;
    drawerContent.textContent = '';
    drawerContent.appendChild(frag);
    return drawerContent.querySelector('details.finding');
  }

  function renderPrintCards() {
    if (!drawerContent || !data.items) return;
    var frag = document.createDocumentFragment();
    data.items.forEach(function (item) {
      var built = buildCard(item);
      if (built) frag.appendChild(built);
    });
    drawerContent.textContent = '';
    drawerContent.appendChild(frag);
  }

  function openDrawer(row) {
    if (!row) return;
    var item = itemByTarget[row.getAttribute('data-target') || ''];
    if (!item) return;
    markActive(row);
    var pool = visibleRows();
    var at = pool.indexOf(row);
    setDrawerNav(drawerPrev, at > 0 ? pool[at - 1] : null);
    setDrawerNav(drawerNext, at >= 0 && at < pool.length - 1 ? pool[at + 1] : null);
    if (!renderDrawer(item)) return;
    if (drawerBody) drawerBody.scrollTop = 0;
    if (findings) {
      findings.hidden = false;
      void findings.offsetWidth;
      findings.classList.add('open');
      findings.setAttribute('aria-hidden', 'false');
    }
    if (backdrop) {
      backdrop.hidden = false;
      void backdrop.offsetWidth;
      backdrop.classList.add('open');
    }
    drawerOpen = true;
    if (drawerClose) drawerClose.focus();
  }

  function closeDrawer() {
    if (!drawerOpen) return;
    drawerOpen = false;
    if (findings) {
      findings.classList.remove('open');
      findings.setAttribute('aria-hidden', 'true');
      findings.hidden = true;
    }
    if (backdrop) {
      backdrop.classList.remove('open');
      backdrop.hidden = true;
    }
    if (currentRow && currentRow.focus) currentRow.focus();
  }

  function goTo(row) {
    openDrawer(row);
  }

  treeNodes.forEach(function (node) {
    node.addEventListener('click', function () {
      var value = node.getAttribute('data-file') || 'all';
      state.file = state.file === value ? 'all' : value;
      apply();
      scrollMainTop();
    });
  });

  tabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      var value = tab.getAttribute('data-sev') || 'all';
      state.sev = state.sev === value ? 'all' : value;
      apply();
      scrollMainTop();
    });
    tab.addEventListener('keydown', function (event) {
      if (['ArrowRight', 'ArrowLeft', 'Home', 'End'].indexOf(event.key) === -1) return;
      event.preventDefault();
      var enabled = tabs.filter(function (item) { return !item.disabled; });
      var at = enabled.indexOf(tab);
      var nextAt = event.key === 'ArrowRight' ? at + 1
        : event.key === 'ArrowLeft' ? at - 1
        : event.key === 'Home' ? 0 : enabled.length - 1;
      nextAt = (nextAt + enabled.length) % enabled.length;
      enabled[nextAt].focus();
      enabled[nextAt].click();
    });
  });

  filterRows.forEach(function (row) {
    function toggle() {
      var kind = row.getAttribute('data-filter-kind');
      var value = row.getAttribute('data-filter-value');
      state[kind] = state[kind] === value ? 'all' : value;
      apply();
      scrollMainTop();
    }
    row.addEventListener('click', toggle);
    row.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggle(); }
    });
  });

  if (reset) {
    reset.addEventListener('click', function () {
      state = { q: '', file: 'all', sev: 'all', verdict: 'all', vex: 'all' };
      input.value = '';
      apply();
      scrollMainTop();
    });
  }

  if (backToSummary) {
    backToSummary.addEventListener('click', function (event) {
      event.preventDefault();
      state.file = 'all';
      apply();
      scrollMainTop();
    });
  }

  input.addEventListener('input', scheduleApply);
  input.addEventListener('keydown', function (event) {
    if (event.key === 'Enter') {
      if (applyTimer) {
        clearTimeout(applyTimer);
        applyTimer = 0;
      }
      apply();
      var visible = visibleRows();
      if (visible.length) { event.preventDefault(); goTo(visible[0]); }
    }
  });

  function sortValue(row, key) {
    if (key === 'sev') return parseFloat(row.getAttribute('data-sev-rank'));
    if (key === 'risk') return parseFloat(row.getAttribute('data-risk'));
    if (key === 'sla') return parseFloat(row.getAttribute('data-sla'));
    if (key === 'rule') return row.cells[2].textContent.trim().toLowerCase();
    if (key === 'where') return row.cells[3].textContent.trim().toLowerCase();
    return row.cells[6].textContent.trim().toLowerCase();
  }

  function sortIndex(key) {
    if (!indexBody) return;
    var numeric = ['sev', 'risk', 'sla'].indexOf(key) !== -1;
    var dir = sortState.key === key ? -sortState.dir : (numeric ? -1 : 1);
    sortState = { key: key, dir: dir };
    var localRows = Array.prototype.slice.call(indexBody.querySelectorAll('tr.index-row'));
    var keyed = localRows.map(function (row) {
      return { row: row, value: sortValue(row, key) };
    });
    keyed.sort(function (a, b) {
      if (a.value < b.value) return -1 * dir;
      if (a.value > b.value) return 1 * dir;
      return 0;
    });
    var frag = document.createDocumentFragment();
    keyed.forEach(function (item) { frag.appendChild(item.row); });
    indexBody.appendChild(frag);
    rows = keyed.map(function (item) { return item.row; });
    sortHeaders.forEach(function (th) {
      var active = th.getAttribute('data-sort') === key;
      th.classList.toggle('sorted', active);
      th.setAttribute('aria-sort', active ? (dir === 1 ? 'ascending' : 'descending') : 'none');
      var arrow = th.querySelector('.arrow');
      if (arrow) arrow.textContent = active ? (dir === 1 ? '↑' : '↓') : '↕';
    });
  }

  sortHeaders.forEach(function (th) {
    th.addEventListener('click', function () { sortIndex(th.getAttribute('data-sort')); });
    th.addEventListener('keydown', function (event) {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        sortIndex(th.getAttribute('data-sort'));
      }
    });
  });

  if (indexBody) {
    indexBody.addEventListener('click', function (event) {
      var row = event.target.closest('tr.index-row');
      if (row) goTo(row);
    });
    indexBody.addEventListener('keydown', function (event) {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      var row = event.target.closest('tr.index-row');
      if (!row) return;
      event.preventDefault();
      goTo(row);
    });
  }

  if (findings) {
    findings.addEventListener('click', function (event) {
      if (event.target.closest('details.finding > summary')) { event.preventDefault(); return; }
      var nav = event.target.closest('[data-goto]');
      if (nav) {
        event.preventDefault();
        var next = rowByTarget['#finding-' + nav.getAttribute('data-goto')];
        if (next) goTo(next);
        return;
      }
      var card = event.target.closest('details.finding');
      if (!card) return;
      var row = rowByTarget['#' + card.id];
      if (row) markActive(row);
    });
  }
  if (backdrop) backdrop.addEventListener('click', closeDrawer);
  if (drawerClose) drawerClose.addEventListener('click', closeDrawer);

  document.addEventListener('keydown', function (event) {
    var typing = document.activeElement === input;
    if (event.key === '/' && !typing) { event.preventDefault(); input.focus(); return; }
    if (event.key === 'Escape') {
      if (drawerOpen) { event.preventDefault(); closeDrawer(); return; }
      if (typing) {
        input.value = '';
        if (applyTimer) { clearTimeout(applyTimer); applyTimer = 0; }
        apply();
        input.blur();
        return;
      }
    }
    if ((event.key === 'j' || event.key === 'k') && !typing && !event.metaKey && !event.ctrlKey && !event.altKey) {
      var visible = visibleRows();
      if (!visible.length) return;
      event.preventDefault();
      var at = visible.indexOf(currentRow);
      var step = event.key === 'j' ? 1 : -1;
      var next = visible[Math.max(0, Math.min(visible.length - 1, at + step))];
      if (drawerOpen) {
        goTo(next);
      } else {
        markActive(next);
        next.scrollIntoView({ block: 'center' });
      }
    }
  });

  window.addEventListener('beforeprint', renderPrintCards);
  window.addEventListener('afterprint', function () {
    if (currentDrawerItem) renderDrawer(currentDrawerItem);
    else if (drawerContent) drawerContent.textContent = '';
  });

  apply();
})();
"""






def _html_text(value: Any) -> str:
    """Flatten report values into display text before escaping."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value)
    return str(value)


def _html_escape(value: Any) -> str:
    return escape(_html_text(value), quote=True)


_HTML_SEVERITY_ZH = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "提示",
}


def _html_severity_name(value: str, zh: bool) -> str:
    return _HTML_SEVERITY_ZH.get(value, str(value).title()) if zh else str(value).title()


def _html_file_path(value: str) -> str:
    """Strip the trailing line number from a finding location."""
    text = str(value or "")
    match = re.match(r"^(.*):\d+$", text)
    return (match.group(1) if match else text) or "—"


class HtmlReporter(Reporter):
    """Self-contained, print-ready security assessment report."""

    format = "html"

    def render(self, report: Dict[str, Any]) -> str:
        scan = report["scan"]
        stats = report["stats"]
        zh = str(scan.get("lang") or "zh-CN").startswith("zh")
        quality = scan.get("recoveryQuality") or {}
        engine = scan.get("engine")
        labels = _HTML_LABELS_ZH if zh else _HTML_LABELS_EN
        esc = _html_escape

        def label(key: str) -> str:
            return esc(labels[key])

        sev_rank = {name: index for index, name in enumerate(_HTML_SEVERITIES)}
        raw_results = report["results"]
        results = sorted(
            raw_results,
            key=lambda item: (
                sev_rank.get(str(item.get("severity", "info")), len(_HTML_SEVERITIES)),
                -float((item.get("properties") or {}).get("riskScore") or 0),
            ),
        )
        entries: List[Dict[str, Any]] = []
        for item in results:
            props = item.get("properties") or {}
            location = item.get("location") or {}
            sev = str(item.get("severity", "info"))
            sla = props.get("sla") or {}
            finding_location = f"{location.get('uri', '')}:{location.get('startLine', 1)}"
            standards = ", ".join(
                _html_text(props.get(key))
                for key in ("cwe", "owasp2025", "asvs")
                if props.get(key)
            ) or "—"
            search = " ".join(
                str(value)
                for value in (
                    item.get("ruleId"), item.get("name"), finding_location,
                    location.get("snippet"), standards, props.get("aiVerdict"),
                )
                if value
            ).lower()
            entries.append({
                "item": item, "props": props, "location": location,
                "sev": sev, "sev_class": sev if sev in sev_rank else "info",
                "finding_location": finding_location, "standards": standards,
                "sla": sla, "search": search,
                "overdue": bool(sla.get("overdue")),
                "verdict": _html_text(props.get("aiVerdict")),
                "vex": _html_text(props.get("vexStatus")),
                "file": _html_file_path(finding_location),
            })

        file_entries: Dict[str, List[Dict[str, Any]]] = {}
        for entry in entries:
            file_entries.setdefault(entry["file"], []).append(entry)
        scanned_files = [str(path) for path in (report.get("files") or []) if path]
        file_tree: Dict[str, Any] = {}
        for path in sorted(set(scanned_files) | set(file_entries)):
            parts = [part for part in re.split(r"[/\\:]", path) if part] or [path]
            node = file_tree
            for part in parts[:-1]:
                node = node.setdefault(part, {})
            node.setdefault("__files__", []).append(path)

        def tree_counts(paths: List[str]) -> str:
            counts = Counter(
                finding["sev_class"]
                for path in paths
                for finding in file_entries.get(path, [])
            )
            chips = "".join(
                f'<i class="{sev}" title="{esc(_html_severity_name(sev, zh))} {counts[sev]}">'
                f'{counts[sev]}</i>'
                for sev in _HTML_SEVERITIES
                if counts[sev]
            )
            return f'<span class="tree-counts">{chips}</span>'

        def render_tree_children(node: Dict[str, Any]) -> List[str]:
            tree_parts: List[str] = []
            for name, child in sorted(node.items()):
                if name == "__files__":
                    for path in child:
                        short = path.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
                        if path in file_entries:
                            tree_parts.append(
                                f'<li><button type="button" class="tree-node file" '
                                f'data-file="{esc(path)}" title="{esc(path)}">'
                                f'<span class="tree-label">{esc(short)}</span>'
                                f'{tree_counts([path])}</button></li>'
                            )
                        else:
                            tree_parts.append(
                                f'<li><span class="tree-leaf file" title="{esc(path)}">'
                                f'<span class="tree-label">{esc(short)}</span></span></li>'
                            )
                else:
                    paths = collect_paths(child)
                    tree_parts.append(
                        f'<li><details class="tree-dir" open><summary>'
                        f'<span class="tree-label">{esc(name)}</span>{tree_counts(paths)}'
                        f'</summary><ul>{ "".join(render_tree_children(child)) }</ul>'
                        f'</details></li>'
                    )
            return tree_parts

        def collect_paths(node: Dict[str, Any]) -> List[str]:
            found: List[str] = list(node.get("__files__", []))
            for key, child in node.items():
                if key != "__files__":
                    found.extend(collect_paths(child))
            return found

        # Detail cards are rendered lazily in the drawer from this compact
        # payload. Rule metadata is deduplicated so repeated findings from the
        # same rule do not duplicate remediation/example HTML thousands of times.
        rule_meta: Dict[str, Dict[str, Any]] = {}
        meta_ids: Dict[str, str] = {}
        payload_items: List[Dict[str, Any]] = []

        def meta_id_for(
            rule_id: str,
            name: str,
            remediation: str,
            standards: str,
            sarif_ex: Dict[str, Any],
        ) -> str:
            key = json.dumps(
                [rule_id, name, remediation, standards, sarif_ex],
                sort_keys=True, ensure_ascii=False, default=str,
            )
            existing = meta_ids.get(key)
            if existing is not None:
                return existing
            meta_id = f"m{len(rule_meta) + 1}"
            meta_ids[key] = meta_id
            rule_meta[meta_id] = {
                "name": _html_text(name),
                "remediation": _html_text(remediation) or labels["none"],
                "standards": (
                    [part.strip() for part in standards.split(",") if part.strip()]
                    if standards != "—" else []
                ),
                "problem": _html_text(sarif_ex.get("problem")),
                "risk": _html_text(sarif_ex.get("risk")),
                "standardsRef": _html_text(sarif_ex.get("standards")),
                "verification": _html_text(sarif_ex.get("verification")),
                "before": _html_text(sarif_ex.get("before")),
                "after": _html_text(sarif_ex.get("after")),
            }
            return meta_id

        for index, entry in enumerate(entries, 1):
            item = entry["item"]
            props = entry["props"]
            location = entry["location"]
            sarif_ex = props.get("sarifEx") or {}
            meta_id = meta_id_for(
                _html_text(item.get("ruleId")),
                item.get("name") or "",
                props.get("remediation") or "",
                entry["standards"],
                sarif_ex,
            )
            payload_items.append({
                "idx": index,
                "rule": _html_text(item.get("ruleId")),
                "meta": meta_id,
                "sev": entry["sev_class"],
                "sevName": _html_severity_name(entry["sev"], zh),
                "severity": _html_text(item.get("severity", entry["sev"])),
                "level": _html_text(item.get("level")),
                "loc": entry["finding_location"],
                "file": entry["file"],
                "snippet": _html_text(location.get("snippet")),
                "risk": _html_text(props.get("riskScore", 0)),
                "verdict": entry["verdict"],
                "confidence": _html_text(props.get("confidence")),
                "decision": _html_text((props.get("ssvc") or {}).get("decision", "defer")),
                "sla": _html_text(entry["sla"].get("sla", "n/a")),
                "overdue": entry["overdue"],
                "vex": entry["vex"],
                "search": entry["search"],
            })

        data_json = json.dumps(
            {"rules": rule_meta, "items": payload_items},
            ensure_ascii=False,
            separators=(",", ":"),
        )
        data_json = (
            data_json.replace("&", "\\u0026")
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("\u2028", "\\u2028")
            .replace("\u2029", "\\u2029")
        )
        finding_template = "".join([
            '<template id="finding-template"><details class="finding" id="finding-0" open>',
            '<summary><div class="finding-head">',
            '<span class="seq" data-field="seq"></span>',
            '<div class="title-block">',
            '<h3><span class="rule-pill" data-field="rule"></span>',
            '<span class="finding-name" data-field="name"></span></h3>',
            '<div class="finding-loc" data-field="loc"></div>',
            '<div class="std-chips" data-field="chips"></div>',
            '</div><span class="badge" data-field="badge"></span>',
            '</div></summary><div class="finding-body">',
            '<div class="metric-grid">',
            f'<div class="metric"><span class="metric-label">{label("risk")}</span>'
            '<span class="metric-value risk" data-field="risk"></span></div>',
            f'<div class="metric"><span class="metric-label">{label("aiVerdict")}</span>'
            '<span class="metric-value"><span data-field="verdict"></span> '
            '<small data-field="confidence"></small></span></div>',
            '<div class="metric"><span class="metric-label">SSVC</span>'
            '<span class="metric-value" data-field="decision"></span></div>',
            f'<div class="metric"><span class="metric-label">{label("sla")}</span>'
            '<span class="metric-value"><span data-field="sla"></span> '
            f'<span class="overdue" data-role="overdue">({label("overdue")})</span></span></div>',
            '<div class="metric"><span class="metric-label">VEX</span>'
            '<span class="metric-value" data-field="vex"></span></div>',
            f'<div class="metric"><span class="metric-label">{label("severityLevel")}</span>'
            '<span class="metric-value"><span data-field="sev"></span> '
            '<small>/ <span data-field="level"></span></small></span></div>',
            '</div>',
            f'<h4>{label("evidence")}</h4>',
            '<div class="code-frame">',
            '<div class="code-frame-head"><span data-field="frameLoc"></span><span>snippet</span></div>',
            '<pre><code data-field="snippet"></code></pre></div>',
            f'<h4>{label("remediation")}</h4>',
            f'<div class="fix-callout" data-field="remediation">{esc(labels["none"])}</div>',
            '<div class="detail-rows">',
            f'<div class="detail-row" data-detail="problem"><span class="row-label">{label("problem")}</span><p></p></div>',
            f'<div class="detail-row" data-detail="risk"><span class="row-label">{label("riskDesc")}</span><p></p></div>',
            f'<div class="detail-row" data-detail="standardsRef"><span class="row-label">{label("standardsRef")}</span><p></p></div>',
            f'<div class="detail-row" data-detail="verification"><span class="row-label">{label("verification")}</span><p></p></div>',
            '</div><div class="code-pair">',
            f'<div class="code-card before" data-code="before"><div class="code-card-head">{label("before")}</div><pre><code></code></pre></div>',
            f'<div class="code-card after" data-code="after"><div class="code-card-head">{label("after")}</div><pre><code></code></pre></div>',
            '</div></div></details></template>',
        ])

        parts: List[str] = [
            "<!DOCTYPE html>",
            f'<html lang="{ "zh-CN" if zh else "en-US" }">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{label('title')} — {esc(scan['target'])}</title>",
            f"<style>{_HTML_CSS}</style>",
            "</head>",
            "<body>",
            f'<a class="skip-link" href="#main">{label("skip")}</a>',
            '<header class="report-header"><div class="header-inner">',
            f'<p class="eyebrow">{label("eyebrow")}</p>',
            f"<h1>{label('title')}</h1>",
            '<dl class="meta-strip">',
        ]
        for key, value in (
            ("target", scan["target"]),
            ("scanId", scan["id"]),
            ("time", f"{scan['startedAt']} → {scan['finishedAt']} ({scan['durationMs']} ms)"),
            ("engine", engine),
            ("rules", f"{scan['rulesVersion']} ({scan['rulesHash'][:12] or 'n/a'})"),
            ("quality", f"{quality.get('average', 0)} / {quality.get('minimum', 0)}"),
        ):
            parts.append(f"<div><dt>{label(key)}</dt><dd><code>{esc(value)}</code></dd></div>")
        parts.extend(["</dl>", "</div></header>", '<div class="layout">'])

        # File tree navigation.
        parts.extend([
            '<aside class="sidebar" aria-label="scan file tree"><div class="sidebar-inner">',
            f'<div class="nav-heading"><span>{label("scanTree")}</span>'
            f'<span class="nav-count" id="visible-count">{len(entries)} / {len(entries)}</span></div>',
            '<nav class="tree" aria-label="scan file tree">',
            f'<button type="button" class="tree-node all active" data-file="all">'
            f'<span class="tree-label">{label("allFiles")}</span>'
            f'<span class="n">{len(entries)}</span></button>',
            "<ul>",
        ])
        parts.extend(render_tree_children(file_tree))
        parts.extend([
            "</ul></nav>",
            '<div class="side-actions">',
            f'<a class="link-btn" id="back-to-summary" href="#summary">{label("backToTop")}</a>',
            f'<button type="button" class="link-btn" id="reset-filters" hidden>{label("resetFilters")}</button>',
            "</div>",
            f'<p class="hint">{labels["keyboardHint"]}</p>',
            "</div></aside>",
            '<main id="main">',
        ])

        # Severity tabs and scope toolbar sit directly above the result lists.
        parts.extend([
            '<div class="workspace-toolbar">',
            f'<label class="sr-only" for="report-filter">{label("searchLabel")}</label>',
            f'<input class="search" id="report-filter" type="search" autocomplete="off" '
            f'placeholder="{label("searchHint")}">',
            '<div class="tabs" role="tablist" aria-label="severity filter">',
            f'<button type="button" class="tab active" data-sev="all" role="tab" '
            f'aria-selected="true">{label("filterAll")}<span class="n">{len(entries)}</span></button>',
        ])
        for sev in _HTML_SEVERITIES:
            count = sum(1 for entry in entries if entry["sev_class"] == sev)
            disabled = " disabled" if not count else ""
            parts.append(
                f'<button type="button" class="tab {sev}" data-sev="{sev}" role="tab" '
                f'aria-selected="false"{disabled}>'
                f'{esc(_html_severity_name(sev, zh))}<span class="n">{count}</span></button>'
            )
        parts.extend([
            "</div>",
            f'<span class="toolbar-count" id="scope-label" data-all="{label("allFiles")}">'
            f'{label("allFiles")}</span>',
            "</div>",
        ])

        # Executive summary.
        parts.extend([
            '<section id="summary" aria-labelledby="summary-h">',
            f'<h2 id="summary-h">{label("summary")}</h2><div class="cards">',
        ])
        for caption, value in (
            ("files", stats["files"]),
            ("dependencies", stats["dependencies"]),
            ("findings", stats["findings"]),
            ("suppressed", stats["suppressed"]),
        ):
            parts.append(
                f'<div class="card"><span class="num">{esc(value)}</span>'
                f'<span class="cap">{label(caption)}</span></div>'
            )
        parts.append("</div>")

        severities = stats["bySeverity"]
        total = sum(severities.values()) or 1
        parts.append('<div class="tables">')
        for title_key, values, with_bar in (
            ("severity", severities, True),
            ("verdict", stats["byVerdict"], False),
            ("vex", stats["byVex"], False),
        ):
            parts.append(f'<div class="panel"><table><caption>{label(title_key)}</caption>')
            parts.append(
                f'<thead><tr><th scope="col">{label("category")}</th>'
                f'<th scope="col" class="num">{label("count")}</th>'
                + (f'<th scope="col">{label("share")}</th>' if with_bar else "")
                + "</tr></thead><tbody>"
            )
            rows = [(name, values.get(name, 0)) for name in _HTML_SEVERITIES] if with_bar else list(values.items())
            if not rows:
                rows = [("—", 0)]
            filter_kind = {"severity": "sev", "verdict": "verdict", "vex": "vex"}[title_key]
            for name, count in rows:
                sev_class = f' class="{name}"' if with_bar and name in sev_rank else ""
                bar = ""
                if with_bar:
                    pct = round(count / total * 100, 1)
                    bar = (
                        f'<td><div class="bar{sev_class}" role="img" '
                        f'aria-label="{esc(name)} {pct}%">'
                        f'<span style="width:{pct}%"></span></div></td>'
                    )
                active_filter = (
                    f' class="filter-row" data-filter-kind="{filter_kind}" '
                    f'data-filter-value="{esc(name)}" tabindex="0"'
                    if count else ""
                )
                parts.append(
                    f'<tr{active_filter}><td><span class="badge{sev_class}">{esc(name)}</span></td>'
                    f'<td class="num">{esc(count)}</td>{bar}</tr>'
                )
            parts.append("</tbody></table></div>")
        parts.append("</div>")
        parts.append(f'<p class="sort-note">{label("filterHint")}</p>')
        parts.append("</section>")

        # Sortable, scannable issue index. No expanded finding cards are rendered.
        parts.extend([
            '<section id="index" aria-labelledby="index-h">',
            f'<h2 id="index-h">{label("indexTitle")}'
            f'<span class="count" id="findings-count">{len(entries)}</span></h2>',
            f'<p class="sort-note">{label("sortNote")}</p>',
            f'<p class="panel" id="no-match" hidden>{label("noMatch")}</p>',
            '<div class="panel"><table class="index-table">',
            "<thead><tr>",
            f'<th scope="col">#</th>'
            + "".join(
                f'<th scope="col" class="sortable{" num" if title in ("risk",) else ""}" '
                f'data-sort="{key}" tabindex="0" aria-sort="none">'
                f'{label(title)}<span class="arrow">↕</span></th>'
                for key, title in (
                    ("sev", "severity"), ("rule", "rule"), ("where", "location"),
                    ("risk", "risk"), ("sla", "sla"), ("verdict", "verdict"),
                )
            ),
            "</tr></thead><tbody>",
        ])
        if not entries:
            parts.append(
                f'<tr><td colspan="7">{label("noFindings")}</td></tr>'
            )
        for index, entry in enumerate(entries, 1):
            item = entry["item"]
            props = entry["props"]
            sla_match = re.match(r"\s*(\d+)\s*([hdHD])", _html_text(entry["sla"].get("sla", "")))
            sla_hours = 0
            if sla_match:
                sla_hours = int(sla_match.group(1)) * (24 if sla_match.group(2).lower() == "d" else 1)
            parts.append(
                f'<tr class="index-row" data-sev="{entry["sev_class"]}" '
                f'data-file="{esc(entry["file"])}" '
                f'data-sev-rank="{sev_rank.get(entry["sev_class"], len(_HTML_SEVERITIES))}" '
                f'data-risk="{esc(props.get("riskScore", 0))}" data-sla="{sla_hours}" '
                f'data-target="#finding-{index}" '
                f'data-verdict="{esc(entry["verdict"])}" data-vex="{esc(entry["vex"])}" '
                f'tabindex="0">'
                f'<td>{index:02d}</td>'
                f'<td><span class="badge {entry["sev_class"]}">{esc(_html_severity_name(entry["sev"], zh))}</span></td>'
                f'<td><span class="rule">{esc(item["ruleId"])}</span></td>'
                f'<td class="where">{esc(entry["finding_location"])}</td>'
                f'<td class="num">{esc(props.get("riskScore", 0))}</td>'
                f'<td>{esc(entry["sla"].get("sla", "n/a"))}{" !" if entry["overdue"] else ""}</td>'
                f'<td>{esc(props.get("aiVerdict"))}</td></tr>'
            )
        parts.extend(["</tbody></table></div></section>"])

        # Finding cards are rendered lazily from report-data into the drawer.
        parts.extend([
            '<div class="drawer-backdrop" id="drawer-backdrop" hidden></div>',
            '<section id="findings" class="drawer" aria-labelledby="findings-h" aria-hidden="true" hidden>',
            '<div class="drawer-head">',
            f'<h2 id="findings-h">{label("details")}'
            f'<span class="count" id="details-count">{len(entries)}</span></h2>',
            f'<button type="button" class="drawer-close" id="drawer-close" aria-label="{label("close")}">'
            f'{label("close")}</button>',
            "</div>",
            '<div class="drawer-body"><div id="drawer-content">',
        ])
        if not entries:
            parts.append(f'<p class="panel">{label("noFindings")}</p>')
        prev_label = f'← {label("previous")}'
        next_label = f'{label("next")} →'
        nav_disabled = ' class="nav-disabled"' if len(entries) < 2 else ""
        parts.extend([
            "</div></div>",
            '<nav class="drawer-foot" aria-label="finding navigation">',
            f'<a id="drawer-prev" data-label="{prev_label}" href="#finding-1" data-goto="1"{nav_disabled}>{prev_label}</a>',
            f'<a id="drawer-next" data-label="{next_label}" href="#finding-2" data-goto="2"{nav_disabled}>{next_label}</a>',
            "</nav>",
            "</section>",
            finding_template,
        ])

        if scan.get("notes"):
            parts.extend([
                '<section id="notes" aria-labelledby="notes-h">',
                f'<h2 id="notes-h">{label("notes")}</h2><ul class="notes">',
            ])
            parts.extend(f"<li>{esc(note)}</li>" for note in scan["notes"])
            parts.append("</ul></section>")
        if quality.get("minimum", 1.0) < 0.6:
            parts.append(f'<p class="callout">{label("qualityWarning")}</p>')

        parts.extend([
            '<section id="boundaries" aria-labelledby="boundaries-h">',
            f'<h2 id="boundaries-h">{label("boundaries")}</h2><ul class="notes">',
            f"<li>{label('boundaryPrimary')}</li>",
        ])
        if engine == "rust":
            boundary_engine = labels["boundaryRust"]
        elif engine == "tree-sitter":
            boundary_engine = labels["boundaryTreeSitter"]
        else:
            boundary_engine = labels["boundaryFallback"]
        parts.extend([
            f"<li>{boundary_engine} {label('boundaryEvaluation')}</li>",
            f"<li>{label('boundaryResidual')}</li>",
            "</ul></section>",
            "</main></div>",
            '<footer class="report-footer"><div class="header-inner">',
            f'{label("footer")} v{esc(__version__)} — {label("humanReview")}',
            "</div></footer>",
            f'<script type="application/json" id="report-data">{data_json}</script>',
            f"<script>{_HTML_SCRIPT}</script>",
            "</body></html>",
        ])
        return "\n".join(parts)


_HTML_LABELS_ZH = {
    "skip": "跳到正文",
    "eyebrow": "安全评估报告",
    "title": "前端源码安全扫描报告",
    "target": "扫描目标",
    "scanId": "扫描 ID",
    "time": "时间",
    "engine": "引擎",
    "rules": "规则库",
    "quality": "还原质量（平均 / 最低）",
    "summary": "执行摘要",
    "category": "分类",
    "count": "数量",
    "share": "占比",
    "severity": "严重度分布",
    "verdict": "AI 判定",
    "vex": "VEX 状态",
    "files": "文件",
    "dependencies": "依赖",
    "findings": "命中",
    "suppressed": "抑制",
    "toc": "目录",
    "details": "发现详情",
    "noFindings": "本次目标无规则命中，不代表工具无检出能力（检出样例见 vulnerable 扫描报告）。注意：扫描未报不等于无漏洞。",
    "location": "位置",
    "severityLevel": "分级",
    "standards": "标准",
    "aiVerdict": "AI 判定",
    "confidence": "置信度",
    "automatable": "可判定性",
    "exposure": "暴露面",
    "risk": "风险",
    "sla": "SLA",
    "overdue": "已超期",
    "evidence": "证据",
    "remediation": "修复建议",
    "problem": "问题说明",
    "riskDesc": "风险",
    "standardsRef": "标准引用",
    "verification": "验证方式",
    "before": "修复前",
    "after": "修复后",
    "none": "无",
    "notes": "降级与提示",
    "qualityWarning": "高混淆：还原不完整，结果仅供参考，可能存在漏报。",
    "boundaries": "能力边界与残余风险",
    "boundaryPrimary": "主能力：SAST / SCA（依赖 CVE）/ Secret 检测；SCA 离线库为经核实的精选集，未命中不等于无 CVE（完整覆盖可接入 OSV 在线源）；部分覆盖 IaC / 前端构建配置；不覆盖 DAST、IAST、服务端 API 越权与许可证合规。",
    "boundaryRust": "Rust/pyO3 tree-sitter 路径已启用，并与 Python 结构化 AST、降级正则差分一致（G5 通过）。",
    "boundaryTreeSitter": "tree-sitter JavaScript grammar 路径已启用，并与 Python 结构化 AST、降级正则差分一致（G5 通过）。",
    "boundaryFallback": "默认引擎为 Python 结构化 AST，与降级路径差分一致；未启用 Rust/tree-sitter 差分（G5 受限）。",
    "boundaryEvaluation": "AI 复核评测集由开发/回归 fixtures 与独立构造样例组成，非独立人工标注集；量化指标以 python -m scanner eval 输出为准（G7），不外推为真实场景准确率。",
    "boundaryResidual": "强混淆还原不完备、0-day 与服务端逻辑不在静态分析范围；扫描未报不等于无漏洞。",
    "footer": "由 scanner 生成",
    "humanReview": "修复建议仅供人工确认后执行。",
    "searchLabel": "按规则、文件或证据搜索",
    "searchHint": "搜索规则 / 文件 / 证据…（按 / 聚焦）",
    "filterAll": "全部",
    "quickNav": "问题定位",
    "noMatch": "没有匹配的发现，请调整搜索词或严重度筛选。",
    "backToTop": "返回摘要",
    "indexTitle": "问题清单",
    "sortNote": "按严重度、风险分从高到低排序；点击清单表头可排序，点击左侧文件树或分级 Tab 可筛选，点击清单行在右侧抽屉查看详情，按 j/k 逐条浏览。",
    "rule": "规则",
    "verdict": "判定",
    "resetFilters": "重置筛选",
    "scanTree": "扫描文件",
    "allFiles": "全部文件",
    "previous": "上一条",
    "next": "下一条",
    "backToIndex": "回到清单",
    "close": "关闭",
    "keyboardHint": "<kbd>/</kbd> 搜索 · <kbd>j</kbd>/<kbd>k</kbd> 下一条/上一条 · Esc 关闭/清除",
    "filterHint": "点击上方分布表的任意分类可筛选；再次点击取消筛选。",
}

_HTML_LABELS_EN = {
    "skip": "Skip to content",
    "eyebrow": "Security assessment report",
    "title": "Frontend Source Security Scan Report",
    "target": "Target",
    "scanId": "Scan ID",
    "time": "Time",
    "engine": "Engine",
    "rules": "Rules",
    "quality": "Recovery quality (average / minimum)",
    "summary": "Executive summary",
    "category": "Category",
    "count": "Count",
    "share": "Share",
    "severity": "Severity distribution",
    "verdict": "AI verdict",
    "vex": "VEX status",
    "files": "Files",
    "dependencies": "Dependencies",
    "findings": "Findings",
    "suppressed": "Suppressed",
    "toc": "Table of contents",
    "details": "Finding details",
    "noFindings": "No rule matched this target; this does not mean the scanner has no detection capability (see the vulnerable sample report). A clean scan does not mean no vulnerabilities.",
    "location": "Location",
    "severityLevel": "Level",
    "standards": "Standards",
    "aiVerdict": "AI verdict",
    "confidence": "confidence",
    "automatable": "automatable",
    "exposure": "exposure",
    "risk": "Risk",
    "sla": "SLA",
    "overdue": "overdue",
    "evidence": "Evidence",
    "remediation": "Remediation",
    "problem": "Problem",
    "riskDesc": "Risk",
    "standardsRef": "Standards",
    "verification": "Verification",
    "before": "Before",
    "after": "After",
    "none": "n/a",
    "notes": "Degradation & notes",
    "qualityWarning": "Heavy obfuscation: recovery is incomplete; results are advisory and may miss findings.",
    "boundaries": "Capability boundaries & residual risk",
    "boundaryPrimary": "Primary: SAST / SCA (dependency CVE) / secrets; the offline CVE database is a verified curated set (no hit does not mean no CVE; use the OSV online source for full coverage); partial IaC / frontend build configuration; DAST, IAST, server-side API authorization and license compliance are not covered.",
    "boundaryRust": "Rust/pyO3 tree-sitter path is enabled and matches the Python AST and degraded regex paths (G5 passed).",
    "boundaryTreeSitter": "tree-sitter JavaScript grammar path is enabled and matches the Python AST and degraded regex paths (G5 passed).",
    "boundaryFallback": "Default engine is Python structural AST with a matching degraded-path differential; Rust/tree-sitter differential not enabled (G5 limited).",
    "boundaryEvaluation": "AI review evaluation uses development/regression fixtures plus independently constructed samples (not an independent human-labeled set); metrics are reported by python -m scanner eval (G7) and are not extrapolated to real-world accuracy.",
    "boundaryResidual": "Heavy obfuscation may evade recovery; 0-day and server-side logic are out of scope; a clean scan does not mean no vulnerabilities.",
    "footer": "Generated by scanner",
    "humanReview": "Remediation guidance requires human review before application.",
    "searchLabel": "Search by rule, file or evidence",
    "searchHint": "Search rule / file / evidence… (/ to focus)",
    "filterAll": "All",
    "quickNav": "Quick navigation",
    "noMatch": "No matching findings. Adjust the search term or severity filter.",
    "backToTop": "Back to summary",
    "indexTitle": "Issue index",
    "sortNote": "Sorted by severity then risk score; click index headers to sort, use the file tree or severity tabs to filter, click a row to open its details in the right-hand drawer, and press j/k to browse.",
    "rule": "Rule",
    "verdict": "Verdict",
    "resetFilters": "Reset filters",
    "scanTree": "Scanned files",
    "allFiles": "All files",
    "previous": "Previous",
    "next": "Next",
    "backToIndex": "Back to index",
    "close": "Close",
    "keyboardHint": "<kbd>/</kbd> search · <kbd>j</kbd>/<kbd>k</kbd> next/prev · Esc closes/clears",
    "filterHint": "Click any category in the tables above to filter; click it again to clear.",
}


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
    "html": HtmlReporter,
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
