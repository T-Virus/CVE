"""CLI with semantic exit codes (0/1/2/3/4) for CI integration."""

from __future__ import annotations

import argparse
import copy
import json
import sys
import uuid

import yaml
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .ast import (
    RUST_AVAILABLE, TREE_SITTER_AVAILABLE, rust_metadata, structural_matches, tree_sitter_matches,
)
from .audit import build_events, write_audit
from .config import load_config
from .detectors import (
    DangerousApiDetector, OsvCveSource, RustDangerousApiDetector,
    TreeSitterDangerousApiDetector, default_detectors,
)
from .disposition import apply_all, create_baseline
from .eval import evaluate, evaluate_dataset, write_eval
try:
    from jsonschema import Draft7Validator
except ImportError:  # optional: only the validate command needs it
    Draft7Validator = None
from .models import Finding, ScanContext
from .plugins import create, load_plugins
from .recover import collect_files, quality_summary
from .report import build_report, render_reports
from .review import review_findings
from .risk import apply_risk, apply_sla
from .rules import build_manifest, load_rules, verify_rules, write_manifest
from .standards import meets_threshold


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        print(f"error: {message}", file=sys.stderr)
        raise SystemExit(3)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _now() -> str:
    return _utc_now().isoformat()


def _finding_from_dict(item: Dict[str, Any]) -> Finding:
    props = item.get("properties") or {}
    location = item.get("location") or {}
    return Finding(
        rule_id=item.get("ruleId", ""),
        name=item.get("name", item.get("ruleId", "")),
        level=item.get("level", "note"),
        severity=item.get("severity", "medium"),
        automatable=props.get("automatable", "B"),
        standards={key: props.get(key, []) for key in ("cwe", "owasp2025", "asvs")},
        path=location.get("uri", ""),
        line=int(location.get("startLine", 1)),
        snippet=location.get("snippet", ""),
    )


def build_parser() -> Parser:
    parser = Parser(prog="scanner", description="Frontend source security scanner v" + __version__)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a source tree, bundle, map file or URL")
    scan.add_argument("target")
    scan.add_argument("--sourcemap", action="store_true", help="recover sourcesContent from .map files")
    scan.add_argument("--report", help="comma-separated: sarif,markdown,html,json,cyclonedx")
    scan.add_argument("--out", help="output directory")
    scan.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info"])
    scan.add_argument("--ai", choices=["offline", "online"], help="review mode")
    scan.add_argument("--vex", help="VEX/CSAF statement JSON")
    scan.add_argument("--baseline", help="accepted-risk baseline JSON")
    scan.add_argument(
        "--sbom", choices=["cyclonedx", "cyclonedx-1.6", "cyclonedx-1.5", "saasbom"],
        help="also emit CycloneDX 1.6 SBOM or SaaSBOM (cyclonedx-1.5 is a legacy alias)",
    )
    scan.add_argument("--online-cve", action="store_true", help="query OSV in addition to the offline CVE DB")
    scan.add_argument("--config", help="path to .scanner.yml")
    scan.add_argument("--lang", choices=["zh-CN", "en-US"], help="report language (BCP-47)")
    scan.add_argument("--verify-rules", action="store_true", help="verify rule library integrity before scanning")
    scan.add_argument("--depth", type=int, help="URL crawl depth")
    scan.add_argument("--max-file-size", type=int, help="skip files larger than this many bytes")
    scan.add_argument("--tree-sitter", action="store_true", help="use tree-sitter grammar for AST-class detectors")
    scan.add_argument("--rust", action="store_true", help="use the Rust/pyO3 tree-sitter extension when available")
    redact = scan.add_mutually_exclusive_group()
    redact.add_argument("--redact", dest="redact", action="store_true", default=None)
    redact.add_argument("--no-redact", dest="redact", action="store_false")

    rules = sub.add_parser("rules", help="rule library operations")
    rules.add_argument("--verify", action="store_true", help="verify hashes recorded in rules.manifest.json")
    rules.add_argument("--write-manifest", action="store_true", help="regenerate rules.manifest.json")

    baseline = sub.add_parser("baseline", help="accepted-risk baseline operations")
    baseline.add_argument("--create", action="store_true", help="create a baseline from a JSON result file")
    baseline.add_argument("--from", dest="from_file", help="results.json to read")
    baseline.add_argument("--out", default=".scanner-baseline.json")
    baseline.add_argument("--reason", default="已接受风险")
    baseline.add_argument("--owner", default="unknown")
    baseline.add_argument("--days", type=int, default=90)

    feedback = sub.add_parser("feedback", help="turn a false positive into a context_deny candidate")
    feedback.add_argument("--false-positive", required=True, dest="false_positive", help="rule id or finding identity")
    feedback.add_argument("--reason", default="人工确认误报")
    feedback.add_argument("--context", help="token to add to context_deny")
    feedback.add_argument("--from", dest="from_file", help="results.json to read")
    feedback.add_argument("--out", default="context_deny_candidates.yml")

    diff = sub.add_parser("diff", help="compare AST path with degraded regex path")
    diff.add_argument("target")
    diff.add_argument("--config", help="path to .scanner.yml")
    diff.add_argument("--tree-sitter", action="store_true", help="also compare the tree-sitter grammar path")
    diff.add_argument("--rust", action="store_true", help="also compare the Rust/pyO3 extension path")

    evaluation = sub.add_parser("eval", help="run the labeled G7 evaluation set")
    evaluation.add_argument("--out", help="write metrics JSON to this path")
    evaluation.add_argument("--dataset", help="JSONL dataset of independent cases to evaluate")

    validate = sub.add_parser("validate", help="validate a report against the SARIF 2.1.0 schema")
    validate.add_argument("file", help="path to results.sarif")
    return parser


def _run_rules(args: argparse.Namespace) -> int:
    if args.write_manifest:
        path = write_manifest()
        print(f"manifest written: {path}")
    if args.verify:
        ok, errors = verify_rules()
        if not ok:
            for error in errors:
                print(f"rules verification failed: {error}", file=sys.stderr)
            return 2
        print("rules library verified")
    return 0


def _run_baseline(args: argparse.Namespace) -> int:
    if not args.create:
        print("nothing to do: use --create", file=sys.stderr)
        return 3
    if not args.from_file:
        print("--from results.json is required", file=sys.stderr)
        return 3
    try:
        data = json.loads(Path(args.from_file).read_text(encoding="utf-8"))
        findings = [_finding_from_dict(item) for item in data.get("results", [])]
        target = create_baseline(findings, args.out, args.reason, args.owner, args.days)
    except (OSError, ValueError) as exc:
        print(f"baseline creation failed: {exc}", file=sys.stderr)
        return 2
    print(f"baseline written: {target} ({len(findings)} entries)")
    return 0


def _run_feedback(args: argparse.Namespace) -> int:
    matches: List[Dict[str, Any]] = []
    if args.from_file:
        try:
            data = json.loads(Path(args.from_file).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"feedback failed: {exc}", file=sys.stderr)
            return 2
        matches = [
            item for item in data.get("results", [])
            if args.false_positive in {item.get("ruleId"), item.get("identity", "")}
            or args.false_positive in str(item)
        ]
    token = args.context or args.false_positive
    candidate = {
        "schema": "scanner-context-deny-candidate/1",
        "generatedAt": _now(),
        "reason": args.reason,
        "rules": [
            {
                "id": item.get("ruleId", args.false_positive),
                "context_deny": [token],
                "sourceLocation": item.get("location", {}).get("uri", ""),
            }
            for item in matches
        ] or [{"id": args.false_positive, "context_deny": [token], "sourceLocation": ""}],
    }
    target = Path(args.out)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(yaml.safe_dump(candidate, allow_unicode=True, sort_keys=False), encoding="utf-8")
    except OSError as exc:
        print(f"feedback write failed: {exc}", file=sys.stderr)
        return 2
    print(f"context_deny candidate written: {target} ({len(candidate['rules'])} rules)")
    return 0


def _cli_overrides(args: argparse.Namespace) -> Dict[str, Any]:
    overrides: Dict[str, Any] = {}
    if args.sourcemap:
        overrides["recover"] = {"sourcemap": True}
    if args.report:
        overrides["report"] = {"format": [item.strip() for item in args.report.split(",") if item.strip()]}
    if args.lang:
        overrides.setdefault("report", {})["lang"] = args.lang
    if args.fail_on:
        overrides.setdefault("report", {})["failOn"] = args.fail_on
    if args.ai:
        overrides["review"] = {"ai": {"mode": args.ai}}
    if args.redact is not None:
        overrides.setdefault("review", {})["redact"] = args.redact
    if args.vex:
        overrides["vex"] = args.vex
    if args.baseline:
        overrides["baseline"] = args.baseline
    if args.verify_rules:
        overrides.setdefault("scan", {})["verifyRules"] = True
    if args.depth is not None:
        overrides.setdefault("scan", {})["urlDepth"] = args.depth
    if args.max_file_size is not None:
        overrides.setdefault("scan", {})["maxFileSizeBytes"] = args.max_file_size
    if getattr(args, "tree_sitter", False):
        overrides.setdefault("engine", {})["treeSitter"] = True
    if getattr(args, "rust", False):
        overrides.setdefault("engine", {})["rust"] = True
    return overrides


def _run_scan(args: argparse.Namespace) -> int:
    started = _utc_now()
    try:
        config = load_config(args.config, _cli_overrides(args))
        engine_config = config.setdefault("engine", {})
        require_rust = bool(engine_config.get("requireRust"))
        if require_rust and not RUST_AVAILABLE:
            print(
                "Rust engine required but not available; build it with `python rust_ext/build.py` "
                "or allow degradation in configuration",
                file=sys.stderr,
            )
            return 4
        if config.get("scan", {}).get("verifyRules"):
            ok, errors = verify_rules()
            if not ok:
                for error in errors:
                    print(f"rules verification failed: {error}", file=sys.stderr)
                return 2
        rules = load_rules()
        manifest = build_manifest()
        use_ast = bool(engine_config.get("ast", True))
        use_rust = require_rust or bool(engine_config.get("rust", False))
        use_tree_sitter = bool(engine_config.get("treeSitter", False))
        fallback_notes: List[str] = []
        if use_rust and not RUST_AVAILABLE:
            fallback_notes.append("Rust/pyO3 扩展不可用，已降级到 Python 路径")
            use_rust = False
        if use_tree_sitter and not TREE_SITTER_AVAILABLE:
            fallback_notes.append("tree-sitter 依赖不可用，已回退到 Python 结构化 AST 路径")
            use_tree_sitter = False
        engine_config["rust"] = use_rust
        engine_config["treeSitter"] = use_tree_sitter
        engine_name = (
            "rust" if use_rust
            else "tree-sitter" if use_tree_sitter
            else "python-ast" if use_ast
            else "python-degraded"
        )
        ctx = ScanContext(
            target=args.target,
            root=str(Path(args.target).resolve()) if not args.target.startswith("http") else args.target,
            config=config,
            engine=engine_name,
            scan_id=str(uuid.uuid4()),
            started_at=started.isoformat(),
        )
        for note in fallback_notes:
            ctx.notes.append(note)
        if use_rust:
            meta = rust_metadata()
            ctx.notes.append(
                "Rust/pyO3 扩展已启用（tree-sitter JavaScript grammar"
                + (f"，{meta.get('grammar')}" if meta.get("grammar") else "")
                + "）；差分见 `python -m scanner diff --rust --tree-sitter`"
            )
        elif use_tree_sitter:
            ctx.notes.append(
                "AST 类规则使用 vendored tree-sitter JavaScript grammar 路径，"
                "差分见 `python -m scanner diff --tree-sitter`"
            )
        elif use_ast:
            ctx.notes.append(
                "Rust/tree-sitter 扩展未启用，已启用 Python 结构化 AST 路径；"
                "与降级正则路径的差分见 `python -m scanner diff`"
            )
        if not config.get("report", {}).get("failOn"):
            ctx.notes.append("未配置 --fail-on / report.failOn：本次只生成报告，不按严重度阻断（退出码 0）")
        configured_plugins = (config.get("plugins") or {}).get("plugins") or []
        url_target = args.target.startswith(("http://", "https://"))
        if url_target:
            loaded_plugins = []
            if configured_plugins:
                ctx.notes.append(
                    f"plugins disabled for URL target: {args.target} "
                    f"({len(configured_plugins)} configured plugin(s) not loaded)"
                )
        else:
            loaded_plugins = load_plugins(config, Path(ctx.root))
        for item in loaded_plugins:
            ctx.notes.append(f"third-party {item['kind']} plugin loaded: {item['name']} (experimental)")
        skipped_files: List[Dict[str, Any]] = []
        ctx.files = collect_files(args.target, config, skipped_files)
        if skipped_files:
            ctx.stats["skippedFiles"] = skipped_files
            ctx.notes.append(f"跳过 {len(skipped_files)} 个文件（resource limit / 超时 / 不可读），未中断扫描")
        recover_name = (config.get("recover") or {}).get("plugin")
        if recover_name and url_target:
            ctx.notes.append(f"recover plugin skipped for URL target: {recover_name}")
            recover_name = None
        if recover_name:
            try:
                plugin = create("recover", recover_name)
                for source in ctx.files:
                    text, quality = plugin.transform(
                        source.text, {"path": source.path, "quality": source.quality}
                    )
                    source.text = str(text)
                    source.quality = float(quality)
                ctx.notes.append(f"recover plugin applied: {recover_name}")
            except Exception as exc:
                ctx.notes.append(f"recover plugin degraded: {exc}")
        ctx.stats["recoveryQuality"] = quality_summary(ctx.files)
        cve_name = (config.get("detectors") or {}).get("deps", {}).get("cvePlugin")
        if cve_name and url_target:
            ctx.notes.append(f"CVE source plugin skipped for URL target: {cve_name}")
            cve_name = None
        if cve_name:
            cve_source = create("cve", cve_name)
        elif args.online_cve:
            cve_source = OsvCveSource(timeout=int(config["scan"]["urlTimeout"]))
        else:
            cve_source = None
        detectors = default_detectors(rules, cve_source, config)
        builtin_count = len(detectors)
        for item in loaded_plugins:
            if item["kind"] == "detector":
                detectors.append(create("detector", item["name"]))
        enabled = config.get("detectors") or {}
        findings: List[Finding] = []
        for index, detector in enumerate(detectors):
            # Built-in RuleDetector exposes config_key (secrets/dangerousApi/endpoint/deps);
            # third-party detectors have no config_key and are always allowed to run
            # (their findings are forced non-blocking below).
            key = getattr(detector, "config_key", None)
            if key and not enabled.get(key, {}).get("enabled", True):
                continue
            try:
                produced = detector.scan(ctx)
            except Exception as exc:  # per-detector degradation, visible in the report
                ctx.notes.append(f"detector {detector.id} degraded: {exc}")
                continue
            if index >= builtin_count:
                for finding in produced:
                    finding.blocks = False
                    finding.level = "note"
                    finding.automatable = "C"
                    finding.tags.append(f"plugin:{detector.id}")
            findings.extend(produced)
        review_findings(findings, ctx, config)
        apply_all(findings, ctx, config)
        apply_risk(findings, config)
        apply_sla(findings, ctx, config)
    except (OSError, ValueError, KeyError, RuntimeError, TypeError) as exc:
        print(f"scan failed: {exc}", file=sys.stderr)
        return 2

    formats = list(config.get("report", {}).get("format") or ["sarif"])
    sbom_format = "saasbom" if args.sbom == "saasbom" else "cyclonedx"
    if args.sbom:
        if args.sbom == "saasbom":
            config.setdefault("sbom", {})["format"] = "saasbom"
        else:
            config.setdefault("sbom", {})["format"] = "cyclonedx-1.6"
            if args.sbom == "cyclonedx-1.5":
                ctx.notes.append("cyclonedx-1.5 为兼容别名，已映射为 CycloneDX 1.6（ECMA-424）。")
        if sbom_format not in formats:
            formats.append(sbom_format)
    audit_cfg = config.get("audit") or {}
    if not args.out or not audit_cfg.get("enabled", True):
        reasons = []
        if not args.out:
            reasons.append("no --out")
        if not audit_cfg.get("enabled", True):
            reasons.append("audit disabled")
        ctx.notes.append(f"audit.jsonl not written: {' / '.join(reasons)}")
    finished = _utc_now()
    report = build_report(
        ctx,
        findings,
        config,
        {"version": manifest["rules_version"], "hash": manifest["rules_file_sha256"]},
        finished.isoformat(),
        max(0, int((finished - started).total_seconds() * 1000)),
    )
    try:
        outputs = render_reports(report, formats, args.out)
        audit_path = write_audit(build_events(ctx, findings, config), args.out, config)
        if audit_path:
            outputs["audit"] = str(audit_path)
    except ValueError as exc:
        print(f"report rendering failed: {exc}", file=sys.stderr)
        return 3 if "unknown report format" in str(exc) else 2
    except OSError as exc:
        print(f"report rendering failed: {exc}", file=sys.stderr)
        return 2
    blocking = [f for f in findings if f.blocks and not f.suppressed and meets_threshold(f.severity, config["report"].get("failOn"))]
    severity_counts = report["stats"]["bySeverity"]
    print(
        f"scan {ctx.scan_id}: {len(findings)} findings "
        f"(critical={severity_counts.get('critical', 0)}, high={severity_counts.get('high', 0)}, "
        f"medium={severity_counts.get('medium', 0)}, low={severity_counts.get('low', 0)}), "
        f"suppressed={report['stats']['suppressed']}"
    )
    for fmt, path in outputs.items():
        print(f"{fmt}: {path}")
    for note in ctx.notes:
        print(f"note: {note}")
    return 1 if blocking else 0


def _run_validate(args: argparse.Namespace) -> int:
    if Draft7Validator is None:
        print("SARIF validation requires jsonschema: pip install jsonschema", file=sys.stderr)
        return 2
    schema_path = Path(__file__).with_name("sarif-2.1.0.json")
    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        document = json.loads(Path(args.file).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"SARIF validation input error: {exc}", file=sys.stderr)
        return 2
    errors = sorted(Draft7Validator(schema).iter_errors(document), key=lambda error: list(error.path))
    if errors:
        for error in errors[:20]:
            print(f"invalid: /{'/'.join(str(part) for part in error.path)}: {error.message}", file=sys.stderr)
        print(f"SARIF 2.1.0 validation failed: {len(errors)} error(s)", file=sys.stderr)
        return 1
    print(f"SARIF 2.1.0 validation passed: {args.file}")
    return 0


def _run_eval(args: argparse.Namespace) -> int:
    result = evaluate_dataset(args.dataset) if args.dataset else evaluate()
    print(
        f"eval: {result['cases']} cases "
        f"(positive={result['positiveCases']}, negative={result['negativeCases']})"
    )
    print(
        f"false-positive rate: {result['falsePositiveRate']:.2%} "
        f"(max {result['thresholds']['falsePositiveRateMax']:.0%})"
    )
    print(
        f"omission rate: {result['omissionRate']:.2%} "
        f"(max {result['thresholds']['omissionRateMax']:.0%})"
    )
    print(
        f"accuracy: {result['accuracy']:.2%} "
        f"(min {result['thresholds']['accuracyMin']:.0%})"
    )
    if args.out:
        print(f"eval json: {write_eval(result, args.out)}")
    print("eval: PASS" if result["passed"] else "eval: FAIL")
    return 0 if result["passed"] else 1


def _run_diff(args: argparse.Namespace) -> int:
    """Differential check: Python AST, optional tree-sitter, degraded regex."""
    config = load_config(args.config, {})
    legacy_config = copy.deepcopy(config)
    legacy_config.setdefault("engine", {})["ast"] = False
    rules = load_rules()
    ctx = ScanContext(
        target=args.target,
        root=str(Path(args.target).resolve()),
        config=config,
        engine="diff",
        scan_id="differential",
        started_at=_now(),
    )
    ctx.files = collect_files(args.target, config)
    paths = {
        "python-ast": DangerousApiDetector(rules, config).scan(ctx),
        "degraded": DangerousApiDetector(rules, legacy_config).scan(ctx),
    }
    if args.tree_sitter:
        if not TREE_SITTER_AVAILABLE:
            print("tree-sitter differential unavailable: vendored tree_sitter dependencies are missing", file=sys.stderr)
            return 2
        paths["tree-sitter"] = TreeSitterDangerousApiDetector(rules, config).scan(ctx)
    if args.rust:
        if not RUST_AVAILABLE:
            print("Rust differential unavailable: build the extension with `python rust_ext/build.py`", file=sys.stderr)
            return 2
        paths["rust"] = RustDangerousApiDetector(rules, config).scan(ctx)

    keys = {name: {finding.identity() for finding in findings} for name, findings in paths.items()}
    baseline = keys["python-ast"]
    print(f"diff target: {args.target}")
    print("; ".join(f"{name}: {len(value)} findings" for name, value in keys.items()))
    differences = False
    for name, current in keys.items():
        if name == "python-ast":
            continue
        for key in sorted(baseline - current):
            print(f"only python-ast vs {name}: {key}")
            differences = True
        for key in sorted(current - baseline):
            print(f"only {name}: {key}")
            differences = True
    if differences:
        return 1
    print("differential match: OK")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        return _run_rules(args)
    if args.command == "baseline":
        return _run_baseline(args)
    if args.command == "feedback":
        return _run_feedback(args)
    if args.command == "diff":
        return _run_diff(args)
    if args.command == "eval":
        return _run_eval(args)
    if args.command == "validate":
        return _run_validate(args)
    return _run_scan(args)
