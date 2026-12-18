"""Evaluation of detection + AI review (design §15/§16, gate G7).

Default cases come from per-rule fixtures, dependency fixtures and an
independent sample set. A custom dataset can also be supplied with
``python -m scanner eval --dataset cases.jsonl``. A positive case counts as
correct when at least one active finding survives AI review; a negative case
counts as correct when no active finding survives.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from .config import load_config
from .detectors import default_detectors
from .models import Finding, ScanContext, SourceFile
from .review import review_findings
from .rules import load_rules

FIXTURES = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
THRESHOLDS = {"false_positive_rate": 0.15, "omission_rate": 0.10, "accuracy": 0.85}
INDEPENDENT = FIXTURES / "independent" / "cases.jsonl"


def _load_dataset(path: Path) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            cases.append(json.loads(line))
    return cases


def _review_all(files: List[SourceFile], config: Dict[str, Any], scan_id: str) -> List[Finding]:
    rules = load_rules()
    ctx = ScanContext(
        target=scan_id, root=str(FIXTURES), config=config,
        engine="python-ast", scan_id=scan_id, started_at="",
    )
    ctx.files = files
    findings: List[Finding] = []
    for detector in default_detectors(rules, config=config):
        findings.extend(detector.scan(ctx))
    review_findings(findings, ctx, config)
    return [finding for finding in findings if finding.ai_verdict != "false_positive"]


def _dataset_cases(path: Path) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []
    for entry in _load_dataset(path):
        files = [
            SourceFile(path=item["path"], text=item["text"])
            for item in entry.get("files", [])
        ]
        expected = bool(entry.get("expectedVulnerable"))
        active = _review_all(files, load_config(), f"dataset:{entry['case']}")
        detected = bool(active)
        cases.append({
            "dataset": "independent",
            "rule": ",".join(sorted({finding.rule_id for finding in active})) or "-",
            "case": entry["case"],
            "expectedVulnerable": expected,
            "activeFindings": len(active),
            "correct": detected == expected,
            "miss": expected and not detected,
            "falsePositive": (not expected) and detected,
        })
    return cases


def _metrics(cases: List[Dict[str, Any]], name: str, caveat: str) -> Dict[str, Any]:
    positives = [case for case in cases if case["expectedVulnerable"]]
    negatives = [case for case in cases if not case["expectedVulnerable"]]
    missed = sum(1 for case in cases if case["miss"])
    false_positives = sum(1 for case in cases if case["falsePositive"])
    correct = sum(1 for case in cases if case["correct"])
    result = {
        "schemaVersion": "1.0",
        "dataset": {"name": name, "independentHumanLabeled": False, "caveat": caveat},
        "cases": len(cases),
        "positiveCases": len(positives),
        "negativeCases": len(negatives),
        "correct": correct,
        "misses": missed,
        "falsePositives": false_positives,
        "omissionRate": round(missed / len(positives), 4) if positives else 0.0,
        "falsePositiveRate": round(false_positives / len(negatives), 4) if negatives else 0.0,
        "accuracy": round(correct / len(cases), 4) if cases else 0.0,
        "thresholds": {
            "omissionRateMax": THRESHOLDS["omission_rate"],
            "falsePositiveRateMax": THRESHOLDS["false_positive_rate"],
            "accuracyMin": THRESHOLDS["accuracy"],
        },
        "details": cases,
    }
    result["passed"] = (
        result["omissionRate"] < THRESHOLDS["omission_rate"]
        and result["falsePositiveRate"] < THRESHOLDS["false_positive_rate"]
        and result["accuracy"] >= THRESHOLDS["accuracy"]
    )
    result["passedMeaning"] = "仅表示该数据集达到阈值，不代表真实场景质量承诺。"
    return result


def evaluate_dataset(path: str) -> Dict[str, Any]:
    return _metrics(
        _dataset_cases(Path(path)),
        f"custom:{Path(path).name}",
        "外部提供的独立样例集；标签来源由数据集提供方负责。",
    )


def _review(rule: Any, files: List[SourceFile], config: Dict[str, Any], scan_id: str) -> List[Finding]:
    ctx = ScanContext(
        target=scan_id,
        root=str(FIXTURES),
        config=config,
        engine="python-ast",
        scan_id=scan_id,
        started_at="",
    )
    ctx.files = files
    findings: List[Finding] = []
    for detector in default_detectors([rule], config=config):
        findings.extend(detector.scan(ctx))
    review_findings(findings, ctx, config)
    return [finding for finding in findings if finding.ai_verdict != "false_positive"]


def evaluate() -> Dict[str, Any]:
    config = load_config()
    rules = {rule.id: rule for rule in load_rules()}
    cases: List[Dict[str, Any]] = []

    rule_root = FIXTURES / "rules"
    for folder in sorted(path for path in rule_root.iterdir() if path.is_dir()):
        rule_id = folder.name
        rule = rules.get(rule_id)
        if rule is None or rule.type == "cpe-version":
            continue
        for kind, expected in (("positive", True), ("negative", False)):
            for path in sorted((folder / kind).glob("*.js")):
                files = [SourceFile(path=str(path.relative_to(FIXTURES)), text=path.read_text(encoding="utf-8"))]
                active = _review(rule, files, config, f"{rule_id}:{kind}:{path.name}")
                detected = any(finding.rule_id == rule_id for finding in active)
                cases.append(
                    {
                        "rule": rule_id,
                        "case": f"{kind}/{path.name}",
                        "expectedVulnerable": expected,
                        "activeFindings": len(active),
                        "correct": detected == expected,
                        "miss": expected and not detected,
                        "falsePositive": (not expected) and detected,
                    }
                )

    rule = rules.get("known-cve")
    if rule is not None:
        for target, expected in ((FIXTURES / "vulnerable-legacy", True), (FIXTURES / "vulnerable", False)):
            files = [
                SourceFile(path="package.json", text=(target / "package.json").read_text(encoding="utf-8")),
                SourceFile(path="package-lock.json", text=(target / "package-lock.json").read_text(encoding="utf-8")),
            ]
            active = _review(rule, files, config, f"known-cve:{target.name}")
            detected = any(finding.rule_id == "known-cve" for finding in active)
            cases.append(
                {
                    "rule": "known-cve",
                    "case": f"dependency/{target.name}",
                    "expectedVulnerable": expected,
                    "activeFindings": len(active),
                    "correct": detected == expected,
                    "miss": expected and not detected,
                    "falsePositive": (not expected) and detected,
                }
            )

    independent_cases = _dataset_cases(INDEPENDENT) if INDEPENDENT.exists() else []
    independent = _metrics(
        independent_cases,
        "independent-sample-set",
        "独立构造的样例集，标签按规则语义设定；不复用逐规则 fixtures，来源仍需使用方审阅。",
    )
    cases.extend(independent_cases)
    result = _metrics(
        cases,
        "development-regression-plus-independent",
        "逐规则 fixtures + 依赖样例 + 独立构造样例；不是独立人工标注基准。",
    )
    result["independentSet"] = independent
    return result


def write_eval(result: Dict[str, Any], path: str) -> str:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return str(target)
