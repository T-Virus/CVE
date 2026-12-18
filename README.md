# 前端源码安全扫描 AI Skill 交付包

本仓库包含《前端源码安全扫描 AI Skill 开发方案 v4.0》的实现、验证产物与设计文档解包内容。

## 目录结构

- `.codebuddy/skills/frontend-source-security-scanner/`：可执行的 Skill 与回归测试。
- `scan-report/`：针对 `tests/fixtures/vulnerable-legacy` 重新生成的报告（JSON / Markdown / HTML / SARIF / CycloneDX SBOM / SaaSBOM / 审计日志 / 评测指标）。
- `docs/design/`：Word 设计文档的 OOXML 解包内容（`word/`、`_rels/`、`docProps/`、`[Content_Types].xml`）。

## 重新生成报告

在 Skill 根目录执行：

```bash
python -m scanner scan tests/fixtures/vulnerable-legacy \
  --report sarif,markdown,html,json,cyclonedx \
  --sbom saasbom \
  --rust --tree-sitter \
  --out ../../../scan-report
python -m scanner diff tests/fixtures/vulnerable-legacy --rust --tree-sitter
python -m scanner eval --out ../../../scan-report/eval.json
python -m scanner eval --dataset tests/fixtures/independent/cases.jsonl
```

Rust/pyO3 扩展需先构建：`python rust_ext/build.py`（已缓存依赖可用 `--offline`）。未构建时 `--rust` 会回退到 Python 路径，`engine.requireRust: true` 则按退出码 4 报错。

`audit.jsonl` 为追加写。若要保持“单次扫描证据”，重新生成前先清空该文件。

## 验证

```bash
cd .codebuddy/skills/frontend-source-security-scanner
python -m unittest discover -s tests
python -m scanner rules --verify
python -m scanner validate ../../../scan-report/results.sarif
python -m scanner diff tests/fixtures/vulnerable-legacy --rust --tree-sitter
python -m scanner eval
```

`validate` 命令需要额外安装 `jsonschema`；核心扫描仅需 PyYAML。

## 已知限制

- G5：已执行 Rust/pyO3 tree-sitter / Python AST / tree-sitter grammar / 降级正则四路差分；`--rust` 与 `--tree-sitter` 模式 SARIF 标记 `properties.gateStatus.G5=passed`。Rust 扩展未构建时回退 Python 路径，不宣称原生路径已验收。
- G7：`eval.json` 包含开发/回归 fixtures 与独立构造样例，但不是独立人工标注集；100% 指标不外推为真实场景准确率，可用 `eval --dataset` 接入外部标注集。
- 离线复核下，未达到 `confirmed + confidence>=0.85` 的高危 finding 会降为 `note` 且不阻断；`--fail-on` 只对可阻断 finding 生效。
- 示例 lockfile 的 integrity 为占位值，SBOM 中标记 `scanner:hashStatus=invalid-or-placeholder`，不作为完整性证据。
