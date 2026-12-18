# frontend-source-security-scanner

按《前端源码安全扫描 AI Skill 开发方案 v4.0》实现的项目级 Skill。Python 3.9+；核心依赖 PyYAML，`validate` 命令另需 `jsonschema`。

## 使用

在本目录执行：

```bash
python -m scanner scan ./src --report sarif,markdown --out ./out --fail-on high
python -m scanner scan ./dist --sourcemap --report sarif,json,cyclonedx --out ./out
python -m scanner validate ./out/results.sarif
python -m scanner rules --verify
python -m scanner baseline --create --from ./out/results.json --out .scanner-baseline.json
python -m scanner scan ./dist --sbom saasbom --lang en-US --out ./out
python -m scanner feedback --false-positive aws-access-key --context prod-test --out ./context_deny_candidates.yml
python -m scanner scan ./src --rust --out ./out
python -m scanner diff ./src --rust --tree-sitter
```

Rust/pyO3 扩展：`python rust_ext/build.py`（离线依赖缓存用 `--offline`）。构建后 `--rust` 启用原生 tree-sitter 匹配；扩展缺失时自动回退到 Python 路径，`engine.requireRust: true` 则按退出码 4 报错。

配置见 `assets/.scanner.yml.example`（熵阈值、传递依赖、插件、风险暴露面、SLA、审计均已生效）；`context_allow` 是 `rules.yaml` 的规则级字段，模板不暴露该键。标准基线为 OWASP Top 10 2025、CWE 5.1、ASVS 4.0.3/5.0.0 双映射（SARIF taxa 同时挂两版编号），SBOM 默认 CycloneDX 1.6（`cyclonedx-1.5` 保留为兼容别名）。插件与数据契约见 `references/contracts.md`，标准与规则治理见 `references/standards.md`，威胁建模与 AI 自身安全见 `references/threat-model.md`，文档口径与 Stage-Gate 见 `references/decisions.md` / `references/stage-gate.md`，完整执行流程见 `SKILL.md`。未配置 `--fail-on` 时只出报告不阻断，报告中会提示该状态。

## 结构

```
scanner/             CLI、还原层、四类检测器、复核、处置、风险定级、报告、SBOM/SaaSBOM、审计、规则库、插件加载
rust_ext/             可选 Rust/pyO3 扩展（tree-sitter JavaScript + Aho-Corasick + 熵）
references/          标准映射、接口契约、威胁建模、AI 治理、决策口径、Stage-Gate
assets/              配置、VEX、CI 模板
tests/fixtures/      正例、误报样例、混淆与 SourceMap 样例、逐规则正/反例
```

## 验证

```bash
python -m unittest discover -s tests
python <skill-creator>/scripts/quick_validate.py .
```

## 已知边界

G5：AST 类规则默认走字面量感知的 Python 结构化匹配器（`engine: python-ast`）；构建 Rust 扩展后 `python -m scanner diff <target> --rust --tree-sitter` 对 Rust/pyO3 tree-sitter、Python AST、vendored tree-sitter JavaScript grammar 与降级正则四路比对一致，`--rust`/`--tree-sitter` 扫描模式 SARIF 标 `gateStatus.G5=passed`。Rust 扩展未构建时按配置回退，不宣称原生路径已验收。在线 LLM 需通过 `Reviewer` 插件接入，失败或未配置时自动切离线；离线复核未达 `0.85 + confirmed` 的高危 finding 降为 `note` 且不阻断。强混淆还原仍不完备，报告按 `recoveryQuality` 提示可能漏报。G7：`python -m scanner eval` 包含 86 例开发/回归 fixtures 与 12 例独立构造样例（非独立人工标注集），三项指标均达标；可用 `--dataset` 接入外部标注集。SaaS 形态的租户隔离与 OTel 未实现，CLI 默认源码不出机器。
