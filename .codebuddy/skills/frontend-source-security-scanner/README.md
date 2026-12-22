# frontend-source-security-scanner

按《前端源码安全扫描 AI Skill 开发方案 v4.0》实现的项目级 Skill。Python 3.9+；核心依赖 PyYAML，`validate` 命令另需 `jsonschema`。

## 触发规则

用户以 `源码扫描：<路径>`（中英文冒号均可）提示时触发本 Skill：`<路径>` 按工作区根目录解析为扫描目标，从 Skill 根目录运行 `python -m scanner scan <目标> --report sarif,markdown,html,json,cyclonedx --sbom saasbom --out ../../../docs/cve` 并做 SARIF 校验；缺少路径先询问。完整约定（参数追加、回报内容、退出码解释）见 `SKILL.md` 的“触发规则（用户输入提示词）”。

## 使用

在本目录执行：

```bash
python -m scanner scan ./src --report sarif,markdown --out ../../../docs/cve --fail-on high
python -m scanner scan ./dist --sourcemap --report sarif,json,cyclonedx --out ../../../docs/cve
python -m scanner validate ../../../docs/cve/results.sarif
python -m scanner rules --verify
python -m scanner baseline --create --from ../../../docs/cve/results.json --out ../../../docs/cve/.scanner-baseline.json
python -m scanner scan ./dist --sbom saasbom --lang en-US --out ../../../docs/cve
python -m scanner feedback --false-positive aws-access-key --context prod-test --out ../../../docs/cve/context_deny_candidates.yml
python -m scanner scan ./src --rust --out ../../../docs/cve
python -m scanner diff ./src --rust --tree-sitter
```

示例统一输出到仓库根目录 `docs/cve/`（相对 Skill 根目录为 `../../../docs/cve`），目录由扫描器自动创建；既有 `scan-report/` 产物保留不动。

Rust/pyO3 扩展：`python rust_ext/build.py`（离线依赖缓存用 `--offline`）。构建后 `--rust` 启用原生 tree-sitter 匹配；扩展缺失时自动回退到 Python 路径，`engine.requireRust: true` 则按退出码 4 报错。随库分发的 `scanner_rust_ext.pyd` 与 `vendor/` 内 tree-sitter wheel 均为 cp312-win_amd64（CPython 3.12 + Windows x64）构建，其他 Python 小版本或操作系统上原生路径自动回退；`rust_ext/target/` 构建缓存不入库，需要原生路径时在目标环境本地重建。

配置见 `assets/.scanner.yml.example`（熵阈值、传递依赖、插件、风险暴露面、SLA、审计均已生效）；`context_allow` 是 `rules.yaml` 的规则级字段，模板不暴露该键。标准基线为 OWASP Top 10 2025、CWE 5.1、ASVS 4.0.3/5.0.0 双映射（SARIF taxa 同时挂两版编号），SBOM 默认 CycloneDX 1.6（`cyclonedx-1.5` 保留为兼容别名）。依赖 CVE 的离线库 `scanner/cve_db.json` 是经 OSV/GHSA 与 NVD 核实的精选集（条目含 `source` 溯源字段），不承诺全量覆盖；完整覆盖用 `detectors.deps.cvePlugin: osv` 或 `--online-cve` 走在线 OSV，或接自建 `CveSource` 插件。插件与数据契约见 `references/contracts.md`，标准与规则治理见 `references/standards.md`，威胁建模与 AI 自身安全见 `references/threat-model.md`，文档口径与 Stage-Gate 见 `references/decisions.md` / `references/stage-gate.md`，完整执行流程见 `SKILL.md`。未配置 `--fail-on` 时只出报告不阻断，报告中会提示该状态。

## 结构

```
scanner/             CLI、还原层、四类检测器、复核、处置、风险定级、报告、SBOM/SaaSBOM、审计、规则库、插件加载
rust_ext/             可选 Rust/pyO3 扩展（tree-sitter JavaScript + Aho-Corasick + 熵）
references/          标准映射、接口契约、威胁建模、AI 治理、决策口径、Stage-Gate
assets/              配置、VEX、CI 模板
tests/fixtures/      逐规则正/反例，混淆与 SourceMap 样例；`vulnerable/` 为含 20 条 finding 的漏洞样例（SCA 用 lodash 4.17.20 / minimist 1.2.5），`cleaned/` 为同一应用的修复后版本（应零 finding），`safe/` 为干净工程
```

## 验证

```bash
python -m unittest discover -s tests      # 回归测试（含 fixtures 与 CLI 全链路）
python -m scanner rules --verify          # 规则库 manifest 完整性校验
python -m scanner eval                    # G7 指标
```

如需做 Skill 元数据格式校验，可运行 CodeBuddy 内置 skill-creator 技能自带的 `scripts/quick_validate.py`（以该技能实际安装路径为准）。

## 已知边界

G5：AST 类规则默认走字面量感知的 Python 结构化匹配器（`engine: python-ast`）；构建 Rust 扩展后 `python -m scanner diff <target> --rust --tree-sitter` 对 Rust/pyO3 tree-sitter、Python AST、vendored tree-sitter JavaScript grammar 与降级正则四路比对一致（比对范围为 AST 类/dangerousApi 规则，secrets/endpoint/deps 无多引擎实现不参与），`--rust`/`--tree-sitter` 扫描模式 SARIF 标 `gateStatus.G5=passed`。Rust 扩展未构建时按配置回退，不宣称原生路径已验收。在线 LLM 需通过 `Reviewer` 插件接入，失败或未配置时自动切离线；离线复核未达 `0.85 + confirmed` 的高危 finding 降为 `note` 且不阻断。强混淆还原仍不完备，报告按 `recoveryQuality` 提示可能漏报。G7：`python -m scanner eval` 共 105 例（50 正例 / 55 反例），其中 93 例开发/回归 fixtures、12 例独立构造样例（非独立人工标注集），三项指标均达标；可用 `--dataset` 接入外部标注集。SaaS 形态的租户隔离与 OTel 未实现，CLI 默认源码不出机器。
