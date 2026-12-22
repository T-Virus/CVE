# 前端源码安全扫描 AI Skill 交付包

依据《前端源码安全扫描 AI Skill 开发方案 v4.0》实现的项目级 Skill。静态分析前端源码与构建产物（明文、`dist`、混淆、SourceMap、URL），按 OWASP Top 10 2025、CWE 5.1、ASVS 4.0.3 / 5.0.0 双版本映射，输出 SARIF 2.1.0、Markdown、自包含 HTML、JSON、CycloneDX 1.6 SBOM 与 SaaSBOM。

仅做静态分析：不替代 DAST/IAST，不判定服务端越权，不宣称合规认证，不把「扫描未报」解释为「没有漏洞」。

## 提示词触发

- 触发语：`源码扫描：<路径>`（也接受英文冒号 `源码扫描: <路径>`；路径可带引号、可为 URL）。
- 行为：`<路径>` 按工作区根目录解析为扫描目标，Skill 以全量报告（SARIF/Markdown/HTML/JSON/CycloneDX + SaaSBOM）输出到 `docs/cve/` 并做 SARIF 校验；未指定额外参数时不阻断、原生引擎按可用性回退。缺少路径时先向用户确认。
- 回报：finding 数与严重度分布、报告路径、退出码含义（`1` 为确认可阻断漏洞，`2/3/4` 为工具问题），并转述报告的降级提示与能力边界。
- 详细约定见 `.codebuddy/skills/frontend-source-security-scanner/SKILL.md` 的“触发规则（用户输入提示词）”。

## 目录结构

- `.codebuddy/skills/frontend-source-security-scanner/`
  - `scanner/`：CLI、还原层、四类检测器（secrets / dangerousApi / endpoint / deps）、离线复核、处置与风险定级、报告、SBOM、审计、规则库与插件加载。
  - `rust_ext/`：可选 Rust/pyO3 tree-sitter 匹配器（`scanner_rust_ext.pyd` 已构建；`target/` 构建缓存不入库，`python rust_ext/build.py` 可重建）。
  - `vendor/`：vendored tree-sitter JavaScript grammar（pybind 为 cp312-win_amd64，其他平台自动回退 Python AST）。
  - `references/`、`assets/`：标准映射、接口契约、威胁建模、决策口径、Stage-Gate、配置/VEX/CI 模板。
  - `tests/fixtures/`：`vulnerable/`（含漏洞样例，20 条 finding；依赖 lodash 4.17.20 / minimist 1.2.5）、`cleaned/`（同一应用修复后版本，应零命中）、`safe/`、混淆与 SourceMap 样例、逐规则正/反例及独立样例。
- `.codebuddy/skills/`（仓库级）：除扫描器外还包含 4 个前端工作流 Skill（`requirement-implementation` / `change-implementation` / `frontend-development-standards` / `commit-convention`）与共享脚本、`projects.json` / `project-profile.md` 本地配置。
- `docs/cve/`：当前扫描输出目录，由扫描器自动创建：`results.sarif`、`results.md`、`results.html`、`results.json`、`sbom.cdx.json`、`saasbom.cdx.json`、`audit.jsonl`、`eval.json`。
- `mcp-server/`：工具无关的标准 MCP Server（stdio / JSON-RPC 2.0），把 4 个前端工作流 Skill 与安全扫描 Skill 暴露为 tools / resources / prompts；接入方式见 `mcp-server/README.md`，不使用 CodeBuddy 前缀或命中日志。

## 重新生成报告

在 Skill 根目录执行（Python 3.9+；核心依赖 PyYAML，`validate` 另需 `jsonschema`）：

```bash
python -m scanner scan tests/fixtures/vulnerable \
  --report sarif,markdown,html,json,cyclonedx \
  --sbom saasbom \
  --rust --tree-sitter \
  --out ../../../docs/cve
python -m scanner diff tests/fixtures/vulnerable --rust --tree-sitter
python -m scanner eval --out ../../../docs/cve/eval.json
python -m scanner eval --dataset tests/fixtures/independent/cases.jsonl
```

`audit.jsonl` 为追加写；若要保持「单次扫描证据」，重新生成前先清空该文件。未配置 `--fail-on` / `report.failOn` 时只生成报告、不按严重度阻断（退出码 0），报告中会显式提示。离线复核下未达到 `confirmed + confidence >= 0.85` 的高危 finding 降为 `note` 且不参与阻断，报告同样显式提示；需要阻断时接入在线/插件 reviewer。

## 当前验证状态

```bash
cd .codebuddy/skills/frontend-source-security-scanner
python -m unittest discover -s tests        # 85 项通过
python -m scanner rules --verify            # 规则库 manifest 校验通过
python -m scanner validate ../../../docs/cve/results.sarif   # SARIF 2.1.0 校验通过
python -m scanner diff tests/fixtures/vulnerable --rust --tree-sitter  # 四路差分一致
python -m scanner eval                      # 105 例，误报率/漏报率 0%，准确率 100%
```

工作流 Skills 校验（仓库根执行）：

```bash
node .codebuddy/skills/scripts/validate-skills.mjs      # 0 错误 / 0 警告
node .codebuddy/skills/scripts/test-skill-scripts.mjs   # 全部通过
```

MCP Server 独立校验：`cd mcp-server && npm test`（22 项端到端测试通过，含真实扫描与 SARIF 校验）；工具/资源/提示词数量以 `mcp-server/README.md` 为准。

- G5：Rust/pyO3 tree-sitter、Python 结构化 AST、vendored tree-sitter grammar、降级正则四路差分一致；原生路径启用时 SARIF 标 `properties.gateStatus.G5=passed`。扩展缺失时按配置回退 Python 路径，`engine.requireRust: true` 则退出码 4，不静默降级。
- G7：`eval.json` 包含开发/回归 fixtures 与独立构造样例，**不是独立人工标注集**；100% 不外推为真实场景准确率，可用 `eval --dataset` 接入外部标注集。
- 依赖 CVE 的离线库为 18 条经核实精选集（OSV/GHSA 范围 + NVD 分数，条目含 `source` 溯源），未命中不等于无 CVE；完整覆盖用 `detectors.deps.cvePlugin: osv` 或 `--online-cve` 接入在线 OSV。
- 示例 lockfile 的 integrity 为占位值，SBOM 标 `scanner:hashStatus=invalid-or-placeholder`，不作为完整性证据。

## 报告中的降级与提示

`docs/cve/results.md` 与自包含 HTML 的“降级与提示”章节来自 `scan.notes`，当前口径包括：原生扩展启用/回退状态、未配置 `--fail-on` 的非阻断状态、高危 finding 因离线复核未达门槛而降级、CWE 派生归类的说明，以及实际触发的文件跳过、插件降级、URL 插件跳过、审计未写、CVE 源不可用等提示。高混淆（`recoveryQuality < 0.6`）时另有“结果仅供参考、可能漏报”的单独告警。

## 报告中的能力边界与残余风险

Markdown / HTML 两种报告（含中英双语）与 SKILL.md 保持同一口径：

- 主能力：SAST / SCA（依赖 CVE）/ Secret 检测；SCA 离线库为经核实的精选集，未命中不等于无 CVE（完整覆盖可接入 OSV 在线源）；部分覆盖 IaC / 前端构建配置；不覆盖 DAST、IAST、服务端 API 越权与许可证合规。
- 引擎状态：原生路径启用时说明四路差分通过（G5）；回退路径明确标注 G5 受限。AI 复核评测集由开发/回归 fixtures 与独立构造样例组成，非独立人工标注集；量化指标以 `python -m scanner eval` 为准（G7），不外推为真实场景准确率。
- 残余风险：强混淆还原不完备、0-day 与服务端逻辑不在静态分析范围；扫描未报不等于无漏洞。
