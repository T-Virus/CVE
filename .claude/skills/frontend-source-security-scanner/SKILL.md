---
name: frontend-source-security-scanner
description: 扫描前端源码与构建产物（明文、dist、混淆、SourceMap、URL），按 OWASP ASVS 4.0.3/5.0.0、CWE 5.1 与 Top 10 2025 输出 SARIF 2.1.0、Markdown、自包含 HTML、JSON 与 CycloneDX 1.6 SBOM；当用户以「源码扫描：<路径>」触发扫描，或要求前端安全扫描、密钥泄漏排查、危险 API/原型污染检测、依赖 CVE 与 SourceMap 泄漏检查、CI 安全卡点时使用。
---

# 前端源码安全扫描 AI Skill

依据《前端源码安全扫描 AI Skill 开发方案 v4.0》实现。以标准为规则基准、以源码还原为前置、以复核降误报为核心；仅做静态分析，不替代 DAST/IAST，不判定服务端越权。

## 触发规则（用户输入提示词）

当用户按 `源码扫描：<路径>` 下达指令时（中英文冒号均可，路径可带引号；例如 `源码扫描：./src`、`源码扫描: dist/`），按以下约定执行，无需再询问：

1. **取路径**：`<路径>` 为扫描目标，相对路径按**当前工作区根目录**解析（不是本 Skill 目录），URL（`http://` / `https://`）也可作为目标。没有路径或路径不明确时先向用户确认，不猜测。
2. **跑扫描**：在本 Skill 根目录执行，输出统一写入工作区 `docs/cve/`：

   ```bash
   python -m scanner scan "<解析后的目标路径>" \
     --report sarif,markdown,html,json,cyclonedx --sbom saasbom \
     --out ../../../docs/cve
   python -m scanner validate ../../../docs/cve/results.sarif
   ```

   用户明确要求 `--fail-on`、`--rust`、`--tree-sitter`、`--lang`、`--config` 等时才追加对应参数；否则按默认配置执行（默认不阻断，原生扩展按可用性回退）。
3. **回报**：从 `docs/cve/results.json` 汇总 finding 数、严重度分布与退出码含义，给出 `results.sarif` / `results.md` / `results.html` 路径，并转述报告中的“降级与提示”“能力边界与残余风险”。退出码 `1` 为确认可阻断的 finding，`2/3/4` 为工具/参数/依赖问题，不得当作漏洞。不修改源码，修复建议仅供人工确认。

## 快速开始

在本 Skill 根目录执行（Python 3.9+；核心依赖 PyYAML，`validate` 命令另需 `jsonschema`）：

```bash
python -m scanner scan ./src --report sarif,markdown,html --out ../../../docs/cve
python -m scanner scan ./dist --sourcemap --report sarif --out ../../../docs/cve --fail-on high
python -m scanner validate ../../../docs/cve/results.sarif
python -m scanner rules --verify
python -m scanner baseline --create --from ../../../docs/cve/results.json --out ../../../docs/cve/.scanner-baseline.json
python -m scanner scan ./dist --sbom saasbom --lang en-US --out ../../../docs/cve
python -m scanner feedback --false-positive aws-access-key --context prod-test --out ../../../docs/cve/context_deny_candidates.yml
python -m scanner scan ./src --rust --out ../../../docs/cve
python -m scanner scan ./src --tree-sitter --out ../../../docs/cve
python -m scanner diff ./src --rust --tree-sitter
python -m scanner eval --dataset ./independent-cases.jsonl --out ../../../docs/cve/independent-eval.json
```

以上示例统一输出到仓库根目录 `docs/cve/`（相对 Skill 根目录为 `../../../docs/cve`），输出目录由扫描器自动创建；既有 `scan-report/` 产物保留不动。

Rust/pyO3 扩展位于 `rust_ext/`，用 `python rust_ext/build.py` 构建（需要 Rust 工具链，产物 `scanner_rust_ext.pyd`/`.so` 随 Skill 目录加载；`rust_ext/target/` 构建缓存不入库，本地构建时由 cargo 重新生成）；`--rust` 或 `engine.rust: true` 启用原生 tree-sitter JavaScript 匹配器，缺失时自动回退。`--tree-sitter` 走 `vendor/` 中的 Python tree-sitter grammar；两者均不可用时回退 Python 结构化 AST。`engine.requireRust: true` 时若扩展不可用，按退出码 4 报错而不静默降级。注意：随库分发的 `scanner_rust_ext.pyd` 与 `vendor/` wheel 均为 CPython 3.12 + Windows x64（cp312-win_amd64）构建，其他 Python 小版本或操作系统上这两条原生路径会自动回退到 Python AST 主路径；需要原生路径时在目标环境本地重建扩展或重装对应平台的 tree-sitter wheel。

退出码：`0` 无达标 finding；`1` 存在达到 `--fail-on` 阈值**且复核确认可阻断**的 finding；`2` 扫描异常（含 URL 不可达）；`3` 参数错误；`4` 依赖缺失且未允许降级（含 `validate` 命令缺 `jsonschema`）。CI 必须区分 `1`（真漏洞）与 `2/3/4`（工具问题）。未配置 `--fail-on` / `report.failOn` 时只生成报告、不按严重度阻断（退出码 `0`），报告中会显式提示该状态。离线复核下未达到 `0.85 + confirmed` 的高危 finding 会降为 `note` 且不参与阻断，报告中同样显式提示。

## 执行流程

按顺序执行，每一步的产物进入下一步：

1. **识别输入形态**：目录/文件（源码、dist、`.map`）或 URL。URL 需要网络权限；不可达时按退出码 `2` 报错，不静默跳过。URL 扫描不加载任何插件，并在 `scan.notes` 给出说明。
2. **还原层**：有 `.map` 时读取 `sourcesContent` 反解原始源码，支持 indexed/sourceRoot/`.min.js.map` 与产物中的 URL `sourceMappingURL`；压缩产物做 beautify；混淆代码做字符串解码与 `_0x` 查表展开，字符串/注释/正则字面量均做感知处理，避免误裁剪。明文源码跳过还原。每条源码打 `recoveryQuality`（1.0 完整、0.6–0.9 部分、<0.6 高混淆；不确定时从低判定），强混淆残余风险随报告提示。
3. **检测层**：按 `detectors.<config_key>.enabled`（`secrets`/`dangerousApi`/`endpoint`/`deps`）运行四类检测器；`experimental`、`deprecated` 与可判定性 C 的规则只出 note 不卡点，`severity` 非法在加载时直接报错。每条 finding 必须挂 CWE、OWASP 2025 官方分类编号，以及 ASVS 4.0.3 与 5.0.0 双版本编号（`standards.asvs` / `standards.asvs5`）。标准映射只从 `scanner/rules.yaml` 读取，检测器不得自建编号。依赖 CVE 用精选离线库 `scanner/cve_db.json`（条目经 OSV/GHSA 与 NVD 核实，每条带 `source` 溯源字段；不承诺全量 CVE 覆盖）；需要完整覆盖时配置 `detectors.deps.cvePlugin: osv` 启用内置 OSV 在线数据源（或加 `--online-cve`），或接入自建 `CveSource` 插件。
4. **复核层**：默认 `--ai offline` 启发式复核，按可达性/可利用性输出 `confirmed`、`suspected`、`false_positive`；复核层不再用 `scanner-ignore` 或宽泛子串直接判误报。`confidence = 0.4×规则强度 + 0.3×标准严重度 + 0.3×AI 数值置信度`，低于阈值（默认 `0.5`）降为 note 且不卡点，`confidence ≥ 0.85` 且 `confirmed` 才参与阻断；因复核未达该门槛而不阻断的 finding，报告级别同步降为 `note` 并标记 `properties.blocks=false`，避免 `error` 与退出码 0 互相矛盾。在线 LLM 通过 `Reviewer` 插件接入，可用 `SCANNER_AI_MODEL` 锁定模型版本；在线复核失败自动切离线并标注（只标注一次），不中断。第三方 reviewer/detector 插件一律 note 且不卡点。送审片段默认脱敏并做指令定界，AI 只改判定、置信度、报告级别与阻断状态，不改规则命中事实与严重度。
5. **处置与风险层**：应用精确行内抑制 `// scanner-ignore[CWE-xxx] 理由`（仅命中行及前 3 行）、`.scanner-baseline.json` 已接受风险（naive `expiresAt` 按 UTC 处理，过期后自动重报）与 VEX（`not_affected` 降 note、`fixed` 关闭、`under_investigation` 重算 `confidence` 但保持原级别/阻断状态并置 `suspected`、`affected` 保持）。随后计算 `riskScore = CVSS × 可利用性 × 暴露面`（`exposure` 默认源码 1.0 / 依赖 0.3，可配置）与 SSVC `track/defer/act`（决策以 EPSS 与 Exposure 分层），并按 SLA（Critical 24h / High 72h / Medium 14d / Low 下个迭代）标记超期。
6. **报告层**：输出 SARIF 2.1.0（默认）+ Markdown + 自包含 HTML（`results.html`，含执行摘要、按严重度与风险排序的问题清单、左侧扫描目录树（按文件回显风险、分级计数）、右侧级别 Tab 与搜索工具栏；仅在选中具体文件时显示发现详情，并隐藏执行摘要、降级提示与能力边界；支持分布表筛选与重置、可排序问题清单、搜索命中高亮、键盘 j/k 逐条浏览，顶栏、左侧文件树与底栏固定，左右滚动互不联动；内联样式并适配 A4 打印）+ JSON + CycloneDX 1.6 SBOM（ECMA-424；`--sbom cyclonedx-1.5` 为兼容别名，可加 `--sbom saasbom`）；修复建议按 SARIF-EX 五段式输出在 `properties.sarifEx`。`--lang en-US` 从 `rules.yaml` 的 `i18n` 映射本地化规则正文（`name`/`message`/`remediation`/`sarifEx`），`zh-CN` 保持原值。报告头部记录规则库版本/哈希、扫描时间、还原质量、引擎模式、语言（BCP-47）与标准版本；另写 `audit.jsonl`（操作者、时间戳、留存天数，不含源码；追加写并按 `retentionDays` 清理；无 `--out` 时不写文件并在 `scan.notes` 提示）。PII 证据默认脱敏，资源超限文件跳过并在顶层 `stats.skippedFiles` 与 `scan.stats.skippedFiles` 同步标注。

## 使用约束

- 不自动修改代码；修复建议仅供人工确认后执行。
- 不宣称合规认证；只提供可溯源证据链。
- 不把「扫描未报」解释为「没有漏洞」；强混淆还原不完备、0-day 与服务端逻辑不在静态分析范围，这些残余风险在报告中标注。
- 规则库用 `scanner/rules.manifest.json` 做完整性校验；规则变更必须更新 manifest 并跑全量回归。
- 默认使用 Python 结构化 AST 主路径（`engine: python-ast`），与降级正则路径的差分用 `python -m scanner diff <target>` 验证；`--rust` 启用已构建的 Rust/pyO3 tree-sitter 匹配器（`engine: rust`），`--tree-sitter` 启用 Python grammar 路径。`diff` 只比对 dangerousApi（AST 类规则）在各引擎的命中——secrets/endpoint/deps 检测器没有多引擎实现，不参与差分。G5 的通过依据 `python -m scanner diff --rust --tree-sitter` 四路差分一致（`engine: rust` 或 `tree-sitter` 时 SARIF 标 `gateStatus.G5=passed`）。无 LLM 时复核降级为离线启发式并在报告中标注。G7 的 `python -m scanner eval` 包含开发/回归 fixtures 与独立构造样例，但不是独立人工标注集，不得当作真实场景准确率承诺；可用 `--dataset` 接入外部标注集。

## 能力与责任边界（SAF-T 2.1 / 责任共担）

- 主能力：SAST、SCA（依赖 CVE）、Secret 检测；部分覆盖：IaC / 构建配置；不覆盖：DAST、IAST、服务端 API 越权、许可证合规。不宣称合规认证或全覆盖。
- 提供方负责：规则库准确性与更新、引擎行为、完整性校验（`rules.manifest.json` 哈希与规则元数据）以及 SaaS 平台自身安全。
- 使用方负责：源码与产物扫描范围配置、误报抑制与基线维护、VEX 声明与修复决策、CI `--fail-on` 阈值。
- 威胁建模、信任边界、STRIDE 与 AI 自身安全缓解见 `references/threat-model.md`。

## 扩展、反馈与治理

- 五个扩展点（`Detector`、`Reporter`、`CveSource`、`Recover`、`Reviewer`）已接入运行时；第三方插件必须显式配置路径，相对路径按扫描根目录解析且不得越界，默认要求 HMAC-SHA256 签名（密钥 `SCANNER_PLUGIN_KEY`，签名文件 `<插件>.sig`）。第三方 reviewer/detector 结果强制 note 且不卡点；URL 扫描跳过插件并给出 note。
- 用户标记误报可用 `scanner feedback --false-positive <rule-id> --context <token>` 生成 `context_deny` 候选 YAML，经人工确认后并入规则库。
- 报告语言用 `--lang zh-CN|en-US`（BCP-47），规则 ID 不翻译；规则文案与逻辑分离在 `rules.yaml`。
- 文档内部矛盾采用的实现口径见 `references/decisions.md`；里程碑 G1–G10 的验证命令与未达标项见 `references/stage-gate.md`。

## 资源

- `scanner/` — 可执行扫描器（CLI、还原、检测器、复核、处置、报告、SBOM）。
- `rust_ext/` — 可选 Rust/pyO3 扩展（tree-sitter JavaScript + Aho-Corasick 预筛 + Shannon 熵），`python rust_ext/build.py` 构建。
- `references/standards.md` — 标准映射、规则元模型与生命周期、自动化可判定性分级。
- `references/contracts.md` — 插件接口、Finding 结构、退出码、配置契约与人工验证建议。
- `references/threat-model.md` — DFD / 信任边界 / STRIDE / 攻击树 / AI RMF 与缓解映射（设计 §4、§10.5、附录 E）。
- `references/decisions.md` — 文档矛盾的实现口径；`references/stage-gate.md` — G1–G10 验证清单。
- `assets/.scanner.yml.example` — 配置即代码模板（优先级：CLI > 环境变量 > 配置文件 > 默认值）。
- `assets/vex.example.json`、`assets/ci-templates.md` — VEX 声明与 CI 集成示例。
- `tests/` — 正例/误报 fixtures 与回归测试；规则改动后必须运行 `python -m unittest discover -s tests`。
