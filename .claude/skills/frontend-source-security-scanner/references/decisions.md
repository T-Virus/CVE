# 文档口径决策（实现与 v4.0 文档对齐）

本文件记录文档内部矛盾或无法直接落地之处所采用的实现口径，供评审与后续版本修订参考。

| 议题 | 文档冲突 | 本 Skill 口径 |
| --- | --- | --- |
| Finding 规则 ID | §12.1 / F.2 示例写 `hardcoded-aws-key`，附录 D.2 与规则库写 `aws-access-key` | 统一为 `aws-access-key`，示例以规则库为准 |
| `--out` 语义 | §13.1 写单文件 `report.sarif`，F.4 CI 模板写目录 | 统一为输出目录，文件名固定 `results.sarif` / `results.md` / `results.json` / `sbom.cdx.json` |
| §18 标题 OCSF | 目录标题写「OCSF 对齐」，正文只讲配置即代码 | 视为笔误；按配置即代码落地，优先级 `CLI > 环境变量 > .scanner.yml > 默认` |
| 暴露面因子 | §11.2 公式含暴露面，但 Finding 结构无字段 | 落地 `properties.exposure` 与 `properties.riskScore`，默认按类别（源码 1.0、依赖 0.3），可由 `risk.exposure` 覆盖 |
| 检测器开关与规则状态 | 文档只列四类检测器，未说明 `enabled` 与 experimental/deprecated/C 如何落到卡点 | `enabled` 按 `detectors.<config_key>`（`secrets`/`dangerousApi`/`endpoint`/`deps`）生效；`experimental`、`deprecated`、可判定性 C 只出 note 不卡点；`severity` 非法在 `load_rules()` 报错 |
| VEX `under_investigation` | §9.2 要求保持 suspected，早期实现降 note；后续描述未提置信度 | 重算 `confidence`，保持原级别/阻断状态并置 `aiVerdict=suspected`；不得写成降 note |
| 复核误报启发式与行内抑制 | 早期把 `scanner-ignore`、`example`/`placeholder` 等宽泛子串直接当误报信号 | 复核层移除该启发式；仅处置层按 `// scanner-ignore[CWE-xxx] 理由` 精确匹配，窗口为命中行及前 3 行 |
| AI 置信度公式与卡点 | 早期写「AI 改严重度」，公式中的 AI 项含义不清 | AI 不改命中事实与规则严重度；`confidence = 0.4×规则强度 + 0.3×标准严重度 + 0.3×AI 数值置信度`；低于阈值降 note，`≥0.85` 且 `confirmed` 才卡点 |
| 第三方 reviewer/detector 插件 | 插件默认 experimental，但未明确复核插件是否卡点 | 第三方 reviewer/detector 一律 note 且不卡点；在线复核失败切离线并标注一次，不中断扫描 |
| 插件路径与 URL 扫描 | 早期按进程 CWD 解析相对路径；URL 目标未说明插件行为 | 插件相对路径按扫描根目录解析且不得越界；URL 扫描跳过插件并在 `scan.notes` 给出 note |
| 审计追加语义 | 早期实现按次覆盖写，文档把审计日志列为待加固 | `audit.jsonl` 追加写，并按 `retentionDays` 清理过期记录；无 `--out` 或审计关闭时不写文件，只在 `scan.notes` 提示 |
| 基线过期时区 | `expiresAt` 早期按本地/未定义语义处理 | naive（无时区后缀）`expiresAt` 按 UTC 解释，过期即重报；带时区值照常解析 |
| 还原层策略 | 早期只覆盖简单 `sourcesContent` 与字符串解码 | 字符串/注释/正则字面量感知，避免误裁剪；SourceMap 支持 indexed、`sourceRoot`、`.min.js.map` 与 URL `sourceMappingURL`；混淆质量判定从低 |
| OWASP 2025 编号 | 早期沿用 2021 直觉映射，如 CWE-798→A02、CWE-95/79→A03；官方名称表未更新 | 按 2025 官方 CWE 归属修正：CWE-798→A07、CWE-547→A02、CWE-359→A01、CWE-95/79→A05、CWE-1321→A08、CWE-346→A07、CWE-425/540/200→A01、CWE-1104/1395→A03、CWE-16→A02、CWE-942→A02；供应链失效仍归 A03，官方名称表见 `references/standards.md` |
| SemVer / OSV / EPSS / 传递依赖 | 早期区间能力表述模糊，CVSS 与 EPSS 来源未定 | SemVer 支持 OR（`||`）、通配、连字符区间与预发布；OSV 优先 CVSS v4.0，仅 v3.1 时按官方 Base Score 公式算分；EPSS 从 `database_specific` 提取；yarn/pnpm 传递依赖按 `package.json` 判定 |
| SSVC 决策 | 早期只按严重度/暴露面输出 | SSVC decision 使用 EPSS 与 Exposure 分层，输出 `track/defer/act` |
| i18n 文案来源 | 早期只说 `--lang` 遵循 BCP-47，未说明英文文案来自哪里 | `en-US` 规则正文来自 `rules.yaml` 顶层 `i18n: { <rule-id>: { name, message, remediation, sarifEx } }`，报告层覆盖对应字段；`zh-CN` 保持原值；`ruleId` 与标准编号不翻译 |
| `skippedFiles` 字段 | 早期只在 `scan.stats` 中标注 | 报告 JSON 顶层 `stats.skippedFiles` 与 `scan.stats.skippedFiles` 同时存在且内容一致 |
| 配置 `baseline` / `vex` | 示例曾写死路径，契约未说明默认 | 两者默认 `null`（不启用）；配置优先级 `CLI > 环境变量 > .scanner.yml > 默认` 不变 |
| AST 差分测试 | §8.5 / D.6 / §15 要求 Rust tree-sitter 与 Python 差分一致 | 默认主路径为 `python-ast`；扩展构建后 `python -m scanner diff --rust --tree-sitter` 对 Rust/pyO3 tree-sitter、Python AST、vendored tree-sitter JavaScript grammar 与降级正则四路比对一致；`--rust`/`--tree-sitter` 模式 SARIF `properties.gateStatus.G5=passed`。扩展缺失时自动回退，`requireRust: true` 时退出码 4 |
| 误报率 / 漏报率 / 准确率阈值 | §15–§16 给出 <15% / <10% / ≥85%，要求标注评测集 | `python -m scanner eval` 对 93 例开发/回归 fixtures + 12 例独立构造样例（共 105 例，50 正例 / 55 反例）达标（0%/0%/100%），`eval.json` 分列 `independentSet`；数据集非独立人工标注集，支持 `--dataset` 接入外部标注集 |
| 离线复核与 CI 卡点 | §10.2 要求 `≥0.85 + confirmed` 才卡点；CI 模板示例使用 `--fail-on high` | 离线启发式下 B 类规则通常为 `suspected`，不参与阻断且报告级别降为 `note`；需在线/插件 reviewer 确认后才可能阻断。`--fail-on` 只对可阻断 finding 生效 |
| SourceMap 还原源 | §6 要求还原后源码进入检测层，但早期实现跳过危险 API 检测 | `sourcesContent` 还原源与明文源码走同一检测流水线，含危险 API、密钥与接口线索检测 |
| CVSS v4 评分 | §11.1 要求 v4.0 优先，早期固定为 7.5 | 按 FIRST 官方 CVSS v4.0 参考实现移植 MacroVector 查表与插值计算，源码见 `scanner/cvss4.py` |
| SBOM 哈希 | §5.3 / SLSA 溯源要求哈希可信 | lockfile SRI 必须能通过算法与长度校验才写入 CycloneDX `hashes`；`fake` 等占位值标为 `invalid-or-placeholder` 且不输出为 SHA 哈希 |
| `remediation` 结构 | §12.4 / F.5 要求五段式，早期规则为字符串 | 规则库升级为对象，代码兼容旧字符串；SARIF `properties.sarifEx` 与 Markdown 五段渲染 |
| SaaS 多租户 / OTel | §20 / §21 要求租户隔离、OTel 追踪 | CLI 形态默认源码不出机器；未实现 SaaS 租户隔离与 OTel，仅提供 SaaSBOM 与审计 JSONL |
| 性能预算 | §17 写 10MB 混淆 JS <5s（Rust 路径），G10 写 10MB <30s（Python） | Rust/pyO3 路径已实现（tree-sitter + Aho-Corasick 预筛 + 熵）；9.61MB 样本跑完 9 条 AST 规则实测 1.675s（<5s）。Python 路径仍按 G10 的 10MB <30s 单独验收，不因 Rust 达标而外推 |
