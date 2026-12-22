# Stage-Gate 检查清单（设计 §22）

每阶段退出准则未达标不进入下一阶段。以下命令均在 Skill 根目录执行。

| Gate | 里程碑 | 退出准则 | 验证命令 |
| --- | --- | --- | --- |
| G1 | SKILL.md + 骨架 + CLI | CLI 可运行，退出码 0/1/2/3/4 可区分 | `python -m scanner --help`；`python -m unittest discover -s tests` |
| G2 | 还原层 | 明文 / SourceMap（indexed、`sourceRoot`、`.min.js.map`、URL `sourceMappingURL`）/ 混淆双形态进入同一流水线；字符串/注释/正则字面量感知还原，`recoveryQuality` 从低判定 | `python -m unittest discover -s tests` |
| G3 | 四类检测器 + 规则库 | 22 条规则三套标准编号齐全且 OWASP 2025 编号按官方 CWE 归属；逐规则正反例 ≥2+2；`enabled` 按 `config_key` 生效，非法 `severity` 加载失败 | `python -m scanner rules --verify`；`python -m unittest discover -s tests` |
| G4 | 报告 | SARIF 2.1.0 通过官方 schema 校验，五套输出齐全，sarifEx 五段式存在 | `python -m scanner validate ../../../docs/cve/results.sarif`；`python -m unittest discover -s tests` |
| G5 | AST 差分 | 主路径与降级路径差分一致 | **四路差分达标**：先 `python rust_ext/build.py` 构建扩展，`python -m scanner diff --rust --tree-sitter` 对 Rust/pyO3 tree-sitter、Python AST、vendored tree-sitter JavaScript grammar 与降级正则比对一致；`--rust` 输出 `engine: rust`，`--tree-sitter` 输出 `engine: tree-sitter`，两者 SARIF `properties.gateStatus.G5=passed`。未构建扩展时仅 Python 路径可比，不宣称原生路径通过 |
| G6 | 依赖 CVE | SemVer 支持 OR / 通配 / 连字符 / 预发布；离线库 + OSV 双路径，OSV CVSS v4 优先且 v3.1 按公式算分，EPSS 从 `database_specific` 提取；yarn/pnpm 传递依赖按 `package.json` 判定 | `python -m unittest discover -s tests` |
| G7 | AI 复核 | 误报率 <15%、漏报率 <10%、AI 准确率 ≥85%，且必须有标注评测集 | **达标（限定数据集）**：`python -m scanner eval` 对 93 例开发/回归 fixtures + 12 例独立构造样例（共 105 例，50 正例 / 55 反例）评测，整体误报率 0%、漏报率 0%、准确率 100%；`eval.json` 分列 `independentSet` 指标，并标明非独立人工标注集。`--dataset <cases.jsonl>` 可接入使用方自有标注集 |
| G8 | 生命周期 + 基线 + 回归 | experimental/deprecated/C 只出 note；精确行内抑制（命中行及前 3 行）；基线 naive `expiresAt` 按 UTC 且过期重报；VEX `under_investigation` 重算 `confidence` 并保持原级别/阻断；`0.85 + confirmed` 才卡点；全量回归通过 | `python -m unittest discover -s tests` |
| G9 | SBOM + VEX + 风险 | SBOM 可解析，VEX 四状态，SSVC 以 EPSS 与 Exposure 分层，SLA 超期提示 | `python -m unittest discover -s tests` |
| G10 | CI + 性能 + 报告语义 | 10MB <30s（Python）；资源超限跳过并在 `stats.skippedFiles` 与 `scan.stats.skippedFiles` 同步标注；`--lang en-US` 从 `rules.yaml` 的 `i18n` 本地化正文；插件相对路径按扫描根、URL 扫描跳过插件；`audit.jsonl` 追加写并按 `retentionDays` 清理，无 `--out` 给出 note | `python -m unittest discover -s tests` |

## 已修复并回归（本次修订）

以下条目已完成修复并纳入回归范围，验证命令统一为 `python -m unittest discover -s tests`；规则编号另需 `python -m scanner rules --verify`：

- 检测器 `enabled` 按 `config_key` 生效；experimental/deprecated/C 规则只出 note；非法 `severity` 在加载时报错。
- 复核层移除 `scanner-ignore`/宽泛子串误报启发式；行内抑制改为精确格式与固定窗口；第三方 reviewer/detector 一律 note；在线失败切离线；AI 数值置信度参与 `0.4/0.3/0.3`，`0.85 + confirmed` 才卡点。
- 基线 naive `expiresAt` 按 UTC；VEX `under_investigation` 重算 `confidence` 且保持原级别/阻断状态。
- 插件相对路径按扫描根目录解析；URL 扫描跳过插件并给出 note。
- `audit.jsonl` 追加写并按 `retentionDays` 清理；无 `--out` 时给出 note。
- 还原层正则感知；SourceMap 支持 indexed/`sourceRoot`/`.min.js.map`/URL `sourceMappingURL`；混淆质量判定更保守。
- OWASP Top 10 2025 编号按官方 CWE 归属修正，官方名称表更新。
- SemVer OR/通配/连字符/预发布；OSV CVSS v4 优先、v3.1 公式算分、EPSS 从 `database_specific` 提取；yarn/pnpm 传递依赖按 `package.json` 判定。
- SSVC 使用 EPSS 与 Exposure 分层；`--lang en-US` 本地化规则正文；`skippedFiles` 双路径一致；配置契约补充默认 `null` 的 `baseline`/`vex`。
- AST 主路径：字面量感知的 Python 结构化匹配器与降级正则路径在全部 fixtures 上差分一致，`python -m scanner diff <target>` 可复现；扫描报告标记 `engine: python-ast`。
- Rust/pyO3 扩展：tree-sitter JavaScript + Aho-Corasick 预筛 + Shannon 熵，`python rust_ext/build.py` 构建；`--rust` 扫描标记 `engine: rust`，`python -m scanner diff --rust --tree-sitter` 四路差分一致并纳入回归。
- G7 开发/回归评测：`python -m scanner eval` 输出 93 例开发/回归 fixtures 加 12 例独立构造样例（共 105 例）的三项指标与逐例明细，当前误报率 0%、漏报率 0%、准确率 100%；`eval.json` 明确标注 `independentHumanLabeled: false`。
- CWE-1321 映射口径写入规则元数据 `mapping_note` 并进入清单哈希与 `mapping:derived` 标签；SARIF 通过 `python -m scanner validate` 使用官方 Draft-07 schema 校验。
- SourceMap 还原源纳入危险 API 检测；OSV CVSS v4 向量按 FIRST 官方 MacroVector 算法评分；ASVS `helpUri` 按章节映射；中文 SARIF `message.text` 不再退化为 ruleId。
- 行内抑制必须是 `// scanner-ignore[CWE-xxx] 理由` 行注释；lockfile SRI 校验失败时 SBOM 不输出伪造 SHA 哈希；URL 扫描跳过所有插件；未知 `--report` 返回退出码 3。
- 离线复核未达 `0.85 + confirmed` 的高危 finding 降为 `note` 且不阻断，报告中给出明确 note；`--fail-on` 仅对可阻断 finding 生效。

受限项：Rust/pyO3 扩展已构建并通过四路差分；未构建扩展时 G5 的“通过”仅指 Python AST、tree-sitter grammar 与降级正则三路语法差分，不代表原生路径已验收。G7 的独立样例集为构造样例，非独立人工标注集，100% 不外推为真实场景质量承诺。`python -m scanner eval --dataset <cases.jsonl>` 提供接入外部标注集的入口。
