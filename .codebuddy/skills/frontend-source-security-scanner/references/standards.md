# 标准映射与规则治理速查

## 标准角色

| 标准 | 版本 | 角色 |
| --- | --- | --- |
| OWASP ASVS | 4.0.3 + 5.0.0 | 验证需求基准，决定“该不该报”；规则同时保留旧版 `asvs` 与当前版 `asvs5` 编号 |
| OWASP Top 10 | 2025 | 风险分类标签；供应链失效归入 A03（Software Supply Chain Failures） |
| CWE | 5.1 | 弱点唯一编号，每条规则必挂 |
| SARIF | 2.1.0 | 报告输出，taxa 挂 CWE / OWASP / ASVS 两版编号 |
| CycloneDX | 1.6（ECMA-424） | SBOM 输出；1.7 已发布但未作为默认输出 |
| NIST SSDF | SP 800-218 | 开发过程安全实践 |
| NIST AI RMF | 1.0 | AI 复核层治理 |
| CSAF/VEX | 2.0 | 漏洞可利用性处置声明 |

标准编号单点维护：`scanner/rules.yaml` 存每条规则的 CWE、OWASP、ASVS 4.0.3 与 ASVS 5.0.0 编号，共用映射（严重度到 SARIF level、置信度公式、CWE 默认 CVSS、taxa URL）只在 `scanner/standards.py` 中定义。检测器不得自建编号。

ASVS 5.0.0 于 2025-05 发布，重排为 17 章并重新编号；`asvs` 保留 4.0.3 旧编号用于兼容历史基线与报告，`asvs5` 为当前编号，SARIF taxa ID 前缀分别为 `Vx.y` 与 `ASVS5:Vx.y`，helpUri 分别锁定 `v4.0.3` / `v5.0.0` tag。新增规则必须同时填写两组编号，`load_rules()` 缺任一即拒绝加载。

## OWASP Top 10 2025 官方名称

| 编号 | 官方名称 |
| --- | --- |
| A01:2025 | Broken Access Control |
| A02:2025 | Security Misconfiguration |
| A03:2025 | Software Supply Chain Failures |
| A04:2025 | Cryptographic Failures |
| A05:2025 | Injection |
| A06:2025 | Insecure Design |
| A07:2025 | Authentication Failures |
| A08:2025 | Software or Data Integrity Failures |
| A09:2025 | Security Logging & Alerting Failures |
| A10:2025 | Mishandling of Exceptional Conditions |

不再沿用 2021 的 “Identification and Authentication Failures” / “Vulnerable and Outdated Components” 等旧名称。规则里的 `owasp2025` 编号按官方 CWE 归属修正：

| CWE | OWASP 2025 |
| --- | --- |
| CWE-798 | A07:2025 |
| CWE-547 | A02:2025 |
| CWE-359 | A01:2025 |
| CWE-95 / CWE-79 | A05:2025 |
| CWE-1321 | A08:2025 |
| CWE-346 | A07:2025 |
| CWE-425 / CWE-540 / CWE-200 | A01:2025 |
| CWE-1104 / CWE-1395 | A03:2025 |
| CWE-16 | A02:2025 |
| CWE-942 | A02:2025 |

供应链失效仍归 A03；不得把 A03 写成 2021 的“易受攻击和过时的组件”名称。CWE-1321 未列入 OWASP Top 10 2025 官方映射清单；此处 A08 是依据其子弱点 CWE-915（动态确定对象属性修改不当，官方列入 A08）的派生归类，规则 `proto-write` 已用 `mapping_note` 标记，仅供排序参考，不宣称官方直接映射。

## 规则元模型

`id`（小写短横线，全局唯一且废弃后不复用）、`version`（SemVer）、`status`（stable / experimental / deprecated）、`severity`、`type`（regex / entropy / ast / cpe-version）、`category`、`automatable`（A/B/C）、`confidence_base`、`standards`（cwe / owasp2025 / asvs / asvs5）、`context_deny`、`remediation`、`references`。缺任一标准编号时 `load_rules()` 直接拒绝加载；`severity` 不属于 `info/low/medium/high/critical` 时同样加载报错。

生命周期：`experimental → stable → deprecated`；回归失败回退到 experimental。实验态、废弃态与可判定性 C 的规则只出 note，不参与 `--fail-on`。废弃态保留编号不复用。检测器启停按 `config_key` 对应 `detectors.<config_key>.enabled`（`secrets`/`dangerousApi`/`endpoint`/`deps`）生效。

## 自动化可判定性

| 级别 | 含义 | 处理方式 |
| --- | --- | --- |
| A | 命中即漏洞，误报极低 | 可直接 confirmed，满足卡点条件时参与阻断 |
| B | 需上下文判定 | AI/启发式复核，置信度校准 |
| C | 静态无法定论 | 只出 suspected/note，永不卡点 |

## 置信度与卡点

`confidence = 0.4 × 规则强度 + 0.3 × 标准严重度 + 0.3 × AI 数值置信度`。AI 数值置信度来自 reviewer 返回的置信度字段，参与公式计算；AI 不改命中事实与规则严重度。低于 `review.confidenceThreshold`（默认 0.5）降为 note；达到 0.85 且 AI 判定为 `confirmed`，才作为 CI 阻断候选。复核层不再用 `scanner-ignore` 或宽泛子串做误报启发式推断。严重度到 SARIF level：critical/high → error，medium → warning，low → note，info → none。

CVSS 双轨：依赖 CVE 官方有 v4.0 用 v4.0，否则 v3.1；仅 v3.1 时按官方 Base Score 公式算分；EPSS 从 OSV `database_specific` 提取并写入 `properties.epss`。SemVer 区间支持 OR（`||`）、通配（`*`/`x`）、连字符区间与预发布版本比较；yarn/pnpm 传递依赖按 `package.json` 声明可达性判定。无 CVE 按 CWE 默认映射。

最终风险 `riskScore = CVSS × 可利用性 × 暴露面`，暴露面默认源码 1.0 / 依赖 0.3，可由 `risk.exposure` 覆盖；SSVC decision 以 EPSS 与 Exposure 分层输出 `track/defer/act`。SLA：Critical 24h / High 72h / Medium 14d / Low 下个迭代，超期在报告中升级提示。

## 模式语言约定

- 内联 `(?i)` 统一剥离，编译期转 `re.IGNORECASE`。
- YAML 双引号内词边界写 `\\b`，单测覆盖边界命中。
- 每条规则附正例/反例各 ≥2，进 `tests/fixtures/rules/<id>/{positive,negative}/`；回归测试逐条校验。
- 修复建议采用 SARIF-EX 五段式（问题/风险/前后代码/验证/标准），输出在 `properties.sarifEx`，兼容旧字符串写法。
- 禁止嵌套量词等灾难性回溯模式，`load_rules()` 做静态检查。
- 不使用 PCRE 专有语法。

## 能力边界（SAF-T 2.1）

SAST / SCA / Secret Detection 为主能力；前端构建配置（IaC）为部分；DAST、IAST、服务端 API 安全、许可证合规不覆盖。扫描未报不等于无漏洞；强混淆还原不完备、0-day 与服务端逻辑存在残余风险，按 `recoveryQuality` 在报告中提示。
