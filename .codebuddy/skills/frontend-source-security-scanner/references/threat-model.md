# 威胁建模与缓解映射（设计 §4 / §10.5 / 附录 E）

本文件描述扫描器自身的攻击面，不替代对被测前端应用的威胁建模。仅做静态分析，不判定服务端越权。

## 1. 数据流（DFD）与信任边界

| 阶段 | 数据敏感级 | 处理 | 信任边界 |
| --- | --- | --- | --- |
| 输入采集 | 高（源码/凭证/构建产物） | 本地临时目录或 SaaS TLS 传输；扫描后清理；URL 扫描不加载插件并给出 note | 边界①：外部输入 → 扫描器（恶意构造文件、超大文件、截断 SourceMap） |
| 还原层 | 高 | 内存优先，`sourcesContent` 反解、beautify、字符串解码；支持 indexed/`sourceRoot`/`.min.js.map`/URL `sourceMappingURL`；字符串/注释/正则字面量感知，`recoveryQuality` 从低判定 | 边界①内：不信任还原结果，强混淆残余风险随报告提示 |
| 检测层 | 中 | 不落盘原文；规则命中只留证据片段；`enabled` 按 `config_key` 生效；experimental/deprecated/C 只出 note | 边界①内：规则库经 manifest 校验，检测器不得自建标准编号，非法 `severity` 加载失败 |
| AI 复核 | 中 | 默认离线；在线仅传命中片段 ± N 行并脱敏/定界；在线失败切离线并标注；第三方 reviewer/detector 只出 note 且不卡点 | 边界②：扫描器 → LLM（源码外发、提示注入、模型供应链） |
| 处置与风险 | 中 | 精确行内抑制、基线、VEX、风险/SSVC；基线 naive `expiresAt` 按 UTC；VEX `under_investigation` 重算 `confidence` 但保持原级别/阻断 | 边界①内：抑制声明与 VEX 需人工维护，误判可能导致漏报 |
| 报告/SBOM/审计 | 中 | 输出目录；PII/密钥默认脱敏；`audit.jsonl` 追加写并按 `retentionDays` 清理；无 `--out` 只给 note 不写文件 | 边界③：扫描器 → 使用者/CI（报告二次泄露、误读为合规证明） |

## 2. STRIDE（扫描器自身）

| 威胁 | 场景 | 现有缓解 | 待加固 |
| --- | --- | --- | --- |
| Spoofing | 恶意插件伪装内置检测器 | `register(..., builtin=False)` 默认 experimental；显式配置路径，相对路径按扫描根目录解析且不得越界；默认 HMAC-SHA256 签名；第三方 reviewer/detector 一律 note 且不卡点；URL 扫描跳过插件 | 签名密钥分发流程与插件审计台账 |
| Tampering | 规则库被篡改 | `rules.manifest.json` 记录文件与逐规则哈希，`--verify` / `--verify-rules`；非法 `severity` 加载即失败 | 构建期 SLSA provenance |
| Repudiation | 基线/VEX 变更无追溯 | `create_baseline` 写入 owner、createdAt、expiresAt；`audit.jsonl` 追加写并按 `retentionDays` 清理过期记录 | 基线/VEX 变更的不可抵赖签名 |
| Information Disclosure | 送审片段泄露凭证、报告泄露 PII | `redact()` 脱敏；`prepare_context()` 指令定界；offline 默认 | SaaS 数据不训练声明与租户隔离 |
| Denial of Service | 超大文件、ReDoS、截断 `.map` | `maxFileSizeBytes`、规则 ReDoS 静态检查、单检测器异常降级 | 单文件 30s 超时与 `skipped: resource limit` 标注 |
| Elevation of Privilege | 多租户越权访问扫描结果 | CLI 默认源码不出机器 | SaaS API Key 分级与最小权限；租户隔离未实现 |

## 3. 攻击树：获取生产凭证（叶子 → 规则）

```
获取生产凭证
├─ 直接提取前端硬编码凭证 ─────────→ aws-access-key / private-key / generic-api-key
├─ 反解 SourceMap 获取源码中的凭证 ─→ sourcemap-exposed + sourcesContent 还原
├─ XSS 窃取会话凭证 ───────────────→ innerHTML-assign / v-html / eval-usage / new-function
└─ 依赖供应链植入窃密代码 ─────────→ known-cve / devserver-exposed / bundle-fingerprint
```

每个叶子须有对应规则；规则覆盖缺口视为漏报风险，在报告中按 `recoveryQuality` 与残余风险提示。

## 4. AI 复核层自身安全（ASI / LLMS / AI RMF）

| 风险 | 缓解 | AI RMF |
| --- | --- | --- |
| 提示注入（LLMS01 / ASI） | `prepare_context()` 用 `<untrusted-snippet>` 定界并过滤指令式行；系统提示不可被片段覆盖 | GOVERN / MANAGE |
| 敏感泄露（LLMS02） | 默认 offline；`redact()` 打码密钥与 PII；仅传必要片段 | MAP / GOVERN |
| 过度代理（ASI） | AI 只输出判定与建议，不改命中事实、不写源码；第三方 reviewer/detector 一律 note 且不卡点；阻断仍由 `--fail-on` 与可判定性决定 | GOVERN |
| 模型供应链（LLMS05） | `SCANNER_AI_MODEL` 锁定版本；端点可更换；在线失败切离线并标注，不中断扫描 | MANAGE |
| 输出操纵（ASI） | 校验 verdict 枚举；`confidence = 0.4×规则强度 + 0.3×标准严重度 + 0.3×AI 数值置信度`，AI 不改规则严重度；仅 `≥0.85 + confirmed` 可卡点 | MEASURE |
| 误报启发式绕过 | 复核层不再按 `scanner-ignore` 或宽泛子串直接判误报；行内抑制仅在处置层按 `// scanner-ignore[CWE-xxx] 理由` 精确匹配命中行及前 3 行 | MEASURE |

复核准确率目标 ≥85%（对标注集）、误报率 <15%、漏报率 <10%；`python -m scanner eval` 在开发/回归 fixtures 与 12 例独立构造样例上测得 0%/0%/100%，`eval.json` 分列独立样例指标，但数据集**不是独立人工标注集**。可通过 `--dataset` 接入使用方标注集；不得据此承诺真实场景准确率，也不得把 AI 判定作为唯一阻断依据。

## 5. 前端攻击面与缓解映射

| 攻击面 | CWE | 缓解建议 |
| --- | --- | --- |
| 源码可见性 / SourceMap 误发布 | CWE-540 / 200 | 生产构建关闭 SourceMap；`.map` URL 应返回 404 |
| 危险 API / XSS | CWE-79 / 95 | 净化 + CSP；追踪用户可控数据是否触达 sink |
| 原型污染 | CWE-1321 | 冻结原型、合并白名单；审计可控键写入 |
| 依赖 CVE | CWE-1104 / 1395 | 升级 + VEX 声明 + SRI；确认前端是否加载受影响路径 |
| 凭证误提交 | CWE-798 / 547 | 立即轮换，改用服务端 STS 短期凭证下发 |
| 提示注入 | LLMS01 / ASI | 指令隔离、脱敏、离线兜底 |

## 6. 残余风险与未实现边界

强混淆还原不完备、0-day 与服务端逻辑不在静态分析范围、VEX `not_affected` 误判可能导致漏报、AI 复核可能被绕过。报告必须标注扫描未报不等于无漏洞；高混淆按 `recoveryQuality < 0.6` 提示「结果仅供参考」。SaaS 形态的租户隔离与 OTel 追踪仍未实现，CLI 默认源码不出机器，不把 SaaSBOM 或审计日志当作租户隔离证明。
