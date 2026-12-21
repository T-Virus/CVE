# 接口与数据契约

## 插件接口（`scanner/plugins.py`）

| 扩展点 | 接口 | 用途 |
| --- | --- | --- |
| 检测器 | `Detector.scan(ctx) -> List[Finding]` | 自定义规则类型 |
| 报告 | `Reporter.render(report) -> str` | 自定义输出格式 |
| CVE 源 | `CveSource.query(cpe, version) -> List[record]` | 接内部漏洞库 |
| 还原 | `Recover.transform(input, meta) -> (text, quality)` | 自定义反混淆 |
| AI 复核 | `Reviewer.judge(finding, ctx) -> Verdict` | 接内部模型 |

用 `register(kind, name, cls, builtin=False)` 显式注册；第三方插件默认 experimental。第三方 reviewer/detector 一律 note 且不卡点。不自动导入任意模块。插件相对路径按扫描根目录解析，绝对路径也不得越出扫描根；URL 扫描跳过插件并在 `scan.notes` 给出 note。

## Finding（SARIF 兼容）

```json
{
  "ruleId": "aws-access-key",
  "level": "error",
  "kind": "fail",
  "location": {"uri": "src/app.js", "startLine": 12, "snippet": "AKIA****N4K6"},
  "properties": {
    "cwe": ["CWE-798"],
    "owasp2025": ["A07:2025"],
    "asvs": ["V2.10", "V6.4"],
    "asvs5": ["V13.3"],
    "cvss": 9.1,
    "cvssVersion": "3.1",
    "epss": 0.004,
    "vexStatus": "affected",
    "aiVerdict": "confirmed",
    "confidence": 0.92,
    "automatable": "A",
    "recoveryQuality": 1.0,
    "remediation": "移至服务端，通过短期 STS 凭证下发"
  }
}
```

必填：`ruleId` / `level` / `location` / `properties.{cwe,owasp2025,asvs,asvs5,confidence}`。`experimental`、`deprecated` 与可判定性 C 的规则只出 note，不得返回 `level=error` 或参与阻断；`severity` 非法在 `load_rules()` 直接报错。行内抑制仅识别 `// scanner-ignore[CWE-xxx] 理由`，窗口为命中行及前 3 行；复核层不再用 `scanner-ignore` 或宽泛子串直接判误报。VEX：`not_affected` 降 note 且不卡点；`fixed` 关闭；`under_investigation` 重算 `confidence`，保持原级别/阻断状态并置 `aiVerdict=suspected`；`affected` 保持。AI 复核只改判定、置信度、报告级别与阻断状态，AI 数值置信度参与 `0.4/0.3/0.3` 公式，但不改命中事实与规则严重度。

## 退出码

| 码 | 含义 | CI 处理 |
| --- | --- | --- |
| 0 | 无达到 `--fail-on` 阈值的 finding；未配置阈值时也返回 0（报告显式提示） | 通过 |
| 1 | 存在达到阈值的 finding | 失败（真漏洞） |
| 2 | 扫描异常（配置错误 / 输入不可读 / 报告写出失败） | 失败（需排查） |
| 3 | 参数错误 | 失败（修命令） |
| 4 | 依赖缺失（`engine.requireRust: true` 但 Rust 扩展未构建） | 失败（`python rust_ext/build.py` 或允许降级） |

## 配置契约（`.scanner.yml`）

`engine.rust: true`（或 `--rust`）优先使用 Rust/pyO3 tree-sitter 匹配器；扩展缺失时回退 `treeSitter`/`ast`/正则路径，`engine.requireRust: true` 则直接返回退出码 4。优先级：CLI > 环境变量（`SCANNER_*`）> `.scanner.yml` > 内置默认，保持不变。在线复核端点用 `SCANNER_LLM_URL`，模型版本锁定用 `SCANNER_AI_MODEL`；第三方插件签名密钥用 `SCANNER_PLUGIN_KEY`；`report.failOn: null`（默认）表示不阻断。`baseline` 与 `vex` 默认 `null`（不启用），可由配置文件、环境变量 `SCANNER_BASELINE`/`SCANNER_VEX` 或 CLI 覆盖。

```yaml
version: 1
scan: { include: [], exclude: [], maxFileSizeBytes: 20971520, fileTimeoutSeconds: 30, urlDepth: 2, urlTimeout: 10 }
recover: { sourcemap: true, deobfuscate: true, beautify: true, plugin: null }
detectors:                  # enabled 按 config_key 生效：secrets / dangerousApi / endpoint / deps
  secrets: { enabled: true, entropyThreshold: 3.5 }
  dangerousApi: { enabled: true }
  endpoint: { enabled: true }
  deps: { enabled: true, transitive: true, cvePlugin: null }
review: { ai: { mode: offline, plugin: null }, confidenceThreshold: 0.5, redact: true }
report: { format: [sarif, markdown], failOn: high, lang: zh-CN }
sbom: { format: cyclonedx-1.6 }
engine: { requireRust: false, rust: false, ast: true, treeSitter: false }
risk:
  exposure: null            # 数值或按 category 覆盖；null 表示源码 1.0 / 依赖 0.3
  sla: { critical: 24h, high: 72h, medium: 14d, low: next-iteration }
audit: { enabled: true, retentionDays: 180, file: audit.jsonl }  # 追加写，按 retentionDays 清理
plugins:
  requireSignature: true
  plugins: []               # 相对路径按扫描根目录解析；URL 扫描跳过插件
baseline: null              # 默认不启用；可填 .scanner-baseline.json
vex: null                   # 默认不启用；可填 vex.json
```

`--sbom saasbom` 输出 `saasbom.cdx.json`（CycloneDX 1.6 services）；`cyclonedx-1.5` 为兼容别名，输出仍为 1.6 并在 `scan.notes` 标注。Finding 的 `standards` 同时包含 `asvs`（4.0.3）与 `asvs5`（5.0.0），SARIF taxa 分别使用 `Vx.y` / `ASVS5:Vx.y` ID。`--lang en-US|zh-CN` 遵循 BCP-47，`en-US` 只本地化规则正文，`ruleId` 与 CWE/OWASP/ASVS 编号不翻译。`scanner feedback --false-positive <id> --context <token>` 生成 `context_deny` 候选 YAML，需人工确认后合入规则库。

## 依赖与 CVE 数据

- SemVer 区间支持 OR（`||`）、通配（`*`/`x`）、连字符区间与预发布版本比较。
- OSV 记录优先采用 CVSS v4.0；仅有 v3.1 时按官方 Base Score 公式计算。
- EPSS 从 OSV `database_specific` 提取并写入 `properties.epss`。
- yarn/pnpm 的传递依赖以 `package.json` 声明可达性判定，避免把未加载的 lockfile 条目直接计入前端暴露面。

## 报告、i18n 与审计

- `en-US` 文案来源为 `rules.yaml` 顶层 `i18n: { <rule-id>: { name, message, remediation, sarifEx: { problem, risk, before, after, verification, standards } } }`；`Rule.i18n` 暴露该映射，报告层仅覆盖 `name`、`message`、`properties.remediation`、`properties.sarifEx`，`zh-CN` 保持规则原文。
- `skippedFiles` 同时写入报告 JSON 的 `stats.skippedFiles` 与 `scan.stats.skippedFiles`，内容一致。
- `audit.jsonl` 为追加写，写出前按 `retentionDays` 清理过期记录；无 `--out` 或审计关闭时不写文件，并在 `scan.notes` 给出 note。事件含操作者、时间戳与 `retainUntil`，不含源码片段。

## CI 模板

```yaml
# GitHub Actions
- name: Frontend Source Security Scan
  run: python -m scanner scan ./dist --sourcemap --report sarif --out docs/cve --fail-on high
- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: docs/cve/results.sarif
```

```yaml
# GitLab CI
frontend-scan:
  script: python -m scanner scan ./dist --report sarif --out docs/cve --fail-on high
  artifacts:
    reports:
      sast: docs/cve/results.sarif
```

```yaml
# pre-commit
- repo: local
  hooks:
    - id: fe-scan
      name: frontend source scan
      entry: python -m scanner scan ./src --fail-on critical
      language: system
      pass_filenames: false
```

CI 模板中的 `docs/cve` 相对项目根目录（CI checkout 根目录），输出目录由扫描器自动创建；Skill 根目录执行时对应 `../../../docs/cve`。`--fail-on` 仅对 `properties.blocks=true` 的 finding 生效。默认离线复核下 B 类规则通常为 `suspected`，不参与阻断且报告级别为 `note`；在线/插件 reviewer 给出 `confirmed` 且 `confidence>=0.85` 后才可能阻断。CI 模板中的 `--fail-on high` 表示“对已确认可阻断的 high finding 卡点”，不是“所有 high 严重度必卡点”。

## 人工验证建议（WSTG-CLIENT 参照）

- 敏感信息：确认凭证是否有效；有效则立即轮换，再移除前端副本。
- SourceMap：访问 `.map` URL 应返回 404。
- XSS / 危险 API：追踪用户可控数据是否触达 sink，检查净化与 CSP。
- 原型污染：审计所有对象合并逻辑，确认是否允许可控键写入 `__proto__`。
- 依赖 CVE：核对前端是否实际加载受影响的构建路径，再决定升级或 VEX 声明。
- 隐藏端点：服务端侧验证鉴权，不应仅依赖前端隐藏。
