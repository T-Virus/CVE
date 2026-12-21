# 前端源码安全扫描报告

- 扫描目标：`tests/fixtures/vulnerable`
- 扫描 ID：`93ae6ef8-5f4e-4818-ac02-1d6acad8f523`
- 时间：2026-12-21T02:55:00.256551+00:00 → 2026-12-21T02:55:00.410069+00:00（153 ms）
- 引擎：`rust`
- 规则库：5.8.1（e95fa41d26b9）
- 还原质量：平均 1.0 / 最低 1.0
- 文件 5 个，依赖 2 个，命中 23 条，抑制 0 条

## 汇总


| 严重度 | 数量 |
| --- | ---: |
| critical | 3 |
| medium | 11 |
| high | 6 |
| low | 3 |

| AI 判定 | 数量 |
| --- | ---: |
| confirmed | 8 |
| suspected | 15 |

| VEX 状态 | 数量 |
| --- | ---: |
| affected | 23 |

## 发现

### aws-access-key — AWS Access Key 硬编码

- 位置：`app.js.map:src/original.js:1`（critical / error）
- 证据：`const leaked = "AKIA****N4K6";`
- 标准：CWE-798, A07:2025, V2.10, V6.4
- AI 判定：confirmed（置信度 0.98）
- VEX：affected；可判定性：A
- 风险：CVSS 9.1 × 暴露面 1.0 → 9.1；SSVC track
- SLA：24h
- 修复建议：移除前端长期凭证，改由服务端通过 STS 下发短期凭证；轮换已泄漏密钥。

#### 问题说明

移除前端长期凭证，改由服务端通过 STS 下发短期凭证；轮换已泄漏密钥。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-798, OWASP2025:A07:2025, ASVS:V2.10, ASVS:V6.4

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const key = "AKIA****N4K6";
```

#### 修复后

```js
const key = await fetchStsToken();
```

### high-entropy-string — 高熵字符串线索

- 位置：`app.js.map:src/original.js:1`（medium / note）
- 证据：`const leaked = "AKIA****N4K6";`
- 标准：CWE-547, A02:2025, V14.3
- AI 判定：suspected（置信度 0.555）
- VEX：affected；可判定性：B
- 风险：CVSS 5.5 × 暴露面 1.0 → 3.3；SSVC track
- SLA：14d
- 修复建议：确认是否为凭证；若是资源哈希或 base64，加入基线避免重复报出。

#### 问题说明

确认是否为凭证；若是资源哈希或 base64，加入基线避免重复报出。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-547, OWASP2025:A02:2025, ASVS:V14.3

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const seed = "A1b2C3d4E5f6G7h8I9j0";
```

#### 修复后

```js
// 确认为资源哈希，加入基线并写明原因
```

### aws-access-key — AWS Access Key 硬编码

- 位置：`src/app.js:1`（critical / error）
- 证据：`const AWS_KEY = "AKIA****N4K6";`
- 标准：CWE-798, A07:2025, V2.10, V6.4
- AI 判定：confirmed（置信度 0.98）
- VEX：affected；可判定性：A
- 风险：CVSS 9.1 × 暴露面 1.0 → 9.1；SSVC track
- SLA：24h
- 修复建议：移除前端长期凭证，改由服务端通过 STS 下发短期凭证；轮换已泄漏密钥。

#### 问题说明

移除前端长期凭证，改由服务端通过 STS 下发短期凭证；轮换已泄漏密钥。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-798, OWASP2025:A07:2025, ASVS:V2.10, ASVS:V6.4

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const key = "AKIA****N4K6";
```

#### 修复后

```js
const key = await fetchStsToken();
```

### jwt-token — JWT 硬编码

- 位置：`src/app.js:3`（high / note）
- 证据：`const token='****';`
- 标准：CWE-798, A07:2025, V2.10, V14.3
- AI 判定：suspected（置信度 0.75）
- VEX：affected；可判定性：B
- 风险：CVSS 9.1 × 暴露面 1.0 → 5.46；SSVC track
- SLA：72h
- 修复建议：不要在前端存储长期 JWT；使用 HttpOnly Cookie 或短期令牌。

#### 问题说明

不要在前端存储长期 JWT；使用 HttpOnly Cookie 或短期令牌。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-798, OWASP2025:A07:2025, ASVS:V2.10, ASVS:V14.3

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const token='****';
```

#### 修复后

```js
// 服务端通过 HttpOnly Cookie 下发短期令牌
```

### generic-api-key — 通用 apiKey/secret/token 赋值

- 位置：`src/app.js:2`（medium / note）
- 证据：`const apiKey='****';`
- 标准：CWE-798, A07:2025, V14.3
- AI 判定：suspected（置信度 0.635）
- VEX：affected；可判定性：B
- 风险：CVSS 9.1 × 暴露面 1.0 → 5.46；SSVC track
- SLA：14d
- 修复建议：改为从环境变量或服务端接口获取，并在构建期注入非敏感占位值。

#### 问题说明

改为从环境变量或服务端接口获取，并在构建期注入非敏感占位值。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-798, OWASP2025:A07:2025, ASVS:V14.3

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const apiKey='****';
```

#### 修复后

```js
const apiKey = window.__PUBLIC_CONFIG__.apiKey;
```

### high-entropy-string — 高熵字符串线索

- 位置：`src/app.js:1`（medium / note）
- 证据：`const AWS_KEY = "AKIA****N4K6";`
- 标准：CWE-547, A02:2025, V14.3
- AI 判定：suspected（置信度 0.555）
- VEX：affected；可判定性：B
- 风险：CVSS 5.5 × 暴露面 1.0 → 3.3；SSVC track
- SLA：14d
- 修复建议：确认是否为凭证；若是资源哈希或 base64，加入基线避免重复报出。

#### 问题说明

确认是否为凭证；若是资源哈希或 base64，加入基线避免重复报出。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-547, OWASP2025:A02:2025, ASVS:V14.3

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const seed = "A1b2C3d4E5f6G7h8I9j0";
```

#### 修复后

```js
// 确认为资源哈希，加入基线并写明原因
```

### high-entropy-string — 高熵字符串线索

- 位置：`src/app.js:2`（medium / note）
- 证据：`const apiKey='****';`
- 标准：CWE-547, A02:2025, V14.3
- AI 判定：suspected（置信度 0.555）
- VEX：affected；可判定性：B
- 风险：CVSS 5.5 × 暴露面 1.0 → 3.3；SSVC track
- SLA：14d
- 修复建议：确认是否为凭证；若是资源哈希或 base64，加入基线避免重复报出。

#### 问题说明

确认是否为凭证；若是资源哈希或 base64，加入基线避免重复报出。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-547, OWASP2025:A02:2025, ASVS:V14.3

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const seed = "A1b2C3d4E5f6G7h8I9j0";
```

#### 修复后

```js
// 确认为资源哈希，加入基线并写明原因
```

### high-entropy-string — 高熵字符串线索

- 位置：`src/app.js:11`（medium / note）
- 证据：`fetch("/admin/internal/debug");`
- 标准：CWE-547, A02:2025, V14.3
- AI 判定：suspected（置信度 0.555）
- VEX：affected；可判定性：B
- 风险：CVSS 5.5 × 暴露面 1.0 → 3.3；SSVC track
- SLA：14d
- 修复建议：确认是否为凭证；若是资源哈希或 base64，加入基线避免重复报出。

#### 问题说明

确认是否为凭证；若是资源哈希或 base64，加入基线避免重复报出。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-547, OWASP2025:A02:2025, ASVS:V14.3

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const seed = "A1b2C3d4E5f6G7h8I9j0";
```

#### 修复后

```js
// 确认为资源哈希，加入基线并写明原因
```

### pii-hardcoded — PII 硬编码

- 位置：`src/app.js:4`（medium / note）
- 证据：`const phone = "138****5678";`
- 标准：CWE-359, A01:2025, V8.3
- AI 判定：suspected（置信度 0.595）
- VEX：affected；可判定性：B
- 风险：CVSS 5.3 × 暴露面 1.0 → 3.18；SSVC track
- SLA：14d
- 修复建议：移除真实手机号/身份证/邮箱，测试数据使用保留示例域名。

#### 问题说明

移除真实手机号/身份证/邮箱，测试数据使用保留示例域名。

#### 风险

凭证可被任何人从前端产物提取并直接调用后端服务。

#### 标准引用

CWE:CWE-359, OWASP2025:A01:2025, ASVS:V8.3

#### 验证方式

轮换凭证后重新扫描；确认前端不再包含该值，后端日志无旧凭证调用。

#### 修复前

```js
const email = "z***@company.com";
```

#### 修复后

```js
const email = userProfile.email;
```

### eval-usage — eval 调用

- 位置：`src/app.js:6`（high / note）
- 证据：`eval(userInput);`
- 标准：CWE-95, A05:2025, V5.2
- AI 判定：suspected（置信度 0.77）
- VEX：affected；可判定性：B
- 风险：CVSS 8.8 × 暴露面 1.0 → 5.28；SSVC track
- SLA：72h
- 修复建议：用 JSON.parse 或显式函数代替 eval，禁止执行用户可控字符串。

#### 问题说明

用 JSON.parse 或显式函数代替 eval，禁止执行用户可控字符串。

#### 风险

用户可控数据可触达执行或渲染 sink，导致 XSS 或任意代码执行。

#### 标准引用

CWE:CWE-95, OWASP2025:A05:2025, ASVS:V5.2

#### 验证方式

构造恶意输入验证净化与 CSP 生效，再运行扫描确认该规则不再命中。

#### 修复前

```js
eval(userInput);
```

#### 修复后

```js
const value = JSON.parse(userInput);
```

### innerHTML-assign — innerHTML 赋值

- 位置：`src/app.js:7`（high / note）
- 证据：`el.innerHTML = userInput;`
- 标准：CWE-79, A05:2025, V5.3
- AI 判定：suspected（置信度 0.73）
- VEX：affected；可判定性：B
- 风险：CVSS 8.2 × 暴露面 1.0 → 4.92；SSVC track
- SLA：72h
- 修复建议：使用 textContent 或先经 DOMPurify 净化后再赋值。

#### 问题说明

使用 textContent 或先经 DOMPurify 净化后再赋值。

#### 风险

用户可控数据可触达执行或渲染 sink，导致 XSS 或任意代码执行。

#### 标准引用

CWE:CWE-79, OWASP2025:A05:2025, ASVS:V5.3

#### 验证方式

构造恶意输入验证净化与 CSP 生效，再运行扫描确认该规则不再命中。

#### 修复前

```js
el.innerHTML = userInput;
```

#### 修复后

```js
el.textContent = userInput;
```

### proto-write — __proto__ / prototype 写入

- 位置：`src/app.js:8`（high / error）
- 证据：`obj.__proto__ = {};`
- 标准：CWE-1321, A08:2025, V5.3
- AI 判定：confirmed（置信度 0.93）
- VEX：affected；可判定性：A
- 风险：CVSS 9.1 × 暴露面 1.0 → 9.1；SSVC track
- SLA：72h
- 修复建议：对象合并使用白名单或 Object.create(null)，禁止用户可控键写入原型。

#### 问题说明

对象合并使用白名单或 Object.create(null)，禁止用户可控键写入原型。

#### 风险

用户可控数据可触达执行或渲染 sink，导致 XSS 或任意代码执行。

#### 标准引用

CWE:CWE-1321, OWASP2025:A08:2025, ASVS:V5.3

#### 验证方式

构造恶意输入验证净化与 CSP 生效，再运行扫描确认该规则不再命中。

#### 修复前

```js
obj.__proto__ = untrusted;
```

#### 修复后

```js
Object.assign(Object.create(null), safeKeys);
```

### postmessage-no-origin — message 事件缺少 origin 校验

- 位置：`src/app.js:10`（medium / note）
- 证据：`window.addEventListener("message", function (event) { handle(event.data); });`
- 标准：CWE-346, A07:2025, V4.2
- AI 判定：suspected（置信度 0.615）
- VEX：affected；可判定性：B
- 风险：CVSS 6.5 × 暴露面 1.0 → 3.9；SSVC track
- SLA：14d
- 修复建议：在处理前校验 event.origin 白名单，并校验消息结构。

#### 问题说明

在处理前校验 event.origin 白名单，并校验消息结构。

#### 风险

用户可控数据可触达执行或渲染 sink，导致 XSS 或任意代码执行。

#### 标准引用

CWE:CWE-346, OWASP2025:A07:2025, ASVS:V4.2

#### 验证方式

构造恶意输入验证净化与 CSP 生效，再运行扫描确认该规则不再命中。

#### 修复前

```js
window.addEventListener("message", handler);
```

#### 修复后

```js
if (event.origin !== "https://trusted.example") return;
```

### target-origin-wildcard — postMessage targetOrigin 通配符

- 位置：`src/app.js:9`（medium / note）
- 证据：`otherWindow.postMessage(payload, "*");`
- 标准：CWE-346, A07:2025, V4.2
- AI 判定：confirmed（置信度 0.835）
- VEX：affected；可判定性：A
- 风险：CVSS 6.5 × 暴露面 1.0 → 6.5；SSVC track
- SLA：14d
- 修复建议：将 targetOrigin 改为明确的受信源，不使用通配符。

#### 问题说明

将 targetOrigin 改为明确的受信源，不使用通配符。

#### 风险

用户可控数据可触达执行或渲染 sink，导致 XSS 或任意代码执行。

#### 标准引用

CWE:CWE-346, OWASP2025:A07:2025, ASVS:V4.2

#### 验证方式

构造恶意输入验证净化与 CSP 生效，再运行扫描确认该规则不再命中。

#### 修复前

```js
win.postMessage(data, "*");
```

#### 修复后

```js
win.postMessage(data, "https://trusted.example");
```

### hidden-admin-endpoint — 疑似未授权端点

- 位置：`src/app.js:11`（medium / note）
- 证据：`fetch("/admin/internal/debug");`
- 标准：CWE-425, CWE-540, A01:2025, V1.4, V4.1
- AI 判定：suspected（置信度 0.555）
- VEX：affected；可判定性：C
- 风险：CVSS 6.5 × 暴露面 1.0 → 3.9；SSVC track
- SLA：14d
- 修复建议：确认服务端鉴权；移除前端硬编码的内部端点线索。

#### 问题说明

确认服务端鉴权；移除前端硬编码的内部端点线索。

#### 风险

暴露内部入口信息，辅助攻击者探测未授权接口。

#### 标准引用

CWE:CWE-425, CWE:CWE-540, OWASP2025:A01:2025, ASVS:V1.4, ASVS:V4.1

#### 验证方式

服务端验证鉴权；前端不应持有内部端点线索。

#### 修复前

```js
fetch("/admin/debug");
```

#### 修复后

```js
// 移除前端内部端点，改由服务端代理
```

### hidden-admin-endpoint — 疑似未授权端点

- 位置：`src/app.js:12`（medium / note）
- 证据：`const route = { path: "/admin/console" };`
- 标准：CWE-425, CWE-540, A01:2025, V1.4, V4.1
- AI 判定：suspected（置信度 0.555）
- VEX：affected；可判定性：C
- 风险：CVSS 6.5 × 暴露面 1.0 → 3.9；SSVC track
- SLA：14d
- 修复建议：确认服务端鉴权；移除前端硬编码的内部端点线索。

#### 问题说明

确认服务端鉴权；移除前端硬编码的内部端点线索。

#### 风险

暴露内部入口信息，辅助攻击者探测未授权接口。

#### 标准引用

CWE:CWE-425, CWE:CWE-540, OWASP2025:A01:2025, ASVS:V1.4, ASVS:V4.1

#### 验证方式

服务端验证鉴权；前端不应持有内部端点线索。

#### 修复前

```js
fetch("/admin/debug");
```

#### 修复后

```js
// 移除前端内部端点，改由服务端代理
```

### hidden-route — 隐藏管理路由

- 位置：`src/app.js:12`（low / note）
- 证据：`const route = { path: "/admin/console" };`
- 标准：CWE-540, A01:2025, V14.2
- AI 判定：suspected（置信度 0.46）
- VEX：affected；可判定性：C
- 风险：CVSS 5.3 × 暴露面 1.0 → 3.18；SSVC track
- SLA：next-iteration
- 修复建议：确认路由守卫与服务端鉴权，避免暴露管理入口。

#### 问题说明

确认路由守卫与服务端鉴权，避免暴露管理入口。

#### 风险

暴露内部入口信息，辅助攻击者探测未授权接口。

#### 标准引用

CWE:CWE-540, OWASP2025:A01:2025, ASVS:V14.2

#### 验证方式

服务端验证鉴权；前端不应持有内部端点线索。

#### 修复前

```js
path: "/internal/admin"
```

#### 修复后

```js
path: "/dashboard"
```

### internal-info-exposure — 内部 IP / 路径信息暴露

- 位置：`src/app.js:13`（low / note）
- 证据：`const host = "192.168.1.10";`
- 标准：CWE-200, A01:2025, V14.3
- AI 判定：suspected（置信度 0.44）
- VEX：affected；可判定性：C
- 风险：CVSS 4.3 × 暴露面 1.0 → 2.58；SSVC track
- SLA：next-iteration
- 修复建议：构建期剥离内部地址与路径；_source map 不要发布到生产。

#### 问题说明

构建期剥离内部地址与路径；_source map 不要发布到生产。

#### 风险

暴露内部入口信息，辅助攻击者探测未授权接口。

#### 标准引用

CWE:CWE-200, OWASP2025:A01:2025, ASVS:V14.3

#### 验证方式

服务端验证鉴权；前端不应持有内部端点线索。

#### 修复前

```js
const ip = "192.168.1.10";
```

#### 修复后

```js
// 构建期剥离内部地址
```

### known-cve — 依赖已知 CVE

- 位置：`package-lock.json:6`（high / error）
- 证据：`lodash@4.17.20 — CVE-2020-8203 lodash prototype pollution via zipObjectDeep`
- 标准：CWE-1104, CWE-1395, A03:2025, V14.2
- AI 判定：confirmed（置信度 0.91）
- VEX：affected；可判定性：B
- 风险：CVSS 7.4 × 暴露面 0.3 → 2.22；SSVC defer
- SLA：72h
- 修复建议：升级到修复版本；不可升级时提交 VEX 不可利用声明并加基线。

#### 问题说明

升级到修复版本；不可升级时提交 VEX 不可利用声明并加基线。

#### 风险

受影响依赖或构建配置可被客户端利用，或泄露源码与内部结构。

#### 标准引用

CWE:CWE-1104, CWE:CWE-1395, OWASP2025:A03:2025, ASVS:V14.2

#### 验证方式

升级依赖或关闭 SourceMap 后重新扫描，并用浏览器确认 .map 返回 404。

#### 修复前

```js
"lodash": "4.17.20"
```

#### 修复后

```js
"lodash": "4.17.21"
```

### known-cve — 依赖已知 CVE

- 位置：`package-lock.json:6`（high / error）
- 证据：`lodash@4.17.20 — CVE-2021-23337 Command Injection in lodash`
- 标准：CWE-1104, CWE-1395, A03:2025, V14.2
- AI 判定：confirmed（置信度 0.91）
- VEX：affected；可判定性：B
- 风险：CVSS 7.2 × 暴露面 0.3 → 2.16；SSVC defer
- SLA：72h
- 修复建议：升级到修复版本；不可升级时提交 VEX 不可利用声明并加基线。

#### 问题说明

升级到修复版本；不可升级时提交 VEX 不可利用声明并加基线。

#### 风险

受影响依赖或构建配置可被客户端利用，或泄露源码与内部结构。

#### 标准引用

CWE:CWE-1104, CWE:CWE-1395, OWASP2025:A03:2025, ASVS:V14.2

#### 验证方式

升级依赖或关闭 SourceMap 后重新扫描，并用浏览器确认 .map 返回 404。

#### 修复前

```js
"lodash": "4.17.20"
```

#### 修复后

```js
"lodash": "4.17.21"
```

### known-cve — 依赖已知 CVE

- 位置：`package-lock.json:8`（critical / error）
- 证据：`minimist@1.2.5 — CVE-2021-44906 minimist prototype pollution`
- 标准：CWE-1104, CWE-1395, A03:2025, V14.2
- AI 判定：confirmed（置信度 0.94）
- VEX：affected；可判定性：B
- 风险：CVSS 9.8 × 暴露面 0.3 → 2.94；SSVC defer
- SLA：24h
- 修复建议：升级到修复版本；不可升级时提交 VEX 不可利用声明并加基线。

#### 问题说明

升级到修复版本；不可升级时提交 VEX 不可利用声明并加基线。

#### 风险

受影响依赖或构建配置可被客户端利用，或泄露源码与内部结构。

#### 标准引用

CWE:CWE-1104, CWE:CWE-1395, OWASP2025:A03:2025, ASVS:V14.2

#### 验证方式

升级依赖或关闭 SourceMap 后重新扫描，并用浏览器确认 .map 返回 404。

#### 修复前

```js
"lodash": "4.17.20"
```

#### 修复后

```js
"lodash": "4.17.21"
```

### sourcemap-exposed — SourceMap 可访问

- 位置：`src/app.js:14`（medium / note）
- 证据：`//# sourceMappingURL=app.js.map`
- 标准：CWE-540, A01:2025, V14.2.2
- AI 判定：confirmed（置信度 0.835）
- VEX：affected；可判定性：A
- 风险：CVSS 5.3 × 暴露面 0.3 → 1.59；SSVC defer
- SLA：14d
- 修复建议：生产构建关闭 sourcemap，或将 .map 上传错误监控后从产物删除。

#### 问题说明

生产构建关闭 sourcemap，或将 .map 上传错误监控后从产物删除。

#### 风险

受影响依赖或构建配置可被客户端利用，或泄露源码与内部结构。

#### 标准引用

CWE:CWE-540, OWASP2025:A01:2025, ASVS:V14.2.2

#### 验证方式

升级依赖或关闭 SourceMap 后重新扫描，并用浏览器确认 .map 返回 404。

#### 修复前

```js
//# sourceMappingURL=app.js.map
```

#### 修复后

```js
// 生产构建设置 productionSourceMap: false
```

### devserver-exposed — 开发服务器配置外露

- 位置：`webpack.config.js:2`（low / note）
- 证据：`devServer: { host: '0.0.0.0', allowedHosts: true }`
- 标准：CWE-16, A02:2025, V14.2
- AI 判定：suspected（置信度 0.54）
- VEX：affected；可判定性：B
- 风险：CVSS 4.3 × 暴露面 0.3 → 0.774；SSVC defer
- SLA：next-iteration
- 修复建议：仅在本地启用 devServer，限制 host 与 allowedHosts。

#### 问题说明

仅在本地启用 devServer，限制 host 与 allowedHosts。

#### 风险

受影响依赖或构建配置可被客户端利用，或泄露源码与内部结构。

#### 标准引用

CWE:CWE-16, OWASP2025:A02:2025, ASVS:V14.2

#### 验证方式

升级依赖或关闭 SourceMap 后重新扫描，并用浏览器确认 .map 返回 404。

#### 修复前

```js
devServer: { host: "0.0.0.0" }
```

#### 修复后

```js
devServer: { host: "127.0.0.1" }
```

## 降级与提示

- Rust/pyO3 扩展已启用（tree-sitter JavaScript grammar，tree-sitter-javascript 0.25）；差分见 `python -m scanner diff --rust --tree-sitter`
- 未配置 --fail-on / report.failOn：本次只生成报告，不按严重度阻断（退出码 0）
- 部分高危 finding 因离线复核未达到 `confirmed + confidence>=0.85`，已降为 note 且不参与 `--fail-on` 卡点；可用在线/插件 reviewer 复核后再阻断。
- CWE-1321 未列入 OWASP Top 10 2025 官方映射清单；A08:2025 为按数据完整性语义的派生归类，仅供排序参考。


## 能力边界与残余风险

- 主能力：SAST / SCA（依赖 CVE）/ Secret 检测；SCA 离线库为经核实的精选集，未命中不等于无 CVE（完整覆盖可接入 OSV 在线源）；部分覆盖 IaC / 前端构建配置；不覆盖 DAST、IAST、服务端 API 越权与许可证合规。
- Rust/pyO3 tree-sitter 路径已启用，并与 Python 结构化 AST、降级正则差分一致（G5 通过）。AI 复核评测集由开发/回归 fixtures 与独立构造样例组成，非独立人工标注集；量化指标以 `python -m scanner eval` 输出为准（G7），不外推为真实场景准确率。
- 强混淆还原不完备、0-day 与服务端逻辑不在静态分析范围；扫描未报不等于无漏洞。
