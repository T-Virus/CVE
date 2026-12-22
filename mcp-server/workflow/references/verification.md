# 验证方案（代码逻辑 + 业务合理性）

本文件是 MCP 工作流包的验证清单。项目接入后至少执行“代码逻辑校验”；发布前在 MCP 客户端执行“业务功能合理性验证”。

## 一、代码逻辑校验（可自动化）

| 检查 | 命令 | 通过标准 |
| --- | --- | --- |
| 语法检查 | `node --check <file>`（逐个 `.mjs`） | 全部通过 |
| ESLint | `npm run lint`（消费项目） | 0 error / 0 warning（先安装该项目依赖） |
| 类型检查 | `npm run type-check`（消费项目） | `tsc --checkJs` 无错误；未安装 TypeScript 时提示并跳过 |
| 结构校验 | MCP `validate_workflow_config` 或 `node workflow/scripts/validate-workflow.mjs` | `ok=true`，无缺失文件与配置错误 |
| 单元/回归 | 在 MCP Server 包目录执行 `npm test`（本仓库为 `mcp-server/`） | MCP 端到端测试全部通过 |
| 跨版本 | Node 18 / 20 / 24 分别运行脚本 | 脚本通过；低于 18 明确提示（setup / self-check 输出 Node 版本警告） |
| 幂等性 | self-check / install-git-hooks 各执行两次 | 无意外改动、无重复备份 |
| 项目检查 | `npm run lint -- --no-fix`（按 `projects.json` 对应项目） | 无新增错误 |
| 空白检查 | `git diff --check` | 通过 |

依次执行结构校验与 MCP 回归：调用 `validate_workflow_config`，再在 MCP Server 包目录（本仓库为 `mcp-server/`）执行 `npm test`。

## 二、业务功能合理性验证（MCP 客户端人工验收）

### 2.1 MCP 入口矩阵

| 入口 | 期望 |
| --- | --- |
| `requirement-workflow` prompt | 返回需求实现完整指南与任务上下文 |
| `change-workflow` prompt | 返回变更实现完整指南与任务上下文 |
| `commit-workflow` prompt | 返回提交规范与校验要求 |
| `code-review` prompt | 返回前端规范评审清单 |
| `get_workflow` / `get_reference` / `get_example` | 返回对应通用文档、参考文档或完整案例 |
| `list_projects` / `resolve_project` | 给出项目清单与按名称/文件/目录解析结果 |
| `setup_project` / `self_check_project` / `install_workflow_hooks` | 完成接入、自检与钩子安装 |
| `generate_verification_report` / `check_commit_message` | 生成独立报告并校验提交信息 |

### 2.2 实现流程合理性

- 需求：先拆分需求与验收标准，再勘察现状、给方案、实现、逐项自测、交付
- 变更：先复现与基线，再定位根因、最小改动、回归验证、交付
- 信息不全：先要求补充任务内容，不按标题猜测；内容明确后再进入对应流程
- 交付：改动清单、根因/验证结果、风险与遗留、提交信息齐全

### 2.3 提交规范

- 首行 `【变更内容】：【项目名称】【功能模块】<动作+对象+结果>`，项目名称与功能模块均用【】包裹、之间不加空格
- 需求类写需求背景；变更三行；验证/检查逐条
- 结论不写“通过 / 已修复 / 已完成”
- `--type 需求` / `COMMIT_TYPE=需求` 能强制需求背景；未指定时若消息含 `需求背景：` 行会自动校验其非空，未声明类型会给出提示
- RDC 首行 `RDC:<工单号>: <原始标题全文>`

### 2.4 接入与 hooks

- `setup_project(hooks=true)` 能识别子目录项目，生成 `projects.json` 与仓库级 `project-profile.md`
- 统一清单：即使只有 1 个前端项目也生成 `projects.json`；全栈仓库只登记含前端框架依赖的包，未识别到前端框架时按最近的 `package.json` 建兜底条目
- 项目路由：`--project <name>`、改动文件最长匹配、`cwd`、`defaultProject` 四条路由均生效；跨多个项目且未指定时列出候选而不是猜测
- 项目范围标签：`需求：【h5】` / `变更:[H5]` / `变更：dc` / `变更,dc` / `变更：web`（别名）锁定项目并优先于路由推断；裸名需匹配 `name` / `aliases` / `root` 末级目录，否则按任务内容处理；无标签按全局处理，只改受影响项目；未知显式标签列候选并停止
- 单项目仓库：无标签直接按唯一项目处理；一份报告、一个提交，不生成汇总
- 多项目全局：每个受影响项目一份报告；≥2 个项目时生成任务汇总；只有 1 个项目受影响时按单项目处理
- 报告产出：文件名带项目/范围；索引按项目标注；共享改动用 `--project repo`
- 报告影响面：顶部包含范围、模块、接口、字段、其他影响面、受影响文件、重点验证；文件清单自动生成；缺省项显示“未提供”
- pre-commit 对暂存区的 `workflow/` 或根级 `scripts/*.{mjs,cjs,js}`（仅已存在文件）改动生效；删除文件不误报
- pre-push：落后上游时阻止 push 并提示 pull --rebase；push 前运行工作流包结构校验与 `git diff --check`
- pre-push 可用 `SKIP_WORKFLOW_PRE_PUSH_CHECKS=1` 跳过校验（仍检查上游；兼容 `SKIP_SKILL_PRE_PUSH_CHECKS=1`）
- commit-msg 包装串联原 Gerrit hook，非法提交信息被拦截
- 已有 hook 被保留为 `.orig`，不会被静默覆盖

### 2.5 验收记录

每次发布前在 MCP 客户端中按 2.1–2.4 实测，记录：

```text
场景 | 预期 | 实际 | 结果（通过/失败/待复测）
```

未实跑写“待复测”，禁止写“通过”。

## 三、每次使用的验证报告

每次调用需求 / 变更 skill（含 RDC 路由）完成实现与自测后、**用户确认提交前**，必须生成独立的 HTML 验证报告并交给用户：单项目范围只生成一份且不出汇总；全局范围为每个受影响项目各生成一份，≥2 个受影响项目时再生成一份任务汇总。用户确认后再按项目逐批 commit / push：

```bash
# 提交前：生成独立报告并交付用户确认（显式 --out 便于提交后更新同一份）
node workflow/scripts/verification-report.mjs --input results.json --out docs/report.html --run

# 用户确认并提交后：保留同一输入 JSON，以相同 --out 更新同一报告
node workflow/scripts/verification-report.mjs --input results.json --out docs/report.html

# 全局范围：每个受影响项目各生成一份报告
node workflow/scripts/verification-report.mjs --input results.json --project web --run
node workflow/scripts/verification-report.mjs --input results.json --project admin --run

# 跨项目共享文件：生成仓库级报告
node workflow/scripts/verification-report.mjs --input results.json --project repo

# 全局多项目：各项目报告完成后生成任务汇总
node workflow/scripts/verification-report.mjs --summary docs/verify-task/summary.json

# 可选：--lang zh|en；--format html|json|md；--dry-run 只预览命令不执行；--config <path> 指定配置文件
```

- 项目范围标签（`需求：【h5】` / `变更:[H5]` / `变更：dc` / `变更,dc`）优先于改动文件 / cwd / `defaultProject`；报告只包含标签或裸名项目的改动与命令
- 单项目仓库：无标签直接按唯一项目生成一份；不生成任务汇总
- 全局范围：每个受影响项目一份报告，`--project <name>` 指定；未受影响项目不出报告；≥2 个受影响项目时生成任务汇总
- 全局范围全部报告交付、用户确认后，再按项目逐批提交；每个项目批次只对应自己的报告
- 跨项目共享文件（不在任何项目 `root` 下）单独一批并单独出报告：`--project repo`（也接受 `仓库` / `仓库级`）；`--run` 只执行输入中的 `checks` 与配置 `checks`，不套用任何前端项目命令
- 默认文件名带项目/范围：`verification-report-<项目>-<17位时间戳>.html`、`verification-report-repo-<17位时间戳>.html`、`verification-report-all-<17位时间戳>.html`、`verification-report-summary-<17位时间戳>.html`；时间戳为 `YYYYMMDDHHmmssSSS`（精确到毫秒），同名追加 `-1` / `-2` 序号；索引 `docs/index.html` 按项目标注排序
- 报告 ID：默认 `VR-<时间戳>-<项目|repo|all>`，可用 `reportId` 覆盖；同一 `--out` 重生成时自动沿用报告中原 ID（支持 JSON / MD / HTML），保证提交信息中的 ID 引用不失效；报告头与元数据展示
- 变更链接：推送后用 `changeUrl` 写入 Gerrit change 地址并重新生成同一报告；报告头显示可点击链接
- 提交信息在“检查”最后一条写报告路径与报告 ID，形成 commit ↔ report 双向引用
- 报告基于当前工作树改动，`commit` 填“待提交（基于 <基线哈希>）”；未显式提供时，工作树有未提交改动会自动标注“待提交”；报告与提交信息一并交给用户确认
- 项目清单：`--project <name>` 指定目标项目（也可在输入 JSON 写 `project`），匹配 `name` / `aliases` / `root` / `root` 末级目录（大小写不敏感、全角字母数字归一化）；缺省按 `--run` 抓取的改动文件（`git diff --name-only HEAD`）最长匹配 → cwd → `defaultProject`。报告头部展示项目，`--run` 在该项目 `root` 下执行命令；清单缺失时自动探测并提示生成；改动横跨多个项目且未指定时报错并列出候选
- 输入 JSON 保留在 `docs/verify-<task>/results.json`；提交前追问或提交后补哈希时，保留该 JSON 并以相同 `--out` 重新生成，覆盖同一报告
- 用户确认并提交后，工作树干净时脚本会把“待提交”自动替换为实际 `HEAD` 哈希；不再生成第二份报告
- `title` 包含类型与任务标识，不放提交状态；默认文件名精确到毫秒并带项目/范围前缀，同名时自动追加序号，不覆盖历史报告；显式 `--out` 时由调用方保证路径唯一
- 提交前同一任务的追问/补充：更新同一份报告；已提交后的新任务或追加修改：生成新报告，历史报告保留
- 交付时给出报告路径，并在 `docs/index.html` 历史索引中可查（JSON / Markdown 格式不更新索引）

### 报告影响面（需求 / 变更必填）

报告顶部固定展示：变更范围、功能模块、涉及接口、字段说明、其他影响面、受影响文件、重点验证。输入示例：

```json
{
  "scopeNote": "全局范围，涉及 h5 与 dc",
  "outOfScope": ["不改动其他模块"],
  "modules": [{ "name": "告警看板", "path": "src/views/alarm", "change": "新增维度切换", "impact": "用户可按维度筛选", "risk": "刷新后需保持筛选" }],
  "apis": [{ "name": "告警列表", "method": "GET", "path": "/api/alarm/list", "change": "新增 dimension 参数", "requestResponse": "dimension: severity|time", "compatibility": "向后兼容", "risk": "" }],
  "fields": [{ "name": "dimension", "type": "string", "meaning": "统计维度", "change": "新增", "required": "否", "enum": ["severity", "time"] }],
  "impacts": [{ "area": "路由", "change": "新增 /alarm/dashboard", "risk": "直达 URL 需初始化" }],
  "affectedFiles": [{ "path": "src/views/alarm/index.vue", "description": "增加维度选择", "risk": "筛选状态保持" }],
  "focus": [{ "item": "维度切换后列表刷新", "reason": "核心交互", "verify": "切换后请求带 dimension 且列表更新", "severity": "P1" }]
}
```

- `modules[].name`、`apis[].path`、`fields[].name`、`impacts[].area`、`focus[].item` 必填；`affectedFiles[].path` 必填
- `affectedFiles` 可省略：脚本从 `git diff HEAD --name-status` / `--numstat` 与 `git status --porcelain -uall` 自动生成，且按 `--project` 的项目 `root` 过滤（web 报告不会串入 admin 的改动）；手工条目按 `path` 覆盖说明与风险
- `focus`：显式 focus 之外，脚本始终追加合并 P0/P1 Review 发现、`risks` 与带 `risk` 的模块 / 接口 / 字段 / 文件
- 缺省项在报告中显示“未提供”并写入报告备注；需求 / 变更报告不得留空
- 字段说明：`modules` 支持 `name/path/change/impact/risk`；`apis` 支持 `name/method/path/change/request/response/requestResponse/compatibility/risk`；`fields` 支持 `name/type/meaning/change/required/enum/note/risk`；`impacts` 支持 `area/change/risk`；`affectedFiles` 支持 `path/changeType/additions/deletions/description/risk/location`；`focus` 支持 `item/reason/verify/severity/location/verifyId`；`acceptance` 支持 `id/item/expected/actual/status/location/repro`

### 问题定位与精准代码定位（报告产出演进）

报告的定位目标：普通用户打开报告**一眼看到问题、点开就到代码、一键复制给开发**。为此新增下列字段与区块，全部向后兼容（不填则自动降级为旧展示）。

**统一 location 模型**：`{ "file": "src/a.vue", "line": 42, "endLine": 44, "symbol": "handleChange" }`
- `file` 必填；`line` / `endLine` 可选；`symbol`（函数 / 组件 / 方法名）可选
- 渲染为可复制定位串 `src/a.vue:42 · handleChange`（提供 `endLine` 且大于 `line` 时为 `src/a.vue:42-44`），并生成 `vscode://file/<绝对路径>:42` IDE 打开链接（无行号时为 `vscode://file/<绝对路径>`）
- 可用于 `review.findings[].location`、`results[].location`、`affectedFiles[].location`、`focus[].location`、`callPaths[].location`、`acceptance[].location`；旧的 `finding.file` / `finding.line` 自动兼容

**Review finding 诊断字段**（在 `severity/file/line/issue/suggestion/before/after/code` 之外）：
- `cause`：根因；`category`：分类（逻辑 / 样式 / 权限 / 数据 / 兼容 / 性能 / 安全）
- `evidence`：证据（日志 / 接口返回 / 复现条件）；`introduced`：`yes|no|unknown`，标记是否本次引入（缺省 `unknown`）
- `fix`：修复建议（缺省用 `suggestion`）；`fixStatus`：`fixed|pending|wontfix`
- `verifyId`：关联验收项 id，与 `acceptance[].id` 对应，报告内可互跳定位

**results 失败诊断**：`location` + `errorLine`（行号或错误摘要）；未显式填写时，脚本自动从 `output` 首条 `error/fail/✗` 行抽取，并尝试解析 `file:line`。失败项与待复测项均进入诊断数据。

**影响链路** `callPaths`：`[{ "from": "页面", "via": "fetchList", "to": "列表接口", "location": {...}, "change": "新增维度参数", "risk": "分页兼容" }]`，展示改动的传播路径与落点。

**报告新增区块**：
- 顶部「问题速览」：按 P0→P3 排序的问题清单（问题 / 代码位置 / 根因 / 是否本次引入 / 修复建议）+ 失败项首条错误 + 阻塞提示，并提供「复制诊断信息给开发」按钮（生成含问题、根因、代码位置、IDE 链接、失败项、定位清单的 Markdown）
- 底部「代码定位」索引：汇总 findings / results / affectedFiles（含文件路径）/ focus / callPaths 中的 `location` 或文件定位（按定位串去重），标注来源与说明，支持 IDE 打开
- 中间「影响链路」：有 `callPaths` 时展示
- diff 区逐行还原新 / 旧行号，复制按钮保留原始 diff 文本
- review / acceptance / problem 三处通过锚点互跳（`finding-N` / `accept-<id>`）

**三格式差异**：HTML 展示全部区块；JSON 保留完整 `reportData` 与 `diagnosis`（`problems` / `failures` / `locations` / `copyText`）供工具消费；Markdown 为评审摘要，保留问题速览与代码位置章节，不包含影响面 / 重点验证 / 影响链路 / 代码查看区块。

任务汇总输入（`--summary`，仅全局且 ≥2 个受影响项目）：

```json
{
  "schemaVersion": 1,
  "title": "全局需求：告警看板改造",
  "type": "需求",
  "scope": "global",
  "summary": "多项目实现与验证结果汇总",
  "projects": [
    { "name": "h5", "root": "apps/h5", "report": "docs/verification-report-h5-<时间戳>.html", "status": "pass", "passed": 3, "failed": 0, "pending": 0, "reportId": "VR-<时间戳>-h5", "changeUrl": "http://gerrit/...", "notes": "" },
    { "name": "dc", "root": "apps/dc", "report": "docs/verification-report-dc-<时间戳>.html", "status": "pass", "passed": 2, "failed": 0, "pending": 0, "reportId": "VR-<时间戳>-dc", "changeUrl": "http://gerrit/...", "notes": "" }
  ],
  "conclusion": "各项目验证结果见对应报告",
  "notes": []
}
```

- `projects[].report` 相对仓库根或绝对路径；`status` 取 `pass` / `fail` / `not-run` / `skip`（非 `pass` / `fail` 按待复测计数）
- `projects[].reportId` / `changeUrl` 可选，汇总页展示报告 ID 与变更链接
- 汇总页只做导航与统计，不重复项目报告内容；单项目或只有 1 个项目受影响时不出汇总

提交后更新同一份报告（保留输入 JSON，脚本会把“待提交”替换为实际哈希）：

```bash
node workflow/scripts/verification-report.mjs \
  --input docs/verify-<task>/results.json \
  --out docs/verification-report-<task>.html
```

`results.json` 结构（schemaVersion = 1）：

```json
{
  "schemaVersion": 1,
  "title": "需求：新增告警看板",
  "type": "需求",
  "ticket": "MSR-86985",
  "summary": "新增 chartTimeMode 切换",
  "environment": "Node 24 / Windows",
  "branch": "master",
  "commit": "待提交（基于 abc1234）",
  "reviewer": "张三",
  "changes": {
    "stat": "src/views/site/lan.vue | 2 +-",
    "patch": "diff --git a/src/views/site/lan.vue b/src/views/site/lan.vue\n- if (regResult.length >= 0) {\n+ if (regResult.length === 0) {"
  },
  "results": [
    { "name": "lint", "command": "npm run lint -- --no-fix", "status": "pass", "detail": "0 error", "durationMs": 1200, "steps": ["执行 lint", "检查输出"], "output": "0 error / 0 warning" }
  ],
  "review": {
    "summary": "自审通过，无阻塞问题",
    "findings": [
      { "severity": "P2", "file": "src/views/site/lan.vue", "line": 42, "issue": "缺少空态处理", "suggestion": "补充空数据占位", "before": "旧代码", "after": "建议代码" }
    ]
  },
  "acceptance": [
    { "item": "切换后列表刷新", "expected": "请求新维度", "actual": "请求新维度", "status": "pass" }
  ],
  "dod": [
    { "item": "无调试代码", "status": "pass" }
  ],
  "conclusion": "验收通过，待环境复测",
  "signoff": { "owner": "张三", "date": "2026-12-14" },
  "checks": [{ "name": "自定义检查", "command": "npm run check:xxx" }],
  "notes": ["未实跑项写 not-run，禁止写通过"]
}
```

- `status`（results / acceptance / dod）：`pass` / `fail` / `not-run` / `skip`；`review.findings[].severity`：`P0`–`P3`；P0/P1 视为阻塞；`dod` 的简写字符串按 `skip` 处理（不制造永久待复测，也不冒充通过）
- 整体结果判定：存在 result 失败、P0/P1 Review、acceptance 失败或 DoD 失败 → 失败；否则存在 result / acceptance / DoD 待复测或 P2 Review → 待复测；其余 → 通过
- `changes`：代码查看，支持字符串 / `{ stat, patch, truncated, files[] }` / `files[]` 数组 / `{ stat, patch }`；`--run` 且未提供时自动抓取 `git diff HEAD`（最多 50 个文件，单文件 patch 超过 15000 字符截断；无分文件时为整段 patch 超过 30000 字符截断并标记 `truncated`）
- 代码查看按文件拆分：先给文件概览（变更类型 / 增删行数），每个文件独立折叠 diff；支持整段 `patch` 或 `files[]` 两种输入形态
- `results[].steps` / `output`：验证过程与命令输出，报告中可展开查看
- `review.findings[].before` / `after` / `code`：修改建议的代码参考
- `--run`：读取 `projects.json` 对应项目的 lint / format 检查 / 类型检查 / 单测 / build 命令，合并输入 JSON `checks` 与配置 `checks`（按 name 去重），在目标项目根执行并补全 `results`；`--fix` / `--write` / `eslint --fix` / `prettier -w` 等写入型命令只标记 `not-run` 并提示手工确认，不自动执行（含从 `package.json` 脚本体推断的情况）；命令含占位符或“本次改动”时也标记 `not-run`
- `--format html|json|md`：HTML 报告 / 机器可读 JSON / Markdown 摘要；`--dry-run` 仅与 `--run` 生效，只预览命令不执行
- `--summary <json>`：生成任务汇总页（仅全局且 ≥2 个受影响项目）；输入需非空 `projects` 数组；仅输出 HTML，默认 `docs/verification-report-summary-<17位时间戳>.html`（`--out` 可覆盖）
- 报告影响面：顶部展示变更范围、功能模块、涉及接口、字段说明、其他影响面、受影响文件、重点验证；缺省显示“未提供”并在备注提示补全
- 受影响文件：未提供时自动从 `git diff HEAD` / `git status` 生成并按项目 `root` 过滤；重点验证始终追加合并 P0/P1 Review、risks 与带风险的条目
- `risks` / `rollback` / `evidence` / `metrics`：风险、回滚、证据与指标，报告中独立展示
- 默认输出 `docs/verification-report-<项目|repo|all>-<17位时间戳>.<ext>`（时间戳 `YYYYMMDDHHmmssSSS`），同名追加 `-1` / `-2` 序号，保证每次调用独立；HTML 报告同时生成 `docs/index.html` 历史索引（JSON / Markdown 不写索引），索引按项目标注
- 配置默认读取技能目录 `verification.config.json`，`--config <path>` 可覆盖：`schemaVersion` / `report.outDir` / `report.filePrefix` / `timeoutMs` / `severity` / `checks`
- 输入契约见 `verification.schema.json`（必需 `schemaVersion` 与 `results`）；流程要求同时提供 review、acceptance、DoD、结论与签收；P0/P1 未处理前不提交
- `references/intake-template.md` 用于一次性问清需求 / 变更 / RDC 信息
