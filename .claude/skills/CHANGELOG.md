# Changelog

本文件记录 Trae 前端 Skills 的版本变更，格式参考 Keep a Changelog。

## [Unreleased]

### Fixed

- `install-git-hooks.mjs` 支持在非 Git 工作区优雅卸载（`--uninstall` 直接退出 0），git 探测改为捕获 stderr，不再向控制台泄漏 `fatal: not a git repository`
- `pre-commit.mjs` 的 `git rev-parse` 改为捕获 stderr，非 Git 目录下不再泄漏 git fatal 输出
- 适配项目级技能目录与品牌：文档 / 脚本路径统一为 `.claude/skills`，README / usage.html 文案同步 CodeBuddy；脚本工作区定位、全局配置目录、Git hooks 暂存区检测与 MCP 扫描器发现按任意 `<.目录>/skills` 识别，不再限定固定目录名，包含 4 个 `SKILL.md`、共享规则、发布清单、报告模板与扫描器
- 修正文档中不存在的根 `package.json` 校验脚本（`npm run validate` / `npm test` / `npm run check`），改为直接运行 `node .claude/skills/scripts/...`
- 补齐 `projects.json` 中文档已引用的别名（`web` → `dc`、`wap` → `h5`），修正 `project-profile.md` 的技能目录路径
- 恢复 `frontend-source-security-scanner/scanner/ast.py` 的增量行号统计优化，避免压缩产物上的 O(n²) tokenize 退化

### Changed

- 新增工具无关 MCP Server（`mcp-server/`，21 tools / 22 resources / 5 prompts）与根 README / LICENSE
- 同步 `mcp-server/workflow` 与 `.claude/skills` 的脚本修复：MCP 侧 `check-commit-msg.mjs` 捕获 git stderr、`setup.mjs` 按 `WORKSPACE_ROOT` 扫描工作区；MCP Server 升级 1.3.0，内嵌工作流包版本对齐 1.11.3
- 按当前交付仓库重建 `projects.json` / `project-profile.md`：移除不存在的 `web-sdwan` / `wap-sdwan` 条目，登记唯一项目 `mcp-server`（npm / `npm run test`）；仓库信息改为 CVE（GitHub），推送约定区分 GitHub 与 Gerrit
- 命中「需求 / 变更 / RDC」后不再强制开场 `git pull`、脏工作树不再停止：仅在工作树干净时尝试 `git pull --ff-only`，脏树、无 upstream、冲突或网络失败只提示后继续；上游落后仍由 pre-push 在推送前拦截
- 同步调整两个实现 skill、`prefix-rules.md`、上传包入口、`README` / `usage.html` 摘要及 `validate-skills.mjs` 的必含项与回归用例
- 按脚本实际实现同步全部说明文档：移除已删除的上传包 / `package:upload` / `test:upload` / 根 `scripts/` 说明，改为目录分发与根 `package.json` 的 `validate` / `test` / `check`；修正报告默认文件名（`<项目|repo|all>` + 17 位时间戳）、报告 ID 范围、`--config`、`--project` 别名解析、`--summary` 仅 HTML、`--format` 差异、`--run` 写入型 / 占位符命令处理、`changes` 输入形态与截断上限、`location` / `callPaths` / `diagnosis` 区块、整体结果判定、DoD 简写与 focus 合并规则；同步 `project-profile.md` 的仓库描述与 `defaultProject`，并在 `README.md` 目录结构补充 `projects.example.json` / `projects.json`

## [1.11.3] - 2026-12-14

### Changed

- 验证报告基础用法补齐到 `references/verification.md`：`--run`、`--out`、`--project`（含 `repo`）、`--summary`、`--lang` / `--format` / `--dry-run`
- 修正“提交前生成”与“提交后更新同一报告”未使用同一 `--out` 的示例
- 上传包入口 SKILL.md 同步验证报告命令说明
- 上传包内 `verification.md` 将源码仓库工具标注为「源码仓库」；`usage.html` 接入步骤、`install-git-hooks` 帮助与 `verification-report` 文件头用法同步

## [1.11.2] - 2026-12-14

### Changed

- 清理移除前端项目后的冗余：删除根级 `.eslintrc.cjs`；验证矩阵移除不存在的 check-syntax / verify-docs / e2e-skill-package / check-all 引用，补充 `test:upload` 与 `npm run check`
- `references/verification.md` 的 `wap-sdwan` 依赖说明改为消费项目；汇总示例 root 改为 `apps/h5` / `apps/dc`
- CI 增加上传包结构回归；版本 1.11.2

## [1.11.1] - 2026-12-14

### Changed

- `setup.mjs --hooks` 默认安装 commit-msg 包装：串联原 Gerrit hook 并运行 `check-commit-msg.mjs`，拒绝 `Co-Authored-By` 与不合规提交信息
- README / usage.html / commit-convention 同步 hooks 说明；新增 `setup --hooks` 安装 commit-msg 的回归用例

## [1.11.0] - 2026-12-14

### Added

- `scripts/package-upload.mjs`：把 4 个技能聚合为 Trae 可上传的单技能包 `release/upload/sdnc-frontend-workflow.zip`
- 上传包根级 `SKILL.md`、`references/`（四个技能正文 + 共享规则）、`scripts/`（self-check / check-commit-msg / verification-report）、`templates/` 与示例配置
- `npm run package:upload` 与 `scripts/test-package-upload.mjs` 结构回归

### Changed

- 脚本工作区定位改为 `findWorkspaceRoot`：兼容 `.trae/skills` 多技能、`.trae/skills/<skill>` 单技能与全局技能布局
- README / usage.html 增加 Trae 上传步骤；版本 1.11.0

### Fixed

- 上传包内 `.trae/skills` 路径统一重写为包内相对路径

## [1.10.6] - 2026-12-14

### Changed

- 全量验证 skill 结构、触发规则、命中日志、先拉取代码、提交规范与回归用例：validate 0 错误 / 0 警告，回归全部通过
- `usage.html` 版本号从 1.10.2 同步至 1.10.6；`README.md` / `usage.html` 内嵌定义重新同步
- `validate-skills.mjs` 新增 `usage.html` 版本号与 `VERSION` 一致性校验，避免文档版本漂移

## [1.10.5] - 2026-12-14

### Changed

- 两个实现 skill 命中后先执行 `git pull` 同步代码，再进入拆分 / 复现流程；拉取失败、冲突或无 upstream 时停止并反馈，不强制重置
- `RDC` 仅登记工单时不拉取，路由到实现时再拉取；触发反馈与 `description` 同步
- `validate-skills.mjs` 增加「同步代码 / git pull」必含项校验与回归用例

## [1.10.4] - 2026-12-14

### Changed

- 前缀触发兼容多种相近写法：分隔符支持冒号、逗号、顿号、分号、空白、连接符、竖线、斜杠、箭头；项目范围支持 `【】` / `[]` / `（）` / `()` / `〈〉` / `《》` / `「」` / `『』` 与裸项目名；关键词后直连标签（`变更【dc】`、`变更dc`）也触发
- `projects.json` 新增可选 `aliases`：`--project` 与聊天前缀裸名支持别名、`root` 末级目录名；项目名大小写不敏感，全角字母 / 数字归一化为半角；重复标识由 `validate-skills.mjs` 拦截
- 裸项目名未匹配登记项目时按任务内容处理；显式未知标签仍列候选并停止
- 命中后在回复第一行打印 `[skill] 命中 ...｜前缀｜范围｜任务` 日志，便于确认是否命中；未命中不打印
- 同步 `prefix-rules.md`、两个实现 skill、提交规范、验证规范、`projects.example.json`、项目档案模板与 README / usage.html；新增别名路由回归测试

## [1.10.3] - 2026-12-14

### Changed

- 提交标题改为 `【变更内容】：【项目名称】【功能模块】<动作+对象+结果>`：项目名称与功能模块各用 `【】` 包裹、之间不加空格，模块右括号后直接接内容
- `check-commit-msg.mjs` 按新格式校验，项目名称非大写时给出警告；`validate-skills.mjs` 拦截旧 `[模块]` 格式及多余空格
- `project-profile` 模板、示例与验证报告规范同步新标题格式

## [1.10.2] - 2026-12-14

### Changed

- 版本号更新至 1.10.2，包含 1.10.1 的“代码查看按文件拆分”改动

## [1.10.1] - 2026-12-14

### Changed

- 报告“代码查看”按文件拆分：先展示文件概览（变更类型 / 增删行数），每个文件独立折叠 diff
- 新增“展开全部 / 收起全部”，避免整段 patch 堆在一起难读
- 支持整段 `changes.patch` 与 `changes.files[]` 两种输入，自动解析 `diff --git` 分段

## [1.10.0] - 2026-12-14

### Added

- pre-push 守卫：落后上游或校验失败时阻止 push；`setup --hooks` 默认安装 pre-commit + pre-push
- 报告追溯：报告 ID、change 链接、`report-id` / `report-change` 元数据；提交“检查”写报告路径与报告 ID，形成 commit ↔ report 双向引用
- 任务汇总展示各项目报告 ID 与变更链接
- `sync-definitions.mjs` 一键同步 README / usage.html 内嵌定义

### Changed

- 范围优先级：仓库级 > 单项目 > 输入 `scope` > 项目级，避免 `data.scope` 覆盖仓库级 / 单项目
- `validate-skills.mjs` 新增内嵌定义一致性、模板新占位符、pre-push 与同步脚本必需文件校验
- 报告缺失影响面时自动在备注提示补全
- `--help` 补齐 `--summary`、项目/范围命名与影响面说明

### Fixed

- `data.scope=global` 与 `--project repo` / 单项目冲突时范围标识错误
- 汇总页 `scope=project/repo` 误显示为“全局”

## [1.9.0] - 2026-12-14

### Added

- 报告顶部“变更范围与影响面”：变更范围、功能模块、涉及接口、字段说明、其他影响面、受影响文件
- 独立“重点验证 / 风险热点”区：合并显式 focus、P0/P1 Review 发现、risks 与带风险的条目
- 受影响文件未提供时自动从 `git diff` / `git status` 生成，手工条目按路径覆盖说明与风险
- 输入 JSON 新增 `scopeNote` / `outOfScope` / `modules` / `apis` / `fields` / `impacts` / `affectedFiles` / `focus`

### Changed

- 报告结构改为“影响面优先、代码 diff 作为技术细节”，便于普通用户快速理解改了什么
- 需求 / 变更 skill 与 DoD 要求报告影响面齐全；缺失项显示“未提供”
- 显式空数组显示“无功能模块变更 / 无接口变更 / 无字段变更 / 无其他影响面”

## [1.8.0] - 2026-12-14

### Added

- 单项目 / 多项目场景矩阵：单项目无标签按唯一项目处理，一份报告、一个提交、不生成汇总；多项目全局按受影响项目拆分
- 多项目报告产出：默认文件名带项目/范围；新增任务汇总页 `--summary`；索引按项目标注并排序
- 报告头新增范围标识（全局 / 单项目 / 项目级 / 仓库级）与 `report-project` / `report-scope` 元数据

### Changed

- 单项目档案文案改为“单项目”，不再固定写“多前端项目”
- 全局范围只有 1 个项目受影响时按单项目简化，不生成任务汇总
- 验证报告默认文件名为 `verification-report-<项目|repo>-<时间戳>`
- 两个实现 skill、提交规范、验证文档、README / usage.html 同步单/多项目矩阵

### Fixed

- 多项目报告文件名不含项目、索引无法区分项目、缺少任务级汇总入口

## [1.7.0] - 2026-12-14

### Added

- 项目范围标签：`需求：【h5】` / `需求:[H5]` / `变更：【dc】`，`【】` 与 `[]` 等价，项目名大小写不敏感；不带标签按全局处理
- 全局范围拆分：只改实际受影响项目，逐项目生成验证报告，按 `projects.json` 顺序逐项目提交；共享文件单独批次
- RDC 后续内容支持项目范围：`需求：【项目】` / `变更：【项目】` / 裸 `【项目】`；RDC 首行不解析标签

### Changed

- 项目标签优先于改动文件 / cwd / `defaultProject` 路由；未知标签列出候选并停止，多个标签要求一次只选一个
- 两个实现 skill、提交规范、验证报告与 README / usage.html 同步范围规则
- `validate-skills.mjs` 增加项目范围与分批规则一致性校验，`test-skill-scripts.mjs` 增加对应回归

## [1.6.0] - 2026-12-14

### Changed

- 多前端项目改为默认基准：`projects.json` 是项目级唯一来源，即使只有 1 个前端项目也统一生成和使用
- `setup.mjs` / `self-check.mjs --write` 统一生成项目清单与仓库级 `project-profile.md`；未识别到前端框架时按最近的 `package.json` 建兜底项目
- `self-check.mjs` 移除单项目 / 多项目双模式，简化为项目清单模式
- `verification-report.mjs` 始终按 `projects.json` 路由；清单缺失时自动探测并提示生成，不再从 `project-profile.md` 读取验证命令
- `project-profile.md` 只保留仓库级提交 / 推送 / 工单约定；`validate-skills.mjs` 对遗留的项目级章节给出告警
- 四个 skill 的“项目适配”章节改为“项目清单”，统一以 `projects.json` 为项目级来源
- README / usage.html / `project-profile.example.md` / `references/verification.md` 同步多项目基准说明

### Added

- `projects.json` 缺失时的运行期兜底：优先扫描前端项目，未识别到前端框架时取最近的 `package.json`
- 单项目仓库仍生成 `projects.json` 的回归用例

### Removed

- 单项目档案模式：`project-profile.md` 不再记录项目根、技术栈、目录与验证命令

## [1.5.0] - 2026-12-14

### Added

- 多前端项目（全栈 / monorepo）支持：`projects.json` 登记各前端项目，`scripts/lib/projects.mjs` 统一扫描、校验与路由
- `setup.mjs` / `self-check.mjs --write` 只识别含前端框架依赖且带运行脚本的 `package.json`，服务端与工具包不进入清单；多个前端项目时自动生成 `projects.json`
- `verification-report.mjs` 新增 `--project`，按改动文件最长匹配 → cwd → `defaultProject` 解析项目，在项目 `root` 执行命令，报告头部展示项目
- 新增 `projects.example.json` 与 `project-profile.example.md` 的“多前端项目”章节
- 新增 `scripts/tests/projects.test.mjs` 与多项目回归 / E2E 用例

### Changed

- 项目路由统一为 `--project` / `results.json.project` → 改动文件 → cwd → `defaultProject`；跨多个项目且未指定时报错并列出候选
- `validate-skills.mjs` 校验 `projects.json` 结构、路径越界与缺失 `package.json`；新增 `scripts/lib/projects.mjs` 为必需文件
- 两个实现 skill 与 `commit-convention` 的项目适配章节补充多项目规则；README / usage.html 增加多项目说明
- 打包排除本地 `projects.json`（保留 `projects.example.json`）

### Compatibility

- 单项目仓库不生成 `projects.json`，原有行为不变；`project-profile.md` 继续作为单项目与仓库级约定来源

## [1.4.3] - 2026-12-14

### Changed

- 提交信息不再允许追加 `Co-Authored-By` 等签名 trailer；`check-commit-msg.mjs` 遇到 `Co-Authored-By:` 行直接报错
- 提交规范、README 与 usage.html 的自检清单、硬性禁止同步为“只包含模板字段”
- 回归测试从“允许 trailer”改为“拒绝 trailer”

### Removed

- 删除提交规范中允许标准 `Co-Authored-By` trailer 的条款

## [1.4.2] - 2026-12-14

### Changed

- 验证报告流程改为实现与自测后、用户确认提交前生成并交付；提交后在同一报告内更新 commit 哈希
- 报告脚本在工作树有未提交改动时自动标注“待提交”，提交后自动替换为 HEAD 哈希
- README 与 usage.html 内嵌 4 个 SKILL.md 与项目档案模板的可复制区块，usage.html 增加一键复制
- `verify-docs` 跳过围栏代码块，避免内嵌定义中的示例路径误报；新增定义同步脚本与回归测试

## [1.4.1] - 2026-12-14

### Changed

- 验证报告改为每次调用生成一份独立文件：默认文件名加入毫秒，同名追加序号，不覆盖历史报告
- 需求 / 变更 / RDC 流程明确提交后生成且只生成一份报告，绑定当次提交哈希并交付报告路径
- 新增“默认输出每次调用生成独立报告”回归测试

## [1.4.0] - 2026-12-14

### Added

- 新增 ESLint 配置（`.eslintrc.cjs`）与 `scripts/lint-scripts.mjs`，覆盖根级 `scripts/` 与技能 `scripts/`
- 新增 `jsconfig.json` 与 `scripts/type-check.mjs`（安装 TypeScript 后启用 `--checkJs`，未安装时明确提示并跳过）
- CI 增加独立 `lint` 任务（ESLint + 类型检查），并缓存 `wap-sdwan` 依赖
- 根级 `scripts/lib/skills.mjs` 新增 `readText` / `readJson` / `writeText`，统一读取/写入失败提示

### Changed

- 版本升级至 1.4.0
- `package-skills` / `package-marketplace` / `new-skill` / `bump-version` 的 VERSION、LICENSE、manifest、CHANGELOG 读写统一走带友好错误提示的 helper
- `self-check` / `setup` 解析 `package.json` 失败时输出明确原因并退出，不再抛出原始堆栈
- 根级 `package.json` 增加 `syntax`、`lint`、`type-check` 脚本；原 `lint` 语法检查改名 `syntax`
- 修正 lint 发现的两处问题：`install-git-hooks` 内联函数声明、`validate-skills` 正则连续空格
- 验证报告改为全宽流式布局：容器取消 1120px 上限、表格列设置最小宽度并支持横向滚动、打印采用 A4 横向，避免文字列过窄换行；历史索引同步改为全宽自适应网格

### Removed

- 两个实现技能中重复的“验证报告 / 代码 Review”段落合并为一行，细节统一由 `references/verification.md` 承载
- 删除 `verification-report.mjs` 中未使用的 `file` / `additions` / `deletions` / `indexGenerated` 中英文案
- 清理本地示例报告与临时验证索引，仅保留 1.4.0 报告及证据日志

## [1.3.0] - 2026-12-14

### Removed

- 删除 `marketplace.config.json`，合并到 `release-manifest.json` 的 `marketplace` 字段
- 删除根脚本重复的 `findSkillsDirs` / Node 版本守卫 / `copyDir`，抽到 `scripts/lib/skills.mjs`
- 删除 `self-check` 中重复的默认提交模板，改为读取 `project-profile.example.md`
- 删除 README 与 `usage.html` / `references` 重复的接入、验证、提交、FAQ 内容
- 清理本地示例报告与旧版本发布产物

### Changed

- 版本升级至 1.3.0
- `validate-skills` 市场元数据改从 `release-manifest.json` 读取
- 验证报告增加代码查看（`--run` 自动抓 git diff）、Review 代码参考、验证过程与输出详情
- 报告支持 `--format html|json|md`、`--dry-run`、按文件 diff、风险/回滚/证据/指标与 `docs/index.html` 历史索引
- 新增 `verification.schema.json` 输入契约；新增 `scripts/tests/` 标准 `node:test` 测试（含负向用例）与覆盖率脚本
- CI 增加标准测试、覆盖率（Node 24）、发布产物上传；`check-all` 纳入标准测试

## [1.2.0] - 2026-12-14

### Added

- 新增根级 `scripts/e2e-skill-package.mjs`（黑盒消费者验收）与 `scripts/check-all.mjs`（一键校验）
- 新增根级 `scripts/verify-docs.mjs`（Markdown 链接与 examples/references 引用校验）
- 新增 `references/verification.md`（代码逻辑校验 + 业务功能合理性验证）与根级 `scripts/check-syntax.mjs`
- 新增 `.trae/skills/usage.html`（独立使用说明）与 `.trae/skills/scripts/verification-report.mjs`（每次使用的验证报告）
- 新增 `verification.config.json`、`marketplace.config.json`、`templates/verification-report.html`、`references/intake-template.md`
- 新增根级 `scripts/new-skill.mjs`（skill 脚手架）、`scripts/bump-version.mjs`（版本升级）与 `.github/workflows/skill-check.yml`（跨平台 CI）

### Changed

- pre-commit / install-git-hooks 迁入 `.trae/skills/scripts`；pre-commit 覆盖根级 `scripts/*.mjs` 并随技能包发布
- `install-git-hooks` 支持 `--commit-msg`，保留并串联原 pre-commit / commit-msg，原 hook 更新时刷新 `.orig`
- `setup.mjs` 支持 `--hooks`；`self-check --write` 生成默认提交模板
- `check-commit-msg` 支持 `COMMIT_TYPE` 环境变量、小写工单号；对缺失文件、参数缺值、未知参数明确报错
- `validate-skills` 清理重复项目收集与未使用变量；增加 description 前缀约束、README 引用与本地链接、模板空格、验证方案章节检查；skill 列表改由 manifest 读取，并校验 marketplace.config.json 一致性
- 市场打包从 `marketplace.config.json` 读取技能元数据，新增 skill 脚手架同步登记 manifest 与市场配置
- README 增加“验证方案”（结构、回归、E2E、跨版本、幂等、文档完整性）并完善引入步骤；修正 setup 路径、正文段数与 Node 版本表述
- `check-all` 纳入语法与文档校验；打包步骤支持 `--skip-checks` 避免重复校验
- 验证方案新增代码逻辑校验与业务功能合理性验证；验证流程要求每次使用后生成 HTML 验证报告
- 验证报告增加代码 Review 区块（summary + findings）；需求/变更流程要求每次自审并写入报告
- 验证报告支持 `--run`（读取项目档案命令）、schemaVersion、acceptance、DoD、结论/签收、`--lang` 与时间戳命名；整体状态纳入 P0/P1
- hook 支持 `--uninstall`；`self-check --write` 写前备份档案；子进程增加超时
- 补充“同一任务后续消息沿用当前流程”规则

### Fixed

- pre-commit 暂存删除根脚本时不再对不存在文件执行 `node --check`
- `validate-skills` 修复多行 Markdown 链接误报
- `install-git-hooks` 保留并串联已有 hook；原 hook 更新时可刷新 `.orig`

## [1.1.0] - 2026-12-11

### Added

- 新增 `references/prefix-rules.md`，作为前缀规则唯一来源，包含匹配边界、行为、RDC 流程与触发/不触发示例
- 新增 `scripts/test-skill-scripts.mjs`，覆盖提交信息校验的新旧格式、RDC、`--type`、空结论与多结论等回归用例
- 新增 `scripts/pre-commit.mjs` 与 `scripts/install-git-hooks.mjs`，暂存区包含 `.trae/skills` 改动时自动跑测试与结构校验

### Changed

- 需求 / 变更实现流程改为**前缀触发**：仅当用户消息开头（忽略前置空白）为「需求」「变更」或「RDC」时启动，关键词出现在句中、句尾或任意其他位置不再触发
- 前缀后必须接冒号、空格、换行或消息结束；“需求分析”“变更日志”这类直接连写不触发
- 只发前缀（如仅「需求」）时提示补充任务；多个前缀以第一个为准；RDC 同消息已带内容时直接按内容路由
- 「RDC」仅给单号/标题时不实现：先要求用户补充需求或变更内容，再按内容路由，不按标题猜测
- 无前缀消息不加载实现 skill，按普通任务直接处理，不追问补前缀
- 同步 README 触发规则、使用方式、常见问题与目录结构
- 市场单技能包打包时同步 `references/`，并将项目级路径改写为包内相对路径；包内 README 补充前缀使用说明
- 提交首行模板调整为 `【变更内容】：[模块] 动作+对象+结果`，模块右括号后加一个空格；`check-commit-msg.mjs` 与 `validate-skills.mjs` 同步校验
- 允许在提交信息末尾追加标准 `Co-Authored-By` trailer
- `check-commit-msg.mjs` 支持 `--type 需求|变更`、RDC 大小写、结论单行与空条目校验
- `setup.mjs` / `self-check.mjs` 改为递归探测子目录中的 `package.json`；`validate-skills.mjs` 去重项目列表并增加前缀引用、模板空格校验
- `validate-skills.mjs` 支持 `--skills <目录>` 以便测试；增加规则文件漂移、前缀分隔符与模板空格检查
- `check-commit-msg.mjs` 对缺失文件、`--type` 缺值、未知参数给出明确错误
- 打包脚本打包前运行 `validate-skills.mjs` 与 `test-skill-scripts.mjs`；技能目录查找改为递归
- `setup.mjs` 增加 Node <18 提示
- 打包脚本增加 Node ≥ 18 检查；`references/` 只随两个实现技能打包

## [1.0.0] - 2026-12-11

### Added

- 4 个 Trae 项目级技能：
  - `requirement-implementation`
  - `change-implementation`
  - `frontend-development-standards`
  - `commit-convention`
- 项目档案 `project-profile.md` 与模板 `project-profile.example.md`
- 一键接入 `scripts/setup.mjs`
- 项目自检 `scripts/self-check.mjs`
- 提交信息校验 `scripts/check-commit-msg.mjs`
- 结构与模板校验 `scripts/validate-skills.mjs`
- 需求 / 变更 / RDC 三类真实提交案例
- 项目引入规范、责任分工、升级流程与注意事项
- Trae 市场/全局单技能打包脚本 `scripts/package-marketplace.mjs`

### Changed

- 提交格式统一为：标题 + 需求背景（仅需求类）+ 三行变更 + 逐行验证 / 检查 + 单行结论
- 推送默认 Gerrit `refs/for`，推送前先 `check-commit-msg.mjs` 再 `git pull`
- 项目差异统一由 `project-profile.md` 提供，skill 正文不写死具体项目

### Removed

- `USAGE.md`，内容合并到 `README.md`
- 需求 / 变更技能中重复的质量基线段落，改为引用 `frontend-development-standards`
- 提交技能与案例中重复的示例和 push 流程，统一由 `commit-walkthrough.md` 承载
