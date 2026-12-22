# 项目档案

> 本仓库为前端源码安全扫描 Skill 与工作流 MCP Server 的交付仓库；项目级清单由 `projects.json` 记录，本文件只保留仓库级提交与推送约定。

## 基本信息

- 仓库：CVE（github.com/T-Virus/CVE，分支 main）
- 项目根：`mcp-server`（唯一项目，见 projects.json）
- Git 仓库根：`.`
- 项目模式：单项目（见 projects.json；defaultProject：frontend-workflow-mcp）
- 包管理器：npm（mcp-server 子目录）；skill 校验脚本直接用 `node .codebuddy/skills/scripts/...` 运行

## 提交与推送

- 提交规范：团队默认（【变更内容】模板）
- 提交模板：

```text
【变更内容】：【项目名称】【功能模块】<动作+对象+结果>

需求背景：<需求来源 / 业务目标 / 关联单号>
变更：
- <现象 / 需求点>
  → <根因 / 现状缺口>
  → <处理>
验证：
- <一条断言，预期值写死>
结论：<验证结果；未实跑写"待复测"，禁止写"通过">
检查：
- <实际命令与结果，如 pnpm lint 0 error / 0 warning>
- <format 检查结果；遗留注明"非本提交引入"，没跑写"未执行">
```

- 需求类必须写 `需求背景：`；变更类可不写
- 变更、验证、检查逐条用 `-`，一条一行；结论单行
- 工单系统：RDC；首行 `RDC:<工单号>: <工单原始标题全文>`
- 推送前：先运行 `check-commit-msg.mjs` 校验提交信息，再 `git pull`；冲突解决并重新验证后 push
- 需求类校验：运行 `check-commit-msg.mjs <消息文件> --type 需求`，强制需求背景非空
- 推送方式：本仓库 remote 为 GitHub（`git push origin main`）；如需 Gerrit 评审则改为 `git push origin HEAD:refs/for/<分支名称>`，禁止直接 `git push` 到受保护分支
- 评审修改：GitHub PR 评审修改后追加提交；Gerrit 流程下用 `git commit --amend` 保留 Change-Id

## 项目特殊约束

- `docs/cve/` 为扫描器报告输出目录（SARIF / Markdown / HTML / JSON / SBOM 等，可由 `python -m scanner scan ... --out` 重新生成），不入库
- `mcp-server/workflow/` 是工具无关的工作流包副本，与 `.codebuddy/skills` 同源：同步功能修复时两侧都要改，并分别跑 `npm test` 与 `test-skill-scripts.mjs` 回归
