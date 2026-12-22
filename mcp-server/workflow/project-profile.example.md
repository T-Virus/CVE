# 项目档案（模板）

> 复制为 `project-profile.md` 后填写。本档案只记录**仓库级**约定；项目级信息（项目根、技术栈、目录、验证命令）统一由目标仓库的 `projects.json` 提供（配置目录见 `config://projects`）。
>
> 运行 `node workflow/scripts/setup.mjs` 会生成 `projects.json` 与本档案骨架；即使只有 1 个前端项目也使用项目清单。

## 基本信息

- 仓库：<仓库名>
- 项目根：`.`
- Git 仓库根：<通常为 `.`；仓库根在上一级时填写对应路径>
- 项目模式：<单项目 / 多前端项目（N 个），见 projects.json；defaultProject：<项目名>>
- 包管理器：见 projects.json

## 提交与推送

- 提交规范：<commitlint / Conventional Commits / 项目模板 / 团队默认>
- 提交模板：

```text
【变更内容】：【项目名称】【功能模块】<动作+对象+结果>

需求背景：<仅需求类>
变更：
- 现象 / 需求点
  → 根因 / 现状缺口
  → 处理
验证：
- ...
结论：...
检查：
- ...
```

- 项目名称与功能模块都用 `【】` 包裹、之间不加空格；功能模块右括号后直接接内容、不加空格；标题与正文之间空一行
- 需求类是否写需求背景：<是 / 否>
- 工单系统：<RDC / Jira / 无>
- 工单首行格式：<如 `RDC:<工单号>: <原始标题全文>` / 无>
- 推送前：先运行 `check-commit-msg.mjs` 校验提交信息，再 `git pull`；冲突解决并重新验证后 push
- 推送方式：Gerrit（refs/for）；非 Gerrit 项目改为常规 push / MR
- 分支与评审：<分支命名、目标分支、审批方式>

## 项目清单（projects.json）

项目级唯一来源，字段与示例见 `projects.example.json`：

- `schemaVersion`：固定为 `1`
- `defaultProject`：无法从改动文件 / cwd 判断时使用
- `exclude`：扫描时跳过的目录（相对仓库根，如 `legacy`、`server/web-admin`）
- `projects[]`：每个前端项目一条
  - `name`：项目名，`--project <name>` 使用
  - `aliases`：可选，项目别名数组（简称 / package name 等），供 `--project` 与聊天前缀裸名匹配；大小写不敏感，全角字母归一化为半角
  - `root`：相对仓库根的项目目录（如 `apps/web`，根目录用 `.`）
  - `framework` / `packageManager`：可留空，`self-check --write` 自动补全
  - `commands`：`lint` / `format` / `typeCheck` / `test` / `build`，在 `root` 下执行
  - `paths`：可选，页面 / 组件 / 接口 / 状态 / 路由 / 国际化 / 请求封装目录

项目解析优先级：`--project` / `results.json` 的 `project` → 改动文件最长匹配 → 当前目录 → `defaultProject`。改动同时覆盖多个项目且未指定时，脚本会报错并列出候选，需显式选择。

单项目仓库同样生成 `projects.json`（只有 1 条），无标签直接按该项目处理：一份报告、一个提交，不生成任务汇总。

服务端代码的 `package.json` 不会出现在 `projects.json`：扫描只收录含前端框架依赖且带 `dev` / `start` / `serve` / `build` 脚本的包。未识别到前端项目时按最近的 `package.json` 建兜底条目。

## 探测提示（无需填写）

- 包管理器：`pnpm-lock.yaml` → pnpm；`yarn.lock` → yarn；`package-lock.json` → npm；`bun.lockb` → bun
- 提交规范：commitlint 配置、`.gitmessage`、`CONTRIBUTING`、近 20 条提交
- 推送方式：`git remote -v`；`.git/hooks/commit-msg` 存在通常为 Gerrit
- 框架与 UI：`package.json` 的 dependencies / devDependencies
- 命令：`package.json` 的 scripts
