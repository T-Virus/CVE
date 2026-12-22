# Frontend Workflow MCP Server

将前端需求实现、变更修复、编码规范、验证报告、提交规范与前端源码安全扫描封装为 **标准 MCP Server**（stdio / JSON-RPC 2.0），供任意支持 MCP 的 AI 客户端使用，不绑定 Trae、CodeBuddy、Claude、Cursor 或其他特定工具，也不需要工具专属的触发词、前缀或命中日志。

当前 Server 版本 `1.3.0`，内嵌工具无关工作流包 `workflow/` 版本 `1.11.3`（与 `.claude/skills` 同源）。

## 启动

```bash
cd mcp-server
npm install
npm start                # 等价于 node src/server.mjs（stdio 传输）
npm test                 # 23 项端到端 MCP 冒烟测试（含真实扫描与 SARIF 校验）
```

环境变量（均可选）：

| 变量 | 说明 | 默认值 |
| --- | --- | --- |
| `WORKSPACE_ROOT` | 目标仓库根目录 | 启动时 `cwd` 所在的 Git 根，否则 `cwd` |
| `WORKFLOW_CONFIG_DIR` | `projects.json` / `project-profile.md` 所在目录 | 未设置时按工作流包与目标工作区的关系选择包内 `workflow/` 或 `<WORKSPACE_ROOT>/.workflow`；当前仓库默认读 `mcp-server/workflow`，要复用 `.claude/skills` 下的本地配置需显式设置 |
| `NODE_BIN` | 安装到 Git hooks 中的 Node 可执行文件；MCP 自身脚本固定使用 `process.execPath` | `node` |
| `PYTHON_BIN` | 扫描器使用的 Python 可执行文件 | 自动探测 `python` / `python3` |
| `SCANNER_DIR` | 扫描器 Skill 目录（含 `scanner/__main__.py`） | 从工作区向上查找 `frontend-source-security-scanner`，以及任意 `<.目录>/skills/frontend-source-security-scanner`（不限定工具目录名），并回退到 Git 根与包内目录 |

## 接入任意 MCP 客户端

在客户端的 MCP 配置中加入（把路径替换为实际绝对路径）：

```json
{
  "mcpServers": {
    "frontend-workflow": {
      "command": "node",
      "args": ["<绝对路径>/mcp-server/src/server.mjs"],
      "env": {
        "WORKSPACE_ROOT": "<目标仓库根目录>"
      }
    }
  }
}
```

或使用包管理器安装后的 bin：`frontend-workflow-mcp`。任何支持 stdio MCP 的客户端（Claude Desktop / Claude Code、Cursor、Windsurf、CodeBuddy、Cline、自研 Agent 等）均可直接连接。

### CodeBuddy（WorkBuddy Code IDE 5.0+）

CodeBuddy 只读取用户级 MCP 配置，不读取仓库内的 `mcp.json`：

- Windows：`%USERPROFILE%\.codebuddy\mcp.json`
- macOS / Linux：`~/.codebuddy/mcp.json`

在 `mcpServers` 中加入以下配置（当前仓库可直接使用 `${workspaceFolder}`）：

```json
{
  "mcpServers": {
    "frontend-workflow": {
      "type": "stdio",
      "command": "node",
      "args": ["${workspaceFolder}/mcp-server/src/server.mjs"],
      "cwd": "${workspaceFolder}"
    }
  }
}
```

保存后在「我的 MCP」中查看连接状态与工具数；本 Server 应显示 21 个 tools、22 个 resources、5 个 prompts。若目标仓库不是当前工作区，需把 `WORKSPACE_ROOT` 写成**字面绝对路径**加入 `env`（`env` 的值不会自动展开 `${workspaceFolder}`）。`args` / `cwd` 支持路径变量。当前仓库的 `projects.json` / `project-profile.md` 位于 `.claude/skills`；若要让 MCP 复用同一份本地配置，在 `env` 中追加 `"WORKFLOW_CONFIG_DIR": "${workspaceFolder}/.claude/skills"`。

扫描器依赖 Python 3.9+（核心依赖 PyYAML，`validate_sarif` 另需 `jsonschema`）。当前仓库会自动定位到 `.claude/skills/frontend-source-security-scanner`（任意 `<.目录>/skills/` 均可自动发现，不限定工具目录名）；其他部署可用 `SCANNER_DIR` 指定扫描器目录。先用 `scanner_status` 确认可用性。

## Tools

| 工具 | 用途 |
| --- | --- |
| `list_workflows` / `get_workflow` | 列出/读取 4 份通用工作流指南（需求、变更、开发规范、提交规范） |
| `get_reference` | 读取范围规则、验证方案、信息收集模板 |
| `get_example` | 读取需求实现、变更实现、提交与推送的完整案例 |
| `list_projects` / `resolve_project` | 从 `projects.json`（缺失时自动探测）读取并按名称/别名/文件/CWD 解析目标项目 |
| `check_commit_message` | 校验提交信息模板（标题空行、三行变更、逐行验证/检查、禁用 trailer、需求背景） |
| `generate_verification_report` | 生成 HTML / JSON / Markdown 验证报告；支持 `--run`、`--project`、`--summary`、`--dry-run` |
| `self_check_project` / `setup_project` | 扫描前端项目，检查或生成配置；`setup_project(hooks=true)` 一键接入并安装 hooks |
| `install_workflow_hooks` | 安装/卸载 pre-commit、pre-push、commit-msg，保留并串联原有 hook |
| `validate_workflow_config` | 只读校验工作流包结构与项目清单 |
| `scanner_status` | 检查扫描器目录、Python 版本与环境变量覆盖 |
| `get_scanner_reference` | 读取扫描器 Skill 原文 / README、标准映射、契约、威胁模型、决策口径、Stage-Gate 与配置 / VEX / CI 模板 |
| `scan_source` | 扫描源码/构建产物/SourceMap/URL，输出 SARIF、Markdown、HTML、JSON、SBOM |
| `scanner_diff` | Python AST / 降级正则 / tree-sitter / Rust 四路差分 |
| `scanner_eval` | 运行 G7 评测集或外部 JSONL 标注集 |
| `scanner_rules` | 校验规则库哈希或重建 manifest |
| `scanner_baseline` / `scanner_feedback` | 生成已接受风险基线 / 误报 context_deny 候选 |
| `validate_sarif` | 按 SARIF 2.1.0 schema 校验报告 |

扫描器退出码语义：`0` 无达标 finding；`1` 存在确认可阻断 finding（工具调用不算失败）；`2/3/4` 为工具、参数或依赖问题（MCP 标记 `isError=true`）。

## Resources

- `workflow://requirement-implementation`、`workflow://change-implementation`、`workflow://frontend-development-standards`、`workflow://commit-convention`
- `reference://scope-rules`、`reference://verification`、`reference://intake-template`
- `example://alarm-dashboard`、`example://list-not-refresh`、`example://commit-walkthrough`
- `scanner://skill`、`scanner://readme`、`scanner://standards`、`scanner://contracts`、`scanner://threat-model`、`scanner://decisions`、`scanner://stage-gate`、`scanner://config-template`、`scanner://vex-template`、`scanner://ci-templates`
- `config://projects`、`config://project-profile`（读取 `WORKFLOW_CONFIG_DIR` 下的本地配置）

## Prompts

- `requirement-workflow`（参数 `task`、`project?`、`ticket?`）
- `change-workflow`（参数 `task`、`project?`、`ticket?`）
- `commit-workflow`（参数 `summary`、`type?`、`project?`、`report?`）
- `code-review`（参数 `focus?`）
- `security-scan`（参数 `target`、`out?`、`focus?`）

## 目录结构

```
mcp-server/
├── src/
│   ├── server.mjs          # MCP 协议注册（tools / resources / prompts）
│   └── runtime.mjs         # 工作区解析、配置读取、Node/Python 子进程桥接
├── workflow/               # 工具无关的工作流包（可独立使用）
│   ├── workflows/          # 4 份通用工作流指南
│   ├── references/         # 范围规则、验证方案、信息收集模板
│   ├── examples/           # 需求、变更、提交的完整案例
│   ├── scripts/            # 项目清单、提交校验、验证报告、自检、接入与 hooks
│   ├── templates/          # 验证报告模板
│   ├── project-profile.example.md / projects.example.json
│   ├── verification.config.json / verification.schema.json
│   └── VERSION
└── tests/server.test.mjs   # MCP 客户端端到端测试
```

`mcp-server/workflow/` 可整体复制到任意仓库或全局安装，不依赖本仓库的 `.claude/skills/`、`docs/cve/` 或任何 AI 工具目录。安全扫描工具通过 `SCANNER_DIR` 或向上的目录探测定位独立安装的 Python 扫描器 Skill，不把扫描器源码复制进 MCP 包。

## 能力边界

本 Server 覆盖四个前端工作流 Skill（需求、变更、开发规范、提交规范）及其验证报告、项目清单、Git hooks 与完整案例能力；代码中使用工具无关的通用描述，不含 CodeBuddy 触发词、前缀日志或 `[skill]` 命中记录。

安全扫描 Skill 已通过 `scan_source` 等工具纳入 MCP：底层仍是同一套 `python -m scanner ...` 静态分析引擎，仅做 SAST / SCA（依赖 CVE）/ Secret 检测，部分覆盖 IaC 与构建配置；不覆盖 DAST、IAST、服务端 API 越权与许可证合规，不宣称合规认证。离线 CVE 库为精选集，未命中不等于无 CVE；可用 `onlineCve=true` 或配置 OSV 插件。扫描未报不等于无漏洞。
