#!/usr/bin/env node
/**
 * Tool-agnostic MCP Server for frontend engineering workflows.
 * Transport: MCP stdio (JSON-RPC 2.0). Works with any MCP-compatible client.
 */
import fs from 'node:fs';
import path from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import {
  WORKFLOWS,
  REFERENCES,
  EXAMPLES,
  SCANNER_REFERENCES,
  REQUIRED_WORKFLOW_FILES,
  WORKFLOW_ROOT,
  setWorkspaceRoot,
  configDir,
  readWorkflowDoc,
  readReferenceDoc,
  readExampleDoc,
  readScannerDoc,
  projectsSnapshot,
  resolveProjectInWorkspace,
  scannerStatus,
  scanSource,
  scannerDiff,
  scannerEval,
  scannerRules,
  scannerBaseline,
  scannerFeedback,
  validateSarif,
  checkCommitMessage,
  generateVerificationReport,
  selfCheckProject,
  setupProject,
  installWorkflowHooks,
  uninstallWorkflowHooks,
  textResult,
  scriptResult,
  scannerResult
} from './runtime.mjs';

const defaultWorkspace = setWorkspaceRoot();
const server = new McpServer({ name: 'frontend-workflow-mcp', version: '1.3.0' });
const workspaceArg = z.string().optional().describe('目标工作区根目录（默认 WORKSPACE_ROOT 或当前 Git 根）');
const workspaceOf = value => path.resolve(value || defaultWorkspace);

// ---------- Tools ----------
server.tool(
  'list_workflows',
  '列出可用的前端工作流指南（需求实现、变更实现、开发规范、提交规范）。',
  {},
  async () => textResult(WORKFLOWS.map(({ name, title }) => ({ name, title, resourceUri: `workflow://${name}` })))
);

server.tool(
  'get_workflow',
  '获取指定工作流的完整通用指南（步骤、验收标准、DoD、硬性禁止、报告与提交要求）。',
  { name: z.enum(WORKFLOWS.map(item => item.name)), workspaceRoot: workspaceArg },
  async ({ name }) => textResult(readWorkflowDoc(name))
);

server.tool(
  'get_reference',
  '获取共享参考文档（项目范围规则、验证方案、信息收集模板）。',
  { name: z.enum(REFERENCES.map(item => item.name)), workspaceRoot: workspaceArg },
  async ({ name }) => textResult(readReferenceDoc(name))
);

server.tool(
  'get_example',
  '获取工作流完整案例（需求实现、变更实现、提交与推送）。',
  { name: z.enum(EXAMPLES.map(item => item.name)) },
  async ({ name }) => textResult(readExampleDoc(name))
);

server.tool(
  'list_projects',
  '读取目标工作区的项目清单 projects.json；缺失时按 package.json 推导。',
  { workspaceRoot: workspaceArg },
  async ({ workspaceRoot }) => textResult(projectsSnapshot(workspaceOf(workspaceRoot)))
);

server.tool(
  'resolve_project',
  '按名称/别名、改动文件或当前目录解析目标项目。',
  {
    name: z.string().optional().describe('项目名、别名或 root 末级目录名'),
    files: z.array(z.string()).optional().describe('改动文件列表（按最长路径匹配）'),
    cwd: z.string().optional().describe('当前工作目录'),
    workspaceRoot: workspaceArg
  },
  async ({ name, files, cwd, workspaceRoot }) =>
    textResult(resolveProjectInWorkspace(workspaceOf(workspaceRoot), { name, files, cwd }))
);

server.tool(
  'check_commit_message',
  '按模板校验提交信息（标题与正文空行、三行变更、逐行验证/检查、禁用 trailer、需求背景）。',
  {
    messageFile: z.string().optional().describe('提交信息文件路径'),
    message: z.string().optional().describe('直接提供提交信息文本'),
    type: z.enum(['需求', '变更']).optional().describe('提交类型，需求类强制校验需求背景'),
    workspaceRoot: workspaceArg
  },
  async ({ messageFile, message, type, workspaceRoot }) =>
    scriptResult(checkCommitMessage({ messageFile, message, type, workspace: workspaceOf(workspaceRoot) }))
);

server.tool(
  'generate_verification_report',
  '生成独立验证报告（HTML / JSON / Markdown），支持 --run 执行项目命令、--project 过滤与 --summary 汇总。',
  {
    inputFile: z.string().optional().describe('输入 JSON 文件路径'),
    inputJson: z.union([z.string(), z.record(z.any())]).optional().describe('输入 JSON 对象或字符串'),
    out: z.string().optional().describe('输出文件路径'),
    project: z.string().optional().describe('目标项目名 / repo'),
    run: z.boolean().optional().describe('自动执行项目检查命令'),
    summary: z.string().optional().describe('任务汇总 JSON 文件路径'),
    format: z.enum(['html', 'json', 'md']).optional(),
    lang: z.enum(['zh', 'en']).optional(),
    dryRun: z.boolean().optional().describe('仅预览将要执行的命令'),
    config: z.string().optional().describe('自定义配置文件路径'),
    workspaceRoot: workspaceArg
  },
  async (args) => scriptResult(generateVerificationReport({ ...args, workspace: workspaceOf(args.workspaceRoot) }))
);

server.tool(
  'self_check_project',
  '扫描工作区前端项目，检查（或 --write 生成）projects.json 与 project-profile.md。',
  { write: z.boolean().optional().describe('生成或更新配置'), workspaceRoot: workspaceArg },
  async ({ write, workspaceRoot }) => scriptResult(selfCheckProject({ write, workspace: workspaceOf(workspaceRoot) }))
);

server.tool(
  'setup_project',
  '一键接入工作流：探测前端项目、生成/更新 projects.json 与仓库级档案，并可安装 Git hooks。',
  {
    hooks: z.boolean().optional().describe('同时安装 pre-commit / pre-push / commit-msg'),
    workspaceRoot: workspaceArg
  },
  async ({ hooks, workspaceRoot }) => scriptResult(setupProject({ hooks, workspace: workspaceOf(workspaceRoot) }))
);

server.tool(
  'install_workflow_hooks',
  '安装或卸载 Git hooks（pre-commit / pre-push / commit-msg），保留并串联原有 hook。',
  {
    commitMsg: z.boolean().optional().describe('同时安装 commit-msg 包装'),
    noPrePush: z.boolean().optional().describe('不安装 pre-push'),
    uninstall: z.boolean().optional().describe('移除本工具安装的 hook 并恢复 .orig'),
    workspaceRoot: workspaceArg
  },
  async ({ commitMsg, noPrePush, uninstall, workspaceRoot }) => {
    const workspace = workspaceOf(workspaceRoot);
    return uninstall
      ? scriptResult(uninstallWorkflowHooks(workspace))
      : scriptResult(installWorkflowHooks({ commitMsg, noPrePush, workspace }));
  }
);

server.tool(
  'validate_workflow_config',
  '校验项目清单与工作流包结构（只读，不执行外部脚本）。',
  { workspaceRoot: workspaceArg },
  async ({ workspaceRoot }) => {
    const workspace = workspaceOf(workspaceRoot);
    const snapshot = projectsSnapshot(workspace);
    const missing = REQUIRED_WORKFLOW_FILES.filter(file => !fs.existsSync(path.join(WORKFLOW_ROOT, file)));
    return textResult({
      ok: missing.length === 0 && snapshot.configValidationErrors.length === 0 && !snapshot.configError,
      missingFiles: missing,
      configValidationErrors: snapshot.configValidationErrors,
      configError: snapshot.configError,
      hasProjectsConfig: Boolean(snapshot.config),
      derivedProjectCount: snapshot.derivedConfig ? snapshot.derivedConfig.projects.length : 0
    });
  }
);

// ---------- Scanner tools (Python CLI) ----------
server.tool(
  'scanner_status',
  '检查前端安全扫描器是否可用（扫描器目录、Python 版本、环境变量覆盖）。',
  { workspaceRoot: workspaceArg },
  async ({ workspaceRoot }) => textResult(scannerStatus(workspaceOf(workspaceRoot)))
);

server.tool(
  'get_scanner_reference',
  '读取扫描器 Skill 原文、标准映射、契约、威胁模型、验证清单或配置模板。',
  { name: z.enum(SCANNER_REFERENCES.map(item => item.name)), workspaceRoot: workspaceArg },
  async ({ name, workspaceRoot }) => textResult(readScannerDoc(name, workspaceOf(workspaceRoot)))
);

server.tool(
  'scan_source',
  '静态扫描前端源码/构建产物/SourceMap/URL，输出 SARIF、Markdown、HTML、JSON、SBOM。退出码 1 表示确认可阻断 finding，2/3/4 为工具问题。',
  {
    target: z.string().describe('目录、文件、.map 或 http(s) URL；相对路径按工作区根解析'),
    report: z.string().optional().describe('逗号分隔：sarif,markdown,html,json,cyclonedx'),
    out: z.string().optional().describe('输出目录（相对路径按工作区根解析）'),
    failOn: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
    ai: z.enum(['offline', 'online']).optional(),
    vex: z.string().optional().describe('VEX/CSAF JSON 路径'),
    baseline: z.string().optional().describe('已接受风险基线 JSON 路径'),
    sbom: z.enum(['cyclonedx', 'cyclonedx-1.6', 'cyclonedx-1.5', 'saasbom']).optional(),
    onlineCve: z.boolean().optional().describe('额外查询 OSV 在线 CVE'),
    config: z.string().optional().describe('.scanner.yml 路径'),
    lang: z.enum(['zh-CN', 'en-US']).optional(),
    verifyRules: z.boolean().optional().describe('扫描前校验规则库完整性'),
    depth: z.number().int().optional().describe('URL 抓取深度'),
    maxFileSize: z.number().int().optional().describe('跳过超过该字节数的文件'),
    treeSitter: z.boolean().optional().describe('启用 vendored tree-sitter 路径'),
    rust: z.boolean().optional().describe('启用 Rust/pyO3 原生路径（缺失时回退）'),
    redact: z.boolean().optional().describe('true=脱敏；false=不脱敏'),
    sourcemap: z.boolean().optional().describe('恢复 sourcesContent'),
    workspaceRoot: workspaceArg
  },
  async (args) => scannerResult(scanSource(args, workspaceOf(args.workspaceRoot)))
);

server.tool(
  'scanner_diff',
  '对比 Python AST、降级正则、tree-sitter、Rust 四路 dangerousApi 命中是否一致。',
  {
    target: z.string().describe('扫描目标'),
    config: z.string().optional(),
    treeSitter: z.boolean().optional(),
    rust: z.boolean().optional(),
    workspaceRoot: workspaceArg
  },
  async (args) => scannerResult(scannerDiff(args, workspaceOf(args.workspaceRoot)))
);

server.tool(
  'scanner_eval',
  '运行 G7 评测集；可用 dataset 接入外部 JSONL 标注集。',
  {
    out: z.string().optional().describe('指标 JSON 输出路径'),
    dataset: z.string().optional().describe('独立标注集 JSONL 路径'),
    workspaceRoot: workspaceArg
  },
  async (args) => scannerResult(scannerEval(args, workspaceOf(args.workspaceRoot)))
);

server.tool(
  'scanner_rules',
  '校验规则库哈希清单，或重新生成 rules.manifest.json。',
  {
    verify: z.boolean().optional().describe('校验规则哈希'),
    writeManifest: z.boolean().optional().describe('重新生成清单（会写文件）'),
    workspaceRoot: workspaceArg
  },
  async (args) => scannerResult(scannerRules(args, workspaceOf(args.workspaceRoot)))
);

server.tool(
  'scanner_baseline',
  '从 results.json 生成已接受风险基线。',
  {
    fromFile: z.string().describe('results.json 路径'),
    out: z.string().optional().describe('基线输出路径'),
    reason: z.string().optional(),
    owner: z.string().optional(),
    days: z.number().int().optional(),
    create: z.boolean().optional(),
    workspaceRoot: workspaceArg
  },
  async (args) => scannerResult(scannerBaseline(args, workspaceOf(args.workspaceRoot)))
);

server.tool(
  'scanner_feedback',
  '把误报规则转换成 context_deny 候选 YAML，供人工确认后并入规则库。',
  {
    falsePositive: z.string().describe('规则 ID 或 finding 标识'),
    reason: z.string().optional(),
    context: z.string().optional().describe('加入 context_deny 的 token'),
    fromFile: z.string().optional().describe('results.json 路径'),
    out: z.string().optional().describe('候选 YAML 输出路径'),
    workspaceRoot: workspaceArg
  },
  async (args) => scannerResult(scannerFeedback(args, workspaceOf(args.workspaceRoot)))
);

server.tool(
  'validate_sarif',
  '按 SARIF 2.1.0 schema 校验扫描报告。',
  {
    file: z.string().describe('results.sarif 路径'),
    workspaceRoot: workspaceArg
  },
  async ({ file, workspaceRoot }) => scannerResult(validateSarif({ file }, workspaceOf(workspaceRoot)))
);

// ---------- Resources ----------
for (const item of WORKFLOWS) {
  const uri = `workflow://${item.name}`;
  server.resource(`workflow-${item.name}`, uri, { title: item.title, mimeType: 'text/markdown' }, async () => ({
    contents: [{ uri, mimeType: 'text/markdown', text: readWorkflowDoc(item.name) }]
  }));
}

for (const item of REFERENCES) {
  const uri = `reference://${item.name}`;
  server.resource(`reference-${item.name}`, uri, { title: item.title, mimeType: 'text/markdown' }, async () => ({
    contents: [{ uri, mimeType: 'text/markdown', text: readReferenceDoc(item.name) }]
  }));
}

for (const item of EXAMPLES) {
  const uri = `example://${item.name}`;
  server.resource(`example-${item.name}`, uri, { title: item.title, mimeType: 'text/markdown' }, async () => ({
    contents: [{ uri, mimeType: 'text/markdown', text: readExampleDoc(item.name) }]
  }));
}

for (const item of SCANNER_REFERENCES) {
  const uri = `scanner://${item.name}`;
  const mimeType = item.file.endsWith('.json') ? 'application/json' : 'text/markdown';
  server.resource(`scanner-${item.name}`, uri, { title: item.title, mimeType }, async () => ({
    contents: [{ uri, mimeType, text: readScannerDoc(item.name, defaultWorkspace) }]
  }));
}

server.resource('config-projects', 'config://projects', { title: '项目清单', mimeType: 'application/json' }, async () => {
  const snapshot = projectsSnapshot(defaultWorkspace);
  const file = path.join(snapshot.configDir, 'projects.json');
  if (snapshot.configError) throw new Error(`projects.json 解析失败：${snapshot.configError}（${file}）`);
  if (snapshot.config) {
    return { contents: [{ uri: 'config://projects', mimeType: 'application/json', text: fs.readFileSync(file, 'utf8') }] };
  }
  const derived = snapshot.derivedConfig || { schemaVersion: 1, defaultProject: '', projects: [] };
  const text = JSON.stringify({
    ...derived,
    _source: 'derived',
    _note: `尚未生成项目清单（${file}）；以上为自动探测结果，可调用 setup_project 或 self_check_project(write=true) 生成。`
  }, null, 2);
  return { contents: [{ uri: 'config://projects', mimeType: 'application/json', text }] };
});

server.resource('config-project-profile', 'config://project-profile', { title: '仓库级项目档案', mimeType: 'text/markdown' }, async () => {
  const file = path.join(configDir(defaultWorkspace), 'project-profile.md');
  if (fs.existsSync(file)) {
    return { contents: [{ uri: 'config://project-profile', mimeType: 'text/markdown', text: fs.readFileSync(file, 'utf8') }] };
  }
  const template = fs.readFileSync(path.join(WORKFLOW_ROOT, 'project-profile.example.md'), 'utf8');
  const text = `<!-- 尚未生成仓库级项目档案（${file}）；以下为模板，可调用 setup_project 或 self_check_project(write=true) 生成。 -->\n\n${template}`;
  return { contents: [{ uri: 'config://project-profile', mimeType: 'text/markdown', text }] };
});

// ---------- Prompts ----------
function workflowPrompt (name, args, task, extra = '') {
  const guide = readWorkflowDoc(name);
  const context = [
    `任务：${task}`,
    args.project ? `目标项目：${args.project}（先通过 list_projects / resolve_project 确认范围）` : '范围：先通过 list_projects 判断受影响项目',
    args.ticket ? `工单：${args.ticket}` : '',
    extra
  ].filter(Boolean).join('\n');
  return {
    messages: [
      {
        role: 'user',
        content: {
          type: 'text',
          text: `请严格按照以下通用工作流执行任务。\n\n${context}\n\n--- 工作流指南 ---\n${guide}\n\n请先输出方案与范围确认，再实施；未实跑的验证一律标注未实跑，提交前通过 generate_verification_report 生成独立报告并调用 check_commit_message 校验提交信息。`
        }
      }
    ]
  };
}

server.registerPrompt('requirement-workflow', {
  title: '需求实现工作流',
  description: '新增页面 / 组件 / 模块 / 路由 / 接口联调的完整流程',
  argsSchema: { task: z.string(), project: z.string().optional(), ticket: z.string().optional() }
}, async (args) => workflowPrompt('requirement-implementation', args, args.task));

server.registerPrompt('change-workflow', {
  title: '变更实现工作流',
  description: '缺陷修复 / 交互样式调整 / 逻辑修正 / 性能优化的完整流程',
  argsSchema: { task: z.string(), project: z.string().optional(), ticket: z.string().optional() }
}, async (args) => workflowPrompt('change-implementation', args, args.task));

server.registerPrompt('commit-workflow', {
  title: '提交信息与推送',
  description: '按【变更内容】模板生成并校验提交信息、执行提交前检查',
  argsSchema: { summary: z.string(), type: z.string().optional(), project: z.string().optional(), report: z.string().optional() }
}, async (args) => {
  const guide = readWorkflowDoc('commit-convention');
  return {
    messages: [{
      role: 'user',
      content: {
        type: 'text',
        text: `请按以下提交规范为本次改动生成完整提交信息：\n\n改动摘要：${args.summary}\n类型：${args.type || '待判断'}\n项目：${args.project || '按 projects.json 判定'}\n报告：${args.report || '提交前先生成独立验证报告'}\n\n--- 提交规范 ---\n${guide}\n\n先实跑检查命令，再输出提交信息并调用 check_commit_message 校验；未经用户确认不执行 commit / push。`
      }
    }]
  };
});

server.registerPrompt('code-review', {
  title: '前端代码评审',
  description: '按可访问性、性能、安全与工程质量基线评审前端代码',
  argsSchema: { focus: z.string().optional() }
}, async (args) => {
  const guide = readWorkflowDoc('frontend-development-standards');
  return {
    messages: [{
      role: 'user',
      content: {
        type: 'text',
        text: `请按以下通用前端开发规范评审当前改动${args.focus ? `，重点：${args.focus}` : ''}。逐条给出结论与依据，不适用项注明原因。\n\n--- 前端开发规范 ---\n${guide}`
      }
    }]
  };
});

server.registerPrompt('security-scan', {
  title: '前端源码安全扫描',
  description: '静态扫描源码/构建产物/SourceMap/URL，输出 SARIF、Markdown、HTML、JSON 与 SBOM',
  argsSchema: {
    target: z.string().describe('扫描目标：目录、文件、.map 或 URL'),
    out: z.string().optional().describe('输出目录，默认 docs/cve'),
    focus: z.string().optional().describe('关注点，如密钥泄漏、危险 API、依赖 CVE')
  }
}, async (args) => {
  const guide = readScannerDoc('skill', defaultWorkspace);
  return {
    messages: [{
      role: 'user',
      content: {
        type: 'text',
        text: `请对 ${args.target} 执行前端源码安全扫描。${args.focus ? `重点：${args.focus}。` : ''}\n\n先用 scanner_status 确认扫描器可用；再调用 scan_source，输出目录为 ${args.out || 'docs/cve'}，报告格式 sarif,markdown,html,json,cyclonedx 并生成 saasbom；随后用 validate_sarif 校验 SARIF。\n\n回报 finding 数、严重度分布、报告路径与退出码含义（1=确认可阻断 finding，2/3/4=工具问题），并转述报告中的“降级与提示”“能力边界与残余风险”。不修改源码，不把“扫描未报”解释为“没有漏洞”。\n\n--- 扫描器 Skill 原文 ---\n${guide}`
      }
    }]
  };
});

// ---------- Start ----------
const transport = new StdioServerTransport();
await server.connect(transport);
