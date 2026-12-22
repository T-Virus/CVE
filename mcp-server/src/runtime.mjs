import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  findGitRoot,
  localSkillsDir,
  readProjectsConfig,
  deriveProjectsConfig,
  validateProjectsConfig,
  resolveProject
} from '../workflow/scripts/lib/projects.mjs';

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const WORKFLOW_ROOT = path.join(pkgRoot, 'workflow');
export const SCRIPTS_DIR = path.join(WORKFLOW_ROOT, 'scripts');

export const WORKFLOWS = [
  { name: 'requirement-implementation', title: '需求实现工作流', file: 'workflows/requirement-implementation.md' },
  { name: 'change-implementation', title: '变更实现工作流', file: 'workflows/change-implementation.md' },
  { name: 'frontend-development-standards', title: '前端开发规范', file: 'workflows/frontend-development-standards.md' },
  { name: 'commit-convention', title: '提交规范', file: 'workflows/commit-convention.md' }
];

export const REFERENCES = [
  { name: 'scope-rules', title: '项目范围与工单路由规则', file: 'references/scope-rules.md' },
  { name: 'verification', title: '验证方案与报告规范', file: 'references/verification.md' },
  { name: 'intake-template', title: '需求 / 变更 / 工单信息收集模板', file: 'references/intake-template.md' }
];

export const EXAMPLES = [
  { name: 'alarm-dashboard', title: '需求实现完整案例', file: 'examples/requirement-implementation/alarm-dashboard.md' },
  { name: 'list-not-refresh', title: '变更实现完整案例', file: 'examples/change-implementation/list-not-refresh.md' },
  { name: 'commit-walkthrough', title: '提交与推送完整案例', file: 'examples/commit-convention/commit-walkthrough.md' }
];

export const SCANNER_REFERENCES = [
  { name: 'skill', title: '扫描器 Skill 原文', file: 'SKILL.md' },
  { name: 'readme', title: '扫描器说明', file: 'README.md' },
  { name: 'standards', title: '标准映射与规则元模型', file: 'references/standards.md' },
  { name: 'contracts', title: '插件接口与配置契约', file: 'references/contracts.md' },
  { name: 'threat-model', title: '威胁建模与信任边界', file: 'references/threat-model.md' },
  { name: 'decisions', title: '文档矛盾实现口径', file: 'references/decisions.md' },
  { name: 'stage-gate', title: 'G1–G10 验证清单', file: 'references/stage-gate.md' },
  { name: 'config-template', title: '扫描器配置模板', file: 'assets/.scanner.yml.example' },
  { name: 'vex-template', title: 'VEX 声明示例', file: 'assets/vex.example.json' },
  { name: 'ci-templates', title: 'CI 集成示例', file: 'assets/ci-templates.md' }
];

export const REQUIRED_WORKFLOW_FILES = [
  ...WORKFLOWS.map(item => item.file),
  ...REFERENCES.map(item => item.file),
  ...EXAMPLES.map(item => item.file),
  'scripts/lib/projects.mjs',
  'scripts/check-commit-msg.mjs',
  'scripts/verification-report.mjs',
  'scripts/self-check.mjs',
  'scripts/setup.mjs',
  'scripts/validate-workflow.mjs',
  'scripts/install-git-hooks.mjs',
  'scripts/pre-commit.mjs',
  'scripts/pre-push.mjs',
  'templates/verification-report.html',
  'verification.config.json',
  'verification.schema.json',
  'project-profile.example.md',
  'projects.example.json',
  'VERSION'
];

/** Resolve and pin the target workspace so all scripts agree on the same root. */
export function setWorkspaceRoot (override = '') {
  const root = override
    ? path.resolve(override)
    : (process.env.WORKSPACE_ROOT
      ? path.resolve(process.env.WORKSPACE_ROOT)
      : (findGitRoot(process.cwd()) || process.cwd()));
  process.env.WORKSPACE_ROOT = root;
  return root;
}

export function configDir (workspace) {
  return localSkillsDir(WORKFLOW_ROOT, workspace);
}

export function readWorkflowDoc (name) {
  const item = WORKFLOWS.find(entry => entry.name === name);
  if (!item) throw new Error(`未知工作流：${name}，可选：${WORKFLOWS.map(e => e.name).join(', ')}`);
  return fs.readFileSync(path.join(WORKFLOW_ROOT, item.file), 'utf8');
}

export function readReferenceDoc (name) {
  const item = REFERENCES.find(entry => entry.name === name);
  if (!item) throw new Error(`未知参考文档：${name}，可选：${REFERENCES.map(e => e.name).join(', ')}`);
  return fs.readFileSync(path.join(WORKFLOW_ROOT, item.file), 'utf8');
}

export function readExampleDoc (name) {
  const item = EXAMPLES.find(entry => entry.name === name);
  if (!item) throw new Error(`未知案例：${name}，可选：${EXAMPLES.map(e => e.name).join(', ')}`);
  return fs.readFileSync(path.join(WORKFLOW_ROOT, item.file), 'utf8');
}

export function projectsSnapshot (workspace) {
  const dir = configDir(workspace);
  const stored = readProjectsConfig(dir);
  const errors = stored && stored.config ? validateProjectsConfig(stored.config) : [];
  const derived = deriveProjectsConfig(workspace, { cwd: workspace });
  return {
    workspace,
    configDir: dir,
    configFile: stored ? stored.file : path.join(dir, 'projects.json'),
    config: stored && stored.config ? stored.config : null,
    configError: stored && stored.error ? stored.error : null,
    configValidationErrors: errors,
    derivedConfig: derived.config
  };
}

export function resolveProjectInWorkspace (workspace, options = {}) {
  const snapshot = projectsSnapshot(workspace);
  const config = snapshot.config || snapshot.derivedConfig;
  const cwd = options.cwd ? path.resolve(workspace, options.cwd) : '';
  return resolveProject(config, { ...options, cwd, repoRoot: workspace });
}

function runScript (script, args, workspace, timeoutMs = 180000) {
  const result = spawnSync(process.execPath, [path.join(SCRIPTS_DIR, script), ...args], {
    cwd: workspace,
    encoding: 'utf8',
    timeout: timeoutMs,
    env: { ...process.env, WORKSPACE_ROOT: workspace }
  });
  return {
    exitCode: result.status === null ? -1 : result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
    error: result.error ? result.error.message : ''
  };
}

function tempFile (content, ext = '.json') {
  const file = path.join(os.tmpdir(), `workflow-mcp-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}${ext}`);
  fs.writeFileSync(file, content, 'utf8');
  return file;
}

function inWorkspace (workspace, value) {
  return path.isAbsolute(value) ? value : path.resolve(workspace, value);
}

// ---------- Scanner bridge (Python CLI) ----------
let cachedPython = '';

function pythonCommand () {
  if (process.env.PYTHON_BIN) return process.env.PYTHON_BIN;
  if (cachedPython) return cachedPython;
  for (const candidate of ['python', 'python3']) {
    const probe = spawnSync(candidate, ['--version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    if (!probe.error && probe.status === 0) {
      cachedPython = candidate;
      return candidate;
    }
  }
  return 'python';
}

function hiddenSkillDirs (base) {
  let entries = [];
  try {
    entries = fs.readdirSync(base, { withFileTypes: true });
  } catch {
    return [];
  }
  return entries
    .filter(entry => entry.isDirectory() && entry.name.length > 1 && entry.name.startsWith('.'))
    .map(entry => entry.name)
    .sort();
}

export function scannerDir (workspace) {
  const candidates = [];
  if (process.env.SCANNER_DIR) {
    candidates.push(inWorkspace(workspace, process.env.SCANNER_DIR));
  }
  const gitRoot = findGitRoot(workspace);
  const bases = [path.resolve(workspace), gitRoot].filter(Boolean);
  const addParents = start => {
    let cursor = path.resolve(start);
    while (true) {
      const parent = path.dirname(cursor);
      if (parent === cursor) break;
      cursor = parent;
      bases.push(cursor);
    }
  };
  addParents(workspace);
  // 目标工作区在仓库外时，仍可从 MCP Server 安装位置探测随包/同仓的扫描器
  if (pkgRoot !== path.resolve(workspace)) {
    bases.push(pkgRoot);
    addParents(pkgRoot);
  }
  for (const base of bases) {
    candidates.push(path.join(base, 'frontend-source-security-scanner'));
    for (const dir of hiddenSkillDirs(base)) {
      candidates.push(path.join(base, dir, 'skills', 'frontend-source-security-scanner'));
    }
  }
  candidates.push(path.join(WORKFLOW_ROOT, 'frontend-source-security-scanner'));
  return candidates.find(dir => fs.existsSync(path.join(dir, 'scanner', '__main__.py'))) || candidates[0];
}

export function scannerStatus (workspace) {
  const dir = scannerDir(workspace);
  const python = pythonCommand();
  const available = fs.existsSync(path.join(dir, 'scanner', '__main__.py'));
  const probe = spawnSync(python, ['--version'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
  return {
    available,
    scannerDir: dir,
    python,
    pythonVersion: (probe.stdout || probe.stderr || '').trim() || 'unavailable',
    envOverrides: {
      SCANNER_DIR: process.env.SCANNER_DIR || '',
      PYTHON_BIN: process.env.PYTHON_BIN || ''
    }
  };
}

export function readScannerDoc (name, workspace) {
  const item = SCANNER_REFERENCES.find(entry => entry.name === name);
  if (!item) throw new Error(`未知扫描器文档：${name}，可选：${SCANNER_REFERENCES.map(e => e.name).join(', ')}`);
  const dir = scannerDir(workspace);
  const file = path.join(dir, item.file);
  if (!fs.existsSync(file)) throw new Error(`未找到 ${file}，请设置 SCANNER_DIR 指向扫描器 Skill 目录`);
  return fs.readFileSync(file, 'utf8');
}

function runScanner (args, workspace, timeoutMs = 180000) {
  const dir = scannerDir(workspace);
  if (!fs.existsSync(path.join(dir, 'scanner', '__main__.py'))) {
    return {
      exitCode: 4,
      stdout: '',
      stderr: `未找到扫描器：${dir}。请设置 SCANNER_DIR 指向包含 scanner/__main__.py 的 Skill 目录。`,
      error: 'scanner-not-found'
    };
  }
  const result = spawnSync(pythonCommand(), ['-m', 'scanner', ...args], {
    cwd: dir,
    encoding: 'utf8',
    timeout: timeoutMs,
    env: {
      ...process.env,
      WORKSPACE_ROOT: workspace,
      PYTHONPATH: [dir, process.env.PYTHONPATH].filter(Boolean).join(path.delimiter)
    }
  });
  return {
    exitCode: result.status === null ? -1 : result.status,
    stdout: result.stdout || '',
    stderr: result.stderr || '',
    error: result.error ? result.error.message : ''
  };
}

function scannerTarget (workspace, target) {
  return /^https?:\/\//i.test(target) ? target : inWorkspace(workspace, target);
}

function pushValue (args, flag, value) {
  if (value !== undefined && value !== null && value !== '') args.push(flag, String(value));
}

function pushPath (args, workspace, flag, value) {
  if (value !== undefined && value !== null && value !== '') args.push(flag, inWorkspace(workspace, value));
}

export function scanSource (args, workspace) {
  const cli = ['scan', scannerTarget(workspace, args.target)];
  if (args.sourcemap) cli.push('--sourcemap');
  pushValue(cli, '--report', args.report);
  pushPath(cli, workspace, '--out', args.out);
  pushValue(cli, '--fail-on', args.failOn);
  pushValue(cli, '--ai', args.ai);
  pushPath(cli, workspace, '--vex', args.vex);
  pushPath(cli, workspace, '--baseline', args.baseline);
  pushValue(cli, '--sbom', args.sbom);
  if (args.onlineCve) cli.push('--online-cve');
  pushPath(cli, workspace, '--config', args.config);
  pushValue(cli, '--lang', args.lang);
  if (args.verifyRules) cli.push('--verify-rules');
  pushValue(cli, '--depth', args.depth);
  pushValue(cli, '--max-file-size', args.maxFileSize);
  if (args.treeSitter) cli.push('--tree-sitter');
  if (args.rust) cli.push('--rust');
  if (args.redact === true) cli.push('--redact');
  if (args.redact === false) cli.push('--no-redact');
  return runScanner(cli, workspace);
}

export function scannerDiff ({ target, config, treeSitter, rust }, workspace) {
  const cli = ['diff', scannerTarget(workspace, target)];
  pushPath(cli, workspace, '--config', config);
  if (treeSitter) cli.push('--tree-sitter');
  if (rust) cli.push('--rust');
  return runScanner(cli, workspace);
}

export function scannerEval ({ out, dataset }, workspace) {
  const cli = ['eval'];
  pushPath(cli, workspace, '--out', out);
  pushPath(cli, workspace, '--dataset', dataset);
  return runScanner(cli, workspace);
}

export function scannerRules ({ verify, writeManifest }, workspace) {
  const cli = ['rules'];
  if (verify) cli.push('--verify');
  if (writeManifest) cli.push('--write-manifest');
  return runScanner(cli, workspace);
}

export function scannerBaseline ({ create, fromFile, out, reason, owner, days }, workspace) {
  if (create === false) {
    return { exitCode: 3, stdout: '', stderr: 'baseline 需要 create=true', error: 'invalid-arguments' };
  }
  const cli = ['baseline', '--create'];
  pushPath(cli, workspace, '--from', fromFile);
  pushPath(cli, workspace, '--out', out);
  pushValue(cli, '--reason', reason);
  pushValue(cli, '--owner', owner);
  pushValue(cli, '--days', days);
  return runScanner(cli, workspace);
}

export function scannerFeedback ({ falsePositive, reason, context, fromFile, out }, workspace) {
  const cli = ['feedback', '--false-positive', falsePositive];
  pushValue(cli, '--reason', reason);
  pushValue(cli, '--context', context);
  pushPath(cli, workspace, '--from', fromFile);
  pushPath(cli, workspace, '--out', out);
  return runScanner(cli, workspace);
}

export function validateSarif ({ file }, workspace) {
  return runScanner(['validate', inWorkspace(workspace, file)], workspace);
}

export function checkCommitMessage ({ messageFile, message, type, workspace }) {
  const args = [];
  let temp = '';
  try {
    if (message !== undefined && message !== null) {
      temp = tempFile(message, '.txt');
      args.push(temp);
    } else if (messageFile) {
      args.push(inWorkspace(workspace, messageFile));
    }
    if (type) args.push('--type', type);
    return runScript('check-commit-msg.mjs', args, workspace);
  } finally {
    if (temp) fs.rmSync(temp, { force: true });
  }
}

export function generateVerificationReport ({ inputFile, inputJson, out, project, run, summary, format, lang, dryRun, config, workspace }) {
  const args = [];
  let temp = '';
  try {
    if (summary) {
      args.push('--summary', inWorkspace(workspace, summary));
    } else if (inputJson !== undefined && inputJson !== null) {
      const text = typeof inputJson === 'string' ? inputJson : JSON.stringify(inputJson);
      temp = tempFile(text, '.json');
      args.push('--input', temp);
    } else if (inputFile) {
      args.push('--input', inWorkspace(workspace, inputFile));
    } else {
      throw new Error('需要提供 inputFile、inputJson 或 summary');
    }
    if (out) args.push('--out', inWorkspace(workspace, out));
    if (project) args.push('--project', project);
    if (run) args.push('--run');
    if (format) args.push('--format', format);
    if (lang) args.push('--lang', lang);
    if (dryRun) args.push('--dry-run');
    if (config) args.push('--config', inWorkspace(workspace, config));
    return runScript('verification-report.mjs', args, workspace);
  } finally {
    if (temp) fs.rmSync(temp, { force: true });
  }
}

export function selfCheckProject ({ write, workspace }) {
  return runScript('self-check.mjs', write ? ['--write'] : [], workspace);
}

export function setupProject ({ hooks, workspace }) {
  return runScript('setup.mjs', hooks ? ['--hooks'] : [], workspace);
}

export function installWorkflowHooks ({ commitMsg, noPrePush, workspace }) {
  const args = [];
  if (commitMsg) args.push('--commit-msg');
  if (noPrePush) args.push('--no-pre-push');
  return runScript('install-git-hooks.mjs', args, workspace);
}

export function uninstallWorkflowHooks (workspace) {
  return runScript('install-git-hooks.mjs', ['--uninstall'], workspace);
}

export function textResult (data) {
  const text = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
  return { content: [{ type: 'text', text }] };
}

export function scriptResult (result) {
  const combined = [result.stdout.trim(), result.stderr.trim()].filter(Boolean).join('\n');
  return {
    content: [{ type: 'text', text: combined || `退出码 ${result.exitCode}` }],
    isError: result.exitCode !== 0
  };
}

/** Scan exit 1 means confirmed blocking findings; only 2/3/4 are tool problems. */
export function scannerResult (result) {
  const combined = [result.stdout.trim(), result.stderr.trim()].filter(Boolean).join('\n');
  const meaning = result.exitCode === 0 ? 'ok' : result.exitCode === 1 ? 'findings' : 'tool-error';
  const suffix = `退出码 ${result.exitCode}（${meaning}）`;
  return {
    content: [{ type: 'text', text: [combined, suffix].filter(Boolean).join('\n') }],
    isError: result.exitCode < 0 || result.exitCode >= 2
  };
}
