#!/usr/bin/env node
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const client = new Client({ name: 'workflow-mcp-test', version: '1.0.0' });
const transport = new StdioClientTransport({
  command: process.execPath,
  args: [path.join(root, 'src', 'server.mjs')],
  cwd: root,
  env: { ...process.env }
});

const failures = [];
let total = 0;
async function test (name, fn) {
  total++;
  try {
    await fn();
    console.log(`PASS ${name}`);
  } catch (error) {
    failures.push(name);
    console.log(`FAIL ${name}: ${error.message}`);
  }
}

await client.connect(transport);

await test('initialize / tools / resources / prompts', async () => {
  const tools = await client.listTools();
  const resources = await client.listResources();
  const prompts = await client.listPrompts();
  assert.ok(tools.tools.length >= 21, `tools=${tools.tools.length}`);
  assert.ok(resources.resources.length >= 22, `resources=${resources.resources.length}`);
  assert.equal(prompts.prompts.length, 5);
});

await test('get_workflow returns generic guide without tool-specific paths', async () => {
  const res = await client.callTool({ name: 'get_workflow', arguments: { name: 'requirement-implementation' } });
  const text = res.content[0].text;
  assert.ok(text.includes('需求实现'));
  assert.ok(!text.includes('.codebuddy') && !text.includes('.trae') && !text.includes('[skill] 命中'));
});

await test('get_reference returns scope rules', async () => {
  const res = await client.callTool({ name: 'get_reference', arguments: { name: 'scope-rules' } });
  assert.ok(res.content[0].text.includes('项目范围标签'));
});

await test('get_example returns complete walkthrough', async () => {
  const res = await client.callTool({ name: 'get_example', arguments: { name: 'commit-walkthrough' } });
  assert.ok(res.content[0].text.includes('提交'));
  const example = await client.readResource({ uri: 'example://alarm-dashboard' });
  assert.ok(example.contents[0].text.includes('需求'));
});

await test('validate_workflow_config reports package integrity', async () => {
  const res = await client.callTool({ name: 'validate_workflow_config', arguments: {} });
  const data = JSON.parse(res.content[0].text);
  assert.equal(data.ok, true, JSON.stringify(data));
  assert.equal(data.missingFiles.length, 0);
});

await test('list_projects / resolve_project', async () => {
  const list = await client.callTool({ name: 'list_projects', arguments: {} });
  const data = JSON.parse(list.content[0].text);
  assert.ok(data.workspace);
  const resolved = await client.callTool({ name: 'resolve_project', arguments: { name: '__unknown__' } });
  assert.equal(JSON.parse(resolved.content[0].text).project, null);
});

await test('check_commit_message rejects and accepts templates', async () => {
  const bad = await client.callTool({ name: 'check_commit_message', arguments: { message: 'fix: something' } });
  assert.equal(bad.isError, true);
  const good = await client.callTool({
    name: 'check_commit_message',
    arguments: {
      message: '【变更内容】：【DC】【告警】修复列表不刷新\n\n变更：\n- 切换维度后列表未更新\n  → 筛选条件未纳入依赖\n  → 将 dimension 加入请求依赖\n验证：\n- 切换维度后请求携带 dimension=severity 且列表刷新\n结论：待复测\n检查：\n- 未执行\n'
    }
  });
  assert.equal(good.isError, false, good.content[0].text);
});

await test('generate_verification_report writes JSON report', async () => {
  const out = path.join(os.tmpdir(), `workflow-mcp-report-${Date.now()}.json`);
  try {
    const res = await client.callTool({
      name: 'generate_verification_report',
      arguments: {
        inputJson: {
          schemaVersion: 1,
          title: 'MCP 冒烟测试',
          type: '变更',
          results: [{ name: 'smoke', command: 'node -v', status: 'pass', detail: 'ok' }],
          conclusion: '冒烟检查通过'
        },
        out,
        format: 'json'
      }
    });
    assert.equal(res.isError, false, res.content[0].text);
    assert.ok(fs.existsSync(out));
    const report = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.ok(report.title || report.reportData);
  } finally {
    fs.rmSync(out, { force: true });
  }
});

await test('read resources', async () => {
  const doc = await client.readResource({ uri: 'workflow://commit-convention' });
  assert.ok(doc.contents[0].text.includes('【变更内容】'));
  const ref = await client.readResource({ uri: 'reference://verification' });
  assert.ok(ref.contents[0].text.includes('验证方案'));
});

await test('get prompt', async () => {
  const prompt = await client.getPrompt({ name: 'change-workflow', arguments: { task: '修复列表不刷新', project: 'dc' } });
  assert.ok(prompt.messages[0].content.text.includes('修复列表不刷新'));
  assert.ok(prompt.messages[0].content.text.includes('先复现'));
});

await test('relative paths resolve against workspaceRoot', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-mcp-rel-'));
  const message = '【变更内容】：【DC】【告警】修复列表不刷新\n\n变更：\n- 切换维度后列表未更新\n  → 筛选条件未纳入依赖\n  → 将 dimension 加入请求依赖\n验证：\n- 切换维度后请求携带 dimension=severity 且列表刷新\n结论：待复测\n检查：\n- 未执行\n';
  try {
    fs.writeFileSync(path.join(workspace, 'msg.txt'), message, 'utf8');
    const checked = await client.callTool({
      name: 'check_commit_message',
      arguments: { workspaceRoot: workspace, messageFile: 'msg.txt' }
    });
    assert.equal(checked.isError, false, checked.content[0].text);

    fs.writeFileSync(path.join(workspace, 'input.json'), JSON.stringify({
      schemaVersion: 1,
      title: '相对路径测试',
      type: '变更',
      results: [{ name: 'smoke', command: 'node -v', status: 'pass', detail: 'ok' }],
      conclusion: '冒烟检查通过'
    }), 'utf8');
    const generated = await client.callTool({
      name: 'generate_verification_report',
      arguments: { workspaceRoot: workspace, inputFile: 'input.json', out: 'report.json', format: 'json' }
    });
    assert.equal(generated.isError, false, generated.content[0].text);
    assert.ok(fs.existsSync(path.join(workspace, 'report.json')));
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

await test('setup_project writes workspace config without package pollution', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-mcp-setup-'));
  try {
    fs.writeFileSync(path.join(workspace, 'package.json'), JSON.stringify({
      name: 'demo',
      private: true,
      devDependencies: { vue: '^3.0.0' },
      scripts: { dev: 'vite' }
    }), 'utf8');
    const res = await client.callTool({ name: 'setup_project', arguments: { workspaceRoot: workspace } });
    assert.equal(res.isError, false, res.content[0].text);
    const configFile = path.join(workspace, '.workflow', 'projects.json');
    assert.ok(fs.existsSync(configFile), 'projects.json 未生成');
    const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
    assert.ok(config.projects.some(project => project.name === 'demo'), JSON.stringify(config));
    assert.ok(fs.existsSync(path.join(workspace, '.workflow', 'project-profile.md')));
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

await test('install_workflow_hooks installs and removes hooks', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-mcp-hooks-'));
  try {
    execFileSync('git', ['init', '-q', workspace]);
    const installed = await client.callTool({
      name: 'install_workflow_hooks',
      arguments: { workspaceRoot: workspace, commitMsg: true }
    });
    assert.equal(installed.isError, false, installed.content[0].text);
    const hooksDir = path.resolve(workspace, execFileSync('git', ['-C', workspace, 'rev-parse', '--git-path', 'hooks'], { encoding: 'utf8' }).trim());
    const hookFiles = ['pre-commit', 'pre-push', 'commit-msg'].map(name => path.join(hooksDir, name));
    for (const file of hookFiles) {
      assert.ok(fs.existsSync(file), `缺少 ${file}`);
      assert.ok(fs.readFileSync(file, 'utf8').includes('install-git-hooks.mjs'));
    }
    const removed = await client.callTool({
      name: 'install_workflow_hooks',
      arguments: { workspaceRoot: workspace, uninstall: true }
    });
    assert.equal(removed.isError, false, removed.content[0].text);
    for (const file of hookFiles) {
      assert.ok(!fs.existsSync(file) || !fs.readFileSync(file, 'utf8').includes('install-git-hooks.mjs'));
    }
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

const repoRoot = path.resolve(root, '..');
const scannerCandidates = [path.join(repoRoot, 'frontend-source-security-scanner')];
try {
  for (const entry of fs.readdirSync(repoRoot, { withFileTypes: true })) {
    if (entry.isDirectory() && entry.name.length > 1 && entry.name.startsWith('.')) {
      scannerCandidates.push(path.join(repoRoot, entry.name, 'skills', 'frontend-source-security-scanner'));
    }
  }
} catch {
  // 无法读取仓库根时仅使用直连目录候选
}
const scannerRoot = process.env.SCANNER_DIR
  ? path.resolve(process.env.SCANNER_DIR)
  : scannerCandidates.find(dir => fs.existsSync(path.join(dir, 'scanner', '__main__.py'))) || scannerCandidates[0];
const vulnerableFixture = path.join(scannerRoot, 'tests', 'fixtures', 'vulnerable');

await test('scanner_status / scanner reference resource', async () => {
  const status = await client.callTool({ name: 'scanner_status', arguments: {} });
  const data = JSON.parse(status.content[0].text);
  assert.equal(data.available, true, JSON.stringify(data));
  assert.ok(data.pythonVersion.includes('Python'), data.pythonVersion);
  const guide = await client.callTool({ name: 'get_scanner_reference', arguments: { name: 'standards' } });
  assert.ok(guide.content[0].text.includes('标准'));
  const config = await client.readResource({ uri: 'scanner://config-template' });
  assert.ok(config.contents[0].text.length > 0);
});

await test('scanner_status discovers scanner under any hidden skills directory', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-mcp-hidden-'));
  try {
    const expected = path.join(workspace, '.custom-agent', 'skills', 'frontend-source-security-scanner');
    fs.mkdirSync(path.join(expected, 'scanner'), { recursive: true });
    fs.writeFileSync(path.join(expected, 'scanner', '__main__.py'), 'print("stub")\n', 'utf8');
    const status = await client.callTool({ name: 'scanner_status', arguments: { workspaceRoot: workspace } });
    const data = JSON.parse(status.content[0].text);
    assert.equal(data.available, true, JSON.stringify(data));
    assert.equal(path.resolve(data.scannerDir), path.resolve(expected));
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

await test('scanner_rules verifies rule library', async () => {
  const res = await client.callTool({ name: 'scanner_rules', arguments: { verify: true } });
  assert.equal(res.isError, false, res.content[0].text);
  assert.ok(res.content[0].text.includes('rules library verified'), res.content[0].text);
});

await test('scan_source generates reports and validate_sarif accepts them', async () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-mcp-scan-'));
  try {
    const scanned = await client.callTool({
      name: 'scan_source',
      arguments: { target: vulnerableFixture, report: 'sarif,json', out, workspaceRoot: root }
    });
    assert.equal(scanned.isError, false, scanned.content[0].text);
    assert.ok(scanned.content[0].text.includes('退出码 0'), scanned.content[0].text);
    const sarif = path.join(out, 'results.sarif');
    const json = path.join(out, 'results.json');
    assert.ok(fs.existsSync(sarif), 'results.sarif 未生成');
    assert.ok(fs.existsSync(json), 'results.json 未生成');
    const validated = await client.callTool({
      name: 'validate_sarif',
      arguments: { file: sarif, workspaceRoot: root }
    });
    assert.equal(validated.isError, false, validated.content[0].text);
    assert.ok(validated.content[0].text.includes('validation passed'), validated.content[0].text);

    const baseline = await client.callTool({
      name: 'scanner_baseline',
      arguments: { fromFile: json, out: path.join(out, 'baseline.json'), workspaceRoot: root }
    });
    assert.equal(baseline.isError, false, baseline.content[0].text);
    assert.ok(fs.existsSync(path.join(out, 'baseline.json')));

    const feedback = await client.callTool({
      name: 'scanner_feedback',
      arguments: { falsePositive: 'aws-access-key', out: path.join(out, 'feedback.yml'), workspaceRoot: root }
    });
    assert.equal(feedback.isError, false, feedback.content[0].text);
    assert.ok(fs.existsSync(path.join(out, 'feedback.yml')));
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
  }
});

await test('scanner_diff and scanner_eval pass on fixtures', async () => {
  const diff = await client.callTool({
    name: 'scanner_diff',
    arguments: { target: vulnerableFixture, workspaceRoot: root }
  });
  assert.equal(diff.isError, false, diff.content[0].text);
  assert.ok(diff.content[0].text.includes('differential match: OK'), diff.content[0].text);
  const evaluation = await client.callTool({ name: 'scanner_eval', arguments: {} });
  assert.equal(evaluation.isError, false, evaluation.content[0].text);
  assert.ok(evaluation.content[0].text.includes('eval: PASS'), evaluation.content[0].text);
});

await test('security-scan prompt includes scanner instructions', async () => {
  const prompt = await client.getPrompt({ name: 'security-scan', arguments: { target: './src' } });
  assert.ok(prompt.messages[0].content.text.includes('scan_source'));
  assert.ok(prompt.messages[0].content.text.includes('validate_sarif'));
});

await test('all tools, resources and prompts in catalog are invocable', async () => {
  const tools = (await client.listTools()).tools;
  const resources = (await client.listResources()).resources;
  const prompts = (await client.listPrompts()).prompts;
  assert.equal(tools.length, 21);
  assert.equal(resources.length, 22);
  assert.equal(prompts.length, 5);
  for (const tool of tools) {
    assert.ok(tool.description && tool.inputSchema.type === 'object', tool.name);
  }
  for (const resource of resources) {
    const doc = await client.readResource({ uri: resource.uri });
    assert.ok(doc.contents.length === 1 && doc.contents[0].text.length > 20, resource.uri);
  }
  const args = {
    'requirement-workflow': { task: '新增页面', project: 'demo' },
    'change-workflow': { task: '修复缺陷' },
    'commit-workflow': { summary: '修复列表' },
    'code-review': { focus: '安全' },
    'security-scan': { target: './src' }
  };
  for (const prompt of prompts) {
    const res = await client.getPrompt({ name: prompt.name, arguments: args[prompt.name] });
    assert.ok(res.messages.length >= 1 && res.messages[0].content.text.length > 100, prompt.name);
  }
});

await test('config resources degrade gracefully without local config', async () => {
  const projects = await client.readResource({ uri: 'config://projects' });
  const config = JSON.parse(projects.contents[0].text);
  assert.ok(Array.isArray(config.projects), 'config://projects 应返回有效项目清单');
  const profile = await client.readResource({ uri: 'config://project-profile' });
  assert.ok(profile.contents[0].text.includes('项目档案'), 'config://project-profile 应返回模板或档案');
});

await test('install_workflow_hooks fails cleanly on non-git workspace', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-mcp-nogit-'));
  try {
    const res = await client.callTool({
      name: 'install_workflow_hooks',
      arguments: { workspaceRoot: workspace, commitMsg: true }
    });
    assert.equal(res.isError, true);
    assert.ok(res.content[0].text.includes('未检测到 Git 仓库'));
    assert.ok(!res.content[0].text.includes('fatal:'), '不应泄漏原始 git 报错');
    const removed = await client.callTool({
      name: 'install_workflow_hooks',
      arguments: { workspaceRoot: workspace, uninstall: true }
    });
    assert.equal(removed.isError, false, removed.content[0].text);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

await test('generic React/Vite project end-to-end onboarding', async () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'workflow-mcp-react-'));
  try {
    fs.writeFileSync(path.join(workspace, 'package.json'), JSON.stringify({
      name: 'generic-react-app',
      private: true,
      dependencies: { react: '^19.0.0' },
      devDependencies: { vite: '^6.0.0' },
      scripts: { dev: 'vite', build: 'vite build', test: 'vitest run' }
    }), 'utf8');
    fs.mkdirSync(path.join(workspace, 'src'));
    fs.writeFileSync(path.join(workspace, 'src', 'app.js'), 'export const App = () => null;\n', 'utf8');
    const setup = await client.callTool({ name: 'setup_project', arguments: { workspaceRoot: workspace } });
    assert.equal(setup.isError, false, setup.content[0].text);
    const config = JSON.parse(fs.readFileSync(path.join(workspace, '.workflow', 'projects.json'), 'utf8'));
    assert.equal(config.projects[0].name, 'generic-react-app');
    assert.equal(config.projects[0].framework.includes('React'), true);
    const resolved = await client.callTool({
      name: 'resolve_project',
      arguments: { workspaceRoot: workspace, files: ['src/app.js'] }
    });
    assert.notEqual(resolved.isError, true, resolved.content[0].text);
    assert.equal(JSON.parse(resolved.content[0].text).project.name, 'generic-react-app');
    const out = path.join(workspace, 'docs', 'cve');
    const scanned = await client.callTool({
      name: 'scan_source',
      arguments: { workspaceRoot: workspace, target: 'src', out, report: 'sarif,json' }
    });
    assert.equal(scanned.isError, false, scanned.content[0].text);
    const validated = await client.callTool({
      name: 'validate_sarif',
      arguments: { workspaceRoot: workspace, file: path.join(out, 'results.sarif') }
    });
    assert.equal(validated.isError, false, validated.content[0].text);
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});

await client.close();
console.log(`\n结果：${total - failures.length} 通过，${failures.length} 失败`);
process.exit(failures.length ? 1 : 0);
