#!/usr/bin/env node
/**
 * skill 脚本回归测试：覆盖提交信息校验、结构校验与子目录项目识别。
 * 用法：node .claude/skills/scripts/test-skill-scripts.mjs
 * 退出码：0 = 全部通过；1 = 存在失败
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { findWorkspaceRoot, localSkillsDir } from './lib/projects.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const skillsDir = path.resolve(scriptDir, '..');
const checkScript = path.join(scriptDir, 'check-commit-msg.mjs');
const validateScript = path.join(scriptDir, 'validate-skills.mjs');
const failures = [];
let total = 0;

function run (script, args, options = {}) {
  return spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', ...options });
}

function check (name, result, expectedStatus, expectedText) {
  total++;
  const output = `${result.stdout || ''}${result.stderr || ''}`;
  const okStatus = result.status === expectedStatus;
  const okText = !expectedText || output.includes(expectedText);
  if (!okStatus || !okText) {
    failures.push(name);
    console.log(`FAIL ${name}（exit ${result.status}，期望 ${expectedStatus}）`);
    if (!okText) console.log(`  未包含期望文本：${expectedText}`);
    if (output.trim()) console.log(`  ${output.trim().split('\n').join('\n  ')}`);
  } else {
    console.log(`PASS ${name}`);
  }
}

function copyDir (src, dest, skip = () => false) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (skip(entry.name)) continue;
    const from = path.join(src, entry.name);
    const to = path.join(dest, entry.name);
    if (entry.isDirectory()) copyDir(from, to, skip);
    else fs.copyFileSync(from, to);
  }
}

// projects.json 与档案备份是项目本地配置，不随发布包分发，测试夹具也不复制
const isProjectLocal = name => name === 'projects.json' || /\.bak-\d+$/.test(name);

function makeTempProject () {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-test-'));
  const project = path.join(tempRoot, 'project');
  const tempSkills = path.join(project, '.custom-agent', 'skills');
  copyDir(skillsDir, tempSkills, isProjectLocal);
  return { tempRoot, project, tempSkills };
}

function cleanup (tempRoot) {
  fs.rmSync(tempRoot, { recursive: true, force: true });
}

function changeMessage () {
  return [
    '【变更内容】：【DC】【工具】调整测试逻辑',
    '',
    '变更：',
    '- 现象',
    '  → 根因',
    '  → 处理',
    '验证：',
    '- 断言',
    '结论：待复测',
    '检查：',
    '- 命令 exit 0'
  ].join('\n');
}

function rdcMessage (prefix = 'RDC') {
  return [
    `${prefix}:MSR-86985: 测试工单标题`,
    '',
    '变更：',
    '- 现象',
    '  → 根因',
    '  → 处理',
    '验证：',
    '- 断言',
    '结论：待复测',
    '检查：',
    '- 命令 exit 0'
  ].join('\n');
}

function withBackground (message, background) {
  const lines = message.split('\n');
  lines.splice(2, 0, background);
  return lines.join('\n');
}

// 1. check-commit-msg
const messageDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-message-'));
try {
  const write = (name, content) => {
    const file = path.join(messageDir, name);
    fs.writeFileSync(file, content, 'utf8');
    return file;
  };
  const valid = write('valid.txt', changeMessage());
  const rdc = write('rdc.txt', rdcMessage('RDC'));
  const rdcLower = write('rdc-lower.txt', rdcMessage('rdc'));
  const rdcLowerTicket = write('rdc-lower-ticket.txt', rdcMessage('RDC').replace('MSR-86985', 'msr-86985'));
  const oldFormat = write('old.txt', changeMessage().replace('【DC】【工具】调整', '[工具] 调整'));
  const noVerify = write('no-verify.txt', changeMessage().replace('验证：\n- 断言\n', ''));
  const withBg = write('with-bg.txt', withBackground(changeMessage(), '需求背景：MSR-1 测试需求'));
  const trailer = write('trailer.txt', `${changeMessage()}\n\nCo-Authored-By: Test <test@example.com>\n`);
  const emptyResult = write('empty-result.txt', changeMessage().replace('结论：待复测', '结论：'));
  const multiResult = write('multi-result.txt', changeMessage().replace('结论：待复测', '结论：待复测\n结论：另一行'));
  const emptyBullet = write('empty-bullet.txt', changeMessage().replace('- 断言', '- '));

  check('新格式变更提交', run(checkScript, [valid]), 0);
  check('旧格式方括号', run(checkScript, [oldFormat]), 1, '首行必须是');
  check('RDC 大写', run(checkScript, [rdc]), 0);
  check('RDC 小写', run(checkScript, [rdcLower]), 0);
  check('RDC 小写工单号', run(checkScript, [rdcLowerTicket]), 0);
  check('缺少验证段', run(checkScript, [noVerify]), 1, '缺少 验证：');
  check('需求类带需求背景', run(checkScript, [withBg, '--type', '需求']), 0);
  check('需求类缺需求背景', run(checkScript, [valid, '--type', '需求']), 1, '--type 需求');
  check('变更类不强制需求背景', run(checkScript, [valid, '--type', '变更']), 0);
  check('拒绝 Co-Authored-By trailer', run(checkScript, [trailer]), 1, '禁止包含 Co-Authored-By');
  check('结论为空', run(checkScript, [emptyResult]), 1, '结论：不能为空');
  check('结论多行', run(checkScript, [multiResult]), 1, '结论：只能写一行');
  check('验证空条目', run(checkScript, [emptyBullet]), 1, '条目不能为空');
  check('消息文件不存在', run(checkScript, [path.join(messageDir, 'missing.txt')]), 1, '无法读取消息文件');
  check('--type 缺值', run(checkScript, [valid, '--type']), 1, '--type 需要取值');
  check('未知参数', run(checkScript, [valid, '--bogus']), 1, '未知参数');
  check('COMMIT_TYPE 需求缺背景', run(checkScript, [valid], { env: { ...process.env, COMMIT_TYPE: '需求' } }), 1, '--type 需求');
  check('COMMIT_TYPE 需求带背景', run(checkScript, [withBg], { env: { ...process.env, COMMIT_TYPE: '需求' } }), 0);
} finally {
  cleanup(messageDir);
}

// 2. validate-skills
{
  const t = makeTempProject();
  try {
    check('validate 基线', run(validateScript, ['--skills', t.tempSkills]), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'requirement-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(/^description: .*$/m, 'description: 需求实现工作流。'));
    check('validate 前缀约束缺失', run(validateScript, ['--skills', t.tempSkills]), 1, 'description 缺少前缀');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'README.md');
    fs.appendFileSync(file, '\n【变更内容】：[工具]旧格式\n');
    check('validate 旧标题格式', run(validateScript, ['--skills', t.tempSkills]), 1, '旧的 [模块] 格式');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'README.md');
    fs.appendFileSync(file, '\n【变更内容】：【DC】 【工具】说明\n');
    check('validate 项目与模块间空格', run(validateScript, ['--skills', t.tempSkills]), 1, '项目名称与功能模块之间不加空格');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'README.md');
    fs.appendFileSync(file, '\n【变更内容】：【DC】【工具】 说明\n');
    check('validate 模块后空格', run(validateScript, ['--skills', t.tempSkills]), 1, '功能模块右括号后不加空格');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'change-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace(/^- .*references\/prefix-rules\.md.*$/m, ''));
    check('validate 未引用前缀规则', run(validateScript, ['--skills', t.tempSkills]), 1, '未引用 references/prefix-rules.md');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'references', 'prefix-rules.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replaceAll('只发前缀', '仅前缀'));
    check('validate 规则文件漂移', run(validateScript, ['--skills', t.tempSkills]), 1, '缺少规则：只发前缀');
  } finally {
    cleanup(t.tempRoot);
  }
}

{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'requirement-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('只发前缀', '仅前缀'));
    check('validate 描述缺只发前缀', run(validateScript, ['--skills', t.tempSkills]), 1, '只发前缀');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'change-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('触发反馈', '触发说明'));
    check('validate 缺少命中日志', run(validateScript, ['--skills', t.tempSkills]), 1, '缺少命中日志');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'requirement-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replaceAll('git pull --ff-only', 'git fetch --ff-only'));
    check('validate 缺少 ff-only 同步规则', run(validateScript, ['--skills', t.tempSkills]), 1, '缺少「可选同步、不阻塞」的拉取规则');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'change-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replaceAll('不阻塞', '阻塞'));
    check('validate 同步改为阻塞即失败', run(validateScript, ['--skills', t.tempSkills]), 1, '缺少「可选同步、不阻塞」的拉取规则');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'usage.html');
    fs.appendFileSync(file, '\n<span>版本 9.9.9</span>\n');
    check('validate usage 版本不一致', run(validateScript, ['--skills', t.tempSkills]), 1, '版本号 9.9.9');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    fs.appendFileSync(path.join(t.tempSkills, 'README.md'), '\n[x](references/missing.md)\n');
    check('validate README 链接', run(validateScript, ['--skills', t.tempSkills]), 1, 'README.md: 链接不存在');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    fs.appendFileSync(path.join(t.tempSkills, 'README.md'), '\n[x](\nreferences/prefix-rules.md\n)\n');
    check('validate 多行链接', run(validateScript, ['--skills', t.tempSkills]), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'project-profile.example.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('【变更内容】：【项目名称】【功能模块】<动作+对象+结果>', '【变更内容】：动作'));
    check('validate 档案模板缺失', run(validateScript, ['--skills', t.tempSkills]), 1, '缺少默认提交模板');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'requirement-implementation', 'SKILL.md');
    const text = fs.readFileSync(file, 'utf8');
    fs.writeFileSync(file, text.replace(/^description: .*$/m, line => line.replace('项目范围标签', '范围')));
    check('validate 缺少项目范围标签', run(validateScript, ['--skills', t.tempSkills]), 1, '项目范围标签');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'change-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('范围解析与分批', '范围解析'));
    check('validate 缺少分批规则', run(validateScript, ['--skills', t.tempSkills]), 1, '范围解析与分批');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'references', 'prefix-rules.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('按项目逐批提交', '按项目提交'));
    check('validate 前缀规则缺分批', run(validateScript, ['--skills', t.tempSkills]), 1, '按项目逐批提交');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'commit-convention', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('全局范围提交批次', '提交批次'));
    check('validate 提交规范缺分批', run(validateScript, ['--skills', t.tempSkills]), 1, '全局范围提交批次');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'requirement-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replaceAll('单项目', '单一项目'));
    check('validate 缺少单项目规则', run(validateScript, ['--skills', t.tempSkills]), 1, '单项目');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'references', 'verification.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replaceAll('业务功能合理性验证', '业务合理性'));
    check('validate 验证方案缺业务章节', run(validateScript, ['--skills', t.tempSkills]), 1, '缺少章节');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'requirement-implementation', 'SKILL.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replaceAll('功能模块', '模块'));
    check('validate 缺少报告影响面', run(validateScript, ['--skills', t.tempSkills]), 1, '报告影响面');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const file = path.join(t.tempSkills, 'references', 'verification.md');
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replaceAll('字段说明', '字段'));
    check('validate 验证方案缺字段说明', run(validateScript, ['--skills', t.tempSkills]), 1, '字段说明');
  } finally {
    cleanup(t.tempRoot);
  }
}

// 3. self-check 子目录项目识别（清单缺失时按最近 package.json 兜底）
{
  const t = makeTempProject();
  try {
    fs.mkdirSync(path.join(t.project, 'apps', 'web'), { recursive: true });
    fs.writeFileSync(path.join(t.project, 'apps', 'web', 'package.json'), '{"name":"nested-web"}\n');
    const copiedSelfCheck = path.join(t.tempSkills, 'scripts', 'self-check.mjs');
    check('self-check 子目录项目', run(copiedSelfCheck, [], { cwd: t.project }), 0, 'nested-web（apps/web）');

    const report = path.join(t.tempSkills, 'scripts', 'verification-report.mjs');
    const input = path.join(t.tempRoot, 'fallback-report.json');
    const out = path.join(t.tempRoot, 'fallback-report.html');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, results: [] }));
    const dry = run(report, ['--input', input, '--out', out, '--run', '--dry-run'], { cwd: t.project });
    check('清单缺失时报告自动探测', dry, 0, '[project] nested-web（apps/web）');
  } finally {
    cleanup(t.tempRoot);
  }
}

// 3.0 单项目仓库也统一生成 projects.json
{
  const t = makeTempProject();
  try {
    fs.writeFileSync(path.join(t.project, 'package.json'), `${JSON.stringify({
      name: 'single-web',
      scripts: { dev: 'vite', build: 'vite build' },
      dependencies: { vue: '3.5.0' },
      devDependencies: { vite: '6.0.0' }
    }, null, 2)}\n`);
    const copiedSelfCheck = path.join(t.tempSkills, 'scripts', 'self-check.mjs');
    const result = run(copiedSelfCheck, ['--write'], { cwd: t.project });
    check('单项目 self-check --write', result, 0, '已生成 projects.json');
    const configPath = path.join(t.tempSkills, 'projects.json');
    let config = null;
    try {
      config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    } catch {
      config = null;
    }
    check('单项目仍生成项目清单', { status: config ? 0 : 1, stdout: '', stderr: '' }, 0);
    check(
      '单项目清单只含一个项目',
      { status: config && config.projects.length === 1 && config.projects[0].name === 'single-web' ? 0 : 1, stdout: JSON.stringify(config), stderr: '' },
      0
    );

    const report = path.join(t.tempSkills, 'scripts', 'verification-report.mjs');
    const input = path.join(t.tempRoot, 'single-report.json');
    const out = path.join(t.tempRoot, 'single-report.html');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, scope: 'global', results: [] }));
    const dry = run(report, ['--input', input, '--out', out, '--run', '--dry-run'], { cwd: t.project });
    check('单项目报告按清单路由', dry, 0, '[project] single-web（.）');
    const singleHtml = fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '';
    check('单项目范围优先', { status: singleHtml.includes('report-scope" content="single"') ? 0 : 1, stdout: '', stderr: '' }, 0);

    const profile = fs.readFileSync(path.join(t.tempSkills, 'project-profile.md'), 'utf8');
    check('单项目档案显示单项目模式', { status: profile.includes('项目模式：单项目') ? 0 : 1, stdout: '', stderr: '' }, 0);

    const noOut = run(report, ['--input', input, '--run', '--dry-run'], { cwd: t.project });
    const docs = path.join(t.project, 'docs');
    const named = fs.existsSync(docs) && fs.readdirSync(docs).some(name => /^verification-report-single-web-\d{17}\.html$/.test(name));
    check('单项目报告文件名带项目', { status: noOut.status === 0 && named ? 0 : 1, stdout: noOut.stderr, stderr: '' }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}

// 3.1 多前端项目：服务端 + 两个前端
{
  const t = makeTempProject();
  try {
    const writePkg = (rel, pkg) => {
      const dir = path.join(t.project, rel);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'package.json'), `${JSON.stringify(pkg, null, 2)}\n`);
    };
    writePkg('.', { name: 'root', private: true, scripts: { lint: 'echo root' } });
    writePkg(path.join('apps', 'web'), {
      name: 'web',
      scripts: { dev: 'vite', lint: 'eslint .' },
      dependencies: { vue: '3.5.0' },
      devDependencies: { vite: '6.0.0' }
    });
    writePkg(path.join('apps', 'admin'), {
      name: 'admin',
      scripts: { build: 'vite build' },
      dependencies: { react: '18.0.0' },
      devDependencies: { vite: '6.0.0' }
    });
    writePkg('server', {
      name: 'server',
      scripts: { build: 'tsc' },
      dependencies: { express: '4.0.0' }
    });

    const selfCheck = path.join(t.tempSkills, 'scripts', 'self-check.mjs');
    check('多项目 self-check --write', run(selfCheck, ['--write'], { cwd: t.project }), 0, '已生成 projects.json');

    const flag = (ok, detail = '') => ({ status: ok ? 0 : 1, stdout: ok ? '' : detail, stderr: '' });
    const configPath = path.join(t.tempSkills, 'projects.json');
    check('多项目生成 projects.json', flag(fs.existsSync(configPath)), 0);
    if (fs.existsSync(configPath)) {
      const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      check(
        '多项目只登记前端项目',
        flag(
          config.projects.length === 2 && !config.projects.some(project => project.root === 'server' || project.root === '.'),
          JSON.stringify(config.projects)
        ),
        0
      );
      const admin = config.projects.find(project => project.name === 'admin');
      check('多项目补全项目命令', flag(Boolean(admin && admin.commands && admin.commands.build === 'npm run build'), JSON.stringify(admin)), 0);

      const report = path.join(t.tempSkills, 'scripts', 'verification-report.mjs');
      const input = path.join(t.tempRoot, 'multi-report.json');
      const out = path.join(t.tempRoot, 'multi-report.html');
      fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, results: [] }));
      const dry = run(report, ['--input', input, '--out', out, '--project', 'admin', '--run', '--dry-run'], { cwd: t.project });
      check('多项目报告按 --project 路由', dry, 0, '[project] admin');
      const html = fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '';
      check('多项目报告含项目标识', flag(html.includes('admin（apps/admin）')), 0);

      const repoOut = path.join(t.tempRoot, 'repo-report.html');
      const repoDry = run(report, ['--input', input, '--out', repoOut, '--project', 'repo', '--run', '--dry-run'], { cwd: t.project });
      check('仓库级报告按 repo 路由', repoDry, 0, '[project] 仓库级（共享改动）');
      const repoHtml = fs.existsSync(repoOut) ? fs.readFileSync(repoOut, 'utf8') : '';
      check('仓库级范围优先', flag(repoHtml.includes('report-scope" content="repo"')), 0);

      const globalInput = path.join(t.tempRoot, 'global-scope.json');
      const globalOut = path.join(t.tempRoot, 'global-scope.html');
      fs.writeFileSync(globalInput, JSON.stringify({ schemaVersion: 1, scope: 'global', results: [] }));
      const globalDry = run(report, ['--input', globalInput, '--out', globalOut, '--project', 'admin', '--run', '--dry-run'], { cwd: t.project });
      const globalHtml = fs.existsSync(globalOut) ? fs.readFileSync(globalOut, 'utf8') : '';
      check('全局任务项目报告范围', flag(globalDry.status === 0 && globalHtml.includes('report-scope" content="global"')), 0);

      const docsDir = path.join(t.project, 'docs');
      const webNoOut = run(report, ['--input', input, '--run', '--dry-run', '--project', 'web'], { cwd: t.project });
      const webNamed = fs.existsSync(docsDir) ? fs.readdirSync(docsDir).find(name => /^verification-report-web-\d{17}\.html$/.test(name)) : '';
      check('多项目报告文件名带项目', flag(webNoOut.status === 0 && Boolean(webNamed), webNoOut.stderr), 0);

      const summaryInput = path.join(t.tempRoot, 'summary.json');
      fs.writeFileSync(summaryInput, JSON.stringify({
        schemaVersion: 1,
        title: '全局需求：测试汇总',
        type: '需求',
        scope: 'global',
        projects: [
          { name: 'admin', root: 'apps/admin', report: path.relative(t.project, out), status: 'pass', passed: 1, failed: 0, pending: 0, reportId: 'VR-T-ADMIN', changeUrl: 'http://gerrit.example/1' },
          { name: 'web', root: 'apps/web', report: webNamed ? `docs/${webNamed}` : '', status: 'pass', passed: 2, failed: 0, pending: 0, reportId: 'VR-T-WEB', changeUrl: 'http://gerrit.example/2' }
        ],
        conclusion: '各项目结果见报告'
      }));
      const summaryRes = run(report, ['--summary', summaryInput], { cwd: t.project });
      check('任务汇总生成', summaryRes, 0, '任务汇总已生成');
      const summaryFile = fs.existsSync(docsDir) ? fs.readdirSync(docsDir).find(name => /^verification-report-summary-\d{17}\.html$/.test(name)) : '';
      const summaryHtml = summaryFile ? fs.readFileSync(path.join(docsDir, summaryFile), 'utf8') : '';
      check('任务汇总含项目与链接', flag(summaryHtml.includes('admin') && summaryHtml.includes('web') && summaryHtml.includes('href=')), 0);
      check('任务汇总含追溯', flag(summaryHtml.includes('VR-T-ADMIN') && summaryHtml.includes('VR-T-WEB') && summaryHtml.includes('http://gerrit.example/1')), 0);

      const indexHtml = fs.existsSync(path.join(docsDir, 'index.html')) ? fs.readFileSync(path.join(docsDir, 'index.html'), 'utf8') : '';
      check('索引按项目标注', flag(indexHtml.includes('class="proj"') && indexHtml.includes('web')), 0);
      check('索引含报告 ID', flag(indexHtml.includes('class="rid"')), 0);
    }

    check('多项目 validate', run(validateScript, ['--skills', t.tempSkills]), 0, '结构与固定约定检查通过');
  } finally {
    cleanup(t.tempRoot);
  }
}

// 3.2 项目别名 / 大小写 / 全角归一化
{
  const t = makeTempProject();
  try {
    const writePkg = (rel, pkg) => {
      const dir = path.join(t.project, rel);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'package.json'), `${JSON.stringify(pkg, null, 2)}\n`);
    };
    writePkg('.', { name: 'root', private: true });
    writePkg('apps/web', {
      name: 'web',
      scripts: { dev: 'vite' },
      dependencies: { vue: '3.5.0' },
      devDependencies: { vite: '6.0.0' }
    });
    writePkg('apps/admin', {
      name: 'admin',
      scripts: { build: 'vite build' },
      dependencies: { react: '18.0.0' },
      devDependencies: { vite: '6.0.0' }
    });
    const config = {
      schemaVersion: 1,
      defaultProject: 'web',
      projects: [
        { name: 'web', root: 'apps/web', aliases: ['www'] },
        { name: 'admin', root: 'apps/admin', aliases: ['admin-console'] }
      ]
    };
    const configFile = path.join(t.tempSkills, 'projects.json');
    fs.writeFileSync(configFile, `${JSON.stringify(config, null, 2)}\n`);

    const report = path.join(t.tempSkills, 'scripts', 'verification-report.mjs');
    const input = path.join(t.tempRoot, 'alias-report.json');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, results: [] }));
    const route = (value, out) => run(report, ['--input', input, '--out', path.join(t.tempRoot, out), '--project', value, '--run', '--dry-run'], { cwd: t.project });
    check('--project 别名', route('www', 'alias-a.html'), 0, '[project] web');
    check('--project 大小写', route('ADMIN', 'alias-b.html'), 0, '[project] admin');
    check('--project 全角归一化', route('ｗｅｂ', 'alias-c.html'), 0, '[project] web');
    check('--project root 路径', route('apps/admin', 'alias-d.html'), 0, '[project] admin');

    const conflict = {
      ...config,
      projects: [
        { name: 'web', root: 'apps/web', aliases: ['admin'] },
        { name: 'admin', root: 'apps/admin' }
      ]
    };
    fs.writeFileSync(configFile, `${JSON.stringify(conflict, null, 2)}\n`);
    check('validate 项目标识冲突', run(validateScript, ['--skills', t.tempSkills]), 1, '项目标识重复');
  } finally {
    cleanup(t.tempRoot);
  }
}

// 4. pre-commit 无相关改动 / 删除根脚本
{
  const t = makeTempProject();
  try {
    execFileSync('git', ['init', '-q'], { cwd: t.project });
    const copiedPreCommit = path.join(t.tempSkills, 'scripts', 'pre-commit.mjs');
    check('pre-commit 无相关改动', run(copiedPreCommit, [], { cwd: t.project }), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    execFileSync('git', ['init', '-q'], { cwd: t.project });
    execFileSync('git', ['config', 'user.email', 'e@example.com'], { cwd: t.project });
    execFileSync('git', ['config', 'user.name', 'e'], { cwd: t.project });
    fs.mkdirSync(path.join(t.project, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(t.project, 'scripts', 'foo.mjs'), 'export const a = 1;\n');
    execFileSync('git', ['add', 'scripts/foo.mjs'], { cwd: t.project });
    execFileSync('git', ['commit', '-qm', 'init'], { cwd: t.project });
    fs.rmSync(path.join(t.project, 'scripts', 'foo.mjs'));
    execFileSync('git', ['add', '-u'], { cwd: t.project });
    const copiedPreCommit = path.join(t.tempSkills, 'scripts', 'pre-commit.mjs');
    check('pre-commit 删除根脚本', run(copiedPreCommit, [], { cwd: t.project }), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}

// 4.1 pre-push 守卫
{
  const t = makeTempProject();
  try {
    execFileSync('git', ['init', '-q'], { cwd: t.project });
    const prePush = path.join(t.tempSkills, 'scripts', 'pre-push.mjs');
    const result = run(prePush, [], { cwd: t.project, env: { ...process.env, SKIP_SKILL_PRE_PUSH_CHECKS: '1' } });
    check('pre-push 无上游跳过', result, 0, '未配置上游分支');
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    execFileSync('git', ['init', '-q'], { cwd: t.project });
    const installer = path.join(t.tempSkills, 'scripts', 'install-git-hooks.mjs');
    const result = run(installer, [], { cwd: t.project });
    const hook = path.join(t.project, '.git', 'hooks', 'pre-push');
    const installed = result.status === 0 && fs.existsSync(hook) && fs.readFileSync(hook, 'utf8').includes('pre-push.mjs');
    check('pre-push hook 安装', { status: installed ? 0 : 1, stdout: installed ? '' : result.stderr, stderr: '' }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    execFileSync('git', ['init', '-q'], { cwd: t.project });
    fs.writeFileSync(path.join(t.project, 'package.json'), `${JSON.stringify({
      name: 'e2e-app',
      version: '1.0.0',
      scripts: { lint: 'echo lint' }
    }, null, 2)}\n`);
    const setup = path.join(t.tempSkills, 'scripts', 'setup.mjs');
    const result = run(setup, ['--hooks'], { cwd: t.project });
    const hook = path.join(t.project, '.git', 'hooks', 'commit-msg');
    const installed = result.status === 0 && fs.existsSync(hook) && fs.readFileSync(hook, 'utf8').includes('check-commit-msg.mjs');
    check('setup --hooks 安装 commit-msg', { status: installed ? 0 : 1, stdout: installed ? '' : (result.stderr || result.stdout), stderr: '' }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const remote = path.join(t.tempRoot, 'remote.git');
    execFileSync('git', ['init', '--bare', '-q', remote]);
    const gitIn = (cwd, args) => execFileSync('git', args, { cwd, stdio: 'ignore' });
    gitIn(t.project, ['init', '-q']);
    gitIn(t.project, ['config', 'user.email', 'e@example.com']);
    gitIn(t.project, ['config', 'user.name', 'e']);
    fs.writeFileSync(path.join(t.project, 'a.txt'), 'a');
    gitIn(t.project, ['add', 'a.txt']);
    gitIn(t.project, ['commit', '-qm', 'init']);
    gitIn(t.project, ['remote', 'add', 'origin', remote]);
    gitIn(t.project, ['push', '-q', '-u', 'origin', 'HEAD']);
    const branch = execFileSync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], { cwd: t.project, encoding: 'utf8' }).trim();
    const other = path.join(t.tempRoot, 'other');
    execFileSync('git', ['clone', '-q', '-b', branch, remote, other]);
    gitIn(other, ['config', 'user.email', 'e@example.com']);
    gitIn(other, ['config', 'user.name', 'e']);
    fs.writeFileSync(path.join(other, 'b.txt'), 'b');
    gitIn(other, ['add', 'b.txt']);
    gitIn(other, ['commit', '-qm', 'next']);
    gitIn(other, ['push', '-q', 'origin', 'HEAD']);
    const prePush = path.join(t.tempSkills, 'scripts', 'pre-push.mjs');
    const result = run(prePush, [], { cwd: t.project, env: { ...process.env, SKIP_SKILL_PRE_PUSH_CHECKS: '1' } });
    check('pre-push 落后上游阻止', result, 1, '落后');
  } finally {
    cleanup(t.tempRoot);
  }
}

// 5. 每次使用的验证报告
{
  const t = makeTempProject();
  try {
    const input = path.join(t.tempRoot, 'report.json');
    const out = path.join(t.tempRoot, 'report.html');
    fs.writeFileSync(input, JSON.stringify({
      schemaVersion: 1,
      title: '需求：测试报告',
      type: '需求',
      ticket: 'MSR-1',
      reportId: 'VR-TEST-001',
      changeUrl: 'http://gerrit.example/123',
      summary: '测试',
      environment: 'test',
      scopeNote: '测试范围',
      outOfScope: ['不改其他页面'],
      modules: [{ name: '告警看板', path: 'src/a.vue', change: '新增维度', impact: '用户可筛选', risk: '刷新后保持' }],
      apis: [{ name: '列表', method: 'GET', path: '/api/test', change: '新增参数', requestResponse: 'dimension', compatibility: '向后兼容' }],
      fields: [{ name: 'dimension', type: 'string', meaning: '维度', change: '新增', required: '否', enum: ['a', 'b'] }],
      impacts: [{ area: '路由', change: '新增 /test', risk: '直达 URL' }],
      affectedFiles: [{ path: 'src/a.vue', description: '增加维度', risk: '筛选保持' }],
      focus: [{ item: '维度切换', reason: '核心交互', verify: '请求带 dimension', severity: 'P1' }],
      changes: {
        stat: 'src/a.vue | 2 +-\nsrc/b.vue | 1 +',
        patch: [
          'diff --git a/src/a.vue b/src/a.vue',
          '--- a/src/a.vue',
          '+++ b/src/a.vue',
          '@@ -1 +1 @@',
          '-const a = 1;',
          '+const a = 2;',
          'diff --git a/src/b.vue b/src/b.vue',
          'new file mode 100644',
          '--- /dev/null',
          '+++ b/src/b.vue',
          '@@ -0,0 +1 @@',
          '+const b = 1;'
        ].join('\n')
      },
      results: [
        { name: 'lint', command: 'npm run lint', status: 'pass', detail: '0 error', durationMs: 10, steps: ['执行 lint'], output: '0 error' },
        { name: '页面验收', command: '手工', status: 'not-run', detail: '待复测' }
      ],
      review: {
        summary: '自审通过',
        findings: [
          { severity: 'P2', file: 'src/a.vue', line: 1, issue: '测试问题', suggestion: '测试建议', before: 'const a = 1;', after: 'const a = 2;' }
        ]
      },
      acceptance: [
        { item: '验收项', expected: '预期', actual: '实际', status: 'pass' }
      ],
      dod: [
        { item: '无调试代码', status: 'pass' }
      ],
      notes: ['测试备注']
    }));
    const reportScript = path.join(scriptDir, 'verification-report.mjs');
    const result = run(reportScript, ['--input', input, '--out', out]);
    check('verification-report 生成', result.status === 0 && fs.existsSync(out));
    if (fs.existsSync(out)) {
      const html = fs.readFileSync(out, 'utf8');
      check('verification-report 内容', html.includes('需求：测试报告') && html.includes('待复测') && html.includes('代码 Review') && html.includes('测试建议') && html.includes('业务验收') && html.includes('DoD') && html.includes('代码查看') && html.includes('验证过程') && html.includes('const a = 2;'));
      check('verification-report 影响面', html.includes('变更范围与影响面') && html.includes('功能模块') && html.includes('涉及接口') && html.includes('字段说明') && html.includes('受影响文件') && html.includes('重点验证 / 风险热点') && html.includes('/api/test') && html.includes('dimension') && html.includes('告警看板'));
      check('verification-report 追溯', html.includes('VR-TEST-001') && html.includes('http://gerrit.example/123') && html.includes('report-id') && html.includes('report-change'));
      check('verification-report 按文件查看', html.includes('id="file-1"') && html.includes('id="file-2"') && html.includes('src/b.vue') && html.includes('展开全部'));
    }
  } finally {
    cleanup(t.tempRoot);
  }
}

// 6. 缺陷回归：报告 ID 稳定 / 多项目隔离 / 类型推断 / 写入命令跳过 / DoD 简写 / 全局安装配置
{
  const t = makeTempProject();
  try {
    const input = path.join(t.tempRoot, 'stable.json');
    const out = path.join(t.tempRoot, 'stable.html');
    const report = path.join(t.tempSkills, 'scripts', 'verification-report.mjs');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, title: 't', commit: '待提交（基于 abc1234）', results: [] }));
    const first = run(report, ['--input', input, '--out', out], { cwd: t.project });
    const idOf = () => {
      const html = fs.readFileSync(out, 'utf8');
      const match = html.match(/<meta name="report-id" content="([^"]*)"/);
      return match ? match[1] : '';
    };
    const firstId = first.status === 0 ? idOf() : '';
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, title: 't', commit: 'head1234', results: [] }));
    const second = run(report, ['--input', input, '--out', out], { cwd: t.project });
    const secondId = second.status === 0 ? idOf() : '';
    check('报告 ID 重生成稳定', { status: firstId && firstId === secondId ? 0 : 1, stdout: '', stderr: `${firstId} -> ${secondId}` }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const writePkg = (rel, name) => {
      const dir = path.join(t.project, rel);
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, scripts: { build: 'echo b' }, dependencies: { vue: '3' } }));
      fs.writeFileSync(path.join(dir, 'seed.txt'), 'x');
    };
    writePkg('apps/web', 'web');
    writePkg('apps/admin', 'admin');
    fs.writeFileSync(path.join(t.tempSkills, 'projects.json'), JSON.stringify({
      schemaVersion: 1,
      defaultProject: 'web',
      projects: [{ name: 'web', root: 'apps/web' }, { name: 'admin', root: 'apps/admin' }]
    }));
    execFileSync('git', ['init', '-q'], { cwd: t.project });
    execFileSync('git', ['config', 'user.email', 'a@b'], { cwd: t.project });
    execFileSync('git', ['config', 'user.name', 'a'], { cwd: t.project });
    execFileSync('git', ['add', '.'], { cwd: t.project });
    execFileSync('git', ['commit', '-qm', 'init'], { cwd: t.project, stdio: 'ignore' });
    fs.writeFileSync(path.join(t.project, 'apps/web/web-change.txt'), 'w');
    fs.writeFileSync(path.join(t.project, 'apps/admin/admin-change.txt'), 'a');
    const input = path.join(t.tempRoot, 'scoped.json');
    const out = path.join(t.tempRoot, 'scoped.html');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, results: [] }));
    const result = run(path.join(t.tempSkills, 'scripts', 'verification-report.mjs'), ['--input', input, '--out', out, '--project', 'web'], { cwd: t.project });
    const html = fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '';
    const ok = result.status === 0 && html.includes('web-change.txt') && !html.includes('admin-change.txt');
    check('多项目报告只含本项目改动文件', { status: ok ? 0 : 1, stdout: '', stderr: html.slice(0, 200) }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const withBg = withBackground(changeMessage(), '需求背景：MSR-1 测试需求');
    const emptyBg = path.join(t.tempRoot, 'empty-bg.txt');
    const noBg = path.join(t.tempRoot, 'no-bg.txt');
    fs.writeFileSync(emptyBg, withBg.replace('需求背景：MSR-1 测试需求', '需求背景：'));
    fs.writeFileSync(noBg, changeMessage());
    check('需求背景为空自动拦截', run(checkScript, [emptyBg]), 1, '需求背景不能为空');
    const noBgResult = run(checkScript, [noBg]);
    const text = `${noBgResult.stdout || ''}${noBgResult.stderr || ''}`;
    check('未声明提交类型给出提示', { status: noBgResult.status === 0 && text.includes('未声明提交类型') ? 0 : 1, stdout: '', stderr: text }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    fs.writeFileSync(path.join(t.project, 'package.json'), JSON.stringify({
      name: 'rw-test',
      scripts: { format: 'node -e "require(\'fs\').writeFileSync(\'touched.txt\',\'1\')" --write' }
    }));
    fs.writeFileSync(path.join(t.tempSkills, 'projects.json'), JSON.stringify({
      schemaVersion: 1,
      defaultProject: 'rw-test',
      projects: [{ name: 'rw-test', root: '.', commands: { format: 'npm run format' } }]
    }));
    const input = path.join(t.tempRoot, 'rw.json');
    const out = path.join(t.tempRoot, 'rw.html');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, results: [] }));
    const result = run(path.join(t.tempSkills, 'scripts', 'verification-report.mjs'), ['--input', input, '--out', out, '--run'], { cwd: t.project });
    const text = `${result.stdout || ''}${result.stderr || ''}`;
    const html = fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '';
    const touched = fs.existsSync(path.join(t.project, 'touched.txt'));
    const ok = result.status === 0 && text.includes('[skip]') && html.includes('写入型命令') && !touched;
    check('写入型命令跳过执行', { status: ok ? 0 : 1, stdout: '', stderr: text.slice(0, 300) }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const input = path.join(t.tempRoot, 'dod.json');
    const out = path.join(t.tempRoot, 'dod.json.out');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, results: [{ name: 'lint', status: 'pass' }], dod: ['无调试代码'] }));
    const result = run(path.join(t.tempSkills, 'scripts', 'verification-report.mjs'), ['--input', input, '--out', out, '--format', 'json'], { cwd: t.project });
    let parsed = null;
    try {
      parsed = JSON.parse(fs.readFileSync(out, 'utf8'));
    } catch {
      parsed = null;
    }
    const ok = result.status === 0 && parsed && parsed.overall === 'pass' && parsed.stats.pending === 0;
    check('DoD 简写不制造永久待复测', { status: ok ? 0 : 1, stdout: '', stderr: JSON.stringify(parsed && parsed.stats) }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const globalPkg = path.join(t.tempRoot, 'global', '.other-tool', 'skills', 'pkg');
    fs.mkdirSync(globalPkg, { recursive: true });
    const local = localSkillsDir(t.tempSkills, t.project);
    const fromGlobal = localSkillsDir(globalPkg, t.project);
    const workspaceRoot = findWorkspaceRoot(t.tempSkills);
    const ok = local === t.tempSkills && fromGlobal === t.tempSkills && path.resolve(workspaceRoot) === path.resolve(t.project);
    check('任意隐藏目录 <.*>/skills 的本地配置与工作区识别', { status: ok ? 0 : 1, stdout: '', stderr: `${local} | ${fromGlobal} | ${workspaceRoot}` }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}

// 7. 报告产出演进：精准定位 / 问题速览 / 影响链路 / 联动锚点
{
  const t = makeTempProject();
  try {
    const report = path.join(t.tempSkills, 'scripts', 'verification-report.mjs');
    const input = path.join(t.tempRoot, 'diag-input.json');
    const out = path.join(t.tempRoot, 'diag.html');
    fs.writeFileSync(input, JSON.stringify({
      schemaVersion: 1, title: '诊断输入', project: 'web',
      changes: {
        stat: 'src/a.vue | 2 +-',
        patch: 'diff --git a/src/a.vue b/src/a.vue\n@@ -40,3 +40,3 @@\n context\n-old\n+new\n more'
      },
      results: [{ name: 'lint', command: 'npm run lint', status: 'fail', output: 'src/a.vue:42:10 error 依旧失败' }],
      review: { summary: '自审', findings: [{
        severity: 'P1', location: { file: 'src/a.vue', line: 42, symbol: 'handleChange' },
        issue: '列表不刷新', cause: '依赖未更新', category: '逻辑', evidence: '切换后未重新请求',
        introduced: 'yes', fix: '补依赖 key', verifyId: 'AC-1'
      }] },
      acceptance: [{ id: 'AC-1', item: '切换刷新', expected: '请求新维度', actual: '未请求', status: 'fail', repro: '点维度切换' }],
      callPaths: [{ from: '页面', via: 'fetchList', to: '列表接口', location: { file: 'src/api.js', line: 12 }, risk: '分页兼容' }]
    }, null, 2));
    const runRes = run(report, ['--input', input, '--out', out], { cwd: t.project });
    const html = fs.existsSync(out) ? fs.readFileSync(out, 'utf8') : '';
    const has = token => html.includes(token);
    const flag = (ok, detail) => ({ status: ok ? 0 : 1, stdout: '', stderr: detail || '' });
    check('诊断报告生成', runRes, 0);
    check('diff 行号还原', flag(has('diff-gutter') && has('>40<') && has('diff-add'), html.slice(0, 160)), 0);
    check('精准定位串与 IDE 链接', flag(has('src/a.vue:42') && has('handleChange') && has('vscode://file')), 0);
    check('问题速览与根因', flag(has('问题速览') && has('依赖未更新') && has('阻塞问题')), 0);
    check('一键复制诊断', flag(has('复制诊断信息给开发') && has('data-copy-source="diagnosis-text"')), 0);
    check('联动锚点', flag(has('id="finding-1"') && has('id="accept-AC-1"') && has('href="#accept-AC-1"') && has('href="#finding-1"')), 0);
    check('影响链路', flag(has('影响链路') && has('fetchList') && has('src/api.js:12')), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    const report = path.join(t.tempSkills, 'scripts', 'verification-report.mjs');
    const input = path.join(t.tempRoot, 'diag-json.json');
    const out = path.join(t.tempRoot, 'diag.json');
    fs.writeFileSync(input, JSON.stringify({
      schemaVersion: 1, title: 'JSON 诊断', results: [{ name: 'x', status: 'pass' }],
      review: { summary: 's', findings: [{ severity: 'P2', file: 'src/b.ts', line: 7, issue: '小问题' }] }
    }));
    const runRes = run(report, ['--input', input, '--out', out, '--format', 'json'], { cwd: t.project });
    let parsed = null;
    try { parsed = JSON.parse(fs.readFileSync(out, 'utf8')); } catch { parsed = null; }
    const ok = runRes.status === 0 && parsed && parsed.diagnosis
      && parsed.diagnosis.problems.length === 1
      && parsed.diagnosis.problems[0].location.text === 'src/b.ts:7'
      && typeof parsed.diagnosis.copyText === 'string' && parsed.diagnosis.copyText.includes('src/b.ts:7');
    check('JSON diagnosis 结构', { status: ok ? 0 : 1, stdout: '', stderr: JSON.stringify(parsed && parsed.diagnosis) }, 0);
  } finally {
    cleanup(t.tempRoot);
  }
}

// 8. 多场景项目支持矩阵
function writePkg (dir, pkg, lock = '') {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify(pkg, null, 2));
  if (lock) fs.writeFileSync(path.join(dir, lock), '');
}
function jsonResult (ok, detail) {
  return { status: ok ? 0 : 1, stdout: '', stderr: detail || '' };
}
{
  const t = makeTempProject();
  try {
    writePkg(path.join(t.project, 'apps/h5'), { name: 'h5-app', private: true, dependencies: { vue: '^2.7.0' }, scripts: { dev: 'vite', lint: 'vue-cli-service lint' } }, 'yarn.lock');
    writePkg(path.join(t.project, 'apps/dc'), { name: 'dc-app', private: true, dependencies: { react: '^19.0.0' }, devDependencies: { vite: '^6.0.0' }, scripts: { dev: 'vite', build: 'vite build', test: 'vitest run' } }, 'pnpm-lock.yaml');
    writePkg(path.join(t.project, 'apps/admin'), { name: 'admin-app', private: true, dependencies: { '@angular/core': '^19.0.0' }, scripts: { start: 'ng serve', build: 'ng build' } }, 'package-lock.json');
    writePkg(path.join(t.project, 'services/api'), { name: 'api-server', private: true, dependencies: { express: '^4.0.0' }, scripts: { start: 'node index.js' } }, 'package-lock.json');
    const selfCheck = path.join(t.tempSkills, 'scripts', 'self-check.mjs');
    check('多框架/多包管理器 monorepo 自检', run(selfCheck, ['--write'], { cwd: t.project }), 0);
    const config = JSON.parse(fs.readFileSync(path.join(t.tempSkills, 'projects.json'), 'utf8'));
    const names = config.projects.map(p => p.name).sort();
    check('monorepo 只登记前端项目', jsonResult(JSON.stringify(names) === JSON.stringify(['admin-app', 'dc-app', 'h5-app']), JSON.stringify(names)), 0);
    const h5 = config.projects.find(p => p.name === 'h5-app');
    const dc = config.projects.find(p => p.name === 'dc-app');
    check('monorepo 按子项目推断包管理器与命令', jsonResult(h5.packageManager === 'yarn' && h5.commands.lint.includes('yarn') && dc.packageManager === 'pnpm' && dc.commands.test.includes('pnpm')), 0);
    const report = path.join(t.tempSkills, 'scripts', 'verification-report.mjs');
    const input = path.join(t.tempRoot, 'mono-input.json');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, title: 'Monorepo', type: '变更', results: [{ name: 't', command: 'node -v', status: 'pass', detail: 'ok' }], conclusion: '待复测' }));
    const dr = run(report, ['--input', input, '--project', 'dc-app', '--run', '--dry-run', '--format', 'json', '--out', path.join(t.tempRoot, 'dc.json')], { cwd: t.project });
    const dcJson = JSON.parse(fs.readFileSync(path.join(t.tempRoot, 'dc.json'), 'utf8'));
    check('monorepo 按 --project 路由报告与命令', jsonResult(dr.status === 0 && JSON.stringify(dcJson).includes('dc-app') && (dr.stdout || '').includes('pnpm'), JSON.stringify(dr.stderr)), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    fs.writeFileSync(path.join(t.project, 'README.md'), '# repo');
    writePkg(path.join(t.project, 'web'), { name: 'web-ui', private: true, dependencies: { vue: '^3.0.0' }, devDependencies: { vite: '^6.0.0' }, scripts: { dev: 'vite', build: 'vite build' } }, 'package-lock.json');
    check('子目录单项目 setup', run(path.join(t.tempSkills, 'scripts', 'setup.mjs'), [], { cwd: t.project }), 0);
    const config = JSON.parse(fs.readFileSync(path.join(t.tempSkills, 'projects.json'), 'utf8'));
    const profile = fs.readFileSync(path.join(t.tempSkills, 'project-profile.md'), 'utf8');
    check('子目录单项目清单与档案', jsonResult(config.projects.length === 1 && config.projects[0].root === 'web' && profile.includes('单项目')), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    writePkg(t.project, { name: 'plain-app', private: true, dependencies: { react: '^19.0.0' }, scripts: { dev: 'vite' } });
    check('非 Git 工作区自检与清单生成', run(path.join(t.tempSkills, 'scripts', 'self-check.mjs'), ['--write'], { cwd: t.project }), 0);
    const input = path.join(t.tempRoot, 'nogit.json');
    fs.writeFileSync(input, JSON.stringify({ schemaVersion: 1, title: 'NoGit', type: '变更', results: [], conclusion: '待复测' }));
    check('非 Git 工作区生成验证报告', run(path.join(t.tempSkills, 'scripts', 'verification-report.mjs'), ['--input', input, '--format', 'json', '--out', path.join(t.tempRoot, 'out.json')], { cwd: t.project }), 0);
    const msg = run(path.join(t.tempSkills, 'scripts', 'check-commit-msg.mjs'), [], { cwd: t.project });
    check('非 Git 工作区提交校验不泄漏 git fatal', jsonResult(msg.status === 1 && (msg.stderr || '').includes('无法读取最近一次提交') && !(msg.stderr || '').includes('fatal:'), JSON.stringify(msg.stderr)), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const t = makeTempProject();
  try {
    writePkg(t.project, { name: 'plain-node-tool', private: true, scripts: { start: 'node index.js' } });
    check('无框架 package.json 兜底项目', run(path.join(t.tempSkills, 'scripts', 'self-check.mjs'), ['--write'], { cwd: t.project }), 0);
    const config = JSON.parse(fs.readFileSync(path.join(t.tempSkills, 'projects.json'), 'utf8'));
    check('兜底项目清单正确', jsonResult(config.projects.length === 1 && config.projects[0].name === 'plain-node-tool'), 0);
  } finally {
    cleanup(t.tempRoot);
  }
}
{
  const globalDir = fs.mkdtempSync(path.join(os.tmpdir(), 'skill-global-'));
  const t = makeTempProject();
  try {
    const globalSkills = path.join(globalDir, 'skills');
    copyDir(skillsDir, globalSkills, isProjectLocal);
    writePkg(t.project, { name: 'consumer-app', private: true, dependencies: { svelte: '^5.0.0' }, scripts: { dev: 'vite' } });
    const res = run(path.join(globalSkills, 'scripts', 'self-check.mjs'), ['--write'], {
      cwd: t.project,
      env: { ...process.env, WORKSPACE_ROOT: t.project }
    });
    check('全局技能目录 + WORKSPACE_ROOT 自检', res, 0);
    check('全局安装不写入安装目录', jsonResult(
      fs.existsSync(path.join(t.tempSkills, 'projects.json'))
      && !fs.existsSync(path.join(globalSkills, 'projects.json'))
    ), 0);
  } finally {
    cleanup(t.tempRoot);
    cleanup(globalDir);
  }
}

console.log(`\n结果：${total - failures.length} 通过，${failures.length} 失败`);
process.exit(failures.length ? 1 : 0);
