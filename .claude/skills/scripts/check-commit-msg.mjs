#!/usr/bin/env node
/**
 * 校验实际提交信息是否符合规范。
 * 用法：
 *   node .codebuddy/skills/scripts/check-commit-msg.mjs                           校验最近一次提交
 *   node .codebuddy/skills/scripts/check-commit-msg.mjs <消息文件>                 校验指定消息
 *   node .codebuddy/skills/scripts/check-commit-msg.mjs <消息文件> --type 需求     需求类强制要求需求背景
 *   node .codebuddy/skills/scripts/check-commit-msg.mjs <消息文件> --type 变更     变更类不强制需求背景
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { findWorkspaceRoot } from './lib/projects.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const skillsDir = path.resolve(scriptDir, '..');
const workspace = findWorkspaceRoot(skillsDir);

if (process.argv.includes('--help')) {
  console.log('用法：node .codebuddy/skills/scripts/check-commit-msg.mjs [消息文件] [--type 需求|变更]');
  console.log('不传文件时校验最近一次提交（git log -1）。');
  console.log('--type 需求：要求提交信息包含非空的“需求背景：”行；--type 变更：不强制。');
  console.log('也可用环境变量 COMMIT_TYPE=需求|变更。');
  console.log('未显式指定时：若消息含“需求背景：”行，自动按需求类校验其非空；含占位符/未声明类型的消息给出提示。');
  process.exit(0);
}

const args = process.argv.slice(2);
let file = '';
let type = '';
for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === '--type') {
    const value = args[i + 1];
    if (!value || value.startsWith('--')) {
      console.error('--type 需要取值：需求 / 变更');
      process.exit(1);
    }
    type = value;
    i++;
  } else if (arg.startsWith('--type=')) {
    type = arg.slice('--type='.length);
    if (!type) {
      console.error('--type 需要取值：需求 / 变更');
      process.exit(1);
    }
  } else if (arg.startsWith('--')) {
    console.error(`未知参数：${arg}`);
    process.exit(1);
  } else if (file) {
    console.error('只能指定一个消息文件');
    process.exit(1);
  } else {
    file = arg;
  }
}
if (!type && process.env.COMMIT_TYPE) type = process.env.COMMIT_TYPE;
if (type && !['需求', '变更'].includes(type)) {
  console.error('--type / COMMIT_TYPE 只支持：需求 / 变更');
  process.exit(1);
}

let raw = '';
if (file) {
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (e) {
    console.error(`无法读取消息文件：${file}（${e.message}）`);
    process.exit(1);
  }
} else {
  try {
    raw = execFileSync('git', ['-C', workspace, 'log', '-1', '--format=%B'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe']
    });
  } catch {
    console.error('无法读取最近一次提交，请在 Git 仓库中运行或传入消息文件。');
    process.exit(1);
  }
}

const text = raw.replace(/\r\n/g, '\n').replace(/\s+$/, '');
const lines = text.split('\n');
const errors = [];
const warnings = [];
const subject = (lines[0] || '').trim();
const isRdc = /^[Rr][Dd][Cc]:[A-Za-z]+-\d+: .+/.test(subject);
const isNormal = /^【变更内容】：【[^】\n]+】【[^】\n]+】\S/.test(subject);

if (!isRdc && !isNormal) {
  errors.push('首行必须是【变更内容】：【项目名称】【功能模块】<动作+对象+结果>，或 RDC:<工单号>: <原始标题>');
}
if (isNormal) {
  const project = subject.match(/^【变更内容】：【([^】\n]+)】/)?.[1] || '';
  if (project !== project.toUpperCase()) warnings.push(`项目名称建议统一大写：【${project.toUpperCase()}】`);
}
if (isNormal && subject.length > 50) {
  warnings.push(`首行 ${subject.length} 字，超过 50 字`);
}
if ((lines[1] || '') !== '') {
  errors.push('标题与正文之间必须空一行');
}

const indexOf = label => lines.findIndex(line => line.startsWith(label));
const idx = {
  background: indexOf('需求背景：'),
  change: indexOf('变更：'),
  verify: indexOf('验证：'),
  result: indexOf('结论：'),
  check: indexOf('检查：')
};
// 未显式声明类型时：写了“需求背景：”即视为需求类，自动校验其非空；
// 否则仅提示类型未声明（模板本身不含类型字段，无法可靠推断需求类）。
if (!type && idx.background >= 0) type = '需求';

for (const [label, key] of [['变更：', 'change'], ['验证：', 'verify'], ['结论：', 'result'], ['检查：', 'check']]) {
  if (idx[key] < 0) errors.push(`缺少 ${label}`);
}
if (idx.background >= 0 && idx.change >= 0 && idx.background > idx.change) {
  errors.push('需求背景：必须在 变更：之前');
}
if (idx.change >= 0 && idx.verify >= 0 && idx.change > idx.verify) errors.push('变更：必须在 验证：之前');
if (idx.verify >= 0 && idx.result >= 0 && idx.verify > idx.result) errors.push('验证：必须在 结论：之前');
if (idx.result >= 0 && idx.check >= 0 && idx.result > idx.check) errors.push('结论：必须在 检查：之前');

const nextBoundary = start => {
  const candidates = [idx.change, idx.verify, idx.result, idx.check, lines.length]
    .filter(i => i > start)
    .sort((a, b) => a - b);
  return candidates[0] || lines.length;
};

if (idx.change >= 0) {
  const end = nextBoundary(idx.change);
  const block = lines.slice(idx.change + 1, end);
  const bullets = block.filter(line => line.startsWith('- '));
  if (!bullets.length) errors.push('变更：至少写一条');
  for (let i = 0; i < block.length; i++) {
    const line = block[i];
    if (line.startsWith('- ')) {
      if (!line.slice(2).trim()) errors.push('变更条目不能为空');
      if (line.includes(' → ')) errors.push(`变更条目不能单行链式：${line}`);
      const next1 = block[i + 1] || '';
      const next2 = block[i + 2] || '';
      const next3 = block[i + 3] || '';
      if (!next1.startsWith('  → ') || !next2.startsWith('  → ')) {
        errors.push(`变更条目需按三行写：${line}`);
      }
      if (next3.startsWith('  → ')) errors.push(`变更条目最多三行：${line}`);
    } else if (line.startsWith('  → ')) {
      if (!line.slice(4).trim()) errors.push(`变更：→ 后不能为空：${line}`);
    } else if (line.trim()) {
      errors.push(`变更：无法识别行：${line}`);
    }
  }
}

for (const [label, start] of [['验证：', idx.verify], ['检查：', idx.check]]) {
  if (start >= 0) {
    const end = nextBoundary(start);
    const bullets = lines.slice(start + 1, end).filter(line => line.startsWith('- '));
    if (!bullets.length) errors.push(`${label} 至少写一条`);
    for (const bullet of bullets) {
      if (!bullet.slice(2).trim()) errors.push(`${label} 条目不能为空`);
    }
  }
}

const resultLines = lines.filter(line => line.startsWith('结论：'));
if (resultLines.length > 1) {
  errors.push('结论：只能写一行');
}
if (idx.result >= 0) {
  const value = resultLines[0].replace(/^结论：\s*/, '').trim();
  if (!value) errors.push('结论：不能为空');
  if (/通过|已修复|已完成/.test(value)) errors.push('结论：禁止写“通过 / 已修复 / 已完成”');
}

if (type === '需求') {
  if (idx.background < 0) {
    errors.push('--type 需求：缺少 需求背景：');
  } else {
    const value = lines[idx.background].replace(/^需求背景：\s*/, '').trim();
    if (!value) errors.push('--type 需求：需求背景不能为空');
  }
}

if (lines.some(line => /^Co-Authored-By:/i.test(line.trim()))) {
  errors.push('提交信息禁止包含 Co-Authored-By trailer');
}

if (!type && !isRdc) {
  warnings.push('未声明提交类型：需求类请写非空的“需求背景：”或设置 COMMIT_TYPE=需求，否则不强制需求背景');
}
if (!/\nChange-Id: I[0-9a-f]{40}/.test(text)) {
  warnings.push('未找到 Change-Id；非 Gerrit 项目可忽略');
}

if (errors.length) {
  console.log('提交信息校验：未通过');
  for (const error of errors) console.log(`✗ ${error}`);
} else {
  console.log('提交信息校验：通过');
}
for (const warning of warnings) console.log(`! ${warning}`);
process.exit(errors.length ? 1 : 0);
