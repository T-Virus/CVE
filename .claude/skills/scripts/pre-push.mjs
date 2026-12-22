#!/usr/bin/env node
/**
 * Git pre-push 守卫：
 * - 本地分支落后上游时阻止 push，提示先 pull --rebase、解决冲突、重新验证
 * - push 前实跑结构校验与脚本回归，避免“未跑检查就 push”
 * 由 install-git-hooks.mjs 安装；也可直接运行。
 * 跳过检查：SKIP_SKILL_PRE_PUSH_CHECKS=1（仅跳过校验，仍检查上游）
 */
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const skillsDir = path.resolve(scriptDir, '..');

if (process.argv.includes('--help')) {
  console.log('用法：node .codebuddy/skills/scripts/pre-push.mjs');
  console.log('检查本地分支是否落后上游；实跑 validate-skills.mjs 与 test-skill-scripts.mjs。');
  console.log('SKIP_SKILL_PRE_PUSH_CHECKS=1 可跳过校验（仍检查上游）。');
  process.exit(0);
}

function findRepoRoot () {
  try {
    return execFileSync('git', ['-C', skillsDir, 'rev-parse', '--show-toplevel'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore']
    }).trim();
  } catch {
    return '';
  }
}

const repoRoot = findRepoRoot();
if (!repoRoot) {
  console.log('pre-push: 未检测到 Git 仓库，跳过');
  process.exit(0);
}

function git (args) {
  return execFileSync('git', ['-C', repoRoot, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore']
  }).trim();
}

function block (message) {
  console.error(`pre-push: ${message}`);
  process.exit(1);
}

// 1. 上游落后检查
let upstream = '';
try {
  upstream = git(['rev-parse', '--abbrev-ref', '--symbolic-full-name', '@{upstream}']);
} catch {
  upstream = '';
}

if (!upstream) {
  console.log('pre-push: 未配置上游分支，跳过落后检查');
} else {
  let fetched = true;
  try {
    execFileSync('git', ['-C', repoRoot, 'fetch', '--quiet', 'origin'], { stdio: 'ignore' });
  } catch {
    fetched = false;
    console.warn('pre-push: 无法 fetch origin，跳过落后检查');
  }
  if (fetched) {
    try {
      const behind = Number(git(['rev-list', '--count', `HEAD..${upstream}`]));
      if (behind > 0) {
        block(`本地分支落后 ${upstream} ${behind} 个提交。请先 git pull --rebase origin ${upstream.split('/').slice(1).join('/') || 'master'}，解决冲突并重新验证后再 push。`);
      }
    } catch {
      console.warn('pre-push: 无法比较上游提交，跳过落后检查');
    }
  }
}

// 2. 校验与回归
if (process.env.SKIP_SKILL_PRE_PUSH_CHECKS === '1') {
  console.log('pre-push: SKIP_SKILL_PRE_PUSH_CHECKS=1，跳过结构校验与回归');
  process.exit(0);
}

const checks = [
  ['validate-skills.mjs', '结构校验'],
  ['test-skill-scripts.mjs', '脚本回归']
];
for (const [script, label] of checks) {
  console.log(`pre-push: ${label}...`);
  const result = spawnSync(process.execPath, [path.join(scriptDir, script)], {
    cwd: skillsDir,
    stdio: 'inherit'
  });
  if (result.status !== 0) {
    block(`${label}失败，已阻止 push。修复后重试。`);
  }
}

console.log('pre-push: 校验通过');
