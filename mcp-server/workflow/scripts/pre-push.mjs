#!/usr/bin/env node
/**
 * Git pre-push 守卫：
 * - 本地分支落后上游时阻止 push，提示先 pull --rebase、解决冲突、重新验证
 * - push 前运行工作流包结构校验与 git diff --check
 * 由 install-git-hooks.mjs 安装；也可直接运行。
 * 跳过检查：SKIP_WORKFLOW_PRE_PUSH_CHECKS=1 或 SKIP_SKILL_PRE_PUSH_CHECKS=1（仅跳过校验，仍检查上游）
 */
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { findGitRoot, findWorkspaceRoot } from './lib/projects.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const workspace = findWorkspaceRoot(scriptDir);

if (process.argv.includes('--help')) {
  console.log('用法：node workflow/scripts/pre-push.mjs');
  console.log('检查本地分支是否落后上游；运行 validate-workflow.mjs 与 git diff --check。');
  console.log('SKIP_WORKFLOW_PRE_PUSH_CHECKS=1 可跳过校验（仍检查上游）。');
  process.exit(0);
}

const repoRoot = findGitRoot(workspace) || workspace;
if (!findGitRoot(workspace)) {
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

if (process.env.SKIP_WORKFLOW_PRE_PUSH_CHECKS === '1' || process.env.SKIP_SKILL_PRE_PUSH_CHECKS === '1') {
  console.log('pre-push: 已设置跳过校验（仍检查上游）');
  process.exit(0);
}

console.log('pre-push: 工作流包结构校验...');
const validation = spawnSync(process.execPath, [path.join(scriptDir, 'validate-workflow.mjs')], {
  cwd: workspace,
  stdio: 'inherit'
});
if (validation.status !== 0) block('工作流包校验失败，已阻止 push。修复后重试。');

console.log('pre-push: git diff --check...');
const whitespace = spawnSync('git', ['-C', repoRoot, 'diff', '--check'], { stdio: 'inherit' });
if (whitespace.status !== 0) block('git diff --check 失败，已阻止 push。修复空白错误后重试。');

console.log('pre-push: 校验通过');
