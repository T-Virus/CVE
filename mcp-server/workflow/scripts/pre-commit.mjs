#!/usr/bin/env node
/**
 * Git pre-commit：暂存区包含 workflow/ 或 .workflow/ 改动时，运行工作流包结构校验。
 * 由 install-git-hooks.mjs 安装，也可手动作为 pre-commit 调用。
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { findGitRoot, findWorkspaceRoot } from './lib/projects.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const workspace = findWorkspaceRoot(scriptDir);

let repoRoot = '';
try {
  repoRoot = findGitRoot(workspace) || workspace;
} catch {
  console.error('pre-commit: 未检测到 Git 仓库');
  process.exit(1);
}

function stagedFiles () {
  try {
    return execFileSync('git', ['-C', repoRoot, 'diff', '--cached', '--name-only'], { encoding: 'utf8' })
      .split('\n')
      .map(line => line.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

const staged = stagedFiles();
const workflowChanged = staged.some(file => file.includes('workflow/') || file.includes('.workflow/'));
const rootScripts = staged.filter(file => /^scripts\/.+\.(mjs|cjs|js)$/.test(file) && fs.existsSync(path.join(repoRoot, file)));
if (!workflowChanged && !rootScripts.length) process.exit(0);

for (const file of rootScripts) {
  console.log(`pre-commit: node --check ${file}`);
  try {
    execFileSync(process.execPath, ['--check', path.join(repoRoot, file)], { stdio: 'inherit' });
  } catch {
    process.exit(1);
  }
}

if (workflowChanged) {
  console.log('pre-commit: validate-workflow.mjs');
  try {
    execFileSync(process.execPath, [path.join(scriptDir, 'validate-workflow.mjs')], { stdio: 'inherit' });
  } catch {
    process.exit(1);
  }
}
console.log('pre-commit: 通过');
