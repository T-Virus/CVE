#!/usr/bin/env node
/**
 * Git pre-commit：暂存区包含技能目录（任意 <.目录>/skills）或根级 scripts/ 改动时，运行测试与校验。
 * 由 scripts/install-git-hooks.mjs 安装，也可手动作为 pre-commit 调用。
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const skillsDir = path.resolve(scriptDir, '..');

let repoRoot = '';
try {
  repoRoot = execFileSync('git', ['-C', skillsDir, 'rev-parse', '--show-toplevel'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  }).trim();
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
const skillsRel = path.relative(repoRoot, skillsDir).replace(/\\/g, '/');
const inSkills = file => (skillsRel && !skillsRel.startsWith('..') && (file === skillsRel || file.startsWith(`${skillsRel}/`)))
  || /(?:^|\/)\.[^/]+\/skills\//.test(file);
const skillsChanged = staged.some(inSkills);
const rootScripts = staged.filter(file => /^scripts\/.+\.(mjs|cjs|js)$/.test(file) && fs.existsSync(path.join(repoRoot, file)));
if (!skillsChanged && !rootScripts.length) process.exit(0);

for (const file of rootScripts) {
  console.log(`pre-commit: node --check ${file}`);
  try {
    execFileSync(process.execPath, ['--check', path.join(repoRoot, file)], { stdio: 'inherit' });
  } catch {
    process.exit(1);
  }
}

if (skillsChanged) {
  for (const script of ['test-skill-scripts.mjs', 'validate-skills.mjs']) {
    console.log(`pre-commit: ${script}`);
    try {
      execFileSync(process.execPath, [path.join(scriptDir, script)], { stdio: 'inherit' });
    } catch {
      process.exit(1);
    }
  }
}
console.log('pre-commit: 通过');
