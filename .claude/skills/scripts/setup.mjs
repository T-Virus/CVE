#!/usr/bin/env node
/**
 * 一键接入（项目清单模式）：扫描前端项目、生成/更新 projects.json 与仓库级档案，并运行结构校验。
 * 即使只有 1 个前端项目也生成项目清单；未识别到前端框架时按最近的 package.json 建兜底条目。
 * 用法：node .claude/skills/scripts/setup.mjs [--hooks]
 */
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { findGitRoot, findWorkspaceRoot, localSkillsDir, scanProjects, readProjectsConfig, describeProjects, normalizeRel } from './lib/projects.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const skillsDir = path.resolve(scriptDir, '..');
const workspace = findWorkspaceRoot(skillsDir);
const projectSkillsDir = localSkillsDir(skillsDir, workspace);

if (process.argv.includes('--help')) {
  console.log('用法：node .claude/skills/scripts/setup.mjs [--hooks]');
  console.log('自动识别前端项目、生成/更新 projects.json 与仓库级 project-profile.md，并运行 validate-skills.mjs。');
  console.log('统一使用项目清单：即使只有 1 个前端项目也生成 projects.json；未识别到前端框架时按最近的 package.json 建兜底条目。');
  console.log('--hooks：同时安装 pre-commit、pre-push 与 commit-msg（commit-msg 串联原 hook 并校验提交信息）。');
  process.exit(0);
}

const nodeMajor = Number(process.versions.node.split('.')[0]);
if (Number.isFinite(nodeMajor) && nodeMajor < 18) {
  console.warn(`当前 Node ${process.versions.node}，建议 Node ≥ 18`);
}

const gitRoot = findGitRoot(workspace) || workspace;
const existing = readProjectsConfig(projectSkillsDir);
const exclude = existing && existing.config && Array.isArray(existing.config.exclude) ? existing.config.exclude : [];
const detected = scanProjects(workspace, { exclude });

console.log('=== 0/2 探测前端项目 ===');
console.log(`仓库根：${normalizeRel(path.relative(workspace, gitRoot)) || '.'}`);
if (!detected.length) {
  console.log('未识别到含前端框架依赖的 package.json，将按最近的 package.json 生成兜底项目条目。');
} else if (detected.length === 1) {
  console.log(`单项目：${describeProjects(detected)}（统一生成 projects.json，单项目简化处理）`);
} else {
  console.log(`检测到 ${detected.length} 个前端项目：${describeProjects(detected)}`);
}
console.log(`项目级目录、技术栈与命令统一写入 ${normalizeRel(path.relative(workspace, projectSkillsDir)) || '.'}/projects.json。`);

function run (script, args) {
  try {
    execFileSync(process.execPath, [path.join(scriptDir, script), ...args], { stdio: 'inherit' });
  } catch {
    process.exit(1);
  }
}

const withHooks = process.argv.includes('--hooks');
const total = withHooks ? 3 : 2;
console.log(`=== 1/${total} 探测项目并更新清单 ===`);
run('self-check.mjs', ['--write']);
console.log(`=== 2/${total} 校验 Skills ===`);
run('validate-skills.mjs', []);
if (withHooks) {
  console.log(`=== 3/${total} 安装 Git hooks（含 commit-msg） ===`);
  run('install-git-hooks.mjs', ['--commit-msg']);
}

console.log(`\n接入完成。下一步：补充 projects.json 中的项目信息与 project-profile.md 的仓库级约定，然后提交 ${normalizeRel(path.relative(gitRoot, projectSkillsDir)) || '.'}。`);
