#!/usr/bin/env node
/**
 * 工作流包结构校验（只读）：
 * - 检查 MCP 工作流包的必需文件
 * - 检查目标仓库 projects.json 的格式与项目清单
 * 用法：node workflow/scripts/validate-workflow.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  REQUIRED_WORKFLOW_FILES,
  WORKFLOW_ROOT,
  projectsSnapshot,
  setWorkspaceRoot
} from '../../src/runtime.mjs';

const workspace = setWorkspaceRoot();

if (process.argv.includes('--help')) {
  console.log('用法：node workflow/scripts/validate-workflow.mjs');
  console.log('只读校验工作流包结构、projects.json 与项目清单；由 setup.mjs / pre-push hook 调用。');
  process.exit(0);
}

const snapshot = projectsSnapshot(workspace);
const missing = REQUIRED_WORKFLOW_FILES.filter(file => !fs.existsSync(path.join(WORKFLOW_ROOT, file)));
const errors = [];

if (missing.length) errors.push(`工作流包缺少文件：${missing.join(', ')}`);
if (snapshot.configError) errors.push(`projects.json 解析失败：${snapshot.configError}`);
for (const error of snapshot.configValidationErrors) errors.push(`projects.json 校验失败：${error}`);
if (!snapshot.config && !snapshot.derivedConfig) errors.push('未找到 projects.json，且工作区未发现可推导的项目');

if (errors.length) {
  console.error('工作流包校验失败：');
  for (const error of errors) console.error(`  ✗ ${error}`);
  process.exit(1);
}

const source = snapshot.config ? 'projects.json' : '自动探测';
const count = snapshot.config ? snapshot.config.projects.length : snapshot.derivedConfig.projects.length;
console.log(`工作流包校验通过：结构完整，${source} 含 ${count} 个项目`);
