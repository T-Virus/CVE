#!/usr/bin/env node
/**
 * 项目自检（项目清单模式）：
 * - 扫描仓库内的前端项目，检查/生成 projects.json（即使只有 1 个前端项目也生成）
 * - projects.json 是项目级唯一来源；project-profile.md 只保留仓库级提交 / 推送约定
 * 用法：
 *   node .codebuddy/skills/scripts/self-check.mjs          只检查
 *   node .codebuddy/skills/scripts/self-check.mjs --write  生成或更新清单与档案
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  findGitRoot,
  detectPackageManager,
  detectFramework,
  detectCommands,
  scanProjects,
  readProjectsConfig,
  writeProjectsConfig,
  mergeDetectedProjects,
  validateProjectsConfig,
  projectRootAbs,
  describeProjects,
  normalizeRel,
  deriveProjectsConfig,
  findWorkspaceRoot,
  localSkillsDir
} from './lib/projects.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const skillsDir = path.resolve(scriptDir, '..');
const workspace = findWorkspaceRoot(skillsDir);
const projectSkillsDir = localSkillsDir(skillsDir, workspace);
const profilePath = path.join(projectSkillsDir, 'project-profile.md');
const write = process.argv.includes('--write');

if (process.argv.includes('--help')) {
  console.log('用法：node .codebuddy/skills/scripts/self-check.mjs [--write]');
  console.log('  默认只检查项目清单与档案差异；--write 生成或更新 projects.json / project-profile.md。');
  console.log('  即使只有 1 个前端项目也生成 projects.json；未识别到前端框架时按最近的 package.json 建兜底条目。');
  process.exit(0);
}
const nodeMajor = Number(process.versions.node.split('.')[0]);
if (Number.isFinite(nodeMajor) && nodeMajor < 18) {
  console.warn(`当前 Node ${process.versions.node}，建议 Node ≥ 18`);
}

const notes = [];
const warnings = [];
const diffs = [];
const changed = [];
const errors = [];

const rel = p => path.relative(workspace, p).replace(/\\/g, '/') || '.';
const exists = p => fs.existsSync(p);
const read = p => fs.readFileSync(p, 'utf8');

function readJson (file, label) {
  try {
    return JSON.parse(read(file));
  } catch (error) {
    console.error(`无法解析 ${label}：${error.code === 'ENOENT' ? '文件不存在' : error.message}`);
    process.exit(1);
  }
}

function readDefaultCommitTemplate () {
  const example = path.join(skillsDir, 'project-profile.example.md');
  try {
    const content = fs.readFileSync(example, 'utf8');
    const match = content.match(/```text\r?\n([\s\S]*?)```/);
    if (match) return match[1].trim();
  } catch {
    // 使用精简兜底
  }
  return '【变更内容】：【项目名称】【功能模块】<动作+对象+结果>';
}

function projectModeLine (config) {
  if (config.projects.length === 1) {
    return `- 项目模式：单项目（见 projects.json；defaultProject：${config.defaultProject || '—'}）`;
  }
  return `- 项目模式：多前端项目（${config.projects.length} 个，见 projects.json；defaultProject：${config.defaultProject || '—'}）`;
}

function generateRepoProfile (config) {
  const gitRoot = findGitRoot(workspace) || workspace;
  const gitRootRel = normalizeRel(path.relative(workspace, gitRoot)) || '.';
  return `# 项目档案

> 多前端项目仓库对通用 skills 的适配层：项目级目录与验证命令见 \`projects.json\`，本文件只保留仓库级提交与推送约定。

## 基本信息

- 仓库：${path.basename(workspace)}
- 项目根：\`.\`
- Git 仓库根：\`${gitRootRel}\`
${projectModeLine(config)}
- 包管理器：见 projects.json

## 提交与推送

- 提交规范：团队默认（【变更内容】模板）
- 提交模板：

\`\`\`text
${readDefaultCommitTemplate()}
\`\`\`

- 需求类是否写需求背景：是
- 工单系统：待确认（RDC / Jira / 无）
- 工单首行格式：待确认
- 推送前：先运行 \`check-commit-msg.mjs\` 校验提交信息，再 \`git pull\`；冲突解决并重新验证后 push
- 推送方式：待确认（Gerrit refs/for / 常规 push / MR）
- 分支与评审：待确认
`;
}

function backupProfile () {
  const backup = `${profilePath}.bak-${Date.now()}`;
  fs.copyFileSync(profilePath, backup);
  console.log(`已备份项目档案：${path.basename(backup)}`);
}

function ensureRepoProfile (config) {
  const line = projectModeLine(config);
  if (!exists(profilePath)) {
    if (!write) {
      notes.push('缺少 project-profile.md；运行 --write 生成仓库级档案');
      return;
    }
    fs.writeFileSync(profilePath, generateRepoProfile(config), 'utf8');
    console.log(`已生成仓库级项目档案：${rel(profilePath)}`);
    return;
  }

  let profile = read(profilePath);
  const modePattern = /^- (?:项目模式|多前端项目)[：:].*$/m;
  const expected = modePattern.test(profile)
    ? profile.replace(modePattern, line)
    : profile.replace(/(## 基本信息\s*\n)/, `$1\n${line}\n`);

  if (write) {
    if (expected !== profile) {
      backupProfile();
      fs.writeFileSync(profilePath, expected, 'utf8');
      changed.push('项目模式');
    }
  } else if (expected !== profile) {
    const current = (profile.match(/^- (?:项目模式|多前端项目)[：:].*$/m) || ['未填写'])[0];
    diffs.push(`项目模式：档案“${current}”，应为“${line}”`);
  }

  for (const section of ['目录与模块', '验证命令']) {
    if (new RegExp(`^## ${section}\\s*$`, 'm').test(profile)) {
      warnings.push(`project-profile.md 仍包含「${section}」：项目级信息已统一放入 projects.json，建议删除该章节`);
    }
  }
}

function projectCommandDrift (project, detected) {
  const out = [];
  const empty = value => !value || /待确认|未配置|^<.*>$/.test(value);
  if (empty(project.packageManager) && detected.packageManager) {
    out.push(`packageManager：档案“${project.packageManager || '空'}”，检测“${detected.packageManager}”`);
  }
  if (empty(project.framework) && detected.framework) {
    out.push(`framework：档案“${project.framework || '空'}”，检测“${detected.framework}”`);
  }
  project.commands = project.commands || {};
  for (const [key, value] of Object.entries(detected.commands || {})) {
    // format 脚本会写文件，留空是刻意选择，不作为漂移项
    if (key === 'format' && /确认是否写入/.test(value)) continue;
    if (empty(project.commands[key]) && value) {
      out.push(`commands.${key}：档案“${project.commands[key] || '空'}”，检测“${value}”`);
    }
  }
  return out;
}

// ---------- 项目清单 ----------
function runProjectCheck (projectsInfo) {
  const hasConfig = Boolean(projectsInfo);
  let config = null;
  let detected = [];

  if (hasConfig) {
    config = projectsInfo.config;
    if (!config) {
      console.error(`无法解析 projects.json：${projectsInfo.error || '格式错误'}`);
      process.exit(1);
    }
    const configErrors = validateProjectsConfig(config);
    if (configErrors.length) {
      console.error('projects.json 校验失败：');
      for (const error of configErrors) console.error(`  ✗ ${error}`);
      process.exit(1);
    }
    detected = scanProjects(workspace, { exclude: config.exclude || [] });
  } else {
    const derived = deriveProjectsConfig(workspace, { cwd: process.cwd() });
    if (!derived.config) {
      console.error(`未在 ${workspace} 找到 package.json，无法生成项目清单。`);
      process.exit(1);
    }
    config = derived.config;
    detected = scanProjects(workspace, { exclude: [] });
    console.log(`未找到 projects.json；检测到 ${config.projects.length} 个前端项目：${describeProjects(config.projects)}`);
    if (!write) {
      notes.push('运行 --write 生成 projects.json（即使只有 1 个前端项目也统一使用项目清单）');
    }
  }

  console.log('项目自检（项目清单模式）');
  console.log(`项目数：${config.projects.length}（${config.projects.length === 1 ? '单项目模式' : '多项目模式'}，defaultProject：${config.defaultProject || '—'}）`);

  const detectedByRoot = new Map(detected.map(project => [normalizeRel(project.root), project]));
  for (const project of config.projects) {
    const root = normalizeRel(project.root);
    const rootAbs = projectRootAbs(workspace, project);
    const pkgFile = path.join(rootAbs, 'package.json');
    console.log(`- ${project.name}：${root}`);
    if (!exists(pkgFile)) {
      errors.push(`${project.name}: root 下缺少 package.json（${root}）`);
      continue;
    }
    const pkg = readJson(pkgFile, `${project.name}/package.json`);
    const pm = detectPackageManager(rootAbs);
    const detectedProject = {
      root,
      framework: detectFramework(pkg),
      packageManager: pm.name === 'unknown' ? '' : pm.name,
      commands: detectCommands(pkg, pm.name)
    };
    for (const item of projectCommandDrift(project, detectedProject)) {
      diffs.push(`${project.name}: ${item}`);
    }
    if (detectedByRoot.has(root)) detectedByRoot.delete(root);
  }

  for (const extra of detectedByRoot.values()) {
    notes.push(`未登记的前端项目：${extra.name}（${extra.root}）；运行 --write 自动追加，或手工补充 projects.json`);
  }

  if (write) {
    const before = hasConfig ? JSON.stringify(config, null, 2) : '';
    const merged = mergeDetectedProjects(config, detected);
    if (JSON.stringify(merged.config, null, 2) !== before) {
      writeProjectsConfig(projectSkillsDir, merged.config);
      console.log(`已${hasConfig ? '更新' : '生成'} projects.json：${rel(path.join(projectSkillsDir, 'projects.json'))}`);
      if (merged.added.length) console.log(`新增项目：${merged.added.join('、')}`);
    } else if (hasConfig) {
      console.log('projects.json 无需更新');
    }
    config = merged.config;
    ensureRepoProfile(config);
  } else {
    ensureRepoProfile(config);
  }

  if (diffs.length && !write) {
    console.log('检测到差异：');
    for (const diff of diffs) console.log(`- ${diff}`);
    console.log('运行 --write 补全 packageManager / framework / commands（不覆盖已有自定义命令）。');
  }
  if (warnings.length) {
    console.log('注意：');
    for (const warning of warnings) console.log(`- ${warning}`);
  }
  if (notes.length) {
    console.log('待处理：');
    for (const note of notes) console.log(`- ${note}`);
  }
  if (errors.length) {
    console.error('错误：');
    for (const error of errors) console.error(`- ${error}`);
    process.exit(1);
  }
}

const projectsInfo = readProjectsConfig(projectSkillsDir);
const gitRoot = findGitRoot(workspace) || workspace;
console.log(`Git 仓库根：${normalizeRel(path.relative(workspace, gitRoot)) || '.'}`);
runProjectCheck(projectsInfo);
