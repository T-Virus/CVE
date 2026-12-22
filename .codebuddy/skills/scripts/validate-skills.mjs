#!/usr/bin/env node
/**
 * CodeBuddy skill 结构与项目适配校验。
 * 用法：node .codebuddy/skills/scripts/validate-skills.mjs
 * 退出码：0 = 通过（允许警告），1 = 存在错误
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateProjectsConfig, normalizeRel, findWorkspaceRoot } from './lib/projects.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
if (args.includes('--help')) {
  console.log('用法：node .codebuddy/skills/scripts/validate-skills.mjs [--skills <技能目录>]');
  console.log('默认校验脚本所在目录的上一级（.codebuddy/skills）。');
  process.exit(0);
}
const skillsArgIndex = args.indexOf('--skills');
let customSkills = '';
if (skillsArgIndex >= 0) {
  customSkills = args[skillsArgIndex + 1] || '';
  if (!customSkills) {
    console.error('--skills 需要指定技能目录');
    process.exit(1);
  }
}
const skillsDir = customSkills ? path.resolve(customSkills) : path.resolve(scriptDir, '..');
const root = findWorkspaceRoot(skillsDir);
const profilePath = path.join(skillsDir, 'project-profile.md');
const errors = [];
const warnings = [];
const infos = [];
const notes = [];

const manifestFile = path.join(skillsDir, 'release-manifest.json');
let KNOWN_SKILLS = ['requirement-implementation', 'change-implementation', 'frontend-development-standards', 'commit-convention'];
try {
  if (fs.existsSync(manifestFile)) {
    const manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
    if (Array.isArray(manifest.skills) && manifest.skills.length) KNOWN_SKILLS = manifest.skills;
  }
} catch {
  // 使用默认列表
}

function rel(p) {
  return path.relative(root, p).replace(/\\/g, '/') || '.';
}

function read(file) {
  return fs.readFileSync(file, 'utf8');
}

function frontmatter(content) {
  const match = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!match) return null;
  const fm = match[1];
  const field = key => {
    const m = fm.match(new RegExp(`^${key}:\\s*(.+)$`, 'm'));
    return m ? m[1].trim() : '';
  };
  return { name: field('name'), description: field('description') };
}

function walkMarkdown(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules' || entry.name === '.git') continue;
      out.push(...walkMarkdown(full));
    } else if (entry.name.endsWith('.md')) {
      out.push(full);
    }
  }
  return out;
}

function findPackageJsons(dir, depth = 0) {
  const out = [];
  if (fs.existsSync(path.join(dir, 'package.json'))) out.push(dir);
  if (depth > 3) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    if (['node_modules', '.git', 'dist', 'build', 'coverage'].includes(entry.name)) continue;
    const full = path.join(dir, entry.name);
    out.push(...findPackageJsons(full, depth + 1));
  }
  return out;
}

function detectPackageManager(dir) {
  if (fs.existsSync(path.join(dir, 'pnpm-lock.yaml'))) return 'pnpm';
  if (fs.existsSync(path.join(dir, 'yarn.lock'))) return 'yarn';
  if (fs.existsSync(path.join(dir, 'package-lock.json'))) return 'npm';
  if (fs.existsSync(path.join(dir, 'bun.lockb'))) return 'bun';
  return 'unknown';
}

function runCommand(pm, script) {
  if (pm === 'pnpm') return `pnpm ${script}`;
  if (pm === 'yarn') return `yarn ${script}`;
  return `npm run ${script}`;
}

// 1. Skill 结构
if (!fs.existsSync(skillsDir)) {
  errors.push(`缺少技能目录：${rel(skillsDir)}`);
} else {
  const skillDirs = fs.readdirSync(skillsDir, { withFileTypes: true })
    .filter(e => e.isDirectory() && fs.existsSync(path.join(skillsDir, e.name, 'SKILL.md')))
    .map(e => e.name)
    .sort();

  for (const dir of skillDirs) {
    const skillFile = path.join(skillsDir, dir, 'SKILL.md');
    if (!fs.existsSync(skillFile)) {
      errors.push(`${dir}: 缺少 SKILL.md`);
      continue;
    }
    const content = read(skillFile);
    const fm = frontmatter(content);
    if (!fm) {
      errors.push(`${dir}: 缺少 YAML frontmatter`);
    } else {
      if (fm.name !== dir) errors.push(`${dir}: frontmatter name 为 "${fm.name}"，与目录名不一致`);
      if (!fm.description) errors.push(`${dir}: description 为空`);
      else if (fm.description.length < 20) warnings.push(`${dir}: description 过短，可能影响触发`);
    }

    const examples = [...content.matchAll(/`(examples\/[^`]+)`/g)].map(m => m[1]);
    for (const example of new Set(examples)) {
      if (!fs.existsSync(path.join(skillsDir, dir, example))) {
        errors.push(`${dir}: 引用的案例不存在：${example}`);
      }
    }

    const refs = [...content.matchAll(/`([a-z][a-z0-9-]+)`/g)]
      .map(m => m[1])
      .filter(name => KNOWN_SKILLS.includes(name));
    for (const ref of new Set(refs)) {
      if (!fs.existsSync(path.join(skillsDir, ref, 'SKILL.md'))) {
        errors.push(`${dir}: 引用的 skill 不存在：${ref}`);
      }
    }
  }

  for (const required of KNOWN_SKILLS) {
    if (!fs.existsSync(path.join(skillsDir, required, 'SKILL.md'))) {
      errors.push(`缺少必需 skill：${required}`);
    }
  }
}

// 1.1 必需文件与项目档案
for (const file of ['README.md', 'usage.html', 'VERSION', 'CHANGELOG.md', 'LICENSE', 'release-manifest.json', 'verification.config.json', 'verification.schema.json', 'templates/verification-report.html', 'project-profile.example.md', 'projects.example.json', 'references/prefix-rules.md', 'references/verification.md', 'references/intake-template.md', 'scripts/lib/projects.mjs', 'scripts/setup.mjs', 'scripts/self-check.mjs', 'scripts/check-commit-msg.mjs', 'scripts/test-skill-scripts.mjs', 'scripts/pre-commit.mjs', 'scripts/install-git-hooks.mjs', 'scripts/verification-report.mjs', 'scripts/pre-push.mjs', 'scripts/sync-definitions.mjs']) {
  if (!fs.existsSync(path.join(skillsDir, file))) errors.push(`缺少必需文件：${file}`);
}

// 1.1.1 README / usage.html 内嵌定义与源文件一致性
const readmeFile = path.join(skillsDir, 'README.md');
const usageFile = path.join(skillsDir, 'usage.html');
if (fs.existsSync(readmeFile) && fs.existsSync(usageFile)) {
  const readme = read(readmeFile).replace(/\r\n/g, '\n');
  const usage = read(usageFile).replace(/\r\n/g, '\n');
  const escapeForUsage = value => value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  for (const file of ['requirement-implementation/SKILL.md', 'change-implementation/SKILL.md', 'frontend-development-standards/SKILL.md', 'commit-convention/SKILL.md', 'project-profile.example.md']) {
    const source = read(path.join(skillsDir, file)).replace(/\r\n/g, '\n').trimEnd();
    if (!readme.includes(source)) errors.push(`README.md: 内嵌定义与 ${file} 不一致，请重新同步`);
    if (!usage.includes(escapeForUsage(source))) errors.push(`usage.html: 内嵌定义与 ${file} 不一致，请重新同步`);
  }
}

// 1.2 项目清单 projects.json（运行时生成，发布包不含）
const projectsPath = path.join(skillsDir, 'projects.json');
if (!fs.existsSync(projectsPath)) {
  notes.push('未找到 projects.json：运行 setup.mjs 生成（即使只有 1 个前端项目也统一使用项目清单）');
} else {
  try {
    const projectsConfig = JSON.parse(read(projectsPath));
    for (const item of validateProjectsConfig(projectsConfig)) {
      errors.push(`projects.json: ${item}`);
    }
    const localRoot = findWorkspaceRoot(skillsDir);
    for (const project of Array.isArray(projectsConfig.projects) ? projectsConfig.projects : []) {
      const root = normalizeRel(project.root);
      const abs = root === '.' ? localRoot : path.resolve(localRoot, root);
      const relRoot = path.relative(localRoot, abs);
      if (relRoot.startsWith('..') || path.isAbsolute(relRoot)) {
        errors.push(`projects.json: ${project.name || root} 的 root 越出项目根（${project.root}）`);
        continue;
      }
      if (!fs.existsSync(path.join(abs, 'package.json'))) {
        warnings.push(`projects.json: ${project.name || root} 下缺少 package.json（${project.root}）`);
      }
    }
  } catch (error) {
    errors.push(`projects.json: 无法解析（${error.message}）`);
  }
}
const versionPath = path.join(skillsDir, 'VERSION');
const manifestPath = path.join(skillsDir, 'release-manifest.json');
if (fs.existsSync(versionPath) && fs.existsSync(manifestPath)) {
  try {
    const version = read(versionPath).trim();
    const manifest = JSON.parse(read(manifestPath));
    if (!/^\d+\.\d+\.\d+$/.test(version)) errors.push(`VERSION 不是合法 SemVer：${version}`);
    if (manifest.version !== version) errors.push(`release-manifest.json 版本 ${manifest.version} 与 VERSION ${version} 不一致`);
  } catch (error) {
    errors.push(`发布清单解析失败：${error.message}`);
  }
}
if (fs.existsSync(versionPath) && fs.existsSync(usageFile)) {
  const version = read(versionPath).trim();
  const declared = [...read(usageFile).matchAll(/版本\s*(?:<b>)?\s*(\d+\.\d+\.\d+)/g)].map(match => match[1]);
  for (const value of new Set(declared)) {
    if (value !== version) errors.push(`usage.html: 版本号 ${value} 与 VERSION ${version} 不一致`);
  }
}
if (!fs.existsSync(profilePath)) {
  warnings.push('未找到 project-profile.md，技能将按探测流程执行');
} else {
  const profile = read(profilePath);
  for (const section of ['## 基本信息', '## 提交与推送']) {
    if (!profile.includes(section)) warnings.push(`project-profile.md 缺少章节：${section}`);
  }
  for (const legacy of ['## 目录与模块', '## 验证命令']) {
    if (new RegExp(`^${legacy}\\s*$`, 'm').test(profile)) {
      warnings.push(`project-profile.md 仍包含「${legacy.slice(3)}」：项目级信息应统一放入 projects.json`);
    }
  }
}

// 2. 提交规范固定项
const commitSkill = path.join(skillsDir, 'commit-convention', 'SKILL.md');
if (fs.existsSync(commitSkill)) {
  const content = read(commitSkill);
  const requiredLines = [
    '【变更内容】：【项目名称】【功能模块】<动作+对象+结果>',
    '需求背景：<需求来源 / 业务目标 / 关联单号>',
    '结论：<验证结果；未实跑写"待复测"，禁止写"通过">',
    'git push origin HEAD:refs/for/<分支名称>'
  ];
  const requiredPatterns = [
    [/【变更内容】：[^\r\n]+\r?\n\r?\n需求背景：/, '标题与正文之间需空一行，且需求类包含需求背景'],
    [/变更：\r?\n- [^\r\n]+\r?\n {2}→ [^\r\n]+\r?\n {2}→ /, '变更需按现象/根因/处理三行'],
    [/验证：\r?\n- /, '验证需用 - 逐条分条'],
    [/检查：\r?\n- /, '检查需用 - 逐条分条'],
    [/RDC:[A-Z]+-\d+: /, '需包含 RDC 工单首行示例']
  ];
  for (const line of requiredLines) {
    if (!content.includes(line)) errors.push(`commit-convention: 缺少固定约定：${line}`);
  }
  for (const [pattern, label] of requiredPatterns) {
    if (!pattern.test(content)) errors.push(`commit-convention: ${label}`);
  }
}

// 2.1 前缀规则一致性
for (const dir of ['requirement-implementation', 'change-implementation']) {
  const file = path.join(skillsDir, dir, 'SKILL.md');
  if (!fs.existsSync(file)) continue;
  const content = read(file);
  const fm = frontmatter(content);
  if (!fm || !fm.description.includes('RDC') || !fm.description.includes('开头')) {
    errors.push(`${dir}: description 缺少前缀 / RDC 约束`);
  }
  if (!fm || (!fm.description.includes('后接') && !fm.description.includes('结束'))) {
    errors.push(`${dir}: description 缺少前缀分隔符 / 结束约束`);
  }
  if (!fm || !fm.description.includes('只发前缀')) {
    errors.push(`${dir}: description 缺少“只发前缀”约束`);
  }
  if (!fm || !fm.description.includes('不区分大小写')) {
    errors.push(`${dir}: description 缺少 RDC 大小写说明`);
  }
  if (!fm || !fm.description.includes('项目范围标签') || !fm.description.includes('全局')) {
    errors.push(`${dir}: description 缺少项目范围标签 / 全局规则`);
  }
  if (!content.includes('references/prefix-rules.md')) {
    errors.push(`${dir}: 未引用 references/prefix-rules.md`);
  }
  if (!content.includes('范围解析与分批') || !content.includes('逐项目提交')) {
    errors.push(`${dir}: 缺少「范围解析与分批」或「逐项目提交」规则`);
  }
  if (!content.includes('单项目') || !content.includes('任务汇总')) {
    errors.push(`${dir}: 缺少单项目适配或任务汇总规则`);
  }
  if (!content.includes('功能模块') || !content.includes('字段说明') || !content.includes('重点验证')) {
    errors.push(`${dir}: 缺少报告影响面要求`);
  }
  if (!content.includes('触发反馈') || !content.includes('[skill] 命中')) {
    errors.push(`${dir}: 缺少命中日志（触发反馈）要求`);
  }
  if (!content.includes('git pull --ff-only') || !content.includes('不阻塞')) {
    errors.push(`${dir}: 缺少「可选同步、不阻塞」的拉取规则`);
  }
}

const commitContent = fs.existsSync(commitSkill) ? read(commitSkill) : '';
if (commitContent) {
  if (!commitContent.includes('全局范围提交批次') || !commitContent.includes('不混提')) {
    errors.push('commit-convention: 缺少「全局范围提交批次」或「不混提」规则');
  }
  if (!commitContent.includes('项目标签')) {
    errors.push('commit-convention: 缺少项目标签提交规则');
  }
  if (!commitContent.includes('单项目')) {
    errors.push('commit-convention: 缺少单项目提交规则');
  }
}

const rulesPath = path.join(skillsDir, 'references', 'prefix-rules.md');
if (fs.existsSync(rulesPath)) {
  const rules = read(rulesPath);
  for (const phrase of ['不接受直接接非项目文字', '只发前缀', 'RDC', '项目范围标签', '裸项目名', '别名', '触发日志', '不带标签 = 全局需求', '不解析项目范围标签', '按项目逐批提交', '只改实际受影响的项目', '单项目与多项目', '任务汇总', 'verification-report-summary']) {
    if (!rules.includes(phrase)) errors.push(`references/prefix-rules.md: 缺少规则：${phrase}`);
  }
}

const verificationPath = path.join(skillsDir, 'references', 'verification.md');
if (fs.existsSync(verificationPath)) {
  const verification = read(verificationPath);
  for (const phrase of ['代码逻辑校验', '业务功能合理性验证', '任务汇总', '--summary', '单项目', '变更范围', '功能模块', '涉及接口', '字段说明', '受影响文件', '重点验证']) {
    if (!verification.includes(phrase)) errors.push(`references/verification.md: 缺少章节：${phrase}`);
  }
}

const configFile = path.join(skillsDir, 'verification.config.json');
if (fs.existsSync(configFile)) {
  try {
    const config = JSON.parse(read(configFile));
    if (config.schemaVersion && Number(config.schemaVersion) !== 1) {
      errors.push('verification.config.json: 不支持的 schemaVersion');
    }
  } catch (error) {
    errors.push(`verification.config.json: 解析失败：${error.message}`);
  }
}

const templateFile = path.join(skillsDir, 'templates', 'verification-report.html');
if (fs.existsSync(templateFile)) {
  const template = read(templateFile);
  for (const token of ['{{rows}}', '{{scopeSection}}', '{{focusSection}}', '{{changesSection}}', '{{reviewSection}}', '{{acceptanceSection}}', '{{dodSection}}', '{{risksSection}}', '{{rollbackSection}}', '{{evidenceSection}}', '{{metricsSection}}', '{{labelScopeSection}}', '{{labelFocusSection}}']) {
    if (!template.includes(token)) errors.push(`templates/verification-report.html: 缺少占位符 ${token}`);
  }
}

const intakeFile = path.join(skillsDir, 'references', 'intake-template.md');
if (fs.existsSync(intakeFile)) {
  const intake = read(intakeFile);
  for (const section of ['## 需求', '## 变更', '## RDC']) {
    if (!intake.includes(section)) errors.push(`references/intake-template.md: 缺少章节 ${section}`);
  }
}

if (fs.existsSync(manifestFile)) {
  try {
    const manifest = JSON.parse(read(manifestFile));
    const names = Array.isArray(manifest.skills) ? manifest.skills : [];
    const marketplaceNames = Array.isArray(manifest.marketplace && manifest.marketplace.skills)
      ? manifest.marketplace.skills.map(item => item.name)
      : [];
    if (!marketplaceNames.length) errors.push('release-manifest.json: 缺少 marketplace.skills');
    for (const name of marketplaceNames) {
      if (!fs.existsSync(path.join(skillsDir, name, 'SKILL.md'))) {
        errors.push(`release-manifest.json: marketplace skill 不存在：${name}`);
      }
    }
    if ([...names].sort().join(',') !== [...marketplaceNames].sort().join(',')) {
      errors.push('release-manifest.json: skills 与 marketplace.skills 不一致');
    }
  } catch (error) {
    errors.push(`release-manifest.json: marketplace 元数据解析失败：${error.message}`);
  }
}

const readmePath = path.join(skillsDir, 'README.md');
if (fs.existsSync(readmePath)) {
  const readme = read(readmePath);
  if (!readme.includes('references/prefix-rules.md')) errors.push('README.md: 未引用 references/prefix-rules.md');
  const links = [...readme.matchAll(/\]\(([^)#\n]+)\)/g)]
    .map(m => m[1])
    .filter(link => !/^(https?:|mailto:|\/)/.test(link));
  for (const link of new Set(links)) {
    if (!fs.existsSync(path.join(skillsDir, link))) errors.push(`README.md: 链接不存在：${link}`);
  }
}

const examplePath = path.join(skillsDir, 'project-profile.example.md');
if (fs.existsSync(examplePath)) {
  const example = read(examplePath);
  if (!example.includes('【变更内容】：【项目名称】【功能模块】<动作+对象+结果>')) {
    errors.push('project-profile.example.md: 缺少默认提交模板');
  }
}

// 3. 全量 Markdown 检查：标题用【项目名称】【功能模块】，两项之间与模块后都不加空格
for (const file of walkMarkdown(skillsDir)) {
  if (path.basename(file) === 'CHANGELOG.md') continue; // 历史记录保留旧模板原文
  const content = read(file);
  const oldTitle = content.match(/【变更内容】：\[[^\]\n]*\]/);
  if (oldTitle) errors.push(`${rel(file)}: 标题仍使用旧的 [模块] 格式：${oldTitle[0]}`);
  const badBetween = content.match(/【变更内容】：【[^】\n]+】\s+【/);
  if (badBetween) errors.push(`${rel(file)}: 项目名称与功能模块之间不加空格：${badBetween[0]}`);
  const badAfter = content.match(/【变更内容】：【[^】\n]+】【[^】\n]+】\s/);
  if (badAfter) errors.push(`${rel(file)}: 功能模块右括号后不加空格：${badAfter[0]}`);
}

// 4. 项目适配信息
const projects = [...new Set(findPackageJsons(root))].sort();
if (!projects.length) {
  warnings.push('未找到前端项目 package.json，跳过项目适配检查');
} else {
  if (projects.some(dir => path.resolve(dir) !== root)) {
    notes.push(`前端项目位于子目录（${projects.map(dir => rel(dir)).join(', ')}）。CodeBuddy 只加载工作区根目录下的 .codebuddy/skills：工作区请设为仓库根，或把 .codebuddy/skills 放到项目目录根。`);
  }
  for (const dir of projects) {
    try {
      const pkg = JSON.parse(read(path.join(dir, 'package.json')));
      const pm = detectPackageManager(dir);
      const scripts = pkg.scripts || {};
      const hasModules = fs.existsSync(path.join(dir, 'node_modules'));
      infos.push({
        project: rel(dir),
        name: pkg.name,
        pm,
        hasModules,
        scripts,
        commands: {
          lint: scripts.lint ? runCommand(pm, 'lint') : '未配置',
          lintCheck: scripts.lint
            ? (String(scripts.lint).includes('vue-cli-service lint')
                ? `${runCommand(pm, 'lint')} -- --no-fix`
                : '按项目脚本确认是否支持只读检查')
            : '未配置',
          format: scripts.format ? runCommand(pm, 'format') : '未配置',
          test: scripts.test ? runCommand(pm, 'test') : '未配置',
          typeCheck: scripts['type-check'] ? runCommand(pm, 'type-check') : '未配置'
        }
      });
    } catch (e) {
      warnings.push(`${rel(dir)}: package.json 解析失败：${e.message}`);
    }
  }
}

// 输出
console.log(`\nSkill 校验：${rel(skillsDir)}`);
if (!errors.length && !warnings.length) {
  console.log('✓ 结构与固定约定检查通过');
} else {
  for (const e of errors) console.log(`✗ ${e}`);
  for (const w of warnings) console.log(`! ${w}`);
}

if (notes.length) {
  console.log('\n注意：');
  for (const note of notes) console.log(`- ${note}`);
}

if (infos.length) {
  console.log('\n项目适配信息：');
  for (const info of infos) {
    console.log(`\n- ${info.project}（${info.name || '未命名'}）`);
    console.log(`  包管理器：${info.pm}（lockfile 推断）`);
    console.log(`  依赖安装：${info.hasModules ? '已安装' : '未安装，命令暂不可实跑'}`);
    console.log(`  脚本：${Object.keys(info.scripts).join(', ') || '无'}`);
    console.log(`  lint：${info.commands.lint}`);
    console.log(`  只读 lint：${info.commands.lintCheck}`);
    console.log(`  format：${info.commands.format}`);
    console.log(`  单测：${info.commands.test}`);
    console.log(`  类型检查：${info.commands.typeCheck}`);
  }
}

console.log(`\n结果：${errors.length} 个错误，${warnings.length} 个警告`);
process.exit(errors.length ? 1 : 0);
