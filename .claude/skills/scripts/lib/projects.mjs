/**
 * 项目清单（projects.json）支持，多前端项目为默认模式：
 * - 识别仓库内的前端项目（含服务端代码时只挑选前端 package.json）
 * - 读写 projects.json（项目清单）；即使只有 1 个前端项目也统一使用
 * - 按 --project / 改动文件 / cwd / defaultProject 解析目标项目
 * - projects.json 缺失时按扫描结果或最近的 package.json 推导临时清单
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export const PROJECTS_FILE = 'projects.json';
export const PROJECTS_SCHEMA_VERSION = 1;

const FRAMEWORKS = {
  vue: 'Vue',
  react: 'React',
  svelte: 'Svelte',
  '@angular/core': 'Angular',
  next: 'Next.js',
  nuxt: 'Nuxt',
  'solid-js': 'Solid',
  preact: 'Preact',
  lit: 'Lit',
  astro: 'Astro'
};
const BUILDERS = {
  vite: 'Vite',
  '@vue/cli-service': 'Vue CLI',
  webpack: 'Webpack',
  parcel: 'Parcel',
  turbopack: 'Turbopack'
};
const SKIP_DIRS = new Set([
  'node_modules', '.git', '.claude', '.codebuddy', 'docs', 'dist', 'build', 'coverage',
  'vendor', 'target', 'out', '.next', '.nuxt', '.output', 'release',
  '.cache', 'test-results', 'e2e-results'
]);
const isHiddenDirName = name => typeof name === 'string' && name.length > 1 && name.startsWith('.');

export function normalizeRel (value) {
  return String(value || '')
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+$/, '') || '.';
}

// 项目名归一化：去空白、全角字母/数字转半角、大小写不敏感
export function normalizeProjectKey (value) {
  return String(value || '')
    .trim()
    .replace(/[Ａ-Ｚａ-ｚ０-９]/g, ch => String.fromCharCode(ch.charCodeAt(0) - 0xFEE0))
    .toLowerCase();
}

export function detectPackageManager (dir) {
  if (fs.existsSync(path.join(dir, 'pnpm-lock.yaml'))) return { name: 'pnpm', lock: 'pnpm-lock.yaml' };
  if (fs.existsSync(path.join(dir, 'yarn.lock'))) return { name: 'yarn', lock: 'yarn.lock' };
  if (fs.existsSync(path.join(dir, 'package-lock.json'))) return { name: 'npm', lock: 'package-lock.json' };
  if (fs.existsSync(path.join(dir, 'bun.lockb'))) return { name: 'bun', lock: 'bun.lockb' };
  return { name: 'unknown', lock: '' };
}

export function detectFramework (pkg) {
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
  const names = Object.keys(FRAMEWORKS).filter(name => deps[name]).map(name => FRAMEWORKS[name]);
  const builders = Object.keys(BUILDERS).filter(name => deps[name]).map(name => BUILDERS[name]);
  if (!names.length) return '';
  return [...new Set([...names, ...builders])].join(' + ');
}

export function detectCommands (pkg, pmName) {
  const scripts = pkg.scripts || {};
  const run = name => {
    if (pmName === 'pnpm') return `pnpm ${name}`;
    if (pmName === 'yarn') return `yarn ${name}`;
    if (pmName === 'bun') return `bun run ${name}`;
    return `npm run ${name}`;
  };
  return {
    lint: scripts.lint ? run('lint') : '',
    format: scripts['format:check'] ? run('format:check') : scripts.format ? `${run('format')}（确认是否写入）` : '',
    typeCheck: scripts['type-check'] ? run('type-check') : scripts.typecheck ? run('typecheck') : '',
    test: scripts.test ? run('test') : '',
    build: scripts.build ? run('build') : ''
  };
}

export function isFrontendPackage (pkg) {
  const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
  const hasFramework = Object.keys(FRAMEWORKS).some(name => deps[name]) || Object.keys(BUILDERS).some(name => deps[name]);
  const scripts = pkg.scripts || {};
  const hasRunScript = Boolean(scripts.dev || scripts.start || scripts.serve || scripts.build);
  return hasFramework && hasRunScript;
}

export function findGitRoot (start) {
  try {
    return execFileSync('git', ['-C', start, 'rev-parse', '--show-toplevel'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore']
    }).trim();
  } catch {
    return '';
  }
}

// 定位工作区根：优先 WORKSPACE_ROOT；其次任意 <.目录>/skills 的父目录；全局技能回退到 cwd 的 Git 根或 cwd
export function findWorkspaceRoot (skillsDir) {
  if (process.env.WORKSPACE_ROOT) return path.resolve(process.env.WORKSPACE_ROOT);
  const abs = path.resolve(skillsDir);
  const parent = path.dirname(abs);
  // 单技能包布局（项目内 <.目录>/skills/<name> 或全局同类目录）：
  // skillsDir 指向 skills 下的包名目录，工作区由当前 cwd 决定，不能把安装目录当成项目根。
  if (path.basename(parent) === 'skills' && isHiddenDirName(path.basename(path.dirname(parent)))) {
    return findGitRoot(process.cwd()) || process.cwd();
  }
  let dir = abs;
  while (true) {
    const upper = path.dirname(dir);
    if (upper === dir) break;
    if (path.basename(dir) === 'skills' && isHiddenDirName(path.basename(upper))) {
      return path.dirname(upper);
    }
    dir = upper;
  }
  const gitRoot = findGitRoot(process.cwd());
  return gitRoot || path.resolve(skillsDir, '../..');
}

function toolDirOf (target) {
  const parts = path.resolve(target).split(path.sep);
  const skillsIndex = parts.lastIndexOf('skills');
  if (skillsIndex > 0 && isHiddenDirName(parts[skillsIndex - 1])) return parts[skillsIndex - 1];
  return '';
}

function workspaceSkillDirs (workspace) {
  let entries = [];
  try {
    entries = fs.readdirSync(workspace, { withFileTypes: true });
  } catch {
    return [];
  }
  return entries
    .filter(entry => entry.isDirectory() && isHiddenDirName(entry.name))
    .map(entry => entry.name)
    .filter(name => fs.existsSync(path.join(workspace, name, 'skills')))
    .sort();
}

/**
 * 项目本地技能目录：项目内安装时返回 skillsDir 本身；全局安装时返回工作区已使用的
 * 任意 <.目录>/skills（按工作区现状与安装路径选择）。
 * projects.json / project-profile.md 是项目本地配置，全局技能不应把配置写进安装目录。
 */
export function localSkillsDir (skillsDir, workspace) {
  const rel = path.relative(workspace, skillsDir).replace(/\\/g, '/');
  if (!rel || (!rel.startsWith('..') && !path.isAbsolute(rel))) return skillsDir;
  const fromInstall = toolDirOf(skillsDir);
  const existing = workspaceSkillDirs(workspace);
  if (fromInstall && existing.includes(fromInstall)) return path.join(workspace, fromInstall, 'skills');
  if (existing.length) return path.join(workspace, existing[0], 'skills');
  if (fromInstall) return path.join(workspace, fromInstall, 'skills');
  return path.join(workspace, '.claude', 'skills');
}

function readPackage (dir) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
  } catch {
    return null;
  }
}

export function scanProjects (repoRoot, { maxDepth = 4, exclude = [] } = {}) {
  const excluded = exclude.map(normalizeRel).filter(item => item && item !== '.');
  const out = [];
  const seen = new Set();

  const walk = (dir, depth) => {
    const rel = normalizeRel(path.relative(repoRoot, dir));
    if (excluded.some(item => rel === item || rel.startsWith(`${item}/`))) return;

    const pkg = readPackage(dir);
    if (pkg && isFrontendPackage(pkg)) {
      const pm = detectPackageManager(dir);
      out.push({
        name: pkg.name || rel.replace(/[\\/]/g, '-'),
        root: rel,
        packageManager: pm.name === 'unknown' ? '' : pm.name,
        framework: detectFramework(pkg),
        commands: detectCommands(pkg, pm.name)
      });
      seen.add(rel);
    }

    if (depth >= maxDepth) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith('.') || SKIP_DIRS.has(entry.name)) continue;
      walk(path.join(dir, entry.name), depth + 1);
    }
  };

  walk(repoRoot, 0);
  return out
    .filter(project => seen.has(project.root))
    .sort((a, b) => a.root.split('/').length - b.root.split('/').length || a.root.localeCompare(b.root));
}

/**
 * 列出仓库内所有 package.json 目录（不限定前端框架），用于清单缺失时的兜底探测。
 */
export function listPackageJsonDirs (repoRoot, { maxDepth = 4, exclude = [] } = {}) {
  const excluded = exclude.map(normalizeRel).filter(item => item && item !== '.');
  const out = [];
  const walk = (dir, depth) => {
    const rel = normalizeRel(path.relative(repoRoot, dir));
    if (excluded.some(item => rel === item || rel.startsWith(`${item}/`))) return;
    if (fs.existsSync(path.join(dir, 'package.json'))) out.push(dir);
    if (depth >= maxDepth) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith('.') || SKIP_DIRS.has(entry.name)) continue;
      walk(path.join(dir, entry.name), depth + 1);
    }
  };
  walk(repoRoot, 0);
  return out;
}

function projectFromDir (repoRoot, dir) {
  const pkg = readPackage(dir);
  if (!pkg) return null;
  const pm = detectPackageManager(dir);
  const root = normalizeRel(path.relative(repoRoot, dir));
  return {
    name: pkg.name || (root === '.' ? 'project' : root.replace(/[\\/]/g, '-')),
    root,
    framework: detectFramework(pkg),
    packageManager: pm.name === 'unknown' ? '' : pm.name,
    commands: detectCommands(pkg, pm.name)
  };
}

/**
 * 未识别到前端项目时，按 cwd 向上最近的 package.json（否则根目录 / 最浅层）建一条兜底项目。
 */
export function fallbackProject (repoRoot, cwd = '') {
  const dirs = listPackageJsonDirs(repoRoot);
  if (!dirs.length) return null;
  const byRoot = new Map(dirs.map(dir => [normalizeRel(path.relative(repoRoot, dir)), dir]));

  let target = '';
  if (cwd) {
    let cursor = path.resolve(cwd);
    while (true) {
      const relCursor = normalizeRel(path.relative(repoRoot, cursor));
      if (relCursor === '..' || relCursor.startsWith('../')) break;
      if (byRoot.has(relCursor)) {
        target = relCursor;
        break;
      }
      if (path.resolve(cursor) === path.resolve(repoRoot)) break;
      cursor = path.dirname(cursor);
    }
  }
  if (!target) {
    const roots = [...byRoot.keys()].sort((a, b) => a.split('/').length - b.split('/').length || a.localeCompare(b));
    target = byRoot.has('.') ? '.' : roots[0];
  }
  return projectFromDir(repoRoot, byRoot.get(target));
}

/**
 * 生成运行期清单：优先前端项目扫描结果，其次最近的 package.json 兜底。
 * 返回 { config, source }：source = scan | fallback | none。
 */
export function deriveProjectsConfig (repoRoot, { cwd = '', exclude = [] } = {}) {
  let source = 'scan';
  let projects = scanProjects(repoRoot, { exclude });
  if (!projects.length) {
    const fallback = fallbackProject(repoRoot, cwd);
    if (fallback) {
      projects = [fallback];
      source = 'fallback';
    }
  }
  if (!projects.length) return { config: null, source: 'none' };
  const config = { schemaVersion: PROJECTS_SCHEMA_VERSION, defaultProject: '', projects: [] };
  mergeDetectedProjects(config, projects);
  return { config, source };
}

export function uniqueProjectName (name, projects) {
  const base = String(name || 'project').trim() || 'project';
  if (!projects.some(project => project.name === base)) return base;
  let index = 2;
  while (projects.some(project => project.name === `${base}-${index}`)) index += 1;
  return `${base}-${index}`;
}

export function mergeDetectedProjects (config, detected) {
  const projects = Array.isArray(config.projects) ? config.projects.map(project => ({ ...project })) : [];
  const added = [];
  for (const item of detected) {
    const hit = projects.find(project => normalizeRel(project.root) === item.root);
    if (!hit) {
      const project = {
        name: uniqueProjectName(item.name, projects),
        root: item.root,
        framework: item.framework,
        packageManager: item.packageManager,
        commands: { ...item.commands }
      };
      projects.push(project);
      added.push(project.name);
      continue;
    }
    if (!hit.framework && item.framework) hit.framework = item.framework;
    if (!hit.packageManager && item.packageManager) hit.packageManager = item.packageManager;
    hit.commands = hit.commands || {};
    for (const [key, value] of Object.entries(item.commands)) {
      // format 脚本会写文件，不自动写入清单；需要时由用户显式补充只读检查命令
      if (key === 'format' && /确认是否写入/.test(value)) continue;
      if (!hit.commands[key] && value) hit.commands[key] = value;
    }
  }
  if (!config.defaultProject || !projects.some(project => project.name === config.defaultProject)) {
    config.defaultProject = projects[0] ? projects[0].name : '';
  }
  config.schemaVersion = PROJECTS_SCHEMA_VERSION;
  config.projects = projects;
  return { config, added };
}

export function readProjectsConfig (skillsDir) {
  const file = path.join(skillsDir, PROJECTS_FILE);
  if (!fs.existsSync(file)) return null;
  try {
    const config = JSON.parse(fs.readFileSync(file, 'utf8'));
    return { file, config };
  } catch (error) {
    return { file, config: null, error: error.message };
  }
}

export function writeProjectsConfig (skillsDir, config) {
  const file = path.join(skillsDir, PROJECTS_FILE);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `${JSON.stringify(config, null, 2)}\n`, 'utf8');
  return file;
}

export function validateProjectsConfig (config) {
  const errors = [];
  if (!config || typeof config !== 'object') return ['projects.json 不是有效对象'];
  if (config.schemaVersion !== PROJECTS_SCHEMA_VERSION) {
    errors.push(`schemaVersion 必须为 ${PROJECTS_SCHEMA_VERSION}`);
  }
  if (!Array.isArray(config.projects) || !config.projects.length) {
    errors.push('projects 必须是非空数组');
    return errors;
  }
  const names = new Set();
  const roots = new Set();
  for (const [index, project] of config.projects.entries()) {
    const label = project && project.name ? project.name : `#${index + 1}`;
    if (!project || typeof project !== 'object') {
      errors.push(`${label}: 项目条目必须是对象`);
      continue;
    }
    if (!project.name || typeof project.name !== 'string') errors.push(`${label}: 缺少 name`);
    else if (names.has(project.name)) errors.push(`${label}: name 重复`);
    else names.add(project.name);

    if (!project.root || typeof project.root !== 'string') {
      errors.push(`${label}: 缺少 root`);
      continue;
    }
    if (path.isAbsolute(project.root) || normalizeRel(project.root) === '..' || normalizeRel(project.root).startsWith('../')) {
      errors.push(`${label}: root 必须是仓库内的相对路径（${project.root}）`);
      continue;
    }
    const root = normalizeRel(project.root);
    if (roots.has(root)) errors.push(`${label}: root 重复（${root}）`);
    else roots.add(root);

    if (project.commands !== undefined && (typeof project.commands !== 'object' || project.commands === null)) {
      errors.push(`${label}: commands 必须是对象`);
    }
    if (project.aliases !== undefined) {
      if (!Array.isArray(project.aliases) || project.aliases.some(alias => typeof alias !== 'string' || !alias.trim())) {
        errors.push(`${label}: aliases 必须是非空字符串数组`);
      }
    }
  }

  // name / root 末级目录 / aliases 归一化后不得与其他项目冲突
  const keyOwners = new Map();
  const claim = (raw, owner) => {
    const key = normalizeProjectKey(raw);
    if (!key) return;
    const prev = keyOwners.get(key);
    if (prev && prev !== owner) errors.push(`项目标识重复：${raw}（${owner} 与 ${prev}）`);
    else keyOwners.set(key, owner);
  };
  for (const project of config.projects) {
    if (!project || typeof project !== 'object' || !project.name) continue;
    claim(project.name, project.name);
    const root = normalizeRel(project.root);
    const base = root === '.' ? '' : root.split('/').pop();
    if (base) claim(base, project.name);
    if (Array.isArray(project.aliases)) project.aliases.forEach(alias => claim(alias, project.name));
  }

  if (config.defaultProject && !names.has(config.defaultProject)) {
    errors.push(`defaultProject 不存在：${config.defaultProject}`);
  }
  return errors;
}

export function projectRootAbs (repoRoot, project) {
  const root = normalizeRel(project && project.root);
  return root === '.' ? repoRoot : path.resolve(repoRoot, root);
}

function covers (root, file) {
  if (root === '.') return true;
  return file === root || file.startsWith(`${root}/`);
}

export function resolveProject (config, { name = '', files = [], cwd = '', repoRoot = '' } = {}) {
  const projects = (config && Array.isArray(config.projects)) ? config.projects : [];
  if (!projects.length) return { project: null, source: 'none', candidates: [] };

  if (name) {
    const key = normalizeProjectKey(name);
    const hit = projects.find(project => {
      if (normalizeProjectKey(project.name) === key) return true;
      if (normalizeProjectKey(normalizeRel(project.root)) === key) return true;
      const rootName = normalizeRel(project.root).split('/').pop();
      if (rootName && normalizeProjectKey(rootName) === key) return true;
      return Array.isArray(project.aliases)
        && project.aliases.some(alias => normalizeProjectKey(alias) === key);
    });
    return hit
      ? { project: hit, source: 'name', candidates: [] }
      : { project: null, source: 'name', candidates: projects };
  }

  const fileList = files.map(normalizeRel).filter(Boolean);
  if (fileList.length) {
    const perFile = [];
    for (const file of fileList) {
      const candidates = projects
        .filter(project => covers(normalizeRel(project.root), file))
        .sort((a, b) => normalizeRel(b.root).length - normalizeRel(a.root).length);
      if (candidates[0]) perFile.push(candidates[0]);
    }
    const unique = [...new Map(perFile.map(project => [project.name, project])).values()];
    if (unique.length === 1) return { project: unique[0], source: 'files', candidates: [] };
    if (unique.length > 1) return { project: null, source: 'files', candidates: unique };
  }

  if (cwd) {
    const relCwd = repoRoot ? normalizeRel(path.relative(repoRoot, cwd)) : normalizeRel(cwd);
    const hit = projects
      .filter(project => covers(normalizeRel(project.root), relCwd))
      .sort((a, b) => normalizeRel(b.root).length - normalizeRel(a.root).length)[0];
    if (hit) return { project: hit, source: 'cwd', candidates: [] };
  }

  const fallback = projects.find(project => project.name === config.defaultProject) || projects[0];
  return { project: fallback || null, source: 'default', candidates: [] };
}

export function commandsFromProject (project) {
  if (!project || !project.commands) return [];
  const labels = [
    ['lint', 'lint'],
    ['format', 'format 检查'],
    ['typeCheck', '类型检查'],
    ['test', '单测'],
    ['build', 'build']
  ];
  return labels
    .filter(([key]) => project.commands[key])
    .map(([key, label]) => ({ name: label, command: project.commands[key] }));
}

export function describeProjects (projects) {
  return projects.map(project => `${project.name}（${project.root}）`).join('、');
}
