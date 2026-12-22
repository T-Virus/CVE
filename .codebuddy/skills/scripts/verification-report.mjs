#!/usr/bin/env node
/**
 * 生成“每次使用 skill”的 HTML 验证报告。
 * 用法：node .codebuddy/skills/scripts/verification-report.mjs --input <json> [--out <path>] [--run] [--dry-run] [--project <name|repo>] [--summary <json>] [--format html|json|md] [--lang zh|en]
 * 每次调用生成一份独立报告：默认文件名精确到毫秒，同名时自动追加序号，不覆盖历史报告。
 *
 * input JSON（schemaVersion = 1）：
 * {
 *   "schemaVersion": 1,
 *   "title": "需求：新增告警看板",
 *   "type": "需求",
 *   "ticket": "MSR-86985",
 *   "summary": "新增 chartTimeMode 切换",
 *   "project": "web",
 *   "environment": "Node 24 / Windows",
 *   "branch": "master",
 *   "commit": "abc1234",
 *   "reviewer": "张三",
 *   "changes": {
 *     "stat": "src/views/site/lan.vue | 2 +-",
 *     "patch": "diff --git a/... b/...\\n- old\\n+ new"
 *   },
 *   "results": [
 *     { "name": "lint", "command": "npm run lint -- --no-fix", "status": "pass", "detail": "0 error", "durationMs": 1200, "steps": ["执行 lint"], "output": "0 error" }
 *   ],
 *   "review": {
 *     "summary": "自审通过，无阻塞问题",
 *     "findings": [
 *       { "severity": "P2", "file": "src/views/site/lan.vue", "line": 42, "issue": "缺少空态处理", "suggestion": "补充空数据占位", "before": "旧代码", "after": "建议代码" }
 *     ]
 *   },
 *   "acceptance": [
 *     { "item": "切换后列表刷新", "expected": "请求新维度", "actual": "请求新维度", "status": "pass" }
 *   ],
 *   "dod": [
 *     { "item": "无调试代码", "status": "pass" }
 *   ],
 *   "conclusion": "验收通过，待环境复测",
 *   "signoff": { "owner": "张三", "date": "2026-12-14" },
 *   "checks": [{ "name": "自定义检查", "command": "npm run check:xxx" }],
 *   "notes": ["未实跑项写 not-run，禁止写通过"]
 * }
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  readProjectsConfig,
  validateProjectsConfig,
  resolveProject,
  projectRootAbs,
  commandsFromProject,
  deriveProjectsConfig,
  findWorkspaceRoot,
  localSkillsDir,
  normalizeRel
} from './lib/projects.mjs';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const skillsDir = path.resolve(scriptDir, '..');
const workspace = findWorkspaceRoot(skillsDir);
const projectSkillsDir = localSkillsDir(skillsDir, workspace);

if (process.argv.includes('--help')) {
  console.log('用法：node .codebuddy/skills/scripts/verification-report.mjs --input <json> [--out <path>] [--run] [--dry-run] [--project <name|repo>] [--summary <json>] [--format html|json|md] [--lang zh|en]');
  console.log('把本轮验证命令与结果写成 JSON，生成报告；默认输出 docs/verification-report-<项目|repo>-<时间戳>-<毫秒>.<ext>。');
  console.log('每次调用生成一份独立报告：同名时自动追加序号，不覆盖历史报告；显式 --out 由调用方负责唯一性。');
  console.log('--run：读取 projects.json 对应项目与 checks，在目标项目根执行命令并补全 results；写入型命令（--fix / --write）只标记 not-run，不自动执行；--dry-run 只预览不执行。');
  console.log('--project：指定目标项目名（缺省时按改动文件 / cwd / defaultProject 解析；清单缺失时自动探测）；repo 生成仓库级共享改动报告。');
  console.log('--summary：生成任务汇总页（仅全局且 ≥2 个受影响项目；仅 HTML），输出 docs/verification-report-summary-<时间戳>.html。');
  console.log('--format：html（默认）/ json（机器可读）/ md（评审摘要）。');
  console.log('报告包含 变更范围与影响面（模块/接口/字段/文件/重点验证）、changes、results、review、acceptance、DoD、风险/回滚/证据/指标、结论与签收。');
  process.exit(0);
}

function argValue (name) {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : '';
}

const inputArg = argValue('--input');
const summaryArg = argValue('--summary');
const outArg = argValue('--out');
const lang = (argValue('--lang') || 'zh').toLowerCase() === 'en' ? 'en' : 'zh';
const formatRaw = (argValue('--format') || 'html').toLowerCase();
const format = ['html', 'json', 'md'].includes(formatRaw) ? formatRaw : 'html';
const runChecks = process.argv.includes('--run');
const dryRun = process.argv.includes('--dry-run');
const configArg = argValue('--config');

if (!inputArg && !summaryArg) {
  console.error('缺少 --input <json> 或 --summary <json>。');
  process.exit(1);
}
if (inputArg && summaryArg) {
  console.error('--input 与 --summary 只能指定一个。');
  process.exit(1);
}

const configPath = configArg ? path.resolve(configArg) : path.join(skillsDir, 'verification.config.json');
let config = {};
try {
  config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
} catch {
  config = {};
}
const timeoutMs = Number(config.timeoutMs) > 0 ? Number(config.timeoutMs) : 120000;
const reportCfg = config.report || {};
const outDir = path.resolve(workspace, reportCfg.outDir || 'docs');
const filePrefix = reportCfg.filePrefix || 'verification-report';
const severityMap = config.severity || { P0: 'fail', P1: 'fail', P2: 'warn', P3: 'muted' };
const templatePath = path.join(skillsDir, 'templates', 'verification-report.html');
let skillVersion = '';
try {
  skillVersion = fs.readFileSync(path.join(skillsDir, 'VERSION'), 'utf8').trim();
} catch {
  skillVersion = 'unknown';
}

const uniqueOutFile = (dir, base, ext) => {
  let file = path.join(dir, `${base}.${ext}`);
  let seq = 1;
  while (fs.existsSync(file)) {
    file = path.join(dir, `${base}-${seq}.${ext}`);
    seq += 1;
  }
  return file;
};

// 任务汇总：全局范围多个项目时，汇总各项目报告
if (summaryArg) {
  let summary = null;
  try {
    summary = JSON.parse(fs.readFileSync(path.resolve(summaryArg), 'utf8'));
  } catch (error) {
    console.error(`无法读取或解析汇总 JSON：${error.message}`);
    process.exit(1);
  }
  const projects = Array.isArray(summary.projects) ? summary.projects : [];
  if (!projects.length) {
    console.error('汇总 JSON 需要非空的 projects 数组。');
    process.exit(1);
  }
  const text = lang === 'en'
    ? {
        title: 'Task summary', project: 'Project', status: 'Status', passed: 'Passed', failed: 'Failed',
        pending: 'Pending', report: 'Report', reportId: 'Report ID', change: 'Change', notes: 'Notes',
        overall: 'Overall', generatedAt: 'Generated',
        skillVersion: 'Skill version', conclusion: 'Conclusion', noConclusion: 'To be confirmed.',
        allProjects: 'All projects', view: 'View', scope: 'Scope',
        pass: 'Passed', fail: 'Failed', skip: 'Skipped', 'not-run': 'Pending',
        overallPass: 'All projects passed', overallFail: 'Some projects failed', overallPending: 'Some projects pending',
        projectCount: 'Projects', noResults: 'No project results'
      }
    : {
        title: '任务汇总', project: '项目', status: '状态', passed: '通过', failed: '失败',
        pending: '待复测', report: '报告', reportId: '报告 ID', change: '变更', notes: '备注',
        overall: '整体结果', generatedAt: '生成时间',
        skillVersion: 'Skill 版本', conclusion: '验收结论', noConclusion: '待确认。',
        allProjects: '全部项目', view: '查看', scope: '范围',
        pass: '通过', fail: '失败', skip: '跳过', 'not-run': '待复测',
        overallPass: '全部项目通过', overallFail: '存在失败项目', overallPending: '部分项目待复测',
        projectCount: '项目数', noResults: '暂无项目结果'
      };
  const statusLabel = status => text[status] || status || '—';
  const counts = { pass: 0, fail: 0, pending: 0 };
  for (const project of projects) {
    if (project.status === 'pass') counts.pass += 1;
    else if (project.status === 'fail') counts.fail += 1;
    else counts.pending += 1;
  }
  const overall = counts.fail ? text.overallFail : (counts.pending ? text.overallPending : text.overallPass);
  const summaryTimestamp = new Date().toISOString().replace(/\D/g, '').slice(0, 17);
  const summaryOut = outArg
    ? path.resolve(outArg)
    : uniqueOutFile(outDir, `${filePrefix}-summary-${summaryTimestamp}`, 'html');
  const rows = projects.map(project => {
    const name = `${project.name || '—'}${project.root ? `（${project.root}）` : ''}`;
    const link = project.report
      ? path.relative(path.dirname(summaryOut), path.resolve(workspace, project.report)).replace(/\\/g, '/')
      : '';
    const status = project.status || 'unknown';
    const change = project.changeUrl && /^https?:\/\//.test(project.changeUrl)
      ? `<a href="${escapeHtml(project.changeUrl)}" target="_blank" rel="noreferrer">${escapeHtml(text.view)}</a>`
      : '—';
    return `<tr><td>${escapeHtml(name)}</td><td><span class="badge ${escapeHtml(status)}">${escapeHtml(statusLabel(status))}</span></td><td>${project.passed ?? '—'}</td><td>${project.failed ?? '—'}</td><td>${project.pending ?? '—'}</td><td>${link ? `<a href="${encodeURI(link)}">${escapeHtml(text.view)}</a>` : '—'}</td><td>${escapeHtml(project.reportId || '—')}</td><td>${change}</td><td>${escapeHtml(project.notes || '')}</td></tr>`;
  }).join('');
  const scopeTextMap = lang === 'en'
    ? { global: 'Global', single: 'Single project', project: 'Project', repo: 'Repository', all: 'Unscoped' }
    : { global: '全局', single: '单项目', project: '项目级', repo: '仓库级', all: '未限定' };
  const scopeText = scopeTextMap[summary.scope] || scopeTextMap.global;
  const notes = Array.isArray(summary.notes) ? summary.notes : [];
  const html = `<!DOCTYPE html>
<html lang="${lang}">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="report-project" content="${escapeHtml(text.allProjects)}"><meta name="report-scope" content="summary">
<title>${escapeHtml(summary.title || text.title)} · ${escapeHtml(text.title)}</title>
<style>body{margin:0;background:#f5f7fb;color:#0f172a;font:15px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}.wrap{width:100%;max-width:1100px;margin:0 auto;padding:32px 24px 72px}h1{font-size:26px;margin:0 0 6px}p.lede{color:#475569;margin:0 0 18px}.meta{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:22px}.chip{background:#fff;border:1px solid #e2e8f0;border-radius:999px;padding:4px 10px;font-size:12.5px;color:#64748b}.chip b{color:#0f172a}h2{font-size:18px;margin:26px 0 10px}table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #edf2f7;font-size:13.5px;vertical-align:top}th{background:#f8fafc;color:#475569;font-weight:600}tr:last-child td{border-bottom:0}.badge{display:inline-block;border-radius:999px;padding:2px 8px;font-size:12px}.badge.pass{background:#dcfce7;color:#166534}.badge.fail{background:#fee2e2;color:#991b1b}.badge.not-run,.badge.skip{background:#fef3c7;color:#92400e}a{color:#2563eb;text-decoration:none}</style>
</head>
<body><div class="wrap">
<h1>${escapeHtml(summary.title || text.title)}</h1>
<p class="lede">${escapeHtml(summary.summary || '')}</p>
<div class="meta">
<span class="chip">${escapeHtml(text.scope)} <b>${escapeHtml(scopeText)}</b></span>
<span class="chip">${escapeHtml(text.overall)} <b>${escapeHtml(overall)}</b></span>
<span class="chip">${escapeHtml(text.projectCount)} <b>${projects.length}</b></span>
<span class="chip">${escapeHtml(text.generatedAt)} <b>${escapeHtml(new Date().toLocaleString(lang === 'en' ? 'en-US' : 'zh-CN', { hour12: false }))}</b></span>
<span class="chip">${escapeHtml(text.skillVersion)} <b>${escapeHtml(skillVersion)}</b></span>
</div>
<h2>${escapeHtml(text.project)}</h2>
<table><thead><tr><th>${escapeHtml(text.project)}</th><th>${escapeHtml(text.status)}</th><th>${escapeHtml(text.passed)}</th><th>${escapeHtml(text.failed)}</th><th>${escapeHtml(text.pending)}</th><th>${escapeHtml(text.report)}</th><th>${escapeHtml(text.reportId)}</th><th>${escapeHtml(text.change)}</th><th>${escapeHtml(text.notes)}</th></tr></thead>
<tbody>${rows || `<tr><td colspan="9">${escapeHtml(text.noResults)}</td></tr>`}</tbody></table>
<h2>${escapeHtml(text.conclusion)}</h2><p>${escapeHtml(summary.conclusion || text.noConclusion)}</p>
${notes.length ? `<h2>${escapeHtml(text.notes)}</h2><ul>${notes.map(note => `<li>${escapeHtml(typeof note === 'string' ? note : JSON.stringify(note))}</li>`).join('')}</ul>` : ''}
</div></body></html>`;
  writeFileAtomic(summaryOut, html);
  writeIndex(path.dirname(summaryOut));
  console.log(`任务汇总已生成：${path.relative(workspace, summaryOut).replace(/\\/g, '/')}`);
  console.log(`项目 ${projects.length}；通过 ${counts.pass} / 失败 ${counts.fail} / 待复测 ${counts.pending}`);
  process.exit(0);
}

let data = null;
try {
  data = JSON.parse(fs.readFileSync(path.resolve(inputArg), 'utf8'));
} catch (error) {
  console.error(`无法读取或解析输入 JSON：${error.message}`);
  process.exit(1);
}
const validationErrors = validateReportData(data);
if (validationErrors.length) {
  console.error('输入 JSON 校验失败：');
  for (const error of validationErrors) console.error(`  ✗ ${error}`);
  process.exit(1);
}
if (!Array.isArray(data.results)) data.results = [];

// 项目清单：始终按 projects.json 路由；清单缺失时按扫描 / 最近 package.json 自动推导
// --project repo（或 仓库 / 仓库级）生成仓库级共享改动的报告，不归属任一前端项目
const projectArg = argValue('--project');
const requestedProject = (projectArg || data.project || '').trim();
const repoScope = /^(repo|仓库|仓库级)$/i.test(requestedProject);
const projectsInfo = repoScope ? null : readProjectsConfig(projectSkillsDir);
let activeProject = null;
let runCwd = workspace;
let projectSource = '';
let projectNote = '';
let projectCount = 0;

let projectsConfig = null;
if (repoScope) {
  projectSource = 'repo';
  runCwd = workspace;
  console.log('[project] 仓库级（共享改动）');
} else if (projectsInfo) {
  if (!projectsInfo.config) {
    console.error(`无法解析 projects.json：${projectsInfo.error || '格式错误'}`);
    process.exit(1);
  }
  projectsConfig = projectsInfo.config;
} else {
  const derived = deriveProjectsConfig(workspace, { cwd: process.cwd() });
  if (derived.config) {
    projectsConfig = derived.config;
    projectNote = `未找到 projects.json，已按${derived.source === 'fallback' ? '最近的 package.json' : '扫描结果'}自动路由；建议运行 setup.mjs 生成项目清单。`;
  }
}

if (repoScope) {
  // 仓库级批次只跑输入中的 checks，不读取项目命令
} else if (projectsConfig) {
  const configErrors = validateProjectsConfig(projectsConfig);
  if (configErrors.length) {
    console.error('projects.json 校验失败：');
    for (const error of configErrors) console.error(`  ✗ ${error}`);
    process.exit(1);
  }
  projectCount = projectsConfig.projects.length;
  const changedFiles = runChecks
    ? git(['diff', '--name-only', 'HEAD']).split('\n').map(line => line.trim()).filter(Boolean)
    : [];
  const resolution = resolveProject(projectsConfig, {
    name: projectArg || data.project || '',
    files: changedFiles,
    cwd: process.cwd(),
    repoRoot: workspace
  });
  if (!resolution.project) {
    const candidates = resolution.candidates.map(project => `${project.name}（${project.root}）`).join('、');
    console.error(`无法唯一确定目标项目，请用 --project 指定。候选：${candidates || '无'}`);
    process.exit(1);
  }
  activeProject = resolution.project;
  projectSource = resolution.source;
  runCwd = projectRootAbs(workspace, activeProject);
  if (!fs.existsSync(path.join(runCwd, 'package.json'))) {
    console.error(`目标项目 ${activeProject.name} 缺少 package.json：${activeProject.root}`);
    process.exit(1);
  }
  console.log(`[project] ${activeProject.name}（${activeProject.root}），来源：${projectSource}`);
}

// 项目范围隔离：自动抓取的 diff / 文件清单只归属当前项目；仓库级报告不设前缀。
const projectRootRel = repoScope || !activeProject ? '' : normalizeRel(activeProject.root);
const scopePathspec = projectRootRel && projectRootRel !== '.' ? ['--', projectRootRel] : [];
const inProjectScope = file => {
  if (!projectRootRel || projectRootRel === '.') return true;
  const normalized = normalizeRel(file);
  return normalized === projectRootRel || normalized.startsWith(`${projectRootRel}/`);
};

const requestedScope = String(data.scope || '').toLowerCase();
let scopeCode;
if (repoScope) {
  scopeCode = 'repo';
} else if (projectCount === 1) {
  scopeCode = 'single';
} else if (['global', 'single', 'project'].includes(requestedScope)) {
  scopeCode = requestedScope;
} else {
  scopeCode = activeProject ? 'project' : 'all';
}

const labels = lang === 'en'
  ? {
      report: 'Verification Report',
      reportId: 'Report ID', changeLink: 'Change',
      defaultSummary: 'Implementation and verification summary',
      type: 'Type', ticket: 'Ticket', branch: 'Branch', commit: 'Commit', reviewer: 'Reviewer',
      project: 'Project', scope: 'Scope', environment: 'Environment', generatedAt: 'Generated', overall: 'Overall', passed: 'Passed',
      scopeMap: { global: 'Global', single: 'Single project', project: 'Project', repo: 'Repository', all: 'Unscoped', summary: 'Task summary' },
      scopeSection: 'Change Scope & Impact', scopeNote: 'Scope note', outOfScope: 'Out of scope',
      overview: 'What changed', modules: 'Modules', moduleName: 'Module', modulePath: 'Location',
      apis: 'APIs', apiName: 'API', apiMethod: 'Method', apiPath: 'Path', requestResponse: 'Request / Response', apiCompatibility: 'Compatibility',
      fields: 'Fields', fieldName: 'Field', fieldType: 'Type', fieldMeaning: 'Meaning', fieldRequired: 'Required', fieldEnum: 'Enum / Note',
      impacts: 'Other impacts', impactArea: 'Area',
      affectedFiles: 'Affected files', filePath: 'File', fileChangeType: 'Change', fileLines: 'Added / Deleted', fileDescription: 'Description', fileRisk: 'Risk',
      modified: 'Modified', added: 'Added', deleted: 'Deleted', renamed: 'Renamed', filesChanged: 'Files', expandAll: 'Expand all', collapseAll: 'Collapse all',
      focusSection: 'Focus & Risk Hotspots', focusIntro: 'These are the areas most worth re-testing after the change.',
      focusItem: 'Focus', focusReason: 'Reason', focusVerify: 'Verification suggestion', focusExplicit: 'Explicit focus',
      change: 'Change', impact: 'Impact', risk: 'Risk',
      noModules: 'No module description provided.', noApis: 'No API description provided.', noFields: 'No field description provided.',
      noImpacts: 'No other impact provided.', noFiles: 'No affected files detected.', noFocus: 'No high-risk hotspot identified; still verify every acceptance item.',
      noneModules: 'No module change.', noneApis: 'No API change.', noneFields: 'No field change.', noneImpacts: 'No other impact.',
      noScopeNote: 'No scope note provided.', noOverview: 'No change overview provided.',
      failed: 'Failed', pending: 'Pending', reviewFindings: 'Review findings', results: 'Results',
      check: 'Check', status: 'Status', command: 'Command', detail: 'Detail', duration: 'Duration',
      review: 'Code Review', acceptance: 'Acceptance', dod: 'Definition of Done', conclusion: 'Conclusion',
      notes: 'Notes', generatedBy: 'Generated by verification-report.mjs',
      footer: 'Not-run items must be marked not-run; never claim pass',
      noReview: 'No code review content; provide review.summary and review.findings.',
      noFindings: 'No findings recorded.', noAcceptance: 'No acceptance items provided.',
      noDod: 'No DoD items provided.', noConclusion: 'To be confirmed.', signoff: 'Sign-off',
      manual: 'Contains placeholders; run manually', overallPass: 'Passed', overallFail: 'Failed',
      overallPending: 'Pending', reviewSummary: 'Review conclusion: ',
      severity: 'Severity', location: 'Location', issue: 'Issue', suggestion: 'Suggestion',
      item: 'Item', expected: 'Expected', actual: 'Actual',
      changes: 'Code Changes', process: 'Verification Process', codeRef: 'Code reference',
      viewProcess: 'View process & output', viewDiff: 'View diff', viewCode: 'View code reference',
      before: 'Before', after: 'Suggested code', noChanges: 'No code changes provided; --run captures git diff.',
      truncated: 'Diff truncated.',
      stepCommand: 'Command', stepExit: 'Exit', stepDone: 'Completed',
      risks: 'Risks', rollback: 'Rollback', evidence: 'Evidence', metrics: 'Metrics',
      noRisks: 'No risks provided.', noRollback: 'No rollback plan provided.',
      noEvidence: 'No evidence provided.', noMetrics: 'No metrics provided.',
      metricName: 'Metric', metricValue: 'Value', evidenceLink: 'Link',
      dryRun: 'Dry run; not executed', skillVersion: 'Skill version', reportSchema: 'Report schema',
      print: 'Print / Export PDF',
      skip: 'Skip to content', copy: 'Copy', copied: 'Copied',
      indexTitle: 'Verification report history', indexEmpty: 'No reports yet',
      quickDiagnosis: 'Quick diagnosis', quickDiagnosisHint: 'one glance to find the problem and its code',
      copyDiagnosis: 'Copy diagnosis for developer', noProblems: 'No review findings recorded.',
      blockingIssues: 'Blocking issues', blockingHint: 'Resolve before submitting.', noBlocking: 'No blocking issues',
      introduced: 'Introduced', introducedYes: 'This change', introducedNo: 'Pre-existing',
      rootCause: 'Root cause', fixSuggestion: 'Fix suggestion', firstError: 'First error',
      codeLocation: 'Code location', source: 'Source', note: 'Note', action: 'Action',
      openInIde: 'Open in IDE', noLocations: 'No code locations collected.',
      callPaths: 'Impact path', callFrom: 'From', callVia: 'Via', callTo: 'To',
      category: 'Category', verifyId: 'Linked acceptance', repro: 'Repro steps',
      statusMap: { pass: 'Passed', fail: 'Failed', 'not-run': 'Pending', skip: 'Skipped', unknown: 'Unknown' }
    }
  : {
      report: '验证报告',
      reportId: '报告 ID', changeLink: '变更链接',
      defaultSummary: '本轮实现与验证结果汇总',
      type: '类型', ticket: '工单', branch: '分支', commit: '提交', reviewer: '评审人',
      project: '项目', scope: '范围', environment: '环境', generatedAt: '生成时间', overall: '整体结果', passed: '通过',
      scopeMap: { global: '全局', single: '单项目', project: '项目级', repo: '仓库级', all: '未限定', summary: '任务汇总' },
      scopeSection: '变更范围与影响面', scopeNote: '范围说明', outOfScope: '不涉及',
      overview: '本次改了什么', modules: '功能模块', moduleName: '模块', modulePath: '位置',
      apis: '涉及接口', apiName: '接口', apiMethod: '方法', apiPath: '路径', requestResponse: '请求 / 响应', apiCompatibility: '兼容性',
      fields: '字段说明', fieldName: '字段', fieldType: '类型', fieldMeaning: '含义', fieldRequired: '必填', fieldEnum: '枚举 / 备注',
      impacts: '其他影响面', impactArea: '影响面',
      affectedFiles: '受影响文件', filePath: '文件', fileChangeType: '变更类型', fileLines: '增 / 删', fileDescription: '说明', fileRisk: '风险',
      modified: '修改', added: '新增', deleted: '删除', renamed: '重命名', filesChanged: '文件数', expandAll: '展开全部', collapseAll: '收起全部',
      focusSection: '重点验证 / 风险热点', focusIntro: '以下是改动后最需要重点复测的部分。',
      focusItem: '关注点', focusReason: '原因', focusVerify: '验证建议', focusExplicit: '显式重点',
      change: '变更', impact: '影响', risk: '风险',
      noModules: '未提供功能模块说明。', noApis: '未提供接口说明。', noFields: '未提供字段说明。',
      noImpacts: '未提供其他影响面。', noFiles: '未发现受影响文件。', noFocus: '未识别到高风险点，仍需按验收项逐条复测。',
      noneModules: '无功能模块变更。', noneApis: '无接口变更。', noneFields: '无字段变更。', noneImpacts: '无其他影响面。',
      noScopeNote: '未提供范围说明。', noOverview: '未提供变更概览。',
      failed: '失败', pending: '待复测', reviewFindings: 'Review 发现', results: '验证结果',
      check: '检查', status: '状态', command: '命令', detail: '说明', duration: '耗时',
      review: '代码 Review', acceptance: '业务验收', dod: 'DoD 检查', conclusion: '验收结论',
      notes: '备注', generatedBy: '由 verification-report.mjs 生成',
      footer: '未实跑写“待复测”，禁止写“通过”',
      noReview: '未提供代码 Review 内容；请补充 review.summary 与 review.findings。',
      noFindings: '未发现需要记录的问题。', noAcceptance: '未提供验收项。',
      noDod: '未提供 DoD 检查项。', noConclusion: '待确认。', signoff: '签收',
      manual: '含占位符，需手工执行', overallPass: '通过', overallFail: '失败',
      overallPending: '部分待复测', reviewSummary: 'Review 结论：',
      severity: '级别', location: '位置', issue: '问题', suggestion: '建议',
      item: '项目', expected: '预期', actual: '实际',
      changes: '代码查看', process: '验证过程', codeRef: '代码参考',
      viewProcess: '查看过程与输出', viewDiff: '查看 Diff', viewCode: '查看代码参考',
      before: '修改前', after: '建议代码', noChanges: '未提供代码查看；运行 --run 可自动抓取 git diff。',
      truncated: 'Diff 过长，已截断。',
      stepCommand: '执行命令', stepExit: '退出码', stepDone: '执行完成',
      risks: '风险', rollback: '回滚方案', evidence: '证据', metrics: '指标',
      noRisks: '未提供风险项。', noRollback: '未提供回滚方案。',
      noEvidence: '未提供证据。', noMetrics: '未提供指标。',
      metricName: '指标', metricValue: '值', evidenceLink: '链接',
      dryRun: '仅预览，未执行', skillVersion: 'Skill 版本', reportSchema: '报告 Schema',
      print: '打印 / 导出 PDF',
      skip: '跳到内容', copy: '复制', copied: '已复制',
      indexTitle: '验证报告历史', indexEmpty: '暂无报告',
      quickDiagnosis: '问题速览', quickDiagnosisHint: '一眼找到问题与对应代码',
      copyDiagnosis: '复制诊断信息给开发', noProblems: '未记录 Review 问题。',
      blockingIssues: '阻塞问题', blockingHint: '提交前请先处理。', noBlocking: '无阻塞问题',
      introduced: '本次引入', introducedYes: '本次引入', introducedNo: '历史遗留',
      rootCause: '根因', fixSuggestion: '修复建议', firstError: '首条错误',
      codeLocation: '代码位置', source: '来源', note: '说明', action: '操作',
      openInIde: '在 IDE 打开', noLocations: '未收集到代码定位点。',
      callPaths: '影响链路', callFrom: '起点', callVia: '经由', callTo: '终点',
      category: '分类', verifyId: '关联验收', repro: '复现步骤',
      statusMap: { pass: '通过', fail: '失败', 'not-run': '待复测', skip: '跳过', unknown: '未知' }
    };
const scopeLabel = labels.scopeMap[scopeCode] || labels.scopeMap.all;
const projectValue = repoScope ? '仓库级（共享改动）' : (activeProject ? `${activeProject.name}（${activeProject.root}）` : '');

function escapeHtml (value) {
  return String(value).replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[char]));
}

function duration (ms) {
  if (ms === undefined || ms === null || Number.isNaN(Number(ms))) return '—';
  const value = Number(ms);
  return value < 1000 ? `${value} ms` : `${(value / 1000).toFixed(1)} s`;
}

function normalizeStatus (value) {
  const key = String(value || '').toLowerCase();
  return ['pass', 'fail', 'not-run', 'skip'].includes(key) ? key : 'unknown';
}

// DoD 简写字符串表示"已确认但未给出状态"：按跳过处理，不计入通过也不制造永久待复测。
function dodStatus (item) {
  return normalizeStatus(typeof item === 'string' ? 'skip' : (item && item.status));
}

function statusClass (status) {
  if (status === 'pass') return 'ok';
  if (status === 'fail') return 'fail';
  if (status === 'not-run') return 'warn';
  return 'muted';
}

function validateReportData (value) {
  const errors = [];
  if (!value || typeof value !== 'object' || Array.isArray(value)) return ['根节点必须是对象'];
  if (Number(value.schemaVersion) !== 1) errors.push('schemaVersion 必须为 1');
  if (!Array.isArray(value.results)) {
    errors.push('results 必须是数组');
  } else {
    value.results.forEach((item, index) => {
      if (!item || typeof item !== 'object') {
        errors.push(`results[${index}] 必须是对象`);
        return;
      }
      if (typeof item.name !== 'string' || !item.name.trim()) errors.push(`results[${index}].name 不能为空`);
      if (!['pass', 'fail', 'not-run', 'skip'].includes(String(item.status))) errors.push(`results[${index}].status 必须为 pass/fail/not-run/skip`);
      if (item.steps !== undefined && (!Array.isArray(item.steps) || item.steps.some(step => typeof step !== 'string'))) {
        errors.push(`results[${index}].steps 必须是字符串数组`);
      }
      if (item.output !== undefined && typeof item.output !== 'string') errors.push(`results[${index}].output 必须是字符串`);
    });
  }
  if (value.review !== undefined && (!value.review || typeof value.review !== 'object' || Array.isArray(value.review))) {
    errors.push('review 必须是对象');
  } else if (value.review && value.review.findings !== undefined) {
    if (!Array.isArray(value.review.findings)) {
      errors.push('review.findings 必须是数组');
    } else {
      value.review.findings.forEach((finding, index) => {
        if (!finding || typeof finding !== 'object') {
          errors.push(`review.findings[${index}] 必须是对象`);
          return;
        }
        if (!['P0', 'P1', 'P2', 'P3'].includes(String(finding.severity || '').toUpperCase())) {
          errors.push(`review.findings[${index}].severity 必须为 P0-P3`);
        }
        if (finding.before !== undefined && typeof finding.before !== 'string') errors.push(`review.findings[${index}].before 必须是字符串`);
        if (finding.after !== undefined && typeof finding.after !== 'string') errors.push(`review.findings[${index}].after 必须是字符串`);
        if (finding.code !== undefined && typeof finding.code !== 'string') errors.push(`review.findings[${index}].code 必须是字符串`);
      });
    }
  }
  if (value.acceptance !== undefined) {
    if (!Array.isArray(value.acceptance)) {
      errors.push('acceptance 必须是数组');
    } else {
      value.acceptance.forEach((item, index) => {
        if (!item || typeof item !== 'object') errors.push(`acceptance[${index}] 必须是对象`);
        else if (!['pass', 'fail', 'not-run', 'skip'].includes(String(item.status))) errors.push(`acceptance[${index}].status 必须为 pass/fail/not-run/skip`);
      });
    }
  }
  if (value.dod !== undefined) {
    if (!Array.isArray(value.dod)) {
      errors.push('dod 必须是数组');
    } else {
      value.dod.forEach((item, index) => {
        if (typeof item === 'string') return;
        if (!item || typeof item !== 'object') errors.push(`dod[${index}] 必须是对象或字符串`);
        else if (!['pass', 'fail', 'not-run', 'skip'].includes(String(item.status))) errors.push(`dod[${index}].status 必须为 pass/fail/not-run/skip`);
      });
    }
  }
  if (value.checks !== undefined) {
    if (!Array.isArray(value.checks)) errors.push('checks 必须是数组');
    else value.checks.forEach((item, index) => {
      if (!item || typeof item !== 'object' || typeof item.command !== 'string') errors.push(`checks[${index}] 必须包含 command`);
    });
  }
  if (value.notes !== undefined && (!Array.isArray(value.notes) || value.notes.some(note => typeof note !== 'string'))) {
    errors.push('notes 必须是字符串数组');
  }
  if (value.metrics !== undefined && (!value.metrics || typeof value.metrics !== 'object' || Array.isArray(value.metrics))) {
    errors.push('metrics 必须是对象');
  }
  if (value.risks !== undefined && !Array.isArray(value.risks)) errors.push('risks 必须是数组');
  if (value.evidence !== undefined && !Array.isArray(value.evidence)) errors.push('evidence 必须是数组');
  if (value.rollback !== undefined && typeof value.rollback !== 'string') errors.push('rollback 必须是字符串');
  if (value.scopeNote !== undefined && typeof value.scopeNote !== 'string') errors.push('scopeNote 必须是字符串');
  if (value.outOfScope !== undefined && (!Array.isArray(value.outOfScope) || value.outOfScope.some(item => typeof item !== 'string'))) {
    errors.push('outOfScope 必须是字符串数组');
  }
  const isValidLocation = loc => loc && typeof loc === 'object' && !Array.isArray(loc)
    && typeof loc.file === 'string' && Boolean(loc.file.trim());
  for (const [key, requiredField] of [['modules', 'name'], ['apis', 'path'], ['fields', 'name'], ['impacts', 'area'], ['affectedFiles', 'path'], ['focus', 'item']]) {
    if (value[key] === undefined) continue;
    if (!Array.isArray(value[key])) {
      errors.push(`${key} 必须是数组`);
      continue;
    }
    value[key].forEach((entry, index) => {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        errors.push(`${key}[${index}] 必须是对象`);
        return;
      }
      if (typeof entry[requiredField] !== 'string' || !entry[requiredField].trim()) {
        errors.push(`${key}[${index}].${requiredField} 不能为空`);
      }
      if (entry.location !== undefined && !isValidLocation(entry.location)) {
        errors.push(`${key}[${index}].location 必须包含非空 file`);
      }
    });
  }
  if (value.callPaths !== undefined) {
    if (!Array.isArray(value.callPaths)) errors.push('callPaths 必须是数组');
    else value.callPaths.forEach((path, index) => {
      if (!path || typeof path !== 'object' || typeof path.from !== 'string' || !path.from.trim() || typeof path.to !== 'string' || !path.to.trim()) {
        errors.push(`callPaths[${index}] 必须包含非空 from 与 to`);
      }
      if (path && path.location !== undefined && !isValidLocation(path.location)) {
        errors.push(`callPaths[${index}].location 必须包含非空 file`);
      }
    });
  }
  if (value.changes !== undefined
    && typeof value.changes !== 'string'
    && !Array.isArray(value.changes)
    && (!value.changes || typeof value.changes !== 'object')) {
    errors.push('changes 必须是对象、数组或字符串');
  }
  return errors;
}

function statusBadge (value) {
  const status = normalizeStatus(value);
  return `<span class="badge ${statusClass(status)}"><span class="dot"></span>${escapeHtml(labels.statusMap[status])}</span>`;
}

function changeTypeOf (code) {
  if (code.startsWith('A')) return '新增';
  if (code.startsWith('D')) return '删除';
  if (code.startsWith('R')) return '重命名';
  if (code.startsWith('C')) return '复制';
  return '修改';
}

// 从 git diff / status 自动生成受影响文件清单；输入中的同路径条目可覆盖说明与风险
function deriveAffectedFiles () {
  const map = new Map();
  const nameStatus = git(['diff', 'HEAD', '--name-status']).split('\n').filter(Boolean);
  for (const line of nameStatus) {
    const parts = line.split('\t');
    const code = parts[0] || '';
    const file = code.startsWith('R') || code.startsWith('C') ? parts[2] : parts[1];
    if (!file || !inProjectScope(file)) continue;
    map.set(file, {
      path: file,
      changeType: changeTypeOf(code),
      from: code.startsWith('R') ? parts[1] : ''
    });
  }
  const numstat = git(['diff', 'HEAD', '--numstat']).split('\n').filter(Boolean);
  for (const line of numstat) {
    const parts = line.split('\t');
    if (parts.length < 3) continue;
    const file = parts.slice(2).join('\t');
    if (!inProjectScope(file)) continue;
    const entry = map.get(file) || { path: file, changeType: '修改' };
    entry.additions = parts[0] === '-' ? '—' : Number(parts[0]);
    entry.deletions = parts[1] === '-' ? '—' : Number(parts[1]);
    map.set(file, entry);
  }
  const porcelain = git(['status', '--porcelain', '-uall']).split('\n').filter(Boolean);
  for (const line of porcelain) {
    if (!line.startsWith('?? ')) continue;
    const file = line.slice(3).trim();
    if (!file || !inProjectScope(file)) continue;
    map.set(file, { path: file, changeType: '新增', additions: '—', deletions: '—' });
  }
  return [...map.values()].sort((a, b) => a.path.localeCompare(b.path));
}

function mergeAffectedFiles (derived, provided) {
  const map = new Map(derived.map(item => [item.path, item]));
  for (const item of provided) {
    if (!item || typeof item !== 'object' || !item.path) continue;
    const base = map.get(item.path) || { path: item.path, changeType: '修改' };
    map.set(item.path, {
      ...base,
      ...item,
      changeType: item.changeType || base.changeType,
      additions: item.additions !== undefined ? item.additions : base.additions,
      deletions: item.deletions !== undefined ? item.deletions : base.deletions
    });
  }
  return [...map.values()].sort((a, b) => a.path.localeCompare(b.path));
}

// ===== 精准定位工具：行号还原 / location 归一化 / 诊断文本 =====

// 解析 unified diff 的 hunk 头，返回 { oldStart, newStart }
function parseHunkHeader (line) {
  const match = String(line).match(/^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/);
  if (!match) return null;
  return { oldStart: Number(match[1]), newStart: Number(match[2]) };
}

// 把 patch 渲染成带新/旧行号的代码行；每行保留一个可被复制的原始文本。
// 返回 { html, lines }，lines 用于生成 location 索引与复制给开发的定位清单。
function formatPatch (patch, file = '') {
  const out = [];
  const lines = [];
  let oldLine = 0;
  let newLine = 0;
  const safeFile = String(file || '').replace(/\\/g, '/');
  for (const raw of String(patch || '').split('\n')) {
    const hunk = parseHunkHeader(raw);
    if (hunk) {
      oldLine = hunk.oldStart;
      newLine = hunk.newStart;
      out.push(`<span class="diff-meta">${escapeHtml(raw)}</span>`);
      continue;
    }
    if (raw.startsWith('+++') || raw.startsWith('---') || raw.startsWith('diff --git ')
      || raw.startsWith('index ') || raw.startsWith('new file') || raw.startsWith('deleted file')
      || raw.startsWith('rename ') || raw.startsWith('similarity ')) {
      out.push(escapeHtml(raw));
      continue;
    }
    if (raw.startsWith('\\')) {
      out.push(escapeHtml(raw));
      continue;
    }
    const sign = raw.charAt(0);
    let cls = '';
    let oldNo = '';
    let newNo = '';
    if (sign === '+') {
      cls = 'diff-add';
      newNo = newLine++;
      lines.push({ text: raw.slice(1), newLine: Number(newNo), file: safeFile, kind: 'add' });
    } else if (sign === '-') {
      cls = 'diff-del';
      oldNo = oldLine++;
      lines.push({ text: raw.slice(1), oldLine: Number(oldNo), file: safeFile, kind: 'del' });
    } else {
      oldNo = oldLine++;
      newNo = newLine++;
      lines.push({ text: raw.slice(1), newLine: Number(newNo), file: safeFile, kind: 'context' });
    }
    const gutter = `<span class="diff-gutter" aria-hidden="true"><span class="old-no">${oldNo || ''}</span><span class="new-no">${newNo || ''}</span></span>`;
    out.push(`${gutter}<span class="${cls}">${escapeHtml(raw)}</span>`);
  }
  return { html: out.join('\n'), lines };
}

// location 归一化：兼容 {file,line,...} 与 legacy finding.file/line；生成可复制定位串与 IDE 链接。
function normalizeLocation (loc, fallbackFile = '', fallbackLine = '') {
  const file = String((loc && loc.file) || fallbackFile || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!file) return null;
  const rawLine = (loc && loc.line !== undefined) ? loc.line : fallbackLine;
  const line = rawLine === '' || rawLine === undefined || rawLine === null ? '' : Number(rawLine) || String(rawLine);
  const endLine = loc && loc.endLine !== undefined && loc.endLine !== '' ? (Number(loc.endLine) || loc.endLine) : '';
  const symbol = loc && loc.symbol ? String(loc.symbol) : '';
  const lineLabel = line !== ''
    ? (endLine !== '' && Number(endLine) > Number(line) ? `${line}-${endLine}` : String(line))
    : '';
  const text = lineLabel ? `${file}:${lineLabel}` : file;
  const absFile = path.isAbsolute(file) ? file : path.resolve(workspace, file);
  const ideLink = line !== '' ? `vscode://file/${absFile}:${line}` : `vscode://file/${absFile}`;
  return { file, line, endLine, symbol, text, ideLink, label: symbol ? `${text} · ${symbol}` : text };
}

// 结果失败项：从输出中抽取首条错误行，并尝试解析出 file:line 作为定位。
function extractErrorInfo (item) {
  const output = String(item.output || '');
  const lines = output.split('\n');
  const errorLine = String(item.errorLine || '') || (() => {
    const hit = lines.find(line => /\b(error|fail|failed|✗|✘|exception|未通过|失败)\b/i.test(line));
    return hit ? hit.trim().slice(0, 240) : '';
  })();
  let location = item.location || null;
  if (!location) {
    for (const line of lines) {
      const match = line.match(/([\w./\\-]+\.(?:js|ts|jsx|tsx|vue|css|scss|json))\s*:\s*(\d+)/i);
      if (match) {
        location = { file: match[1], line: Number(match[2]) };
        break;
      }
    }
  }
  return { errorLine, location };
}

function git (args) {
  try {
    return execFileSync('git', ['-C', workspace, ...args], {
      encoding: 'utf8', maxBuffer: 10 * 1024 * 1024, stdio: ['ignore', 'pipe', 'ignore']
    }).trim();
  } catch {
    return '';
  }
}

function parseProfileChecks () {
  if (!activeProject) return [];
  return commandsFromProject(activeProject).map(check => ({
    ...check,
    manual: /[<>]/.test(check.command) || /本次改动/.test(check.command)
  }));
}

// 只读验收原则：写入型命令不自动执行，只标记 not-run，交给用户手工确认。
const MUTATING_PATTERN = /--fix\b|--write\b|\bprettier\b[^\n]*\s-w\b|\beslint\b[^\n]*--fix\b/i;
function scriptCommandBody (command) {
  const match = String(command || '').match(/(?:npm run|pnpm|yarn|bun run)\s+([\w:-]+)/);
  if (!match) return '';
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(runCwd, 'package.json'), 'utf8'));
    return String((pkg.scripts || {})[match[1]] || '');
  } catch {
    return '';
  }
}
function isMutatingCheck (check) {
  if (check.mutating) return true;
  const command = String(check.command || '');
  return MUTATING_PATTERN.test(command) || MUTATING_PATTERN.test(scriptCommandBody(command));
}

function runCheck (name, command) {
  console.log(`[run] ${name}: ${command}`);
  const started = Date.now();
  const result = spawnSync(command, { shell: true, cwd: runCwd, encoding: 'utf8', timeout: timeoutMs });
  const output = `${result.stdout || ''}${result.stderr || ''}`;
  const durationMs = Date.now() - started;
  const timedOut = result.error && result.error.code === 'ETIMEDOUT';
  const ok = result.status === 0;
  let detail = timedOut ? `timeout (${timeoutMs} ms)` : `exit ${result.status === null ? 'null' : result.status}`;
  if (!ok && !timedOut) {
    const line = output.split('\n').map(item => item.trim()).find(Boolean);
    if (line) detail += ` — ${line.slice(0, 120)}`;
  }
  return {
    name,
    command,
    status: ok ? 'pass' : 'fail',
    detail,
    durationMs,
    steps: [
      `[${labels.stepCommand}] ${command}`,
      `[${labels.stepExit}] ${timedOut ? `timeout (${timeoutMs} ms)` : (result.status === null ? 'null' : result.status)}`,
      `[${labels.stepDone}]`
    ],
    output: output.slice(-4000)
  };
}

if (runChecks) {
  const checks = [
    ...parseProfileChecks(),
    ...(Array.isArray(data.checks) ? data.checks : []),
    ...(Array.isArray(config.checks) ? config.checks : [])
  ];
  const seen = new Set();
  for (const check of checks) {
    const name = check.name || 'check';
    if (seen.has(name) || !check.command) continue;
    seen.add(name);
    if (dryRun) {
      console.log(`[dry-run] ${name}: ${check.command}`);
      data.results.push({
        name,
        command: check.command,
        status: 'not-run',
        detail: labels.dryRun,
        steps: [`[${labels.stepCommand}] ${check.command}`, `[${labels.dryRun}]`]
      });
    } else if (check.manual) {
      data.results.push({ name, command: check.command, status: 'not-run', detail: labels.manual });
    } else if (isMutatingCheck(check)) {
      console.log(`[skip] ${name}: ${check.command}（写入型命令，不自动执行）`);
      data.results.push({
        name,
        command: check.command,
        status: 'not-run',
        detail: '写入型命令（--fix / --write），未自动执行；请改用只读等价命令或手工确认',
        steps: [`[${labels.stepCommand}] ${check.command}`, '[skip] 写入型命令，未执行']
      });
    } else {
      data.results.push(runCheck(name, check.command));
    }
  }
}

let changes = data.changes && typeof data.changes === 'object'
  ? data.changes
  : (typeof data.changes === 'string' ? { patch: data.changes } : null);
if (!changes && runChecks) {
  const stat = git(['diff', 'HEAD', '--stat', ...scopePathspec]);
  const numstat = git(['diff', 'HEAD', '--numstat', ...scopePathspec]);
  const files = [];
  for (const line of numstat.split('\n')) {
    const match = line.match(/^(\d+|-)\t(\d+|-)\t(.+)$/);
    if (!match) continue;
    if (files.length >= 50) break;
    const patch = git(['diff', 'HEAD', '--', match[3]]);
    files.push({
      file: match[3],
      additions: match[1] === '-' ? 0 : Number(match[1]),
      deletions: match[2] === '-' ? 0 : Number(match[2]),
      patch: patch.slice(0, 15000),
      truncated: patch.length > 15000
    });
  }
  if (files.length) {
    changes = { stat, files };
  } else {
    const patch = git(['diff', 'HEAD', ...scopePathspec]);
    if (patch) changes = { stat, patch: patch.slice(0, 30000), truncated: patch.length > 30000 };
  }
}

const results = data.results.map(item => {
  const status = normalizeStatus(item.status);
  const steps = Array.isArray(item.steps) && item.steps.length
    ? `<ol style="margin: 0 0 8px; padding-left: 18px;">${item.steps.map(step => `<li>${escapeHtml(step)}</li>`).join('')}</ol>`
    : '';
  const output = item.output ? `<pre>${escapeHtml(item.output)}</pre>` : '';
  const process = steps || output
    ? `<details><summary>${labels.viewProcess}</summary>${steps}${output}</details>`
    : '—';
  return `<tr>
    <td>${escapeHtml(item.name || '—')}</td>
    <td>${statusBadge(status)}</td>
    <td><code>${escapeHtml(item.command || '—')}</code></td>
    <td>${escapeHtml(item.detail || '—')}</td>
    <td>${process}</td>
    <td class="mono">${escapeHtml(duration(item.durationMs))}</td>
  </tr>`;
}).join('\n');

const review = data.review && typeof data.review === 'object' ? data.review : null;
const findings = Array.isArray(review && review.findings) ? review.findings : [];
const acceptance = Array.isArray(data.acceptance) ? data.acceptance : [];
const dod = Array.isArray(data.dod) ? data.dod : [];
const callPaths = Array.isArray(data.callPaths) ? data.callPaths : [];

// 把 finding 归一成带定位的诊断项，legacy file/line 自动兼容。
const diagnosticFindings = findings.map((finding, index) => {
  const severity = String(finding.severity || 'P3').toUpperCase();
  const loc = normalizeLocation(finding.location, finding.file || '', finding.line || '');
  const introduced = ['yes', 'no', 'unknown'].includes(finding.introduced) ? finding.introduced : 'unknown';
  return {
    index,
    severity,
    cls: severityMap[severity] || 'muted',
    issue: finding.issue || '—',
    cause: finding.cause || '',
    category: finding.category || '',
    evidence: finding.evidence || '',
    fix: finding.fix || finding.suggestion || '',
    fixStatus: finding.fixStatus || '',
    introduced,
    verifyId: finding.verifyId || '',
    loc,
    raw: finding
  };
});

// 失败 / 待复测结果抽取错误行与代码位置。
const diagnosticResults = data.results.map((item, index) => {
  const info = extractErrorInfo(item);
  return {
    index,
    name: item.name || '—',
    status: normalizeStatus(item.status),
    errorLine: info.errorLine,
    loc: normalizeLocation(info.location)
  };
}).filter(item => item.status === 'fail' || item.status === 'not-run' || item.errorLine);

// 汇总所有可定位点（去重）→ 代码定位索引。
function collectLocations () {
  const map = new Map();
  const add = (loc, source, note) => {
    if (!loc || !loc.file) return;
    const existing = map.get(loc.text);
    if (existing) {
      if (note && !existing.notes.includes(note)) existing.notes.push(note);
      return;
    }
    map.set(loc.text, { ...loc, source, notes: note ? [note] : [] });
  };
  for (const finding of diagnosticFindings) {
    add(finding.loc, labels.review, `${finding.severity} ${finding.issue}`);
  }
  for (const result of diagnosticResults) {
    add(result.loc, labels.results, result.name);
  }
  for (const item of affectedFiles) {
    add(normalizeLocation(item.location, item.path), labels.affectedFiles, item.description || '');
  }
  for (const item of focus) {
    add(normalizeLocation(item.location), labels.focusSection, item.item || '');
  }
  for (const path of callPaths) {
    add(normalizeLocation(path.location), labels.callPaths || '影响链路', `${path.from} → ${path.to}`);
  }
  return [...map.values()];
}
let diagnosticLocations = []; // 在 affectedFiles / focus 就绪后赋值（见下方）

// 一键复制给开发的诊断文本（Markdown），普通用户可直接转发。
function buildDiagnosticText () {
  const lines = [];
  lines.push(`# ${data.title || labels.report} — 问题定位诊断`);
  lines.push('');
  lines.push(`- 报告 ID：${reportId}`);
  lines.push(`- 项目：${projectValue || '—'}`);
  lines.push(`- 提交：${commitValue}`);
  lines.push(`- 整体结果：${overallLabel}`);
  lines.push('');
  lines.push('## 需要开发排查的问题');
  const problems = diagnosticFindings.filter(item => ['P0', 'P1', 'P2', 'P3'].includes(item.severity));
  if (!problems.length && !diagnosticResults.length) {
    lines.push('- 未记录 Review 问题；如仍有问题请补充 review.findings。');
  }
  for (const item of problems) {
    lines.push(`### [${item.severity}] ${item.issue}${item.loc ? ` @ ${item.loc.text}` : ''}`);
    if (item.cause) lines.push(`- 根因：${item.cause}`);
    if (item.category) lines.push(`- 分类：${item.category}`);
    if (item.loc) lines.push(`- 代码位置：${item.loc.label}（IDE 打开：${item.loc.ideLink}）`);
    if (item.evidence) lines.push(`- 证据：${item.evidence}`);
    if (item.fix) lines.push(`- 修复建议：${item.fix}${item.fixStatus ? `（${item.fixStatus}）` : ''}`);
    if (item.introduced !== 'unknown') lines.push(`- 本次引入：${item.introduced === 'yes' ? '是' : '否'}`);
    if (item.verifyId) lines.push(`- 关联验收：${item.verifyId}`);
    lines.push('');
  }
  const failed = diagnosticResults.filter(item => item.status === 'fail' || item.errorLine);
  if (failed.length) {
    lines.push('## 失败项与错误定位');
    for (const item of failed) {
      lines.push(`- ${item.name}：${item.errorLine || item.status}${item.loc ? ` @ ${item.loc.text}` : ''}`);
    }
    lines.push('');
  }
  if (diagnosticLocations.length) {
    lines.push('## 代码定位清单');
    for (const loc of diagnosticLocations) {
      lines.push(`- ${loc.label} ← ${loc.source}${loc.notes.length ? `（${loc.notes.join('；')}）` : ''} [${loc.ideLink}]`);
    }
  }
  return lines.join('\n');
}

const reviewRows = findings.map((finding, index) => {
  const severity = String(finding.severity || 'P3').toUpperCase();
  const cls = severityMap[severity] || 'muted';
  const loc = normalizeLocation(finding.location, finding.file || '', finding.line || '');
  const location = loc
    ? `<a class="loc-link" id="finding-${index + 1}" href="${escapeHtml(loc.ideLink)}" title="${escapeHtml(loc.ideLink)}"><code>${escapeHtml(loc.label)}</code></a>`
    : '—';
  const codeParts = [];
  if (finding.before) codeParts.push(`<p><strong>${labels.before}</strong></p><pre>${escapeHtml(finding.before)}</pre>`);
  if (finding.after) codeParts.push(`<p><strong>${labels.after}</strong></p><pre>${escapeHtml(finding.after)}</pre>`);
  if (finding.code) codeParts.push(`<pre>${escapeHtml(finding.code)}</pre>`);
  const codeRef = codeParts.length
    ? `<details><summary>${labels.viewCode}</summary><div class="code-pair">${codeParts.join('')}</div></details>`
    : '—';
  return `<tr>
    <td><span class="badge ${cls}"><span class="dot"></span>${escapeHtml(severity)}</span></td>
    <td>${location}</td>
    <td>${escapeHtml(finding.issue || '—')}<div class="finding-extra">${[
      finding.cause ? `<span><b>${escapeHtml(labels.rootCause)}</b> ${escapeHtml(finding.cause)}</span>` : '',
      finding.category ? `<span><b>${escapeHtml(labels.category || '分类')}</b> ${escapeHtml(finding.category)}</span>` : '',
      finding.evidence ? `<span><b>${escapeHtml(labels.evidence || '证据')}</b> ${escapeHtml(finding.evidence)}</span>` : '',
      finding.verifyId ? `<span><b>${escapeHtml(labels.verifyId || '关联验收')}</b> <a class="loc-link" href="#accept-${escapeHtml(finding.verifyId)}">${escapeHtml(finding.verifyId)}</a></span>` : ''
    ].filter(Boolean).join('')}</div></td>
    <td>${escapeHtml(finding.suggestion || '—')}</td>
    <td>${codeRef}</td>
  </tr>`;
}).join('\n');

const reviewSection = review
  ? `<div class="card">
      <div class="card-body" style="padding-bottom: 8px;"><strong>${labels.reviewSummary}</strong>${escapeHtml(review.summary || labels.noConclusion)}</div>
      ${findings.length
        ? `<div class="table-wrap"><table><thead><tr><th scope="col">${labels.severity}</th><th scope="col">${labels.location}</th><th scope="col">${labels.issue}</th><th scope="col">${labels.suggestion}</th><th scope="col">${labels.codeRef}</th></tr></thead><tbody>${reviewRows}</tbody></table></div>`
        : `<p class="empty">${labels.noFindings}</p>`}
    </div>`
  : `<div class="card"><p class="empty">${labels.noReview}</p></div>`;

const acceptanceSection = acceptance.length
  ? `<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">${labels.item}</th><th scope="col">${labels.expected}</th><th scope="col">${labels.actual}</th><th scope="col">${labels.status}</th><th scope="col">${labels.codeLocation}</th></tr></thead><tbody>${acceptance.map(item => {
      const loc = normalizeLocation(item.location);
      const anchor = item.id ? ` id="accept-${escapeHtml(item.id)}"` : '';
      const repro = item.repro ? `<div class="finding-extra"><span><b>${escapeHtml(labels.repro || '复现')}</b> ${escapeHtml(item.repro)}</span></div>` : '';
      return `<tr${anchor}>
      <td>${item.id ? `<code class="accept-id">${escapeHtml(item.id)}</code> ` : ''}${escapeHtml(item.item || '—')}${repro}</td>
      <td>${escapeHtml(item.expected || '—')}</td>
      <td>${escapeHtml(item.actual || '—')}</td>
      <td>${statusBadge(item.status)}</td>
      <td>${loc ? `<a class="loc-link" href="${escapeHtml(loc.ideLink)}"><code>${escapeHtml(loc.text)}</code></a>` : '—'}</td>
    </tr>`;
    }).join('')}</tbody></table></div></div>`
  : `<div class="card"><p class="empty">${labels.noAcceptance}</p></div>`;

const dodSection = dod.length
  ? `<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">${labels.item}</th><th scope="col">${labels.status}</th></tr></thead><tbody>${dod.map(item => {
      const entry = typeof item === 'string' ? { item, status: 'skip' } : item;
      return `<tr><td>${escapeHtml(entry.item || '—')}</td><td>${statusBadge(entry.status)}</td></tr>`;
    }).join('')}</tbody></table></div></div>`
  : `<div class="card"><p class="empty">${labels.noDod}</p></div>`;

const scopeNote = typeof data.scopeNote === 'string' ? data.scopeNote : '';
const outOfScope = Array.isArray(data.outOfScope) ? data.outOfScope.filter(item => typeof item === 'string' && item.trim()) : [];
const hasModules = Array.isArray(data.modules);
const hasApis = Array.isArray(data.apis);
const hasFields = Array.isArray(data.fields);
const hasImpacts = Array.isArray(data.impacts);
const modules = hasModules ? data.modules.filter(item => item && typeof item === 'object') : [];
const apis = hasApis ? data.apis.filter(item => item && typeof item === 'object') : [];
const fields = hasFields ? data.fields.filter(item => item && typeof item === 'object') : [];
const impacts = hasImpacts ? data.impacts.filter(item => item && typeof item === 'object') : [];
const focus = Array.isArray(data.focus) ? data.focus.filter(item => item && typeof item === 'object') : [];
const providedFiles = Array.isArray(data.affectedFiles) ? data.affectedFiles.filter(item => item && typeof item === 'object') : [];
const affectedFiles = mergeAffectedFiles(deriveAffectedFiles(), providedFiles);
diagnosticLocations = collectLocations();

const risks = Array.isArray(data.risks) ? data.risks : [];
const risksSection = risks.length
  ? `<div class="card"><div class="card-body"><ul style="margin: 0; padding-left: 18px;">${risks.map(risk => {
      if (typeof risk === 'string') return `<li>${escapeHtml(risk)}</li>`;
      const level = risk.level ? `<span class="badge muted"><span class="dot"></span>${escapeHtml(risk.level)}</span> ` : '';
      return `<li>${level}${escapeHtml(risk.item || '—')}${risk.mitigation ? ` — ${escapeHtml(risk.mitigation)}` : ''}</li>`;
    }).join('')}</ul></div></div>`
  : `<div class="card"><p class="empty">${labels.noRisks}</p></div>`;

const rollbackSection = data.rollback
  ? `<div class="card"><div class="card-body"><pre>${escapeHtml(data.rollback)}</pre></div></div>`
  : `<div class="card"><p class="empty">${labels.noRollback}</p></div>`;

const evidence = Array.isArray(data.evidence) ? data.evidence : [];
const evidenceSection = evidence.length
  ? `<div class="card"><div class="card-body"><ul style="margin: 0; padding-left: 18px;">${evidence.map(item => {
      if (typeof item === 'string') return `<li>${escapeHtml(item)}</li>`;
      const url = item.url && /^https?:\/\//.test(item.url)
        ? ` <a href="${escapeHtml(item.url)}" target="_blank" rel="noreferrer">${labels.evidenceLink}</a>`
        : '';
      return `<li>${escapeHtml(item.name || '—')}${item.note ? ` — ${escapeHtml(item.note)}` : ''}${url}</li>`;
    }).join('')}</ul></div></div>`
  : `<div class="card"><p class="empty">${labels.noEvidence}</p></div>`;

const metrics = data.metrics && typeof data.metrics === 'object' ? data.metrics : {};
const metricEntries = Object.entries(metrics);
const metricsSection = metricEntries.length
  ? `<div class="card"><div class="table-wrap"><table><thead><tr><th scope="col">${labels.metricName}</th><th scope="col">${labels.metricValue}</th></tr></thead><tbody>${metricEntries.map(([name, value]) => `<tr><td>${escapeHtml(name)}</td><td class="mono">${escapeHtml(value)}</td></tr>`).join('')}</tbody></table></div></div>`
  : `<div class="card"><p class="empty">${labels.noMetrics}</p></div>`;

const cell = value => escapeHtml(value === undefined || value === null || value === '' ? '—' : value);

const overviewItems = [
  ...modules.map(item => `${item.name || '—'}：${item.change || '—'}`),
  ...apis.map(item => `${item.method ? `${item.method} ` : ''}${item.path || item.name || '—'}：${item.change || '—'}`),
  ...fields.map(item => `${labels.fieldName} ${item.name || '—'}：${item.change || '—'}`),
  ...impacts.map(item => `${item.area || '—'}：${item.change || '—'}`)
];
const scopeChips = [
  `<span class="chip">${labels.scope} <b>${escapeHtml(scopeLabel)}</b></span>`,
  projectValue ? `<span class="chip">${labels.project} <b>${escapeHtml(projectValue)}</b></span>` : '',
  `<span class="chip">${labels.modules} <b>${modules.length}</b></span>`,
  `<span class="chip">${labels.apis} <b>${apis.length}</b></span>`,
  `<span class="chip">${labels.fields} <b>${fields.length}</b></span>`,
  `<span class="chip">${labels.affectedFiles} <b>${affectedFiles.length}</b></span>`
].filter(Boolean).join('');
const moduleTable = modules.length
  ? `<div class="table-wrap"><table><thead><tr><th scope="col">${labels.moduleName}</th><th scope="col">${labels.modulePath}</th><th scope="col">${labels.change}</th><th scope="col">${labels.impact}</th><th scope="col">${labels.risk}</th></tr></thead><tbody>${modules.map(item => `<tr><td>${cell(item.name)}</td><td><code>${cell(item.path)}</code></td><td>${cell(item.change)}</td><td>${cell(item.impact)}</td><td>${cell(item.risk)}</td></tr>`).join('')}</tbody></table></div>`
  : `<p class="empty">${hasModules ? labels.noneModules : labels.noModules}</p>`;
const apiTable = apis.length
  ? `<div class="table-wrap"><table><thead><tr><th scope="col">${labels.apiName}</th><th scope="col">${labels.apiMethod}</th><th scope="col">${labels.apiPath}</th><th scope="col">${labels.change}</th><th scope="col">${labels.requestResponse}</th><th scope="col">${labels.apiCompatibility}</th><th scope="col">${labels.risk}</th></tr></thead><tbody>${apis.map(item => `<tr><td>${cell(item.name)}</td><td>${cell(item.method)}</td><td><code>${cell(item.path)}</code></td><td>${cell(item.change)}</td><td>${cell(item.requestResponse || item.request || item.response)}</td><td>${cell(item.compatibility)}</td><td>${cell(item.risk)}</td></tr>`).join('')}</tbody></table></div>`
  : `<p class="empty">${hasApis ? labels.noneApis : labels.noApis}</p>`;
const fieldTable = fields.length
  ? `<div class="table-wrap"><table><thead><tr><th scope="col">${labels.fieldName}</th><th scope="col">${labels.fieldType}</th><th scope="col">${labels.fieldMeaning}</th><th scope="col">${labels.change}</th><th scope="col">${labels.fieldRequired}</th><th scope="col">${labels.fieldEnum}</th><th scope="col">${labels.risk}</th></tr></thead><tbody>${fields.map(item => `<tr><td><code>${cell(item.name)}</code></td><td>${cell(item.type)}</td><td>${cell(item.meaning)}</td><td>${cell(item.change)}</td><td>${cell(item.required)}</td><td>${cell(Array.isArray(item.enum) ? item.enum.join(' / ') : (item.enum || item.note))}</td><td>${cell(item.risk)}</td></tr>`).join('')}</tbody></table></div>`
  : `<p class="empty">${hasFields ? labels.noneFields : labels.noFields}</p>`;
const impactTable = impacts.length
  ? `<div class="table-wrap"><table><thead><tr><th scope="col">${labels.impactArea}</th><th scope="col">${labels.change}</th><th scope="col">${labels.risk}</th></tr></thead><tbody>${impacts.map(item => `<tr><td>${cell(item.area)}</td><td>${cell(item.change)}</td><td>${cell(item.risk)}</td></tr>`).join('')}</tbody></table></div>`
  : `<p class="empty">${hasImpacts ? labels.noneImpacts : labels.noImpacts}</p>`;
const fileTable = affectedFiles.length
  ? `<div class="table-wrap"><table><thead><tr><th scope="col">${labels.filePath}</th><th scope="col">${labels.fileChangeType}</th><th scope="col">${labels.fileLines}</th><th scope="col">${labels.fileDescription}</th><th scope="col">${labels.fileRisk}</th></tr></thead><tbody>${affectedFiles.map(item => `<tr><td><code>${cell(item.path)}</code></td><td>${cell(item.changeType)}</td><td>${cell(`${item.additions ?? '—'} / ${item.deletions ?? '—'}`)}</td><td>${cell(item.description)}</td><td>${cell(item.risk)}</td></tr>`).join('')}</tbody></table></div>`
  : `<p class="empty">${labels.noFiles}</p>`;

const scopeSection = `<div class="card"><div class="card-body">
  <div class="meta" style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;">${scopeChips}</div>
  ${scopeNote ? `<p><strong>${labels.scopeNote}：</strong>${escapeHtml(scopeNote)}</p>` : `<p class="empty">${labels.noScopeNote}</p>`}
  ${outOfScope.length ? `<p><strong>${labels.outOfScope}：</strong>${outOfScope.map(escapeHtml).join('；')}</p>` : ''}
</div></div>
<div class="card"><div class="card-head"><span>${labels.overview}</span></div><div class="card-body"><ul style="margin:0;padding-left:18px;">${overviewItems.length ? overviewItems.map(item => `<li>${escapeHtml(item)}</li>`).join('') : `<li>${labels.noOverview}</li>`}</ul></div></div>
<div class="card"><div class="card-head"><span>${labels.modules}</span></div><div class="card-body">${moduleTable}</div></div>
<div class="card"><div class="card-head"><span>${labels.apis}</span></div><div class="card-body">${apiTable}</div></div>
<div class="card"><div class="card-head"><span>${labels.fields}</span></div><div class="card-body">${fieldTable}</div></div>
<div class="card"><div class="card-head"><span>${labels.impacts}</span></div><div class="card-body">${impactTable}</div></div>
<div class="card"><div class="card-head"><span>${labels.affectedFiles}</span></div><div class="card-body">${fileTable}</div></div>`;

const focusItems = [];
for (const item of focus) {
  focusItems.push({ severity: item.severity || '', item: item.item, reason: item.reason || labels.focusExplicit, verify: item.verify || '' });
}
for (const finding of findings) {
  const severity = String(finding.severity || '').toUpperCase();
  if (severity !== 'P0' && severity !== 'P1') continue;
  const location = finding.file ? `${finding.file}${finding.line ? ':' + finding.line : ''}` : '';
  focusItems.push({ severity, item: finding.issue || '—', reason: `${labels.review}${location ? ' ' + location : ''}`, verify: finding.suggestion || '' });
}
for (const risk of risks) {
  if (typeof risk === 'string') {
    focusItems.push({ severity: '', item: risk, reason: labels.risks, verify: '' });
  } else {
    focusItems.push({ severity: risk.level || '', item: risk.item || '—', reason: labels.risks, verify: risk.mitigation || '' });
  }
}
for (const item of modules) if (item.risk) focusItems.push({ severity: '', item: item.name || '—', reason: labels.modules, verify: item.risk });
for (const item of apis) if (item.risk) focusItems.push({ severity: '', item: item.name || item.path || '—', reason: labels.apis, verify: item.risk });
for (const item of fields) if (item.risk) focusItems.push({ severity: '', item: item.name || '—', reason: labels.fields, verify: item.risk });
for (const item of affectedFiles) if (item.risk) focusItems.push({ severity: '', item: item.path, reason: labels.affectedFiles, verify: item.risk });

const focusSection = focusItems.length
  ? `<div class="card"><div class="card-body" style="padding-bottom:8px;">${labels.focusIntro}</div><div class="table-wrap"><table><thead><tr><th scope="col">${labels.severity}</th><th scope="col">${labels.focusItem}</th><th scope="col">${labels.focusReason}</th><th scope="col">${labels.focusVerify}</th></tr></thead><tbody>${focusItems.map(item => {
      const severity = String(item.severity || '').toUpperCase();
      const cls = severityMap[severity] || 'muted';
      const badge = severity ? `<span class="badge ${cls}"><span class="dot"></span>${escapeHtml(severity)}</span>` : '<span class="muted">—</span>';
      return `<tr><td>${badge}</td><td>${cell(item.item)}</td><td>${cell(item.reason)}</td><td>${cell(item.verify)}</td></tr>`;
    }).join('')}</tbody></table></div></div>`
  : `<div class="card"><p class="empty">${labels.noFocus}</p></div>`;

function splitPatchByFile (patch) {
  const files = [];
  let current = null;
  const flush = () => {
    if (current) files.push({ ...current, patch: current.patch.join('\n') });
    current = null;
  };
  for (const line of String(patch || '').split('\n')) {
    if (line.startsWith('diff --git ')) {
      flush();
      const match = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
      current = {
        file: match ? match[2] : '—',
        changeType: labels.modified,
        additions: 0,
        deletions: 0,
        patch: [line]
      };
      continue;
    }
    if (!current) {
      if (!line.trim()) continue;
      current = { file: '—', changeType: labels.modified, additions: 0, deletions: 0, patch: [] };
    }
    current.patch.push(line);
    if (line.startsWith('new file mode')) current.changeType = labels.added;
    else if (line.startsWith('deleted file mode')) current.changeType = labels.deleted;
    else if (line.startsWith('rename from')) current.changeType = labels.renamed;
    if (line.startsWith('+') && !line.startsWith('+++')) current.additions += 1;
    if (line.startsWith('-') && !line.startsWith('---')) current.deletions += 1;
  }
  flush();
  return files;
}

function renderFileDiffs (files) {
  const multi = files.length > 1;
  const rows = files.map((item, index) => `<tr>
    <td><a href="#file-${index + 1}"><code>${escapeHtml(item.file || '—')}</code></a></td>
    <td>${escapeHtml(item.changeType || labels.modified)}</td>
    <td class="mono">+${escapeHtml(item.additions ?? 0)} / -${escapeHtml(item.deletions ?? 0)}</td>
  </tr>`).join('');
  const cards = files.map((item, index) => `<div class="card" id="file-${index + 1}">
    <div class="card-head"><span><code>${escapeHtml(item.file || '—')}</code> <span class="muted">${escapeHtml(item.changeType || labels.modified)}</span></span><span class="muted">+${escapeHtml(item.additions ?? 0)} / -${escapeHtml(item.deletions ?? 0)}</span></div>
    <details${multi ? '' : ' open'}><summary>${labels.viewDiff}</summary><div class="diff-code">${formatPatch(item.patch || '', item.file || '').html}</div></details>
    ${item.truncated ? `<p class="empty">${labels.truncated}</p>` : ''}
  </div>`).join('');
  return `<div class="card"><div class="card-body" style="display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap;padding-bottom:8px;">
      <span class="muted">${escapeHtml(labels.filesChanged)} <b>${files.length}</b></span>
      <span><button type="button" class="print-btn" onclick="document.querySelectorAll('#changes details').forEach(d=>{d.open=true})">${escapeHtml(labels.expandAll)}</button>
      <button type="button" class="print-btn" onclick="document.querySelectorAll('#changes details').forEach(d=>{d.open=false})">${escapeHtml(labels.collapseAll)}</button></span>
    </div>
    <div class="table-wrap"><table><thead><tr><th scope="col">${labels.filePath}</th><th scope="col">${labels.fileChangeType}</th><th scope="col">${labels.fileLines}</th></tr></thead><tbody>${rows}</tbody></table></div>
  </div>${cards}`;
}

function renderChanges (value) {
  if (!value) return `<div class="card"><p class="empty">${labels.noChanges}</p></div>`;
  const stat = value.stat ? `<div class="card"><div class="card-body" style="padding-bottom: 8px;"><pre>${escapeHtml(value.stat)}</pre></div></div>` : '';
  const files = Array.isArray(value) ? value : (Array.isArray(value.files) ? value.files : []);
  if (files.length) return `${stat}${renderFileDiffs(files)}`;
  const patch = value.patch || '';
  if (!patch) return `${stat}<div class="card"><p class="empty">${labels.noChanges}</p></div>`;
  const split = splitPatchByFile(patch);
  if (!split.length) return `${stat}<div class="card"><details open><summary>${labels.viewDiff}</summary><div class="diff-code">${formatPatch(patch).html}</div></details>${value.truncated ? `<p class="empty">${labels.truncated}</p>` : ''}</div>`;
  return `${stat}${renderFileDiffs(split)}${value.truncated ? `<p class="empty">${labels.truncated}</p>` : ''}`;
}

const changesSection = renderChanges(changes);

const resultStatuses = data.results.map(item => normalizeStatus(item.status));
const passed = resultStatuses.filter(status => status === 'pass').length;
const failed = resultStatuses.filter(status => status === 'fail').length;
const pending = resultStatuses.filter(status => status === 'not-run').length;
const critical = findings.filter(finding => ['P0', 'P1'].includes(String(finding.severity || '').toUpperCase()));
const acceptanceFail = acceptance.some(item => normalizeStatus(item.status) === 'fail');
const dodFail = dod.some(item => dodStatus(item) === 'fail');
const blocking = failed + critical.length + (acceptanceFail ? 1 : 0) + (dodFail ? 1 : 0);
const pendingFlag = pending > 0
  || acceptance.some(item => normalizeStatus(item.status) === 'not-run')
  || dod.some(item => dodStatus(item) === 'not-run')
  || findings.some(finding => String(finding.severity || '').toUpperCase() === 'P2');
const overallKey = blocking ? 'fail' : (pendingFlag ? 'pending' : 'pass');
const overallLabel = overallKey === 'fail' ? labels.overallFail : overallKey === 'pending' ? labels.overallPending : labels.overallPass;
const overallClass = overallKey === 'fail' ? 'fail' : overallKey === 'pending' ? 'warn' : 'ok';

const conclusion = data.conclusion ? escapeHtml(data.conclusion) : labels.noConclusion;
const signoffValue = data.signoff
  ? (typeof data.signoff === 'string' ? data.signoff : [data.signoff.owner, data.signoff.date].filter(Boolean).join(' · '))
  : '';
const signoff = signoffValue ? `${labels.signoff}：${escapeHtml(signoffValue)}` : '';
const notes = Array.isArray(data.notes) && data.notes.length
  ? `<ul style="margin: 0; padding-left: 18px;">${data.notes.map(note => `<li>${escapeHtml(note)}</li>`).join('')}</ul>`
  : '<p class="empty">—</p>';

const generatedAt = new Date().toLocaleString(lang === 'en' ? 'en-US' : 'zh-CN', { hour12: false });
const timestamp = new Date().toISOString().replace(/\D/g, '').slice(0, 17);
const extension = format === 'json' ? 'json' : format === 'md' ? 'md' : 'html';
const scopeKeyRaw = repoScope ? 'repo' : (activeProject ? activeProject.name : 'all');
const scopeKey = String(scopeKeyRaw).replace(/[^\w.-]+/g, '-').replace(/^-+|-+$/g, '') || 'all';
// 同一份报告重生成（提交后补哈希等）必须沿用原报告 ID，否则提交信息中的引用会失效。
function readExistingReportId (file) {
  if (!file || !fs.existsSync(file)) return '';
  try {
    const text = fs.readFileSync(file, 'utf8');
    if (/\.json$/i.test(file)) return String(JSON.parse(text).reportId || '').trim();
    if (/\.md$/i.test(file)) {
      const match = text.match(/^(?:报告 ID|Report ID):\s*(.+)$/mi);
      return match ? match[1].trim() : '';
    }
    const match = text.match(/<meta name="report-id" content="([^"]*)"/);
    return match ? match[1] : '';
  } catch {
    return '';
  }
}
const targetFile = outArg ? path.resolve(outArg) : '';
const existingReportId = readExistingReportId(targetFile);
const reportId = (typeof data.reportId === 'string' && data.reportId.trim())
  ? data.reportId.trim()
  : (existingReportId || `VR-${timestamp}-${scopeKey}`);
const changeUrl = typeof data.changeUrl === 'string' ? data.changeUrl.trim() : '';
const outFile = outArg
  ? targetFile
  : uniqueOutFile(outDir, `${filePrefix}-${scopeKey}-${timestamp}`, extension);
const reportSchemaVersion = 1;
const branchValue = data.branch || git(['rev-parse', '--abbrev-ref', 'HEAD']) || '—';
const headHash = git(['rev-parse', '--short', 'HEAD']);
const hasPendingChanges = git(['status', '--porcelain', ...scopePathspec]) !== '';
const providedCommit = data.commit ? String(data.commit) : '';
const commitValue = providedCommit && !providedCommit.startsWith('待提交')
  ? providedCommit
  : (hasPendingChanges
      ? (providedCommit || `待提交（基于 ${headHash || '—'}）`)
      : (headHash || providedCommit || '—'));
// 生成一键复制的诊断文本（此时 reportId / commitValue / overallLabel 均已就绪）。
const diagnosticText = buildDiagnosticText();

// 「一眼定位」快速诊断区：按严重度排序的问题 + 失败项 + 一键复制给开发。
const SEVERITY_ORDER = { P0: 0, P1: 1, P2: 2, P3: 3 };
const sortedProblems = [...diagnosticFindings].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
const blockingCount = diagnosticFindings.filter(item => ['P0', 'P1'].includes(item.severity)).length;
const problemRows = sortedProblems.map(item => {
  const locHtml = item.loc
    ? `<a class="loc-link" href="#finding-${item.index + 1}" title="跳到 Review 详情"><code>${escapeHtml(item.loc.label)}</code></a>`
    : '<span class="muted">—</span>';
  const introBadge = item.introduced === 'yes'
    ? `<span class="badge fail">${escapeHtml(labels.introducedYes)}</span>`
    : item.introduced === 'no'
      ? `<span class="badge ok">${escapeHtml(labels.introducedNo)}</span>`
      : '<span class="muted">—</span>';
  return `<tr>
    <td><span class="badge ${item.cls}"><span class="dot"></span>${escapeHtml(item.severity)}</span></td>
    <td>${escapeHtml(item.issue)}</td>
    <td>${locHtml}</td>
    <td>${escapeHtml(item.cause || '—')}</td>
    <td>${introBadge}</td>
    <td>${escapeHtml(item.fix || '—')}</td>
  </tr>`;
}).join('');
const failureRows = diagnosticResults.filter(item => item.status === 'fail' || item.errorLine).map(item => {
  const locHtml = item.loc
    ? `<a class="loc-link" href="${escapeHtml(item.loc.ideLink)}"><code>${escapeHtml(item.loc.text)}</code></a>`
    : '<span class="muted">—</span>';
  return `<tr><td>${escapeHtml(item.name)}</td><td>${escapeHtml(item.errorLine || item.status)}</td><td>${locHtml}</td></tr>`;
}).join('');
const quickDiagnosisSection = (problemRows || failureRows)
  ? `<div class="card diag-card">
      <div class="card-head">
        <span><strong>${escapeHtml(labels.quickDiagnosis)}</strong> <span class="muted">· ${escapeHtml(labels.quickDiagnosisHint)}</span></span>
        <button type="button" class="copy-btn-inline" data-copy-source="diagnosis-text">${escapeHtml(labels.copyDiagnosis)}</button>
      </div>
      <div class="card-body" style="padding-bottom:8px;">
        <p class="diag-summary">${blockingCount
          ? `<span class="badge fail"><span class="dot"></span>${escapeHtml(labels.blockingIssues)} ${blockingCount}</span> ${escapeHtml(labels.blockingHint)}`
          : `<span class="badge ok"><span class="dot"></span>${escapeHtml(labels.noBlocking)}</span>`}</p>
      </div>
      ${problemRows ? `<div class="table-wrap"><table class="diag-table"><thead><tr>
        <th scope="col">${escapeHtml(labels.severity)}</th><th scope="col">${escapeHtml(labels.issue)}</th><th scope="col">${escapeHtml(labels.codeLocation)}</th>
        <th scope="col">${escapeHtml(labels.rootCause)}</th><th scope="col">${escapeHtml(labels.introduced)}</th><th scope="col">${escapeHtml(labels.fixSuggestion)}</th>
      </tr></thead><tbody>${problemRows}</tbody></table></div>` : ''}
      ${failureRows ? `<div class="table-wrap"><table class="diag-table"><thead><tr>
        <th scope="col">${escapeHtml(labels.check)}</th><th scope="col">${escapeHtml(labels.firstError)}</th><th scope="col">${escapeHtml(labels.codeLocation)}</th>
      </tr></thead><tbody>${failureRows}</tbody></table></div>` : ''}
      <pre id="diagnosis-text" class="visually-hidden">${escapeHtml(diagnosticText)}</pre>
    </div>`
  : `<div class="card"><p class="empty">${escapeHtml(labels.noProblems)}</p><pre id="diagnosis-text" class="visually-hidden">${escapeHtml(diagnosticText)}</pre></div>`;

const locationRows = diagnosticLocations.map(loc => {
  return `<tr>
    <td><code>${escapeHtml(loc.file)}</code>${loc.line !== '' ? `:${escapeHtml(String(loc.line))}` : ''}${loc.symbol ? ` <span class="muted">· ${escapeHtml(loc.symbol)}</span>` : ''}</td>
    <td>${escapeHtml(loc.source)}</td>
    <td>${escapeHtml(loc.notes.join('；') || '—')}</td>
    <td><a class="loc-link" href="${escapeHtml(loc.ideLink)}" title="在 IDE 中打开">${escapeHtml(labels.openInIde)}</a></td>
  </tr>`;
}).join('');
const locationIndexSection = locationRows
  ? `<div class="card"><div class="table-wrap"><table><thead><tr>
      <th scope="col">${escapeHtml(labels.codeLocation)}</th><th scope="col">${escapeHtml(labels.source)}</th><th scope="col">${escapeHtml(labels.note)}</th><th scope="col">${escapeHtml(labels.action)}</th>
    </tr></thead><tbody>${locationRows}</tbody></table></div></div>`
  : `<div class="card"><p class="empty">${escapeHtml(labels.noLocations)}</p></div>`;

const callPathRows = callPaths.map(path => {
  const loc = normalizeLocation(path.location);
  return `<tr>
    <td>${escapeHtml(path.from)}</td><td>${escapeHtml(path.via || '—')}</td><td>${escapeHtml(path.to)}</td>
    <td>${loc ? `<code>${escapeHtml(loc.text)}</code>` : '—'}</td><td>${escapeHtml(path.change || '—')}</td><td>${escapeHtml(path.risk || '—')}</td>
  </tr>`;
}).join('');
const callPathSection = callPathRows
  ? `<section id="callpaths"><div class="section-head"><h2>${escapeHtml(labels.callPaths)}</h2></div><div class="card"><div class="table-wrap"><table><thead><tr>
      <th scope="col">${escapeHtml(labels.callFrom)}</th><th scope="col">${escapeHtml(labels.callVia)}</th><th scope="col">${escapeHtml(labels.callTo)}</th>
      <th scope="col">${escapeHtml(labels.codeLocation)}</th><th scope="col">${escapeHtml(labels.change)}</th><th scope="col">${escapeHtml(labels.risk)}</th>
    </tr></thead><tbody>${callPathRows}</tbody></table></div></div></section>`
  : '';

const reviewerValue = data.reviewer || '—';
const environmentValue = data.environment || `Node ${process.version} / ${process.platform}`;
const notesList = Array.isArray(data.notes) ? [...data.notes] : [];
const missingImpact = [];
if (!hasModules || !modules.length) missingImpact.push(labels.modules);
if (!hasApis) missingImpact.push(labels.apis);
if (!hasFields) missingImpact.push(labels.fields);
if (!hasImpacts) missingImpact.push(labels.impacts);
if (missingImpact.length) {
  notesList.unshift(lang === 'en'
    ? `Impact information incomplete: ${missingImpact.join(', ')} not provided; fill it or use an explicit empty array.`
    : `影响面信息不完整：${missingImpact.join('、')} 未填写；请补充，或显式写空数组表示无变更。`);
}
if (projectNote) notesList.unshift(projectNote);
if (activeProject && projectSource === 'default' && projectCount > 1) {
  notesList.unshift(`目标项目未从改动文件识别，按 defaultProject 使用：${projectValue}`);
}

const reportData = {
  schemaVersion: reportSchemaVersion,
  skillVersion,
  generatedAt,
  title: data.title || labels.report,
  summary: data.summary || labels.defaultSummary,
  type: data.type || '',
  ticket: data.ticket || '',
  branch: branchValue,
  commit: commitValue,
  reviewer: reviewerValue,
  project: projectValue,
  scope: scopeCode,
  reportId,
  changeUrl,
  scopeNote,
  outOfScope,
  modules,
  apis,
  fields,
  impacts,
  affectedFiles,
  focus,
  callPaths,
  environment: environmentValue,
  overall: overallKey,
  stats: { passed, failed, pending, findings: findings.length, acceptanceFail, dodFail, blocking, blockingIssues: blockingCount },
  diagnosis: {
    problems: diagnosticFindings.map(item => ({
      severity: item.severity, issue: item.issue, cause: item.cause, category: item.category,
      evidence: item.evidence, fix: item.fix, fixStatus: item.fixStatus, introduced: item.introduced,
      verifyId: item.verifyId, location: item.loc ? {
        file: item.loc.file, line: item.loc.line, endLine: item.loc.endLine, symbol: item.loc.symbol, text: item.loc.text
      } : null
    })),
    failures: diagnosticResults.map(item => ({ name: item.name, status: item.status, errorLine: item.errorLine, location: item.loc ? { file: item.loc.file, line: item.loc.line, text: item.loc.text } : null })),
    locations: diagnosticLocations.map(loc => ({ file: loc.file, line: loc.line, symbol: loc.symbol, text: loc.text, source: loc.source, notes: loc.notes })),
    copyText: diagnosticText
  },
  changes: changes || null,
  results: data.results,
  review: data.review || null,
  acceptance: data.acceptance || [],
  dod: data.dod || [],
  risks: data.risks || [],
  rollback: data.rollback || '',
  evidence: data.evidence || [],
  metrics: data.metrics || {},
  conclusion: data.conclusion || '',
  signoff: data.signoff || null,
  notes: notesList
};

function writeFileAtomic (file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.tmp-${Date.now()}`;
  try {
    fs.writeFileSync(tmp, content, 'utf8');
    fs.renameSync(tmp, file);
  } catch {
    try {
      fs.copyFileSync(tmp, file);
      fs.rmSync(tmp, { force: true });
    } catch (error) {
      console.error(`写入报告失败：${error.message}`);
      process.exit(1);
    }
  }
}

function markdownReport () {
  const statusText = value => labels.statusMap[normalizeStatus(value)];
  const lines = [];
  lines.push(`# ${reportData.title}`, '');
  lines.push(`- ${labels.type}: ${reportData.type || '—'}`);
  lines.push(`- ${labels.ticket}: ${reportData.ticket || '—'}`);
  lines.push(`- ${labels.reportId}: ${reportId}`);
  lines.push(`- ${labels.branch}: ${reportData.branch}`);
  lines.push(`- ${labels.commit}: ${reportData.commit}`);
  lines.push(`- ${labels.reviewer}: ${reportData.reviewer}`);
  if (reportData.project) lines.push(`- ${labels.project}: ${reportData.project}`);
  if (reportData.scope) lines.push(`- ${labels.scope}: ${labels.scopeMap[reportData.scope] || reportData.scope}`);
  lines.push(`- ${labels.environment}: ${reportData.environment}`);
  lines.push(`- ${labels.generatedAt}: ${reportData.generatedAt}`);
  lines.push('', `## ${labels.overall}`, '', overallLabel, '');
  // 快速诊断：问题 + 代码定位 + 一键复制文本
  if (diagnosticFindings.length || diagnosticResults.length) {
    lines.push(`## ${labels.quickDiagnosis}`, '');
    for (const item of [...diagnosticFindings].sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9))) {
      const loc = item.loc ? ` @ ${item.loc.label}` : '';
      lines.push(`- [${item.severity}] ${item.issue}${loc}${item.cause ? ` — ${labels.rootCause}: ${item.cause}` : ''}${item.fix ? ` — ${labels.fixSuggestion}: ${item.fix}` : ''}`);
    }
    for (const item of diagnosticResults.filter(r => r.status === 'fail' || r.errorLine)) {
      lines.push(`- ${item.name}: ${item.errorLine || item.status}${item.loc ? ` @ ${item.loc.text}` : ''}`);
    }
    lines.push('');
  }
  if (diagnosticLocations.length) {
    lines.push(`## ${labels.codeLocation}`, '');
    for (const loc of diagnosticLocations) lines.push(`- ${loc.label} ← ${loc.source}${loc.notes.length ? `（${loc.notes.join('；')}）` : ''}`);
    lines.push('');
  }
  lines.push(`## ${labels.results}`, '', `| ${labels.check} | ${labels.status} | ${labels.command} | ${labels.detail} | ${labels.duration} |`, '| --- | --- | --- | --- | --- |');
  for (const item of data.results) {
    lines.push(`| ${item.name || '—'} | ${statusText(item.status)} | ${String(item.command || '—').replace(/\|/g, '\\|')} | ${String(item.detail || '—').replace(/\|/g, '\\|')} | ${duration(item.durationMs)} |`);
  }
  if (findings.length) {
    lines.push('', `## ${labels.review}`, '');
    for (const finding of findings) {
      lines.push(`- [${finding.severity}] ${finding.file || '—'}${finding.line ? ':' + finding.line : ''} — ${finding.issue || ''} → ${finding.suggestion || ''}`);
    }
  }
  if (acceptance.length) {
    lines.push('', `## ${labels.acceptance}`, '', `| ${labels.item} | ${labels.expected} | ${labels.actual} | ${labels.status} |`, '| --- | --- | --- | --- |');
    for (const item of acceptance) {
      lines.push(`| ${item.item || '—'} | ${item.expected || '—'} | ${item.actual || '—'} | ${statusText(item.status)} |`);
    }
  }
  if (dod.length) {
    lines.push('', `## ${labels.dod}`, '');
    for (const item of dod) {
      const entry = typeof item === 'string' ? { item, status: 'skip' } : item;
      lines.push(`- ${entry.item || '—'}: ${statusText(entry.status)}`);
    }
  }
  if (risks.length) {
    lines.push('', `## ${labels.risks}`, '');
    for (const risk of risks) {
      lines.push(`- ${typeof risk === 'string' ? risk : `${risk.item || '—'}${risk.level ? ' [' + risk.level + ']' : ''}${risk.mitigation ? ' — ' + risk.mitigation : ''}`}`);
    }
  }
  if (data.rollback) lines.push('', `## ${labels.rollback}`, '', data.rollback);
  if (evidence.length) {
    lines.push('', `## ${labels.evidence}`, '');
    for (const item of evidence) {
      lines.push(`- ${typeof item === 'string' ? item : `${item.name || '—'}${item.note ? ' — ' + item.note : ''}${item.url ? ' ' + item.url : ''}`}`);
    }
  }
  if (metricEntries.length) {
    lines.push('', `## ${labels.metrics}`, '');
    for (const [name, value] of metricEntries) lines.push(`- ${name}: ${value}`);
  }
  lines.push('', `## ${labels.conclusion}`, '', data.conclusion || labels.noConclusion);
  if (signoffValue) lines.push('', `${labels.signoff}: ${signoffValue}`);
  if (notesList.length) {
    lines.push('', `## ${labels.notes}`, '');
    for (const note of notesList) lines.push(`- ${note}`);
  }
  return `${lines.join('\n')}\n`;
}

function writeIndex (indexDir = path.dirname(outFile)) {
  let names = [];
  try {
    names = fs.readdirSync(indexDir).filter(name => name.startsWith(`${filePrefix}-`) && name.endsWith('.html'));
  } catch {
    return;
  }
  const text = lang === 'en'
    ? { title: 'Verification report history', generatedBy: 'Generated by verification-report.mjs', empty: 'No reports yet', all: 'All projects' }
    : { title: '验证报告历史', generatedBy: '由 verification-report.mjs 生成', empty: '暂无报告', all: '全部项目' };

  const items = names.map(name => {
    const full = path.join(indexDir, name);
    let title = name;
    let project = '';
    let scope = '';
    let reportId = '';
    let time = '';
    try {
      const content = fs.readFileSync(full, 'utf8');
      const titleMatch = content.match(/<title>([\s\S]*?)<\/title>/);
      if (titleMatch) title = titleMatch[1];
      const projectMatch = content.match(/<meta name="report-project" content="([^"]*)"/);
      if (projectMatch) project = projectMatch[1];
      const scopeMatch = content.match(/<meta name="report-scope" content="([^"]*)"/);
      if (scopeMatch) scope = scopeMatch[1];
      const idMatch = content.match(/<meta name="report-id" content="([^"]*)"/);
      if (idMatch) reportId = idMatch[1];
      time = fs.statSync(full).mtime.toLocaleString(lang === 'en' ? 'en-US' : 'zh-CN', { hour12: false });
    } catch {
      // 保留文件名
    }
    if (!project) {
      const rest = name.slice(filePrefix.length + 1);
      const match = rest.match(/^(.*?)-\d{17}/);
      if (match) project = match[1] === 'repo' ? (lang === 'en' ? 'Repository' : '仓库级') : match[1];
    }
    return { name, title, project: project || text.all, scope, reportId, time };
  }).sort((a, b) => a.project.localeCompare(b.project) || a.name.localeCompare(b.name));

  const list = items.map(item => `<li><a href="${encodeURIComponent(item.name)}"><span class="proj">${escapeHtml(item.project)}</span>${item.reportId ? `<span class="rid">${escapeHtml(item.reportId)}</span>` : ''}${escapeHtml(item.title)}</a><span>${escapeHtml(item.time)}</span></li>`).join('');
  const indexHtml = `<!DOCTYPE html>
<html lang="${lang}">
<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>${escapeHtml(text.title)}</title>
<style>body{margin:0;background:#f5f7fb;color:#0f172a;font:15px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}.wrap{width:100%;max-width:none;margin:0;padding:32px clamp(16px,2.5vw,48px) 72px}h1{font-size:26px;letter-spacing:-.02em;margin:0 0 6px}p{color:#64748b;margin:0 0 24px}ul{list-style:none;margin:0;padding:0;display:grid;grid-template-columns:repeat(auto-fill,minmax(420px,1fr));gap:10px}li{display:flex;justify-content:space-between;gap:16px;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:14px 18px;box-shadow:0 1px 2px rgba(15,23,42,.04)}a{color:#2563eb;text-decoration:none;font-weight:500}span{color:#94a3b8;font-size:12.5px;white-space:nowrap}.proj{display:inline-block;margin-right:8px;background:#eef2ff;color:#3730a3;border-radius:999px;padding:1px 8px;font-size:11.5px;font-weight:600}.rid{display:inline-block;margin-right:8px;background:#f1f5f9;color:#475569;border-radius:999px;padding:1px 8px;font-size:11px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}@media(max-width:560px){ul{grid-template-columns:1fr}li{flex-direction:column;gap:4px}}</style>
</head><body><div class="wrap"><h1>${escapeHtml(text.title)}</h1><p>${escapeHtml(text.generatedBy)}</p><ul>${list || `<li>${escapeHtml(text.empty)}</li>`}</ul></div></body></html>`;
  try {
    fs.writeFileSync(path.join(indexDir, 'index.html'), indexHtml, 'utf8');
  } catch {
    // 索引失败不影响报告
  }
}

if (format === 'json' || format === 'md') {
  const content = format === 'json' ? `${JSON.stringify(reportData, null, 2)}\n` : markdownReport();
  writeFileAtomic(outFile, content);
  console.log(`验证报告已生成：${path.relative(workspace, outFile).replace(/\\/g, '/')}`);
  console.log(`格式：${format}；结果：通过 ${passed} / 失败 ${failed} / 待复测 ${pending}`);
  process.exit(0);
}

const values = {
  lang,
  title: escapeHtml(data.title || labels.report),
  summary: escapeHtml(data.summary || labels.defaultSummary),
  type: escapeHtml(data.type || '—'),
  ticket: escapeHtml(data.ticket || '—'),
  branch: escapeHtml(branchValue),
  commit: escapeHtml(commitValue),
  reviewer: escapeHtml(reviewerValue),
  project: escapeHtml(projectValue || '—'),
  projectChip: projectValue
    ? `<span class="chip">${escapeHtml(labels.project)} <b>${escapeHtml(projectValue)}</b></span>`
    : '',
  scope: escapeHtml(scopeLabel),
  scopeCode,
  scopeChip: `<span class="chip">${escapeHtml(labels.scope)} <b>${escapeHtml(scopeLabel)}</b></span>`,
  reportId: escapeHtml(reportId),
  changeUrl: escapeHtml(changeUrl),
  reportIdChip: `<span class="chip">${escapeHtml(labels.reportId)} <b>${escapeHtml(reportId)}</b></span>`,
  changeChip: changeUrl && /^https?:\/\//.test(changeUrl)
    ? `<span class="chip">${escapeHtml(labels.changeLink)} <a href="${escapeHtml(changeUrl)}" target="_blank" rel="noreferrer">${escapeHtml(changeUrl)}</a></span>`
    : '',
  environment: escapeHtml(environmentValue),
  generatedAt: escapeHtml(generatedAt),
  overall: escapeHtml(overallLabel),
  overallClass,
  passed,
  failed,
  pending,
  findingsCount: findings.length,
  rows: results || `<tr><td colspan="6" class="empty">—</td></tr>`,
  changesSection,
  scopeSection,
  quickDiagnosisSection,
  locationIndexSection,
  callPathSection,
  focusSection,
  reviewSection,
  acceptanceSection,
  dodSection,
  risksSection,
  rollbackSection,
  evidenceSection,
  metricsSection,
  skillVersion: escapeHtml(skillVersion),
  reportSchemaVersion,
  conclusion,
  signoff,
  notes,
  labelReport: labels.report,
  labelType: labels.type,
  labelTicket: labels.ticket,
  labelBranch: labels.branch,
  labelCommit: labels.commit,
  labelReviewer: labels.reviewer,
  labelProject: labels.project,
  labelScope: labels.scope,
  labelEnvironment: labels.environment,
  labelGeneratedAt: labels.generatedAt,
  labelOverall: labels.overall,
  labelPassed: labels.passed,
  labelFailed: labels.failed,
  labelPending: labels.pending,
  labelReviewFindings: labels.reviewFindings,
  labelResults: labels.results,
  labelCheck: labels.check,
  labelStatus: labels.status,
  labelCommand: labels.command,
  labelDetail: labels.detail,
  labelDuration: labels.duration,
  labelChanges: labels.changes,
  labelScopeSection: labels.scopeSection,
  labelFocusSection: labels.focusSection,
  labelReportId: labels.reportId,
  labelProcess: labels.process,
  labelCodeRef: labels.codeRef,
  labelReview: labels.review,
  labelAcceptance: labels.acceptance,
  labelDod: labels.dod,
  labelRisks: labels.risks,
  labelRollback: labels.rollback,
  labelEvidence: labels.evidence,
  labelMetrics: labels.metrics,
  labelConclusion: labels.conclusion,
  labelNotes: labels.notes,
  labelSkillVersion: labels.skillVersion,
  labelReportSchema: labels.reportSchema,
  labelPrint: labels.print,
  labelSkip: labels.skip,
  labelCopy: labels.copy,
  labelCopied: labels.copied,
  labelGeneratedBy: labels.generatedBy,
  labelFooter: labels.footer,
  labelQuickDiagnosis: labels.quickDiagnosis,
  labelCodeLocation: labels.codeLocation,
  labelIntroduced: labels.introduced,
  labelRootCause: labels.rootCause,
  labelFixSuggestion: labels.fixSuggestion,
  labelIssue: labels.issue,
  labelSeverity: labels.severity,
  labelCallPaths: labels.callPaths
};

let template = '';
try {
  template = fs.readFileSync(templatePath, 'utf8');
} catch {
  template = '<!DOCTYPE html><html lang="{{lang}}"><head><meta charset="UTF-8"><title>{{title}}</title></head><body><h1>{{title}}</h1><p>{{summary}}</p><h2>{{labelScopeSection}}</h2>{{scopeSection}}<h2>{{labelFocusSection}}</h2>{{focusSection}}<h2>{{labelChanges}}</h2>{{changesSection}}<h2>{{labelResults}}</h2>{{rows}}<div>{{notes}}</div></body></html>';
}
const html = template.replace(/\{\{(\w+)\}\}/g, (match, key) => (values[key] !== undefined ? String(values[key]) : ''));
writeFileAtomic(outFile, html);
writeIndex();

console.log(`验证报告已生成：${path.relative(workspace, outFile).replace(/\\/g, '/')}`);
console.log(`结果：通过 ${passed} / 失败 ${failed} / 待复测 ${pending} / Review 发现 ${findings.length}`);
process.exit(0);
