#!/usr/bin/env node
/**
 * 将 5 个 SKILL.md 与项目档案模板同步到 README.md / usage.html 的可复制定义区块。
 * 用法：node .codebuddy/skills/scripts/sync-definitions.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const skillsDir = path.resolve(scriptDir, '..');

const sources = [
  ['requirement-implementation', 'requirement-implementation/SKILL.md'],
  ['change-implementation', 'change-implementation/SKILL.md'],
  ['frontend-development-standards', 'frontend-development-standards/SKILL.md'],
  ['commit-convention', 'commit-convention/SKILL.md'],
  ['frontend-source-security-scanner', 'frontend-source-security-scanner/SKILL.md'],
  ['project-profile（模板）', 'project-profile.example.md']
].map(([title, file]) => ({
  title,
  file,
  content: fs.readFileSync(path.join(skillsDir, file), 'utf8').replace(/\r\n/g, '\n').trimEnd()
}));

const escapeRegExp = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const escapeHtml = value => value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function replaceBlock (file, start, end, block) {
  const text = fs.readFileSync(file, 'utf8');
  const pattern = new RegExp(`${escapeRegExp(start)}[\\s\\S]*?${escapeRegExp(end)}\\n?`);
  if (!pattern.test(text)) {
    console.error(`未找到区块：${path.basename(file)}（${start}）`);
    process.exit(1);
  }
  fs.writeFileSync(file, text.replace(pattern, `${block}\n`), 'utf8');
}

const readmeBlock = [
  '<!-- skill-definitions:start -->', '',
  '## Skill 定义（可直接复制）', '',
  '以下内容与各 `SKILL.md` / 项目档案模板一致，可整段复制到 CodeBuddy 编辑器；修改时以对应源文件为准。', '',
  ...sources.flatMap(item => [
    `### ${item.title}`, '', `源文件：\`${item.file}\``, '',
    '````markdown', item.content, '````', ''
  ]),
  '<!-- skill-definitions:end -->'
].join('\n');
replaceBlock(path.join(skillsDir, 'README.md'), '<!-- skill-definitions:start -->', '<!-- skill-definitions:end -->', readmeBlock);

const usageBlock = [
  '<!-- skill-definitions:section:start -->',
  '<section id="definitions">',
  '  <h2>Skill 定义（可直接复制）</h2>',
  '  <p>以下内容与各 <code>SKILL.md</code> / 项目档案模板一致。点击代码块右上角“复制”按钮，粘贴到 CodeBuddy 编辑器即可；修改时以对应源文件为准。</p>',
  ...sources.map(item => [
    '  <div class="card"><div class="card-body">',
    `    <h3>${item.title}</h3>`,
    `    <p class="muted" style="font-size:13px;">源文件：<code>${item.file}</code></p>`,
    `    <pre><code>${escapeHtml(item.content)}</code></pre>`,
    '  </div></div>'
  ].join('\n')),
  '</section>',
  '<!-- skill-definitions:section:end -->'
].join('\n');
replaceBlock(path.join(skillsDir, 'usage.html'), '<!-- skill-definitions:section:start -->', '<!-- skill-definitions:section:end -->', usageBlock);

console.log('已同步 README.md / usage.html 内嵌定义。');
