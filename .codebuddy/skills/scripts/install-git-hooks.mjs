#!/usr/bin/env node
/**
 * 安装 Git hooks：
 * - 默认安装 pre-commit：保留并串联原 hook；暂存区包含 .codebuddy/skills 或根级 scripts/ 改动时运行测试与校验
 * - 默认安装 pre-push：落后上游时阻止 push；push 前实跑结构校验与脚本回归
 * - --commit-msg：额外安装 commit-msg 包装，串联原有 hook（如 Gerrit Change-Id）并运行提交信息校验（setup --hooks 默认传入）
 * 用法：node .codebuddy/skills/scripts/install-git-hooks.mjs [--commit-msg] [--no-pre-push]
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const preCommitScript = path.join(scriptDir, 'pre-commit.mjs');
const prePushScript = path.join(scriptDir, 'pre-push.mjs');
const checkMsgScript = path.join(scriptDir, 'check-commit-msg.mjs');
const installCommitMsg = process.argv.includes('--commit-msg');
const installPrePush = !process.argv.includes('--no-pre-push');
const uninstall = process.argv.includes('--uninstall');

if (process.argv.includes('--help')) {
  console.log('用法：node .codebuddy/skills/scripts/install-git-hooks.mjs [--commit-msg] [--no-pre-push] [--uninstall]');
  console.log('默认安装 pre-commit 与 pre-push（保留并串联原 hook）；--commit-msg 同时安装 commit-msg 包装（setup --hooks 默认传入）。');
  console.log('--no-pre-push：不安装 pre-push；--uninstall：移除本工具安装的 hook，并恢复 .orig。');
  console.log('hook 使用 NODE_BIN 或 PATH 中的 node。');
  process.exit(0);
}

let repoRoot = '';
let hooksDir = '';
try {
  repoRoot = execFileSync('git', ['-C', scriptDir, 'rev-parse', '--show-toplevel'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  }).trim();
  hooksDir = execFileSync('git', ['-C', repoRoot, 'rev-parse', '--git-path', 'hooks'], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  }).trim();
} catch {
  if (uninstall) {
    console.log('未检测到 Git 仓库，无需卸载钩子。');
    process.exit(0);
  }
  console.error('未检测到 Git 仓库，无法安装钩子。');
  process.exit(1);
}

const hooksPath = path.resolve(repoRoot, hooksDir);
const preCommitFile = path.join(hooksPath, 'pre-commit');
const preCommitOrig = path.join(hooksPath, 'pre-commit.orig');
const prePushFile = path.join(hooksPath, 'pre-push');
const prePushOrig = path.join(hooksPath, 'pre-push.orig');
const commitMsgFile = path.join(hooksPath, 'commit-msg');
const commitMsgOrig = path.join(hooksPath, 'commit-msg.orig');
const preCommitRel = path.relative(repoRoot, preCommitScript).replace(/\\/g, '/');
const prePushRel = path.relative(repoRoot, prePushScript).replace(/\\/g, '/');
const checkMsgRel = path.relative(repoRoot, checkMsgScript).replace(/\\/g, '/');

function restore (file, origFile, label) {
  if (!fs.existsSync(file)) return;
  const current = fs.readFileSync(file, 'utf8');
  if (!current.includes('install-git-hooks.mjs')) return;
  fs.rmSync(file, { force: true });
  if (fs.existsSync(origFile)) {
    fs.renameSync(origFile, file);
    console.log(`已恢复 ${label}：${path.basename(file)}`);
  } else {
    console.log(`已移除 ${label}：${path.basename(file)}`);
  }
}

if (uninstall) {
  restore(preCommitFile, preCommitOrig, 'pre-commit');
  restore(prePushFile, prePushOrig, 'pre-push');
  restore(commitMsgFile, commitMsgOrig, 'commit-msg');
  process.exit(0);
}

function writeHook (file, content) {
  fs.writeFileSync(file, content, { mode: 0o755 });
  try {
    fs.chmodSync(file, 0o755);
  } catch {
    // Windows 下 chmod 可能无效，Git Bash 仍会按 shebang 执行
  }
}

function preserveExisting (file, origFile, label) {
  if (!fs.existsSync(file)) return;
  const current = fs.readFileSync(file, 'utf8');
  if (current.includes('install-git-hooks.mjs')) return;
  if (!fs.existsSync(origFile)) {
    fs.renameSync(file, origFile);
    console.warn(`已保留原 ${label} → ${path.basename(origFile)}`);
    return;
  }
  const oldOrig = `${origFile}.bak-${Date.now()}`;
  fs.renameSync(origFile, oldOrig);
  fs.renameSync(file, origFile);
  console.warn(`已更新原 ${label} → ${path.basename(origFile)}（旧文件备份为 ${path.basename(oldOrig)}）`);
}

fs.mkdirSync(hooksPath, { recursive: true });

preserveExisting(preCommitFile, preCommitOrig, 'pre-commit');
writeHook(preCommitFile, `#!/bin/sh
# 由 .codebuddy/skills/scripts/install-git-hooks.mjs 生成
HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -x "$HOOK_DIR/pre-commit.orig" ]; then
  "$HOOK_DIR/pre-commit.orig" "$@" || exit $?
elif [ -f "$HOOK_DIR/pre-commit.orig" ]; then
  sh "$HOOK_DIR/pre-commit.orig" "$@" || exit $?
fi
NODE="\${NODE_BIN:-node}"
"$NODE" "$(git rev-parse --show-toplevel)/${preCommitRel}"
`);
console.log(`已安装 pre-commit：${preCommitFile}`);

if (installPrePush) {
  preserveExisting(prePushFile, prePushOrig, 'pre-push');
  writeHook(prePushFile, `#!/bin/sh
# 由 .codebuddy/skills/scripts/install-git-hooks.mjs 生成
HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -x "$HOOK_DIR/pre-push.orig" ]; then
  "$HOOK_DIR/pre-push.orig" "$@" || exit $?
elif [ -f "$HOOK_DIR/pre-push.orig" ]; then
  sh "$HOOK_DIR/pre-push.orig" "$@" || exit $?
fi
NODE="\${NODE_BIN:-node}"
"$NODE" "$(git rev-parse --show-toplevel)/${prePushRel}"
`);
  console.log(`已安装 pre-push：${prePushFile}`);
}

if (installCommitMsg) {
  preserveExisting(commitMsgFile, commitMsgOrig, 'commit-msg');
  writeHook(commitMsgFile, `#!/bin/sh
# 由 .codebuddy/skills/scripts/install-git-hooks.mjs 生成
HOOK_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -x "$HOOK_DIR/commit-msg.orig" ]; then
  "$HOOK_DIR/commit-msg.orig" "$@" || exit $?
elif [ -f "$HOOK_DIR/commit-msg.orig" ]; then
  sh "$HOOK_DIR/commit-msg.orig" "$@" || exit $?
fi
NODE="\${NODE_BIN:-node}"
SCRIPT="$(git rev-parse --show-toplevel)/${checkMsgRel}"
if [ -n "$COMMIT_TYPE" ]; then
  "$NODE" "$SCRIPT" "$1" --type "$COMMIT_TYPE"
else
  "$NODE" "$SCRIPT" "$1"
fi
`);
  console.log(`已安装 commit-msg：${commitMsgFile}`);
}
