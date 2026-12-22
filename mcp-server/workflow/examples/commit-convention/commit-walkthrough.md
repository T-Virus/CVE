# 案例：从改动到 refs/for 评审的完整提交

> 示例基于 Gerrit 评审流程与假设的 npm 项目，仅演示 `commit-convention` 的执行方式；分支名、lint 命令以实际项目为准。

## 场景

本次改动包含两件事：

1. 告警看板新增 `chartTimeMode` 维度切换
2. 顺手修正了台账页的一个列顺序问题

两件事必须拆成两个提交，不能混在一起。

## 1. 查看实际改动

```bash
git status --short
```

输出：

```text
 M src/api/alarm.ts
 M src/types/alarm.ts
 M src/views/alarm/dashboard/index.vue
 M src/views/alarm/dashboard/components/TimeModeSwitch.vue
 M src/locales/zh-CN.ts
 M src/locales/en-US.ts
 M src/views/ledger/list/index.vue
```

确认：前 6 个文件属于看板需求，最后 1 个属于台账修正。

## 2. 拆分为两个提交

```bash
# 提交一：只包含看板需求
git add src/api/alarm.ts src/types/alarm.ts \
  src/views/alarm/dashboard/index.vue \
  src/views/alarm/dashboard/components/TimeModeSwitch.vue \
  src/locales/zh-CN.ts src/locales/en-US.ts

git diff --cached --stat
```

```text
 6 files changed, 128 insertions(+), 9 deletions(-)
```

确认暂存区没有台账文件后，再提交。

```bash
# 提交二：台账修正
git add src/views/ledger/list/index.vue
```

若同一文件内混有两类改动，用 `git add -p` 按 hunk 选择，避免整文件带入。

## 3. 提交前检查

```bash
# 空白错误检查
git diff --cached --check

# 确认没有敏感信息与大文件
git diff --cached --name-only

# 识别实际检查命令，不要假设 npm run lint 存在
ls pnpm-lock.yaml yarn.lock package-lock.json 2>/dev/null
node -e "console.log(require('./package.json').scripts)"
```

示例项目使用 pnpm，实际脚本为：

```text
lint         = eslint . --ext .vue,.ts
format:check = prettier --check .
```

```bash
pnpm lint
pnpm format:check
```

第一次运行报错，必须把错误摘要反馈出来：

```text
src/views/alarm/dashboard/index.vue
  18:5  error  'pageSize' is assigned a value but never used  @typescript-eslint/no-unused-vars

✖ 1 problem (1 error, 0 warnings)
ELIFECYCLE  Command failed with exit code 1.
```

处理：删除未使用的 `pageSize`（或改为实际使用），重新执行：

```text
pnpm lint         → 0 error / 0 warning
pnpm format:check → All matched files use Prettier code style!
```

若报错属于既有问题且不在本次范围，检查行注明"非本提交引入"并说明未处理原因，不能直接忽略。

## 4. 生成提交信息

```bash
git commit -F- <<'EOF'
【变更内容】：【DC】【告警】新增统计看板按 chartTimeMode 切换时间维度

需求背景：值班需要按 1D / H_1D 查看告警趋势，当前看板仅支持 1D；需求来源 RDC:MSR-87001
变更：
- 看板需支持 1D 与 H_1D 两个维度
  → 现有看板固定 1D 且未透传 chartTimeMode
  → 新增维度切换控件，联动 chartTimeMode 请求参数并刷新图表
验证：
- 打开页面默认请求 chartTimeMode=1D，图表返回 24 个点
- 点击 H_1D 后请求 pageNum=1、chartTimeMode=H_1D，图表返回 48 个点
- 空数据展示”暂无数据”
- 快速切换仅最后一次响应渲染
结论：默认维度、切换、空态与快速切换已实跑复测；接口失败重试未实跑，待复测
检查：
- pnpm lint 0 error / 0 warning
- pnpm format:check 无差异
- 无遗留问题
EOF
```

第二个提交：

```bash
git commit -F- <<'EOF'
【变更内容】：【DC】【台账】修正列表列顺序与变更文档不一致的问题

变更：
- 列表列顺序与变更文档不一致
  → 列配置沿用旧顺序
  → 按变更文档第 3 节调整列顺序
验证：
- 列表列顺序与变更文档第 3 节逐项一致，共核对 8 列
结论：已实跑复测，列顺序与文档一致
检查：
- pnpm lint 0 error / 0 warning
- pnpm format:check 无差异
- 无遗留问题
EOF
```

## 5. 推送到评审

```bash
git pull
git push origin HEAD:refs/for/master
```

成功输出包含评审链接：

```text
remote: SUCCESS
remote:   https://review.example.com/c/sdnc-ione/+/12345
```

将链接汇报给用户。**不要**使用：

```bash
git push
git push origin master
git push origin HEAD:refs/heads/master
```

### 5.1 推送失败处理

非 fast-forward：

```bash
# 先同步上游；若团队使用 rebase，可改为 git pull --rebase
git pull
# 冲突解决后重新执行检查
git push origin HEAD:refs/for/master
```

不要对公共分支 force-push。

钩子拒绝（Change-Id 缺失、提交信息不合规、lint 失败）：

```bash
# 按提示修正后追加到原提交
git commit --amend
git pull
git push origin HEAD:refs/for/master
```

不使用 `--no-verify` 绕过钩子。权限或目标分支不存在时，核对分支名与账号权限并反馈给用户，不要猜其他分支。

## 6. 评审意见修改

评审意见：

> 切换 `H_1D` 时 `disabled` 不应禁用整个控件，否则用户无法切回 1D。

处理：

```bash
# 修改代码后，追加到原提交，保持同一 Change-Id
git add src/views/alarm/dashboard/index.vue
git commit --amend
git pull
git push origin HEAD:refs/for/master
```

检查点：

- `git log -1` 中 `Change-Id` 未变化
- 仍推送同一目标分支 `refs/for/master`
- 补充验证：切换过程中控件仍可点击，快速切换无旧数据回填

## 7. 生产问题回滚

若本次提交上线后引发问题：

```bash
git revert <commit-sha>
```

按团队流程提交回滚变更并推送评审，不在公共分支强推或改写历史。

## 反例

```text
【变更内容】：【DC】【杂项】修复了一些问题

变更：
- 优化相关功能
验证：
- 功能正常
结论：通过
检查：
- 已检查
```

问题：

- 模块与对象不清，无法对应需求/缺陷
- 字段被概括成“相关参数”，无法核对
- 无具体断言与预期值
- 未实跑却写“通过”
- 检查结果无实际内容
