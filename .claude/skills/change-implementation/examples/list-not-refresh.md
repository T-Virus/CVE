# 案例：切换 chartTimeMode 后告警列表不刷新

> 示例基于假设的 Vue 3 + TypeScript 项目结构，仅演示 `change-implementation` 的执行方式；实际项目以自身代码为准。
>
> **当前项目适配**：`wap-sdwan` 是 Vue 2 + JavaScript，同样的修复写成 Options API：
>
> ```js
> watch: {
>   chartTimeMode() {
>     this.pageNum = 1;
>     this.fetchList();
>   }
> }
> ```

## 0. 输入

用户反馈：

> 告警列表把 chartTimeMode 从 1D 切到 H_1D，图表刷新了，但列表还是旧数据，Network 里也没有新请求。

## 1. 复现与基线

| 项目 | 内容 |
| --- | --- |
| 页面 | 告警列表 `/alarm/list` |
| 环境 | Chrome 120 / 1920×1080 / admin / 测试数据 |
| 步骤 | 进入列表 → 将 chartTimeMode 从 1D 切到 H_1D |
| 预期 | 新增 `pageNum=1`、`chartTimeMode=H_1D` 的列表请求，列表刷新 |
| 实际 | 图表刷新；列表保持 1D 数据；Network 无新请求 |
| 频率 | 必现 |

基线证据：切换前列表首条时间为 `2026-12-11 00:00`，切换后仍为 `00:00`；Network 仅有图表的 `/alarm/stats` 请求。

## 2. 定位根因

排查数据流：

```text
chartTimeMode（父组件）
  ├─ 图表：watch(chartTimeMode) → getAlarmStats → 正常
  └─ 列表：watch(pageNum) → getAlarmList → 未监听 chartTimeMode
```

证据：

- `src/views/alarm/list/index.vue:88` 仅 `watch(pageNum, fetchList)`
- `chartTimeMode` 只在 `onMounted` 的首次请求中读取
- 图表逻辑在 `src/views/alarm/dashboard/index.vue`，已正确监听，因此不受影响

**根因**：`chartTimeMode` 是列表请求的隐式依赖，但请求触发条件未声明该依赖，筛选变化不会重新请求。直接原因是未触发请求，根本原因是依赖未显式纳入监听。

## 3. 影响面与回归清单

- 直接改动：`src/views/alarm/list/index.vue`
- 调用方：`chartTimeMode` 在列表页与看板页使用；看板页已正确监听，无需修改
- 相似实现：全量搜索 `chartTimeMode`，共 2 处使用，另一处为图表，行为正常
- 数据兼容：无接口字段变化，旧数据无需迁移
- 风险：低；仅调整请求触发条件
- 回滚：回退单文件即可

回归清单：

1. 切换维度后列表重新请求
2. 在第 2 页切换维度，分页回到第 1 页
3. 初次进入列表只请求一次
4. 图表切换行为不受影响
5. 快速连续切换时仅渲染最后一次响应（项目已有 requestId 守卫）

## 4. 最小修复

```diff
--- a/src/views/alarm/list/index.vue
+++ b/src/views/alarm/list/index.vue
@@
-watch(pageNum, fetchList)
+watch(chartTimeMode, () => {
+  pageNum.value = 1
+  fetchList()
+})
+
+watch(pageNum, fetchList)
```

说明：

- 单独监听 `chartTimeMode`，避免 `watch([pageNum, chartTimeMode])` 在仅翻页时误触发重置
- 切换维度显式重置 `pageNum=1`，与筛选类交互的既有行为一致
- 不改请求封装、不调整图表逻辑、不重构列表组件

## 5. 回归验证

| 用例 | 操作 | 预期结果 | 实际结果 | 结论 |
| --- | --- | --- | --- | --- |
| 复现用例 | 1D 切 H_1D | 出现 `chartTimeMode=H_1D`、`pageNum=1` 请求；首条时间变为 `2026-12-11 01:00` | 请求与数据均符合预期 | 符合预期 |
| 分页重置 | 翻到第 2 页后切换 | `pageNum` 回到 1，请求参数为 1 | 回到 1 | 符合预期 |
| 初始加载 | 首次进入列表 | 仅 1 次 `chartTimeMode=1D` 请求 | 仅 1 次 | 符合预期 |
| 图表联动 | 切换维度 | 图表仍按新维度刷新 | 图表正常 | 符合预期 |
| 快速切换 | 连续切换 3 次 | 仅最后一次响应渲染，无旧数据回填 | 仅最后一次生效 | 符合预期 |

检查命令识别（示例项目）：

```text
包管理器：pnpm（存在 pnpm-lock.yaml）
package.json scripts：
  lint       = eslint . --ext .vue,.ts
  type-check = vue-tsc --noEmit
```

实跑结果：

```text
pnpm lint       → 0 error / 0 warning
pnpm type-check → 0 error
```

## 6. 交付

- 根因：列表请求只监听 `pageNum`，未声明 `chartTimeMode` 依赖
- 改动：单文件，新增 `chartTimeMode` 监听并重置分页
- 验证：复现用例与 4 项回归已实跑；无未覆盖项
- 遗留：无；搜索到的另一处 `chartTimeMode` 使用（看板）行为正常，非本提交引入

提交信息：

```text
【变更内容】：【DC】【告警】修复切换 chartTimeMode 后列表不刷新的问题

变更：
- 切换 chartTimeMode 后列表仍显示旧数据
  → 列表请求仅监听 pageNum，未监听 chartTimeMode
  → 监听 chartTimeMode，切换时重置 pageNum=1 并重新请求
验证：
- 切换 H_1D 后出现 chartTimeMode=H_1D、pageNum=1 的请求
- 列表首条时间由 2026-12-11 00:00 变为 2026-12-11 01:00
- 第 2 页切换后 pageNum 回到 1
- 初始加载仅 1 次 chartTimeMode=1D 请求
结论：切换、分页重置与初始加载已实跑复测；图表刷新未受影响
检查：
- pnpm lint 0 error / 0 warning
- pnpm format:check 无差异
- 无遗留问题
```

## 7. 评审迭代

> 评审意见修改与 push 流程见 `commit-convention/examples/commit-walkthrough.md`。
