# 案例：告警统计看板新增 chartTimeMode 切换

> 示例基于假设的 Vue 3 + TypeScript 项目结构，仅演示 `requirement-implementation` 的执行方式；实际项目以自身目录、组件库与请求封装为准。
>
> **当前项目适配**：`wap-sdwan` 是 Vue 2 + Vant + JavaScript。本文代码用于演示流程，实际实现按 Options API 映射：`ref → data`、`watch(immediate) → created / watch`、`defineProps → props + validator`、TS 类型 → JSDoc。

## 0. 输入

用户提出：

> 告警统计看板现在只有 1D，请增加 H_1D 维度切换，切换后图表要刷新；默认 1D；无数据展示“暂无数据”。

**需求背景**：值班需要按 1D / H_1D 查看告警趋势，当前看板仅支持 1D；需求来源 RDC:MSR-87001。

## 1. 需求拆解

| 需求点 | 验收标准（写死） | 待确认 |
| --- | --- | --- |
| 维度切换控件 | 默认选中 1D；选项为 1D、H_1D；点击后选中态跟随切换 | 控件形态：分段按钮还是下拉 |
| 请求参数 | 默认请求 `chartTimeMode=1D`；切换后请求 `chartTimeMode=H_1D` | 接口是否已支持 H_1D |
| 图表数据 | `1D` 返回 24 个点；`H_1D` 返回 48 个点 | 返回结构是否仍为 `points` 数组 |
| 空态 | 接口返回空数组时展示“暂无数据” | 文案是否走 i18n |
| 异常 | 接口失败展示错误信息与重试入口 | 是否复用全局错误提示 |

**DoR 检查**：接口契约未确认、控件形态未确定 → 先提问，不直接开工。

向用户确认后得到：接口已支持 H_1D，返回结构不变；控件采用分段按钮；文案走 i18n。

## 2. 现状勘察

```text
项目：Vue 3 + TypeScript + Element Plus + Axios
参照：src/views/alarm/dashboard/index.vue
请求封装：src/api/request.ts（统一错误拦截）
图表组件：src/components/BaseLineChart.vue
i18n：src/locales/zh-CN.ts、src/locales/en-US.ts
可用命令：package.json scripts 中的 lint、type-check、build（包管理器 pnpm）
测试设施：未配置单测，本次采用手工回归
```

结论：看板已有基础图表与请求；`chartTimeMode` 类型尚未定义；无现成分段控件，但项目内有可参照的按钮组样式。

## 3. 方案与影响面

- **新增**：`ChartTimeMode` 类型、`TimeModeSwitch` 组件
- **复用**：`request` 封装、`BaseLineChart`、现有按钮组样式与 i18n 机制
- **数据流**：切换控件 → `chartTimeMode` 状态 → `watch` 触发 `getAlarmStats` → 图表渲染
- **改动文件**（6 个，达到确认门槛，已与用户对齐）：
  1. `src/api/alarm.ts`：请求参数与返回类型
  2. `src/types/alarm.ts`：`ChartTimeMode` 类型
  3. `src/views/alarm/dashboard/components/TimeModeSwitch.vue`：切换控件
  4. `src/views/alarm/dashboard/index.vue`：状态、请求、四态渲染
  5. `src/locales/zh-CN.ts`：文案
  6. `src/locales/en-US.ts`：文案

## 4. 实现

### 4.1 类型与接口层

```ts
// src/types/alarm.ts
export type ChartTimeMode = '1D' | 'H_1D'
```

```ts
// src/api/alarm.ts
import request from '@/api/request'
import type { ChartTimeMode } from '@/types/alarm'

export interface AlarmStatsParams {
  chartTimeMode: ChartTimeMode
  pageNum: number
  pageSize: number
}

export interface AlarmStatsPoint {
  time: string
  value: number
}

export interface AlarmStatsResponse {
  points: AlarmStatsPoint[]
  total: number
}

export function getAlarmStats(params: AlarmStatsParams) {
  return request.get<AlarmStatsResponse>('/alarm/stats', { params })
}
```

### 4.2 切换控件

```vue
<!-- src/views/alarm/dashboard/components/TimeModeSwitch.vue -->
<script setup lang="ts">
import type { ChartTimeMode } from '@/types/alarm'

defineProps<{
  modelValue: ChartTimeMode
  disabled?: boolean
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', value: ChartTimeMode): void
}>()

const options: Array<{ label: string; value: ChartTimeMode }> = [
  { label: '1D', value: '1D' },
  { label: 'H_1D', value: 'H_1D' },
]
</script>

<template>
  <div class="time-mode-switch" role="group" aria-label="时间维度">
    <button
      v-for="option in options"
      :key="option.value"
      type="button"
      class="time-mode-switch__item"
      :class="{ 'is-active': option.value === modelValue }"
      :aria-pressed="option.value === modelValue"
      :disabled="disabled"
      @click="emit('update:modelValue', option.value)"
    >
      {{ option.label }}
    </button>
  </div>
</template>
```

### 4.3 看板接入

```vue
<!-- src/views/alarm/dashboard/index.vue -->
<script setup lang="ts">
import { onBeforeUnmount, ref, watch } from 'vue'
import { getAlarmStats, type AlarmStatsResponse } from '@/api/alarm'
import type { ChartTimeMode } from '@/types/alarm'
import TimeModeSwitch from './components/TimeModeSwitch.vue'
import BaseLineChart from '@/components/BaseLineChart.vue'

const chartTimeMode = ref<ChartTimeMode>('1D')
const pageNum = ref(1)
const pageSize = 20
const loading = ref(false)
const error = ref<string | null>(null)
const stats = ref<AlarmStatsResponse | null>(null)
let requestId = 0

async function fetchStats() {
  const current = ++requestId
  loading.value = true
  error.value = null
  try {
    const res = await getAlarmStats({
      chartTimeMode: chartTimeMode.value,
      pageNum: pageNum.value,
      pageSize,
    })
    if (current !== requestId) return
    stats.value = res
  } catch (e) {
    if (current !== requestId) return
    error.value = e instanceof Error ? e.message : '请求失败'
  } finally {
    if (current === requestId) loading.value = false
  }
}

watch(
  chartTimeMode,
  () => {
    pageNum.value = 1
    fetchStats()
  },
  { immediate: true },
)

onBeforeUnmount(() => {
  requestId++
})
</script>

<template>
  <section class="alarm-dashboard">
    <TimeModeSwitch v-model="chartTimeMode" :disabled="loading" />

    <p v-if="loading" role="status">{{ $t('common.loading') }}</p>
    <div v-else-if="error" role="alert">
      {{ error }}
      <button type="button" @click="fetchStats">{{ $t('common.retry') }}</button>
    </div>
    <p v-else-if="!stats?.points.length">{{ $t('common.empty') }}</p>
    <BaseLineChart v-else :points="stats.points" />
  </section>
</template>
```

i18n 复用现有 `common.loading`、`common.retry`、`common.empty`，未新增硬编码文案。

## 5. 验收自测

| 用例 | 操作 | 预期结果 | 实际结果 | 结论 |
| --- | --- | --- | --- | --- |
| 默认维度 | 打开看板 | 选中 1D；请求 `chartTimeMode=1D`；图表 24 个点 | 选中 1D，请求参数与点数一致 | 符合预期 |
| 切换 H_1D | 点击 H_1D | 请求 `pageNum=1`、`chartTimeMode=H_1D`；图表 48 个点 | 参数与点数一致 | 符合预期 |
| 空态 | mock 返回 `points: []` | 展示“暂无数据”，不渲染图表 | 展示空态文案 | 符合预期 |
| 快速切换 | 连续点击 1D → H_1D → 1D | 仅最后一次响应渲染，无旧数据回填 | 仅最后一次生效 | 符合预期 |
| 失败重试 | mock 500 | 展示错误与重试按钮；点击重新请求 | 未搭建 mock 环境 | 未实跑，待复测 |

检查命令识别（示例项目）：

```text
包管理器：pnpm（存在 pnpm-lock.yaml）
package.json scripts：
  lint         = eslint . --ext .vue,.ts
  format:check = prettier --check .
  type-check   = vue-tsc --noEmit
  build        = vite build
```

实跑结果：

```text
pnpm lint         → 0 error / 0 warning
pnpm format:check → All matched files use Prettier code style!
pnpm type-check   → 0 error
pnpm build        → 成功
```

## 6. 交付

- 改动文件：见第 3 节 6 个文件
- 验证：默认维度、切换、空态、快速切换已实跑；失败重试待复测
- 风险：`H_1D` 依赖后端返回 48 点，若后端调整为其他粒度需同步验收值
- 遗留：失败重试无 mock 环境，非本次改动引入

提交信息：

```text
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
```

> 提交、pull、push 与评审迭代流程见 `commit-convention/examples/commit-walkthrough.md`。
