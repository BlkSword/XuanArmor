<script setup lang="ts">
import { computed } from 'vue'
import { fmtCompact } from '../utils/format'

interface Series { name: string; color: string; data: number[] }
const props = defineProps<{
  series: Series[]
  labels: string[]
  height?: number
  /** 固定 Y 轴上限（百分比图用 100）；不传则按数据取整。 */
  max?: number
}>()

const W = 1000
const PAD = 4
const H = computed(() => props.height ?? 200)
const count = computed(() => Math.max(2, props.series[0]?.data.length || 2))

const peak = computed(() => {
  let max = 0
  for (const s of props.series) for (const v of s.data) if (v > max) max = v
  return max
})
/** 取整到 1/2/5×10^k 的「好看的」上限，避免把 100% 画成四分之一格。 */
function niceCeil(v: number): number {
  if (!Number.isFinite(v) || v <= 0) return 1
  const exp = Math.floor(Math.log10(v))
  const base = Math.pow(10, exp)
  const n = v / base
  const mult = n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10
  return mult * base
}
const max = computed(() => {
  if (props.max !== undefined && props.max > 0) return props.max
  return niceCeil(peak.value)
})
const yTicks = computed(() => [max.value, max.value * 0.75, max.value * 0.5, max.value * 0.25, 0])

const x = (i: number) => PAD + (i / (count.value - 1)) * (W - PAD * 2)
const y = (v: number) => H.value - PAD - (v / max.value) * (H.value - PAD * 2)

function line(data: number[]) {
  // 空序列必须返回空串：否则 area() 会拼出 "L…Z" 这种没有 M 起点的非法路径，
  // 浏览器控制台会抛 "Expected moveto path command"，面积图整条丢失。
  if (data.length === 0) return ''
  const n = Math.max(1, data.length - 1)
  return data
    .map((v, i) => `${i ? 'L' : 'M'}${(PAD + (i / n) * (W - PAD * 2)).toFixed(1)},${y(v).toFixed(1)}`)
    .join('')
}
function area(data: number[]) {
  const path = line(data)
  if (!path) return ''
  return `${path}L${W - PAD},${H.value - PAD}L${PAD},${H.value - PAD}Z`
}

/* 悬停十字线 + 数值气泡 */
const hover = defineModel<number | null>('hover', { default: null })
function onMove(e: MouseEvent) {
  // 以 SVG 绘图区（排除左侧 Y 轴标签列）为基准，并换算到 viewBox 坐标，
  // 避免十字线与鼠标位置错位。
  const rect = (e.currentTarget as SVGElement).getBoundingClientRect()
  if (!rect.width) return
  const rel = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width))
  const svgX = rel * W
  const idx = Math.round(((svgX - PAD) / (W - PAD * 2)) * (count.value - 1))
  hover.value = Math.min(count.value - 1, Math.max(0, idx))
}
const hoverX = computed(() => (hover.value == null ? 0 : x(hover.value)))
const tipStyle = computed(() => {
  if (hover.value == null) return {}
  const pct = (hoverX.value / W) * 100
  return {
    left: `${pct}%`,
    transform: 'translateX(-50%)',
  } as Record<string, string>
})
/**
 * X 轴标签抽稀：24h 窗口有 720 个点，全渲染会糊成一条。
 * 每 step 个取一个，并对齐首尾；点位误差最多半个 step，对趋势图足够。
 */
const axisLabels = computed(() => {
  const all = props.labels
  const n = all.length
  if (n <= 6) return all
  const step = Math.ceil(n / 6)
  const out: string[] = []
  for (let i = 0; i < n; i += step) out.push(all[i])
  const last = all[n - 1]
  if (out[out.length - 1] !== last) out[out.length - 1] = last
  return out
})

const hoverLabel = computed(() => {
  if (hover.value == null) return ''
  const n = Math.max(1, props.labels.length - 1)
  const i = Math.round((hover.value / (count.value - 1)) * n)
  return props.labels[Math.min(n, i)] || ''
})
</script>

<template>
  <div class="chart-wrap">
    <div class="chart-ylabels">
      <span v-for="(t, i) in yTicks" :key="i">{{ fmtCompact(t).value }}{{ fmtCompact(t).unit }}</span>
    </div>
    <div class="chart-plot">
      <svg
        class="chart" :viewBox="`0 0 ${W} ${H}`" :style="{ height: H + 'px' }" preserveAspectRatio="none"
        @mousemove="onMove" @mouseleave="hover = null"
      >
      <g v-for="(t, i) in yTicks" :key="'g' + i">
        <line
          x1="0" :x2="W" :y1="y(t)" :y2="y(t)"
          stroke="var(--grid-line)" stroke-width="1" vector-effect="non-scaling-stroke"
        />
      </g>
      <path v-for="s in props.series" v-show="s.data.length" :key="'a' + s.name" :d="area(s.data)" :fill="s.color" opacity="0.06" />
      <path
        v-for="s in props.series" :key="'l' + s.name"
        :d="line(s.data)" fill="none" :stroke="s.color"
        stroke-width="1.5" vector-effect="non-scaling-stroke" stroke-linejoin="round"
      />
      <line
        v-if="hover != null"
        :x1="hoverX" :x2="hoverX" y1="0" :y2="H"
        stroke="var(--border-strong)" stroke-width="1" stroke-dasharray="3 3"
        vector-effect="non-scaling-stroke"
      />
      </svg>
      <div v-if="hover != null" class="chart-tip" :style="tipStyle">
        <div class="muted" style="margin-bottom: 3px">{{ hoverLabel }}</div>
        <div v-for="s in props.series" :key="'t' + s.name" class="tt-row">
          <i :style="{ background: s.color }"></i>
          <span class="muted">{{ s.name }}</span>
          <span class="mono" style="margin-left: auto">{{ (s.data[hover] ?? 0).toLocaleString() }}</span>
        </div>
      </div>
    </div>
    <div class="chart-xlabels">
      <span v-for="(l, i) in axisLabels" :key="i">{{ l }}</span>
    </div>
  </div>
</template>
