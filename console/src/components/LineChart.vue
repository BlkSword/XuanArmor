<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { fmtCompact } from '../utils/format'

interface Series { name: string; color: string; data: number[] }
const props = defineProps<{
  series: Series[]
  labels: string[]
  height?: number
  /** 固定 Y 轴上限（百分比图用 100）；不传则按数据取整。 */
  max?: number
  /** 竖线标注（例如「攻击开始 19:12」）；index 为数据点下标。 */
  marker?: { index: number; label: string } | null
  /** 面积渐变填充（默认开）。 */
  area?: boolean
}>()

const W = 1000
const PAD = 4
const H = computed(() => props.height ?? 200)
const count = computed(() => Math.max(2, props.series[0]?.data.length || 2))
/** 渐变 id 必须全局唯一：一个页面可能同时有 4 张图。 */
const uid = 'lc' + Math.random().toString(36).slice(2, 8)

/* ------------------------------------------------------------------
 * 渲染抽稀 + 平滑（v4.1）
 *
 * 10s 采样在低流量下只有个位数 pps 的整数抖动（7↔10），原始 345 个点直接连成
 * 折线时每个点都在反向，屏幕上是「密集的横线」。这里分三步处理，工具提示始终
 * 显示原始值，不改变数据语义：
 *   1) 按桶聚合（均值为主，同时保留桶内 min/max 供包络带使用），点密度降到
 *      2.2 个/百像素左右，肉眼不可分辨的抖动先被平均掉；
 *   2) 自适应平滑（3 点 1-2-1 加权，反向率越高遍数越多），单点毛刺变成缓坡；
 *   3) 单调三次贝塞尔连线，端点不过冲，画出来是顺滑曲线而不是锯齿。
 * 桶内 min/max 画成极淡的包络带：真实尖峰（攻击突发）即使在均值线上被压平，
 * 也能在带上看到，不会把攻击"平滑没了"。
 * ------------------------------------------------------------------ */
const TARGET_POINTS = 220

interface Frame { smooth: number[]; hi: number[]; lo: number[]; n: number }

function bucketize(data: number[]): Frame {
  const n = data.length
  if (n <= 3) return { smooth: data.slice(), hi: data.slice(), lo: data.slice(), n }
  const buckets = Math.min(TARGET_POINTS, n)
  const step = n / buckets
  const mid: number[] = []
  const hi: number[] = []
  const lo: number[] = []
  for (let b = 0; b < buckets; b++) {
    const start = Math.floor(b * step)
    const end = Math.min(n, Math.max(start + 1, Math.floor((b + 1) * step)))
    let sum = 0
    let mx = -Infinity
    let mn = Infinity
    for (let i = start; i < end; i++) {
      const v = data[i]
      sum += v
      if (v > mx) mx = v
      if (v < mn) mn = v
    }
    mid.push(sum / (end - start))
    hi.push(mx)
    lo.push(mn)
  }
  return { smooth: mid, hi, lo, n: buckets }
}

/** 3 点 1-2-1 平滑；边界保持原值，不做回绕。 */
function smoothPass(a: number[]): number[] {
  if (a.length < 3) return a.slice()
  const out = a.slice()
  for (let i = 1; i < a.length - 1; i++) out[i] = (a[i - 1] + 2 * a[i] + a[i + 1]) / 4
  return out
}

/** 相邻方向反转比例：0 = 单调，1 = 每个点都反向（最抖）。 */
function reversalRatio(a: number[]): number {
  let rev = 0
  let prev = 0
  let moves = 0
  for (let i = 1; i < a.length; i++) {
    const s = Math.sign(a[i] - a[i - 1])
    if (!s) continue
    moves++
    if (prev && s !== prev) rev++
    prev = s
  }
  return moves ? rev / moves : 0
}

const frames = computed<Frame[]>(() =>
  props.series.map((s) => {
    const f = bucketize(s.data)
    // 点太少时不做平滑，否则会把真实转折抹平
    if (f.n < 12) return f
    // 迭代到「反向率 ≤ 0.3」为止（最多 3 遍）：平稳数据不动，低幅抖动被压成缓坡。
    // 攻击突发通常横跨多个桶，几遍 1-2-1 平滑不会把它抹掉，真正的单桶峰值由包络带保留。
    let values = f.smooth
    for (let p = 0; p < 3 && values.length >= 24 && reversalRatio(values) > 0.3; p++) {
      values = smoothPass(values)
    }
    return { ...f, smooth: values }
  }),
)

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
  const p = peak.value
  // 低量级（≤20）时把上限凑成 4 的倍数：4 等分刻度全是整数，峰值也不再顶着画布上沿
  if (p <= 20) return Math.max(4, Math.ceil(p / 4) * 4)
  return niceCeil(p * 1.04)
})
const yTicks = computed(() => {
  const step = max.value / 4
  const out: number[] = []
  for (let i = 4; i >= 0; i--) out.push(step * i)
  return out
})
function tickLabel(v: number): string {
  // 标尺刻度：大数用紧凑单位（K/M），小数保留一位，其余整数直接显示
  if (v >= 1000) {
    const c = fmtCompact(v)
    return c.value + c.unit
  }
  return Number.isInteger(v) ? String(v) : v.toFixed(1)
}

const y = (v: number) => H.value - PAD - (v / max.value) * (H.value - PAD * 2)
const clampY = (v: number) => Math.min(H.value - PAD, Math.max(PAD, v))
const plotW = computed(() => W - PAD * 2)
const xOf = (i: number, n: number) => PAD + (n <= 1 ? 0 : (i / (n - 1)) * plotW.value)

/** 单调三次贝塞尔：Catmull-Rom 切线取相邻两点差分的一半，端点切线取单侧。 */
function curvePath(values: number[]): string {
  const n = values.length
  if (!n) return ''
  const pts = values.map((v, i) => [xOf(i, n), clampY(y(v))] as [number, number])
  if (n === 1) return `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`
  let d = `M${pts[0][0].toFixed(1)},${pts[0][1].toFixed(1)}`
  for (let i = 0; i < n - 1; i++) {
    const p0 = pts[i - 1] ?? pts[i]
    const p1 = pts[i]
    const p2 = pts[i + 1]
    const p3 = pts[i + 2] ?? p2
    // k 控制在 1/6 左右：曲率足够顺滑，又不会在尖峰处过冲
    const c1x = p1[0] + (p2[0] - p0[0]) / 6
    const c1y = clampY(p1[1] + (p2[1] - p0[1]) / 6)
    const c2x = p2[0] - (p3[0] - p1[0]) / 6
    const c2y = clampY(p2[1] - (p3[1] - p1[1]) / 6)
    d += `C${c1x.toFixed(1)},${c1y.toFixed(1)} ${c2x.toFixed(1)},${c2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`
  }
  return d
}
function areaPath(values: number[]): string {
  const path = curvePath(values)
  if (!path) return ''
  const n = values.length
  return `${path}L${(PAD + plotW.value).toFixed(1)},${H.value - PAD}L${PAD},${H.value - PAD}Z`
}
/** 包络带（桶内 min..max）：只在波动确实存在时画，避免给平稳曲线加噪。 */
function bandPath(f: Frame): string {
  const n = f.n
  if (n < 2) return ''
  const span = Math.max(...f.hi) - Math.min(...f.lo)
  if (span <= 0 || span < (max.value || 1) * 0.015) return ''
  const top = f.hi.map((v, i) => `${xOf(i, n).toFixed(1)},${clampY(y(v)).toFixed(1)}`)
  const bottom = f.lo.map((v, i) => `${xOf(i, n).toFixed(1)},${clampY(y(v)).toFixed(1)}`).reverse()
  return `M${top.join('L')}L${bottom.join('L')}Z`
}
/** 悬停圆点落在平滑曲线上（工具提示仍显示该点的原始值）。 */
function dotY(f: Frame | undefined, rawIndex: number): number {
  if (!f || !f.n) return 0
  const t = count.value <= 1 ? 0 : rawIndex / (count.value - 1)
  const i = Math.min(f.n - 1, Math.max(0, Math.round(t * (f.n - 1))))
  return clampY(y(f.smooth[i] ?? 0))
}

/* 悬停十字线 + 数值气泡 */
const hover = defineModel<number | null>('hover', { default: null })
const plotEl = ref<HTMLElement | null>(null)
const tipW = ref(150)
const tipEl = ref<HTMLElement | null>(null)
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
const hoverX = computed(() => (hover.value == null ? 0 : xOf(hover.value, count.value)))
const hoverPct = computed(() => (hoverX.value / W) * 100)
/** 气泡夹在绘图区内：靠边时不再居中，避免溢出卡片。 */
const tipBoxStyle = computed(() => {
  if (hover.value == null) return {}
  const rect = plotEl.value?.getBoundingClientRect()
  const w = rect?.width || 0
  const half = tipW.value / 2
  const px = (hoverPct.value / 100) * w
  const left = Math.max(half + 2, Math.min(Math.max(half + 2, w - half - 2), px))
  return { left: left + 'px', transform: 'translateX(-50%)' } as Record<string, string>
})
watch(hover, async () => {
  await nextTick()
  tipW.value = tipEl.value?.offsetWidth || 150
})

const markerPct = computed(() => {
  const m = props.marker
  if (!m || m.index < 0 || m.index >= count.value) return null
  return (xOf(m.index, count.value) / W) * 100
})
const markerFlip = computed(() => markerPct.value != null && markerPct.value > 72)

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
      <span v-for="(t, i) in yTicks" :key="i">{{ tickLabel(t) }}</span>
    </div>
    <div ref="plotEl" class="chart-plot">
      <svg
        class="chart" :viewBox="`0 0 ${W} ${H}`" :style="{ height: H + 'px' }" preserveAspectRatio="none"
        @mousemove="onMove" @mouseleave="hover = null"
      >
        <defs>
          <linearGradient v-for="(s, i) in props.series" :id="`${uid}-${i}`" :key="'g' + i" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" :style="{ stopColor: s.color, stopOpacity: 0.26 }" />
            <stop offset="1" :style="{ stopColor: s.color, stopOpacity: 0 }" />
          </linearGradient>
        </defs>
        <g v-for="(t, i) in yTicks" :key="'g' + i">
          <line
            x1="0" :x2="W" :y1="y(t)" :y2="y(t)"
            stroke="var(--grid-line)" stroke-width="1" stroke-dasharray="2 4" vector-effect="non-scaling-stroke"
          />
        </g>
        <template v-if="props.area !== false">
          <path
            v-for="(s, i) in props.series" v-show="s.data.length" :key="'a' + s.name"
            :d="areaPath(frames[i]?.smooth ?? [])" :fill="`url(#${uid}-${i})`"
          />
        </template>
        <path
          v-for="(s, i) in props.series" v-show="s.data.length" :key="'b' + s.name"
          :d="bandPath(frames[i])" :fill="s.color" fill-opacity="0.10" stroke="none"
        />
        <path
          v-for="(s, i) in props.series" :key="'l' + s.name"
          :d="curvePath(frames[i]?.smooth ?? [])" fill="none" :stroke="s.color"
          stroke-width="1.6" vector-effect="non-scaling-stroke" stroke-linejoin="round" stroke-linecap="round"
        />
        <line
          v-if="hover != null"
          :x1="hoverX" :x2="hoverX" y1="0" :y2="H"
          stroke="var(--border-strong)" stroke-width="1" stroke-dasharray="3 3"
          vector-effect="non-scaling-stroke"
        />
      </svg>

      <!-- 悬停点用 HTML 画：SVG 是非等比缩放，圆会被压成椭圆 -->
      <template v-if="hover != null">
        <i
          v-for="(s, i) in props.series" :key="'d' + s.name"
          class="chart-dot"
          :style="{ left: hoverPct + '%', top: dotY(frames[i], hover) + 'px', background: s.color }"
        ></i>
      </template>

      <div v-if="markerPct != null" class="chart-marker" :class="{ flip: markerFlip }" :style="{ left: markerPct + '%' }">
        <span>{{ props.marker?.label }}</span>
      </div>

      <div v-if="hover != null" ref="tipEl" class="chart-tip" :style="tipBoxStyle">
        <div class="tt-time">{{ hoverLabel }}</div>
        <div v-for="s in props.series" :key="'t' + s.name" class="tt-row">
          <i :style="{ background: s.color }"></i>
          <span>{{ s.name }}</span>
          <b>{{ (s.data[hover] ?? 0).toLocaleString() }}</b>
        </div>
      </div>
    </div>
    <div class="chart-xlabels">
      <span v-for="(l, i) in axisLabels" :key="i">{{ l }}</span>
    </div>
  </div>
</template>
