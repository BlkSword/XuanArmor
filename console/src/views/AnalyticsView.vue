<script setup lang="ts">
import '../styles/pages/analytics.css'
import { computed, onMounted, ref, watch } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import LineChart from '../components/LineChart.vue'
import BarList, { type BarItem } from '../components/BarList.vue'
import KpiCard from '../components/KpiCard.vue'
import IpLink from '../components/IpLink.vue'
import TimeRange from '../components/TimeRange.vue'
import { api } from '../api/client'
import { RANGE_LABEL, RANGE_SECONDS, range, toast } from '../stores/app'
import { openDrawer } from '../stores/ui'
import type { AttackEvent, SeriesPoint } from '../api/types'
import { fmtCompact } from '../utils/format'

/**
 * 分析（回看）——实时流只能看「现在」，这一页回答「过去这段发生了什么」。
 *
 * 关键设计（v0.5.6）：图表按**请求的窗口**固定分桶，而不是按「有数据的点」自适应。
 * 否则 1h/6h/24h 在数据只有 20 分钟时会长得一模一样，切换范围看起来没反应。
 * 现在：窗口 24h 就是 24 小时的横轴，有数据的部分落在右侧，空档留白。
 */

/**
 * 拦截原因（逐原因累计计数，区间增量 = 相邻两点相减）。
 * tcp_rst_sent 不在此列：它是「丢弃 TCP 包后回 RST」的应答数，不是独立的丢弃原因，
 * 混进构成里会重复计数；它只作为单独一列出现在 CSV 导出里。
 */
const REASON_KEYS = [
  'blacklist_blocked', 'rate_limited', 'syn_flood_blocked', 'l7_blocked',
  'adaptive_blocked', 'udp_flood_blocked', 'icmp_flood_blocked', 'geoip_blocked',
  'port_rate_blocked', 'fragment_blocked', 'conn_track_blocked',
] as const
const RST_KEY = 'tcp_rst_sent'

const REASON_LABELS: Record<string, string> = {
  blacklist_blocked: '黑名单',
  rate_limited: '速率限制',
  syn_flood_blocked: 'SYN Flood',
  l7_blocked: 'L7 指纹',
  adaptive_blocked: '自适应',
  udp_flood_blocked: 'UDP Flood',
  icmp_flood_blocked: 'ICMP Flood',
  geoip_blocked: 'GeoIP',
  port_rate_blocked: '端口聚合限速',
  fragment_blocked: '分片策略',
  conn_track_blocked: '连接跟踪',
  tcp_rst_sent: 'TCP RST',
}
/**
 * 原因曲线的分类色（v4）：红色只表示「被丢弃的量」，所以多条原因曲线统一走
 * var(--viz-3)…var(--viz-8) 这组分类色，按当前排名取色，保证同一张图里不撞色。
 */
const VIZ_CATEGORICAL = [
  'var(--viz-3)', 'var(--viz-4)', 'var(--viz-5)', 'var(--viz-6)', 'var(--viz-7)', 'var(--viz-8)',
]

const LONG_RANGES: { hours: number; label: string }[] = [
  { hours: 168, label: '7 天' },
  { hours: 720, label: '30 天' },
]
const longHours = ref(0)
const loading = ref(false)
const events = ref<AttackEvent[]>([])
/** 固定 120 个桶，横轴永远是完整窗口。 */
const BUCKETS = 120

interface FramePoint {
  t: number
  pps: number
  dps: number
  reasons: Record<string, number>
}
const points = ref<FramePoint[]>([])
/** 真实数据覆盖的时间跨度（毫秒），用于提示「窗口比数据长」。 */
const spanMs = ref(0)

const windowSeconds = computed(() =>
  longHours.value > 0 ? longHours.value * 3600 : RANGE_SECONDS[range.value],
)
const windowLabel = computed(() =>
  longHours.value ? (longHours.value === 168 ? '7 天' : '30 天') : RANGE_LABEL[range.value],
)
const slotSeconds = computed(() => Math.round(windowSeconds.value / BUCKETS))
const spanLabel = computed(() => {
  if (spanMs.value <= 0) return '窗口内无数据'
  const m = spanMs.value / 60000
  if (m < 60) return '实际覆盖 ' + Math.max(1, Math.round(m)) + ' 分钟'
  const h = m / 60
  if (h < 48) return '实际覆盖 ' + h.toFixed(1) + ' 小时'
  return '实际覆盖 ' + (h / 24).toFixed(1) + ' 天'
})

const hhmm = (ms: number) => {
  const d = new Date(ms)
  const p = (n: number) => String(n).padStart(2, '0')
  const h = d.getHours()
  const m = d.getMinutes()
  // 长窗口的桶落在整天边界，显示日期更直观
  if (windowSeconds.value >= 86400) return (d.getMonth() + 1) + '/' + d.getDate() + ' ' + p(h) + ':' + p(m)
  return p(h) + ':' + p(m)
}
const labels = computed(() => points.value.map((p) => hhmm(p.t)))
const ppsData = computed(() => points.value.map((p) => p.pps))
const dpsData = computed(() => points.value.map((p) => p.dps))
const dropRate = computed(() =>
  points.value.map((p) => {
    const total = p.pps + p.dps
    return total > 0 ? Math.round((p.dps / total) * 1000) / 10 : 0
  }),
)
const peakRate = computed(() => (dropRate.value.length ? Math.max(...dropRate.value) : 0))
const hasReasons = computed(() => points.value.some((p) => Object.values(p.reasons).some((v) => v > 0)))

const compact = (v: number) => {
  const c = fmtCompact(v)
  return c.value + c.unit
}

/** 流量与拦截：入站（通过）= 刃青、丢弃 = 朱砂，与总览同一套语义。 */
const trafficSeries = computed(() => [
  { name: '通过 PPS', color: 'var(--viz-pass)', data: ppsData.value },
  { name: '丢弃 DPS', color: 'var(--viz-drop)', data: dpsData.value },
])
/** 拦截率也是「被丢弃的量」，沿用朱砂。 */
const rateSeries = computed(() => [
  { name: '拦截率 %', color: 'var(--viz-drop)', data: dropRate.value },
])

const reasonTotals = computed<BarItem[]>(() =>
  REASON_KEYS.map((key) => ({
    label: REASON_LABELS[key],
    value: points.value.reduce((sum, p) => sum + (p.reasons[key] ?? 0), 0),
    // 单色横条（朱砂）+ 首项强调：颜色只表达「被丢弃的量」，不按原因上色
    tone: 'danger' as const,
  }))
    .filter((x) => x.value > 0)
    .sort((a, b) => b.value - a.value),
)
const reasonTotalSum = computed(() => reasonTotals.value.reduce((a, b) => a + b.value, 0))

/** 原因曲线取窗口内最多的 5 类，画「占区间拦截总量的百分比」。 */
const reasonSeries = computed(() => {
  const tops = reasonTotals.value.slice(0, 5)
  if (!tops.length) return []
  const keys = REASON_KEYS.filter((k) => tops.some((t) => t.label === REASON_LABELS[k]))
  const totals = points.value.map((p) => keys.reduce((s, k) => s + (p.reasons[k] ?? 0), 0))
  return keys.map((k, i) => ({
    name: REASON_LABELS[k],
    color: VIZ_CATEGORICAL[i % VIZ_CATEGORICAL.length],
    data: points.value.map((p, idx) => (totals[idx] > 0 ? Math.round(((p.reasons[k] ?? 0) / totals[idx]) * 1000) / 10 : 0)),
  }))
})

const totals = computed(() => {
  const step = slotSeconds.value
  let passed = 0
  let dropped = 0
  let peakDps = 0
  let peakPps = 0
  for (const p of points.value) {
    passed += p.pps * step
    dropped += p.dps * step
    if (p.dps > peakDps) peakDps = p.dps
    if (p.pps > peakPps) peakPps = p.pps
  }
  return {
    passed,
    // 与「拦截率」同源：都用 dps 积分，避免与逐原因合计（含未归因部分）互相打架
    blocked: dropped,
    rate: passed + dropped > 0 ? (dropped / (passed + dropped)) * 100 : 0,
    peakDps,
    peakPps,
  }
})

function buildFrame(raw: SeriesPoint[], seconds: number): { points: FramePoint[]; span: number } {
  const now = Date.now()
  const start = now - seconds * 1000
  const stepMs = (seconds * 1000) / BUCKETS
  const sums = Array.from({ length: BUCKETS }, () => ({ pps: 0, dps: 0, n: 0, reasons: {} as Record<string, number> }))
  let minT = 0
  let maxT = 0
  // 累计计数需要相邻两点相减得到区间增量，所以从第二个点开始
  for (let i = 1; i < raw.length; i++) {
    const cur = raw[i]
    const prev = raw[i - 1]
    if (cur.t < start) continue
    const idx = Math.min(BUCKETS - 1, Math.max(0, Math.floor((cur.t - start) / stepMs)))
    const slot = sums[idx]
    slot.pps += cur.pps
    slot.dps += cur.dps
    slot.n += 1
    for (const k of REASON_KEYS) {
      const delta = Math.max(0, (cur.reasons?.[k] ?? 0) - (prev.reasons?.[k] ?? 0))
      if (delta > 0) slot.reasons[k] = (slot.reasons[k] ?? 0) + delta
    }
    if (!minT) minT = cur.t
    maxT = cur.t
  }
  return {
    points: sums.map((s, i) => ({
      t: start + (i + 0.5) * stepMs,
      pps: s.n ? s.pps / s.n : 0,
      dps: s.n ? s.dps / s.n : 0,
      reasons: s.reasons,
    })),
    span: maxT > minT ? maxT - minT : 0,
  }
}

async function load() {
  loading.value = true
  try {
    const raw = longHours.value > 0
      ? await api.metricsRollup(longHours.value)
      : await api.series(windowSeconds.value)
    const ev = await api.attackEvents({ limit: 200 }).catch(() => null)
    events.value = ev?.items ?? []
    const built = buildFrame(raw, windowSeconds.value)
    points.value = built.points
    spanMs.value = built.span
  } finally {
    loading.value = false
  }
}

watch(range, () => {
  longHours.value = 0
  load()
})
watch(longHours, () => load())

function topOf<T extends string | number>(rows: AttackEvent[], pick: (e: AttackEvent) => T, limit = 6) {
  const map = new Map<T, number>()
  for (const e of rows) map.set(pick(e), (map.get(pick(e)) ?? 0) + 1)
  return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, limit)
}
const topRules = computed<BarItem[]>(() =>
  topOf(events.value, (e) => e.rule).map(([label, value]) => ({ label: String(label), value, tone: 'danger' as const })),
)
const topPorts = computed<BarItem[]>(() =>
  topOf(events.value, (e) => e.dst_port).map(([label, value]) => ({ label: ':' + label, value, tone: 'accent' as const })),
)
const topSources = computed(() => topOf(events.value, (e) => e.src_ip, 6))
const topSourceMax = computed(() => topSources.value[0]?.[1] || 1)
/** TOP 来源的补充列：主要命中规则 + 最近一次命中时间（都从同一批事件里聚合）。 */
const topSourceRows = computed(() => {
  const byIp = new Map<string, { count: number; last: number; rules: Map<string, number> }>()
  for (const e of events.value) {
    const cur = byIp.get(e.src_ip) ?? { count: 0, last: 0, rules: new Map<string, number>() }
    cur.count += 1
    if (e.timestamp_ns > cur.last) cur.last = e.timestamp_ns
    cur.rules.set(e.rule, (cur.rules.get(e.rule) ?? 0) + 1)
    byIp.set(e.src_ip, cur)
  }
  return [...byIp.entries()]
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 6)
    .map(([ip, v]) => ({
      ip,
      count: v.count,
      last: v.last,
      rule: [...v.rules.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? '—',
    }))
})

function exportCsv() {
  if (!points.value.length) {
    toast('没有可导出的数据', '当前窗口内无采样点', 'warn')
    return
  }
  const head = ['bucket_start', 'passed_pps', 'dropped_dps', 'drop_rate_pct', ...REASON_KEYS, RST_KEY].join(',')
  const rows = points.value.map((p) => {
    const total = p.pps + p.dps
    const rate = total > 0 ? ((p.dps / total) * 100).toFixed(1) : '0'
    return [new Date(p.t).toISOString(), Math.round(p.pps), Math.round(p.dps), rate,
      ...REASON_KEYS.map((k) => p.reasons[k] ?? 0), p.reasons[RST_KEY] ?? 0].join(',')
  })
  const blob = new Blob([[head, ...rows].join('\n')], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'xuanarmor-analysis-' + (longHours.value ? longHours.value + 'h' : range.value) + '.csv'
  a.click()
  URL.revokeObjectURL(url)
  toast('已导出 CSV', rows.length + ' 行 · ' + windowLabel.value, 'ok')
}

onMounted(load)
</script>

<template>
  <div class="page page-analytics">
    <div class="page-head">
      <div>
        <h1 class="page-title">分析</h1>
        <div class="page-meta">
          <span>回看窗口 <span class="mono">{{ windowLabel }}</span></span>
          <span>·</span>
          <span>每桶 <span class="mono">{{ slotSeconds }}s</span></span>
          <span>·</span>
          <span class="mono">{{ spanLabel }}</span>
          <span v-if="longHours" class="pill accent no-dot window-flag">长窗口 · 小时桶</span>
        </div>
      </div>
      <div class="page-actions">
        <TimeRange />
        <div class="segmented" role="group" aria-label="长窗口">
          <button
            v-for="r in LONG_RANGES" :key="r.hours" type="button"
            :class="{ active: longHours === r.hours }"
            :aria-pressed="longHours === r.hours"
            @click="longHours = longHours === r.hours ? 0 : r.hours"
          >{{ r.label }}</button>
        </div>
        <button class="btn btn-sm" type="button" :disabled="loading" @click="load">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.6-6.4" /><path d="M21 4v5h-5" /></svg>
          {{ loading ? '加载中…' : '刷新' }}
        </button>
        <button class="btn btn-sm" type="button" @click="exportCsv">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4v11" /><path d="m7.5 11 4.5 4.5 4.5-4.5" /><path d="M5 19h14" /></svg>
          导出 CSV
        </button>
      </div>
    </div>

    <div class="kpis">
      <KpiCard label="窗口通过" :value="Math.round(totals.passed)" :spark="ppsData" spark-color="var(--viz-pass)" foot="按桶积分" />
      <KpiCard label="窗口拦截" :value="Math.round(totals.blocked)" tone="danger" :spark="dpsData" spark-color="var(--viz-drop)" foot="按桶积分" />
      <KpiCard
        label="拦截率"
        :value="totals.rate.toFixed(1) + '%'"
        format="raw"
        :tone="totals.rate > 50 ? 'danger' : 'default'"
        :spark="dropRate"
        spark-color="var(--viz-drop)"
        foot="丢弃 / 总流量"
      />
      <KpiCard label="峰值 DPS" :value="Math.round(totals.peakDps)" tone="warn" :spark="dpsData" spark-color="var(--viz-drop)" foot="单桶最高" />
      <KpiCard label="峰值通过 PPS" :value="Math.round(totals.peakPps)" :spark="ppsData" spark-color="var(--viz-pass)" foot="单桶最高" />
    </div>

    <!-- 视觉重心：进来多少 / 挡掉多少 -->
    <PanelCard
      title="流量与拦截"
      :sub="windowLabel + ' · 每桶 ' + slotSeconds + 's'"
      :class="{ 'chart-switching': loading }"
    >
      <template #actions>
        <div class="legend">
          <span><i class="area" style="background: var(--viz-pass)"></i>通过 PPS</span>
          <span><i style="background: var(--viz-drop)"></i>丢弃 DPS</span>
        </div>
      </template>
      <LineChart :series="trafficSeries" :labels="labels" :height="200" />
    </PanelCard>

    <div class="grid grid-2">
      <PanelCard title="拦截率趋势" sub="丢弃占该区间总流量的比例" :class="{ 'chart-switching': loading }">
        <template #actions>
          <span class="pill danger no-dot">峰值 {{ peakRate.toFixed(1) }}%</span>
        </template>
        <LineChart :series="rateSeries" :labels="labels" :height="220" :max="100" />
      </PanelCard>

      <PanelCard title="拦截原因构成" :sub="'各原因区间增量 · 近 ' + windowLabel">
        <template #actions>
          <span class="pill no-dot" title="各原因区间增量之和；与「窗口拦截」的差额是没有归因到具体模块的丢弃">已归因 {{ compact(reasonTotalSum) }}</span>
        </template>
        <BarList v-if="reasonTotals.length" class="wide-label" :items="reasonTotals" pct :format="compact" />
        <div v-else class="empty chart-empty">
          <div class="glyph">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 20V4" /><path d="M4 20h16" /><path d="M8 16v-4" /><path d="M12 16V8" /><path d="M16 16v-6" /></svg>
          </div>
          <div class="title">窗口内没有拦截</div>
          <div>数据面未上报逐原因计数，或这段时间确实没有流量被丢弃</div>
        </div>
      </PanelCard>
    </div>

    <PanelCard title="原因曲线" sub="各原因占该区间拦截总量的比例（%）" :class="{ 'chart-switching': loading }">
      <template #actions>
        <span class="pill no-dot">{{ reasonSeries.length }} 类原因</span>
      </template>
      <template v-if="hasReasons && reasonSeries.length">
        <div class="legend reason-legend">
          <span v-for="s in reasonSeries" :key="s.name"><i :style="{ background: s.color }"></i>{{ s.name }}</span>
        </div>
        <LineChart :series="reasonSeries" :labels="labels" :height="150" :max="100" />
      </template>
      <div v-else class="empty chart-empty">
        <div class="glyph">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 17l5-6 4 4 4-8 5 6" /><path d="M3 21h18" /></svg>
        </div>
        <div class="title">当前窗口内没有逐原因计数</div>
        <div>mock 或旧版本后端不返回 reasons，换成真实后端或换一个有时间段的窗口再试</div>
      </div>
    </PanelCard>

    <div class="grid grid-main-side">
      <PanelCard title="事件来源 TOP" sub="服务端窗口内最近事件（最多 1000 条）" flush>
        <template #actions>
          <span class="pill no-dot">{{ events.length }} 条事件</span>
        </template>
        <div class="table-wrap">
          <table class="dt">
            <thead>
              <tr>
                <th style="width: 44px">#</th>
                <th>源地址</th>
                <th class="col-num">事件数</th>
                <th class="col-share">占比</th>
                <th class="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="([ip, count], i) in topSources" :key="ip">
                <td class="muted mono">{{ i + 1 }}</td>
                <td><IpLink :ip="ip" :count="count" /></td>
                <td class="col-num cell-main">{{ count.toLocaleString() }}</td>
                <td>
                  <span class="hbar-track share-track">
                    <span class="hbar-fill" :style="{ width: Math.max(2, (count / topSourceMax) * 100) + '%' }"></span>
                  </span>
                </td>
                <td class="col-actions">
                  <div class="row-actions">
                    <button class="btn btn-sm" type="button" @click="openDrawer('IP 详情', 'ip', { ip, count })">详情</button>
                  </div>
                </td>
              </tr>
              <tr v-if="!topSources.length">
                <td colspan="5">
                  <div class="empty">
                    <div class="glyph">
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
                    </div>
                    <div class="title">窗口内没有事件</div>
                    <div>此时间范围内未记录到 DROP / PASS 事件</div>
                  </div>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </PanelCard>

      <div class="col side-col">
        <PanelCard title="命中规则" sub="事件构成">
          <BarList :items="topRules" :format="compact" />
        </PanelCard>
        <PanelCard title="被攻击端口" sub="事件构成">
          <BarList :items="topPorts" :format="compact" />
        </PanelCard>
      </div>
    </div>
  </div>
</template>
