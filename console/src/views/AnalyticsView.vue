<script setup lang="ts">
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

/**
 * 分析（回看）——实时流只能看「现在」，这一页回答「过去这段发生了什么」。
 *
 * 关键设计（v0.5.6）：图表按**请求的窗口**固定分桶，而不是按「有数据的点」自适应。
 * 否则 1h/6h/24h 在数据只有 20 分钟时会长得一模一样，切换范围看起来没反应。
 * 现在：窗口 24h 就是 24 小时的横轴，有数据的部分落在右侧，空档留白。
 */

const REASON_KEYS = [
  'blacklist_blocked', 'rate_limited', 'syn_flood_blocked', 'l7_blocked',
  'adaptive_blocked', 'udp_flood_blocked', 'icmp_flood_blocked', 'geoip_blocked',
  'port_rate_blocked', 'fragment_blocked', 'conn_track_blocked', 'tcp_rst_sent',
] as const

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
const REASON_COLORS: Record<string, string> = {
  blacklist_blocked: 'var(--danger)',
  rate_limited: 'var(--warn)',
  syn_flood_blocked: 'var(--violet)',
  l7_blocked: 'var(--accent)',
  adaptive_blocked: 'var(--ok)',
  udp_flood_blocked: 'var(--text-2)',
  icmp_flood_blocked: 'var(--text-3)',
  geoip_blocked: 'var(--warn)',
  port_rate_blocked: 'var(--warn)',
  fragment_blocked: 'var(--text-3)',
  conn_track_blocked: 'var(--text-2)',
  tcp_rst_sent: 'var(--violet)',
}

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
const hasReasons = computed(() => points.value.some((p) => Object.values(p.reasons).some((v) => v > 0)))

const reasonTotals = computed<BarItem[]>(() =>
  REASON_KEYS.map((key) => ({
    label: REASON_LABELS[key],
    value: points.value.reduce((sum, p) => sum + (p.reasons[key] ?? 0), 0),
    tone: (key === 'blacklist_blocked' ? 'danger' : key === 'rate_limited' ? 'warn' : key === 'l7_blocked' ? 'accent' : 'muted') as BarItem['tone'],
  }))
    .filter((x) => x.value > 0)
    .sort((a, b) => b.value - a.value),
)

/** 原因曲线取窗口内最多的 5 类，画「占区间拦截总量的百分比」。 */
const reasonSeries = computed(() => {
  const tops = reasonTotals.value.slice(0, 5)
  if (!tops.length) return []
  const keys = REASON_KEYS.filter((k) => tops.some((t) => t.label === REASON_LABELS[k]))
  const totals = points.value.map((p) => keys.reduce((s, k) => s + (p.reasons[k] ?? 0), 0))
  return keys.map((k) => ({
    name: REASON_LABELS[k],
    color: REASON_COLORS[k],
    data: points.value.map((p, i) => (totals[i] > 0 ? Math.round(((p.reasons[k] ?? 0) / totals[i]) * 1000) / 10 : 0)),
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
  const byReason = reasonTotals.value.reduce((a, b) => a + b.value, 0)
  return {
    passed,
    blocked: byReason,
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

function exportCsv() {
  if (!points.value.length) {
    toast('没有可导出的数据', '当前窗口内无采样点', 'warn')
    return
  }
  const head = ['bucket_start', 'pps', 'dps', 'drop_rate_pct', ...REASON_KEYS].join(',')
  const rows = points.value.map((p) => {
    const total = p.pps + p.dps
    const rate = total > 0 ? ((p.dps / total) * 100).toFixed(1) : '0'
    return [new Date(p.t).toISOString(), Math.round(p.pps), Math.round(p.dps), rate,
      ...REASON_KEYS.map((k) => p.reasons[k] ?? 0)].join(',')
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
  <div class="page">
    <div class="page-head">
      <div class="page-title">分析</div>
      <div class="page-meta">
        窗口 <span class="mono">{{ windowLabel }}</span> · 每桶
        <span class="mono">{{ slotSeconds }}s</span> · <span class="mono">{{ spanLabel }}</span>
      </div>
      <div class="page-actions">
        <TimeRange />
        <div class="segmented">
          <button
            v-for="r in LONG_RANGES" :key="r.hours"
            :class="{ active: longHours === r.hours }"
            @click="longHours = longHours === r.hours ? 0 : r.hours"
          >{{ r.label }}</button>
        </div>
        <button class="btn btn-sm" :disabled="loading" @click="load">{{ loading ? '加载中…' : '刷新' }}</button>
        <button class="btn btn-sm" @click="exportCsv">导出 CSV</button>
      </div>
    </div>

    <div class="kpis">
      <KpiCard label="窗口通过" :value="Math.round(totals.passed)" foot="按桶积分" />
      <KpiCard label="窗口拦截" :value="totals.blocked" tone="danger" foot="逐原因累计差分" />
      <KpiCard label="拦截率" :value="totals.rate.toFixed(1) + '%'" format="raw" :tone="totals.rate > 50 ? 'danger' : 'default'" foot="丢弃 / 总流量" />
      <KpiCard label="峰值 DPS" :value="Math.round(totals.peakDps)" tone="warn" foot="单桶最高" />
      <KpiCard label="峰值通过 PPS" :value="Math.round(totals.peakPps)" foot="单桶最高" />
    </div>

    <PanelCard title="流量与拦截" :sub="windowLabel + ' · 每桶 ' + slotSeconds + 's'">
      <LineChart :series="[
        { name: '通过 PPS', color: 'var(--accent)', data: ppsData },
        { name: '丢弃 DPS', color: 'var(--danger)', data: dpsData },
      ]" :labels="labels" :height="150" />
    </PanelCard>

    <div class="grid grid-2">
      <PanelCard title="拦截率趋势" sub="丢弃占该区间总流量的比例">
        <LineChart :series="[{ name: '拦截率 %', color: 'var(--warn)', data: dropRate }]" :labels="labels" :height="104" :max="100" />
      </PanelCard>
      <PanelCard title="窗口原因合计" sub="同一窗口内的绝对量">
        <BarList :items="reasonTotals" />
      </PanelCard>
    </div>

    <PanelCard title="拦截原因构成" sub="各原因的区间增量占比（%）">
      <LineChart v-if="hasReasons" :series="reasonSeries" :labels="labels" :height="120" :max="100" />
      <div v-else class="muted" style="font-size: 11.5px; padding: 6px 0">
        当前窗口内没有逐原因计数（mock 或旧版本后端）。
      </div>
    </PanelCard>

    <div class="grid grid-main-side">
      <PanelCard title="事件来源 TOP" sub="服务端窗口内最近事件（最多 1000 条）" flush>
        <div class="table-wrap">
          <table class="dt">
            <thead><tr><th style="width: 40px">#</th><th>源地址</th><th class="col-num">事件数</th><th class="col-actions">操作</th></tr></thead>
            <tbody>
              <tr v-for="([ip, count], i) in topSources" :key="ip">
                <td class="muted mono">{{ i + 1 }}</td>
                <td><IpLink :ip="ip" :count="count" /></td>
                <td class="col-num mono">{{ count }}</td>
                <td class="col-actions">
                  <div class="row-actions"><button class="btn btn-sm" @click="openDrawer('IP 详情', 'ip', { ip, count })">详情</button></div>
                </td>
              </tr>
              <tr v-if="!topSources.length"><td colspan="4" class="empty"><div class="title">窗口内没有事件</div>此时间范围内未记录到 DROP / PASS 事件</td></tr>
            </tbody>
          </table>
        </div>
      </PanelCard>
      <div class="col">
        <PanelCard title="命中规则" sub="事件构成"><BarList :items="topRules" /></PanelCard>
        <PanelCard title="被攻击端口" sub="事件构成"><BarList :items="topPorts" /></PanelCard>
      </div>
    </div>
  </div>
</template>
