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
 * 数据来源全部是已有接口，不新增后端：
 *  - /api/metrics/series  24h 环形缓冲（10s 采样，按范围降采样），含逐原因累计计数
 *  - /api/attack-events   服务端窗口最近 1000 条（用于构成与 Top 榜）
 *  逐原因曲线用「相邻累计值相减」得到区间增量；后端降采样保留桶内最后一个累计值，
 *  所以差分在降采样后依然准确。
 */

const points = ref<SeriesPoint[]>([])
const events = ref<AttackEvent[]>([])
const loading = ref(false)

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

const hhmm = (ms: number) => {
  const d = new Date(ms)
  return String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0')
}
const labels = computed(() => points.value.map((p) => hhmm(p.t)))
const ppsData = computed(() => points.value.map((p) => p.pps))
const dpsData = computed(() => points.value.map((p) => p.dps))
/** 拦截率 = 丢弃 /（通过 + 丢弃），单位 %。 */
const dropRate = computed(() =>
  points.value.map((p) => {
    const total = p.pps + p.dps
    return total > 0 ? Math.round((p.dps / total) * 1000) / 10 : 0
  }),
)

/** 相邻两点的原因计数差值 = 该区间新增拦截数。 */
function reasonDelta(key: string): number[] {
  const out: number[] = []
  for (let i = 1; i < points.value.length; i++) {
    const cur = points.value[i].reasons?.[key] ?? 0
    const prev = points.value[i - 1].reasons?.[key] ?? 0
    out.push(Math.max(0, cur - prev))
  }
  return out
}
const hasReasons = computed(() => points.value.some((p) => p.reasons && Object.keys(p.reasons).length > 0))

const reasonTotals = computed<BarItem[]>(() =>
  Object.keys(REASON_LABELS)
    .map((key) => ({
      label: REASON_LABELS[key],
      value: reasonDelta(key).reduce((a, b) => a + b, 0),
      tone: (key === 'blacklist_blocked' ? 'danger' : key === 'rate_limited' ? 'warn' : key === 'l7_blocked' ? 'accent' : 'muted') as BarItem['tone'],
    }))
    .filter((x) => x.value > 0)
    .sort((a, b) => b.value - a.value),
)

/**
 * 原因构成曲线：取窗口内增量最大的 5 类，画"该区间内占拦截总量的百分比"。
 *
 * 画绝对量的话黑名单会比其他原因高一个量级，其余曲线全部贴着 0 看不见；
 * 占比曲线让 8 类原因在同一尺度上可比，绝对量放在右侧「窗口原因合计」里。
 */
const reasonSeries = computed(() => {
  const keys = Object.keys(REASON_LABELS)
  const tops = keys
    .map((key) => ({ key, total: reasonDelta(key).reduce((a, b) => a + b, 0) }))
    .filter((x) => x.total > 0)
    .sort((a, b) => b.total - a.total)
    .slice(0, 5)
  if (!tops.length) return []
  const deltas = new Map(tops.map(({ key }) => [key, reasonDelta(key)]))
  const totals = Array.from({ length: Math.max(0, points.value.length - 1) }, (_, i) =>
    tops.reduce((sum, { key }) => sum + (deltas.get(key)?.[i] ?? 0), 0),
  )
  return tops.map(({ key }) => {
    const data = deltas.get(key) ?? []
    const share = [0, ...data.map((v, i) => (totals[i] > 0 ? Math.round((v / totals[i]) * 1000) / 10 : 0))]
    return { name: REASON_LABELS[key], color: REASON_COLORS[key], data: share }
  })
})

/** 采样间隔（秒）：用首尾时间差 / 点数，降采样后每小时只有 60 个点也正确。 */
const intervalSec = computed(() => {
  if (points.value.length < 2) return 10
  return Math.max(1, (points.value[points.value.length - 1].t - points.value[0].t) / 1000 / (points.value.length - 1))
})

const windowTotals = computed(() => {
  let passed = 0
  let dropped = 0
  for (const p of points.value) {
    passed += p.pps * intervalSec.value
    dropped += p.dps * intervalSec.value
  }
  const byReason = reasonTotals.value.reduce((a, b) => a + b.value, 0)
  return {
    passed,
    dropped,
    // 有原因计数时以它为准（累计差分是精确值），否则退回速率积分估算
    blocked: byReason || dropped,
    rate: passed + dropped > 0 ? (dropped / (passed + dropped)) * 100 : 0,
    peakDps: Math.max(0, ...dpsData.value),
    peakPps: Math.max(0, ...ppsData.value),
  }
})

/** 事件构成（近 1000 条窗口内）：规则 / 端口 / 来源。 */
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
const topSources = computed(() => topOf(events.value, (e) => e.src_ip, 8))

async function load() {
  loading.value = true
  try {
    const [s, ev] = await Promise.all([
      longHours.value > 0 ? api.metricsRollup(longHours.value) : api.series(RANGE_SECONDS[range.value]),
      api.attackEvents({ limit: 200 }).catch(() => null),
    ])
    points.value = s
    events.value = ev?.items ?? []
  } finally {
    loading.value = false
  }
}

/** 长窗口（7d/30d）走小时 rollup；0 表示跟随全局短窗口。 */
const LONG_RANGES: { hours: number; label: string }[] = [
  { hours: 168, label: '7 天' },
  { hours: 720, label: '30 天' },
]
const longHours = ref(0)
const windowLabel = computed(() =>
  longHours.value ? (longHours.value === 168 ? '7 天' : '30 天') : RANGE_LABEL[range.value],
)
// 短窗口选择器改的是全局 store；长窗口在本地切换，两者互斥
watch(range, () => {
  longHours.value = 0
  load()
})
watch(longHours, () => load())

/** 导出当前窗口的时序与原因增量（前端生成，不额外请求后端）。 */
function exportCsv() {
  if (!points.value.length) {
    toast('没有可导出的数据', '当前窗口内无采样点', 'warn')
    return
  }
  const keys = Object.keys(REASON_LABELS)
  const head = ['time', 'pps', 'dps', 'drop_rate_pct', ...keys].join(',')
  const rows = points.value.map((p, i) => {
    const total = p.pps + p.dps
    const rate = total > 0 ? ((p.dps / total) * 100).toFixed(1) : '0'
    const deltas = keys.map((k) => {
      if (i === 0) return 0
      return Math.max(0, (p.reasons?.[k] ?? 0) - (points.value[i - 1].reasons?.[k] ?? 0))
    })
    return [new Date(p.t).toISOString(), p.pps, p.dps, rate, ...deltas].join(',')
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
        窗口 <span class="mono">{{ windowLabel }}</span> · 采样点
        <span class="mono">{{ points.length }}</span> · 间隔 <span class="mono">{{ Math.round(intervalSec) }}s</span>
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
      <KpiCard label="窗口通过" :value="Math.round(windowTotals.passed)" foot="积分估算" />
      <KpiCard label="窗口拦截" :value="windowTotals.blocked" tone="danger" :foot="hasReasons ? '逐原因累计差分' : '速率积分估算'" />
      <KpiCard label="拦截率" :value="windowTotals.rate.toFixed(1) + '%'" format="raw" :tone="windowTotals.rate > 50 ? 'danger' : 'default'" foot="丢弃 / 总流量" />
      <KpiCard label="峰值 DPS" :value="windowTotals.peakDps" tone="warn" foot="窗口内最高" />
      <KpiCard label="峰值通过 PPS" :value="windowTotals.peakPps" foot="窗口内最高" />
    </div>

    <PanelCard title="流量与拦截" :sub="'通过 / 丢弃速率 · ' + windowLabel + '窗口'">
      <LineChart :series="[
        { name: '通过 PPS', color: 'var(--accent)', data: ppsData },
        { name: '丢弃 DPS', color: 'var(--danger)', data: dpsData },
      ]" :labels="labels" :height="220" />
    </PanelCard>

    <PanelCard title="拦截率趋势" sub="丢弃占该区间总流量的比例">
      <LineChart :series="[{ name: '拦截率 %', color: 'var(--warn)', data: dropRate }]" :labels="labels" :height="140" />
    </PanelCard>

    <div class="grid grid-main-side">
      <PanelCard title="拦截原因构成" sub="各原因的区间增量占比（%）· 累计差分，非估算">
        <LineChart v-if="hasReasons" :series="reasonSeries" :labels="labels" :height="200" />
        <div v-else class="muted" style="font-size: 11.5px; padding: 8px 0">
          当前数据源没有逐原因计数（mock 或旧版本后端），此面板需要 /api/metrics/series 返回
          <span class="mono">*_blocked</span> 字段。
        </div>
      </PanelCard>
      <PanelCard title="窗口原因合计" sub="同一窗口内的绝对量">
        <BarList :items="reasonTotals" />
      </PanelCard>
    </div>

    <div class="grid grid-main-side">
      <PanelCard title="事件来源 TOP" sub="服务端窗口内最近事件（最多 1000 条）">
        <div class="table-wrap">
          <table class="dt">
            <thead><tr><th>#</th><th>源地址</th><th class="col-num">事件数</th><th class="col-actions">操作</th></tr></thead>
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
        <PanelCard title="命中规则" sub="事件构成">
          <BarList :items="topRules" />
        </PanelCard>
        <PanelCard title="被攻击端口" sub="事件构成">
          <BarList :items="topPorts" />
        </PanelCard>
      </div>
    </div>
  </div>
</template>
