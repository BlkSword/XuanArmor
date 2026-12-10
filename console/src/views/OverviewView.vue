<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import LineChart from '../components/LineChart.vue'
import BarList, { type BarItem } from '../components/BarList.vue'
import PanelCard from '../components/PanelCard.vue'
import ToggleSwitch from '../components/ToggleSwitch.vue'
import IpLink from '../components/IpLink.vue'
import TimeRange from '../components/TimeRange.vue'
import HeroStatus from '../components/HeroStatus.vue'
import TagPill from '../components/TagPill.vue'
import { api } from '../api/client'
import { danger, linkDown, range, rangeLabel, seriesLoading, store, toast } from '../stores/app'
import type { AttackEvent, ConfigSnapshot, MapUsage, MapUsageEntry, ModuleState } from '../api/types'
import { fmtAgo, fmtCompact, fmtInt, fmtTime } from '../utils/format'
import { openDrawer } from '../stores/ui'

const router = useRouter()
const modules = ref<ModuleState[]>([])
const events = ref<AttackEvent[]>([])
const cfg = ref<ConfigSnapshot | null>(null)
const mapUsage = ref<MapUsage | null>(null)
const hub = ref<{ connected: boolean; url: string }>({ connected: false, url: '—' })

const s = computed(() => store.stats)
/**
 * 后端口径（main.rs::sync_global_stats / timeseries.rs::record）：
 * - stats.current_pps = 每秒处理的**总**包数（入站 = 放行 + 丢弃 + 挑战应答），current_dps = 每秒丢弃；
 * - 时序点里的 pps = 每秒**放行**包数（passed_delta / elapsed），dps = 每秒丢弃，入站 = pps + dps。
 * 所以拦截率：瞬时 = current_dps / current_pps，窗口 = Σdps / (Σpps + Σdps)。
 */
const ppsSpark = computed(() => store.series.map((p) => p.pps))
const dpsSpark = computed(() => store.series.map((p) => p.dps))
const inboundSpark = computed(() => ppsSpark.value.map((v, i) => v + (dpsSpark.value[i] ?? 0)))
/** 入站峰值（放行 + 丢弃），给态势卡的「入站 · 峰值」用。 */
const peakPps = computed(() => (inboundSpark.value.length ? Math.max(...inboundSpark.value) : 0))
const peakDps = computed(() => (dpsSpark.value.length ? Math.max(...dpsSpark.value) : 0))
/** 窗口内累计丢弃 / 累计入站：比瞬时值稳定，不随单次采样抖动。 */
const windowRate = computed(() => {
  let p = 0
  let d = 0
  for (const pt of store.series) { p += pt.pps; d += pt.dps }
  const total = p + d
  return total > 0 ? d / total : 0
})

const chartSeries = computed(() => [
  { name: '放行 PPS', color: 'var(--viz-pass)', data: ppsSpark.value },
  { name: '丢弃 DPS', color: 'var(--viz-drop)', data: dpsSpark.value },
])
const chartLabels = computed(() => {
  const list = store.series
  if (!list.length) return ['', '']
  const out: string[] = []
  const n = 5
  for (let i = 0; i < n; i++) {
    const p = list[Math.round((i / (n - 1)) * (list.length - 1))]
    out.push(fmtTime(p.t * 1e6).slice(0, 5))
  }
  return out
})
/** v0.5.4：24h 视图由服务端降采样到 120s 粒度（720 点），避免 2.5 MB/3s 的传输。 */
const seriesGranularity = computed(() => (range.value === '24h' ? '120s 粒度 · 已降采样' : '10s 粒度'))

/** 攻击开始：窗口内第一个丢弃超过峰值 30% 的采样点（峰值太小就不标，避免给噪声加戏）。 */
const attackStartIdx = computed(() => {
  const d = dpsSpark.value
  const peak = peakDps.value
  if (!d.length || peak < 100) return -1
  return d.findIndex((v) => v > peak * 0.3)
})
const attackStart = computed(() => {
  if (attackStartIdx.value <= 0) return ''
  return fmtTime(store.series[attackStartIdx.value].t * 1e6).slice(0, 5)
})
const chartMarker = computed(() =>
  attackStartIdx.value > 0 ? { index: attackStartIdx.value, label: '攻击开始 ' + attackStart.value } : null,
)

/** 轮询节奏说明：与 App.vue 的自适应间隔一致，让用户知道数字多久变一次。 */
const pollNote = computed(() => {
  const dps = s.value?.current_dps || 0
  const pps = s.value?.current_pps || 0
  if (danger.value > 0 || dps >= 200) return '检测到攻击，刷新间隔 1.5s'
  if (dps > 0 || pps > 50) return '有流量，刷新间隔 3s'
  return '空闲，刷新间隔 10s'
})

const REASON_KEYS = [
  'blacklist_blocked', 'rate_limited', 'syn_flood_blocked', 'l7_blocked', 'adaptive_blocked',
  'udp_flood_blocked', 'icmp_flood_blocked', 'geoip_blocked', 'port_rate_blocked', 'fragment_blocked', 'conn_track_blocked',
] as const
const REASON_LABELS: Record<string, string> = {
  blacklist_blocked: '黑名单', rate_limited: '速率限制', syn_flood_blocked: 'SYN Flood', l7_blocked: 'L7 指纹',
  adaptive_blocked: '自适应', udp_flood_blocked: 'UDP Flood', icmp_flood_blocked: 'ICMP Flood', geoip_blocked: 'GeoIP',
  port_rate_blocked: '端口聚合限速', fragment_blocked: '分片策略', conn_track_blocked: '连接跟踪',
}
/** 累计口径（/api/stats 的 lifetime 计数）：时序点没有 reasons 时的兜底。 */
const cumulativeReasons = computed(() => {
  const v = s.value
  if (!v) return []
  return REASON_KEYS.map((k) => ({ label: REASON_LABELS[k], value: v[k] as number }))
    .filter((x) => x.value > 0)
    .sort((a, b) => b.value - a.value)
})
/**
 * 窗口内各原因增量：时序点里的 *_blocked 是累计快照，相邻两点相减就是该区间的真实增量
 * （后端降采样保留桶内最后一个累计值，所以差分仍然准确）。
 */
const windowReasons = computed(() => {
  const pts = store.series
  if (!pts.some((p) => p.reasons && Object.keys(p.reasons).length)) return null
  const totals = new Map<string, number>()
  for (let i = 1; i < pts.length; i++) {
    const cur = pts[i].reasons || {}
    const prev = pts[i - 1].reasons || {}
    for (const k of Object.keys(cur)) {
      const d = (cur[k] ?? 0) - (prev[k] ?? 0)
      if (d > 0) totals.set(k, (totals.get(k) ?? 0) + d)
    }
  }
  return REASON_KEYS.map((k) => ({ label: REASON_LABELS[k], value: totals.get(k) ?? 0 }))
    .filter((x) => x.value > 0)
    .sort((a, b) => b.value - a.value)
})
const reasons = computed(() => windowReasons.value ?? cumulativeReasons.value)
const reasonsSub = computed(() => (windowReasons.value ? '近 ' + rangeLabel.value + ' 增量' : '累计'))
const topReason = computed(() => reasons.value[0]?.label || '')

const dangerLabel = computed(() => ['平稳', '关注', '警戒', '严重'][Math.min(s.value?.danger_level || 0, 3)])

const enabledModules = computed(() => modules.value.filter((m) => m.enabled).length)
const xdpMode = computed(() => {
  const v = (s.value as Record<string, unknown> | null)?.xdp_mode
  return typeof v === 'string' ? v : 'unknown'
})
const xdpAttached = computed(() => (s.value as Record<string, unknown> | null)?.xdp_attached as boolean | undefined)
const iface = computed(() => cfg.value?.interface || '—')

// ------------------------------------------------- 防护有效性（v0.5.0）
const lifetimeDropRate = computed(() => {
  const v = s.value
  if (!v || !v.total_packets) return 0
  return v.total_dropped / v.total_packets
})
const dropProgress = computed(() => Math.max(2, Math.min(100, lifetimeDropRate.value * 100)))
const dropTone = computed(() => (lifetimeDropRate.value >= 0.1 ? 'danger' : lifetimeDropRate.value >= 0.03 ? 'warn' : 'ok'))
/** 各模块累计拦截量：与 /api/stats 字段一一对应（v0.5.0 新增 PORT_RATE / FRAGMENT）。 */
const effectiveness = computed(() => {
  const v = s.value
  if (!v) return []
  const rows: BarItem[] = [
    { label: '黑名单', value: v.blacklist_blocked },
    { label: 'SYN Flood', value: v.syn_flood_blocked },
    { label: 'UDP Flood', value: v.udp_flood_blocked },
    { label: 'ICMP Flood', value: v.icmp_flood_blocked },
    { label: '速率限制', value: v.rate_limited },
    { label: '端口聚合限速', value: v.port_rate_blocked || 0 },
    { label: '分片策略', value: v.fragment_blocked || 0 },
    { label: 'L7 指纹', value: v.l7_blocked },
    { label: 'GeoIP', value: v.geoip_blocked },
    { label: '连接跟踪', value: v.conn_track_blocked },
    { label: '自适应', value: v.adaptive_blocked },
  ].filter((x) => x.value > 0)
  // 没有独立计数器的规则（如端口 ACL）只会体现在 total_dropped 里；
  // 补一行「未归因」，让各行之和等于累计丢弃，数字能对上账。
  const attributed = rows.reduce((a, x) => a + x.value, 0)
  const unattributed = Math.max(0, (v.total_dropped || 0) - attributed)
  if (unattributed > 0) rows.push({ label: '未归因', value: unattributed, tone: 'muted' as const })
  return rows
})
const blockMode = computed(() => cfg.value?.rate_limit_block_mode || '—')
const blockModeHint = computed(() => {
  if (blockMode.value === 'soft') return 'soft：超限只丢弃、不拉黑源 IP，适合 NAT 出口'
  if (blockMode.value === 'hard') return 'hard：超限后把源 IP 加入动态黑名单（默认）'
  return '当前限速超限处置模式：hard / soft'
})

// ------------------------------------------------- 表项水位（v0.5.0）
// 服务端 sampled_ns 是 CLOCK_MONOTONIC 纳秒，浏览器无法直接换算墙钟时间：
// 以首次抓取为锚点，按单调时钟差值估算最近一次采样的本地时刻。
let sampleAnchorWall = 0
let sampleAnchorMono = 0
let sampleLastMono = 0
const mapSampledAt = ref(0)
const mapTotal = computed(() => mapUsage.value?.maps.length || 0)
const mapRows = computed<MapUsageEntry[]>(() =>
  [...(mapUsage.value?.maps || [])].sort((a, b) => b.ratio - a.ratio),
)
function mapRatioTone(m: MapUsageEntry): 'danger' | 'warn' | '' {
  const warnAt = mapUsage.value?.warn_threshold ?? 0.8
  if (m.ratio >= warnAt) return 'danger'
  if (m.ratio >= 0.6) return 'warn'
  return ''
}
function noteMapSample(sampledNs: number) {
  if (!sampledNs) return
  const wall = Date.now()
  if (!sampleAnchorMono) {
    sampleAnchorMono = sampledNs
    sampleAnchorWall = wall
    sampleLastMono = sampledNs
    mapSampledAt.value = wall
    return
  }
  if (sampledNs === sampleLastMono) return
  sampleLastMono = sampledNs
  // 单调时钟与墙钟同速，差值可直接换算到本地时间轴。
  mapSampledAt.value = Math.max(0, sampleAnchorWall + (sampledNs - sampleAnchorMono) / 1e6)
}
/** 条目数/上限用紧凑单位；dashWhenZero 用于上限为 0（尚未采集到上限）时显示 —。 */
function fmtCap(n: number, dashWhenZero = false) {
  if (dashWhenZero && !n) return '—'
  const c = fmtCompact(n)
  return c.value + c.unit
}
/** v0.5.4：单表采样遍历上限；达到上限时真实条目数可能更大，显示为 `20000+`。 */
const sampledCap = computed(() => mapUsage.value?.sampled_cap || 0)
function fmtEntries(m: MapUsageEntry) {
  const base = fmtCap(m.entries)
  return sampledCap.value > 0 && m.entries >= sampledCap.value ? base + '+' : base
}
async function loadMapUsage() {
  const m = await api.mapUsage().catch(() => null)
  if (!m) return
  mapUsage.value = m
  noteMapSample(m.sampled_ns)
}

let mapTimer: number | undefined
onBeforeUnmount(() => {
  if (mapTimer) clearInterval(mapTimer)
})

async function loadMeta() {
  const [mods, evPage, config, hubStatus] = await Promise.all([
    api.modules(s.value as never).catch(() => [] as ModuleState[]),
    api.attackEvents({ limit: 50 }).catch(() => null),
    api.config().catch(() => null),
    api.hubStatus().catch(() => null),
  ])
  modules.value = mods
  events.value = evPage ? evPage.items.slice(0, 50) : []
  cfg.value = config
  if (hubStatus && typeof hubStatus === 'object') {
    const h = hubStatus as Record<string, unknown>
    hub.value = {
      connected: !!(h.connected ?? h.enabled ?? h.hub_connected),
      url: String(h.active_url || h.url || h.hub_url || '—'),
    }
  }
  loadMapUsage()
}

onMounted(() => {
  loadMeta()
  // map 条目数由服务端按 metrics_interval_s（默认 30s）采样，控制台 15s 拉一次即可。
  mapTimer = window.setInterval(loadMapUsage, 15000)
})

async function toggleModule(m: ModuleState, v: boolean) {
  m.enabled = v
  try {
    await api.patchModule(m.id, v)
    toast(m.name + ' 已' + (v ? '启用' : '停用'), '运行时生效，无需重启', v ? 'ok' : 'warn')
  } catch (e) {
    m.enabled = !v
    toast('切换失败', String(e), 'danger')
  }
}
function moduleStat(m: ModuleState) {
  if (!m.statsKey || !s.value) return '—'
  const c = fmtCompact(s.value[m.statsKey] as number)
  return c.value + c.unit
}
const compact = (v: number) => {
  const c = fmtCompact(v)
  return c.value + c.unit
}

/**
 * 「需要你决定」——总览第一屏不再只是指标，而是把当下可操作的事项排出来。
 * 全部由已有数据推导（stats / mapUsage / hub），不新增请求、不猜数据。
 */
interface TodoItem {
  tone: 'bad' | 'warn' | 'ok'
  title: string
  detail: string
  actions: { label: string; kind?: 'danger' | 'primary'; run: () => void }[]
}

const todos = computed<TodoItem[]>(() => {
  const out: TodoItem[] = []
  const st = s.value
  if (!st) return out

  if ((st as Record<string, unknown>).xdp_attached === false) {
    out.push({
      tone: 'bad',
      title: 'XDP 未挂载，当前所有流量不经过清洗',
      detail: '检查网卡名、驱动是否支持 native，或改用 generic 模式后重启',
      actions: [
        { label: '查看设置', kind: 'primary', run: () => router.push('/settings') },
        { label: '看审计', run: () => router.push('/audit') },
      ],
    })
  }

  const lv = st.danger_level || 0
  if (lv >= 2) {
    out.push({
      tone: lv >= 3 ? 'bad' : 'warn',
      title: '危险等级 L' + lv + '（' + dangerLabel.value + '）：系统已自动升级防御',
      detail: 'CPU / DPS 触发 Danger Signal，检查是否需要扩大规格或上游清洗',
      actions: [
        { label: '看趋势', kind: 'primary', run: () => router.push('/analytics') },
        { label: '看事件', run: () => router.push('/attacks') },
      ],
    })
  }

  const usage = mapUsage.value
  if (usage && usage.maps.length) {
    const worst = [...usage.maps].sort((a, b) => b.ratio - a.ratio)[0]
    if (worst.ratio >= usage.warn_threshold) {
      out.push({
        tone: worst.ratio >= 0.95 ? 'bad' : 'warn',
        title: worst.name + ' 水位 ' + Math.round(worst.ratio * 100) + '%，接近上限',
        detail: '达上限后新表项会被 LRU 淘汰，可能出现漏拦或封禁失效',
        actions: [
          { label: '看表项', kind: 'primary', run: () => document.getElementById('map-usage')?.scrollIntoView({ behavior: 'smooth' }) },
          { label: '调参', run: () => router.push('/settings') },
        ],
      })
    }
  }

  const hubConfigured = hub.value.url && hub.value.url !== '—'
  if (hubConfigured && !hub.value.connected) {
    out.push({
      tone: 'warn',
      title: 'Hub 已配置但未连接',
      detail: hub.value.url + ' · 节点策略无法同步，跨节点封禁会落后',
      actions: [{ label: '看节点', kind: 'primary', run: () => router.push('/nodes') }],
    })
  }

  if (!st.current_dps && lv <= 1 && out.length === 0) {
    out.push({
      tone: 'ok',
      title: '当前无需处置',
      detail: '无持续丢包、表项水位正常、防御模块运行中',
      actions: [{ label: '看分析', run: () => router.push('/analytics') }],
    })
  }
  return out
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div>
        <h1 class="page-title">总览</h1>
        <div class="page-meta">
          <span v-if="linkDown" class="pill danger">连接中断</span>
          <span>更新于 <span class="mono">{{ store.lastUpdated ? fmtTime(store.lastUpdated * 1e6) : '—' }}</span></span>
          <span>·</span>
          <span>{{ pollNote }}</span>
        </div>
      </div>
      <div class="page-actions">
        <TimeRange />
        <button class="btn btn-sm btn-primary" type="button" @click="router.push('/attacks')">查看攻击事件</button>
      </div>
    </div>

    <!-- v0.5.9：主机侧只看到“到达 XDP”的流量；网卡收包明显更多说明上游已丢，
         反过来 XDP 处理数远小于网卡说明防护链路可能没挂上。两种情况都需要显式提示。 -->
    <div
      v-if="(s?.xdp_unseen || 0) > 1000 || ((s?.nic_rx_pps || 0) > 0 && (s?.nic_rx_pps || 0) > (s?.current_pps || 0) * 3)"
      class="panel-note warn-note"
    >
      <b>链路提示</b>
      网卡收包 <span class="mono">{{ fmtInt(s?.nic_rx_pps || 0) }}</span> pps /
      XDP 处理 <span class="mono">{{ fmtInt(s?.current_pps || 0) }}</span> pps；
      本次运行有 <span class="mono">{{ fmtInt(s?.xdp_unseen || 0) }}</span> 个包没进防护链路。
      可能是上游清洗已吸收攻击（主机侧看不到），或 XDP 未挂载——请对照「是否挂载」与网卡丢包数。
    </div>

    <!-- 盾甲态势：第一屏只回答三件事 —— 现在什么状态、进来多少、挡掉多少 -->
    <HeroStatus
      :pps="s?.current_pps || 0"
      :dps="s?.current_dps || 0"
      :peak-pps="peakPps"
      :peak-dps="peakDps"
      :window-rate="windowRate"
      :danger="s?.danger_level || 0"
      :xdp-mode="xdpMode"
      :xdp-attached="xdpAttached"
      :top-reason="topReason"
      :attack-start="attackStart"
      :modules-online="enabledModules"
      :modules-total="modules.length"
      :live="!linkDown"
    />

    <!-- 待办：需要人决定的事排在图表前面 -->
    <section v-if="todos.length" class="todo-sec">
      <div class="todo-h">
        <span class="todo-idx">01</span>
        <h2>需要你决定</h2>
        <span class="todo-note">{{ todos.length }} 项 · 按影响排序</span>
        <span class="spacer"></span>
        <button class="btn btn-ghost btn-sm" type="button" @click="router.push('/analytics')">进入分析 →</button>
      </div>
      <div class="todo-list">
        <div v-for="(t, i) in todos" :key="i" class="todo-item" :class="t.tone === 'bad' ? 'danger' : t.tone">
          <span class="todo-bar"></span>
          <div class="todo-main">
            <div class="todo-title">{{ t.title }}</div>
            <div class="todo-detail">{{ t.detail }}</div>
          </div>
          <div class="todo-actions">
            <button
              v-for="a in t.actions" :key="a.label"
              class="btn btn-sm"
              :class="{ 'btn-danger': a.kind === 'danger', 'btn-primary': a.kind === 'primary' }"
              type="button"
              @click="a.run()"
            >{{ a.label }}</button>
          </div>
        </div>
      </div>
    </section>

    <div class="grid grid-8-4">
      <PanelCard title="流量与拦截" :sub="'近 ' + rangeLabel + ' · ' + seriesGranularity" :class="{ 'chart-switching': seriesLoading }">
        <template #actions>
          <div class="legend">
            <span><i class="area" style="background: var(--viz-pass)"></i>放行 PPS</span>
            <span><i style="background: var(--viz-drop)"></i>丢弃 DPS</span>
          </div>
        </template>
        <LineChart :series="chartSeries" :labels="chartLabels" :height="248" :marker="chartMarker" />
      </PanelCard>

      <PanelCard title="拦截原因构成" :sub="reasonsSub + ' · 按占比'">
        <template #actions>
          <button class="btn btn-ghost btn-sm" type="button" @click="router.push('/analytics')">全部 11 项</button>
        </template>
        <BarList :items="reasons" pct :format="compact" />
        <div v-if="!reasons.length" class="muted" style="font-size: 11.5px; margin-top: 8px">{{ windowReasons ? '当前窗口内没有归因到具体模块的拦截' : '数据面尚未上报拦截' }}</div>
      </PanelCard>
    </div>

    <div class="grid grid-8-4">
      <PanelCard title="TOP 攻击源" sub="按累计命中次数" flush>
        <template #actions>
          <button class="btn btn-ghost btn-sm" type="button" @click="router.push('/attacks')">全部事件 →</button>
        </template>
        <div class="table-wrap">
          <table class="dt">
            <thead>
              <tr><th style="width: 44px">#</th><th>源地址</th><th class="col-num">命中次数</th><th style="width: 180px">占比</th><th>动作</th><th class="col-actions">操作</th></tr>
            </thead>
            <tbody>
              <tr v-for="(a, i) in (s?.top_attackers || [])" :key="a.ip">
                <td class="muted mono">{{ i + 1 }}</td>
                <td><IpLink :ip="a.ip" :count="a.count" /></td>
                <td class="col-num cell-main">{{ fmtInt(a.count) }}</td>
                <td><span class="hbar-track"><span class="hbar-fill" :style="{ width: ((a.count / (s?.top_attackers?.[0]?.count || 1)) * 100) + '%' }"></span></span></td>
                <td><span class="pill danger">DROP</span></td>
                <td class="col-actions">
                  <div class="row-actions"><button class="btn btn-sm" type="button" @click="openDrawer('IP 详情', 'ip', { ip: a.ip, count: a.count })">详情</button></div>
                </td>
              </tr>
              <tr v-if="!s?.top_attackers?.length"><td colspan="6"><div class="empty"><div class="title">暂无攻击源</div>数据面尚未上报命中</div></td></tr>
            </tbody>
          </table>
        </div>
      </PanelCard>

      <PanelCard title="防护模块" :sub="enabledModules + ' / ' + modules.length + ' 启用'" body-class="tight">
        <template #actions>
          <button class="btn btn-ghost btn-sm" type="button" @click="router.push('/settings?tab=guard')">全部</button>
        </template>
        <div class="mod-list">
          <div v-for="m in modules" :key="m.id" class="mod-row">
            <span class="mod-name" :title="m.description">{{ m.name }}</span>
            <span class="mod-hits">{{ moduleStat(m) }}</span>
            <span class="pill" :class="m.enabled ? 'ok' : 'no-dot'">{{ m.enabled ? '启用' : '停用' }}</span>
            <ToggleSwitch :model-value="m.enabled" :label="m.name" @update:model-value="(v: boolean) => toggleModule(m, v)" />
          </div>
          <div v-if="!modules.length" class="muted" style="font-size: 11.5px; padding: 12px 0">正在读取模块状态…</div>
        </div>
      </PanelCard>
    </div>

    <div class="grid grid-2">
      <PanelCard title="防护有效性" sub="累计口径 · 覆盖 11 个拦截模块">
        <template #actions>
          <TagPill :text="'限速处置 ' + blockMode" :title="blockModeHint" :dot="false" />
        </template>
        <div class="eff-summary">
          <div>
            <div class="muted" style="font-size: 11px">累计丢弃率</div>
            <div class="eff-value" :class="dropTone">{{ (lifetimeDropRate * 100).toFixed(2) }}%</div>
          </div>
          <div class="eff-side">
            <span class="state">已丢弃 <span class="mono">{{ fmtInt(s?.total_dropped || 0) }}</span></span>
            <span class="state">已处理 <span class="mono">{{ fmtInt(s?.total_packets || 0) }}</span></span>
          </div>
        </div>
        <div class="progress" :class="dropTone" style="margin: 10px 0 14px">
          <i :style="{ width: dropProgress + '%' }"></i>
        </div>
        <div class="muted" style="font-size: 11px; margin-bottom: 10px">各模块拦截占比（累计 · 合计等于已丢弃）</div>
        <BarList v-if="effectiveness.length" class="wide-label" :items="effectiveness" :format="compact" />
        <div v-else class="muted" style="font-size: 11.5px">数据面尚未上报拦截</div>
        <div class="muted" style="font-size: 11px; margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--line-subtle); line-height: 1.6">
          「端口聚合限速」按 协议 + 目的端口 维度统计，防伪造源 IP 绕过单源限速；「分片策略」仅作用于非首片 IPv4 分片。
          「未归因」是没有独立计数器的规则（如端口 ACL）丢掉的包，只体现在累计丢弃里。
        </div>
      </PanelCard>

      <PanelCard
        id="map-usage"
        title="表项水位"
        :sub="'使用率 ≥ ' + Math.round((mapUsage?.warn_threshold ?? 0.8) * 100) + '% 触发告警'"
        flush
        body-style="display: flex; flex-direction: column; flex: 1 1 auto; min-height: 0"
      >
        <template #actions>
          <span
            class="muted"
            style="font-size: 11px"
            title="服务端每 30s 采样一次 map 条目数（CLOCK_MONOTONIC 单调时钟），这里展示控制台估算的最近采样时间"
          >
            最近采样 <span class="mono">{{ mapSampledAt ? fmtAgo(mapSampledAt * 1e6) : '—' }}</span>
          </span>
        </template>
        <div class="mu-list scroll-y" style="max-height: 320px">
          <div v-for="m in mapRows" :key="m.name" class="mu-row">
            <span class="mu-name" :title="m.name + ' · ' + (m.type || 'map')">{{ m.name }}</span>
            <span class="hbar-track">
              <span class="hbar-fill" :class="mapRatioTone(m) || 'muted'" :style="{ width: Math.max(2, Math.min(100, m.ratio * 100)) + '%' }"></span>
            </span>
            <span class="mu-val">{{ fmtEntries(m) }} / {{ fmtCap(m.max, true) }}</span>
            <span class="mu-pct" :class="mapRatioTone(m)">{{ (m.ratio * 100).toFixed(1) }}%</span>
          </div>
          <div v-if="!mapRows.length" class="empty"><div class="title">暂无水位数据</div>等待服务端完成首次 map 采样</div>
        </div>
        <div class="mu-foot">{{ mapTotal ? '共 ' + mapTotal + ' 张表 · 按使用率降序 · 每 30s 采样 · 单表最多数 ' + fmtInt(sampledCap || 20000) + ' 条（超出显示 +）' : '等待采样' }}</div>
      </PanelCard>
    </div>

    <PanelCard title="最近攻击事件" sub="RingBuf 采样 · 最多 200 条" flush>
      <template #actions>
        <button class="btn btn-ghost btn-sm" type="button" @click="router.push('/attacks')">全部事件 →</button>
      </template>
      <div class="table-wrap scroll-y" style="max-height: 380px">
        <table class="dt">
          <thead><tr><th style="width: 96px">时间</th><th>源地址</th><th>目的</th><th>协议</th><th>命中规则</th><th>动作</th><th class="col-actions">操作</th></tr></thead>
          <tbody>
            <tr v-for="e in events" :key="e.id">
              <td class="mono muted">{{ fmtTime(e.timestamp_ns) }}</td>
              <td><IpLink :ip="e.src_ip" /></td>
              <td class="mono">{{ e.dst_ip || '—' }}:{{ e.dst_port }}</td>
              <td>{{ e.protocol }}</td>
              <td>{{ e.reason }}</td>
              <td><span class="pill" :class="e.action === 'DROP' ? 'danger' : 'ok'">{{ e.action }}</span></td>
              <td class="col-actions">
                <div class="row-actions"><button class="btn btn-sm" type="button" @click="openDrawer('事件详情', 'event', e)">详情</button></div>
              </td>
            </tr>
            <tr v-if="!events.length"><td colspan="7"><div class="empty"><div class="title">没有新的攻击事件</div>流量平稳，数据面未上报命中</div></td></tr>
          </tbody>
        </table>
      </div>
    </PanelCard>
  </div>
</template>
