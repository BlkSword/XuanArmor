<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { closeDrawer, drawer } from '../stores/ui'
import { api } from '../api/client'
import { toast } from '../stores/app'
import { fmtAgo, fmtDateTime, fmtInt } from '../utils/format'
import type { IpDetail, SeriesPoint } from '../api/types'

const busy = ref(false)
const detail = ref<IpDetail | null>(null)
const trend = ref<SeriesPoint[]>([])
const kind = computed(() => drawer.kind)
const p = computed(() => drawer.payload || {})
const ip = computed(() => String(p.value.ip || p.value.src_ip || ''))

/** 数据包字段是 unknown，模板里不能直接做算术，统一在这里收敛类型。 */
const pktNum = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)
const pkt = computed(() => {
  const raw = p.value as Record<string, unknown>
  const ipHdrLen = pktNum(raw.ip_hdr_len)
  const proto = String(raw.protocol || '')
  return {
    ttl: pktNum(raw.ttl),
    ipHdrLen,
    sampleBytes: pktNum(raw.sample_bytes),
    payloadOff: ipHdrLen ? 14 + ipHdrLen + (proto === 'TCP' ? 20 : 8) : 0,
  }
})

/** 原始字节按 12 字节一行排版：offset | hex | ASCII，便于肉眼比对 IP/TCP 头。 */
const pktRows = computed(() => {
  const hex = String(p.value.packet_hex || '')
  const rows: { off: string; hex: string; ascii: string }[] = []
  // 抽屉内容区约 456px：12 字节一行刚好不出现横向滚动。
  for (let i = 0; i < hex.length; i += 24) {
    const chunk = hex.slice(i, i + 24)
    const bytes = chunk.match(/../g) || []
    const ascii = bytes
      .map((b) => {
        const v = parseInt(b, 16)
        return v >= 0x20 && v < 0x7f ? String.fromCharCode(v) : '.'
      })
      .join('')
    const hexLine = bytes.join(' ')
    rows.push({ off: (i / 2).toString(16).padStart(4, '0'), hex: hexLine, ascii })
  }
  return rows
})

async function copyText(text: string, label: string) {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    toast('已复制' + label, text.length > 80 ? text.length / 2 + ' 字节' : text, 'ok')
  } catch {
    toast('复制失败', '浏览器拒绝了剪贴板访问', 'warn')
  }
}

watch(
  () => [drawer.open, kind.value, ip.value].join('|'),
  async () => {
    detail.value = null
    trend.value = []
    if (!drawer.open || kind.value !== 'ip' || !ip.value) return
    detail.value = await api.ipDetail(ip.value).catch(() => null)
    trend.value = await api.ipSeries(ip.value).catch(() => [])
  },
  { immediate: true },
)

const TRUST = [
  { label: '可信', tone: 'ok' },
  { label: '中性', tone: 'accent' },
  { label: '可疑', tone: 'warn' },
  { label: '恶意', tone: 'danger' },
]
const trust = computed(() => {
  const lvl = detail.value?.trust_level
  if (typeof lvl === 'number') return TRUST[Math.min(lvl, 3)]
  const hits = Number(p.value.count ?? p.value.hits ?? 0)
  if (hits > 1_000_000) return TRUST[3]
  if (hits > 100_000) return TRUST[2]
  if (hits > 0) return TRUST[1]
  return { label: '未知', tone: '' }
})
const hitCount = computed(() => Number(detail.value?.hit_count ?? p.value.count ?? p.value.hits ?? 0))
const firstSeen = computed(() => Number(detail.value?.first_seen_ns ?? p.value.created_ns ?? Date.now() * 1e6))
const lastSeen = computed(() => Number(p.value.last ?? 0))
const dropCount = computed(() => Number(detail.value?.drop_count ?? 0))
const passCount = computed(() => Number(detail.value?.pass_count ?? 0))
const trustScore = computed(() => {
  const v = detail.value?.trust_score
  return typeof v === 'number' ? v : '—'
})
const blocked = computed(() => detail.value?.blocked === true)
const drawerIp = computed(() => String(p.value.ip ?? p.value.src_ip ?? ''))
const headTitle = computed(() => (kind.value === 'ip' ? drawerIp.value || drawer.title : drawer.title))
const protoLabel = (v: unknown) => (typeof v === 'number' ? (v === 6 ? 'TCP' : v === 17 ? 'UDP' : v === 1 ? 'ICMP' : 'OTHER') : String(v ?? ''))

/** 近 1 小时命中：把时序点压到最多 60 根柱，攻击时段（> 峰值一半）高亮。 */
const trendBars = computed(() => {
  const pts = trend.value
  if (pts.length < 2) return []
  const buckets = Math.min(60, pts.length)
  const size = pts.length / buckets
  const out: { v: number; hot: boolean; i: number }[] = []
  let peak = 0
  for (let b = 0; b < buckets; b++) {
    const from = Math.floor(b * size)
    const to = Math.max(from + 1, Math.floor((b + 1) * size))
    let sum = 0
    for (let i = from; i < to && i < pts.length; i++) sum += pts[i].dps
    const v = sum / (to - from)
    out.push({ v, hot: false, i: b })
    if (v > peak) peak = v
  }
  for (const bar of out) bar.hot = peak > 0 && bar.v > peak * 0.5
  return out
})
const trendPeak = computed(() => trendBars.value.reduce((a, b) => Math.max(a, b.v), 0))

const recent = computed(() => {
  if (kind.value !== 'ip') return []
  const samples = detail.value?.recent_samples
  if (Array.isArray(samples) && samples.length) {
    return samples.slice(0, 8).map((sample, i) => {
      const s = sample as Record<string, unknown>
      return {
        id: 'sample-' + i,
        timestamp_ns: Number(s.timestamp_ns ?? 0),
        action: s.action === 2 ? 'PASS' : 'DROP',
        reason: s.rule_id ? '规则 ' + Number(s.rule_id) : '采样包',
        protocol: protoLabel(s.protocol),
        dst_port: Number(s.dst_port ?? 0),
      }
    })
  }
  return []
})

async function block() {
  busy.value = true
  try {
    await api.block(drawerIp.value)
    toast('已加入黑名单', drawerIp.value, 'ok')
    closeDrawer()
  } finally { busy.value = false }
}
async function unblock() {
  busy.value = true
  try {
    await api.unblock(drawerIp.value)
    toast('已解除封禁', drawerIp.value, 'ok')
    closeDrawer()
  } finally { busy.value = false }
}
</script>

<template>
<div class="overlay" :class="{ show: drawer.open }" @click="closeDrawer()"></div>
<aside class="drawer" :class="{ show: drawer.open }" :aria-hidden="!drawer.open">
  <div class="drawer-head">
    <div style="flex: 1; min-width: 0">
      <div class="dh-title" :class="{ 'is-text': kind !== 'ip' }">{{ headTitle }}</div>
      <div v-if="kind === 'ip'" class="dh-tags">
        <span class="pill" :class="trust.tone">{{ trust.label }}</span>
        <span class="pill" :class="blocked ? 'danger' : 'no-dot'">{{ blocked ? '已在黑名单' : '未在黑名单' }}</span>
        <span class="pill no-dot">最近观测 {{ lastSeen ? fmtAgo(lastSeen) : '刚刚' }}</span>
      </div>
    </div>
    <button class="btn btn-icon btn-ghost" type="button" aria-label="关闭" @click="closeDrawer()">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12" /></svg>
    </button>
  </div>

  <div class="drawer-body">
    <template v-if="kind === 'ip'">
      <div class="tiles">
        <div class="tile"><div class="tile-label">命中次数</div><div class="tile-value">{{ fmtInt(hitCount) }}</div><div class="tile-foot">窗口内累计</div></div>
        <div class="tile"><div class="tile-label">首次观测</div><div class="tile-value" style="font-size: 15px">{{ fmtDateTime(firstSeen) }}</div><div class="tile-foot">{{ fmtAgo(firstSeen) }}</div></div>
        <div class="tile"><div class="tile-label">丢弃 / 放行</div><div class="tile-value" style="font-size: 15px">{{ fmtInt(dropCount) }} / {{ fmtInt(passCount) }}</div><div class="tile-foot">数据面计数</div></div>
        <div class="tile"><div class="tile-label">信誉分</div><div class="tile-value">{{ trustScore }}</div><div class="tile-foot">{{ trust.label }}</div></div>
      </div>

      <div v-if="trendBars.length" class="drawer-section">
        <h4>近 1 小时命中<span class="spacer"></span><span class="mono muted">峰值 {{ fmtInt(Math.round(trendPeak)) }} / 采样</span></h4>
        <div class="minibars">
          <i v-for="b in trendBars" :key="b.i" :class="{ hot: b.hot }" :style="{ height: Math.max(2, (b.v / (trendPeak || 1)) * 100) + '%', '--i': b.i }"></i>
        </div>
        <div class="minibars-axis"><span>1 小时前</span><span>30 分钟前</span><span>现在</span></div>
      </div>

      <div class="drawer-section">
        <h4>最近事件</h4>
        <table v-if="recent.length" class="mini-dt">
          <tbody>
            <tr v-for="e in recent" :key="e.id">
              <td class="mono muted">{{ fmtDateTime(e.timestamp_ns) }}</td>
              <td class="mono">{{ e.protocol }}/{{ e.dst_port }}</td>
              <td>{{ e.reason }}</td>
              <td><span class="pill" :class="e.action === 'DROP' ? 'danger' : 'ok'">{{ e.action }}</span></td>
            </tr>
          </tbody>
        </table>
        <div v-else class="muted" style="font-size: 11.5px">暂无采样事件（包日志采样率过滤或该来源已停止命中）</div>
      </div>
    </template>

    <template v-else-if="kind === 'packet'">
      <div class="detail-grid">
        <div class="detail-cell"><div class="dc-label">时间</div><div class="dc-value mono">{{ fmtDateTime(pktNum(p.timestamp_ns)) }}</div></div>
        <div class="detail-cell"><div class="dc-label">动作 / 规则</div><div class="dc-value"><span class="pill" :class="p.action === 'DROP' ? 'danger' : 'ok'" style="margin-right: 6px">{{ p.action }}</span>{{ p.rule || '—' }}</div></div>
        <div class="detail-cell"><div class="dc-label">源</div><div class="dc-value mono">{{ p.src_ip }}:{{ p.src_port }}</div></div>
        <div class="detail-cell"><div class="dc-label">目的</div><div class="dc-value mono">{{ p.dst_ip }}:{{ p.dst_port }}</div></div>
        <div class="detail-cell"><div class="dc-label">协议 / 包长</div><div class="dc-value">{{ p.protocol }} · {{ p.length }} B</div></div>
        <div class="detail-cell"><div class="dc-label">采样字节</div><div class="dc-value mono">{{ pkt.sampleBytes }} B</div></div>
      </div>

      <div class="drawer-section">
        <h4>特征</h4>
        <div class="detail-grid">
          <div class="detail-cell"><div class="dc-label">TCP 标志</div><div class="dc-value mono">{{ p.tcp_flags || '—' }}</div></div>
          <div class="detail-cell"><div class="dc-label">TTL / Hop limit</div><div class="dc-value mono">{{ pkt.ttl || '—' }}</div></div>
          <div class="detail-cell"><div class="dc-label">IP 头长</div><div class="dc-value mono">{{ pkt.ipHdrLen ? pkt.ipHdrLen + ' B' : '—' }}</div></div>
          <div class="detail-cell"><div class="dc-label">载荷偏移</div><div class="dc-value mono">{{ pkt.payloadOff ? pkt.payloadOff + ' B（估算）' : '—' }}</div></div>
        </div>
        <div class="muted" style="font-size: 11px; line-height: 1.6">
          ASCII：<span class="mono" style="word-break: break-all">{{ p.ascii_preview || '（无）' }}</span>
        </div>
      </div>

      <div class="drawer-section">
        <h4>
          原始字节
          <button class="btn btn-sm" type="button" @click="copyText(String(p.packet_hex || ''), '原始字节')">复制 hex</button>
        </h4>
        <div v-if="pktRows.length" class="code-block" style="max-height: 300px; font-size: 11px; line-height: 1.6">
          <div v-for="row in pktRows" :key="row.off" style="white-space: pre">
            <span class="muted">{{ row.off }}</span>  <span>{{ row.hex }}</span>  <span class="muted">{{ row.ascii }}</span>
          </div>
        </div>
        <div v-else class="muted" style="font-size: 11.5px">该采样没有原始字节（采样率过滤或包被截断）。</div>
      </div>
    </template>

    <template v-else-if="kind === 'event'">
      <div class="detail-grid">
        <div class="detail-cell"><div class="dc-label">源地址</div><div class="dc-value mono">{{ p.src_ip }}{{ p.src_port != null ? ':' + p.src_port : '' }}</div></div>
        <div class="detail-cell"><div class="dc-label">目的地址</div><div class="dc-value mono">{{ p.dst_ip || '—' }}{{ p.dst_port != null ? ':' + p.dst_port : '' }}</div></div>
        <div class="detail-cell"><div class="dc-label">协议</div><div class="dc-value">{{ p.protocol }}</div></div>
        <div class="detail-cell"><div class="dc-label">动作</div><div class="dc-value"><span class="pill" :class="p.action === 'DROP' ? 'danger' : 'ok'">{{ p.action }}</span></div></div>
        <div class="detail-cell"><div class="dc-label">命中规则</div><div class="dc-value">{{ p.rule || p.action }}</div></div>
        <div class="detail-cell"><div class="dc-label">包长</div><div class="dc-value mono">{{ p.length != null ? p.length + ' B' : '—' }}</div></div>
      </div>
      <div class="drawer-section">
        <h4>原因</h4>
        <div class="code-block">{{ p.reason || '—' }}</div>
      </div>
      <div class="drawer-section">
        <h4>原始字段</h4>
        <div class="code-block">{{ JSON.stringify(p, null, 2) }}</div>
      </div>
    </template>

    <template v-else>
      <dl class="kv">
        <template v-for="(v, k) in p" :key="k">
          <dt>{{ k }}</dt>
          <dd class="mono">{{ typeof v === 'object' ? JSON.stringify(v) : v }}</dd>
        </template>
      </dl>
    </template>
  </div>

  <div v-if="kind === 'ip'" class="drawer-foot">
    <button v-if="!blocked" class="btn btn-danger" type="button" :disabled="busy" @click="block()">加入黑名单</button>
    <button v-else class="btn" type="button" :disabled="busy" @click="unblock()">解除封禁</button>
    <span class="spacer"></span>
    <button class="btn btn-ghost btn-sm" type="button" @click="copyText(drawerIp, ' IP')">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M9 9h10v10H9zM5 15V5h10" /></svg>
      复制 IP
    </button>
  </div>
</aside>
</template>
