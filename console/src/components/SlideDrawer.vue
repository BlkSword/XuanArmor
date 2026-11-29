<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { closeDrawer, drawer } from '../stores/ui'
import { api } from '../api/client'
import { toast } from '../stores/app'
import { fmtAgo, fmtDateTime, fmtInt } from '../utils/format'
import TagPill from './TagPill.vue'
import Sparkline from './Sparkline.vue'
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

/** 原始字节按 16 字节一行排版：offset | hex | ASCII，便于肉眼比对 IP/TCP 头。 */
const pktRows = computed(() => {
  const hex = String(p.value.packet_hex || '')
  const rows: { off: string; hex: string; ascii: string }[] = []
  // 抽屉只有 420px 宽：一行 8 字节，避免 hex 被裁掉。
  for (let i = 0; i < hex.length; i += 16) {
    const chunk = hex.slice(i, i + 16)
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

async function copyPacketHex() {
  const hex = String(p.value.packet_hex || '')
  if (!hex) return
  try {
    await navigator.clipboard.writeText(hex)
    toast('已复制原始字节', hex.length / 2 + ' 字节', 'ok')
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
  { label: '可信', kind: 'tag-ok' },
  { label: '中性', kind: 'tag-info' },
  { label: '可疑', kind: 'tag-warn' },
  { label: '恶意', kind: 'tag-danger' },
]
const trust = computed(() => {
  const lvl = detail.value?.trust_level
  if (typeof lvl === 'number') return TRUST[Math.min(lvl, 3)]
  const hits = Number(p.value.count ?? p.value.hits ?? 0)
  if (hits > 1_000_000) return TRUST[3]
  if (hits > 100_000) return TRUST[2]
  if (hits > 0) return TRUST[1]
  return { label: '未知', kind: '' }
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
const drawerIp = computed(() => String(p.value.ip ?? p.value.src_ip ?? ''))
const protoLabel = (v: unknown) => (typeof v === 'number' ? (v === 6 ? 'TCP' : v === 17 ? 'UDP' : v === 1 ? 'ICMP' : 'OTHER') : String(v ?? ''))

const recent = computed(() => {
  if (kind.value !== 'ip') return []
  const samples = detail.value?.recent_samples
  if (Array.isArray(samples) && samples.length) {
    return samples.slice(0, 8).map((sample, i) => {
      const s = sample as Record<string, unknown>
      return {
        id: `sample-${i}`,
        timestamp_ns: Number(s.timestamp_ns ?? 0),
        action: s.action === 2 ? 'PASS' : 'DROP',
        reason: s.rule_id ? `规则 ${Number(s.rule_id)}` : '采样包',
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
<aside class="drawer" :class="{ show: drawer.open }">
  <div class="drawer-head">
    <span style="font-size: 13px; font-weight: 600">{{ drawer.title }}</span>
    <span v-if="kind === 'ip'" class="mono muted">{{ p.ip || p.src_ip }}</span>
    <div class="spacer"></div>
    <button class="btn btn-ghost btn-sm" @click="closeDrawer()">关闭</button>
  </div>
  <div class="drawer-body">
    <template v-if="kind === 'ip'">
      <div class="spread" style="margin-bottom: 14px">
        <div>
          <div class="mono strong" style="font-size: 18px">{{ p.ip || p.src_ip }}</div>
          <div class="muted" style="font-size: 11.5px; margin-top: 2px">最近观测 {{ lastSeen ? fmtAgo(lastSeen) : '刚刚' }}</div>
        </div>
        <TagPill :text="trust.label" :kind="trust.kind" dot />
      </div>
      <div class="detail-grid">
        <div class="detail-cell"><div class="dc-label">命中次数</div><div class="dc-value mono">{{ fmtInt(hitCount) }}</div></div>
        <div class="detail-cell"><div class="dc-label">首次观测</div><div class="dc-value" style="font-size: 12px">{{ fmtDateTime(firstSeen) }}</div></div>
        <div class="detail-cell"><div class="dc-label">丢弃 / 放行</div><div class="dc-value mono">{{ fmtInt(dropCount) }} / {{ fmtInt(passCount) }}</div></div>
        <div class="detail-cell"><div class="dc-label">信誉分</div><div class="dc-value mono">{{ trustScore }}</div></div>
      </div>
      <div v-if="trend.length > 1" class="drawer-section" style="margin-top: 16px">
        <h4>近 1 小时命中趋势</h4>
        <Sparkline :data="trend.map((x) => x.dps)" color="var(--danger)" />
      </div>
      <div class="drawer-section" style="margin-top: 16px">
        <h4>最近事件</h4>
        <div class="timeline">
          <div v-for="e in recent" :key="e.id" class="timeline-item" :class="e.action === 'DROP' ? 'danger' : 'ok'">
            <div class="timeline-time">{{ fmtDateTime(e.timestamp_ns) }}</div>
            <div class="timeline-text">{{ e.action }} · {{ e.reason }} · {{ e.protocol }}/{{ e.dst_port }}</div>
          </div>
          <div v-if="!recent.length" class="muted" style="font-size: 11.5px">暂无采样事件</div>
        </div>
      </div>
    </template>

    <template v-else-if="kind === 'packet'">
      <div class="detail-grid">
        <div class="detail-cell"><div class="dc-label">时间</div><div class="dc-value mono">{{ fmtDateTime(pktNum(p.timestamp_ns)) }}</div></div>
        <div class="detail-cell"><div class="dc-label">动作 / 规则</div><div class="dc-value">{{ p.action }}<span class="muted"> · </span>{{ p.rule || '—' }}</div></div>
        <div class="detail-cell"><div class="dc-label">源</div><div class="dc-value mono">{{ p.src_ip }}:{{ p.src_port }}</div></div>
        <div class="detail-cell"><div class="dc-label">目的</div><div class="dc-value mono">{{ p.dst_ip }}:{{ p.dst_port }}</div></div>
        <div class="detail-cell"><div class="dc-label">协议 / 包长</div><div class="dc-value">{{ p.protocol }} · {{ p.length }} B</div></div>
        <div class="detail-cell"><div class="dc-label">采样字节</div><div class="dc-value mono">{{ pkt.sampleBytes }} B</div></div>
      </div>

      <div class="drawer-section" style="margin-top: 16px">
        <h4>特征</h4>
        <div class="detail-grid">
          <div class="detail-cell"><div class="dc-label">TCP 标志</div><div class="dc-value mono">{{ p.tcp_flags || '—' }}</div></div>
          <div class="detail-cell"><div class="dc-label">TTL / Hop limit</div><div class="dc-value mono">{{ pkt.ttl || '—' }}</div></div>
          <div class="detail-cell"><div class="dc-label">IP 头长</div><div class="dc-value mono">{{ pkt.ipHdrLen ? pkt.ipHdrLen + ' B' : '—' }}</div></div>
          <div class="detail-cell"><div class="dc-label">载荷偏移</div><div class="dc-value mono">{{ pkt.payloadOff ? pkt.payloadOff + ' B（估算）' : '—' }}</div></div>
        </div>
        <div class="muted" style="font-size: 11px; margin-top: 6px; line-height: 1.6">
          ASCII：<span class="mono" style="word-break: break-all">{{ p.ascii_preview || '（无）' }}</span>
        </div>
      </div>

      <div class="drawer-section">
        <h4 style="display: flex; align-items: center; gap: 8px">
          原始字节
          <button class="btn btn-sm" style="margin-left: auto" @click="copyPacketHex">复制 hex</button>
        </h4>
        <div v-if="pktRows.length" class="code-block" style="max-height: 260px; font-size: 10.5px; line-height: 1.5">
          <div v-for="row in pktRows" :key="row.off" style="white-space: pre">
            <span class="muted">{{ row.off }}</span> <span>{{ row.hex }}</span> <span class="muted">{{ row.ascii }}</span>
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
        <div class="detail-cell"><div class="dc-label">动作</div><div class="dc-value">{{ p.action }}</div></div>
        <div class="detail-cell"><div class="dc-label">命中规则</div><div class="dc-value">{{ p.rule || p.action }}</div></div>
        <div class="detail-cell"><div class="dc-label">包长</div><div class="dc-value mono">{{ p.length != null ? p.length + ' B' : '—' }}</div></div>
      </div>
      <div class="drawer-section" style="margin-top: 16px">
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
    <button class="btn btn-danger" :disabled="busy" @click="block()">加入黑名单</button>
    <button class="btn" :disabled="busy" @click="unblock()">解除封禁</button>
  </div>
</aside>
</template>
