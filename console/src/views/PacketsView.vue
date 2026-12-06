<script setup lang="ts">
import '../styles/pages/packets.css'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import IpLink from '../components/IpLink.vue'
import { api } from '../api/client'
import { openDrawer } from '../stores/ui'
import type { PacketSample } from '../api/types'
import { fmtTime } from '../utils/format'
import UiSelect from '../components/UiSelect.vue'

const protocolOptions = computed(() => [
  { value: 'all', label: '全部协议' },
  ...PROTOCOLS.map((p) => ({ value: p, label: p })),
])
const ACTION_OPTIONS = [
  { value: 'all', label: '全部动作' },
  { value: 'DROP', label: 'DROP' },
  { value: 'PASS', label: 'PASS' },
]

const rows = ref<PacketSample[]>([])
/** 服务端过滤后的采样总条数（v0.5.4 服务端分页） */
const total = ref(0)
/** 包日志内存缓冲占用（条数 / 字节） */
const usage = ref({ entries: 0, bytes: 0 })
const sampling = ref<{ enabled: boolean; rate: number } | null>(null)
const q = ref('')
const action = ref('all')
/** 协议筛选：/api/packets 没有协议参数，这里对当前页做页内过滤（不重置游标）。 */
const protocol = ref('all')
const pageSize = 25
const loading = ref(false)
/** 游标栈：cursors[0] = 第一页（无游标），翻页时压入上一页最后一条样本的时间戳 */
const cursors = ref<Array<number | undefined>>([undefined])
const pageNo = computed(() => cursors.value.length)
const hasMore = computed(() => rows.value.length >= pageSize)

const PROTOCOLS = ['TCP', 'UDP', 'ICMP']
const visibleRows = computed(() =>
  protocol.value === 'all' ? rows.value : rows.value.filter((r) => (r.protocol || '').toUpperCase() === protocol.value),
)
const hasFilters = computed(() => !!q.value.trim() || action.value !== 'all' || protocol.value !== 'all')
const pageScoped = computed(() => protocol.value !== 'all')

function resetFilters() {
  q.value = ''
  action.value = 'all'
  protocol.value = 'all'
}

/** v0.5.4：服务端过滤 + 游标翻页（before_ns），避免环形缓冲写入导致 offset 翻页重复。 */
async function load() {
  loading.value = true
  try {
    const r = await api.packets({
      limit: pageSize,
      before_ns: cursors.value[cursors.value.length - 1],
      ip: q.value.trim() || undefined,
      action: action.value === 'all' ? undefined : (action.value === 'DROP' ? 1 : 2),
    })
    rows.value = r.items
    total.value = r.total
    usage.value = r.usage
  } finally {
    loading.value = false
  }
}

let filterTimer: number | undefined
watch([q, action], () => {
  if (filterTimer) window.clearTimeout(filterTimer)
  filterTimer = window.setTimeout(() => {
    cursors.value = [undefined]
    load()
  }, 250)
})
onBeforeUnmount(() => {
  if (filterTimer) window.clearTimeout(filterTimer)
})

onMounted(async () => {
  load()
  try {
    const cfg = await api.config() as Record<string, unknown>
    sampling.value = {
      enabled: (cfg.packet_log_enabled as boolean) ?? true,
      rate: Number(cfg.packet_log_sample_rate ?? 16) || 16,
    }
  } catch { /* ignore */ }
})

function prevPage() {
  if (cursors.value.length <= 1) return
  cursors.value = cursors.value.slice(0, -1)
  load()
}
function nextPage() {
  const last = rows.value[rows.value.length - 1]
  if (!last || !hasMore.value) return
  cursors.value = [...cursors.value, last.timestamp_ns]
  load()
}

/**
 * 原始字节预览：优先 ASCII，其次 hex；演示数据（mock）把 hex 放在 payload_preview 里，
 * 这里一并兜底，保证表格里始终能看到原始字节。
 */
function previewOf(r: PacketSample): string {
  if (r.ascii_preview) return r.ascii_preview
  if (r.packet_hex) return r.packet_hex.slice(0, 48)
  const legacy = (r as unknown as { payload_preview?: string }).payload_preview
  return legacy || '—'
}
function previewTitle(r: PacketSample): string {
  const full = r.packet_hex || r.ascii_preview || (r as unknown as { payload_preview?: string }).payload_preview || ''
  return full
}

function openPacket(r: PacketSample) {
  openDrawer('数据包详情', 'packet', r as unknown as Record<string, unknown>)
}
</script>

<template>
  <div class="page page-packets">
    <div class="page-head">
      <div>
        <h1 class="page-title">包日志</h1>
        <div class="page-meta">
          <span>匹配 <span class="mono">{{ total }}</span> 条</span>
          <span>·</span>
          <span>缓冲占用 <span class="mono">{{ usage.entries }}</span> 条</span>
          <span v-if="sampling">· 采样率 <span class="mono">{{ sampling.enabled ? '1/' + sampling.rate : '已关闭' }}</span></span>
        </div>
      </div>
      <div class="page-actions">
        <span v-if="sampling" class="pill" :class="sampling.enabled ? 'warn' : 'no-dot'">
          {{ sampling.enabled ? '采样中 1/' + sampling.rate : '采样已关闭' }}
        </span>
        <button class="btn btn-sm btn-icon" type="button" title="刷新" aria-label="刷新" :disabled="loading" @click="load">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.6-6.4" /><path d="M21 4v5h-5" /></svg>
        </button>
      </div>
    </div>

    <PanelCard flush>
      <div class="toolbar">
        <div class="search-inline">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="7" /><path d="m20 20-3.5-3.5" /></svg>
          <input v-model="q" placeholder="搜索源 / 目的 IP" aria-label="搜索源或目的 IP" />
        </div>
        <UiSelect v-model="protocol" :options="protocolOptions" label="协议筛选" />
        <UiSelect v-model="action" :options="ACTION_OPTIONS" label="动作筛选" />
        <div class="spacer"></div>
        <span class="muted">第 {{ pageNo }} 页 · 共 {{ total }} 条</span>
      </div>

      <div v-if="hasFilters" class="filter-bar">
        <span v-if="q.trim()" class="chip">IP {{ q.trim() }}<button class="chip-x" type="button" aria-label="清除 IP 筛选" @click="q = ''">×</button></span>
        <span v-if="protocol !== 'all'" class="chip">协议 {{ protocol }}<button class="chip-x" type="button" aria-label="清除协议筛选" @click="protocol = 'all'">×</button></span>
        <span v-if="action !== 'all'" class="chip">动作 {{ action }}<button class="chip-x" type="button" aria-label="清除动作筛选" @click="action = 'all'">×</button></span>
        <span v-if="pageScoped" class="muted">协议筛选作用于本页 {{ rows.length }} 条</span>
        <button class="btn btn-ghost btn-sm" type="button" @click="resetFilters">重置筛选</button>
      </div>

      <div v-if="!rows.length && !hasFilters" class="panel-note" style="border-top: 0">
        暂无采样记录：请在「系统设置 → 包日志」确认已启用，并将采样率调低（如 1/16）；仅 DROP 与防护项目 PASS 的流量会被采样。
      </div>

      <div class="table-wrap">
        <table class="dt">
          <thead>
            <tr>
              <th>时间</th><th>源地址</th><th>目的地址</th><th>协议</th><th>TCP 标志</th>
              <th>原始字节（hex / ASCII）</th><th>动作</th><th class="col-num">包长</th><th class="col-actions">操作</th>
            </tr>
          </thead>
          <TransitionGroup name="rise" tag="tbody">
            <tr v-for="r in visibleRows" :key="r.id" class="clickable" @click="openPacket(r)">
              <td class="mono muted">{{ fmtTime(r.timestamp_ns) }}</td>
              <td @click.stop><IpLink :ip="r.src_ip" /></td>
              <td class="mono">{{ r.dst_ip }}:{{ r.dst_port }}</td>
              <td class="muted">{{ r.protocol }}</td>
              <td class="mono muted">{{ r.tcp_flags || '—' }}</td>
              <td><span class="mono muted pkt-preview" :title="previewTitle(r)">{{ previewOf(r) }}</span></td>
              <td><span class="pill" :class="r.action === 'DROP' ? 'danger' : 'ok'">{{ r.action }}</span></td>
              <td class="col-num">{{ r.length }}</td>
              <td class="col-actions">
                <div class="row-actions">
                  <button class="btn btn-sm" type="button" @click.stop="openPacket(r)">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7Z" /><circle cx="12" cy="12" r="3" /></svg>
                    查看
                  </button>
                </div>
              </td>
            </tr>
            <tr v-if="!visibleRows.length" key="empty">
              <td colspan="9">
                <div class="empty pkt-empty">
                  <div class="glyph">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="5" width="18" height="14" rx="2" /><path d="M3 10h18" /><path d="M7 15h4" /></svg>
                  </div>
                  <div class="title">暂无采样包</div>
                  <div>没有匹配当前过滤条件的采样记录</div>
                </div>
              </td>
            </tr>
          </TransitionGroup>
        </table>
      </div>

      <div class="tfoot">
        <span>每页 {{ pageSize }} 条 · 共 {{ total }} 条 · 缓冲已用 {{ usage.entries }} 条</span>
        <span v-if="pageScoped" class="foot-note">· 协议筛选仅作用于本页</span>
        <div class="pager">
          <button class="btn btn-sm" type="button" :disabled="cursors.length <= 1 || loading" @click="prevPage">上一页</button>
          <button class="btn btn-sm" type="button" :disabled="!hasMore || loading" @click="nextPage">下一页</button>
        </div>
      </div>
    </PanelCard>
  </div>
</template>
