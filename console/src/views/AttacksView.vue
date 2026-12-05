<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PanelCard from '../components/PanelCard.vue'
import IpLink from '../components/IpLink.vue'
import ToggleSwitch from '../components/ToggleSwitch.vue'
import { api } from '../api/client'
import { toast } from '../stores/app'
import { openDrawer } from '../stores/ui'
import type { AttackEvent } from '../api/types'
import { fmtInt, fmtTime, reasonLabel } from '../utils/format'

const route = useRoute()
const router = useRouter()

const rows = ref<AttackEvent[]>([])
const total = ref(0)
const windowSize = ref(1000)
const loading = ref(true)
const q = ref('')
const proto = ref('all')
const page = ref(1)
const pageSize = 50
const selected = ref<Set<string>>(new Set())
const cursor = ref(-1)
const searchEl = ref<HTMLInputElement | null>(null)
const busy = ref(false)
/** 聚合模式（默认开）：同一源反复命中同一规则合并成一条，避免刷屏（v0.5.8）。 */
const aggregate = ref(true)
/** 聚合视图的时间窗口（秒）；0 = 整个环形窗口（1000 条）。 */
const aggWindow = ref(0)
const AGG_WINDOWS: { label: string; value: number }[] = [
  { label: '窗口全部', value: 0 },
  { label: '近 15 分钟', value: 900 },
  { label: '近 1 小时', value: 3600 },
  { label: '近 6 小时', value: 21600 },
  { label: '近 24 小时', value: 86400 },
]

const PROTO_NUM: Record<string, number> = { tcp: 6, udp: 17, icmp: 1 }
const pages = computed(() => Math.max(1, Math.ceil(total.value / pageSize)))
const allChecked = computed(() => rows.value.length > 0 && rows.value.every((r) => selected.value.has(r.id)))
const filtered = computed(() => !!(q.value.trim() || proto.value !== 'all'))

/** 深链：?ip=1.2.3.4 直接过滤并打开该地址的详情，便于从告警/IM 点进来。 */
function readUrl() {
  const ip = String(route.query.ip || '').trim()
  const qq = String(route.query.q || '').trim()
  const p = String(route.query.proto || '').trim()
  if (ip || qq) q.value = ip || qq
  if (p && p in PROTO_NUM) proto.value = p
}
function syncUrl() {
  const query: Record<string, string> = {}
  if (q.value.trim()) query.ip = q.value.trim()
  if (proto.value !== 'all') query.proto = proto.value
  const current = JSON.stringify(route.query)
  const next = JSON.stringify(query)
  if (current !== next) router.replace({ path: '/attacks', query })
}

async function load() {
  loading.value = true
  try {
    const r = await api.attackEvents({
      limit: pageSize,
      offset: aggregate.value ? 0 : (page.value - 1) * pageSize,
      q: q.value.trim() || undefined,
      protocol: proto.value === 'all' ? undefined : PROTO_NUM[proto.value],
      aggregate: aggregate.value,
      windowS: aggregate.value && aggWindow.value ? aggWindow.value : undefined,
    })
    rows.value = r.items
    total.value = r.total
    const maxPage = Math.max(1, Math.ceil(r.total / pageSize))
    if (page.value > maxPage) {
      page.value = maxPage
      return load()
    }
    windowSize.value = r.window
    selected.value = new Set()
    cursor.value = r.items.length ? 0 : -1
  } finally {
    loading.value = false
  }
}

let filterTimer: number | undefined
watch([q, proto], () => {
  if (filterTimer) window.clearTimeout(filterTimer)
  filterTimer = window.setTimeout(() => {
    page.value = 1
    syncUrl()
    load()
  }, 250)
})
watch(() => route.query.ip, () => {
  const ip = String(route.query.ip || '').trim()
  if (ip && ip !== q.value) {
    q.value = ip
  }
})

/** 就地处置：封禁 / 加白，动作完成后刷新，保持当前筛选上下文。 */
async function blockIp(ip: string) {
  busy.value = true
  try {
    await api.block(ip, 3600)
    toast('已封禁源地址', ip + ' · 1 小时', 'ok')
    await load()
  } catch (e) {
    toast('封禁失败', String(e), 'danger')
  } finally {
    busy.value = false
  }
}
async function whitelistIp(ip: string) {
  busy.value = true
  try {
    await api.addWhitelist(ip + '/32')
    toast('已加入白名单', ip, 'warn')
  } catch (e) {
    toast('加白失败', String(e), 'danger')
  } finally {
    busy.value = false
  }
}
async function bulkBlock() {
  const ips = [...new Set(rows.value.filter((r) => selected.value.has(r.id)).map((r) => r.src_ip))]
  if (!ips.length) return
  busy.value = true
  try {
    for (const ip of ips) await api.block(ip, 3600)
    toast('已封禁 ' + ips.length + ' 个源地址', '有效期 1 小时', 'ok')
    selected.value = new Set()
    await load()
  } finally {
    busy.value = false
  }
}
async function bulkWhitelist() {
  const ips = [...new Set(rows.value.filter((r) => selected.value.has(r.id)).map((r) => r.src_ip))]
  if (!ips.length) return
  busy.value = true
  try {
    for (const ip of ips) await api.addWhitelist(ip + '/32')
    toast('已加白 ' + ips.length + ' 个源地址', '白名单优先级最高', 'warn')
    selected.value = new Set()
  } finally {
    busy.value = false
  }
}
function copySelected() {
  const ips = [...new Set(rows.value.filter((r) => selected.value.has(r.id)).map((r) => r.src_ip))]
  if (!ips.length) return
  navigator.clipboard?.writeText(ips.join('\n')).then(
    () => toast('已复制 ' + ips.length + ' 个地址', '', 'ok'),
    () => toast('复制失败', '浏览器拒绝了剪贴板访问', 'warn'),
  )
}
function clearFilters() {
  q.value = ''
  proto.value = 'all'
  router.replace({ path: '/attacks' })
}

function prevPage() {
  if (page.value <= 1) return
  page.value--
  load()
}
function nextPage() {
  if (page.value >= pages.value) return
  page.value++
  load()
}
function toggle(id: string) {
  const next = new Set(selected.value)
  next.has(id) ? next.delete(id) : next.add(id)
  selected.value = next
}
function toggleAll() {
  const next = new Set(selected.value)
  if (allChecked.value) rows.value.forEach((r) => next.delete(r.id))
  else rows.value.forEach((r) => next.add(r.id))
  selected.value = next
}

/** 键盘：/ 搜索、j/k 移动、x 选择、b 封禁、Enter 详情、Esc 取消。 */
function onKey(e: KeyboardEvent) {
  const el = e.target as HTMLElement | null
  const typing = !!el && (el.tagName === 'INPUT' || el.tagName === 'SELECT' || el.tagName === 'TEXTAREA')
  if (e.key === '/' && !typing) {
    e.preventDefault()
    searchEl.value?.focus()
    return
  }
  if (typing) return
  if (e.key === 'j' || e.key === 'ArrowDown') {
    e.preventDefault()
    cursor.value = Math.min(rows.value.length - 1, cursor.value + 1)
  } else if (e.key === 'k' || e.key === 'ArrowUp') {
    e.preventDefault()
    cursor.value = Math.max(0, cursor.value - 1)
  } else if (e.key === 'x') {
    e.preventDefault()
    const row = rows.value[cursor.value]
    if (row) toggle(row.id)
  } else if (e.key === 'b') {
    e.preventDefault()
    const row = rows.value[cursor.value]
    if (row) blockIp(row.src_ip)
  } else if (e.key === 'Enter') {
    const row = rows.value[cursor.value]
    if (row) openDrawer('事件详情', 'event', row)
  } else if (e.key === 'Escape') {
    selected.value = new Set()
  }
}

const onSaved = () => load()
onMounted(async () => {
  readUrl()
  await load()
  window.addEventListener('xuanarmor:saved', onSaved)
  window.addEventListener('keydown', onKey)
  // 深链带 IP：进来就把该地址的详情抽屉打开
  const ip = String(route.query.ip || '').trim()
  if (ip) {
    const hit = rows.value.find((r) => r.src_ip === ip)
    openDrawer('IP 详情', 'ip', { ip, count: hit ? 1 : 0 })
  }
  await nextTick()
})
onBeforeUnmount(() => {
  if (filterTimer) window.clearTimeout(filterTimer)
  window.removeEventListener('xuanarmor:saved', onSaved)
  window.removeEventListener('keydown', onKey)
})
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">攻击事件</div>
      <div class="page-meta">
        窗口内 <span class="mono">{{ fmtInt(total) }}</span> 条 · 服务端保留最近
        <span class="mono">{{ fmtInt(windowSize) }}</span> 条
      </div>
      <div class="page-actions">
        <span class="state"><span class="dot live"></span>实时同步</span>
        <button class="btn btn-sm" :disabled="loading" @click="load">刷新</button>
      </div>
    </div>

    <PanelCard flush>
      <div class="toolbar">
        <div class="search-inline">
          <span>⌕</span>
          <input ref="searchEl" v-model="q" placeholder="搜索源 IP / 命中规则（按下 / 聚焦）" />
        </div>
        <select v-model="proto" class="select" style="width: 118px">
          <option value="all">全部协议</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option>
        </select>
        <label class="row" style="gap: 6px; font-size: 12px" title="同一源反复命中同一规则时合并为一条">
          <ToggleSwitch :model-value="aggregate" @update:model-value="(v: boolean) => { aggregate = v; page = 1; load() }" />
          聚合
        </label>
        <select
          v-if="aggregate"
          :value="aggWindow"
          class="select"
          style="width: 132px"
          @change="(e) => { aggWindow = Number((e.target as HTMLSelectElement).value); page = 1; load() }"
        >
          <option v-for="w in AGG_WINDOWS" :key="w.value" :value="w.value">{{ w.label }}</option>
        </select>
        <span v-if="filtered" class="chip" title="当前筛选条件">
          已筛选 <button class="chip-x" @click="clearFilters">✕</button>
        </span>
        <div class="spacer"></div>
        <span v-if="!aggregate" class="muted">第 {{ page }} / {{ pages }} 页</span>
        <span v-else class="muted">聚合视图（按源地址 + 规则）</span>
      </div>

      <div v-if="selected.size" class="bulkbar">
        <strong>已选 {{ selected.size }} 条</strong>
        <span class="muted">|</span>
        <button class="btn btn-sm btn-danger" :disabled="busy" @click="bulkBlock()">封禁 1 小时</button>
        <button class="btn btn-sm" :disabled="busy" @click="bulkWhitelist()">加入白名单</button>
        <button class="btn btn-sm" @click="copySelected()">复制地址</button>
        <button class="btn btn-sm btn-ghost" @click="selected = new Set()">取消选择</button>
      </div>

      <div class="table-wrap">
        <table class="dt">
          <thead>
            <tr>
              <th class="col-check"><input type="checkbox" :checked="allChecked" @change="toggleAll" /></th>
              <th>时间</th><th>源地址</th><th v-if="aggregate" class="col-num">命中</th><th>目的端口</th><th>协议</th><th>命中规则</th><th>动作</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="(r, i) in rows" :key="r.id"
              :class="{ selected: selected.has(r.id), cursor: i === cursor }"
              @click="cursor = i"
            >
              <td class="col-check"><input type="checkbox" :checked="selected.has(r.id)" @change="toggle(r.id)" /></td>
              <td class="mono muted">
                {{ fmtTime(r.timestamp_ns) }}
                <div v-if="aggregate && r.first_seen_ns" class="cell-sub mono">起 {{ fmtTime(r.first_seen_ns) }}</div>
              </td>
              <td><IpLink :ip="r.src_ip" /></td>
              <td v-if="aggregate" class="col-num mono"><b>{{ r.hits || 1 }}</b></td>
              <td class="mono">
                {{ aggregate && r.dst_ports?.length ? r.dst_ports.map((p) => ':' + p).join(' ') : (r.dst_port || '—') }}
              </td>
              <td class="muted">{{ r.protocol }}</td>
              <td>{{ reasonLabel(r.reason) }}</td>
              <td>
                <span class="state" :class="r.action === 'DROP' ? 'danger' : 'ok'">
                  <span class="dot" :class="r.action === 'DROP' ? 'danger' : 'ok'"></span>{{ r.action }}
                </span>
              </td>
              <td class="col-actions">
                <div class="row-actions">
                  <button class="btn btn-sm btn-danger" :disabled="busy" @click.stop="blockIp(r.src_ip)">封禁</button>
                  <button class="btn btn-sm" :disabled="busy" @click.stop="whitelistIp(r.src_ip)">加白</button>
                  <button class="btn btn-sm btn-ghost" @click.stop="openDrawer(aggregate ? 'IP 详情' : '事件详情', 'event', r)">详情</button>
                </div>
              </td>
            </tr>
            <tr v-if="!rows.length"><td colspan="8" class="empty"><div class="title">没有匹配的事件</div>调整筛选条件或稍后刷新</td></tr>
          </tbody>
        </table>
      </div>

      <div class="tfoot">
        <span v-if="aggregate">
          聚合视图：{{ fmtInt(total) }} 组（源地址 + 规则）· 覆盖窗口 {{ fmtInt(windowSize) }} 条原始事件 ·
          关闭「聚合」可逐条查看
        </span>
        <span v-else>
          每页 {{ pageSize }} 条 · 环形缓冲超过 {{ fmtInt(windowSize) }} 条后旧事件会被覆盖 ·
          <kbd>j</kbd>/<kbd>k</kbd> 移动 · <kbd>x</kbd> 选择 · <kbd>b</kbd> 封禁 · <kbd>Enter</kbd> 详情
        </span>
        <div v-if="!aggregate" class="pager">
          <button class="btn btn-sm" :disabled="page <= 1 || loading" @click="prevPage">上一页</button>
          <button class="btn btn-sm" :disabled="page >= pages || loading" @click="nextPage">下一页</button>
        </div>
      </div>
    </PanelCard>
  </div>
</template>

<style scoped>
.chip {
  display: inline-flex; align-items: center; gap: 4px;
  font-size: 11px; padding: 2px 6px; border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm); color: var(--text-2);
}
.chip-x { border: none; background: none; color: var(--text-3); cursor: pointer; padding: 0 2px; }
.chip-x:hover { color: var(--danger); }
.dt tbody tr.cursor td { background: var(--surface-hover); }
</style>
