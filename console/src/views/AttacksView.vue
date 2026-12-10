<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PanelCard from '../components/PanelCard.vue'
import IpLink from '../components/IpLink.vue'
import { api } from '../api/client'
import { toast } from '../stores/app'
import { openDrawer } from '../stores/ui'
import type { AttackEvent } from '../api/types'
import { fmtInt, fmtTime, reasonLabel } from '../utils/format'
import UiSelect from '../components/UiSelect.vue'

const PROTO_OPTIONS = [
  { value: 'all', label: '全部协议' },
  { value: 'tcp', label: 'TCP' },
  { value: 'udp', label: 'UDP' },
  { value: 'icmp', label: 'ICMP' },
]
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
const AGG_WINDOW_OPTIONS = AGG_WINDOWS.map((w) => ({ value: w.value, label: w.label }))
function onAggWindow(v: string | number) {
  aggWindow.value = Number(v)
  page.value = 1
  load()
}

const PROTO_NUM: Record<string, number> = { tcp: 6, udp: 17, icmp: 1 }
const pages = computed(() => Math.max(1, Math.ceil(total.value / pageSize)))
const allChecked = computed(() => rows.value.length > 0 && rows.value.every((r) => selected.value.has(r.id)))
const filtered = computed(() => !!(q.value.trim() || proto.value !== 'all'))
/** 批量条上的合计：聚合视图里一条记录代表多次命中。 */
const selectedHits = computed(() =>
  rows.value.filter((r) => selected.value.has(r.id)).reduce((a, r) => a + (aggregate.value ? r.hits || 1 : 1), 0),
)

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
function setAggregate(v: boolean) {
  if (aggregate.value === v) return
  aggregate.value = v
  page.value = 1
  load()
}
/** 详情：聚合行看「源 IP 画像」（一条代表多次命中），逐条行看单条事件。 */
function openDetail(r: AttackEvent) {
  if (aggregate.value) openDrawer('IP 详情', 'ip', { ip: r.src_ip, count: r.hits || 1 })
  else openDrawer('事件详情', 'event', r as unknown as Record<string, unknown>)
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
  // 焦点在按钮 / 下拉 / 弹层里时，按键归控件自己：Enter / Space 是「激活 / 选中」，
  // 方向键是「移动选项」，不能同时移动表格光标或打开行详情（否则点下拉会弹出抽屉）。
  if (el && el.closest('button, a, [role="combobox"], [role="listbox"], [role="switch"], [role="tab"], .ui-select, .ui-select-pop')) return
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
      <div>
        <h1 class="page-title">攻击事件</h1>
        <div class="page-meta">
          <span>窗口内 <span class="mono">{{ fmtInt(total) }}</span> {{ aggregate ? '组' : '条' }}</span>
          <span>·</span>
          <span>服务端保留最近 <span class="mono">{{ fmtInt(windowSize) }}</span> 条</span>
          <template v-if="aggregate">
            <span>·</span>
            <span>同一源 + 同一规则合并为一行</span>
          </template>
        </div>
      </div>
      <div class="page-actions">
        <div class="segmented" role="group" aria-label="视图">
          <button type="button" :class="{ active: aggregate }" @click="setAggregate(true)">聚合</button>
          <button type="button" :class="{ active: !aggregate }" @click="setAggregate(false)">逐条</button>
        </div>
        <button class="btn btn-sm" type="button" :disabled="loading" @click="load">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 11-2.64-6.36M21 3v6h-6" /></svg>
          刷新
        </button>
      </div>
    </div>

    <PanelCard flush>
      <div class="toolbar">
        <div class="search-inline">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"><path d="M11 19a8 8 0 100-16 8 8 0 000 16zM21 21l-4.3-4.3" /></svg>
          <input ref="searchEl" v-model="q" placeholder="搜索源 IP / 命中规则（按 / 聚焦）" aria-label="搜索" />
        </div>
        <UiSelect v-model="proto" :options="PROTO_OPTIONS" label="协议" />
        <UiSelect
          v-if="aggregate"
          :model-value="aggWindow"
          :options="AGG_WINDOW_OPTIONS"
          label="聚合时间窗口"
          :min-width="128"
          @change="onAggWindow"
        />
        <span v-if="filtered" class="chip" title="当前筛选条件">
          已筛选
          <button class="chip-x" type="button" aria-label="清除筛选" @click="clearFilters">
            <svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M18 6 6 18M6 6l12 12" /></svg>
          </button>
        </span>
        <span class="spacer"></span>
        <span v-if="!aggregate" class="muted">第 {{ page }} / {{ pages }} 页</span>
        <span v-else class="muted">按命中次数降序</span>
      </div>

      <div v-if="selected.size" class="bulkbar">
        <span>已选 <b>{{ selected.size }}</b> {{ aggregate ? '组' : '条' }}<template v-if="aggregate"> · 合计 <b>{{ fmtInt(selectedHits) }}</b> 次命中</template></span>
        <span class="spacer"></span>
        <button class="btn btn-sm btn-danger" type="button" :disabled="busy" @click="bulkBlock()">封禁 1 小时</button>
        <button class="btn btn-sm" type="button" :disabled="busy" @click="bulkWhitelist()">加入白名单</button>
        <button class="btn btn-sm" type="button" @click="copySelected()">复制地址</button>
        <button class="btn btn-sm btn-ghost" type="button" @click="selected = new Set()">取消选择</button>
      </div>

      <div class="table-wrap">
        <table class="dt">
          <thead>
            <tr>
              <th class="col-check"><input type="checkbox" :checked="allChecked" aria-label="全选本页" @change="toggleAll" /></th>
              <th>{{ aggregate ? '最近命中' : '时间' }}</th>
              <th>源地址</th>
              <th v-if="aggregate" class="col-num">命中次数</th>
              <th>目的端口</th>
              <th>协议</th>
              <th>命中规则</th>
              <th>动作</th>
              <th class="col-actions">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="(r, i) in rows" :key="r.id"
              class="clickable"
              :class="{ selected: selected.has(r.id), cursor: i === cursor }"
              @click="cursor = i"
            >
              <td class="col-check"><input type="checkbox" :checked="selected.has(r.id)" :aria-label="'选择 ' + r.src_ip" @change="toggle(r.id)" @click.stop /></td>
              <td class="mono muted">
                <div class="cell-stack">
                  <span>{{ fmtTime(r.timestamp_ns) }}</span>
                  <span v-if="aggregate && r.first_seen_ns" class="sub">起 {{ fmtTime(r.first_seen_ns) }}</span>
                </div>
              </td>
              <td><IpLink :ip="r.src_ip" /></td>
              <td v-if="aggregate" class="col-num cell-main">{{ fmtInt(r.hits || 1) }}</td>
              <td>
                <span v-if="aggregate && r.dst_ports?.length" class="port-chips">
                  <span v-for="p in r.dst_ports" :key="p">{{ p }}</span>
                </span>
                <span v-else class="mono">{{ r.dst_port || '—' }}</span>
              </td>
              <td>{{ r.protocol }}</td>
              <td>
                {{ reasonLabel(r.reason) }}
                <span v-if="r.blocked" class="tag tag-warn" title="该来源已被封禁，规则列显示的是原始封禁原因">已封禁</span>
              </td>
              <td><span class="pill" :class="r.action === 'DROP' ? 'danger' : 'ok'">{{ r.action }}</span></td>
              <td class="col-actions">
                <div class="row-actions">
                  <button class="btn btn-sm btn-danger" type="button" :disabled="busy" @click.stop="blockIp(r.src_ip)">封禁</button>
                  <button class="btn btn-sm" type="button" :disabled="busy" @click.stop="whitelistIp(r.src_ip)">加白</button>
                  <button class="btn btn-sm btn-ghost" type="button" @click.stop="openDetail(r)">详情</button>
                </div>
              </td>
            </tr>
            <template v-if="loading && !rows.length">
              <tr v-for="n in 6" :key="'sk' + n"><td colspan="9" style="padding: 0 var(--card-pad)"><div class="skeleton" :style="{ height: '14px', width: (38 + ((n * 37) % 50)) + '%', margin: '13px 0' }"></div></td></tr>
            </template>
            <tr v-else-if="!rows.length"><td colspan="9"><div class="empty"><div class="title">没有匹配的事件</div>调整筛选条件或稍后刷新</div></td></tr>
          </tbody>
        </table>
      </div>

      <div class="tfoot">
        <span v-if="aggregate">
          聚合视图：{{ fmtInt(total) }} 组（源地址 + 规则）· 覆盖窗口 {{ fmtInt(windowSize) }} 条原始事件 · 切到「逐条」可查看单条事件
        </span>
        <span v-else>
          每页 {{ pageSize }} 条 · 环形缓冲超过 {{ fmtInt(windowSize) }} 条后旧事件会被覆盖 ·
          <kbd>j</kbd>/<kbd>k</kbd> 移动 · <kbd>x</kbd> 选择 · <kbd>b</kbd> 封禁 · <kbd>Enter</kbd> 详情
        </span>
        <div v-if="!aggregate" class="pager">
          <button class="btn btn-sm" type="button" :disabled="page <= 1 || loading" @click="prevPage">上一页</button>
          <span class="mono muted" style="padding: 0 6px">{{ page }} / {{ pages }}</span>
          <button class="btn btn-sm" type="button" :disabled="page >= pages || loading" @click="nextPage">下一页</button>
        </div>
      </div>
    </PanelCard>
  </div>
</template>
