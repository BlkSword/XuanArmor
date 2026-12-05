<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import PanelCard from '../components/PanelCard.vue'
import IpLink from '../components/IpLink.vue'
import ToggleSwitch from '../components/ToggleSwitch.vue'
import { api } from '../api/client'
import { toast } from '../stores/app'
import { openDrawer, openModal } from '../stores/ui'
import type { AttackEvent, BlockEntry, IpGroup, ThreatIntelFeed, WhitelistEntry } from '../api/types'
import { fmtDuration, fmtInt, fmtTime, reasonLabel } from '../utils/format'

type Tab = 'pending' | 'black' | 'white' | 'groups' | 'geo' | 'feeds'
const tab = ref<Tab>('pending')

/* ── 待封禁（v0.5.8） ───────────────────────────────────────
 * 名单页只处理"该不该封"：展示攻击事件里**尚未进入黑名单**的来源（按命中数降序），
 * 一键封禁/加白后即消失。全量分析与时间筛选留给「攻击事件」页，两页不重复。
 */
const events = ref<AttackEvent[]>([])
const eventTotal = ref(0)
const eventAuto = ref(true)
const eventsLoading = ref(false)
let eventTimer: number | undefined

/** 当前黑名单里的地址集合（用于把"已封禁"的源从待封禁列表里排除）。 */
const blockedSet = ref<Set<string>>(new Set())

async function loadBlockedSet() {
  const set = new Set<string>()
  const pageSize = 2000
  let offset = 0
  for (let i = 0; i < 5; i++) {
    const r = await api.blacklist({ limit: pageSize, offset })
    r.items.forEach((b) => set.add(b.ip))
    if (r.items.length < pageSize || offset + r.items.length >= r.total) break
    offset += pageSize
  }
  blockedSet.value = set
}

async function loadEvents() {
  eventsLoading.value = true
  try {
    // 服务端按「源 + 规则」聚合（覆盖整个 1000 条窗口），再在本地剔除已封禁来源
    const [page] = await Promise.all([api.attackEvents({ limit: 200, aggregate: true }), loadBlockedSet()])
    const pending = page.items.filter((e) => !blockedSet.value.has(e.src_ip))
    events.value = pending
    eventTotal.value = pending.length
  } catch (e) {
    toast('加载事件失败', String(e), 'danger')
  } finally {
    eventsLoading.value = false
  }
}
function scheduleEvents() {
  if (eventTimer) window.clearTimeout(eventTimer)
  eventTimer = undefined
  if (!eventAuto.value) return
  eventTimer = window.setTimeout(async () => {
    await loadEvents()
    scheduleEvents()
  }, 5000)
}
watch(eventAuto, () => scheduleEvents())
async function blockFromEvent(e: AttackEvent, hours = 1) {
  try {
    await api.block(e.src_ip, hours * 3600)
    toast('已封禁', e.src_ip + ' · ' + hours + ' 小时', 'ok')
    await loadEvents()
  } catch (err) {
    toast('封禁失败', String(err), 'danger')
  }
}
async function allowFromEvent(e: AttackEvent) {
  try {
    await api.addWhitelist(e.src_ip + '/32')
    toast('已加入白名单', e.src_ip, 'ok')
  } catch (err) {
    toast('加白失败', String(err), 'danger')
  }
}

/* ── 黑名单（服务端分页） ───────────────────────────────── */
const blocks = ref<BlockEntry[]>([])
const total = ref(0)
const q = ref('')
const reason = ref('all')
const origin = ref('all')
const page = ref(1)
const pageSize = 100
const selected = ref<Set<string>>(new Set())
const busy = ref(false)
const loading = ref(false)
const pages = computed(() => Math.max(1, Math.ceil(total.value / pageSize)))
const reasonOptions = ref<string[]>([])
const originOptions = ref<string[]>([])
const allChecked = computed(() => blocks.value.length > 0 && blocks.value.every((b) => selected.value.has(b.ip)))

/* ── 白名单 ─────────────────────────────────────────────── */
const whites = ref<WhitelistEntry[]>([])

/* ── IP 组（v0.5.8）：名单/项目目标用 @组名 引用 ────────── */
const groups = ref<IpGroup[]>([])
const groupBusy = ref(false)
const newGroup = ref({ name: '', description: '', cidrs: '' })

async function loadGroups() {
  groups.value = await api.ipGroups()
}
async function saveGroups(next: IpGroup[], tip: string) {
  groupBusy.value = true
  try {
    await api.saveIpGroups(next)
    await loadGroups()
    toast('IP 组已更新', tip, 'ok')
  } catch (e) {
    toast('保存失败', String(e), 'danger')
  } finally {
    groupBusy.value = false
  }
}
async function addGroup() {
  const name = newGroup.value.name.trim().replace(/^@/, '')
  if (!name) return toast('请输入组名', '', 'warn')
  if (groups.value.some((g) => g.name === name)) return toast('组名已存在', name, 'warn')
  const cidrs = newGroup.value.cidrs.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
  if (!cidrs.length) return toast('请填写至少一个 IP/CIDR', '', 'warn')
  await saveGroups(
    [...groups.value, { name, description: newGroup.value.description.trim(), cidrs }],
    name + ' · ' + cidrs.length + ' 条地址',
  )
  newGroup.value = { name: '', description: '', cidrs: '' }
}
async function removeGroup(name: string) {
  await saveGroups(groups.value.filter((g) => g.name !== name), '已删除 ' + name)
}

/* ── 地域与 ASN ─────────────────────────────────────────── */
const geoEnabled = ref(false)
const geoDefault = ref<'pass' | 'drop'>('pass')
const countries = ref('CN, SG')
const allowCountries = ref('')
const asns = ref('')
const csvPath = ref('/etc/xuanarmor/geoip.csv')
const geoBusy = ref(false)

/* ── 情报源（v0.5.5，GET /api/threat-intel） ─────────────── */
const feeds = ref<ThreatIntelFeed[]>([])
const feedBusy = ref(false)

async function loadFeeds() {
  feeds.value = await api.threatIntel()
}
async function syncFeeds() {
  feedBusy.value = true
  try {
    await api.syncThreatIntel()
    toast('已触发威胁情报同步', '后台拉取完成后状态会更新', 'ok')
    window.setTimeout(() => void loadFeeds(), 2500)
  } catch (e) {
    toast('同步失败', String(e), 'danger')
  } finally {
    feedBusy.value = false
  }
}

async function load() {
  loading.value = true
  try {
    const [b, w] = await Promise.all([
      api.blacklist({
        limit: pageSize,
        offset: (page.value - 1) * pageSize,
        q: q.value.trim() || undefined,
        reason: reason.value !== 'all' ? reason.value : undefined,
        origin: origin.value !== 'all' ? origin.value : undefined,
      }),
      api.whitelist(),
    ])
    blocks.value = b.items
    total.value = b.total
    const maxPage = Math.max(1, Math.ceil(b.total / pageSize))
    if (page.value > maxPage) {
      page.value = maxPage
      return load()
    }
    whites.value = w
    reasonOptions.value = [...new Set([...reasonOptions.value, ...b.items.map((x) => x.reason).filter(Boolean)])]
    originOptions.value = [...new Set([...originOptions.value, ...b.items.map((x) => x.origin).filter(Boolean)])]
    // 翻页/筛选后清空跨页选中，避免批量解除误伤不可见条目
    selected.value = new Set()
  } finally {
    loading.value = false
  }
}

let filterTimer: number | undefined
watch([q, reason, origin], () => {
  if (filterTimer) window.clearTimeout(filterTimer)
  filterTimer = window.setTimeout(() => {
    page.value = 1
    load()
  }, 250)
})

const onSaved = () => load()
onMounted(async () => {
  window.addEventListener('xuanarmor:saved', onSaved)
  await loadEvents().catch(() => {})
  scheduleEvents()
  await load()
  await loadGroups().catch(() => {})
  await loadFeeds().catch(() => {})
  const cfg = await api.config()
  geoEnabled.value = !!cfg.geoip_enabled
  geoDefault.value = cfg.geoip_default_action === 1 ? 'drop' : 'pass'
  const g = (cfg as unknown as { geoip?: Record<string, unknown> }).geoip || {}
  countries.value = ((g.block_countries as string[]) || []).join(', ')
  allowCountries.value = ((g.allow_countries as string[]) || []).join(', ')
  asns.value = ((g.block_asns as string[]) || []).join(', ')
  if (g.country_blocks_csv) csvPath.value = String(g.country_blocks_csv)
})
onBeforeUnmount(() => {
  if (filterTimer) window.clearTimeout(filterTimer)
  window.removeEventListener('xuanarmor:saved', onSaved)
})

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
function toggle(ip: string) {
  const next = new Set(selected.value)
  next.has(ip) ? next.delete(ip) : next.add(ip)
  selected.value = next
}
function toggleAll() {
  const next = new Set(selected.value)
  if (allChecked.value) blocks.value.forEach((b) => next.delete(b.ip))
  else blocks.value.forEach((b) => next.add(b.ip))
  selected.value = next
}
async function unblock(ip: string) {
  await api.unblock(ip)
  toast('已解除封禁', ip, 'ok')
  load()
}
async function bulkUnblock() {
  busy.value = true
  const ips = [...selected.value]
  try {
    for (const ip of ips) await api.unblock(ip)
    toast('已解除 ' + ips.length + ' 条封禁', '数据面立即生效', 'ok')
    selected.value = new Set()
    load()
  } finally {
    busy.value = false
  }
}
async function delWhite(cidr: string) {
  await api.delWhitelist(cidr)
  toast('已移除白名单', cidr, 'warn')
  load()
}
/** 只清理当前页中已过期的封禁（服务端分页后不再全量遍历）。 */
async function unblockAllExpired() {
  busy.value = true
  try {
    const expired = blocks.value.filter((b) => b.expires_ns && b.expires_ns <= Date.now() * 1e6)
    for (const b of expired) await api.unblock(b.ip)
    toast('已清理当前页过期封禁', expired.length + ' 条', 'ok')
    load()
  } finally {
    busy.value = false
  }
}
async function saveGeo() {
  geoBusy.value = true
  try {
    await api.patchConfig({
      geoip_enabled: geoEnabled.value,
      geoip_default_action: geoDefault.value === 'drop' ? 1 : 0,
    })
    toast('GeoIP 策略已保存', geoEnabled.value ? '运行时生效' : '已停用', 'ok')
  } finally {
    geoBusy.value = false
  }
}
async function reloadGeo() {
  geoBusy.value = true
  try {
    await api.reloadGeoIp()
    toast('GeoIP CSV 已重载', csvPath.value, 'ok')
  } catch (e) {
    toast('重载失败', String(e), 'danger')
  } finally {
    geoBusy.value = false
  }
}
</script>

<template>
  <div class="page">
    <div class="page-head">
      <div class="page-title">名单</div>
      <div class="page-meta">
        黑名单 <span class="mono">{{ fmtInt(total) }}</span> · 白名单
        <span class="mono">{{ fmtInt(whites.length) }}</span> · 地域 {{ geoEnabled ? '已启用' : '已停用' }}
      </div>
      <div class="page-actions">
        <button class="btn btn-sm" :disabled="loading" @click="load">刷新</button>
        <button v-if="tab === 'black'" class="btn btn-primary btn-sm" @click="openModal('封禁 IP', 'block-ip')">封禁 IP</button>
        <button v-else-if="tab === 'white'" class="btn btn-primary btn-sm" @click="openModal('添加白名单', 'whitelist')">添加白名单</button>
        <template v-else-if="tab === 'feeds'">
          <span class="state" :class="feeds.length ? 'ok' : 'warn'">
            <span class="dot" :class="feeds.length ? 'ok' : 'warn'"></span>{{ feeds.length }} 个 feed
          </span>
          <button class="btn btn-primary btn-sm" :disabled="feedBusy" @click="syncFeeds">{{ feedBusy ? '触发中…' : '同步全部' }}</button>
        </template>
        <template v-else>
          <button class="btn btn-sm" :disabled="geoBusy" @click="reloadGeo">重载 CSV</button>
          <button class="btn btn-primary btn-sm" :disabled="geoBusy" @click="saveGeo">保存</button>
        </template>
      </div>
    </div>

    <PanelCard flush>
      <div class="tabs">
        <button class="tab" :class="{ active: tab === 'pending' }" @click="tab = 'pending'">
          待封禁 <span class="nav-badge">{{ eventTotal }}</span>
        </button>
        <button class="tab" :class="{ active: tab === 'black' }" @click="tab = 'black'">
          IP 黑名单 <span class="nav-badge">{{ fmtInt(total) }}</span>
        </button>
        <button class="tab" :class="{ active: tab === 'white' }" @click="tab = 'white'">
          IP 白名单 <span class="nav-badge">{{ whites.length }}</span>
        </button>
        <button class="tab" :class="{ active: tab === 'groups' }" @click="tab = 'groups'">
          IP 组 <span class="nav-badge">{{ groups.length }}</span>
        </button>
        <button class="tab" :class="{ active: tab === 'geo' }" @click="tab = 'geo'">
          地域与 ASN
        </button>
        <button class="tab" :class="{ active: tab === 'feeds' }" @click="tab = 'feeds'">
          情报源 <span class="nav-badge">{{ feeds.length }}</span>
        </button>
      </div>

      <template v-if="tab === 'pending'">
        <div class="toolbar">
          <span class="muted">
            {{ eventTotal }} 个来源尚未封禁（已排除黑名单内的 {{ blockedSet.size }} 个地址，窗口 1000 条）
          </span>
          <div class="spacer"></div>
          <label class="row" style="gap: 6px; font-size: 12px">
            <ToggleSwitch :model-value="eventAuto" @update:model-value="(v: boolean) => (eventAuto = v)" />
            自动刷新
          </label>
          <button class="btn btn-sm" :disabled="eventsLoading" @click="loadEvents()">
            {{ eventsLoading ? '刷新中…' : '刷新' }}
          </button>
        </div>
        <div class="table-wrap">
          <table class="dt">
            <thead><tr><th>源地址</th><th class="col-num">命中</th><th>最近时间</th><th>命中规则</th><th>目的端口</th><th class="col-actions">处理</th></tr></thead>
            <tbody>
              <tr v-for="e in events" :key="e.id">
                <td><IpLink :ip="e.src_ip" /></td>
                <td class="col-num mono"><b>{{ e.hits || 1 }}</b></td>
                <td class="mono muted">
                  {{ fmtTime(e.timestamp_ns) }}
                  <div v-if="e.first_seen_ns" class="cell-sub mono">起 {{ fmtTime(e.first_seen_ns) }}</div>
                </td>
                <td>{{ e.reason || e.rule }}</td>
                <td class="mono muted">
                  {{ e.dst_ports?.length ? e.dst_ports.map((p) => ':' + p).join(' ') : ':' + e.dst_port }}
                </td>
                <td class="col-actions">
                  <div class="row-actions">
                    <button class="btn btn-sm btn-danger" @click="blockFromEvent(e, 1)">封禁 1 小时</button>
                    <button class="btn btn-sm" @click="allowFromEvent(e)">加白</button>
                    <button class="btn btn-sm" @click="openDrawer('事件详情', 'event', e as unknown as Record<string, unknown>)">详情</button>
                  </div>
                </td>
              </tr>
              <tr v-if="!events.length"><td colspan="6" class="empty"><div class="title">没有待封禁的来源</div>窗口内的攻击来源都已加入黑名单，或暂无事件</td></tr>
            </tbody>
          </table>
        </div>
        <div class="panel-note">
          同源 + 同规则的重复命中已合并为一行；已封禁的来源不在此列表。
          封禁/加白后立即下发到数据面；全量分析与时间筛选去「攻击事件」页。
        </div>
      </template>

      <template v-else-if="tab === 'black'">
        <div class="toolbar">
          <div class="search-inline"><span>⌕</span><input v-model="q" placeholder="搜索 IP / 原因 / 来源" /></div>
          <select v-model="reason" class="select" style="width: 132px">
            <option value="all">全部原因</option>
            <option v-for="r in reasonOptions" :key="r" :value="r">{{ reasonLabel(r) }}</option>
          </select>
          <select v-model="origin" class="select" style="width: 122px">
            <option value="all">全部来源</option>
            <option v-for="o in originOptions" :key="o" :value="o">{{ o }}</option>
          </select>
          <div class="spacer"></div>
          <span class="muted">第 {{ page }} / {{ pages }} 页</span>
          <button class="btn btn-ghost btn-sm" :disabled="busy" @click="unblockAllExpired">清理当前页过期</button>
        </div>

        <div v-if="selected.size" class="bulkbar">
          <strong>已选 {{ selected.size }} 项</strong>
          <span class="muted">|</span>
          <button class="btn btn-sm btn-danger" :disabled="busy" @click="bulkUnblock()">解除封禁</button>
          <button class="btn btn-sm btn-ghost" @click="selected = new Set()">取消选择</button>
        </div>

        <div class="table-wrap">
          <table class="dt">
            <thead>
              <tr>
                <th class="col-check"><input type="checkbox" :checked="allChecked" @change="toggleAll" /></th>
                <th>IP 地址</th><th>封禁原因</th><th>来源</th><th class="col-num">命中次数</th>
                <th>到期时间</th><th class="col-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="b in blocks" :key="b.ip" :class="{ selected: selected.has(b.ip) }">
                <td class="col-check"><input type="checkbox" :checked="selected.has(b.ip)" @change="toggle(b.ip)" /></td>
                <td><IpLink :ip="b.ip" :count="b.hits" /></td>
                <td>
                  {{ reasonLabel(b.reason) }}
                  <span v-if="b.last_reason" class="muted">/ 叠加 {{ reasonLabel(b.last_reason) }}</span>
                </td>
                <td class="muted">{{ b.origin }}</td>
                <td class="col-num mono">{{ fmtInt(b.hits) }}</td>
                <td>
                  <span v-if="!b.expires_ns" class="state danger"><span class="dot danger"></span>永久</span>
                  <span v-else class="mono muted">{{ fmtDuration(b.expires_ns) }}</span>
                </td>
                <td class="col-actions">
                  <div class="row-actions">
                    <button class="btn btn-sm" @click="unblock(b.ip)">解除</button>
                    <button class="btn btn-sm" @click="openDrawer('IP 详情', 'ip', { ip: b.ip, count: b.hits })">详情</button>
                  </div>
                </td>
              </tr>
              <tr v-if="!blocks.length"><td colspan="7" class="empty"><div class="title">黑名单为空</div>没有正在封禁的源地址；可在攻击事件里就地封禁</td></tr>
            </tbody>
          </table>
        </div>
        <div class="tfoot">
          <span>本页 {{ blocks.length }} 条 / 共 {{ fmtInt(total) }} 条 · 服务端分页，白名单优先级最高、黑名单在防护项目之前生效</span>
          <div class="pager">
            <button class="btn btn-sm" :disabled="page <= 1 || loading" @click="prevPage">上一页</button>
            <button class="btn btn-sm" :disabled="page >= pages || loading" @click="nextPage">下一页</button>
          </div>
        </div>
      </template>

      <template v-else-if="tab === 'white'">
        <div class="table-wrap">
          <table class="dt">
            <thead><tr><th>CIDR</th><th>备注</th><th class="col-actions">操作</th></tr></thead>
            <tbody>
              <tr v-for="w in whites" :key="w.cidr">
                <td class="mono cell-main">{{ w.cidr }}</td>
                <td class="muted">{{ w.note || '—' }}</td>
                <td class="col-actions">
                  <div class="row-actions"><button class="btn btn-sm" @click="delWhite(w.cidr)">移除</button></div>
                </td>
              </tr>
              <tr v-if="!whites.length"><td colspan="3" class="empty"><div class="title">暂无白名单</div>白名单命中的源地址跳过所有防护模块</td></tr>
            </tbody>
          </table>
        </div>
        <div class="panel-note">白名单优先级最高；误封回滚时优先加白而不是删黑名单。</div>
      </template>

      <template v-else-if="tab === 'groups'">
        <div class="quick-add">
          <input v-model="newGroup.name" class="input" placeholder="组名（如 cdn、办公室出口）" style="width: 200px" @keyup.enter="addGroup" />
          <input v-model="newGroup.cidrs" class="input mono" placeholder="10.0.0.0/24, 203.0.113.7（逗号/空格/换行分隔）" style="flex: 1" @keyup.enter="addGroup" />
          <input v-model="newGroup.description" class="input" placeholder="备注（可选）" style="width: 160px" @keyup.enter="addGroup" />
          <button class="btn btn-primary btn-sm" :disabled="groupBusy" @click="addGroup">添加组</button>
        </div>
        <div class="table-wrap">
          <table class="dt">
            <thead><tr><th>组名</th><th class="col-num">地址数</th><th>内容</th><th>备注</th><th class="col-actions">操作</th></tr></thead>
            <tbody>
              <tr v-for="g in groups" :key="g.name">
                <td class="mono cell-main">@{{ g.name }}</td>
                <td class="col-num mono">{{ g.cidrs.length }}</td>
                <td class="mono muted" style="max-width: 520px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap">
                  {{ g.cidrs.slice(0, 6).join(', ') }}{{ g.cidrs.length > 6 ? ' …' : '' }}
                </td>
                <td class="muted">{{ g.description || '—' }}</td>
                <td class="col-actions">
                  <div class="row-actions">
                    <button class="btn btn-sm" :disabled="groupBusy" @click="removeGroup(g.name)">删除</button>
                  </div>
                </td>
              </tr>
              <tr v-if="!groups.length">
                <td colspan="5" class="empty"><div class="title">暂无 IP 组</div>建组后可在黑名单/白名单/防护项目目标里用 <span class="mono">@组名</span> 引用</td></tr>
            </tbody>
          </table>
        </div>
        <div class="panel-note">
          引用方式：名单或项目目标里直接写 <span class="mono">@组名</span>，保存时展开成组内全部地址；
          改组内容会自动重建依赖它的白名单/黑名单/项目规则。
        </div>
      </template>

      <template v-else-if="tab === 'feeds'">
        <div class="table-wrap">
          <table class="dt">
            <thead><tr><th>名称</th><th>来源 URL</th><th style="width:86px">动作</th><th class="col-num" style="width:78px">间隔</th><th style="width:150px">上次同步</th><th style="width:110px">结果</th></tr></thead>
            <tbody>
              <tr v-for="f in feeds" :key="f.name">
                <td class="cell-main">{{ f.name }}</td>
                <td class="mono muted" :title="f.url">{{ f.url }}</td>
                <td><span class="badge" :class="f.action === 'drop' ? 'bad' : 'ok'">{{ f.action.toUpperCase() }}</span></td>
                <td class="col-num mono muted">{{ Math.round(f.interval_s / 60) }}m</td>
                <td class="mono muted">{{ f.last_sync_ns ? fmtTime(f.last_sync_ns) : '本进程未同步' }}</td>
                <td>
                  <span v-if="f.last_error" class="state danger" :title="f.last_error"><span class="dot danger"></span>失败</span>
                  <span v-else-if="f.last_ok" class="state ok"><span class="dot ok"></span>+{{ fmtInt(f.last_added) }}</span>
                  <span v-else class="muted">—</span>
                </td>
              </tr>
              <tr v-if="!feeds.length"><td colspan="6" class="empty"><div class="title">未配置威胁情报 feed</div>在 config.toml 的 [threat_intel] 下添加 feeds 后重启</td></tr>
            </tbody>
          </table>
        </div>
        <div class="panel-note">同步状态只保留在当前进程内；「同步全部」只触发一次，不改变各自的周期。</div>
      </template>

      <template v-else-if="tab === 'geo'">
        <div class="geo-body">
          <div class="setting-row">
            <div class="sr-main">
              <div class="sr-title">启用 GeoIP 匹配</div>
              <div class="sr-desc">关闭时数据面跳过 GeoIP 表（零开销）</div>
            </div>
            <ToggleSwitch v-model="geoEnabled" />
          </div>
          <div class="setting-row">
            <div class="sr-main">
              <div class="sr-title">默认动作</div>
              <div class="sr-desc">未命中放行列表时的行为；放行列表为空且默认 DROP 会拦截所有非白名单流量</div>
            </div>
            <div class="segmented">
              <button :class="{ active: geoDefault === 'pass' }" @click="geoDefault = 'pass'">PASS</button>
              <button :class="{ active: geoDefault === 'drop' }" @click="geoDefault = 'drop'">DROP</button>
            </div>
          </div>
          <div class="grid grid-2" style="margin-top: 12px">
            <div class="field"><label class="field-label">阻断国家/地区（ISO 代码，逗号分隔）</label><input v-model="countries" class="input mono" placeholder="RU, KP" /></div>
            <div class="field"><label class="field-label">放行国家/地区（默认 DROP 时生效）</label><input v-model="allowCountries" class="input mono" placeholder="CN, SG" /></div>
            <div class="field"><label class="field-label">阻断 ASN</label><input v-model="asns" class="input mono" placeholder="4134, 4837" /></div>
            <div class="field"><label class="field-label">国家 CSV 路径</label><input v-model="csvPath" class="input mono" /></div>
          </div>
        </div>
        <div class="panel-note">CSV 格式 <span class="mono">network,country_iso</span>，支持 IPv4/IPv6 CIDR；最多写入 4096 条 LPM 表项，超出后按文件顺序截断。</div>
      </template>
    </PanelCard>
  </div>
</template>

<style scoped>
.geo-body { padding: 16px 18px 4px; }
</style>
