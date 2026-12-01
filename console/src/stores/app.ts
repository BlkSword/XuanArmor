import { computed, reactive, ref } from 'vue'
import { api, demoMode as clientDemoMode, invalidateReadCache } from '../api/client'
import type { AuditEntry, Role, SeriesPoint, Stats } from '../api/types'

export const demoMode = () => clientDemoMode()

export const polls = ref(0)

/**
 * 链路状态（v0.5.6）：连续拉取失败时置为 true，顶部会显示「连接中断」而不是让页面停在
 * 上一次的 0 值上——攻击/链路抖动时用户至少知道"数据没更新"，而不是以为"没数据"。
 */
export const linkDown = ref(false)
/** 最后一次成功拉取的时间（ms），用于展示"Ns 前"。 */
export const lastOkAt = ref(0)
let consecutiveFailures = 0

/** 全局时间范围：所有趋势图共用，切换后立即重新拉取对应窗口的数据。 */
export type RangeKey = '15m' | '1h' | '6h' | '24h'
export const RANGE_SECONDS: Record<RangeKey, number> = { '15m': 900, '1h': 3600, '6h': 21600, '24h': 86400 }
export const RANGE_LABEL: Record<RangeKey, string> = { '15m': '15 分钟', '1h': '1 小时', '6h': '6 小时', '24h': '24 小时' }
/** 合法范围键，供 URL 解析与组件渲染复用。 */
export const RANGE_KEYS = Object.keys(RANGE_SECONDS) as RangeKey[]
function storedRange(): RangeKey {
  const fromUrl = new URLSearchParams(location.search).get('range')
  if (fromUrl && RANGE_KEYS.includes(fromUrl as RangeKey)) return fromUrl as RangeKey
  return '1h'
}
export const range = ref<RangeKey>(storedRange())
/** 曲线数据加载中（切换时间范围时用于显示过渡动画） */
export const seriesLoading = ref(false)
/** 版本检测结果：有新版本时右上角显示红点 */
export const updateInfo = ref<{ available: boolean; latest: string; url: string }>({ available: false, latest: '', url: '' })
export async function checkUpdate() {
  try {
    const r = await api.versionCheck()
    if (!r) return
    updateInfo.value = {
      available: !!r.update_available,
      latest: String(r.latest || ''),
      url: String(r.release_url || ''),
    }
  } catch { /* 离线环境忽略 */ }
}
export const rangeSeconds = computed(() => RANGE_SECONDS[range.value])
export const rangeLabel = computed(() => RANGE_LABEL[range.value])
/** 时间范围写进 URL，刷新/分享后仍保持同一窗口（不需要路由参数）。 */
function syncRangeUrl(next: RangeKey) {
  try {
    const url = new URL(location.href)
    if (next === '1h') url.searchParams.delete('range')
    else url.searchParams.set('range', next)
    history.replaceState(history.state, '', url.toString())
  } catch { /* 静态预览/无 history 环境忽略 */ }
}
export function setRange(next: RangeKey) {
  range.value = next
  syncRangeUrl(next)
  // 窗口变了：增量状态作废，下一轮整窗重拉
  resetSeriesState()
  refresh(true)
}
export const live = ref(false)
export const danger = ref(0)

const ROLE_KEY = 'xuanarmor-role'
/** 角色只用于控制台展示（隐藏/提示写操作），服务端仍对只读令牌返回 403。 */
function storedRole(): Role {
  try {
    return localStorage.getItem(ROLE_KEY) === 'readonly' ? 'readonly' : 'admin'
  } catch {
    return 'admin'
  }
}

export const store = reactive({
  stats: null as Stats | null,
  series: [] as SeriesPoint[],
  loading: true,
  lastUpdated: 0,
  autoRefresh: true,
  theme: localStorage.getItem('xuanarmor-theme') || 'system',
  /** 访问令牌角色（v0.5.0 RBAC-lite）：admin 可写，readonly 只读。 */
  role: storedRole(),
})

export const isReadonly = computed(() => store.role === 'readonly')
export function setRole(role: Role) {
  store.role = role
  try {
    localStorage.setItem(ROLE_KEY, role)
  } catch {
    /* 隐私模式下忽略持久化失败 */
  }
}

export const toasts = reactive<{ id: number; kind: string; title: string; desc?: string }[]>([])
let toastSeq = 0
export function toast(title: string, desc = '', kind: 'ok' | 'warn' | 'danger' | 'info' = 'ok') {
  const id = ++toastSeq
  toasts.push({ id, kind, title, desc })
  setTimeout(() => {
    const i = toasts.findIndex((t) => t.id === id)
    if (i >= 0) toasts.splice(i, 1)
  }, 3600)
}

/**
 * 审计 SSE 实时记录（v0.5.4）。
 *
 * 历史实现只建立了 `/api/audit/stream` 连接却没有消费消息，
 * 审计页的「SSE 推送」标记名不副实。这里把收到的记录缓存到全局 store，
 * 审计页顶部提示「收到 N 条新记录」，由用户决定何时刷新（避免分页错位）。
 */
export const liveAudit = reactive<{ items: AuditEntry[] }>({ items: [] })
export function pushLiveAudit(entry: AuditEntry) {
  liveAudit.items.unshift(entry)
  if (liveAudit.items.length > 50) liveAudit.items.pop()
}
export function clearLiveAudit() {
  liveAudit.items.splice(0)
}

/**
 * 时序窗口加载（v0.5.7）：能增量就只取新点。
 *
 * 每轮整窗重拉会重复传 99% 的旧数据（1h 窗口 gzip 4KB，而新增只有 1 个点）。
 * 这里维护"上次成功的窗口"：
 * - 窗口切了 / 上次被降采样 / 断档太久（> 2 分钟没更新）→ 整窗重拉；
 * - 否则带 since_ns 只取增量，拼到已有点上并裁掉窗口外的旧点。
 */
let seriesState: { hoursKey: number; downsampled: boolean; lastAt: number; lastNs: number } | null = null
const SERIES_GAP_LIMIT_MS = 120_000

async function loadSeries(): Promise<SeriesPoint[]> {
  const seconds = rangeSeconds.value
  const now = Date.now()
  const prev = seriesState
  const reusable =
    prev !== null &&
    prev.hoursKey === seconds &&
    !prev.downsampled &&
    now - prev.lastAt < SERIES_GAP_LIMIT_MS &&
    prev.lastNs > 0

  // 整窗拉取：首次、切窗口、上次被降采样、或断档太久
  if (!reusable || prev === null) {
    const page = await api.seriesPage(seconds, true)
    seriesState = {
      hoursKey: seconds,
      downsampled: page.downsampled,
      lastAt: now,
      lastNs: api.lastSeriesPointNs(page.points),
    }
    return page.points
  }

  const page = await api.seriesPage(seconds, true, prev.lastNs)
  if (!page.incremental || page.downsampled) {
    // 服务端没按增量返回（旧版本/降采样），退回整窗数据，避免拼接出错
    const full = await api.seriesPage(seconds, true)
    seriesState = {
      hoursKey: seconds,
      downsampled: full.downsampled,
      lastAt: now,
      lastNs: api.lastSeriesPointNs(full.points),
    }
    return full.points
  }
  const cutoff = now - seconds * 1000
  const trimmed = store.series.concat(page.points).filter((p) => p.t >= cutoff)
  seriesState = {
    hoursKey: seconds,
    downsampled: false,
    lastAt: now,
    lastNs: api.lastSeriesPointNs(trimmed) || prev.lastNs,
  }
  return trimmed.length ? trimmed : store.series
}

/** 切换时间范围时丢弃增量状态，下一轮整窗重拉。 */
export function resetSeriesState() {
  seriesState = null
}

export async function refresh(force = false) {
  if (!store.autoRefresh && !force) return
  if (force) seriesLoading.value = true
  try {
    // 全局轮询/手动刷新必须绕过读缓存，否则轮询会一直命中 5s TTL 拿到旧值
    const [stats, page] = await Promise.all([
      api.stats(true),
      loadSeries(),
    ])
    const series = page
    store.stats = stats
    store.series = series
    store.lastUpdated = Date.now()
    live.value = api.isLive()
    danger.value = stats.danger_level
    polls.value++
    consecutiveFailures = 0
    linkDown.value = false
    lastOkAt.value = Date.now()
  } catch (e) {
    // 保留上一次的数据，同时显式标记链路异常（连续 2 次失败才算断，避免偶发抖动闪烁）
    consecutiveFailures++
    if (consecutiveFailures >= 2) linkDown.value = true
    if (force) toast('刷新失败', String(e), 'danger')
  } finally {
    store.loading = false
    seriesLoading.value = false
  }
}

const themeMedia = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null

/** 把 system 解析成真实主题后写入 data-theme，CSS 只需 light/dark 两套。 */
export function initTheme() {
  const override = new URLSearchParams(location.search).get('theme')
  const wanted = override === 'dark' || override === 'light' ? override : store.theme
  const resolved = wanted === 'system' ? (themeMedia?.matches ? 'dark' : 'light') : wanted
  document.documentElement.dataset.theme = resolved
  window.dispatchEvent(new Event('xuanarmor:theme'))
}

if (themeMedia) {
  const onChange = () => { if (store.theme === 'system') initTheme() }
  themeMedia.addEventListener?.('change', onChange)
}

/**
 * 配色方案预览（2026-11-28）：?palette=teal|lime|mono。
 * 只写 data-palette，不进 localStorage、不改主题，去掉参数即回到默认色板。
 * 三个方案共用 B 方向的骨架，只有色相与中性色温不同。
 */
export const PALETTES = ['teal', 'lime', 'mono', 'classic'] as const
export type Palette = (typeof PALETTES)[number]
export const PALETTE_LABEL: Record<Palette, string> = {
  teal: '冷灰 · 电光青',
  lime: '午夜 · 酸绿',
  mono: '石墨 · 信号红',
  classic: '经典蓝（v2）',
}
const PALETTE_KEY = 'xuanarmor-palette'
function storedPalette(): Palette {
  const v = localStorage.getItem(PALETTE_KEY)
  return v && (PALETTES as readonly string[]).includes(v) ? (v as Palette) : 'teal'
}
export const palette = ref<Palette>(storedPalette())

function applyPalette(next: Palette) {
  const el = document.documentElement
  // classic 回到 v2 原始蓝：移除属性，让 :root 默认 token 生效
  if (next === 'classic') delete el.dataset.palette
  else el.dataset.palette = next
}

/** 切换配色：写 localStorage + 立即生效；?palette= 仍可临时覆盖（只影响当前页面）。 */
export function setPalette(next: Palette) {
  palette.value = next
  applyPalette(next)
  try { localStorage.setItem(PALETTE_KEY, next) } catch { /* 隐私模式忽略 */ }
}

export function initPalette() {
  const wanted = new URLSearchParams(location.search).get('palette')
  if (wanted === 'classic') {
    delete document.documentElement.dataset.palette
    return
  }
  if (wanted && (PALETTES as readonly string[]).includes(wanted)) {
    applyPalette(wanted as Palette)
    return
  }
  applyPalette(storedPalette())
}

/** 主题显式设置（设置页用），与右上角循环切换共用持久化键。 */
export function setTheme(next: 'system' | 'light' | 'dark') {
  store.theme = next
  try { localStorage.setItem('xuanarmor-theme', next) } catch { /* 忽略 */ }
  initTheme()
}
initPalette()
export function cycleTheme() {
  store.theme = store.theme === 'system' ? 'light' : store.theme === 'light' ? 'dark' : 'system'
  localStorage.setItem('xuanarmor-theme', store.theme)
  initTheme()
}

export const commandOpen = ref(false)
export const searchSeed = ref('')
export function openSearch(seed = '') {
  searchSeed.value = seed
  commandOpen.value = true
}

export async function logout() {
  invalidateReadCache()
  setRole('admin')
  // 清掉后端下发的 HttpOnly 会话 Cookie，否则刷新页面仍会被自动认证。
  try {
    await fetch('/api/auth/logout', { method: 'POST', credentials: 'same-origin' })
  } catch { /* 离线/演示模式忽略 */ }
  location.hash = '#/login'
}
