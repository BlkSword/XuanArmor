import * as mock from './mock'
import type {
  AttackEvent, AttackEventPage, AuditEntry, AuditVerifyReport, BlockEntry, ConfigSnapshot, CreatedToken,
  HubNode, HubStatus, IpDetail, IpGroup, L7Pattern, MapUsage, ModuleState, NotifyConfig, NotifyDelivery, PacketPage,
  PacketSample, PageResult, PortAclEntry, ProtectionProject, RawObject, Role, SeriesPoint, Stats,
  ThreatIntelFeed, TokenInfo,
  TokenListResponse, VersionInfo, WhitelistEntry,
} from './types'
import { reasonLabel } from '../utils/format'

const params = new URLSearchParams(location.search)
const initialMode = params.get('mock') === '1'
  ? 'mock'
  : params.get('live') === '1'
    ? 'live'
    : location.protocol.startsWith('http') ? 'auto' : 'mock'

export const state = {
  mode: initialMode as 'auto' | 'mock' | 'live',
  live: false,
  /** 粘性标记：只要成功连通过一次就置 true，之后失败一律按"链路中断"处理。
   *  不能用 state.live 判断——它是易变的（authCheck 失败也会置 false），
   *  会导致同时发出的 stats/series 请求里只有一个抛错，页面被刷成空数据。 */
  connectedOnce: false,
  // 浏览器侧认证完全依赖后端下发的 HttpOnly Cookie，内存中不保存任何明文令牌：
  // 一旦请求带上 Authorization: Bearer，后端会优先采信 header（auth.rs），
  // HttpOnly Cookie 的防护就被前端自己绕过了（审阅问题 P0-3 / FE-2）。
  // CLI/TUI 等非浏览器客户端仍用 Bearer（Rust 侧实现，与此无关）。
}

export const demoMode = () => state.mode === 'mock'

// ---------------------------------------------------------------- mock state
let mockSeries = mock.makeSeries()
let mockEvents = mock.makeAttackEvents()
let mockPackets = mock.makePacketSamples()
let mockAudit = mock.makeAudit()
let mockBlocks = mock.makeBlacklist()
let mockWhitelist = [...mock.whitelist]
let mockAcl = [...mock.portAcl]
let mockL7 = [...mock.l7Patterns]
let mockProjects = [...mock.projects]
let mockConfig = mock.makeConfig()
let mockModules = mock.makeModules(mock.makeStats())

// -------------------------------------------------------------- normalizers
const PROTO_NAMES: Record<number, string> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMP' }
// 与 xuanarmor-common::rules 的 rule_id 对齐；v0.5.0 新增 14/15。
const RULE_NAMES: Record<number, string> = {
  1: '黑名单', 2: '速率限制', 3: 'SYN Flood', 4: 'L7 指纹', 5: '自适应', 6: '手动封禁',
  7: '端口 ACL', 8: 'UDP Flood', 9: 'ICMP Flood', 10: 'GeoIP', 11: '威胁情报', 12: '防护项目',
  13: '连接跟踪', 14: '分片策略', 15: '端口聚合限速',
}

/** rule_name 缺失或为「未知」时按 rule_id 兜底，保证新规则在表格里可读。 */
// ------------------------------------------------------- 原始 JSON 收窄工具
/** 非对象一律视为空对象，避免 normalize* 里到处写防御性判空。 */
const asRaw = (v: unknown): RawObject =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as RawObject) : {}
/** 只有真正的数组才当列表用。 */
const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])
/** 转字符串：null/undefined 用兜底值，其余保持可读。 */
const str = (v: unknown, fallback = ''): string =>
  v === null || v === undefined ? fallback : typeof v === 'string' ? v : String(v)
/** 转数字：NaN/Infinity 用兜底值（后端可能返回字符串数字）。 */
const num = (v: unknown, fallback = 0): number => {
  const n = Number(v)
  return Number.isFinite(n) ? n : fallback
}

function normalizeRuleName(raw: RawObject): string {
  const id = Number(raw?.rule_id)
  const byId = Number.isFinite(id) ? RULE_NAMES[id] : undefined
  const name = typeof raw?.rule_name === 'string' ? raw.rule_name.trim() : ''
  if (name && name !== '未知' && name !== 'UNKNOWN') return name
  return byId || name || '未知'
}

function protoName(v: number | string | undefined): string {
  if (typeof v === 'string') return v.toUpperCase()
  return PROTO_NAMES[v ?? 0] ?? 'OTHER'
}
/** TCP 标志位（bit0=FIN … bit5=URG）→ 可读串；v0.5.6 起后端直接给出原值。 */
function tcpFlagsName(v: number): string | undefined {
  if (!v) return undefined
  const names = ['FIN', 'SYN', 'RST', 'PSH', 'ACK', 'URG', 'ECE', 'CWR']
  const out: string[] = []
  for (let i = 0; i < names.length; i++) if (v & (1 << i)) out.push(names[i])
  return out.join(',') || undefined
}

function actionName(v: number | string | undefined): string {
  if (typeof v === 'string') return v
  return v === 1 ? 'DROP' : v === 2 ? 'PASS' : v === 3 ? 'TX' : 'DROP'
}

function modulePatch(id: string, enabled: boolean): Record<string, unknown> {
  switch (id) {
    case 'syn_flood': return { syn_proxy_enabled: enabled }
    case 'udp_flood': return { udp_flood_enabled: enabled }
    case 'icmp_flood': return { icmp_flood_enabled: enabled }
    case 'l7_scan': return { l7_scan_enabled: enabled }
    case 'geoip': return { geoip_enabled: enabled }
    case 'conn_track': return { conn_track_enabled: enabled }
    case 'tcp_reset': return { tcp_reset_on_drop: enabled }
    case 'trust_score': return { trust_enabled: enabled }
    case 'rate_limit': return { rate_limit_enabled: enabled }
    case 'port_rate_limit':
      return { port_rate_limit: { enabled } }
    case 'adaptive':
      return { adaptive: { enabled } }
    default: return {}
  }
}

function normalizeModule(raw: unknown): ModuleState {
  const m = asRaw(raw)
  return {
    id: str(m.id),
    name: str(m.name ?? m.id),
    group: str(m.category ?? m.group, '其他'),
    description: str(m.description),
    enabled: !!m.enabled,
    statsKey: (m.stats_key ?? m.statsKey) as keyof Stats | undefined,
    fields: asList(m.editable_fields ?? m.fields)
      .map(asRaw)
      .filter((f) => f.type !== 'readonly')
      .map((f) => ({
        key: str(f.id ?? f.key),
        label: str(f.label ?? f.id ?? f.key),
        value: f.value as number | boolean,
        type: f.type === 'switch' ? ('switch' as const) : ('number' as const),
      })),
    patch: modulePatch(str(m.id), !!m.enabled),
  }
}

function normalizeSeries(raw: unknown): SeriesPoint[] {
  const box = asRaw(raw)
  const list = Array.isArray(raw) ? raw : asList(box.series ?? box.buckets)
  return list.map((item) => {
    const p = asRaw(item)
    const ns = num(p.timestamp_ns)
    const ms = ns > 0 ? Math.round(ns / 1e6) : num(p.timestamp) * 1000
    const dropped = num(p.dps ?? p.dropped)
    const pps = num(p.pps)
    // 逐原因累计计数：只有后端 slim 投影里存在时才带上，旧版本/ mock 允许缺失。
    const reasons: Record<string, number> = {}
    for (const key of ['blacklist_blocked', 'rate_limited', 'syn_flood_blocked', 'l7_blocked',
      'adaptive_blocked', 'udp_flood_blocked', 'icmp_flood_blocked', 'geoip_blocked',
      'port_rate_blocked', 'fragment_blocked', 'conn_track_blocked', 'tcp_rst_sent']) {
      const v = num(p[key])
      if (v > 0) reasons[key] = v
    }
    // 后端口径：pps = 放行包/秒，dps = 丢弃包/秒，入站 = pps + dps（见 timeseries.rs::record）。
    const point: SeriesPoint = { t: ms, pps, dps: dropped, passed: pps, dropped }
    if (Object.keys(reasons).length) point.reasons = reasons
    return point
  })
}

function normalizeEvents(raw: unknown): AttackEvent[] {
  const list = Array.isArray(raw) ? raw : asList(asRaw(raw).events)
  return list.map((item, i) => {
    const e = asRaw(item)
    const rule = normalizeRuleName(e)
    const seq = typeof e.seq === 'number' ? e.seq : undefined
    return {
      // v0.5.4：后端提供窗口内全局序号，作为跨页稳定的列表 key
      id: seq != null ? `evt-${seq}` : (str(e.id) || `evt-${num(e.timestamp_ns)}-${i}`),
      seq,
      timestamp_ns: num(e.timestamp_ns, Date.now() * 1e6),
      src_ip: str(e.src_ip, '—'),
      dst_ip: e.dst_ip != null ? str(e.dst_ip) : undefined,
      src_port: typeof e.src_port === 'number' ? e.src_port : undefined,
      dst_port: num(e.dst_port),
      protocol: protoName(typeof e.protocol === 'number' || typeof e.protocol === 'string' ? e.protocol : undefined),
      action: actionName(typeof e.action === 'number' || typeof e.action === 'string' ? e.action : undefined),
      rule,
      reason: e.reason ? reasonLabel(str(e.reason)) : rule,
      length: typeof e.length === 'number' ? e.length : undefined,
      interface: e.interface ? str(e.interface) : undefined,
      hits: typeof e.hits === 'number' ? e.hits : undefined,
      first_seen_ns: typeof e.first_seen_ns === 'number' ? e.first_seen_ns : undefined,
      dst_ports: Array.isArray(e.dst_ports) ? (e.dst_ports as unknown[]).map((v) => num(v)) : undefined,
      blocked: typeof e.blocked === 'boolean' ? (e.blocked as boolean) : undefined,
    }
  })
}

function normalizePackets(raw: unknown): PacketSample[] {
  const source = asRaw(raw)
  const list = Array.isArray(raw) ? raw : (asList(source.entries).length ? asList(source.entries) : asList(source.packets))
  return list.map((item, i) => {
    const e = asRaw(item)
    // payload_hex / payload_bytes 是旧字段名：兼容读取，避免老版本后端或测试夹具的原始字节在表格里变成「—」。
    const hex = typeof e.packet_hex === 'string' ? e.packet_hex : typeof e.payload_hex === 'string' ? e.payload_hex : ''
    const ascii = typeof e.ascii_preview === 'string' ? e.ascii_preview : ''
    return {
      id: str(e.id) || `pkt-${num(e.timestamp_ns)}-${i}`,
      timestamp_ns: num(e.timestamp_ns, Date.now() * 1e6),
      src_ip: str(e.src_ip, '—'),
      dst_ip: str(e.dst_ip, '—'),
      src_port: num(e.src_port),
      dst_port: num(e.dst_port),
      protocol: protoName(typeof e.protocol === 'number' || typeof e.protocol === 'string' ? e.protocol : undefined),
      action: actionName(typeof e.action === 'number' || typeof e.action === 'string' ? e.action : undefined),
      length: num(e.packet_len ?? e.length),
      tcp_flags: tcpFlagsName(num(e.tcp_flags)),
      packet_hex: hex || undefined,
      ascii_preview: ascii || undefined,
      ttl: num(e.ttl) || undefined,
      ip_hdr_len: num(e.ip_hdr_len) || undefined,
      rule: str(e.rule) || undefined,
      sample_bytes: num(e.sample_bytes ?? e.payload_bytes) || undefined,
    }
  })
}

const AUDIT_LABELS: Record<string, string> = {
  BlockIp: '封禁 IP', UnblockIp: '解除封禁', AllowCidr: '添加白名单', DisallowCidr: '移除白名单',
  ReloadConfig: '重载配置', PatchConfig: '修改配置', Start: '启动', Stop: '停止',
  Login: '登录', ResetToken: '重置令牌',
}

/** 后端审计条目 → 控制台展示结构；导出供审计 SSE 实时消息复用（v0.5.4）。 */
export function normalizeAudit(raw: unknown): AuditEntry[] {
  const list = Array.isArray(raw) ? raw : asList(asRaw(raw).entries)
  return list.map((item, i) => {
    const e = asRaw(item)
    const rawDetail = e.detail ?? {}
    const detail = asRaw(rawDetail)
    const target = detail.ip ?? detail.cidr ?? (detail.count ? `${detail.count} 条` : '—')
    const ts = num(e.timestamp_ns) || Date.parse(str(e.timestamp)) * 1e6 || Date.now() * 1e6
    const actionKey = str(e.action)
    return {
      id: str(e.id) || `aud-${i}`,
      timestamp_ns: ts,
      actor: str(e.actor, 'system'),
      action: AUDIT_LABELS[actionKey] || actionKey,
      target: str(target),
      detail: typeof rawDetail === 'string' ? rawDetail : JSON.stringify(detail ?? {}),
      source_ip: str(e.source_ip, '—'),
    }
  })
}

function normalizeBlocks(raw: unknown): BlockEntry[] {
  const source = asRaw(raw)
  const list = Array.isArray(raw)
    ? raw
    : (asList(source.entries).length ? asList(source.entries) : asList(source.blacklist))
  return list.map((item) => {
    const b = asRaw(item)
    return {
      ip: str(b.ip),
      reason: str(b.reason),
      last_reason: str(b.last_reason),
      origin: str(b.origin),
      created_ns: num(b.created_ns, Date.now() * 1e6),
      expires_ns: num(b.expires_ns),
      hits: num(b.hits ?? b.hit_count),
    }
  })
}

function normalizeWhitelist(raw: unknown): WhitelistEntry[] {
  const source = asRaw(raw)
  const list = Array.isArray(raw)
    ? raw
    : (asList(source.entries).length ? asList(source.entries) : asList(source.whitelist))
  return list.map((item) => {
    if (typeof item === 'string') return { cidr: item, note: '' }
    const w = asRaw(item)
    return { cidr: str(w.cidr ?? w), note: str(w.note) }
  })
}

// ---------------------------------------------------------------- transport
/** 统一解析响应：JSON 正常解析；纯文本/空响应不再抛 SyntaxError，而是包装成 {ok,message}。 */
async function raw<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  // 不设置 Authorization：同源请求自动携带 HttpOnly 会话 Cookie。
  const res = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers: { ...headers, ...(init?.headers || {}) },
  })
  if (!res.ok) {
    // 401/403 单独标记，便于页面区分"未登录"与"服务异常"。
    if (res.status === 401) throw new Error('unauthorized')
    if (res.status === 403) throw new Error('forbidden')
    const text = await res.text().catch(() => '')
    throw new Error(`HTTP ${res.status}${text ? ` ${text.slice(0, 120)}` : ''}`)
  }
  const text = await res.text()
  if (!text) return null as T
  const contentType = res.headers.get('content-type') || ''
  if (!contentType.includes('json')) {
    return { ok: true, message: text } as unknown as T
  }
  try {
    return JSON.parse(text) as T
  } catch {
    return { ok: true, message: text } as unknown as T
  }
}

/**
 * 读接口短缓存（v0.5.6）。
 *
 * 每个视图在 onMounted 里各自拉数据，而路由切换会重建组件 —— 所以在「总览 ↔ 攻击事件」
 * 之间来回点，每次都会把整页的接口重新打一遍。这里加一层 5s TTL + 并发去重的缓存：
 *
 * - 切页/切标签在 TTL 内直接命中，不产生请求；
 * - 同一路径的并发请求合并成一个（此前 stats 与 series 会被多个组件同时触发）；
 * - 写操作（封禁/改配置…）走 mutate()，会整体失效，避免看到操作前的旧数据；
 * - 全局 3s 轮询与用户手动刷新走 `fresh`，保证实时性不受缓存影响。
 */
const CACHE_TTL_MS = 5000
/**
 * 按路径分级的 TTL：配置类接口几乎不变，没必要每次切页都重拉；
 * 计数/列表类保持 5s，避免看到过期数据。
 */
const CACHE_TTL_BY_PREFIX: Array<[string, number]> = [
  ['/api/version/check', 60_000],
  ['/api/config', 30_000],
  ['/api/protection-modules', 30_000],
  ['/api/whitelist', 30_000],
  ['/api/threat-intel', 30_000],
  ['/api/hub/', 20_000],
  ['/api/map-usage', 10_000],
]
function ttlFor(path: string): number {
  for (const [prefix, ttl] of CACHE_TTL_BY_PREFIX) {
    if (path.startsWith(prefix)) return ttl
  }
  return CACHE_TTL_MS
}
interface CacheEntry { at: number; value: unknown }
const readCache = new Map<string, CacheEntry>()
const inflight = new Map<string, Promise<unknown>>()

/** 让所有读缓存失效（写操作后、登录/登出后调用）。 */
export function invalidateReadCache() {
  readCache.clear()
}

/** 读接口：live/auto 模式失败时返回 null（页面显示空状态），不再静默回退演示数据。 */
async function fetchOrNull<T>(path: string, fresh = false): Promise<T | null> {
  if (state.mode === 'mock') return null
  if (!fresh) {
    const hit = readCache.get(path)
    if (hit && Date.now() - hit.at < ttlFor(path)) return hit.value as T
    const pending = inflight.get(path)
    if (pending) return pending as Promise<T>
  }
  try {
    const task = raw<T>(path)
    inflight.set(path, task as Promise<unknown>)
    const value = await task
    readCache.set(path, { at: Date.now(), value })
    state.live = true
    state.connectedOnce = true
    return value
  } catch (err) {
    // 已经连通过后端（state.live=true）之后的失败必须抛出去：
    // 否则页面会把"链路断了"显示成"全 0 的空数据"，用户无从判断是没流量还是没连上。
    // 首次加载仍允许静默回退（auto 模式用于 file:// 演示）。
    if (state.mode === 'live' || state.connectedOnce) throw err
    state.live = false
    return null
  } finally {
    inflight.delete(path)
  }
}

/** 写接口：失败必须抛出，避免"看起来成功实际没生效"。 */
async function mutate(path: string, body: unknown, method = 'POST'): Promise<void> {
  if (state.mode === 'mock') return
  // 写操作后旧读数全部作废：否则页面刷新会命中 5s 缓存，看起来像"操作没生效"。
  invalidateReadCache()
  await raw(path, { method, body: JSON.stringify(body) })
  state.live = true
}

function emptyStats(): Stats {
  return {
    total_packets: 0, total_passed: 0, total_dropped: 0,
    current_pps: 0, current_dps: 0, danger_level: 0,
    blacklist_blocked: 0, rate_limited: 0, syn_flood_blocked: 0,
    udp_flood_blocked: 0, icmp_flood_blocked: 0, l7_blocked: 0,
    geoip_blocked: 0, conn_track_blocked: 0, adaptive_blocked: 0,
    trust_trusted: 0, trust_neutral: 0, trust_suspicious: 0, trust_malicious: 0,
    xdp_attached: false, xdp_mode: 'unknown', uptime_s: 0,
    port_rate_blocked: 0, fragment_blocked: 0,
  } as unknown as Stats
}

/** 服务端分页查询选项（v0.5.4）。 */
export interface AttackEventsOptions {
  limit?: number
  offset?: number
  /** 匹配源 IP / 命中规则 */
  q?: string
  /** 协议号：6=TCP / 17=UDP / 1=ICMP */
  protocol?: number
}

export interface PacketsOptions {
  limit?: number
  offset?: number
  /** 时间游标（wall-clock 纳秒）：只返回早于该值的样本，避免环形缓冲写入导致 offset 翻页重复 */
  before_ns?: number
  /** 匹配源/目的 IP */
  ip?: string
  /** 1=DROP / 2=PASS */
  action?: number
}

export interface AuditOptions {
  limit?: number
  offset?: number
  /** 全文搜索（动作/操作者/来源 IP/详情） */
  filter?: string
  /** 操作者精确匹配（all 表示不过滤） */
  actor?: string
}

export interface BlacklistOptions {
  limit?: number
  offset?: number
  /** IP 子串 */
  q?: string
  /** 封禁原因中文标签 */
  reason?: string
  /** 来源标签 */
  origin?: string
}

/** mock 模式下模拟服务端分页（与后端返回结构保持一致）。 */
function mockPage<T>(list: T[], offset: number, limit: number): PageResult<T> {
  return { items: list.slice(offset, offset + limit), total: list.length, limit, offset }
}

export const api = {
  isLive: () => state.connectedOnce,

  async authCheck(): Promise<Role | null> {
    if (state.mode === 'mock') return 'admin'
    try {
      const res = await fetch('/api/auth/check', { credentials: 'same-origin' })
      if (!res.ok) return null
      const body = await res.json().catch(() => null)
      return body?.role === 'readonly' ? 'readonly' : 'admin'
    } catch (err) {
      if (state.mode === 'live') throw err
      state.live = false
      return null
    }
  },

  /** fresh=true 时绕过 5s 读缓存（全局轮询、手动刷新用）。 */
  async stats(fresh = false): Promise<Stats> {
    if (state.mode === 'mock') return mock.makeStats()
    const r = await fetchOrNull<Stats>('/api/stats', fresh)
    return r ?? emptyStats()
  },
  async mapUsage(): Promise<MapUsage> {
    if (state.mode === 'mock') return mock.makeMapUsage()
    const r = await fetchOrNull<RawObject>('/api/map-usage')
    if (!r) return { maps: [], warn_threshold: 0.8, sampled_ns: 0, sampled_cap: 0 }
    return {
      maps: asList(r.maps).map(asRaw).map((m) => {
        const max = num(m.max ?? m.max_entries)
        const entries = num(m.entries ?? m.used)
        const ratio = num(m.ratio ?? (max > 0 ? entries / max : 0))
        return { name: str(m.name), type: str(m.type ?? m.map_type), entries, max, ratio }
      }),
      warn_threshold: num(r.warn_threshold, 0.8),
      sampled_cap: num(r.sampled_cap),
      sampled_ns: num(r.sampled_ns),
    }
  },
  async auditVerify(): Promise<AuditVerifyReport> {
    if (state.mode === 'mock') return mock.makeAuditVerify()
    const r = await fetchOrNull<RawObject>('/api/audit/verify')
    if (!r) return { ok: false, enabled: false, checked: 0, first_bad_seq: null }
    return {
      ok: !!r.ok,
      enabled: r.enabled !== false,
      message: r.message ? str(r.message) : undefined,
      checked: num(r.checked),
      first_bad_seq: r.first_bad_seq === null || r.first_bad_seq === undefined ? null : num(r.first_bad_seq),
      path: r.path ? str(r.path) : undefined,
    }
  },
  /** 流量曲线：duration_s 由时间范围选择器决定，图表随范围切换而变化。 */
  async series(durationSeconds = 3600, fresh = false): Promise<SeriesPoint[]> {
    const page = await api.seriesPage(durationSeconds, fresh)
    return page.points
  },

  /**
   * 时序窗口（v0.5.7）：支持增量。
   *
   * - sinceNs 为空：整窗拉取，返回 downsampled 标记；
   * - sinceNs 有值：只取比它更新的点（服务端不降采样），客户端自己拼到已有点上。
   *
   * 增量只在「上一份数据没有被降采样」时才可用：降采样序列的相邻点间隔是 120s，
   * 拼上 10s 粒度的新点会得到一条错误曲线。
   */
  async seriesPage(durationSeconds = 3600, fresh = false, sinceNs?: number): Promise<{ points: SeriesPoint[]; downsampled: boolean; incremental: boolean }> {
    if (state.mode === 'mock') {
      mockSeries = mock.makeSeries(Math.max(24, Math.min(120, Math.round(durationSeconds / 60))))
      return { points: mockSeries, downsampled: false, incremental: false }
    }
    const params = new URLSearchParams()
    params.set('duration_s', String(Math.max(60, Math.floor(durationSeconds))))
    if (sinceNs && sinceNs > 0) params.set('since_ns', String(Math.floor(sinceNs)))
    const r = await fetchOrNull<unknown>(`/api/metrics/series?${params.toString()}`, fresh)
    if (!r) return { points: [], downsampled: false, incremental: false }
    const box = asRaw(r)
    return {
      points: normalizeSeries(r),
      downsampled: box.downsampled === true,
      incremental: box.incremental === true,
    }
  },

  /** 最近一次 seriesPage 返回的最后一个点（wall ns），供增量请求使用。 */
  lastSeriesPointNs(points: SeriesPoint[]): number {
    const last = points[points.length - 1]
    return last ? Math.round(last.t * 1e6) : 0
  },
  /**
   * 小时级回看（v0.5.5）：7d/30d 窗口。
   *
   * 服务端用小时桶累加，返回的计数是窗口内累计值，和 /metrics/series 一样可以
   * 直接做相邻两点相减；短窗口（<=24h）仍走 series 的 10s 采样。
   */
  async metricsRollup(hours = 168): Promise<SeriesPoint[]> {
    if (state.mode === 'mock') {
      return mock.makeSeries(Math.min(24, Math.max(6, Math.round(hours / 6))))
    }
    const r = await fetchOrNull<unknown>(`/api/metrics/rollup?hours=${Math.max(1, Math.floor(hours))}`)
    return r ? normalizeSeries(r) : []
  },
  /**
   * 攻击事件（v0.5.4 服务端分页）。
   *
   * 服务端只保留最近 1000 条环形缓冲；`total` 是窗口内过滤后的条数，
   * `truncated` 表示除当前页外窗口内仍有数据。
   */
  async attackEvents(opts: AttackEventsOptions & { aggregate?: boolean; windowS?: number } = {}): Promise<AttackEventPage> {
    const limit = Math.min(Math.max(opts.limit ?? 200, 1), 200)
    const offset = Math.max(opts.offset ?? 0, 0)
    const q = (opts.q || '').trim()
    if (state.mode === 'mock') {
      const filtered = mock.makeAttackEvents().filter((r) => {
        if (opts.protocol != null && r.protocol.toUpperCase() !== (PROTO_NAMES[opts.protocol] || '')) return false
        if (q && !(r.src_ip + r.rule + r.reason).toLowerCase().includes(q.toLowerCase())) return false
        return true
      })
      const page = mockPage(filtered, offset, limit)
      return { items: page.items, total: page.total, window: 1000, truncated: page.total > offset + page.items.length }
    }
    const params = new URLSearchParams()
    params.set('limit', String(limit))
    if (offset) params.set('offset', String(offset))
    if (q) params.set('q', q)
    if (opts.protocol != null) params.set('protocol', String(opts.protocol))
    // axum 的 query 反序列化只接受 true/false，不能用 1
    if (opts.aggregate) params.set('aggregate', 'true')
    if (opts.windowS) params.set('window_s', String(opts.windowS))
    const r = await fetchOrNull<RawObject>(`/api/attack-events?${params.toString()}`)
    if (!r) return { items: [], total: 0, window: 1000, truncated: false }
    return {
      items: normalizeEvents(r),
      total: num(r.total ?? r.count),
      window: num(r.window, 1000),
      truncated: !!r.truncated,
    }
  },
  async packets(opts: PacketsOptions = {}): Promise<PacketPage> {
    const limit = Math.min(Math.max(opts.limit ?? 100, 1), 1000)
    const offset = Math.max(opts.offset ?? 0, 0)
    if (state.mode === 'mock') {
      const ip = (opts.ip || '').trim().toLowerCase()
      const filtered = mock.makePacketSamples().filter((r) => {
        if (opts.action != null && (r.action === 'DROP' ? 1 : 2) !== opts.action) return false
        if (ip && !(r.src_ip + r.dst_ip).toLowerCase().includes(ip)) return false
        return true
      })
      const page = mockPage(filtered, offset, limit)
      return { items: page.items, total: page.total, usage: { entries: page.total, bytes: 0 } }
    }
    const params = new URLSearchParams()
    params.set('limit', String(limit))
    if (offset) params.set('offset', String(offset))
    if (opts.before_ns) params.set('before_ns', String(opts.before_ns))
    if (opts.ip) params.set('ip', opts.ip)
    if (opts.action != null) params.set('action', String(opts.action))
    const r = await fetchOrNull<RawObject>(`/api/packets?${params.toString()}`)
    if (!r) return { items: [], total: 0, usage: { entries: 0, bytes: 0 } }
    const usage = asRaw(r.usage)
    return {
      items: normalizePackets(r),
      total: num(r.total ?? r.count),
      usage: { entries: num(usage.entries), bytes: num(usage.bytes) },
    }
  },
  async audit(opts: AuditOptions = {}): Promise<PageResult<AuditEntry>> {
    const limit = Math.min(Math.max(opts.limit ?? 100, 1), 1000)
    const offset = Math.max(opts.offset ?? 0, 0)
    const filter = (opts.filter || '').trim().toLowerCase()
    const actor = opts.actor && opts.actor !== 'all' ? opts.actor : ''
    if (state.mode === 'mock') {
      const filtered = mock.makeAudit().filter((r) => {
        if (actor && r.actor !== actor) return false
        if (filter && !(r.action + r.target + r.detail + r.source_ip).toLowerCase().includes(filter)) return false
        return true
      })
      return mockPage(filtered, offset, limit)
    }
    const params = new URLSearchParams()
    params.set('limit', String(limit))
    if (offset) params.set('offset', String(offset))
    if (filter) params.set('filter', filter)
    if (actor) params.set('actor', actor)
    const r = await fetchOrNull<RawObject>(`/api/audit?${params.toString()}`)
    if (!r) return { items: [], total: 0, limit, offset }
    return { items: normalizeAudit(r), total: num(r.total ?? r.count), limit, offset }
  },
  async blacklist(opts: BlacklistOptions = {}): Promise<PageResult<BlockEntry>> {
    const limit = Math.min(Math.max(opts.limit ?? 200, 1), 2000)
    const offset = Math.max(opts.offset ?? 0, 0)
    const q = (opts.q || '').trim().toLowerCase()
    if (state.mode === 'mock') {
      const filtered = mock.makeBlacklist().filter((b) => {
        if (opts.reason && opts.reason !== 'all' && b.reason !== opts.reason) return false
        if (opts.origin && opts.origin !== 'all' && b.origin !== opts.origin) return false
        if (q && !(b.ip + b.reason + (b.last_reason || '') + b.origin).toLowerCase().includes(q)) return false
        return true
      })
      return mockPage(filtered, offset, limit)
    }
    const params = new URLSearchParams()
    params.set('limit', String(limit))
    if (offset) params.set('offset', String(offset))
    if (q) params.set('q', q)
    if (opts.reason && opts.reason !== 'all') params.set('reason', opts.reason)
    if (opts.origin && opts.origin !== 'all') params.set('origin', opts.origin)
    const r = await fetchOrNull<RawObject>(`/api/blacklist?${params.toString()}`)
    if (!r) return { items: [], total: 0, limit, offset }
    return { items: normalizeBlocks(r), total: num(r.total ?? r.count), limit, offset }
  },
  async whitelist(): Promise<WhitelistEntry[]> {
    if (state.mode === 'mock') return mock.whitelist.map((w) => ({ ...w }))
    const r = await fetchOrNull<unknown>('/api/whitelist')
    return r ? normalizeWhitelist(r) : []
  },
  async portAcl(): Promise<PortAclEntry[]> {
    if (state.mode === 'mock') return mock.portAcl.map((a) => ({ ...a }))
    const r = await fetchOrNull<unknown>('/api/port-acl')
    const list = Array.isArray(r) ? r : asList(asRaw(r).items)
    return list.map(asRaw).map((a) => ({ protocol: str(a.protocol), dport: str(a.dport), action: str(a.action) }))
  },
  async l7Patterns(): Promise<L7Pattern[]> {
    if (state.mode === 'mock') return mock.l7Patterns.map((p) => ({ ...p }))
    const r = await fetchOrNull<unknown>('/api/l7-patterns')
    const list = Array.isArray(r) ? r : asList(asRaw(r).patterns)
    return list.map(asRaw).map((p) => ({ pattern: str(p.pattern), mask: p.mask ? str(p.mask) : undefined }))
  },
  /** 命名 IP 组（v0.5.8）：名单与项目目标可用 `@组名` 引用。 */
  async ipGroups(): Promise<IpGroup[]> {
    if (state.mode === 'mock') return []
    const r = await fetchOrNull<unknown>('/api/ip-groups')
    const list = Array.isArray(r) ? r : asList(asRaw(r).groups)
    return list.map(asRaw).map((g) => ({
      name: str(g.name),
      description: str(g.description),
      cidrs: asList(g.cidrs).map(String),
    }))
  },
  async saveIpGroups(groups: IpGroup[]) {
    if (state.mode === 'mock') return { ok: true }
    invalidateReadCache()
    await raw('/api/ip-groups', { method: 'POST', body: JSON.stringify({ groups }) })
    return { ok: true }
  },
  async projects(): Promise<ProtectionProject[]> {
    if (state.mode === 'mock') return mock.projects.map((p) => ({ ...p }))
    const r = await fetchOrNull<unknown>('/api/protection-projects')
    const list = Array.isArray(r) ? r : asList(asRaw(r).projects)
    return list.map(asRaw).map((p) => ({
      name: str(p.name),
      description: str(p.description),
      protocol: str(p.protocol, 'tcp'),
      dport: str(p.dport),
      target_ips: asList(p.target_ips).map(String),
      enabled_modules: asList(p.enabled_modules).map(String),
      action: (p.action ? str(p.action) : 'defend') as ProtectionProject['action'],
      enabled: p.enabled !== false,
    }))
  },
  async config(): Promise<ConfigSnapshot> {
    if (state.mode === 'mock') return mock.makeConfig()
    const r = await fetchOrNull<ConfigSnapshot>('/api/config')
    return r ?? ({} as ConfigSnapshot)
  },
  async modules(stats: Stats): Promise<ModuleState[]> {
    if (state.mode === 'mock') return mock.makeModules(stats)
    const r = await fetchOrNull<unknown>('/api/protection-modules')
    if (!r) return []
    const list = Array.isArray(r) ? r : asList(asRaw(r).modules)
    return list.map(normalizeModule)
  },

  async block(ip: string, duration_s = 0) {
    if (state.mode === 'mock') {
      mockBlocks = [{ ip, reason: '手动封禁', origin: 'api', created_ns: Date.now() * 1e6, expires_ns: duration_s ? (Date.now() + duration_s * 1000) * 1e6 : 0, hits: 0 }, ...mockBlocks]
      return { ok: true }
    }
    invalidateReadCache()
    await raw('/api/blacklist', { method: 'POST', body: JSON.stringify({ ip, duration_s }) })
    return { ok: true }
  },
  async unblock(ip: string) {
    if (state.mode === 'mock') {
      mockBlocks = mockBlocks.filter((b) => b.ip !== ip)
      return { ok: true }
    }
    invalidateReadCache()
    await raw('/api/blacklist', { method: 'DELETE', body: JSON.stringify({ ip }) })
    return { ok: true }
  },
  async addWhitelist(cidr: string) {
    if (state.mode === 'mock') {
      mockWhitelist = [...mockWhitelist, { cidr, note: '手动添加' }]
      return { ok: true }
    }
    invalidateReadCache()
    await raw('/api/whitelist', { method: 'POST', body: JSON.stringify({ cidr }) })
    return { ok: true }
  },
  async delWhitelist(cidr: string) {
    if (state.mode === 'mock') {
      mockWhitelist = mockWhitelist.filter((w) => w.cidr !== cidr)
      return { ok: true }
    }
    invalidateReadCache()
    await raw('/api/whitelist', { method: 'DELETE', body: JSON.stringify({ cidr }) })
    return { ok: true }
  },
  async savePortAcl(items: PortAclEntry[]) {
    if (state.mode === 'mock') { mockAcl = items; return { ok: true } }
    invalidateReadCache()
    await raw('/api/port-acl', { method: 'POST', body: JSON.stringify({ items }) })
    return { ok: true }
  },
  async saveL7(patterns: L7Pattern[]) {
    if (state.mode === 'mock') { mockL7 = patterns; return { ok: true } }
    invalidateReadCache()
    await raw('/api/l7-patterns', { method: 'POST', body: JSON.stringify({ patterns }) })
    return { ok: true }
  },
  async saveProjects(projects: ProtectionProject[]) {
    if (state.mode === 'mock') { mockProjects = projects; return { ok: true } }
    invalidateReadCache()
    await raw('/api/protection-projects', { method: 'POST', body: JSON.stringify({ projects }) })
    return { ok: true }
  },
  async patchConfig(patch: Record<string, unknown>) {
    if (state.mode === 'mock') { mockConfig = { ...mockConfig, ...(patch as Partial<ConfigSnapshot>) }; return { ok: true } }
    await mutate('/api/config', patch, 'PATCH')
    return { ok: true }
  },
  async patchModule(id: string, enabled: boolean) {
    const patch = modulePatch(id, enabled)
    if (state.mode === 'mock') {
      const m = mockModules.find((x) => x.id === id)
      if (m) m.enabled = enabled
      return { ok: true }
    }
    await mutate('/api/config', patch, 'PATCH')
    return { ok: true }
  },
  async reloadConfig() {
    if (state.mode === 'mock') return { ok: true }
    await mutate('/api/config/reload', {})
    return { ok: true }
  },
  async reloadGeoIp() {
    if (state.mode === 'mock') return { ok: true }
    await mutate('/api/geoip/reload', {})
    return { ok: true }
  },
  /** 威胁情报 feed 列表 + 最近同步状态（v0.5.5）。 */
  async threatIntel(): Promise<ThreatIntelFeed[]> {
    if (state.mode === 'mock') return []
    const r = await fetchOrNull<unknown>('/api/threat-intel')
    const list = asList(asRaw(r).items)
    return list.map((item) => {
      const x = asRaw(item)
      return {
        name: str(x.name, '—'),
        url: str(x.url),
        interval_s: num(x.interval_s, 3600),
        action: str(x.action, 'drop'),
        category: x.category != null ? String(x.category) : null,
        confidence: num(x.confidence, 0),
        last_sync_ns: num(x.last_sync_ns),
        last_added: num(x.last_added),
        last_skipped: num(x.last_skipped),
        last_ok: x.last_ok === true,
        last_error: x.last_error != null ? String(x.last_error) : null,
      }
    })
  },
  async syncThreatIntel() {
    if (state.mode === 'mock') return { ok: true }
    await mutate('/api/threat-intel/sync', {})
    return { ok: true }
  },
  async hubStatus(): Promise<HubStatus | null> {
    if (state.mode === 'mock') return null
    return fetchOrNull<HubStatus>('/api/hub/status')
  },
  async hubNodes(): Promise<HubNode[] | null> {
    if (state.mode === 'mock') return null
    const r = await fetchOrNull<unknown>('/api/hub/proxy/nodes')
    if (!r) return null
    const list = Array.isArray(r) ? r : asList(asRaw(r).nodes)
    return list.map((item) => asRaw(item) as unknown as HubNode)
  },
  async versionCheck(): Promise<VersionInfo | null> {
    if (state.mode === 'mock') return null
    return fetchOrNull<VersionInfo>('/api/version/check')
  },
  async ipDetail(ip: string): Promise<IpDetail | null> {
    return fetchOrNull<IpDetail>(`/api/ip-detail?ip=${encodeURIComponent(ip)}`)
  },

  // ── API Token 管理（仅 admin 可用；运行时 Token 持久化到数据目录） ──
  async tokens(): Promise<TokenListResponse> {
    if (state.mode === 'mock') {
      return {
        tokens: [
          { name: 'admin', role: 'admin', scopes: ['*'], source: 'config' },
          { name: 'monitor', role: 'readonly', scopes: ['read', 'events'], source: 'runtime' },
        ],
        count: 2,
      }
    }
    const r = await fetchOrNull<unknown>('/api/tokens')
    const list = Array.isArray(r) ? r : asList(asRaw(r).tokens)
    const tokens: TokenInfo[] = list.map(asRaw).map((t) => ({
      name: str(t.name),
      role: str(t.role),
      scopes: asList(t.scopes).map(String),
      source: str(t.source),
    }))
    return { tokens, count: tokens.length }
  },
  async createToken(name: string, role: string, scopes: string[]): Promise<CreatedToken> {
    return raw<CreatedToken>('/api/tokens', { method: 'POST', body: JSON.stringify({ name, role, scopes }) })
  },
  async revokeToken(name: string): Promise<void> {
    invalidateReadCache()
    await raw(`/api/tokens/${encodeURIComponent(name)}`, { method: 'DELETE' })
  },
  /**
   * 重置服务端访问令牌（P0-2）。服务端会轮换令牌、写回 config.toml 并刷新
   * HttpOnly Cookie；返回值里的明文 token 只给 CLI 用，浏览器侧必须忽略。
   */
  async resetToken(): Promise<{ ok: boolean }> {
    if (state.mode === 'mock') return { ok: true }
    await raw('/api/auth/reset-token', { method: 'POST' })
    return { ok: true }
  },

  // ── 告警通知（多通道） ──
  async notifyConfig(): Promise<NotifyConfig> {
    if (state.mode === 'mock') {
      return {
        enabled: true, threshold_dps: 1000, cooldown_s: 60,
        email: {
          enabled: true, host: 'smtp.example.com', port: 587, username: 'alert@example.com',
          has_password: true, from: 'XuanArmor <alert@example.com>',
          to: ['oncall@example.com'], security: 'starttls',
        },
      }
    }
    const r = await fetchOrNull<RawObject>('/api/notify')
    const email = asRaw(r?.email)
    return {
      enabled: !!r?.enabled,
      threshold_dps: num(r?.threshold_dps, 1000),
      cooldown_s: num(r?.cooldown_s, 60),
      email: {
        enabled: !!email.enabled,
        host: str(email.host),
        port: num(email.port, 587),
        username: str(email.username),
        password: '',
        has_password: !!email.has_password,
        from: str(email.from),
        to: asList(email.to).map(String),
        security: str(email.security, 'starttls'),
      },
    }
  },
  async saveNotify(config: Record<string, unknown>): Promise<{ ok: boolean }> {
    invalidateReadCache()
    await raw('/api/notify', { method: 'PUT', body: JSON.stringify(config) })
    return { ok: true }
  },
  async testNotify(): Promise<{ ok: boolean; message?: string; sent: number }> {
    const r = await raw<RawObject>('/api/notify/test', { method: 'POST' })
    return { ok: true, message: r?.message ? str(r.message) : undefined, sent: num(r?.sent) }
  },
  async notifyDeliveries(limit = 20): Promise<NotifyDelivery[]> {
    if (state.mode === 'mock') return []
    const r = await fetchOrNull<unknown>(`/api/notify/deliveries?limit=${limit}`)
    const list = Array.isArray(r) ? r : asList(asRaw(r).deliveries)
    return list.map((item) => asRaw(item) as unknown as NotifyDelivery)
  },

  async ipSeries(ip: string, durationSeconds = 3600): Promise<SeriesPoint[]> {
    if (state.mode === 'mock') return []
    const r = await fetchOrNull<unknown>(`/api/ip-series?ip=${encodeURIComponent(ip)}&duration_s=${Math.max(60, Math.floor(durationSeconds))}`)
    if (!r) return []
    return asList(asRaw(r).series).map(asRaw).map((p) => {
      const drops = num(p.drop_count)
      const passes = num(p.pass_count)
      return { t: num(p.timestamp) * 1000, pps: passes, dps: drops, passed: passes, dropped: drops }
    })
  },
}
