export interface Stats {
  total_packets: number
  /** XDP 是否真的挂在网卡上（v0.4.8） */
  xdp_attached?: boolean
  /** native / generic / unknown */
  xdp_mode?: string
  total_passed: number
  total_dropped: number
  current_pps: number
  current_dps: number
  blacklist_blocked: number
  rate_limited: number
  syn_flood_blocked: number
  l7_blocked: number
  adaptive_blocked: number
  udp_flood_blocked: number
  icmp_flood_blocked: number
  geoip_blocked: number
  conn_track_blocked: number
  /** 协议 + 目的端口聚合限速拦截（v0.5.0，防伪造源绕过） */
  port_rate_blocked: number
  /** 非首片分片策略拦截（v0.5.0） */
  fragment_blocked: number
  tcp_rst_sent: number
  tcp_rst_fail: number
  tcp_rst_attempt: number
  /** XDP_TX 挑战应答数量（v0.5.6）：total = passed + dropped + 此值 */
  xdp_tx_challenged?: number
  tcp_dropped: number
  udp_dropped: number
  icmp_dropped: number
  other_dropped: number
  top_attackers: { ip: string; count: number }[]
  top_ports: { port: number; count: number }[]
  trust_trusted: number
  trust_neutral: number
  trust_suspicious: number
  trust_malicious: number
  danger_level: number
  /** 控制台端口豁免放行的包数（v0.5.9） */
  control_plane_passed?: number
  /** 网卡层收包速率（/proc/net/dev，v0.5.9） */
  nic_rx_pps?: number
  /** 本次运行以来网卡收包增量 */
  nic_rx_total?: number
  /** 网卡侧 rx_dropped */
  nic_rx_dropped?: number
  /** 网卡收包 - XDP 已处理：非 0 说明有包没进防护链路（v0.5.9） */
  xdp_unseen?: number
}

export interface AttackEvent {
  id: string
  /** 事件窗口内全局单调序号（v0.5.4 起由后端提供，作为稳定列表 key） */
  seq?: number
  timestamp_ns: number
  src_ip: string
  /** 数据面 DropEvent 不含目的 IP：v0.5.4 起不再伪造，缺失时显示 — */
  dst_ip?: string
  src_port?: number
  dst_port: number
  protocol: string
  action: 'DROP' | 'PASS' | string
  rule: string
  reason: string
  /** 数据面 DropEvent 不含包长 */
  length?: number
  interface?: string
  /** 聚合模式（v0.5.8）：同一源 + 同一规则在窗口内的命中次数 */
  hits?: number
  /** 聚合模式：窗口内最早一次命中（wall-clock ns） */
  first_seen_ns?: number
  /** 聚合模式：命中过的目的端口（最多 6 个） */
  dst_ports?: number[]
  /** 该事件是否是被黑名单丢弃的（v0.5.9，归因字段 origin_rule 已提供原始原因） */
  blocked?: boolean
}

export interface PacketSample {
  id: string
  timestamp_ns: number
  src_ip: string
  dst_ip: string
  src_port: number
  dst_port: number
  protocol: string
  action: string
  length: number
  tcp_flags?: string
  /** 原始字节 hex（从以太网头开始，v0.5.6） */
  packet_hex?: string
  /** 可打印 ASCII 预览 */
  ascii_preview?: string
  ttl?: number
  ip_hdr_len?: number
  rule?: string
  sample_bytes?: number
}

export interface AuditEntry {
  id: string
  timestamp_ns: number
  actor: string
  action: string
  target: string
  detail: string
  source_ip: string
}

export interface ModuleState {
  id: string
  name: string
  group: string
  description: string
  enabled: boolean
  statsKey?: keyof Stats
  fields: { key: string; label: string; value: number | boolean; type: 'switch' | 'number' }[]
  /** Patch payload for /api/config when this module is toggled. */
  patch?: Record<string, unknown>
}

export interface BlockEntry {
  ip: string
  reason: string
  /** 首次触发后其它模块叠加的原因（空字符串表示无叠加） */
  last_reason?: string
  origin: string
  created_ns: number
  expires_ns: number
  hits: number
}

export interface WhitelistEntry {
  cidr: string
  note: string
}

/** 威胁情报 feed（v0.5.5，来自 GET /api/threat-intel）。 */
export interface ThreatIntelFeed {
  name: string
  url: string
  interval_s: number
  action: string
  category?: string | null
  confidence: number
  /** 最近一次同步的 wall-clock 纳秒；0 表示本进程还没同步过。 */
  last_sync_ns: number
  last_added: number
  last_skipped: number
  last_ok: boolean
  last_error?: string | null
}

export interface PortAclEntry {
  protocol: string
  dport: string
  action: string
}

export interface L7Pattern {
  pattern: string
  mask?: string
}

/** 命名 IP 组（v0.5.8）：名单/项目目标用 `@组名` 引用。 */
export interface IpGroup {
  name: string
  description: string
  cidrs: string[]
}

export interface ProtectionProject {
  name: string
  description: string
  protocol: string
  dport: string
  target_ips: string[]
  enabled_modules: string[]
  action: 'defend' | 'pass' | 'drop'
  enabled: boolean
}

export interface SeriesPoint {
  /** 采样时刻（毫秒，wall-clock）。 */
  t: number
  /**
   * 每秒**放行**包数（后端 passed_delta / elapsed）。
   * 入站总量 = pps + dps；stats.current_pps 才是「每秒处理的总包数」。
   */
  pps: number
  /** 每秒丢弃包数。 */
  dps: number
  /** 与 pps 同义（放行包/秒），保留给按字段名取值的调用方。 */
  passed: number
  /** 与 dps 同义（丢弃包/秒）。 */
  dropped: number
  /**
   * 逐原因累计拦截计数（v0.5.5 分析页）。
   *
   * 后端时序点是「累计快照」，降采样时取桶内最后一个值，因此相邻两点相减
   * 就是该区间的真实增量——分析页据此画「拦截原因构成」并算窗口合计。
   */
  reasons?: Record<string, number>
}

/** 访问令牌角色（v0.5.0）：admin 可写，readonly 只读。 */
export type Role = 'admin' | 'readonly'
/** 非首片分片策略（v0.5.0）：pass 放行 / rate_limit 计入聚合限速 / drop 直接丢弃。 */
export type FragmentPolicy = 'pass' | 'rate_limit' | 'drop'
/** 限速超限处置（v0.5.0）：hard 拉黑源 IP，soft 只丢弃不拉黑（适合 NAT 出口）。 */
export type RateLimitBlockMode = 'hard' | 'soft'

/** 按协议 + 目的端口聚合限速的运行时参数。 */
export interface PortRateLimitConfig {
  enabled: boolean
  threshold: number
  tick_ms: number
}

export interface ConfigSnapshot {
  version: string
  interface: string
  log_level: string
  web_bind: string
  store_path: string
  rate_limit_enabled: boolean
  syn_proxy_enabled: boolean
  l7_scan_enabled: boolean
  udp_flood_enabled: boolean
  icmp_flood_enabled: boolean
  geoip_enabled: boolean
  geoip_default_action: number
  conn_track_enabled: boolean
  conn_track_threshold: number
  conn_track_window_ms: number
  trust_enabled: boolean
  tcp_reset_on_drop: boolean
  danger_level: number
  protection_projects_enabled: boolean
  /** 非首片分片策略（v0.5.0） */
  fragment_policy: FragmentPolicy
  /** 限速超限处置模式（v0.5.0） */
  rate_limit_block_mode: RateLimitBlockMode
  /** 审计日志文件路径（文件审计关闭时可能为缺省值） */
  audit_path?: string
  /** 包日志采样开关与采样率（1/N，越小采样越密） */
  packet_log_enabled?: boolean
  packet_log_sample_rate?: number
  /** 文件审计后端是否启用（/api/audit/verify 依赖它） */
  audit_enabled?: boolean
  /** 按协议 + 目的端口聚合限速参数（v0.5.0 默认启用） */
  port_rate_limit?: PortRateLimitConfig
  [k: string]: unknown
}

/** eBPF map 单张表的水位（v0.5.0 /api/map-usage）。 */
export interface MapUsageEntry {
  name: string
  /** aya map 类型，如 LruHash / PerCpuArray / RingBuf */
  type: string
  entries: number
  max: number
  /** entries / max；max 为 0（未采集到上限）时为 0 */
  ratio: number
}

export interface MapUsage {
  maps: MapUsageEntry[]
  /** 使用率告警阈值（默认 0.8） */
  warn_threshold: number
  /** 单表条目数的采样遍历上限；entries 等于它时真实值可能更大（v0.5.4） */
  sampled_cap?: number
  /** 最近一次采样的单调时钟纳秒（0 表示尚未采样） */
  sampled_ns: number
}

/* ------------------------------------------------------------------ 分页 */

/** 服务端分页响应（v0.5.4）：`total` 为过滤后的总条数。 */
export interface PageResult<T> {
  items: T[]
  total: number
  limit: number
  offset: number
}

/** 攻击事件分页：窗口容量固定 1000 条，`total` 为窗口内过滤后条数。 */
export interface AttackEventPage {
  items: AttackEvent[]
  total: number
  window: number
  truncated: boolean
}

/** 包日志分页：附内存缓冲占用。 */
export interface PacketPage {
  items: PacketSample[]
  total: number
  usage: { entries: number; bytes: number }
}

/** 审计哈希链校验结果（v0.5.0 /api/audit/verify）。 */
export interface AuditVerifyReport {
  ok: boolean
  /** false 表示文件审计后端未启用，此时 checked/first_bad_seq 无意义 */
  enabled?: boolean
  message?: string
  checked?: number
  /** 首个哈希链断点的记录序号；null 表示整条链完整 */
  first_bad_seq?: number | null
  path?: string
}

/* ---------------------------------------------------- 原始 JSON 与外部响应 */

/** 后端原始 JSON 对象（字段可能缺失或类型不稳定，normalize* 负责收窄）。 */
export type RawObject = Record<string, unknown>

/** /api/tokens 列表项（v0.5.2 多 Token）。 */
export interface TokenInfo {
  name: string
  role: string
  scopes: string[]
  source: string
}

export interface TokenListResponse {
  tokens: TokenInfo[]
  count: number
}

/** POST /api/tokens 返回的新 Token（密钥只显示一次）。 */
export interface CreatedToken {
  token: string
  name?: string
  role?: string
  scopes?: string[]
}

/** /api/hub/status（节点侧视角，字段时间戳随版本略有差异）。 */
export interface HubStatus {
  enabled?: boolean
  configured?: boolean
  connected?: boolean
  hub_connected?: boolean
  active_url?: string
  url?: string
  hub_url?: string
  node_name?: string
  last_sync_ns?: number
  [k: string]: unknown
}

/** /api/hub/proxy/nodes 返回的远端节点。 */
export interface HubNode {
  node_name?: string
  name?: string
  ip?: string
  address?: string
  version?: string
  status?: string
  policies?: number
  policy_count?: number
  last_seen?: string | number
  last_seen_s?: number
  [k: string]: unknown
}

/** /api/version/check（GitHub Release 检查）。 */
export interface VersionInfo {
  current?: string
  latest?: string
  update_available?: boolean
  url?: string
  [k: string]: unknown
}

/** /api/ip-detail：源 IP 画像（抽屉用）。 */
export interface IpDetail {
  ip?: string
  trust_level?: number
  hit_count?: number
  blocked?: boolean
  recent_samples?: PacketSample[]
  [k: string]: unknown
}

/** 告警邮件通道配置（/api/notify）。 */
export interface NotifyEmailConfig {
  enabled: boolean
  host: string
  port: number
  username: string
  password?: string
  has_password?: boolean
  from: string
  to: string[]
  security: string
}

export interface NotifyConfig {
  enabled: boolean
  threshold_dps: number
  cooldown_s: number
  email: NotifyEmailConfig
  [k: string]: unknown
}

/** /api/notify/deliveries 单条投递记录。 */
export interface NotifyDelivery {
  ts?: number
  channel?: string
  target?: string
  ok?: boolean
  error?: string
  [k: string]: unknown
}
