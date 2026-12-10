use aya::maps::HashMap as LruHashMap;
use aya::Ebpf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use xuanarmor_common::{rules, BlockEntry, IpKey, BLOCK_PERMANENT};

use crate::config::AdaptiveConfig;
use crate::ip::format_ip_key;
use crate::state::Stats;

/// 规则名 → 规则 ID。配置里用字符串写（可读、可校验），内核侧仍用位掩码。
///
/// 之所以把「排除哪些模块」做成配置项：不同部署环境下「正常流量」的定义差别很大
/// （CDN 回源、NAT 出口、工控采集轮询……），硬编码一份排除清单必然在某些场景下误伤。
pub const RULE_NAMES: &[(&str, u16)] = &[
    ("blacklist", rules::BLACKLIST),
    ("rate_limit", rules::RATE_LIMIT),
    ("syn_flood", rules::SYN_FLOOD),
    ("l7_pattern", rules::L7_PATTERN),
    ("adaptive", rules::ADAPTIVE),
    ("api_block", rules::API_BLOCK),
    ("port_acl", rules::PORT_ACL),
    ("udp_flood", rules::UDP_FLOOD),
    ("icmp_flood", rules::ICMP_FLOOD),
    ("geoip", rules::GEOIP),
    ("threat_intel", rules::THREAT_INTEL),
    ("project_policy", rules::PROJECT_POLICY),
    ("conn_track", rules::CONN_TRACK),
    ("fragment", rules::FRAGMENT),
    ("port_rate", rules::PORT_RATE),
];

/// 合法规则名清单（配置校验与报错提示用）。
pub fn rule_names() -> Vec<&'static str> {
    RULE_NAMES.iter().map(|(name, _)| *name).collect()
}

/// 按名字查规则 ID；大小写与首尾空格不敏感。
pub fn rule_id_by_name(name: &str) -> Option<u16> {
    let lower = name.trim().to_ascii_lowercase();
    RULE_NAMES
        .iter()
        .find(|(n, _)| *n == lower)
        .map(|(_, id)| *id)
}

/// 数据面已经自己封禁（或本来就不该重复计数）的模块，默认永远不计入自适应。
///
/// - BLACKLIST / SYN_FLOOD / UDP_FLOOD / ICMP_FLOOD / GEOIP：数据面直接丢弃并（或）写黑名单，
///   再把事件送进引擎只会放大 CPU 开销，且封禁时长由各模块自己决定；
/// - ADAPTIVE：自适应自己产生的封禁（防御性排除，正常情况下这些事件已经变成 BLACKLIST）。
const ALWAYS_EXCLUDE: &[u16] = &[
    rules::BLACKLIST,
    rules::SYN_FLOOD,
    rules::UDP_FLOOD,
    rules::ICMP_FLOOD,
    rules::GEOIP,
    rules::ADAPTIVE,
];

/// 限速类规则：仅当 [rate_limit].block_mode = "soft" 时排除。
///
/// soft 模式的语义是「只丢超限包、绝不拉黑」，专为 NAT 出口 / 共享代理设计。
/// 但超限丢包同样会进 RingBuf，如果不在这里拦住，用户态的自适应会**代数据面把黑名单写上**，
/// 5 分钟后整段出口依旧被封 —— soft 模式的承诺被完全架空（v0.5.9 修复）。
const SOFT_SENSITIVE: &[u16] = &[rules::RATE_LIMIT, rules::PORT_RATE];

/// 把一组规则 ID 打包成位掩码（规则 ID 目前都 < 32）。
fn ids_to_mask(ids: impl IntoIterator<Item = u16>) -> u32 {
    let mut mask = 0u32;
    for id in ids {
        if id < 32 {
            mask |= 1u32 << id;
        }
    }
    mask
}

/// 用户态自适应阈值引擎：根据 Ring Buffer 中的 DROP 事件，
/// 对短时间窗口内多次触发规则的源 IP 追加动态黑名单。
pub struct AdaptiveEngine {
    config: std::sync::RwLock<AdaptiveConfig>,
    /// 不参与计数的规则位掩码（位下标 = 规则 ID）。热更新时整体替换，读路径无锁。
    excluded_mask: AtomicU32,
    /// [rate_limit].block_mode = "soft"：自适应必须同样不拉黑，否则 soft 模式失效。
    soft_rate_limit: AtomicBool,
    /// 每个 IP 的最近事件窗口：(时间戳秒, 该秒内事件数)，用于滑动窗口计数。
    /// 使用加权计数避免每个事件都产生一次 DashMap 写入。
    windows: dashmap::DashMap<IpKey, Vec<(u64, u64)>>,
    /// 已自适应封禁的 IP 及其解封时间戳（秒）
    blocked: dashmap::DashMap<IpKey, u64>,
}

impl AdaptiveEngine {
    pub fn new(config: AdaptiveConfig, soft_rate_limit: bool) -> Self {
        let engine = Self {
            config: std::sync::RwLock::new(config),
            excluded_mask: AtomicU32::new(0),
            soft_rate_limit: AtomicBool::new(soft_rate_limit),
            windows: dashmap::DashMap::new(),
            blocked: dashmap::DashMap::new(),
        };
        engine.rebuild_mask();
        engine
    }

    /// 热更新自适应阈值配置（会重建排除掩码）。
    pub fn update_config(&self, config: AdaptiveConfig) {
        if let Ok(mut c) = self.config.write() {
            *c = config;
        }
        self.rebuild_mask();
    }

    /// 限速 soft 模式开关（热更新时由 [rate_limit].block_mode 推导）。
    pub fn set_soft_rate_limit(&self, soft: bool) {
        let prev = self.soft_rate_limit.swap(soft, Ordering::Relaxed);
        if prev != soft {
            self.rebuild_mask();
        }
    }

    pub fn soft_rate_limit(&self) -> bool {
        self.soft_rate_limit.load(Ordering::Relaxed)
    }

    /// 按当前配置重建「排除掩码」。只在配置变更时调用，事件热路径只读一个原子量。
    fn rebuild_mask(&self) {
        let (extra, soft) = match self.config.read() {
            Ok(cfg) => (
                cfg.ignore_modules
                    .iter()
                    .filter_map(|name| rule_id_by_name(name))
                    .collect::<Vec<u16>>(),
                self.soft_rate_limit(),
            ),
            Err(_) => (Vec::new(), self.soft_rate_limit()),
        };
        let mut mask = ids_to_mask(ALWAYS_EXCLUDE.iter().copied());
        mask |= ids_to_mask(extra);
        if soft {
            mask |= ids_to_mask(SOFT_SENSITIVE.iter().copied());
        }
        self.excluded_mask.store(mask, Ordering::Relaxed);
    }

    /// 该规则命中的丢弃事件是否计入自适应。
    ///
    /// 返回 false 的事件不参与滑动窗口累计，因此既不会被升级成黑名单，
    /// 也不会占用 windows map 的内存。
    pub fn should_count(&self, rule_id: u16) -> bool {
        if rule_id >= 32 {
            // 未知规则（未来新增的 ID）：保守起见不计数，避免把新模块的丢弃放大成封禁。
            return false;
        }
        let mask = self.excluded_mask.load(Ordering::Relaxed);
        mask & (1u32 << rule_id) == 0
    }

    /// 当前是否启用。
    pub fn is_enabled(&self) -> bool {
        self.config.read().map(|c| c.enabled).unwrap_or(false)
    }

    /// 批量处理同一源 IP 的 DROP 事件（count 为事件数）。
    /// 事件消费端先按源聚合再调用，避免每个事件都写一次 DashMap。
    pub fn on_events(
        &self,
        stats: &Stats,
        src_ip: IpKey,
        count: u64,
        ebpf: &mut Ebpf,
    ) -> anyhow::Result<()> {
        if count == 0 {
            return Ok(());
        }
        let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
        if !cfg.enabled {
            return Ok(());
        }

        let now_s = now_s();
        let window_s = cfg.window_s;
        let threshold = cfg.threshold;
        let block_duration_s = cfg.block_duration_s;

        // 已封禁且未过期则跳过
        if let Some(entry) = self.blocked.get(&src_ip) {
            if *entry > now_s {
                return Ok(());
            }
        }

        // 滑动窗口加权计数：同一秒内的事件合并成 (timestamp, count)。
        let mut window = self.windows.entry(src_ip).or_default();
        window.retain(|(t, _)| now_s.saturating_sub(*t) <= window_s);
        match window.last_mut() {
            Some(last) if last.0 == now_s => {
                last.1 = last.1.saturating_add(count);
            }
            _ => window.push((now_s, count)),
        }
        let total: u64 = window.iter().map(|(_, c)| *c).sum();

        if total >= threshold {
            let blocked_until_ns = if block_duration_s == 0 {
                BLOCK_PERMANENT
            } else {
                let now_ns = crate::time::monotonic_ns();
                let block_ns = block_duration_s.saturating_mul(1_000_000_000);
                now_ns.saturating_add(block_ns)
            };

            let mut blacklist: LruHashMap<_, IpKey, BlockEntry> = ebpf
                .map_mut("BLACKLIST")
                .ok_or_else(|| anyhow::anyhow!("BLACKLIST map not found"))?
                .try_into()?;

            // 保留首次触发原因：若该源已被其它模块（速率限制/SYN Flood 等）封禁，
            // 只记录「叠加原因=自适应」并延长到更晚的到期时间，不覆盖根因。
            let now_ns = crate::time::monotonic_ns();
            let entry = xuanarmor_common::pure::merge_block_entry(
                blacklist.get(&src_ip, 0).ok(),
                now_ns,
                blocked_until_ns,
                rules::ADAPTIVE as u8,
                false,
            );
            blacklist.insert(src_ip, entry, 0)?;

            // 记录封禁截止时间，避免重复写入 map；永久封禁用 u64::MAX 标记，
            // 否则 prune() 会把永久条目当成过期条目清掉。
            let until = if block_duration_s == 0 {
                u64::MAX
            } else {
                now_s.saturating_add(block_duration_s)
            };
            self.blocked.insert(src_ip, until);
            stats.adaptive_blocked.fetch_add(1, Ordering::Relaxed);

            tracing::info!(
                "adaptive block: src={} threshold={}/{}s duration={}s",
                format_ip_key(&src_ip),
                threshold,
                window_s,
                block_duration_s
            );
        }

        Ok(())
    }

    /// 周期性清理：删除过期的滑动窗口与封禁记录，并给两个 DashMap 设置硬上限，
    /// 防止伪造源 IP 的攻击把内存无限撑大。
    pub fn prune(&self, now_s: u64) {
        const MAX_ENTRIES: usize = 100_000;
        let window_s = self.config.read().map(|c| c.window_s).unwrap_or(300);

        let stale_windows: Vec<IpKey> = self
            .windows
            .iter()
            .filter_map(|entry| {
                let alive = entry
                    .value()
                    .iter()
                    .any(|(t, _)| now_s.saturating_sub(*t) <= window_s);
                if alive {
                    None
                } else {
                    Some(*entry.key())
                }
            })
            .collect();
        for key in stale_windows {
            self.windows.remove(&key);
        }

        let expired_blocks: Vec<IpKey> = self
            .blocked
            .iter()
            .filter_map(|entry| {
                if *entry.value() <= now_s {
                    Some(*entry.key())
                } else {
                    None
                }
            })
            .collect();
        for key in expired_blocks {
            self.blocked.remove(&key);
        }

        // 硬上限：优先从较大的 map 开始驱逐，直到两个 map 都回到上限内。
        while self.windows.len() > MAX_ENTRIES || self.blocked.len() > MAX_ENTRIES {
            let from_windows = self.windows.len() >= self.blocked.len();
            let key = if from_windows {
                self.windows.iter().next().map(|e| *e.key())
            } else {
                self.blocked.iter().next().map(|e| *e.key())
            };
            match key {
                Some(key) => {
                    self.windows.remove(&key);
                    self.blocked.remove(&key);
                }
                None => break,
            }
        }
    }
}

fn now_s() -> u64 {
    // 与 eBPF 事件时间戳一致使用 CLOCK_MONOTONIC，避免 NTP 校时导致滑动窗口错乱
    crate::time::monotonic_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(soft: bool, ignore: &[&str]) -> AdaptiveEngine {
        let mut cfg = AdaptiveConfig::default();
        cfg.ignore_modules = ignore.iter().map(|s| s.to_string()).collect();
        AdaptiveEngine::new(cfg, soft)
    }

    #[test]
    fn data_plane_blocked_modules_never_count() {
        let e = engine(false, &[]);
        for id in [
            rules::BLACKLIST,
            rules::SYN_FLOOD,
            rules::UDP_FLOOD,
            rules::ICMP_FLOOD,
            rules::GEOIP,
            rules::ADAPTIVE,
        ] {
            assert!(!e.should_count(id), "rule {id} should never count");
        }
    }

    #[test]
    fn policy_rules_count_by_default() {
        let e = engine(false, &[]);
        for id in [
            rules::RATE_LIMIT,
            rules::PORT_RATE,
            rules::PORT_ACL,
            rules::L7_PATTERN,
            rules::PROJECT_POLICY,
            rules::CONN_TRACK,
            rules::FRAGMENT,
            rules::THREAT_INTEL,
        ] {
            assert!(e.should_count(id), "rule {id} should count by default");
        }
    }

    #[test]
    fn soft_rate_limit_mode_excludes_rate_and_port_rate() {
        let e = engine(true, &[]);
        assert!(!e.should_count(rules::RATE_LIMIT));
        assert!(!e.should_count(rules::PORT_RATE));
        // 其它策略类规则照常计数
        assert!(e.should_count(rules::PORT_ACL));
        assert!(e.should_count(rules::L7_PATTERN));
    }

    #[test]
    fn switching_soft_mode_rebuilds_mask_both_ways() {
        let e = engine(false, &[]);
        assert!(e.should_count(rules::RATE_LIMIT));
        e.set_soft_rate_limit(true);
        assert!(!e.should_count(rules::RATE_LIMIT));
        e.set_soft_rate_limit(false);
        assert!(e.should_count(rules::RATE_LIMIT));
    }

    #[test]
    fn ignore_modules_from_config_are_honoured() {
        let e = engine(false, &["port_acl", "fragment"]);
        assert!(!e.should_count(rules::PORT_ACL));
        assert!(!e.should_count(rules::FRAGMENT));
        assert!(e.should_count(rules::L7_PATTERN));
        // 大小写与空格容错
        let e2 = engine(false, &[" Port_Rate "]);
        assert!(!e2.should_count(rules::PORT_RATE));
    }

    #[test]
    fn unknown_rule_ids_are_not_counted() {
        let e = engine(false, &[]);
        assert!(!e.should_count(200));
        assert!(!e.should_count(32));
    }

    #[test]
    fn rule_name_lookup_is_case_insensitive() {
        assert_eq!(rule_id_by_name("PORT_RATE"), Some(rules::PORT_RATE));
        assert_eq!(rule_id_by_name("  rate_limit "), Some(rules::RATE_LIMIT));
        assert_eq!(rule_id_by_name("nope"), None);
        assert!(rule_names().contains(&"port_rate"));
    }
}
