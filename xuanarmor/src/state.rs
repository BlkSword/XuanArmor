use dashmap::DashMap;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::RwLock;
use xuanarmor_common::{DropEvent, IpKey};

use crate::timeseries::TimeSeriesWindow;

/// 累计计数器基线（v0.5.9）：落盘保存，重启后相加，避免看板总量归零。
///
/// 只保存“累计型”计数；PPS/DPS、Top 榜、信任分布等瞬时量不持久化。
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PersistedTotals {
    pub total_packets: u64,
    pub total_passed: u64,
    pub total_dropped: u64,
    pub xdp_tx_challenged: u64,
    pub control_plane_passed: u64,
    pub blacklist_blocked: u64,
    pub rate_limited: u64,
    pub syn_flood_blocked: u64,
    pub l7_blocked: u64,
    pub adaptive_blocked: u64,
    pub udp_flood_blocked: u64,
    pub icmp_flood_blocked: u64,
    pub geoip_blocked: u64,
    pub conn_track_blocked: u64,
    pub port_rate_blocked: u64,
    pub fragment_blocked: u64,
    pub tcp_rst_sent: u64,
    pub tcp_rst_fail: u64,
    pub tcp_rst_attempt: u64,
    pub tcp_dropped: u64,
    pub udp_dropped: u64,
    pub icmp_dropped: u64,
    pub other_dropped: u64,
}

#[derive(Debug)]
pub struct Stats {
    pub total_packets: AtomicU64,
    pub total_dropped: AtomicU64,
    pub total_passed: AtomicU64,
    /// XDP_TX 回包（SYN Cookie 挑战应答），既非 pass 也非 drop
    pub xdp_tx_challenged: AtomicU64,
    /// 控制台端口豁免放行的包数（v0.5.9）
    pub control_plane_passed: AtomicU64,
    /// 上次进程退出前落盘的累计基线（v0.5.9）：对外展示 = baseline + 当前 eBPF 计数
    pub baseline: Mutex<PersistedTotals>,
    /// 网卡层计数（v0.5.9）：来自 /proc/net/dev，用来暴露「上游已丢/内核没送到 XDP」。
    /// 主机侧 pps 只反映到达 XDP 的流量，被云清洗或链路丢掉的包在这里也能看出来。
    pub nic_rx_total: AtomicU64,
    pub nic_rx_dropped: AtomicU64,
    pub nic_rx_pps: AtomicU64,
    /// 启动时的网卡计数，用于算「本次运行以来」的干净增量
    pub nic_rx_start: AtomicU64,
    pub blacklist_blocked: AtomicU64,
    pub rate_limited: AtomicU64,
    pub syn_flood_blocked: AtomicU64,
    pub l7_blocked: AtomicU64,
    pub adaptive_blocked: AtomicU64,
    pub udp_flood_blocked: AtomicU64,
    pub icmp_flood_blocked: AtomicU64,
    pub geoip_blocked: AtomicU64,
    pub conn_track_blocked: AtomicU64,
    /// 协议+目的端口聚合限速拦截（v0.5.0，防伪造源绕过）
    pub port_rate_blocked: AtomicU64,
    /// 非首片分片策略拦截（v0.5.0）
    pub fragment_blocked: AtomicU64,
    pub tcp_rst_sent: AtomicU64,
    pub tcp_rst_fail: AtomicU64,
    pub tcp_rst_attempt: AtomicU64,
    pub current_pps: AtomicU64,
    pub current_dps: AtomicU64,
    pub tcp_dropped: AtomicU64,
    pub udp_dropped: AtomicU64,
    pub icmp_dropped: AtomicU64,
    pub other_dropped: AtomicU64,
    /// 程序启动时的 CLOCK_MONOTONIC 时间（ns），用于过滤 Ring Buffer 中的 stale 事件。
    pub program_start_ns: AtomicU64,
    pub port_dropped: DashMap<u16, AtomicU64>,
    pub process_hist: [AtomicU64; 6],
    pub top_attackers: DashMap<IpKey, AtomicU64>,
    /// Trust Score 信誉分布（v0.4.0）
    pub trust_trusted: AtomicU64,
    pub trust_neutral: AtomicU64,
    pub trust_suspicious: AtomicU64,
    pub trust_malicious: AtomicU64,
    /// 全局危险等级 0/1/2（v0.4.0）
    pub danger_level: AtomicU64,
    /// eBPF LRU map 当前条目数（map 名 → 计数），由后台低频任务采样。
    /// /metrics 只读这份缓存，抓取路径不触碰全局 Ebpf 锁。
    pub map_entries: DashMap<&'static str, u64>,
    /// 最近一次 map 条目数采样的单调时钟纳秒（0 表示尚未采集）。
    pub map_entries_updated_ns: AtomicU64,
    /// XDP 程序当前是否真的挂在网卡上（启动流程 + 后台巡检维护）。
    /// `/ready` 直接读它：程序被驱动重置/外部摘掉时立刻降级，避免"看着在跑其实没防"。
    pub xdp_attached: AtomicBool,
    /// 挂载模式：0=未知，1=native(DRV)，2=generic(SKB)
    pub xdp_mode: AtomicU8,
    /// 最近攻击事件环形缓冲（最多 1000 条）
    pub recent_attacks: Mutex<VecDeque<DropEvent>>,
    /// 攻击事件累计序号（单调递增），供 `/api/events?after_seq=` 游标使用
    pub attack_seq: AtomicU64,
    pub timeseries: Arc<RwLock<TimeSeriesWindow>>,
}

impl Stats {
    /// 读取当前累计计数（用于落盘：写入 baseline + 当前值）。
    pub fn current_totals(&self) -> PersistedTotals {
        let base = self.baseline.lock().map(|g| g.clone()).unwrap_or_default();
        let cur = |a: &AtomicU64| a.load(Ordering::Relaxed);
        PersistedTotals {
            total_packets: base.total_packets.saturating_add(cur(&self.total_packets)),
            total_passed: base.total_passed.saturating_add(cur(&self.total_passed)),
            total_dropped: base.total_dropped.saturating_add(cur(&self.total_dropped)),
            xdp_tx_challenged: base
                .xdp_tx_challenged
                .saturating_add(cur(&self.xdp_tx_challenged)),
            control_plane_passed: base
                .control_plane_passed
                .saturating_add(cur(&self.control_plane_passed)),
            blacklist_blocked: base
                .blacklist_blocked
                .saturating_add(cur(&self.blacklist_blocked)),
            rate_limited: base.rate_limited.saturating_add(cur(&self.rate_limited)),
            syn_flood_blocked: base
                .syn_flood_blocked
                .saturating_add(cur(&self.syn_flood_blocked)),
            l7_blocked: base.l7_blocked.saturating_add(cur(&self.l7_blocked)),
            adaptive_blocked: base
                .adaptive_blocked
                .saturating_add(cur(&self.adaptive_blocked)),
            udp_flood_blocked: base
                .udp_flood_blocked
                .saturating_add(cur(&self.udp_flood_blocked)),
            icmp_flood_blocked: base
                .icmp_flood_blocked
                .saturating_add(cur(&self.icmp_flood_blocked)),
            geoip_blocked: base.geoip_blocked.saturating_add(cur(&self.geoip_blocked)),
            conn_track_blocked: base
                .conn_track_blocked
                .saturating_add(cur(&self.conn_track_blocked)),
            port_rate_blocked: base
                .port_rate_blocked
                .saturating_add(cur(&self.port_rate_blocked)),
            fragment_blocked: base
                .fragment_blocked
                .saturating_add(cur(&self.fragment_blocked)),
            tcp_rst_sent: base.tcp_rst_sent.saturating_add(cur(&self.tcp_rst_sent)),
            tcp_rst_fail: base.tcp_rst_fail.saturating_add(cur(&self.tcp_rst_fail)),
            tcp_rst_attempt: base
                .tcp_rst_attempt
                .saturating_add(cur(&self.tcp_rst_attempt)),
            tcp_dropped: base.tcp_dropped.saturating_add(cur(&self.tcp_dropped)),
            udp_dropped: base.udp_dropped.saturating_add(cur(&self.udp_dropped)),
            icmp_dropped: base.icmp_dropped.saturating_add(cur(&self.icmp_dropped)),
            other_dropped: base.other_dropped.saturating_add(cur(&self.other_dropped)),
        }
    }

    /// 启动时装入基线（eBPF 计数从 0 开始，展示时相加）。
    pub fn set_baseline(&self, totals: PersistedTotals) {
        if let Ok(mut g) = self.baseline.lock() {
            *g = totals;
        }
    }
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            total_packets: AtomicU64::new(0),
            total_dropped: AtomicU64::new(0),
            total_passed: AtomicU64::new(0),
            xdp_tx_challenged: AtomicU64::new(0),
            control_plane_passed: AtomicU64::new(0),
            baseline: Mutex::new(PersistedTotals::default()),
            nic_rx_total: AtomicU64::new(0),
            nic_rx_dropped: AtomicU64::new(0),
            nic_rx_pps: AtomicU64::new(0),
            nic_rx_start: AtomicU64::new(0),
            blacklist_blocked: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
            syn_flood_blocked: AtomicU64::new(0),
            l7_blocked: AtomicU64::new(0),
            adaptive_blocked: AtomicU64::new(0),
            udp_flood_blocked: AtomicU64::new(0),
            icmp_flood_blocked: AtomicU64::new(0),
            geoip_blocked: AtomicU64::new(0),
            conn_track_blocked: AtomicU64::new(0),
            port_rate_blocked: AtomicU64::new(0),
            fragment_blocked: AtomicU64::new(0),
            tcp_rst_sent: AtomicU64::new(0),
            tcp_rst_fail: AtomicU64::new(0),
            tcp_rst_attempt: AtomicU64::new(0),
            current_pps: AtomicU64::new(0),
            current_dps: AtomicU64::new(0),
            tcp_dropped: AtomicU64::new(0),
            udp_dropped: AtomicU64::new(0),
            icmp_dropped: AtomicU64::new(0),
            other_dropped: AtomicU64::new(0),
            program_start_ns: AtomicU64::new(0),
            port_dropped: DashMap::new(),
            process_hist: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            top_attackers: DashMap::new(),
            trust_trusted: AtomicU64::new(0),
            trust_neutral: AtomicU64::new(0),
            trust_suspicious: AtomicU64::new(0),
            trust_malicious: AtomicU64::new(0),
            danger_level: AtomicU64::new(0),
            map_entries: DashMap::new(),
            map_entries_updated_ns: AtomicU64::new(0),
            xdp_attached: AtomicBool::new(false),
            xdp_mode: AtomicU8::new(0),
            recent_attacks: Mutex::new(VecDeque::new()),
            attack_seq: AtomicU64::new(0),
            timeseries: Arc::new(RwLock::new(TimeSeriesWindow::new(8640, 10))),
        }
    }
}

impl Stats {
    /// XDP 挂载模式的可读名称（/api/stats、/ready 使用）。
    pub fn xdp_mode_str(&self) -> &'static str {
        match self.xdp_mode.load(Ordering::Relaxed) {
            1 => "native",
            2 => "generic",
            _ => "unknown",
        }
    }

    /// 批量聚合上报：减少高并发 DROP 事件下的原子操作与 DashMap 竞争。
    ///
    /// 注意：Top 攻击源已由 eBPF 数据面通过 `TOP_ATTACKERS` Map 直接维护，
    /// 并通过 `sync_top_attackers` 每秒同步，事件侧不再重复聚合来源维度。
    /// 批量聚合目的端口计数。黑名单/限速/自适应计数分别由 eBPF
    /// GLOBAL_STATS 与 AdaptiveEngine 维护，事件侧不再重复累加。
    pub fn add_dropped_batch(&self, by_port: &HashMap<u16, u64>) {
        if by_port.is_empty() {
            return;
        }
        for (&port, &count) in by_port {
            if port == 0 {
                continue;
            }
            self.port_dropped
                .entry(port)
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    /// 记录事件消费处理耗时（微秒）到直方图桶。
    pub fn record_process_time_us(&self, us: u64) {
        let idx = match us {
            0..=1000 => 0,
            1001..=5000 => 1,
            5001..=10000 => 2,
            10001..=50000 => 3,
            50001..=100000 => 4,
            _ => 5,
        };
        self.process_hist[idx].fetch_add(1, Ordering::Relaxed);
    }

    /// 批量追加攻击事件到环形缓冲（最多保留 1000 条），一次加锁完成。
    pub fn push_attack_events(&self, events: &[DropEvent]) {
        if events.is_empty() {
            return;
        }
        let mut buf = self.recent_attacks.lock().unwrap();
        for event in events {
            if buf.len() >= 1000 {
                buf.pop_front();
            }
            buf.push_back(*event);
        }
        self.attack_seq
            .fetch_add(events.len() as u64, Ordering::Relaxed);
    }

    /// 返回最近的攻击事件快照。
    pub fn attack_events(&self, limit: usize) -> Vec<DropEvent> {
        let buf = self.recent_attacks.lock().unwrap();
        buf.iter().rev().take(limit).copied().collect()
    }

    /// 当前最新事件序号（0 表示尚无事件）。
    pub fn attack_seq(&self) -> u64 {
        self.attack_seq.load(Ordering::Relaxed)
    }

    /// 返回 `after_seq` 之后的攻击事件及其序号（升序，最多 `limit` 条）。
    pub fn attack_events_since(&self, after_seq: u64, limit: usize) -> Vec<(u64, DropEvent)> {
        let buf = self.recent_attacks.lock().unwrap();
        let total = self.attack_seq.load(Ordering::Relaxed);
        let len = buf.len() as u64;
        let first_seq = total.saturating_sub(len).saturating_add(1);
        let mut out = Vec::new();
        for (idx, event) in buf.iter().enumerate() {
            let seq = first_seq + idx as u64;
            if seq > after_seq {
                out.push((seq, *event));
                if out.len() >= limit {
                    break;
                }
            }
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct AppStateInner {
    pub stats: Arc<Stats>,
}

impl AppStateInner {
    pub fn new() -> Self {
        Self {
            stats: Arc::new(Stats::default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn event(port: u16) -> DropEvent {
        DropEvent {
            timestamp_ns: 1,
            src_ip: [0u8; 16],
            family: 4,
            protocol: 6,
            rule_id: 1,
            origin_rule: 0,
            dst_port: port,
        }
    }

    #[test]
    fn test_add_dropped_batch_aggregates_ports() {
        let stats = Stats::default();
        let mut by_port = HashMap::new();
        by_port.insert(443, 5);
        by_port.insert(80, 3);

        stats.add_dropped_batch(&by_port);

        assert_eq!(
            stats
                .port_dropped
                .get(&443)
                .unwrap()
                .load(Ordering::Relaxed),
            5
        );
        assert_eq!(
            stats.port_dropped.get(&80).unwrap().load(Ordering::Relaxed),
            3
        );
    }

    #[test]
    fn test_add_dropped_batch_empty_is_noop() {
        let stats = Stats::default();
        stats.add_dropped_batch(&HashMap::new());
        assert!(stats.port_dropped.is_empty());
    }

    #[test]
    fn test_push_attack_events_batches() {
        let stats = Stats::default();
        stats.push_attack_events(&[event(80), event(443)]);
        let events = stats.attack_events(10);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].dst_port, 443);
        assert_eq!(events[1].dst_port, 80);
    }
}
