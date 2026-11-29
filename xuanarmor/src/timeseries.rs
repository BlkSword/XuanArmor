use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;

use crate::time::monotonic_secs as monotonic_now_secs;
use crate::time::wall_secs;

use crate::ip::format_ip_key;
use crate::state::Stats;

/// 单个时序点内保留的攻击源条数（v0.5.4）。
///
/// 历史实现每个采样点都克隆整张 `TOP_ATTACKERS`（上限 256 条）与
/// `port_dropped`：8640 点 × 256 条 ≈ 200 MB 级内存，同时放大 redb 增量
/// 写入量。API 返回时本就只消费 Top 榜，这里在存储侧同样只保留 Top N。
/// 副作用：`/api/metrics/attacker-series` 仅对 Top N 攻击源有非零曲线。
const SNAPSHOT_TOP_ATTACKERS: usize = 20;
/// 单个时序点内保留的被攻击端口条数（v0.5.4）。
const SNAPSHOT_TOP_PORTS: usize = 10;

/// A single sampled metrics point.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct MetricPoint {
    pub timestamp: u64,
    pub total_packets: u64,
    pub total_passed: u64,
    pub total_dropped: u64,
    pub blacklist_blocked: u64,
    pub rate_limited: u64,
    pub syn_flood_blocked: u64,
    pub l7_blocked: u64,
    pub adaptive_blocked: u64,
    pub udp_flood_blocked: u64,
    pub icmp_flood_blocked: u64,
    pub geoip_blocked: u64,
    /// v0.5.5：补齐此前没有进时序的拦截计数，供分析页做全量回看。
    #[serde(default)]
    pub port_rate_blocked: u64,
    #[serde(default)]
    pub fragment_blocked: u64,
    #[serde(default)]
    pub conn_track_blocked: u64,
    #[serde(default)]
    pub tcp_rst_sent: u64,
    /// 信任分分布是瞬时值（非累计），rollup 里取每小时最后一个值。
    #[serde(default)]
    pub trust_trusted: u64,
    #[serde(default)]
    pub trust_neutral: u64,
    #[serde(default)]
    pub trust_suspicious: u64,
    #[serde(default)]
    pub trust_malicious: u64,
    /// Derived: dropped packets per second since the previous point.
    /// `None` indicates that no packets were observed during this interval.
    pub dps: Option<u64>,
    /// Derived: passed packets per second since the previous point.
    /// `None` indicates that no packets were observed during this interval.
    pub pps: Option<u64>,
    /// Maximum observed DPS within the interval (currently equal to `dps`).
    #[serde(default)]
    pub dps_max: Option<u64>,
    /// Maximum observed PPS within the interval (currently equal to `pps`).
    #[serde(default)]
    pub pps_max: Option<u64>,
    /// Whether any packet was passed or dropped during the interval.
    #[serde(default)]
    pub has_data: bool,
    /// Snapshot of top attackers at this point: ip -> count.
    pub top_attackers: std::collections::HashMap<String, u64>,
    /// Snapshot of top attacked ports at this point: port -> count.
    pub port_dropped: std::collections::HashMap<u16, u64>,
}

/// 按小时聚合的长期回看桶（v0.5.5）。
///
/// 10s 采样只保留 24h；更长的窗口（7d/30d）由这里的小时桶支撑。
/// 桶只存**增量**，API 返回时再累加成累计值，前端沿用"相邻两点相减"的逻辑。
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct RollupBucket {
    /// 桶起点（wall-clock 秒，按 3600 对齐）：跨重启落盘后仍然对得上时间轴。
    pub hour_start: u64,
    pub passed: u64,
    pub dropped: u64,
    pub blacklist: u64,
    pub rate_limit: u64,
    pub syn_flood: u64,
    pub l7: u64,
    pub adaptive: u64,
    pub udp_flood: u64,
    pub icmp_flood: u64,
    pub geoip: u64,
    pub port_rate: u64,
    pub fragment: u64,
    pub conn_track: u64,
    pub tcp_rst: u64,
    /// 小时内的峰值速率。
    pub peak_pps: u64,
    pub peak_dps: u64,
}

/// 保留多少个小时桶（30 天）。
const ROLLUP_HOURS: usize = 24 * 30;

/// Fixed-size in-memory ring buffer for time-series metrics.
///
/// Designed to be cheap enough to sample every few seconds from a tokio task
/// without introducing external TSDB dependencies for a single-node tool.
/// Default capacity 8640 slots at 10s interval retains 24 hours of data.
#[derive(Debug)]
pub struct TimeSeriesWindow {
    slots: VecDeque<MetricPoint>,
    /// 小时级 rollup（独立于 10s 环，保留 30 天）。
    rollups: VecDeque<RollupBucket>,
    capacity: usize,
    interval_s: u64,
    /// Timestamp of the most recently written slot (0 if none).
    head_timestamp: u64,
    /// Counters at the time of the most recent write, used to derive PPS/DPS.
    last_total_packets: u64,
    last_total_dropped: u64,
    last_total_passed: u64,
}

impl TimeSeriesWindow {
    /// Create a new window.
    ///
    /// `capacity` is the maximum number of slots retained.
    /// `interval_s` is the expected sampling interval; it is only used to
    /// filter snapshots by duration.
    pub fn new(capacity: usize, interval_s: u64) -> Self {
        Self {
            slots: VecDeque::with_capacity(capacity),
            rollups: VecDeque::with_capacity(ROLLUP_HOURS),
            capacity,
            interval_s,
            head_timestamp: 0,
            last_total_packets: 0,
            last_total_dropped: 0,
            last_total_passed: 0,
        }
    }

    /// Record a new point from the current `Stats` snapshot.
    pub fn record(&mut self, stats: &Stats) {
        let now = monotonic_now_secs();

        // Avoid duplicate points within the same second.
        if now == self.head_timestamp && !self.slots.is_empty() {
            return;
        }

        let total_packets = stats.total_packets.load(Ordering::Relaxed);
        let total_dropped = stats.total_dropped.load(Ordering::Relaxed);
        let total_passed = stats.total_passed.load(Ordering::Relaxed);

        let elapsed = if self.head_timestamp == 0 {
            self.interval_s
        } else {
            now.saturating_sub(self.head_timestamp).max(1)
        };

        let dropped_delta = if self.head_timestamp == 0 {
            0
        } else {
            total_dropped.saturating_sub(self.last_total_dropped)
        };
        let passed_delta = if self.head_timestamp == 0 {
            0
        } else {
            total_passed.saturating_sub(self.last_total_passed)
        };
        let packet_delta = if self.head_timestamp == 0 {
            0
        } else {
            total_packets.saturating_sub(self.last_total_packets)
        };

        let has_data = self.head_timestamp != 0 && packet_delta > 0;
        let dps = if has_data {
            Some(dropped_delta / elapsed)
        } else {
            None
        };
        let pps = if has_data {
            Some(passed_delta / elapsed)
        } else {
            None
        };

        // v0.5.4：只快照 Top N，避免每个时序点克隆整张大表。
        let mut top: Vec<(String, u64)> = stats
            .top_attackers
            .iter()
            .map(|entry| {
                let ip = format_ip_key(entry.key());
                (ip, entry.value().load(Ordering::Relaxed))
            })
            .collect();
        top.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(SNAPSHOT_TOP_ATTACKERS);
        let top_attackers: HashMap<String, u64> = top.into_iter().collect();

        let mut ports: Vec<(u16, u64)> = stats
            .port_dropped
            .iter()
            .map(|entry| (*entry.key(), entry.value().load(Ordering::Relaxed)))
            .collect();
        ports.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ports.truncate(SNAPSHOT_TOP_PORTS);
        let port_dropped: HashMap<u16, u64> = ports.into_iter().collect();

        let point = MetricPoint {
            timestamp: now,
            total_packets,
            total_passed,
            total_dropped,
            blacklist_blocked: stats.blacklist_blocked.load(Ordering::Relaxed),
            rate_limited: stats.rate_limited.load(Ordering::Relaxed),
            syn_flood_blocked: stats.syn_flood_blocked.load(Ordering::Relaxed),
            l7_blocked: stats.l7_blocked.load(Ordering::Relaxed),
            adaptive_blocked: stats.adaptive_blocked.load(Ordering::Relaxed),
            udp_flood_blocked: stats.udp_flood_blocked.load(Ordering::Relaxed),
            icmp_flood_blocked: stats.icmp_flood_blocked.load(Ordering::Relaxed),
            geoip_blocked: stats.geoip_blocked.load(Ordering::Relaxed),
            port_rate_blocked: stats.port_rate_blocked.load(Ordering::Relaxed),
            fragment_blocked: stats.fragment_blocked.load(Ordering::Relaxed),
            conn_track_blocked: stats.conn_track_blocked.load(Ordering::Relaxed),
            tcp_rst_sent: stats.tcp_rst_sent.load(Ordering::Relaxed),
            trust_trusted: stats.trust_trusted.load(Ordering::Relaxed),
            trust_neutral: stats.trust_neutral.load(Ordering::Relaxed),
            trust_suspicious: stats.trust_suspicious.load(Ordering::Relaxed),
            trust_malicious: stats.trust_malicious.load(Ordering::Relaxed),
            dps,
            pps,
            dps_max: dps,
            pps_max: pps,
            has_data,
            top_attackers,
            port_dropped,
        };

        // rollup 需要上一个点的累计值来算区间增量，先取快照再入环。
        let prev = self.slots.back().cloned();
        if self.slots.len() == self.capacity {
            self.slots.pop_front();
        }
        let pps_val = point.pps.unwrap_or(0);
        let dps_val = point.dps.unwrap_or(0);
        self.slots.push_back(point.clone());
        self.accumulate_rollup(&point, prev.as_ref(), pps_val, dps_val);

        self.head_timestamp = now;
        self.last_total_packets = total_packets;
        self.last_total_dropped = total_dropped;
        self.last_total_passed = total_passed;
    }

    /// 把一个采样点累加进当前小时桶（v0.5.5）。
    ///
    /// 累计计数取差值写进小时桶；通过/丢弃总量用总计数求差；
    /// 峰值速率取小时内的最大值。第一个点没有基线，只贡献峰值。
    fn accumulate_rollup(
        &mut self,
        point: &MetricPoint,
        prev: Option<&MetricPoint>,
        pps: u64,
        dps: u64,
    ) {
        let hour = wall_secs() / 3600 * 3600;
        if self.rollups.back().map(|b| b.hour_start) != Some(hour) {
            self.rollups.push_back(RollupBucket {
                hour_start: hour,
                ..Default::default()
            });
            while self.rollups.len() > ROLLUP_HOURS {
                self.rollups.pop_front();
            }
        }
        let Some(bucket) = self.rollups.back_mut() else {
            return;
        };
        if let Some(p) = prev {
            bucket.passed += point.total_passed.saturating_sub(p.total_passed);
            bucket.dropped += point.total_dropped.saturating_sub(p.total_dropped);
            bucket.blacklist += point.blacklist_blocked.saturating_sub(p.blacklist_blocked);
            bucket.rate_limit += point.rate_limited.saturating_sub(p.rate_limited);
            bucket.syn_flood += point.syn_flood_blocked.saturating_sub(p.syn_flood_blocked);
            bucket.l7 += point.l7_blocked.saturating_sub(p.l7_blocked);
            bucket.adaptive += point.adaptive_blocked.saturating_sub(p.adaptive_blocked);
            bucket.udp_flood += point.udp_flood_blocked.saturating_sub(p.udp_flood_blocked);
            bucket.icmp_flood += point
                .icmp_flood_blocked
                .saturating_sub(p.icmp_flood_blocked);
            bucket.geoip += point.geoip_blocked.saturating_sub(p.geoip_blocked);
            bucket.port_rate += point.port_rate_blocked.saturating_sub(p.port_rate_blocked);
            bucket.fragment += point.fragment_blocked.saturating_sub(p.fragment_blocked);
            bucket.conn_track += point
                .conn_track_blocked
                .saturating_sub(p.conn_track_blocked);
            bucket.tcp_rst += point.tcp_rst_sent.saturating_sub(p.tcp_rst_sent);
        }
        bucket.peak_pps = bucket.peak_pps.max(pps);
        bucket.peak_dps = bucket.peak_dps.max(dps);
    }

    /// 过去 hours 小时的小时桶（升序）。
    pub fn rollup_snapshot(&self, hours: u64) -> Vec<RollupBucket> {
        let cutoff = wall_secs().saturating_sub(hours.saturating_mul(3600));
        self.rollups
            .iter()
            .filter(|b| b.hour_start >= cutoff)
            .cloned()
            .collect()
    }

    /// 从 redb 恢复小时桶（v0.5.6）。
    ///
    /// 覆盖式加载：只在启动时调用一次，之后由 record() 继续累加当前小时。
    /// 排序、去重并裁到 30 天窗口上限，避免损坏的持久化数据把内存撑爆。
    pub fn load_rollups(&mut self, buckets: Vec<RollupBucket>) {
        if buckets.is_empty() {
            return;
        }
        let mut sorted = buckets;
        sorted.sort_by_key(|b| b.hour_start);
        // 同一小时的桶只保留一个：持久化里可能残留重复键（手工修复/旧版本写入）。
        sorted.dedup_by(|a, b| a.hour_start == b.hour_start);
        self.rollups = sorted.into();
        while self.rollups.len() > ROLLUP_HOURS {
            self.rollups.pop_front();
        }
    }

    /// 已加载的最后一小时桶起点（0 表示没有）；用于持久化的增量判定。
    pub fn rollup_last_hour(&self) -> u64 {
        self.rollups.back().map(|b| b.hour_start).unwrap_or(0)
    }

    /// 返回起点不早于 from_hour 的桶（含正在累加的当前小时）。
    pub fn rollups_since(&self, from_hour: u64) -> Vec<RollupBucket> {
        self.rollups
            .iter()
            .filter(|b| b.hour_start >= from_hour)
            .cloned()
            .collect()
    }

    /// Timestamp of the newest recorded point (0 if empty).
    pub fn last_timestamp(&self) -> u64 {
        self.slots.back().map(|p| p.timestamp).unwrap_or(0)
    }

    /// Return only points newer than `timestamp` (ascending order).
    pub fn snapshot_after(&self, timestamp: u64) -> Vec<MetricPoint> {
        self.slots
            .iter()
            .filter(|p| p.timestamp > timestamp)
            .cloned()
            .collect()
    }

    /// Return the most recent `duration_s` seconds of data.
    ///
    /// If `duration_s` is 0 or larger than the window capacity allows,
    /// returns all retained slots.
    pub fn snapshot(&self, duration_s: u64) -> Vec<MetricPoint> {
        let cutoff = monotonic_now_secs().saturating_sub(duration_s);

        if duration_s == 0 {
            return self.slots.iter().cloned().collect();
        }

        self.slots
            .iter()
            .skip_while(|p| p.timestamp < cutoff)
            .cloned()
            .collect()
    }

    /// 将持久化的点加载到窗口中。
    ///
    /// 只保留最近的 `capacity` 个点；最新点的时间戳作为下一次 `record()`
    /// 的间隔基准，但计数器基线归零——因为新进程里 eBPF 计数器从 0 开始。
    pub fn load(&mut self, points: Vec<MetricPoint>) {
        if points.is_empty() {
            return;
        }
        self.slots.clear();
        let start = points.len().saturating_sub(self.capacity);
        self.slots.extend(points.into_iter().skip(start));
        if let Some(last) = self.slots.back() {
            self.head_timestamp = last.timestamp;
            self.last_total_packets = 0;
            self.last_total_dropped = 0;
            self.last_total_passed = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn make_stats(total_packets: u64, total_dropped: u64, total_passed: u64) -> Stats {
        Stats {
            total_packets: AtomicU64::new(total_packets),
            total_dropped: AtomicU64::new(total_dropped),
            total_passed: AtomicU64::new(total_passed),
            ..Stats::default()
        }
    }

    #[test]
    fn test_window_records_and_snapshots() {
        let mut window = TimeSeriesWindow::new(10, 10);
        let stats = make_stats(100, 10, 90);
        window.record(&stats);
        assert_eq!(window.snapshot(0).len(), 1);
    }

    #[test]
    fn test_load_rollups_dedups_and_sorts() {
        let mut window = TimeSeriesWindow::new(4, 10);
        let hour = crate::time::wall_secs() / 3600 * 3600;
        let mk = |h: u64| RollupBucket {
            hour_start: h,
            ..Default::default()
        };
        window.load_rollups(vec![mk(hour), mk(hour - 3600), mk(hour)]);
        let got = window.rollup_snapshot(24);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].hour_start, hour - 3600);
        assert_eq!(window.rollup_last_hour(), hour);
        // 只取 last_hour 及之后的桶：当前小时会被反复重写
        assert_eq!(window.rollups_since(hour).len(), 1);
    }

    #[test]
    fn test_window_drops_oldest_when_full() {
        let mut window = TimeSeriesWindow::new(2, 10);
        window.record(&make_stats(10, 1, 9));
        // Sleep 1s to ensure distinct timestamps
        std::thread::sleep(std::time::Duration::from_secs(1));
        window.record(&make_stats(20, 2, 18));
        std::thread::sleep(std::time::Duration::from_secs(1));
        window.record(&make_stats(30, 3, 27));

        let snap = window.snapshot(0);
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].total_packets, 20);
        assert_eq!(snap[1].total_packets, 30);
    }
}
