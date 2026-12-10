//! 节点统计快照与 Prometheus 渲染。
//!
//! 从 web.rs 拆出（审阅问题 P2-16：`/api/stats` 与 `/metrics` 共约 260 行，
//! 与 HTTP 路由/认证无关，独立成模块后 web.rs 只剩路由与 handler）。
//!
//! 数据来源：`crate::state::Stats` 的原子计数与后台采样的 map 水位，
//! 渲染路径不持有 eBPF 锁。

use axum::response::{IntoResponse, Response};
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::ip::format_ip_key;
use crate::state::Stats;
use crate::web::WebState;

#[derive(Serialize)]
pub(crate) struct StatsResponse {
    total_packets: u64,
    total_passed: u64,
    total_dropped: u64,
    current_pps: u64,
    current_dps: u64,
    blacklist_blocked: u64,
    rate_limited: u64,
    syn_flood_blocked: u64,
    l7_blocked: u64,
    adaptive_blocked: u64,
    udp_flood_blocked: u64,
    icmp_flood_blocked: u64,
    geoip_blocked: u64,
    conn_track_blocked: u64,
    tcp_rst_sent: u64,
    tcp_rst_fail: u64,
    tcp_rst_attempt: u64,
    /// XDP_TX 挑战应答数量；total_packets = passed + dropped + xdp_tx_challenged
    xdp_tx_challenged: u64,
    /// 控制台端口豁免放行的包数（v0.5.9）
    control_plane_passed: u64,
    /// 网卡层收包速率与总量（来自 /proc/net/dev，v0.5.9）。
    ///
    /// `nic_rx_pps` 远大于 XDP 的 `current_pps` 时，说明包到了网卡但没被防护程序看到（未挂载/被摘）；
    /// 反过来主机只看到很小流量而业务方报被打，则说明上游云清洗已经吸收（主机侧不可见）。
    nic_rx_pps: u64,
    /// 本次运行以来网卡收包增量
    nic_rx_total: u64,
    /// 网卡侧 rx_dropped（含上游/驱动丢包）
    nic_rx_dropped: u64,
    /// 网卡收包 - XDP 已处理：非 0 说明有包没进防护链路
    xdp_unseen: u64,
    tcp_dropped: u64,
    udp_dropped: u64,
    icmp_dropped: u64,
    other_dropped: u64,
    top_attackers: Vec<Attacker>,
    top_ports: Vec<PortDrop>,
    /// Trust Score 信誉分布（v0.4.0）
    trust_trusted: u64,
    trust_neutral: u64,
    trust_suspicious: u64,
    trust_malicious: u64,
    /// 全局危险等级 0/1/2（v0.4.0）
    danger_level: u64,
    /// XDP 是否真的挂在内核里（v0.4.8）
    xdp_attached: bool,
    /// XDP 挂载模式：native / generic / unknown
    xdp_mode: String,
    /// 协议+目的端口聚合限速拦截（v0.5.0）
    port_rate_blocked: u64,
    /// 分片策略拦截（v0.5.0）
    fragment_blocked: u64,
}

#[derive(Serialize)]
struct Attacker {
    ip: String,
    count: u64,
}

#[derive(Serialize)]
struct PortDrop {
    port: u16,
    count: u64,
}

pub(crate) async fn snapshot(stats: &Arc<Stats>) -> StatsResponse {
    let mut top_attackers: Vec<Attacker> = stats
        .top_attackers
        .iter()
        .map(|entry| Attacker {
            ip: format_ip_key(entry.key()),
            count: entry.value().load(std::sync::atomic::Ordering::Relaxed),
        })
        .collect();
    top_attackers.sort_by_key(|a| std::cmp::Reverse(a.count));
    top_attackers.truncate(20);

    let mut top_ports: Vec<PortDrop> = stats
        .port_dropped
        .iter()
        .map(|entry| PortDrop {
            port: *entry.key(),
            count: entry.value().load(Ordering::Relaxed),
        })
        .collect();
    top_ports.sort_by_key(|p| std::cmp::Reverse(p.count));
    top_ports.truncate(10);

    // v0.5.9：对外展示 = 上次落盘基线 + 本次运行计数（eBPF 计数随重载归零）
    let base = stats.baseline.lock().map(|g| g.clone()).unwrap_or_default();
    let t = |a: &std::sync::atomic::AtomicU64, b: u64| b.saturating_add(a.load(Ordering::Relaxed));
    StatsResponse {
        total_packets: t(&stats.total_packets, base.total_packets),
        total_passed: t(&stats.total_passed, base.total_passed),
        total_dropped: t(&stats.total_dropped, base.total_dropped),
        current_pps: stats.current_pps.load(Ordering::Relaxed),
        current_dps: stats.current_dps.load(Ordering::Relaxed),
        blacklist_blocked: t(&stats.blacklist_blocked, base.blacklist_blocked),
        rate_limited: t(&stats.rate_limited, base.rate_limited),
        syn_flood_blocked: t(&stats.syn_flood_blocked, base.syn_flood_blocked),
        l7_blocked: t(&stats.l7_blocked, base.l7_blocked),
        adaptive_blocked: t(&stats.adaptive_blocked, base.adaptive_blocked),
        udp_flood_blocked: t(&stats.udp_flood_blocked, base.udp_flood_blocked),
        icmp_flood_blocked: t(&stats.icmp_flood_blocked, base.icmp_flood_blocked),
        geoip_blocked: t(&stats.geoip_blocked, base.geoip_blocked),
        conn_track_blocked: t(&stats.conn_track_blocked, base.conn_track_blocked),
        tcp_rst_sent: t(&stats.tcp_rst_sent, base.tcp_rst_sent),
        tcp_rst_fail: t(&stats.tcp_rst_fail, base.tcp_rst_fail),
        tcp_rst_attempt: t(&stats.tcp_rst_attempt, base.tcp_rst_attempt),
        xdp_tx_challenged: t(&stats.xdp_tx_challenged, base.xdp_tx_challenged),
        control_plane_passed: t(&stats.control_plane_passed, base.control_plane_passed),
        nic_rx_pps: stats.nic_rx_pps.load(Ordering::Relaxed),
        nic_rx_total: stats
            .nic_rx_total
            .load(Ordering::Relaxed)
            .saturating_sub(stats.nic_rx_start.load(Ordering::Relaxed)),
        nic_rx_dropped: stats.nic_rx_dropped.load(Ordering::Relaxed),
        xdp_unseen: {
            // 只和“本次运行”的 XDP 计数比：基线是历史累计，混在一起会失真
            let nic_delta = stats
                .nic_rx_total
                .load(Ordering::Relaxed)
                .saturating_sub(stats.nic_rx_start.load(Ordering::Relaxed));
            nic_delta.saturating_sub(stats.total_packets.load(Ordering::Relaxed))
        },
        tcp_dropped: t(&stats.tcp_dropped, base.tcp_dropped),
        udp_dropped: t(&stats.udp_dropped, base.udp_dropped),
        icmp_dropped: t(&stats.icmp_dropped, base.icmp_dropped),
        other_dropped: t(&stats.other_dropped, base.other_dropped),
        top_attackers,
        top_ports,
        trust_trusted: stats.trust_trusted.load(Ordering::Relaxed),
        trust_neutral: stats.trust_neutral.load(Ordering::Relaxed),
        trust_suspicious: stats.trust_suspicious.load(Ordering::Relaxed),
        trust_malicious: stats.trust_malicious.load(Ordering::Relaxed),
        danger_level: stats.danger_level.load(Ordering::Relaxed),
        xdp_attached: stats.xdp_attached.load(Ordering::Relaxed),
        xdp_mode: stats.xdp_mode_str().to_string(),
        port_rate_blocked: t(&stats.port_rate_blocked, base.port_rate_blocked),
        fragment_blocked: t(&stats.fragment_blocked, base.fragment_blocked),
    }
}

pub(crate) async fn prometheus_metrics(state: &WebState) -> Response {
    let stats = snapshot(&state.stats).await;
    let interface = state.control.runtime.read().await.interface.clone();

    let tcp = state.stats.tcp_dropped.load(Ordering::Relaxed);
    let udp = state.stats.udp_dropped.load(Ordering::Relaxed);
    let icmp = state.stats.icmp_dropped.load(Ordering::Relaxed);
    let other = state.stats.other_dropped.load(Ordering::Relaxed);

    let mut body = format!(
        "# HELP xuanarmor_dropped_total Total dropped packets\n\
         # TYPE xuanarmor_dropped_total counter\n\
         xuanarmor_dropped_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_passed_total Total passed packets\n\
         # TYPE xuanarmor_passed_total counter\n\
         xuanarmor_passed_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_blacklist_blocked_total Blacklist blocked packets\n\
         # TYPE xuanarmor_blacklist_blocked_total counter\n\
         xuanarmor_blacklist_blocked_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_rate_limited_total Rate limited packets\n\
         # TYPE xuanarmor_rate_limited_total counter\n\
         xuanarmor_rate_limited_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_syn_flood_blocked_total SYN flood blocked packets\n\
         # TYPE xuanarmor_syn_flood_blocked_total counter\n\
         xuanarmor_syn_flood_blocked_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_l7_blocked_total L7 scan blocked packets\n\
         # TYPE xuanarmor_l7_blocked_total counter\n\
         xuanarmor_l7_blocked_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_adaptive_blocked_total Adaptive threshold blocked packets\n\
         # TYPE xuanarmor_adaptive_blocked_total counter\n\
         xuanarmor_adaptive_blocked_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_udp_flood_blocked_total UDP flood blocked packets\n\
         # TYPE xuanarmor_udp_flood_blocked_total counter\n\
         xuanarmor_udp_flood_blocked_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_icmp_flood_blocked_total ICMP flood blocked packets\n\
         # TYPE xuanarmor_icmp_flood_blocked_total counter\n\
         xuanarmor_icmp_flood_blocked_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_geoip_blocked_total GeoIP blocked packets\n\
         # TYPE xuanarmor_geoip_blocked_total counter\n\
         xuanarmor_geoip_blocked_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_conn_track_blocked_total Connection-track blocked packets\n\
         # TYPE xuanarmor_conn_track_blocked_total counter\n\
         xuanarmor_conn_track_blocked_total{{interface=\"{}\"}} {}\n\n\
         # HELP xuanarmor_dropped_by_protocol_total Dropped packets by IP protocol\n\
         # TYPE xuanarmor_dropped_by_protocol_total counter\n\
         xuanarmor_dropped_by_protocol_total{{interface=\"{}\",protocol=\"tcp\"}} {}\n\
         xuanarmor_dropped_by_protocol_total{{interface=\"{}\",protocol=\"udp\"}} {}\n\
         xuanarmor_dropped_by_protocol_total{{interface=\"{}\",protocol=\"icmp\"}} {}\n\
         xuanarmor_dropped_by_protocol_total{{interface=\"{}\",protocol=\"other\"}} {}\n",
        interface,
        stats.total_dropped,
        interface,
        stats.total_passed,
        interface,
        stats.blacklist_blocked,
        interface,
        stats.rate_limited,
        interface,
        stats.syn_flood_blocked,
        interface,
        stats.l7_blocked,
        interface,
        stats.adaptive_blocked,
        interface,
        stats.udp_flood_blocked,
        interface,
        stats.icmp_flood_blocked,
        interface,
        stats.geoip_blocked,
        interface,
        stats.conn_track_blocked,
        interface,
        tcp,
        interface,
        udp,
        interface,
        icmp,
        interface,
        other,
    );

    for attacker in &stats.top_attackers {
        body.push_str(&format!(
            "\n# HELP xuanarmor_source_dropped_total Dropped packets per source IP\n\
             # TYPE xuanarmor_source_dropped_total counter\n\
             xuanarmor_source_dropped_total{{interface=\"{}\",ip=\"{}\"}} {}\n",
            interface, attacker.ip, attacker.count
        ));
    }

    let mut ports: Vec<(u16, u64)> = state
        .stats
        .port_dropped
        .iter()
        .map(|e| (*e.key(), e.value().load(Ordering::Relaxed)))
        .collect();
    ports.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    ports.truncate(10);
    if !ports.is_empty() {
        body.push_str("\n# HELP xuanarmor_dropped_by_port_total Dropped packets by destination port\n# TYPE xuanarmor_dropped_by_port_total counter\n");
        for (port, count) in ports {
            body.push_str(&format!(
                "xuanarmor_dropped_by_port_total{{interface=\"{}\",port=\"{}\"}} {}\n",
                interface, port, count
            ));
        }
    }

    // Event consumer processing duration histogram (microseconds)
    let buckets = ["1000", "5000", "10000", "50000", "100000", "+Inf"];
    body.push_str("\n# HELP xuanarmor_event_consumer_duration_us Event consumer batch processing duration histogram\n# TYPE xuanarmor_event_consumer_duration_us histogram\n");
    let mut cumulative = 0u64;
    for (i, le) in buckets.iter().enumerate() {
        let v = state.stats.process_hist[i].load(Ordering::Relaxed);
        cumulative += v;
        body.push_str(&format!(
            "xuanarmor_event_consumer_duration_us_bucket{{interface=\"{}\",le=\"{}\"}} {}\n",
            interface, le, cumulative
        ));
    }
    body.push_str(&format!(
        "xuanarmor_event_consumer_duration_us_sum{{interface=\"{}\"}} {}\nxuanarmor_event_consumer_duration_us_count{{interface=\"{}\"}} {}\n",
        interface, 0, interface, cumulative
    ));

    // v0.5.0 新增：分片策略与端口聚合限速计数
    body.push_str(&format!(
        "\n# HELP xuanarmor_fragment_blocked_total Fragments blocked by fragment policy\n\
         # TYPE xuanarmor_fragment_blocked_total counter\n\
         xuanarmor_fragment_blocked_total{{interface=\"{}\",policy=\"{}\"}} {}\n\n\
         # HELP xuanarmor_port_rate_blocked_total Port-aggregate rate-limit drops\n\
         # TYPE xuanarmor_port_rate_blocked_total counter\n\
         xuanarmor_port_rate_blocked_total{{interface=\"{}\"}} {}\n",
        interface,
        state.control.runtime.read().await.fragment_policy,
        stats.fragment_blocked,
        interface,
        stats.port_rate_blocked
    ));

    // eBPF map 指标：
    // - max_entries 来自启动时采集的静态元信息（无需加锁，也不会因锁竞争缺指标）；
    // - 当前条目数来自后台 30s 采样缓存（Stats.map_entries_*），抓取路径不遍历大表。
    body.push_str("\n# HELP xuanarmor_map_max_entries eBPF map max entries\n# TYPE xuanarmor_map_max_entries gauge\n");
    for info in state.map_infos.iter() {
        body.push_str(&format!(
            "xuanarmor_map_max_entries{{interface=\"{}\",name=\"{}\",map_type=\"{}\"}} {}\n",
            interface, info.name, info.map_type, info.max_entries
        ));
    }

    body.push_str(
        "\n# HELP xuanarmor_map_entries eBPF map current entries\n# TYPE xuanarmor_map_entries gauge\n",
    );
    // 采样顺序固定，保证 /metrics 输出稳定；尚未采集到的表先输出 0。
    const COUNTED_MAPS: &[&str] = &[
        "BLACKLIST",
        "RATE_MAP",
        "PORT_RATE_MAP",
        "TRUST_MAP",
        "CONN_TRACK",
        "SYN_PROXY_CONN",
        "TOP_ATTACKERS",
        "PROJECT_POLICY",
    ];
    for name in COUNTED_MAPS {
        let count = state.stats.map_entries.get(name).map(|v| *v).unwrap_or(0);
        body.push_str(&format!(
            "xuanarmor_map_entries{{interface=\"{}\",name=\"{}\"}} {}\n",
            interface, name, count
        ));
    }

    // v0.5.0：map 水位使用率（entries / max_entries），供告警与容量规划
    body.push_str(
        "\n# HELP xuanarmor_map_usage_ratio eBPF map usage ratio (entries / max_entries)\n\
         # TYPE xuanarmor_map_usage_ratio gauge\n",
    );
    for info in state.map_infos.iter() {
        if !COUNTED_MAPS.contains(&info.name.as_str()) {
            continue;
        }
        let used = state
            .stats
            .map_entries
            .iter()
            .find(|e| *e.key() == info.name.as_str())
            .map(|e| *e.value())
            .unwrap_or(0);
        if info.max_entries == 0 {
            continue;
        }
        body.push_str(&format!(
            "xuanarmor_map_usage_ratio{{interface=\"{}\",name=\"{}\"}} {:.4}\n",
            interface,
            info.name,
            used as f64 / info.max_entries as f64
        ));
    }

    ([("content-type", "text/plain; charset=utf-8")], body).into_response()
}
