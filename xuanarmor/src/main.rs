mod adaptive;
mod alert;
mod api_rate_limit;
mod apictl;
mod audit;
mod auth;
mod blacklist_sync;
mod config;
mod control;
mod control_maps;
mod danger;
mod event_consumer;
mod geoip;
mod health;
mod http_layers;
mod hub_client;
mod ip;
mod logging;
mod login_limiter;
mod node_stats;
mod notify;
mod packet_log;
mod state;
mod store;
mod threat_intel;
mod time;
mod timeseries;
mod tui;
mod tune;
mod upgrade;
mod version_check;
mod web;
mod xdp_link;

use anyhow::Context;
use aya::{include_bytes_aligned, maps::HashMap as LruHashMap, programs::Xdp, Ebpf};
use aya_log::EbpfLogger;
use clap::{Parser, Subcommand};
use rand::Rng;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::signal;
use tokio::signal::unix::{signal as unix_signal, SignalKind};
use tracing::{info, warn};
use xuanarmor_common::{GlobalStats, IpKey};

use crate::{
    alert::{AlertConfig, AlertManager},
    audit::{AuditAction, Auditor, FileAuditBackend, MemoryAuditBackend},
    auth::AuthState,
    config::Config,
    control::ControlState,
    state::AppStateInner,
    store::RuleStore,
    timeseries::MetricPoint,
};

const DEFAULT_ENDPOINT: &str = "http://localhost:8720";

#[derive(Debug, Parser)]
#[command(name = "xuanarmor")]
#[command(version)]
#[command(about = "eBPF/XDP 主机级 CC 防御盾")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 启动 XDP 防护守护进程
    Start {
        /// 配置文件路径
        #[arg(short, long, default_value = "/etc/xuanarmor/config.toml")]
        config: String,
    },
    /// 查看运行状态
    Status {
        /// XuanArmor HTTP API 端点
        #[arg(short, long, default_value = DEFAULT_ENDPOINT)]
        endpoint: String,
        /// API Token（远程访问必填；也可用 XUANARMOR_API_TOKEN 环境变量）
        #[arg(long)]
        token: Option<String>,
    },
    /// 实时封禁某个 IP
    Block {
        /// 要封禁的 IPv4 地址
        ip: String,
        /// 封禁时长（秒），0 表示永久
        #[arg(short, long, default_value = "0")]
        duration: u64,
        /// XuanArmor HTTP API 端点
        #[arg(short, long, default_value = DEFAULT_ENDPOINT)]
        endpoint: String,
        /// API Token（远程访问必填；也可用 XUANARMOR_API_TOKEN 环境变量）
        #[arg(long)]
        token: Option<String>,
    },
    /// 实时解封某个 IP
    Unblock {
        /// 要解封的 IPv4 地址
        ip: String,
        /// XuanArmor HTTP API 端点
        #[arg(short, long, default_value = DEFAULT_ENDPOINT)]
        endpoint: String,
        /// API Token（远程访问必填；也可用 XUANARMOR_API_TOKEN 环境变量）
        #[arg(long)]
        token: Option<String>,
    },
    /// 重新加载配置文件
    Reload {
        /// XuanArmor HTTP API 端点
        #[arg(short, long, default_value = DEFAULT_ENDPOINT)]
        endpoint: String,
        /// API Token（远程访问必填；也可用 XUANARMOR_API_TOKEN 环境变量）
        #[arg(long)]
        token: Option<String>,
    },
    /// 校验配置文件
    Check {
        /// 配置文件路径
        #[arg(short, long, default_value = "/etc/xuanarmor/config.toml")]
        config: String,
    },
    /// 启动独立 TUI 仪表盘
    Tui {
        /// XuanArmor HTTP API 端点
        #[arg(short, long, default_value = DEFAULT_ENDPOINT)]
        endpoint: String,
        /// API Token（远程访问必填；也可用 XUANARMOR_API_TOKEN 环境变量）
        #[arg(long)]
        token: Option<String>,
    },
    /// 重置控制台访问令牌
    ResetToken {
        /// XuanArmor HTTP API 端点
        #[arg(short, long, default_value = DEFAULT_ENDPOINT)]
        endpoint: String,
        /// API Token（远程访问必填；也可用 XUANARMOR_API_TOKEN 环境变量）
        #[arg(long)]
        token: Option<String>,
    },
    /// 平滑升级：省略 --binary 时自动查询并下载最新 Release；数据面不中断，失败自动回滚
    Upgrade {
        /// 新二进制路径；省略则从 GitHub 下载最新 Release（可用 XUANARMOR_GH_PROXY 加速）
        #[arg(long)]
        binary: Option<String>,
        /// 配置文件路径
        #[arg(short, long, default_value = "/etc/xuanarmor/config.toml")]
        config: String,
        /// 安装路径（升级目标）
        #[arg(long, default_value = "/usr/local/bin/xuanarmor")]
        install_bin: String,
        /// 健康检查超时（秒）
        #[arg(long, default_value = "30")]
        timeout: u64,
        /// 不通过 systemd 管理（需配合 --pid，测试/容器环境）
        #[arg(long)]
        no_systemd: bool,
        /// 旧进程 PID（--no-systemd 时必填）
        #[arg(long)]
        pid: Option<u32>,
        /// 新进程日志文件（--no-systemd 时使用）
        #[arg(long, default_value = "/var/log/xuanarmor/xuanarmor.log")]
        log_file: String,
        /// 跳过配置校验（仅测试用）
        #[arg(long)]
        skip_config_check: bool,
        /// 备份根目录
        #[arg(long, default_value = "/var/lib/xuanarmor/backup")]
        backup_dir: String,
        /// 回滚到指定备份目录
        #[arg(long)]
        rollback: Option<String>,
        /// 启动新进程的命令前缀（如 "ip netns exec ns"，测试/容器用）
        #[arg(long, default_value = "")]
        exec_prefix: String,
    },
    /// 摘除 pinned XDP 挂载（persist_link=true 时服务停止后仍会驻留）
    Detach {
        /// 配置文件路径
        #[arg(short, long, default_value = "/etc/xuanarmor/config.toml")]
        config: String,
    },
    /// 按 XDP 模式应用内核收包调优（generic: RPS/RFS；native: 中断亲和性）
    Tune {
        /// 配置文件路径
        #[arg(short, long, default_value = "/etc/xuanarmor/config.toml")]
        config: String,
        /// 覆盖配置中的网卡名
        #[arg(long)]
        interface: Option<String>,
        /// 只打印计划，不写入
        #[arg(long)]
        dry_run: bool,
        /// 还原上次调优（读取状态文件）
        #[arg(long)]
        revert: bool,
        /// 以 JSON 输出
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Start { config } => start(&config).await,
        Commands::Status { endpoint, token } => {
            show_status(&endpoint, resolve_token(token).as_deref()).await
        }
        Commands::Block {
            ip,
            duration,
            endpoint,
            token,
        } => send_block(&endpoint, &ip, duration, resolve_token(token).as_deref()).await,
        Commands::Unblock {
            ip,
            endpoint,
            token,
        } => send_unblock(&endpoint, &ip, resolve_token(token).as_deref()).await,
        Commands::Reload { endpoint, token } => {
            send_reload(&endpoint, resolve_token(token).as_deref()).await
        }
        Commands::Check { config } => check_config(&config).await,
        Commands::Tui { endpoint, token } => tui::run(endpoint, resolve_token(token)).await,
        Commands::ResetToken { endpoint, token } => {
            send_reset_token(&endpoint, resolve_token(token).as_deref()).await
        }
        Commands::Upgrade {
            binary,
            config,
            install_bin,
            timeout,
            no_systemd,
            pid,
            log_file,
            skip_config_check,
            backup_dir,
            rollback,
            exec_prefix,
        } => {
            let opts = upgrade::UpgradeOptions {
                binary: binary.unwrap_or_default().into(),
                config: config.into(),
                install_bin: install_bin.into(),
                timeout_s: timeout,
                no_systemd,
                pid,
                log_file: log_file.into(),
                skip_config_check,
                backup_root: backup_dir.into(),
                exec_prefix,
            };
            match rollback {
                Some(dir) => upgrade::rollback(opts, std::path::Path::new(&dir)),
                None => upgrade::run(opts),
            }
        }
        Commands::Tune {
            config,
            interface,
            dry_run,
            revert,
            json,
        } => tune::run(tune::TuneOptions {
            config,
            interface,
            dry_run,
            revert,
            json,
        }),
        Commands::Detach { config } => {
            let cfg = Config::from_file(&config)?;
            if xdp_link::detach_pinned(&cfg)? {
                println!("已摘除 {} 上的 XDP 程序", cfg.interface);
            } else {
                println!("{} 上没有 XDP 程序", cfg.interface);
            }
            Ok(())
        }
    }
}

/// CLI 显式 --token 优先，其次读取 XUANARMOR_API_TOKEN 环境变量。
fn resolve_token(token: Option<String>) -> Option<String> {
    token.filter(|t| !t.is_empty()).or_else(|| {
        crate::config::env_compat("XUANARMOR_API_TOKEN", "ESHIELD_API_TOKEN")
            .filter(|t| !t.is_empty())
    })
}

/// 构造带 Bearer Token 的 reqwest Client（无 token 时退化为普通 client）。
fn api_client(token: Option<&str>) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(token) = token.filter(|t| !t.is_empty()) {
        if let Ok(value) = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", token)) {
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }
    }
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

async fn check_config(config_path: &str) -> anyhow::Result<()> {
    let config = Config::from_file(config_path).context("读取配置文件失败")?;
    config.validate().context("配置校验失败")?;
    println!("配置文件校验通过");
    Ok(())
}

/// 启动资源预检（v0.5.0）。
///
/// 实测在 400MB 内存实例上，系统 + nginx + XuanArmor 会触发 OOM，连 sshd 都失去响应。
/// 这里在加载 eBPF 之前给出明确结论，避免"装上了、跑挂了"的现场事故。
/// 读取 /proc/net/dev 中指定网卡的累计收包数与该网卡统计里的 rx_dropped。
///
/// 返回 (rx_packets, rx_dropped)。解析失败返回 None（容器里网卡名可能不同）。
fn read_nic_counters(iface: &str) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/proc/net/dev").ok()?;
    for line in text.lines().skip(2) {
        let (name, rest) = line.split_once(':')?;
        if name.trim() != iface {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 4 {
            return None;
        }
        let rx_packets: u64 = cols[1].parse().ok()?;
        let rx_dropped: u64 = cols[3].parse().ok()?;
        return Some((rx_packets, rx_dropped));
    }
    None
}

/// 配置文件权限加固：api_token 是明文，若组/其他人可读则自动收紧到 0600 并告警。
fn harden_config_permissions(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 == 0 {
        return;
    }
    match std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        Ok(()) => warn!(
            "配置文件权限 {:o} 过宽（含明文 token），已自动收紧为 600: {path}",
            mode
        ),
        Err(e) => warn!(
            "配置文件权限 {:o} 过宽且收紧失败（{e}）: {path}；\
             若 unit 启用了 ProtectSystem=strict，服务内无法修改 /etc，\
             请在宿主机执行 `chmod 600 {}`（安装脚本已包含该步骤）",
            mode, path
        ),
    }
}

fn preflight_memory(config: &Config) -> anyhow::Result<()> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let total_mb = meminfo
        .lines()
        .find_map(|line| {
            line.strip_prefix("MemTotal:")
                .and_then(|rest| rest.split_whitespace().next())
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .map(|kb| kb / 1024)
        .unwrap_or(u64::MAX);

    let refuse = config.limits.refuse_memory_mb;
    let min = config.limits.min_memory_mb;
    let low_mem_override =
        crate::config::env_compat("XUANARMOR_ALLOW_LOW_MEMORY", "ESHIELD_ALLOW_LOW_MEMORY")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

    if total_mb < refuse {
        if !low_mem_override {
            anyhow::bail!(
                "系统内存 {}MB 低于 [limits].refuse_memory_mb={}MB，拒绝启动；\
                 如确需在低内存环境运行，设置 XUANARMOR_ALLOW_LOW_MEMORY=1 强制启动\
                 （建议同时下调 map 规模或关闭部分模块）",
                total_mb,
                refuse
            );
        }
        tracing::warn!(
            "系统内存 {}MB 低于 refuse_memory_mb={}MB，但已通过 XUANARMOR_ALLOW_LOW_MEMORY 强制启动",
            total_mb,
            refuse
        );
    } else if total_mb < min {
        tracing::warn!(
            "系统内存 {}MB 低于建议值 [limits].min_memory_mb={}MB：\
             blacklist/rate/trust 等 LRU 表在高并发下更容易被挤掉，建议 >= 1GB",
            total_mb,
            min
        );
    }
    Ok(())
}

async fn start(config_path: &str) -> anyhow::Result<()> {
    let config = Config::from_file(config_path).context("读取配置文件失败")?;
    config
        .validate()
        .context("配置校验失败，请检查 /etc/xuanarmor/config.toml")?;
    preflight_memory(&config)?;

    logging::init_tracing(&config.log_level, config.log_json);

    // 安全加固（v0.5.9）：配置文件里有 api_token 明文，权限过宽时自动收紧到 0600。
    harden_config_permissions(config_path);
    // 暴露面提醒：控制台监听在非回环地址时给出明确告警（生产实测可从公网直接访问）。
    {
        let bind = config
            .web_bind
            .clone()
            .unwrap_or_else(|| format!("0.0.0.0:{}", config.web_port));
        let loopback =
            bind.starts_with("127.") || bind.starts_with("localhost") || bind.starts_with("[::1]");
        if !loopback {
            warn!(
                "控制台/API 监听在 {bind}（非回环）——请用安全组/VPN 限制来源，或前置反向代理做 TLS；\
                 默认开启 protect_control_port，该端口的 TCP 包不受 XDP 黑名单与限速影响"
            );
        }
    }

    info!("loading XuanArmor eBPF program");

    // eBPF 统一使用 release 产物嵌入，避免 debug 构建因 overflow-checks panic 代码导致 bpf-linker 失败
    let mut ebpf = Ebpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/release/xuanarmor"
    ))?;

    // map 的静态元信息（name/type/max_entries）在程序生命周期内不变，
    // 启动时采集一次交给 /metrics 使用，避免每次抓取都要抢全局 Ebpf 锁。
    let map_infos = Arc::new(web::collect_map_infos(&ebpf));

    // 用户态统计状态需要在 XDP 挂载前创建，这样 program_start_ns 才能过滤掉
    // 任何在 ring buffer 中残留的 stale 事件。
    let state = Arc::new(AppStateInner::new());
    let adaptive = Arc::new(adaptive::AdaptiveEngine::new(
        config.adaptive.clone(),
        config.rate_limit.block_mode.eq_ignore_ascii_case("soft"),
    ));
    let packet_log = Arc::new(packet_log::PacketLog::new(
        config.packet_log.memory_max_entries,
        config.packet_log.max_bytes,
    ));
    state
        .stats
        .program_start_ns
        .store(crate::time::monotonic_ns(), Ordering::Relaxed);

    if config.ebpf_log_enabled {
        if let Err(e) = EbpfLogger::init(&mut ebpf) {
            warn!("failed to initialize eBPF logger: {}", e);
        } else {
            info!("eBPF logger initialized");
        }
    }

    // 初始化 SYN Cookie 密钥
    init_cookie_secrets(&mut ebpf)?;

    // 在 XDP 挂载前清空 Ring Buffer：挂载后数据面会立即开始收包并产生事件，
    // 若先挂载再 drain，可能把启动瞬间的流量事件误判为残留事件。
    //
    // RingBuf 句柄必须全生命周期持有同一个：aya 的 RingBuf 会缓存 producer 位置
    // （pos_cache 初值 0），若每批事件都重建句柄，consumer 位置会越过 producer，
    // 已消费的事件将被无限重读（表现为空流量下 4096 条/批的幻影事件 + CPU 占满）。
    // 因此这里 take_map 取出所有权，句柄随任务常驻。
    let events_ring = {
        let map = ebpf.take_map("EVENTS").expect("EVENTS map not found");
        match aya::maps::RingBuf::try_from(map) {
            Ok(mut ring_buf) => {
                let mut drained = 0usize;
                while ring_buf.next().is_some() {
                    drained += 1;
                    // 上限提高到 50M，避免旧版本遗留的巨量事件污染新进程统计
                    if drained >= 50_000_000 {
                        warn!("drained more than 50M stale events, stopping to avoid spin");
                        break;
                    }
                }
                if drained > 0 {
                    info!("drained {} stale events from EVENTS ring buffer", drained);
                }
                Some(ring_buf)
            }
            Err(e) => {
                warn!("failed to open EVENTS map for drain: {}", e);
                None
            }
        }
    };

    let samples_ring = match ebpf.take_map("PACKET_SAMPLES") {
        Some(map) => match aya::maps::RingBuf::try_from(map) {
            Ok(ring_buf) => Some(ring_buf),
            Err(e) => {
                warn!("failed to open PACKET_SAMPLES ring buffer: {}", e);
                None
            }
        },
        None => {
            warn!("PACKET_SAMPLES map not found");
            None
        }
    };

    {
        let program: &mut Xdp = ebpf
            .program_mut("xuanarmor")
            .context("program 'xuanarmor' not found")?
            .try_into()?;
        program.load()?;
    }

    // XDP 挂载：优先复用上次运行留下的 pinned link（原子替换程序，数据面不中断）；
    // 否则按 [xdp].mode / XUANARMOR_XDP_MODE 重新挂载，并在成功后 pin 以备下次平滑升级。
    let xdp_state = xdp_link::attach_or_reuse(&mut ebpf, &config)
        .context("XDP 挂载失败，拒绝在无防护状态下启动")?;
    let attached_mode = xdp_state.mode;
    let want_mode = xdp_link::want_mode(&config);
    state.stats.xdp_attached.store(true, Ordering::Relaxed);
    state.stats.xdp_mode.store(
        if attached_mode == "native" { 1 } else { 2 },
        Ordering::Relaxed,
    );
    info!(
        "attached XDP in {} mode on {} (requested: {}, pinned: {}, reused: {}, replaced_existing: {})",
        attached_mode,
        config.interface,
        want_mode,
        xdp_state.pinned(),
        xdp_state.reused,
        xdp_state.replaced_existing
    );

    // Ebpf 状态由控制面、事件消费任务与热加载共享
    let ebpf = Arc::new(tokio::sync::Mutex::new(ebpf));

    // XDP 挂载巡检：程序被驱动重置/外部摘掉时，/ready 立刻降级并自动重挂，
    // 避免"控制台显示运行中、实际已经裸奔"。
    {
        let stats = state.stats.clone();
        let ebpf = ebpf.clone();
        let auto_reattach = config.xdp.auto_reattach;
        let monitor_cfg = config.clone();
        tokio::spawn(async move {
            monitor_xdp(monitor_cfg, stats, ebpf, auto_reattach).await;
        });
    }

    // 可观测性组件：审计后端根据配置选择内存或文件持久化。
    let auditor = if config.audit.enabled {
        match FileAuditBackend::new(&config.audit.path, config.audit.max_size_mb) {
            Ok(backend) => {
                info!("using persistent audit log: {}", config.audit.path);
                Auditor::new(backend)
            }
            Err(e) => {
                warn!(
                    "failed to initialize file audit backend ({}), falling back to memory",
                    e
                );
                Auditor::new(MemoryAuditBackend::new(10_000))
            }
        }
    } else {
        Auditor::new(MemoryAuditBackend::new(10_000))
    };
    let store = RuleStore::new(&config.store_path).context("failed to open rule store")?;
    // v0.5.9：eBPF 计数器随程序重载归零，这里装入上次退出时的累计基线，
    // 让看板的总量在升级/重启后保持连续（而不是从 0 重新开始）。
    match store.load_stats_totals().await {
        Ok(t) => {
            if t.total_packets > 0 {
                info!(
                    "restored stats baseline: packets={} dropped={} passed={}",
                    t.total_packets, t.total_dropped, t.total_passed
                );
            }
            state.stats.set_baseline(t);
        }
        Err(e) => warn!("failed to load stats baseline: {e:#}"),
    }

    // 从 redb 恢复近期时序指标，使 Dashboard 趋势图在重启后保持连续。
    // 过滤掉大于当前单调时钟的点（通常来自上一次系统启动），避免跨重启的时间异常。
    let now = crate::time::monotonic_secs();
    let retention_s = config.timeseries_retention_days.saturating_mul(86400);
    let since = now.saturating_sub(retention_s);
    match store.load_timeseries(since).await {
        Ok(points) => {
            let points: Vec<MetricPoint> =
                points.into_iter().filter(|p| p.timestamp <= now).collect();
            let count = points.len();
            let mut window = state.stats.timeseries.write().await;
            window.load(points);
            info!("loaded {} timeseries points from store", count);
        }
        Err(e) => warn!("failed to load persisted timeseries: {}", e),
    }
    // 恢复小时 rollup（v0.5.6）：键是 wall-clock 小时，所以重启后仍能接上历史。
    let wall_now = crate::time::wall_secs();
    match store
        .load_rollups(wall_now.saturating_sub(30 * 86400))
        .await
    {
        Ok(buckets) => {
            let buckets: Vec<crate::timeseries::RollupBucket> = buckets
                .into_iter()
                .filter(|b| b.hour_start <= wall_now)
                .collect();
            let count = buckets.len();
            let mut window = state.stats.timeseries.write().await;
            window.load_rollups(buckets);
            info!("loaded {} rollup buckets from store", count);
        }
        Err(e) => warn!("failed to load persisted rollups: {}", e),
    }
    // 记录已经落盘的最后一个时间点，后续只增量写入新点，避免每 60s 全量重写 redb。
    let last_persisted_ts = Arc::new(AtomicU64::new({
        let guard = state.stats.timeseries.read().await;
        guard.last_timestamp()
    }));
    // 小时桶只需要重写「已落盘的最后小时」及更新的桶（当前小时每分钟在变）。
    let last_rollup_hour = Arc::new(AtomicU64::new({
        let guard = state.stats.timeseries.read().await;
        guard.rollup_last_hour()
    }));

    let notifier = notify::NotifyState::load(&config.store_path);
    let version_check = version_check::VersionCheck::new();
    version_check.spawn();
    let alert = AlertManager::new(AlertConfig {
        webhook_url: config.alert_webhook_url.clone(),
        webhook_type: config.alert_webhook_type.clone(),
        threshold_dps: config.alert_threshold_dps,
        cooldown_s: config.alert_cooldown_s,
        interface: config.interface.clone(),
    });
    alert.attach_notifier(notifier.clone());
    // 若未配置 api_token，则自动生成随机 Token 并写回配置文件，
    // 同时在控制台打印一次完整密码（服务重启后从配置文件读取，不再变化）。
    let api_token = match config.api_token.clone().filter(|t| !t.is_empty()) {
        Some(token) => Some(token),
        None => {
            let token = auth::generate_token();
            match crate::config::Config::persist_api_token(config_path, &token) {
                Ok(()) => info!("api_token 未配置：已生成控制台密码并写入 {}", config_path),
                Err(e) => warn!("api_token 未配置且写回配置失败（{e:#}）；本次运行使用临时密码"),
            }
            println!();
            println!("============================================================");
            println!("  控制台密码（仅本次显示）: {token}");
            println!("  控制台地址: http://<服务器IP>:8720/");
            println!("  重置密码:   sudo xuanarmor reset-token");
            println!("============================================================");
            println!();
            Some(token)
        }
    };
    let token_file = std::path::Path::new(&config.store_path)
        .parent()
        .map(|dir| dir.join("api_tokens.json"));
    let trust_loopback = config.trust_loopback.unwrap_or(true);
    let auth = AuthState::from_config(
        api_token,
        config.readonly_token.clone(),
        &config.api_tokens,
        token_file,
    )
    .with_loopback_trust(trust_loopback);
    if trust_loopback {
        // C-1：控制台若监听在非回环地址，且前面还有反向代理没设 X-Forwarded-For，
        // 反代来的请求会被当作本机管理员。这里显式提示，避免"看起来有认证其实没有"。
        let bind = config
            .web_bind
            .clone()
            .unwrap_or_else(|| format!("0.0.0.0:{}", config.web_port));
        let loopback_bind =
            bind.starts_with("127.") || bind.starts_with("localhost") || bind.starts_with("[::1]");
        if !loopback_bind {
            warn!(
                "控制台监听在 {bind} 且启用了回环免认证豁免（trust_loopback=true）。                 如果前面有反向代理，请确保设置 X-Forwarded-For/X-Real-IP，                 或把配置里的 trust_loopback 设为 false。"
            );
        }
    }

    // 控制面：封装所有 eBPF Map 操作，供 Web / CLI / SIGHUP 使用
    let control = Arc::new(
        ControlState::new(
            ebpf.clone(),
            config_path.to_string(),
            &config,
            Some(auditor.clone()),
            Some(store.clone()),
            Some(adaptive.clone()),
        )
        .await
        .context("failed to initialize control state")?,
    );

    // 加载之前持久化的动态规则
    if let Err(e) = control.load_persisted_rules().await {
        warn!("failed to load persisted rules: {}", e);
    }

    auditor
        .log("system", AuditAction::Start, serde_json::json!({}), None)
        .await;

    // 启动 Web 观测与控制面板
    let web_bind = config
        .web_bind
        .as_deref()
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("0.0.0.0:{}", config.web_port));
    // 控制台默认是明文 HTTP + Bearer Token/Cookie；token 一旦被嗅探即可完全接管。
    // 非环回监听且未显式声明"已在 TLS 反代之后"时给出显著告警（不阻断启动）。
    if !bind_is_loopback(&web_bind)
        && crate::config::env_compat("XUANARMOR_ASSUME_TLS_PROXY", "ESHIELD_ASSUME_TLS_PROXY")
            .is_none()
    {
        warn!(
            "控制台以**明文 HTTP** 监听在 {web_bind}：请置于 nginx/Caddy 等 TLS 反向代理之后，\
             否则控制台口令与 API Token 会在网络上明文传输。\
             若已由反代终结 TLS，可设置 XUANARMOR_ASSUME_TLS_PROXY=1 关闭本告警。"
        );
    }

    let (web_shutdown_tx, web_shutdown_rx) = tokio::sync::watch::channel(false);
    let web_handle = {
        let stats = state.stats.clone();
        let control = control.clone();
        let auditor = auditor.clone();
        let packet_log = packet_log.clone();
        let map_infos = map_infos.clone();
        tokio::spawn(async move {
            if let Err(e) = web::run(
                stats,
                control,
                auditor,
                auth,
                web_bind,
                packet_log,
                map_infos,
                notifier,
                version_check,
                web_shutdown_rx,
            )
            .await
            {
                warn!("web server exited: {}", e);
            }
        })
    };

    // 告警检查任务
    let alert_handle = {
        let stats = state.stats.clone();
        let alert = alert.clone();
        tokio::spawn(async move {
            let mut last_total = 0u64;
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let total = stats
                    .total_dropped
                    .load(std::sync::atomic::Ordering::Relaxed);
                let delta = total.saturating_sub(last_total);
                last_total = total;
                alert.check(&stats, delta, 60).await;
            }
        })
    };

    // 启动 SYN Cookie 密钥轮换任务
    let rotator_handle = {
        let ebpf = ebpf.clone();
        tokio::spawn(async move {
            rotate_cookie_secrets(ebpf).await;
        })
    };

    // 启动威胁情报同步任务
    let threat_intel_handle = {
        let control = control.clone();
        let ti_config = config.threat_intel.clone();
        tokio::spawn(async move {
            threat_intel::ThreatIntelSync::new(control)
                .run(ti_config)
                .await;
        })
    };

    // 启动 Hub 分布式同步任务（若启用）
    let hub_client_handle = {
        let control = control.clone();
        let hub_config = config.hub.clone();
        tokio::spawn(async move {
            if hub_config.enabled {
                match hub_client::HubClient::new(hub_config, control) {
                    Ok(client) => client.run().await,
                    Err(e) => tracing::warn!("failed to initialize hub client: {}", e),
                }
            }
        })
    };

    // 启动 BLACKLIST map → store 后台同步，使数据面检测产生的动态黑名单可被 Hub 上报
    let _blacklist_sync_handle = {
        let ebpf = ebpf.clone();
        let store = store.clone();
        tokio::spawn(async move {
            let syncer = blacklist_sync::BlacklistSync::new(ebpf, store, Duration::from_secs(5));
            syncer.run().await;
        })
    };

    // 启动自适应引擎清理任务：周期清理过期窗口/封禁，并限制 DashMap 上限，防止内存无界增长。
    let adaptive_prune_handle = {
        let adaptive = adaptive.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                adaptive.prune(crate::time::monotonic_secs());
            }
        })
    };

    // 启动事件消费任务：RingBuf 句柄常驻（见上方说明），Ebpf 锁仅用于自适应引擎写 map
    let event_handle = {
        let stats = state.stats.clone();
        let adaptive = adaptive.clone();
        let ebpf = ebpf.clone();
        tokio::spawn(async move {
            let Some(mut ring_buf) = events_ring else {
                warn!("EVENTS ring buffer unavailable, event consumer not started");
                return;
            };
            loop {
                let mut guard = ebpf.lock().await;
                match event_consumer::run(
                    stats.clone(),
                    adaptive.clone(),
                    &mut ring_buf,
                    &mut guard,
                )
                .await
                {
                    Ok(_) => {}
                    Err(e) => {
                        warn!("event consumer exited: {}", e);
                        break;
                    }
                }
                // 尽快释放 eBPF 锁，避免阻塞同步 / Web 任务。
                drop(guard);
                // 每批事件处理后让出 1ms，避免单核占满并给 Web / 控制面留响应时间
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };

    // 启动采样包日志消费任务：RingBuf 句柄常驻（见上方说明），不再需要 Ebpf 锁
    let packet_log_handle = {
        let packet_log = packet_log.clone();
        tokio::spawn(async move {
            let Some(mut ring_buf) = samples_ring else {
                warn!("PACKET_SAMPLES ring buffer unavailable, packet log consumer not started");
                return;
            };
            loop {
                match packet_log::run(packet_log.clone(), &mut ring_buf).await {
                    Ok(_) => {}
                    Err(e) => {
                        warn!("packet log consumer exited: {}", e);
                        break;
                    }
                }
                // 10ms 轮询一次；包日志是采样诊断功能，不需要亚毫秒级延迟。
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
    };

    // 启动全局统计同步任务：每秒从 eBPF GLOBAL_STATS 同步 total_* / RST 计数 / PPS/DPS
    let global_stats_handle = {
        let stats = state.stats.clone();
        let ebpf = ebpf.clone();
        tokio::spawn(async move {
            sync_global_stats(ebpf, stats).await;
        })
    };

    // 网卡层采样（v0.5.9）：每秒读 /proc/net/dev，给出「网卡收包 vs XDP 处理」对比。
    // 生产实测：上游清洗掉了大部分攻击流量，主机侧只看到 22k pps —— 没有这个对比，
    // 运维会以为攻击很弱；反过来如果 nic 远大于 XDP，说明防御链路掉了（程序被摘/未挂载）。
    let nic_sample_handle = {
        let stats = state.stats.clone();
        let iface = config.interface.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            let mut prev_total = 0u64;
            let mut prev_at = std::time::Instant::now();
            loop {
                tick.tick().await;
                let Some((total, dropped)) = read_nic_counters(&iface) else {
                    continue;
                };
                let at = std::time::Instant::now();
                let elapsed = at.duration_since(prev_at).as_secs_f64().max(0.001);
                if prev_total == 0 {
                    // 首次采样：只记录起点，pps 从下一次开始算
                    stats.nic_rx_start.store(total, Ordering::Relaxed);
                    prev_total = total;
                    prev_at = at;
                    stats.nic_rx_total.store(total, Ordering::Relaxed);
                    stats.nic_rx_dropped.store(dropped, Ordering::Relaxed);
                    continue;
                }
                let delta = total.saturating_sub(prev_total);
                stats
                    .nic_rx_pps
                    .store((delta as f64 / elapsed) as u64, Ordering::Relaxed);
                stats.nic_rx_total.store(total, Ordering::Relaxed);
                stats.nic_rx_dropped.store(dropped, Ordering::Relaxed);
                prev_total = total;
                prev_at = at;
            }
        })
    };

    // 启动 TOP 攻击源同步任务：每秒从 eBPF TOP_ATTACKERS map 读取热榜数据
    let top_attackers_handle = {
        let stats = state.stats.clone();
        let ebpf = ebpf.clone();
        tokio::spawn(async move {
            sync_top_attackers(ebpf, stats).await;
        })
    };

    // 启动 Trust Score 同步任务：低频读取信誉数据（try_lock，抢不到就跳过）
    let trust_sync_handle = {
        let stats = state.stats.clone();
        let ebpf = ebpf.clone();
        tokio::spawn(async move {
            sync_trust_scores(ebpf, stats).await;
        })
    };

    // 启动 eBPF map 条目数采样任务：/metrics 只读缓存值，不在抓取路径遍历大表
    let map_entries_interval_s = config.metrics_interval_s;
    let _map_entries_handle = {
        let stats = state.stats.clone();
        let ebpf = ebpf.clone();
        let alert = alert.clone();
        let map_infos = map_infos.clone();
        tokio::spawn(async move {
            sync_map_entries(ebpf, stats, map_entries_interval_s, alert, map_infos).await;
        })
    };

    // 启动 Danger Signal 监测任务：按配置周期采样并更新全局危险等级
    let danger_handle = {
        let stats = state.stats.clone();
        let control = control.clone();
        let danger_cfg = config.danger_signal.clone();
        tokio::spawn(async move {
            if danger_cfg.enabled {
                let monitor =
                    std::sync::Arc::new(danger::DangerMonitor::new(danger_cfg.anomaly_multiplier));
                let mut tick =
                    tokio::time::interval(Duration::from_secs(danger_cfg.sample_interval_s));
                loop {
                    tick.tick().await;
                    let dps = stats.current_dps.load(Ordering::Relaxed);
                    // 必须先读旧等级再采样；sample 只返回新等级，不再自己写 level。
                    let prev = monitor.level.load(Ordering::Relaxed);
                    let level = monitor.sample(dps);
                    if level != prev {
                        monitor.level.store(level, Ordering::Relaxed);
                        if let Err(e) = control.set_danger_level(level).await {
                            warn!("failed to apply danger level to eBPF: {}", e);
                        }
                        stats.danger_level.store(level as u64, Ordering::Relaxed);
                        info!("danger level changed: {} -> {} (dps={})", prev, level, dps);
                    }
                }
            }
        })
    };

    // 启动时序指标采样任务：每 10 秒记录一个数据点
    let timeseries_handle = {
        let stats = state.stats.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(10));
            loop {
                tick.tick().await;
                let ts = stats.timeseries.clone();
                if let Ok(mut window) = ts.try_write() {
                    window.record(&stats);
                };
            }
        })
    };

    // 启动时序指标持久化任务：每 60 秒增量写入 redb，并清理超过保留期的数据
    let timeseries_persist_handle = {
        let stats = state.stats.clone();
        let store = store.clone();
        let retention_days = config.timeseries_retention_days;
        let last_persisted_ts = last_persisted_ts.clone();
        let last_rollup_hour = last_rollup_hour.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                let from_ts = last_persisted_ts.load(Ordering::Relaxed);
                let points = {
                    let ts = stats.timeseries.clone();
                    let guard = ts.read().await;
                    guard.snapshot_after(from_ts)
                };
                if let Some(last) = points.last() {
                    if let Err(e) = store.save_timeseries(&points).await {
                        warn!("failed to persist timeseries: {}", e);
                    } else {
                        last_persisted_ts.store(last.timestamp, Ordering::Relaxed);
                    }
                }
                // 小时 rollup：只写已落盘的最后小时及其之后（当前小时会被反复重写）
                let from_hour = last_rollup_hour.load(Ordering::Relaxed);
                let rollups = {
                    let ts = stats.timeseries.clone();
                    let guard = ts.read().await;
                    guard.rollups_since(from_hour)
                };
                if let Some(last) = rollups.last() {
                    if let Err(e) = store.save_rollups(&rollups).await {
                        warn!("failed to persist rollups: {}", e);
                    } else {
                        last_rollup_hour.store(last.hour_start, Ordering::Relaxed);
                    }
                }

                // v0.5.9：顺带落盘累计计数基线（每 60s），被杀/断电最多丢 1 分钟的计数。
                if let Err(e) = store.save_stats_totals(&stats.current_totals()).await {
                    warn!("failed to persist stats totals: {}", e);
                }

                let now = crate::time::monotonic_secs();
                let before = now.saturating_sub(retention_days.saturating_mul(86400));
                match store.prune_timeseries(before).await {
                    Ok(pruned) if pruned > 0 => {
                        info!("pruned {} old timeseries points", pruned);
                    }
                    Ok(_) => {}
                    Err(e) => warn!("failed to prune timeseries: {}", e),
                }
                // rollup 用 wall-clock 键，按 30 天清理
                let wall_before = crate::time::wall_secs().saturating_sub(30 * 86400);
                match store.prune_rollups(wall_before).await {
                    Ok(pruned) if pruned > 0 => {
                        info!("pruned {} old rollup buckets", pruned);
                    }
                    Ok(_) => {}
                    Err(e) => warn!("failed to prune rollups: {}", e),
                }
            }
        })
    };

    let mut sighup = unix_signal(SignalKind::hangup())?;
    let mut sigterm = unix_signal(SignalKind::terminate())?;

    info!(
        "XuanArmor is running on {}, press Ctrl-C to stop, send SIGHUP to reload config",
        config.interface
    );

    loop {
        tokio::select! {
            _ = signal::ctrl_c() => {
                info!("shutting down XuanArmor (SIGINT)");
                auditor
                    .log("system", AuditAction::Stop, serde_json::json!({}), None)
                    .await;
                break;
            }
            _ = sigterm.recv() => {
                info!("shutting down XuanArmor (SIGTERM)");
                auditor
                    .log("system", AuditAction::Stop, serde_json::json!({}), None)
                    .await;
                break;
            }
            _ = sighup.recv() => {
                info!("received SIGHUP, reloading config");
                match control.reload_config_file().await {
                    Ok(()) => info!("config reloaded successfully"),
                    Err(e) => warn!("config reload failed: {}", e),
                }
            }
        }
    }

    // 退出看门狗：任何后台任务卡死都不应阻止进程退出（否则 systemctl stop 会超时）。
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(8)).await;
        tracing::error!("shutdown watchdog fired, forcing exit");
        std::process::exit(1);
    });

    // 通知 Web 服务停止接受新请求并排空在途请求（平滑升级时控制面尽量无感）
    let _ = web_shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), web_handle).await;

    event_handle.abort();
    packet_log_handle.abort();
    rotator_handle.abort();
    alert_handle.abort();
    threat_intel_handle.abort();
    hub_client_handle.abort();
    timeseries_handle.abort();
    timeseries_persist_handle.abort();
    global_stats_handle.abort();
    trust_sync_handle.abort();
    nic_sample_handle.abort();
    danger_handle.abort();
    top_attackers_handle.abort();
    adaptive_prune_handle.abort();
    let _ = trust_sync_handle.await;
    let _ = danger_handle.await;
    let _ = event_handle.await;
    let _ = packet_log_handle.await;
    let _ = rotator_handle.await;
    let _ = alert_handle.await;
    let _ = threat_intel_handle.await;
    let _ = hub_client_handle.await;
    let _ = timeseries_handle.await;
    let _ = timeseries_persist_handle.await;
    let _ = global_stats_handle.await;
    let _ = top_attackers_handle.await;
    let _ = adaptive_prune_handle.await;

    // 优雅退出前最后保存一次时序指标，避免最近 60 秒内的数据丢失。
    {
        let from_ts = last_persisted_ts.load(Ordering::Relaxed);
        let guard = state.stats.timeseries.read().await;
        let points = guard.snapshot_after(from_ts);
        drop(guard);
        if !points.is_empty() {
            if let Err(e) = store.save_timeseries(&points).await {
                warn!("failed to save timeseries on shutdown: {}", e);
            }
        }
    }

    // 把累计计数写入基线表：下次启动相加，避免总量归零（v0.5.9）。
    if let Err(e) = store.save_stats_totals(&state.stats.current_totals()).await {
        warn!("failed to save stats totals: {e:#}");
    }

    // XDP 挂载收尾：persist_link=true 时保留 pinned link（升级/重启期间防护不中断），
    // 否则显式摘除，避免 systemd stop 后留下悬空钩子。
    {
        let mut guard = ebpf.lock().await;
        xdp_link::shutdown_detach(&mut guard, xdp_state, &config);
    }

    Ok(())
}

async fn show_status(endpoint: &str, token: Option<&str>) -> anyhow::Result<()> {
    let client = api_client(token);
    let stats: serde_json::Value = client
        .get(format!("{}/api/stats", endpoint))
        .send()
        .await
        .context("无法连接 XuanArmor API，守护进程是否已启动？")?
        .json()
        .await
        .context("解析 API 响应失败")?;

    println!("XuanArmor 运行状态");
    println!("----------------");
    println!(
        "总丢弃包数: {}",
        stats["total_dropped"].as_u64().unwrap_or(0)
    );
    println!(
        "黑名单拦截: {}",
        stats["blacklist_blocked"].as_u64().unwrap_or(0)
    );
    println!(
        "速率限制拦截: {}",
        stats["rate_limited"].as_u64().unwrap_or(0)
    );
    println!(
        "SYN Flood 拦截: {}",
        stats["syn_flood_blocked"].as_u64().unwrap_or(0)
    );
    println!("L7 指纹拦截: {}", stats["l7_blocked"].as_u64().unwrap_or(0));
    println!(
        "自适应阈值拦截: {}",
        stats["adaptive_blocked"].as_u64().unwrap_or(0)
    );
    println!(
        "UDP Flood 拦截: {}",
        stats["udp_flood_blocked"].as_u64().unwrap_or(0)
    );
    println!(
        "ICMP Flood 拦截: {}",
        stats["icmp_flood_blocked"].as_u64().unwrap_or(0)
    );

    if let Some(top) = stats["top_attackers"].as_array() {
        if !top.is_empty() {
            println!("\nTOP 攻击源:");
            for attacker in top.iter().take(10) {
                println!(
                    "  {} -> {} 包",
                    attacker["ip"].as_str().unwrap_or("?"),
                    attacker["count"].as_u64().unwrap_or(0)
                );
            }
        }
    }

    Ok(())
}

async fn send_block(
    endpoint: &str,
    ip: &str,
    duration: u64,
    token: Option<&str>,
) -> anyhow::Result<()> {
    let client = api_client(token);
    let resp = client
        .post(format!("{}/api/blacklist", endpoint))
        .json(&serde_json::json!({ "ip": ip, "duration_s": duration }))
        .send()
        .await
        .context("无法连接 XuanArmor API")?;

    if resp.status().is_success() {
        println!("已封禁 {}，时长 {} 秒", ip, duration);
    } else {
        anyhow::bail!("封禁失败: {}", resp.text().await.unwrap_or_default());
    }
    Ok(())
}

async fn send_unblock(endpoint: &str, ip: &str, token: Option<&str>) -> anyhow::Result<()> {
    let client = api_client(token);
    let resp = client
        .delete(format!("{}/api/blacklist", endpoint))
        .json(&serde_json::json!({ "ip": ip }))
        .send()
        .await
        .context("无法连接 XuanArmor API")?;

    if resp.status().is_success() {
        println!("已解封 {}", ip);
    } else {
        anyhow::bail!("解封失败: {}", resp.text().await.unwrap_or_default());
    }
    Ok(())
}

async fn send_reload(endpoint: &str, token: Option<&str>) -> anyhow::Result<()> {
    let client = api_client(token);
    let resp = client
        .post(format!("{}/api/config/reload", endpoint))
        .send()
        .await
        .context("无法连接 XuanArmor API")?;

    if resp.status().is_success() {
        println!("配置已重新加载");
    } else {
        anyhow::bail!("重载失败: {}", resp.text().await.unwrap_or_default());
    }
    Ok(())
}

async fn send_reset_token(endpoint: &str, token: Option<&str>) -> anyhow::Result<()> {
    let client = api_client(token);
    let resp = client
        .post(format!("{}/api/auth/reset-token", endpoint))
        .send()
        .await
        .context("无法连接 XuanArmor API")?;

    if resp.status().is_success() {
        let body: serde_json::Value = resp.json().await.context("解析 API 响应失败")?;
        if let Some(new_token) = body["token"].as_str() {
            println!(
                "访问令牌已重置：{}\n请妥善保存，旧令牌已立即失效。",
                new_token
            );
        } else {
            anyhow::bail!("响应中未包含新令牌");
        }
    } else {
        anyhow::bail!("重置令牌失败: {}", resp.text().await.unwrap_or_default());
    }
    Ok(())
}

fn init_cookie_secrets(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    let mut secrets: aya::maps::Array<_, xuanarmor_common::CookieSecret> = ebpf
        .map_mut("COOKIE_SECRETS")
        .context("COOKIE_SECRETS map not found")?
        .try_into()?;

    // bucket 必须与 eBPF 数据面 `bpf_ktime_get_ns()` 的秒级 bucket 对齐，
    // 因此使用 CLOCK_MONOTONIC 而非 UNIX_EPOCH。
    let now = crate::time::monotonic_secs();

    secrets.set(
        0,
        xuanarmor_common::CookieSecret {
            current: random_bytes(),
            previous: random_bytes(),
            bucket_index: now / 60,
        },
        0,
    )?;
    Ok(())
}

async fn rotate_cookie_secrets(ebpf: Arc<tokio::sync::Mutex<Ebpf>>) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;
        let mut guard = ebpf.lock().await;
        if let Err(e) = rotate_cookie_secrets_inner(&mut guard).await {
            warn!("cookie secret rotation failed: {}", e);
        }
    }
}

async fn rotate_cookie_secrets_inner(ebpf: &mut Ebpf) -> anyhow::Result<()> {
    let mut secrets_map: aya::maps::Array<_, xuanarmor_common::CookieSecret> = ebpf
        .map_mut("COOKIE_SECRETS")
        .context("COOKIE_SECRETS map not found")?
        .try_into()?;

    // bucket 使用 CLOCK_MONOTONIC，与 eBPF 数据面保持一致。
    let now = crate::time::monotonic_secs();
    let bucket = now / 60;

    let mut current = secrets_map
        .get(&0, 0)
        .unwrap_or(xuanarmor_common::CookieSecret {
            current: [0; 16],
            previous: [0; 16],
            bucket_index: bucket,
        });

    if bucket <= current.bucket_index {
        return Ok(());
    }

    current.previous = current.current;
    current.current = random_bytes();
    current.bucket_index = bucket;

    secrets_map.set(0, current, 0)?;
    info!("rotated SYN Cookie secret to bucket {}", bucket);
    Ok(())
}

/// 每 30 秒从 eBPF TRUST_MAP 读取所有 IP 的 TrustEntry，同步到用户态 Stats。
/// 降频并改用 try_lock：TRUST_MAP 最多 10 万条目，全量迭代代价高；信誉分布只是
/// 展示型指标，抢不到 Ebpf 锁时直接跳过，绝不能和事件消费/策略写入排队。
async fn sync_trust_scores(ebpf: Arc<tokio::sync::Mutex<Ebpf>>, stats: Arc<crate::state::Stats>) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    loop {
        interval.tick().await;
        let Ok(mut guard) = ebpf.try_lock() else {
            tracing::debug!("sync_trust_scores skipped: ebpf lock busy");
            continue;
        };
        let mut trusted = 0u64;
        let mut neutral = 0u64;
        let mut suspicious = 0u64;
        let mut malicious = 0u64;
        match LruHashMap::<_, IpKey, xuanarmor_common::TrustEntry>::try_from(
            guard.map_mut("TRUST_MAP").expect("TRUST_MAP map not found"),
        ) {
            Ok(trust_map) => {
                for (_key, entry) in trust_map.iter().flatten() {
                    match entry.level {
                        1 => trusted += 1,
                        2 => neutral += 1,
                        3 => suspicious += 1,
                        4 => malicious += 1,
                        _ => {}
                    }
                }
            }
            Err(e) => {
                tracing::debug!("failed to open TRUST_MAP: {}", e);
            }
        }
        drop(guard);

        stats.trust_trusted.store(trusted, Ordering::Relaxed);
        stats.trust_neutral.store(neutral, Ordering::Relaxed);
        stats.trust_suspicious.store(suspicious, Ordering::Relaxed);
        stats.trust_malicious.store(malicious, Ordering::Relaxed);
    }
}

/// 解析 `ip -j link show dev <iface>` 里的 XDP 挂载信息，返回 (程序名, mode 数值)。
/// 返回 None 表示接口未挂 XDP 或 iproute2 不可用。
fn probe_xdp(iface: &str) -> Option<(String, u32)> {
    // 加 -d 获取程序详情；某些内核对 bpf_link 挂载只在 attached[] 里给出 prog 信息，
    // 这里同时兼容两种 JSON 结构，避免把"已挂载"误判成"未挂载"而反复重挂。
    let out = std::process::Command::new("ip")
        .args(["-j", "-d", "link", "show", "dev", iface])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let xdp = value.get(0)?.get("xdp")?;

    let prog = xdp.get("prog").or_else(|| {
        xdp.get("attached")
            .and_then(|a| a.get(0))
            .and_then(|e| e.get("prog"))
    });
    let name = prog
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or("")
        .to_string();
    let mode = xdp
        .get("mode")
        .or_else(|| {
            xdp.get("attached")
                .and_then(|a| a.get(0))
                .and_then(|e| e.get("mode"))
        })
        .and_then(|m| m.as_u64())
        .unwrap_or(0) as u32;
    // 名字为空但确实存在 XDP 对象：按"已挂载但程序名未知"处理，宁可保持 ready 也不误报裸奔。
    Some((name, mode))
}

/// 周期性校验 XDP 是否真的挂在内核里/// 周期性校验 XDP 是否真的挂在内核里；被摘掉时更新状态并（可选）自动重挂。
async fn monitor_xdp(
    config: Config,
    stats: Arc<crate::state::Stats>,
    ebpf: Arc<tokio::sync::Mutex<Ebpf>>,
    auto_reattach: bool,
) {
    let iface = config.interface.clone();
    let mut interval = tokio::time::interval(Duration::from_secs(15));
    interval.tick().await; // 首次 tick 立即返回，跳过
    loop {
        interval.tick().await;

        match probe_xdp(&iface) {
            Some((name, mode)) if name == "xuanarmor" || name.is_empty() => {
                if name.is_empty() {
                    tracing::debug!("XDP 程序名未知，但检测到挂载，按已挂载处理");
                }
                stats.xdp_attached.store(true, Ordering::Relaxed);
                stats
                    .xdp_mode
                    .store(if mode == 2 { 2 } else { 1 }, Ordering::Relaxed);
            }
            other => {
                let was = stats.xdp_attached.swap(false, Ordering::Relaxed);
                let desc = match &other {
                    Some((n, m)) => format!("{n}(mode {m})"),
                    None => "无 XDP 程序".to_string(),
                };
                if was {
                    tracing::error!("检测到 XDP 程序已不在 {iface} 上（当前: {desc}），防护已失效");
                }
                if !auto_reattach {
                    continue;
                }
                let Ok(mut guard) = ebpf.try_lock() else {
                    continue;
                };
                match crate::xdp_link::attach_or_reuse(&mut guard, &config) {
                    Ok(state) => {
                        stats.xdp_attached.store(true, Ordering::Relaxed);
                        stats.xdp_mode.store(
                            if state.mode == "native" { 1 } else { 2 },
                            Ordering::Relaxed,
                        );
                        tracing::info!("XDP 已在 {iface} 上自动重新挂载（{}）", state.mode);
                    }
                    Err(e) => tracing::error!("XDP 自动重挂失败: {e}"),
                }
            }
        }
    }
}

/// 判断 Web 监听地址是否仅绑定环回（环回上明文 HTTP 风险可接受）。
fn bind_is_loopback(bind: &str) -> bool {
    // 支持 "[::1]:8720"、"127.0.0.1:8720"、"localhost:8720" 以及无端口的裸 IPv6 "::1"
    let host = if let Some(rest) = bind.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if bind.matches(':').count() > 1 {
        bind
    } else {
        bind.rsplit_once(':').map(|(h, _)| h).unwrap_or(bind)
    };
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// 周期采样 eBPF 各 LRU map 的当前条目数，缓存到 Stats.map_entries。
///
/// `/metrics` 每次被抓取都要输出 map 使用量；若在请求处理时直接遍历可能各含
/// 10 万条目的 LRU Hash，会长时间持有全局 Ebpf 锁并阻塞事件消费。因此把遍历
/// 挪到后台低频任务（`metrics_interval_s` 可配），抓取路径只读缓存。
async fn sync_map_entries(
    ebpf: Arc<tokio::sync::Mutex<Ebpf>>,
    stats: Arc<crate::state::Stats>,
    interval_s: u64,
    alert: Arc<AlertManager>,
    map_infos: Arc<Vec<crate::web::MapInfo>>,
) {
    use xuanarmor_common::{
        BlockEntry, ConnTrackEntry, PortRateKey, ProjectPolicy, ProjectPolicyKey, RateCounter,
        TrustEntry,
    };
    // 单表遍历上限与 /api/map-usage 的 sampled_cap 保持一致。
    let cap: usize = crate::web::MAP_ENTRY_SAMPLE_CAP;

    let mut interval = tokio::time::interval(Duration::from_secs(interval_s.max(5)));
    loop {
        interval.tick().await;
        // 用带超时的 lock().await 而不是 try_lock()：事件消费/同步任务会高频持锁，
        // try_lock 在采样瞬间可能连续失败，导致 /metrics 长期缺少 map 条目数。
        let Ok(mut guard) = tokio::time::timeout(Duration::from_secs(2), ebpf.lock()).await else {
            tracing::debug!("sync_map_entries skipped: ebpf lock busy");
            continue;
        };

        let mut sampled: Vec<(&'static str, u64)> = Vec::new();

        // 每张表的 key/value 类型不同，逐个分支统计；CAP 限制单表遍历成本。
        if let Some(map) = guard.map_mut("BLACKLIST") {
            if let Ok(m) = LruHashMap::<_, IpKey, BlockEntry>::try_from(map) {
                sampled.push(("BLACKLIST", m.iter().take(cap).count() as u64));
            }
        }
        if let Some(map) = guard.map_mut("RATE_MAP") {
            if let Ok(m) = LruHashMap::<_, IpKey, RateCounter>::try_from(map) {
                sampled.push(("RATE_MAP", m.iter().take(cap).count() as u64));
            }
        }
        if let Some(map) = guard.map_mut("PORT_RATE_MAP") {
            if let Ok(m) = LruHashMap::<_, PortRateKey, RateCounter>::try_from(map) {
                sampled.push(("PORT_RATE_MAP", m.iter().take(cap).count() as u64));
            }
        }
        if let Some(map) = guard.map_mut("TRUST_MAP") {
            if let Ok(m) = LruHashMap::<_, IpKey, TrustEntry>::try_from(map) {
                sampled.push(("TRUST_MAP", m.iter().take(cap).count() as u64));
            }
        }
        if let Some(map) = guard.map_mut("CONN_TRACK") {
            if let Ok(m) = LruHashMap::<_, IpKey, ConnTrackEntry>::try_from(map) {
                sampled.push(("CONN_TRACK", m.iter().take(cap).count() as u64));
            }
        }
        if let Some(map) = guard.map_mut("SYN_PROXY_CONN") {
            if let Ok(m) = LruHashMap::<_, IpKey, u64>::try_from(map) {
                sampled.push(("SYN_PROXY_CONN", m.iter().take(cap).count() as u64));
            }
        }
        if let Some(map) = guard.map_mut("TOP_ATTACKERS") {
            if let Ok(m) = LruHashMap::<_, IpKey, u64>::try_from(map) {
                sampled.push(("TOP_ATTACKERS", m.iter().take(cap).count() as u64));
            }
        }
        if let Some(map) = guard.map_mut("PROJECT_POLICY") {
            if let Ok(m) = LruHashMap::<_, ProjectPolicyKey, ProjectPolicy>::try_from(map) {
                sampled.push(("PROJECT_POLICY", m.iter().take(cap).count() as u64));
            }
        }
        drop(guard);

        for (name, count) in sampled {
            stats.map_entries.insert(name, count);
        }
        stats
            .map_entries_updated_ns
            .store(crate::time::monotonic_ns(), Ordering::Relaxed);

        // v0.5.4：map 水位告警（webhook + 通知通道）。
        // 采样值受 cap 截断，因此这里是「至少」水位——达到阈值即告警，宁可早报。
        let watermarks: Vec<crate::alert::MapWatermark> = map_infos
            .iter()
            .filter_map(|info| {
                let entries = stats
                    .map_entries
                    .iter()
                    .find(|e| *e.key() == info.name.as_str())
                    .map(|e| *e.value())?;
                Some(crate::alert::MapWatermark {
                    name: info.name.clone(),
                    entries,
                    max_entries: info.max_entries,
                    capped: entries >= cap as u64,
                })
            })
            .collect();
        alert.check_map_usage(&watermarks).await;
    }
}

fn random_bytes() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill(&mut bytes[..]);
    bytes
}

/// 从 eBPF GLOBAL_STATS Per-CPU 数组读取并同步到用户态 Stats。
/// 同时计算 current_pps / current_dps。
async fn sync_global_stats(ebpf: Arc<tokio::sync::Mutex<Ebpf>>, stats: Arc<crate::state::Stats>) {
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    let mut last_packets = 0u64;
    let mut last_dropped = 0u64;
    loop {
        interval.tick().await;
        let mut guard = ebpf.lock().await;
        let mut acc = GlobalStats::default();
        match aya::maps::PerCpuArray::<_, GlobalStats>::try_from(
            guard
                .map_mut("GLOBAL_STATS")
                .expect("GLOBAL_STATS map not found"),
        ) {
            Ok(global) => match global.get(&0, 0) {
                Ok(values) => {
                    for v in values.iter() {
                        acc.total_packets += v.total_packets;
                        acc.total_dropped += v.total_dropped;
                        acc.total_passed += v.total_passed;
                        acc.syn_flood_blocked += v.syn_flood_blocked;
                        acc.rate_limited += v.rate_limited;
                        acc.l7_blocked += v.l7_blocked;
                        acc.udp_flood_blocked += v.udp_flood_blocked;
                        acc.icmp_flood_blocked += v.icmp_flood_blocked;
                        acc.geoip_blocked += v.geoip_blocked;
                        acc.conn_track_blocked += v.conn_track_blocked;
                        acc.blacklist_blocked += v.blacklist_blocked;
                        acc.tcp_rst_sent += v.tcp_rst_sent;
                        acc.tcp_rst_fail += v.tcp_rst_fail;
                        acc.tcp_rst_attempt += v.tcp_rst_attempt;
                        acc.tcp_dropped += v.tcp_dropped;
                        acc.udp_dropped += v.udp_dropped;
                        acc.icmp_dropped += v.icmp_dropped;
                        acc.other_dropped += v.other_dropped;
                        acc.fragment_blocked += v.fragment_blocked;
                        acc.port_rate_blocked += v.port_rate_blocked;
                        acc.xdp_tx_challenged += v.xdp_tx_challenged;
                        acc.control_plane_passed += v.control_plane_passed;
                    }
                    tracing::debug!(
                        "sync_global_stats total_packets={} total_dropped={} blacklist_blocked={} geoip_blocked={} rst_sent={} rst_fail={} rst_attempt={}",
                        acc.total_packets, acc.total_dropped, acc.blacklist_blocked, acc.geoip_blocked,
                        acc.tcp_rst_sent, acc.tcp_rst_fail, acc.tcp_rst_attempt,
                    );
                }
                Err(e) => warn!("failed to read GLOBAL_STATS: {}", e),
            },
            Err(e) => warn!("failed to open GLOBAL_STATS map: {}", e),
        }
        drop(guard);

        stats
            .total_packets
            .store(acc.total_packets, Ordering::Relaxed);
        stats
            .total_dropped
            .store(acc.total_dropped, Ordering::Relaxed);
        stats
            .total_passed
            .store(acc.total_passed, Ordering::Relaxed);
        stats
            .xdp_tx_challenged
            .store(acc.xdp_tx_challenged, Ordering::Relaxed);
        stats
            .control_plane_passed
            .store(acc.control_plane_passed, Ordering::Relaxed);
        stats
            .syn_flood_blocked
            .store(acc.syn_flood_blocked, Ordering::Relaxed);
        stats
            .rate_limited
            .store(acc.rate_limited, Ordering::Relaxed);
        stats.l7_blocked.store(acc.l7_blocked, Ordering::Relaxed);
        stats
            .udp_flood_blocked
            .store(acc.udp_flood_blocked, Ordering::Relaxed);
        stats
            .icmp_flood_blocked
            .store(acc.icmp_flood_blocked, Ordering::Relaxed);
        stats
            .geoip_blocked
            .store(acc.geoip_blocked, Ordering::Relaxed);
        stats
            .conn_track_blocked
            .store(acc.conn_track_blocked, Ordering::Relaxed);
        stats
            .blacklist_blocked
            .store(acc.blacklist_blocked, Ordering::Relaxed);
        stats
            .tcp_rst_sent
            .store(acc.tcp_rst_sent, Ordering::Relaxed);
        stats
            .tcp_rst_fail
            .store(acc.tcp_rst_fail, Ordering::Relaxed);
        stats
            .tcp_rst_attempt
            .store(acc.tcp_rst_attempt, Ordering::Relaxed);
        stats.tcp_dropped.store(acc.tcp_dropped, Ordering::Relaxed);
        stats.udp_dropped.store(acc.udp_dropped, Ordering::Relaxed);
        stats
            .icmp_dropped
            .store(acc.icmp_dropped, Ordering::Relaxed);
        stats
            .other_dropped
            .store(acc.other_dropped, Ordering::Relaxed);
        stats
            .fragment_blocked
            .store(acc.fragment_blocked, Ordering::Relaxed);
        stats
            .port_rate_blocked
            .store(acc.port_rate_blocked, Ordering::Relaxed);

        let pps = acc.total_packets.saturating_sub(last_packets);
        let dps = acc.total_dropped.saturating_sub(last_dropped);
        stats.current_pps.store(pps, Ordering::Relaxed);
        stats.current_dps.store(dps, Ordering::Relaxed);
        last_packets = acc.total_packets;
        last_dropped = acc.total_dropped;
    }
}

/// 每秒从 eBPF TOP_ATTACKERS map 读取高频攻击源热榜，重建用户态 top_attackers。
///
/// TOP_ATTACKERS 由数据面在命中 BLACKLIST 时直接维护：只保留最近/最活跃的攻击源，
/// 容量固定（256 条）。用户态无需每秒全量扫描 BLACKLIST（可能达十万条），
/// 显著降低控制面 CPU 和锁占用，同时保证 Dashboard/告警展示 Top-20 的来源准确性。
async fn sync_top_attackers(ebpf: Arc<tokio::sync::Mutex<Ebpf>>, stats: Arc<crate::state::Stats>) {
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    loop {
        interval.tick().await;
        let mut guard = ebpf.lock().await;
        let mut next: HashMap<IpKey, u64> = HashMap::new();
        match LruHashMap::<_, IpKey, u64>::try_from(
            guard
                .map_mut("TOP_ATTACKERS")
                .expect("TOP_ATTACKERS map not found"),
        ) {
            Ok(top) => {
                for res in top.iter() {
                    match res {
                        Ok((key, count)) => {
                            if count > 0 {
                                next.insert(key, count);
                            }
                        }
                        Err(e) => warn!("failed to read TOP_ATTACKERS entry: {}", e),
                    }
                }
            }
            Err(e) => {
                warn!("failed to open TOP_ATTACKERS map: {}", e);
                continue;
            }
        }
        drop(guard);

        stats.top_attackers.clear();
        for (key, count) in next {
            stats.top_attackers.insert(key, AtomicU64::new(count));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::bind_is_loopback;

    #[test]
    fn test_bind_is_loopback() {
        for ok in [
            "127.0.0.1:8720",
            "127.0.0.1",
            "localhost:8720",
            "[::1]:8720",
            "::1",
        ] {
            assert!(bind_is_loopback(ok), "{ok} 应判定为环回");
        }
        for not_ok in [
            "0.0.0.0:8720",
            "172.23.83.38:8720",
            "[::]:8720",
            "example.com:80",
        ] {
            assert!(!bind_is_loopback(not_ok), "{not_ok} 不应判定为环回");
        }
    }
}
