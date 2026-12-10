use axum::{
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Query, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{sse::Event, Html, IntoResponse, Response, Sse},
    routing::{get, post},
    Json, Router,
};
use aya::maps::HashMap as LruHashMap;
use chrono::Utc;
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio_stream::wrappers::BroadcastStream;

use crate::audit::{AuditAction, Auditor};
use crate::auth::{self, AuthState};
use crate::control::{ControlState, RuntimeConfigPatch};
use crate::health;
use crate::http_layers::{
    accepts_gzip, api_err, api_err_response, body_size_limit, gzip_response, request_is_https,
    request_logger, security_headers, ApiError, MAX_REQUEST_BODY,
};
use crate::ip::{format_ip_key, parse_ip};
use crate::login_limiter::LoginLimiter;
use crate::packet_log::{PacketLog, PacketLogQuery};
use crate::state::Stats;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use xuanarmor_common::{BlockEntry, IpKey, TrustEntry};

/// New console: single-file Vue 3 SPA built from `console/`.
const APP_HTML: &str = include_str!("../web/app.html");

/// 计算 wall-clock Unix ns 与 CLOCK_MONOTONIC ns 之间的偏移。
pub(crate) fn wall_clock_offset_ns() -> i128 {
    let wall_now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i128;
    wall_now_ns - crate::time::monotonic_ns() as i128
}

/// 把 eBPF 单调时钟 ns 转为 wall-clock Unix ns。
pub(crate) fn monotonic_to_wall_ns(ts_ns: u64, offset_ns: i128) -> u64 {
    (ts_ns as i128 + offset_ns).max(0) as u64
}

fn map_data(map: &aya::maps::Map) -> Option<&aya::maps::MapData> {
    use aya::maps::Map;
    match map {
        Map::Array(m) => Some(m),
        Map::HashMap(m) => Some(m),
        Map::LpmTrie(m) => Some(m),
        Map::PerfEventArray(m) => Some(m),
        Map::ProgramArray(m) => Some(m),
        Map::SockHash(m) => Some(m),
        Map::SockMap(m) => Some(m),
        Map::StackTraceMap(m) => Some(m),
        Map::BloomFilter(m) => Some(m),
        Map::LruHashMap(m) => Some(m),
        Map::PerCpuArray(m) => Some(m),
        Map::PerCpuHashMap(m) => Some(m),
        Map::Queue(m) => Some(m),
        Map::RingBuf(m) => Some(m),
        Map::Stack(m) => Some(m),
        _ => None,
    }
}

/// eBPF map 的静态元信息（name / type / max_entries）。
/// max_entries 在程序生命周期内不变，启动时采集一次即可，
/// /metrics 无需每此抓取都去拿全局 Ebpf 锁（否则锁竞争时指标族会缺失）。
#[derive(Debug, Clone)]
pub struct MapInfo {
    pub name: String,
    pub map_type: String,
    pub max_entries: u64,
}

/// 后台采样单张 map 条目数的遍历上限（v0.5.4 从 main.rs 提到这里共用）。
///
/// 遍历百万级 LRU Hash 会长时间持锁并阻塞事件消费，因此单表最多数这么多条；
/// 超过该值的一律按 `MAP_ENTRY_SAMPLE_CAP` 上报（控制台显示为 `20000+`），
/// 水位使用率因此是「至少」值。
pub const MAP_ENTRY_SAMPLE_CAP: usize = 20_000;

/// 启动时采集全部 map 的静态元信息。
pub fn collect_map_infos(ebpf: &aya::Ebpf) -> Vec<MapInfo> {
    let mut out = Vec::new();
    for (name, map) in ebpf.maps() {
        if let Some(data) = map_data(map) {
            if let Ok(info) = data.info() {
                out.push(MapInfo {
                    name: name.to_string(),
                    map_type: info
                        .map_type()
                        .map(|t| format!("{:?}", t))
                        .unwrap_or_default(),
                    max_entries: u64::from(info.max_entries()),
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub struct WebState {
    pub stats: Arc<Stats>,
    pub control: Arc<ControlState>,
    pub auditor: Auditor,
    pub auth: AuthState,
    pub login_limiter: Arc<LoginLimiter>,
    /// 对端 IP 兜底限流（防伪造 XFF 绕过客户端层锁定）
    pub login_limiter_peer: Arc<LoginLimiter>,
    pub packet_log: Arc<PacketLog>,
    pub map_infos: Arc<Vec<MapInfo>>,
    /// 告警通知（SMTP 邮件，配置保存在 notify.json，可运行时修改）
    pub notify: Arc<crate::notify::NotifyState>,
    /// 版本检测（GitHub Release 周期查询）
    pub version_check: Arc<crate::version_check::VersionCheck>,
    /// 服务启动时刻（用于 `/api/version` 的 uptime_s）
    pub started_at: std::time::Instant,
    /// 服务启动的 Unix 时间戳（秒）
    pub started_unix: u64,
    /// 写接口幂等缓存：Idempotency-Key -> (时间, 状态码, 响应体)
    pub idem: Arc<std::sync::Mutex<std::collections::HashMap<String, crate::apictl::IdemEntry>>>,
    /// 全局 API 限流（P2-17）：按源 IP 令牌桶，可用 XUANARMOR_API_RATE_LIMIT 调整。
    pub api_limiter: crate::api_rate_limit::ApiRateLimiter,
}

#[allow(clippy::too_many_arguments)]
pub async fn run(
    stats: Arc<Stats>,
    control: Arc<ControlState>,
    auditor: Auditor,
    auth: AuthState,
    bind: String,
    packet_log: Arc<PacketLog>,
    map_infos: Arc<Vec<MapInfo>>,
    notify: Arc<crate::notify::NotifyState>,
    version_check: Arc<crate::version_check::VersionCheck>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let state = Arc::new(WebState {
        stats,
        control,
        auditor,
        auth,
        login_limiter: Arc::new(LoginLimiter::new()),
        // 对端兜底：阈值放宽到 30 次 / 5 分钟锁定，只拦真正的爆破。
        login_limiter_peer: Arc::new(LoginLimiter::with_limits(
            30,
            std::time::Duration::from_secs(300),
        )),
        packet_log,
        map_infos,
        notify,
        version_check,
        started_at: std::time::Instant::now(),
        started_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        idem: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        api_limiter: crate::api_rate_limit::ApiRateLimiter::from_env(),
    });

    let public = Router::new()
        .route("/healthz", get(health::healthz_handler))
        .route("/ready", get(health::ready_handler))
        .route("/login", get(login_handler))
        .route("/blocked", get(blocked_handler))
        .route("/api/auth/login", post(login_api_handler))
        // 登录接口同样限制请求体（登录 JSON 很小，1 MiB 足够）
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY))
        .layer(middleware::from_fn(request_logger))
        .with_state(state.clone());

    let protected = Router::new()
        .route("/", get(index_handler))
        .route("/api/stats", get(stats_handler))
        .route("/api/metrics/series", get(metrics_series_handler))
        .route("/api/metrics/rollup", get(metrics_rollup_handler))
        .route(
            "/api/config",
            get(config_handler).patch(patch_config_handler),
        )
        .route("/api/config/reload", post(reload_config_handler))
        .route("/api/auth/check", get(auth_check_handler))
        .route("/api/map-usage", get(map_usage_handler))
        .route("/api/audit/verify", get(audit_verify_handler))
        .route("/api/auth/logout", post(logout_handler))
        .route("/api/auth/reset-token", post(reset_token_handler))
        .route("/api/protection-modules", get(protection_modules_handler))
        .route(
            "/api/blacklist",
            get(list_blacklist_handler)
                .post(block_ip_handler)
                .delete(unblock_ip_handler),
        )
        .route(
            "/api/whitelist",
            get(list_whitelist_handler)
                .post(allow_cidr_handler)
                .delete(disallow_cidr_handler),
        )
        .route("/api/audit", get(audit_handler))
        .route("/api/audit/stream", get(audit_stream_handler))
        .route("/api/metrics/attacker-series", get(attacker_series_handler))
        .route("/api/attack-events", get(attack_events_handler))
        .route("/api/packets", get(packets_handler))
        .route("/api/ip-detail", get(ip_detail_handler))
        .route("/api/ip-series", get(ip_series_handler))
        .route(
            "/api/port-acl",
            get(list_port_acl_handler).post(set_port_acl_handler),
        )
        .route(
            "/api/protection-projects",
            get(list_protection_projects_handler).post(set_protection_projects_handler),
        )
        .route(
            "/api/ip-groups",
            get(list_ip_groups_handler).post(set_ip_groups_handler),
        )
        .route(
            "/api/l7-patterns",
            get(list_l7_patterns_handler).post(set_l7_patterns_handler),
        )
        .route("/api/geoip/reload", post(reload_geoip_handler))
        .route("/api/threat-intel", get(list_threat_intel_handler))
        .route("/api/threat-intel/sync", post(sync_threat_intel_handler))
        .route("/api/hub/status", get(hub_status_handler))
        .route("/api/hub/proxy/stats", get(hub_proxy_stats_handler))
        .route("/api/hub/proxy/nodes", get(hub_proxy_nodes_handler))
        .route("/api/hub/proxy/policies", get(hub_proxy_policies_handler))
        .route("/metrics", get(metrics_handler))
        .merge(crate::apictl::router())
        // 兜底限制请求体（chunked 请求没有 Content-Length，靠 extractor 层拦截）
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY))
        // gzip 必须在最内层：先压缩响应体，再交给日志与认证中间件。
        .layer(middleware::from_fn(gzip_response))
        .layer(middleware::from_fn(body_size_limit))
        .layer(middleware::from_fn(request_logger))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        // 全局 API 限流放在认证之外层：未认证的扫描请求在进入 token 比较前就被挡下。
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_rate_limit,
        ))
        .with_state(state.clone());

    let app = public
        .merge(protected)
        .layer(middleware::from_fn(security_headers));

    // SO_REUSEPORT：平滑升级时新进程可以先绑定同一端口，旧进程再排空退出，
    // 控制面在切换期间不出现"端口被占用/连接被拒"。
    let listener = bind_reuseport(&bind)?;
    tracing::info!("web dashboard listening on http://{} (SO_REUSEPORT)", bind);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown.changed().await;
        tracing::info!("web server shutting down gracefully");
    })
    .await?;
    Ok(())
}

/// 创建带 SO_REUSEPORT 的 TCP 监听器（升级交接用）。
fn bind_reuseport(bind: &str) -> anyhow::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let addr: SocketAddr = bind
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid web_bind '{bind}': {e}"))?;
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| anyhow::anyhow!("socket(): {e}"))?;
    socket
        .set_reuse_address(true)
        .map_err(|e| anyhow::anyhow!("SO_REUSEADDR: {e}"))?;
    #[cfg(unix)]
    socket
        .set_reuse_port(true)
        .map_err(|e| anyhow::anyhow!("SO_REUSEPORT: {e}"))?;
    socket
        .bind(&addr.into())
        .map_err(|e| anyhow::anyhow!("bind {bind}: {e}"))?;
    socket
        .listen(1024)
        .map_err(|e| anyhow::anyhow!("listen {bind}: {e}"))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| anyhow::anyhow!("set_nonblocking: {e}"))?;
    let std_listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(std_listener)
        .map_err(|e| anyhow::anyhow!("tokio listener: {e}"))
}

async fn auth_middleware(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<WebState>>,
    request: Request,
    next: Next,
) -> Response {
    auth::auth_middleware(ConnectInfo(addr), State(state.auth.clone()), request, next).await
}

/// 全局 API 限流中间件（P2-17）。
///
/// 按源 IP 令牌桶，超限直接 429 + Retry-After，不进入认证与业务处理。
/// 反向代理场景沿用登录限流的取值口径：只有直连对端是回环地址时才采信转发头。
async fn api_rate_limit(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<WebState>>,
    request: Request,
    next: Next,
) -> Response {
    // 安全审计 M-3：API 限流按**真实连接地址**记账。
    // 此前用可能被伪造的 X-Forwarded-For，攻击者换个头就绕过限流。
    // 反代部署下所有客户端共用一个对端 IP，属于可接受的粗粒度限速（本就是为了抗压测）。
    let ip = addr.ip();
    if !state.api_limiter.check(ip) {
        tracing::warn!(%ip, path = %request.uri().path(), "api rate limit exceeded");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [(axum::http::header::RETRY_AFTER, "1")],
            Json(serde_json::json!({ "error": "too many requests, slow down" })),
        )
            .into_response();
    }
    next.run(request).await
}

#[derive(Deserialize)]
struct BlockIpReq {
    ip: String,
    #[serde(default)]
    duration_s: u64,
}

#[derive(Deserialize)]
struct UnblockIpReq {
    ip: String,
}

#[derive(Deserialize)]
struct AllowCidrReq {
    cidr: String,
}

#[derive(Deserialize)]
struct DisallowCidrReq {
    cidr: String,
}

#[derive(Deserialize)]
struct LoginReq {
    token: String,
}

#[derive(Deserialize)]
struct SetPortAclReq {
    items: Vec<crate::config::PortAclItem>,
}

#[derive(Deserialize)]
struct SetProtectionProjectsReq {
    projects: Vec<crate::config::ProtectionProject>,
}

#[derive(Deserialize)]
struct SetL7PatternsReq {
    patterns: Vec<crate::config::L7PatternConfig>,
}

const BLOCKED_HTML: &str = include_str!("blocked.html");

/// 构造会话 Cookie。HTTPS 场景（反代终结 TLS）追加 Secure，避免明文链路下发凭据。
fn session_cookie(token: &str, secure: bool) -> String {
    if secure {
        format!(
            "xuanarmor-token={}; Path=/; HttpOnly; Secure; SameSite=Lax",
            token
        )
    } else {
        format!("xuanarmor-token={}; Path=/; HttpOnly; SameSite=Lax", token)
    }
}

async fn blocked_handler(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> Html<String> {
    let html = BLOCKED_HTML
        .replace("{ip}", &addr.ip().to_string())
        .replace("{timestamp}", &Utc::now().to_rfc3339())
        .replace("{request_id}", &format!("{:08x}", rand::random::<u32>()));
    Html(html)
}

async fn login_handler(headers: axum::http::HeaderMap) -> Response {
    app_html_response(&headers)
}

async fn login_api_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    State(state): State<Arc<WebState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    // 安全审计 M-3：登录限流改为**双层**。
    // - 客户端层：直连时就是真实 IP；反代部署下取 XFF（否则所有访客共用一个键，
    //   一个攻击者 5 次失败就能把整个控制台锁死 —— 这是旧实现两难的根源）。
    // - 对端层：用真实 socket 地址做粗粒度兜底（阈值更大），保证伪造 XFF 也无法
    //   无限爆破。
    let peer_ip = addr.ip();
    let client_ip = login_client_ip(addr, &headers);
    if let Err(msg) = state.login_limiter_peer.check(peer_ip) {
        return api_err_response(StatusCode::TOO_MANY_REQUESTS, msg);
    }
    if let Err(msg) = state.login_limiter.check(client_ip) {
        state.login_limiter_peer.record_failure(peer_ip);
        return api_err_response(StatusCode::TOO_MANY_REQUESTS, msg);
    }
    let ip = client_ip;

    if state.auth.verify(&req.token).await {
        state.login_limiter.record_success(ip);
        state
            .auditor
            .log(
                "console",
                AuditAction::Login,
                serde_json::json!({"ip": ip.to_string(), "result": "success"}),
                Some(ip.to_string()),
            )
            .await;
        let cookie = session_cookie(&req.token, request_is_https(&headers));
        Response::builder()
            .status(StatusCode::OK)
            .header("Set-Cookie", cookie)
            .body(Body::from("OK"))
            .unwrap()
            .into_response()
    } else {
        state.login_limiter.record_failure(client_ip);
        state.login_limiter_peer.record_failure(peer_ip);
        state
            .auditor
            .log(
                "console",
                AuditAction::Login,
                serde_json::json!({"ip": ip.to_string(), "result": "failed"}),
                Some(ip.to_string()),
            )
            .await;
        api_err_response(StatusCode::UNAUTHORIZED, "Invalid token")
    }
}

/// 校验当前凭据并返回角色（v0.5.0 RBAC-lite）：admin / readonly。
async fn auth_check_handler(
    axum::Extension(role): axum::Extension<crate::auth::Role>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "role": role.as_str() }))
}

/// eBPF map 水位（v0.5.0）：条目数 / 上限 / 使用率，供控制台与告警使用。
/// 数据来自后台采样缓存，抓取路径不触碰全局 Ebpf 锁。
async fn map_usage_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let mut items = Vec::new();
    for info in state.map_infos.iter() {
        let used = state
            .stats
            .map_entries
            .iter()
            .find(|e| *e.key() == info.name.as_str())
            .map(|e| *e.value())
            .unwrap_or(0);
        let ratio = if info.max_entries > 0 {
            used as f64 / info.max_entries as f64
        } else {
            0.0
        };
        items.push(serde_json::json!({
            "name": info.name,
            "type": info.map_type,
            "entries": used,
            "max": info.max_entries,
            "ratio": ratio,
        }));
    }
    Json(serde_json::json!({
        "maps": items,
        "warn_threshold": crate::alert::MAP_USAGE_WARN_THRESHOLD,
        // 单表采样遍历上限：entries == sampled_cap 时真实值可能更大（显示 20000+）
        "sampled_cap": MAP_ENTRY_SAMPLE_CAP,
        "sampled_ns": state.stats.map_entries_updated_ns.load(Ordering::Relaxed),
    }))
}

/// 审计哈希链校验（v0.5.0）：任何记录被改写/删除/插入都会在断点处被发现。
async fn audit_verify_handler(
    State(state): State<Arc<WebState>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rt = state.control.runtime.read().await.clone();
    if !rt.audit_enabled {
        return Ok(Json(serde_json::json!({
            "ok": true,
            "enabled": false,
            "message": "文件审计后端未启用（[audit].enabled = false）"
        })));
    }
    let report = crate::audit::verify_chain(std::path::Path::new(&rt.audit_path))
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(report).unwrap_or_default()))
}

/// 登录限流使用的来源 IP。
///
/// 反向代理部署时 `ConnectInfo` 永远是代理地址（通常是 127.0.0.1），若直接按它限流，
/// 任意攻击者失败 5 次就能把整个控制台锁 5 分钟。这里仅在直连对端是回环地址时
/// 才采信 `X-Forwarded-For` / `X-Real-IP`（直连客户端无法伪造回环地址），其余情况用真实 socket 地址。
fn login_client_ip(
    addr: std::net::SocketAddr,
    headers: &axum::http::HeaderMap,
) -> std::net::IpAddr {
    if !addr.ip().is_loopback() {
        return addr.ip();
    }
    let header_ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim())
        .or_else(|| headers.get("x-real-ip").and_then(|v| v.to_str().ok()))
        .and_then(|v| v.parse::<std::net::IpAddr>().ok());
    header_ip.unwrap_or_else(|| addr.ip())
}

/// 退出登录：清除 HttpOnly 会话 Cookie。
/// 注意：若节点配置了 api_token，令牌本身仍然有效（本机 CLI 与其它会话不受影响），
/// 这里只清理当前浏览器的会话。
async fn logout_handler(headers: axum::http::HeaderMap) -> Response {
    let mut cookie = String::from("xuanarmor-token=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
    if request_is_https(&headers) {
        cookie.push_str("; Secure");
    }
    Response::builder()
        .status(StatusCode::OK)
        .header("Set-Cookie", cookie)
        .body(Body::from("OK"))
        .unwrap()
        .into_response()
}

async fn reset_token_handler(
    State(state): State<Arc<WebState>>,
    axum::Extension(ctx): axum::Extension<crate::auth::AuthCtx>,
    headers: axum::http::HeaderMap,
) -> Response {
    // 安全审计 H-1：此前任何已认证写角色（含 operator）都能重置令牌，
    // 且响应直接返回新令牌 —— operator 一步即可接管 admin 并把管理员踢下线。
    if !ctx.role.is_admin() {
        return api_err_response(StatusCode::FORBIDDEN, "reset-token 需要 admin 角色");
    }
    let new_token = state.auth.reset_token().await;
    // 持久化到配置文件，避免服务重启后回退到旧密码。
    if let Err(e) = crate::config::Config::persist_api_token(&state.control.config_path, &new_token)
    {
        tracing::warn!("重置密码后写回配置失败: {e:#}");
    }
    let prefix: String = new_token.chars().take(8).collect();
    state
        .auditor
        .log(
            &format!("api:{}", ctx.token_name),
            AuditAction::ResetToken,
            serde_json::json!({"token_prefix": prefix, "actor_role": ctx.role.as_str()}),
            None,
        )
        .await;
    // 同步刷新 cookie，否则 EventSource（只能携带 cookie）会在旧 token 失效后断流。
    let cookie = session_cookie(&new_token, request_is_https(&headers));
    Response::builder()
        .status(StatusCode::OK)
        .header("Set-Cookie", cookie)
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::json!({"token": new_token}).to_string(),
        ))
        .unwrap()
        .into_response()
}

async fn stats_handler(
    State(state): State<Arc<WebState>>,
) -> Json<crate::node_stats::StatsResponse> {
    Json(crate::node_stats::snapshot(&state.stats).await)
}

async fn config_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let rt = state.control.runtime.read().await.clone();
    Json(serde_json::to_value(rt).unwrap_or_default())
}

async fn protection_modules_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let rt = state.control.runtime.read().await.clone();
    let modules = vec![
        serde_json::json!({
            "id": "syn_flood",
            "name": "SYN Flood 防护",
            "category": "DDoS",
            "description": "基于 SYN 代理 / Cookie 抵御 SYN Flood（默认开启）：\
        仅支持 IPv4；Cookie 校验位 30 位；被挑战源在 30s 内合法连接也会失败，\
        面向真实客户端的高流量服务建议用 SYN Flood 检测 + 限速替代。",
            "enabled": rt.syn_proxy_enabled,
            "stats_key": "syn_flood_blocked",
            "editable_fields": [field_switch("enabled", "启用防护", rt.syn_proxy_enabled)]
        }),
        serde_json::json!({
            "id": "udp_flood",
            "name": "UDP Flood 防护",
            "category": "DDoS",
            "description": "检测并丢弃异常 UDP 泛洪流量。",
            "enabled": rt.udp_flood_enabled,
            "stats_key": "udp_flood_blocked",
            "editable_fields": [field_switch("enabled", "启用防护", rt.udp_flood_enabled)]
        }),
        serde_json::json!({
            "id": "icmp_flood",
            "name": "ICMP Flood 防护",
            "category": "DDoS",
            "description": "检测并丢弃异常 ICMP/ICMPv6 泛洪流量。",
            "enabled": rt.icmp_flood_enabled,
            "stats_key": "icmp_flood_blocked",
            "editable_fields": [field_switch("enabled", "启用防护", rt.icmp_flood_enabled)]
        }),
        serde_json::json!({
            "id": "rate_limit",
            "name": "速率限制 / CC 防护",
            "category": "访问控制",
            "description": "基于令牌桶对每个源 IP 进行速率限制。",
            "enabled": rt.rate_limit.enabled,
            "stats_key": "rate_limited",
            "editable_fields": [
                field_switch("enabled", "启用限速", rt.rate_limit.enabled),
                field_number("threshold", "阈值（包/窗口）", rt.rate_limit.threshold),
                field_number("tick_ms", "窗口 Tick (ms)", rt.rate_limit.tick_ms),
                field_number("decay_num", "衰减分子", rt.rate_limit.decay_num),
                field_number("decay_den", "衰减分母", rt.rate_limit.decay_den),
                field_number("block_duration_s", "封禁时长 (s)", rt.rate_limit.block_duration_s),
                field_switch("dport_grouping", "按目的端口分别计数", rt.rate_limit.dport_grouping)
            ]
        }),
        serde_json::json!({
            "id": "port_rate_limit",
            "name": "按目的端口限速",
            "category": "DDoS",
            "description": "按 协议+目的端口 维度限速，防换源 IP 绕过 per-IP 限速；超限仅丢弃，不加黑名单。",
            "enabled": rt.port_rate_limit.enabled,
            "stats_key": None::<String>,
            "editable_fields": [
                field_switch("enabled", "启用限速", rt.port_rate_limit.enabled),
                field_number("threshold", "阈值（包/窗口）", rt.port_rate_limit.threshold),
                field_number("tick_ms", "窗口大小 (ms)", rt.port_rate_limit.tick_ms)
            ]
        }),
        serde_json::json!({
            "id": "adaptive",
            "name": "自适应黑名单",
            "category": "访问控制",
            "description": "对短时间窗口内多次触发规则的源 IP 自动追加黑名单。",
            "enabled": rt.adaptive.enabled,
            "stats_key": "adaptive_blocked",
            "editable_fields": [
                field_switch("enabled", "启用自适应", rt.adaptive.enabled),
                field_number("threshold", "触发阈值（次）", rt.adaptive.threshold),
                field_number("window_s", "统计窗口 (s)", rt.adaptive.window_s),
                field_number("block_duration_s", "封禁时长 (s)", rt.adaptive.block_duration_s),
                field_readonly(
                    "ignore_modules",
                    "不参与计数的模块",
                    serde_json::json!(rt.adaptive.ignore_modules)
                )
            ]
        }),
        serde_json::json!({
            "id": "l7_scan",
            "name": "L7 指纹扫描",
            "category": "应用层",
            "description": "匹配应用层指纹特征，识别扫描/探测行为。",
            "enabled": rt.l7_scan_enabled,
            "stats_key": "l7_blocked",
            "editable_fields": [field_switch("enabled", "启用 L7 扫描", rt.l7_scan_enabled)]
        }),
        serde_json::json!({
            "id": "geoip",
            "name": "GeoIP 地区封禁",
            "category": "访问控制",
            "description": "根据国家/地区或 ASN 放行或封禁流量。",
            "enabled": rt.geoip_enabled,
            "stats_key": "geoip_blocked",
            "editable_fields": [field_switch("enabled", "启用 GeoIP", rt.geoip_enabled)]
        }),
        serde_json::json!({
            "id": "conn_track",
            "name": "连接跟踪 / CC 防御",
            "category": "智能防御",
            "description": "按源统计未完成握手 SYN 数，超过阈值即 DROP；默认关闭，仅对启用项目生效。",
            "enabled": rt.conn_track_enabled,
            "stats_key": "conn_track_blocked",
            "editable_fields": [
                field_switch("enabled", "启用连接跟踪", rt.conn_track_enabled)
            ]
        }),
        serde_json::json!({
            "id": "tcp_reset",
            "name": "TCP RST 回包",
            "category": "网络层",
            "description": "对丢弃的 TCP 连接回复 RST，加速客户端失败重连。",
            "enabled": rt.tcp_reset_on_drop,
            "stats_key": None::<String>,
            "editable_fields": [field_switch("enabled", "启用 RST 回包", rt.tcp_reset_on_drop)]
        }),
        serde_json::json!({
            "id": "trust_score",
            "name": "Trust Score 信誉引擎",
            "category": "智能防御",
            "description": "IP 双向信誉评估——PASS 加分、DROP 减分，动态调制速率阈值。高信誉 IP 自动放宽限速。",
            "enabled": rt.trust_enabled,
            "stats_key": None::<String>,
            "editable_fields": [field_switch("enabled", "启用 Trust Score", rt.trust_enabled)]
        }),
        serde_json::json!({
            "id": "danger_signal",
            "name": "Danger Signal 危险监测",
            "category": "智能防御",
            "description": "实时监测 CPU/内存/DPS 异常，自动提高全局防御等级（正常→警戒→危险）。",
            "enabled": rt.danger_level > 0,
            "stats_key": None::<String>,
            "editable_fields": [field_readonly("danger_level", "当前等级", serde_json::json!(rt.danger_level))]
        }),
        serde_json::json!({
            "id": "port_acl",
            "name": "端口 ACL",
            "category": "访问控制",
            "description": "基于协议和目的端口的显式 allow/drop 规则。",
            "enabled": !rt.port_acl.is_empty(),
            "stats_key": None::<String>,
            "editable_fields": [
                field_readonly("rules_count", "已配置规则数", serde_json::json!(rt.port_acl.len()))
            ]
        }),
    ];
    Json(serde_json::json!({ "modules": modules }))
}

fn field_switch(id: &str, label: &str, value: bool) -> serde_json::Value {
    serde_json::json!({"id": id, "type": "switch", "label": label, "value": value})
}

fn field_number(id: &str, label: &str, value: u64) -> serde_json::Value {
    serde_json::json!({"id": id, "type": "number", "label": label, "value": value})
}

fn field_readonly(id: &str, label: &str, value: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"id": id, "type": "readonly", "label": label, "value": value})
}

async fn patch_config_handler(
    State(state): State<Arc<WebState>>,
    axum::Extension(ctx): axum::Extension<crate::auth::AuthCtx>,
    Json(patch): Json<RuntimeConfigPatch>,
) -> Result<&'static str, ApiError> {
    // 安全审计 M-2：operator 可以写出"关闭防护"的运行时配置（SYN Proxy / GeoIP /
    // 全局限速…），等于远程拆盾。削弱类改动一律要求 admin。
    if patch_weakens_protection(&patch) && !ctx.role.is_admin() {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "关闭防护模块或放宽限速阈值需要 admin 角色".to_string(),
        ));
    }
    state
        .control
        .patch_runtime(patch, &format!("api:{}", ctx.token_name))
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok("配置已更新")
}

/// 该运行时补丁是否**削弱**了防护：关闭任一模块开关、放宽限速阈值、
/// 或把处置模式改成更宽松的取值。这类改动仅 admin 可提交。
fn patch_weakens_protection(patch: &RuntimeConfigPatch) -> bool {
    let disabled = |v: Option<bool>| matches!(v, Some(false));
    if disabled(patch.rate_limit_enabled)
        || disabled(patch.syn_proxy_enabled)
        || disabled(patch.l7_scan_enabled)
        || disabled(patch.udp_flood_enabled)
        || disabled(patch.icmp_flood_enabled)
        || disabled(patch.geoip_enabled)
        || disabled(patch.tcp_reset_on_drop)
        || disabled(patch.conn_track_enabled)
    {
        return true;
    }
    if patch.rate_limit_block_mode.as_deref() == Some("soft") {
        return true;
    }
    if patch.fragment_policy.as_deref() == Some("pass") {
        return true;
    }
    if let Some(rl) = &patch.rate_limit {
        if rl.threshold > RATE_LIMIT_SAFE_THRESHOLD {
            return true;
        }
    }
    if let Some(prl) = &patch.port_rate_limit {
        if prl.threshold > PORT_RATE_SAFE_THRESHOLD {
            return true;
        }
    }
    false
}

/// 视为"仍在有效防护"的限速阈值上限（超过它才需要 admin）。
const RATE_LIMIT_SAFE_THRESHOLD: u64 = 20_000;
const PORT_RATE_SAFE_THRESHOLD: u64 = 20_000;

async fn reload_config_handler(
    State(state): State<Arc<WebState>>,
) -> Result<&'static str, ApiError> {
    state
        .control
        .reload_config_file()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok("配置已从文件重新加载")
}

pub(crate) fn rule_display_name(rule_id: u16) -> &'static str {
    use xuanarmor_common::rules;
    match rule_id {
        rules::BLACKLIST => "黑名单",
        rules::RATE_LIMIT => "速率限制",
        rules::SYN_FLOOD => "SYN Flood",
        rules::L7_PATTERN => "L7 指纹",
        rules::ADAPTIVE => "自适应",
        rules::API_BLOCK => "手动封禁",
        rules::PORT_ACL => "端口 ACL",
        rules::UDP_FLOOD => "UDP Flood",
        rules::ICMP_FLOOD => "ICMP Flood",
        rules::GEOIP => "GeoIP",
        rules::THREAT_INTEL => "威胁情报",
        rules::PROJECT_POLICY => "防护项目",
        rules::CONN_TRACK => "连接跟踪",
        rules::FRAGMENT => "分片策略",
        rules::PORT_RATE => "端口聚合限速",
        rules::UNKNOWN => "未知",
        _ => "未知",
    }
}

fn block_origin_label(rule_id: u16) -> &'static str {
    use xuanarmor_common::rules;
    match rule_id {
        rules::API_BLOCK => "api",
        rules::ADAPTIVE => "adaptive",
        rules::BLACKLIST => "config",
        rules::GEOIP | rules::THREAT_INTEL | rules::PROJECT_POLICY | rules::PORT_ACL => "policy",
        _ => "data",
    }
}

/// 黑名单列表查询参数（v0.5.4）。
///
/// BLACKLIST 上限 10 万条，历史实现全量返回（最多约 14 MB JSON）+ 前端全量渲染，
/// 极端流量下会把控制台拖死。这里改为服务端过滤 + 分页，默认每页 200 条。
#[derive(Deserialize)]
struct BlacklistQuery {
    #[serde(default = "default_blacklist_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    /// IP 子串过滤
    #[serde(default)]
    q: Option<String>,
    /// 封禁原因（中文标签，与返回的 reason 字段一致）
    #[serde(default)]
    reason: Option<String>,
    /// 来源（api / adaptive / config / policy / data）
    #[serde(default)]
    origin: Option<String>,
}

fn default_blacklist_limit() -> usize {
    200
}

/// 黑名单分页的轻量中间结构：过滤/排序阶段不构造 JSON。
struct BlacklistRow {
    first_seen_ns: u64,
    ip: String,
    reason: u16,
    last_reason: u16,
    expires_ns: u64,
    hits: u32,
}

/// 列出 BLACKLIST map 中仍有效的条目（数据面动态封禁与 API/Hub 封禁）。
///
/// 服务端过滤 + 分页：`{entries, count, total, limit, offset}`。
/// `total` 是过滤后的总条数，`count` 是本次返回条数（保持旧字段兼容）。
async fn list_blacklist_handler(
    State(state): State<Arc<WebState>>,
    Query(q): Query<BlacklistQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let now_ns = crate::time::monotonic_ns();
    let limit = q.limit.clamp(1, 2000);
    let offset = q.offset.min(1_000_000);
    let ip_needle =
        q.q.as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
    let reason_filter = q.reason.as_deref().filter(|s| !s.is_empty());
    let reason_id_filter = reason_filter.and_then(|s| s.parse::<u16>().ok());
    let reason_label_filter = reason_filter.filter(|s| s.parse::<u16>().is_err());
    let origin_filter = q.origin.as_deref().filter(|s| !s.is_empty());

    // 两阶段：先只收集轻量行（IP/原因/时间/命中数）并排序，最后仅为当前页构造 JSON。
    // BLACKLIST 上限 10 万条，旧实现为每条都构造 JSON 后再切片，翻页开销很大。
    let mut rows: Vec<BlacklistRow> = {
        let mut guard = state.control.ebpf.lock().await;
        let blacklist: LruHashMap<_, IpKey, BlockEntry> = guard
            .map_mut("BLACKLIST")
            .ok_or_else(|| api_err(StatusCode::INTERNAL_SERVER_ERROR, "BLACKLIST map not found"))?
            .try_into()
            .map_err(|e: aya::maps::MapError| {
                api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })?;

        let mut rows: Vec<BlacklistRow> = Vec::new();
        for (key, e) in blacklist.iter().flatten() {
            if !(e.blocked_until_ns == xuanarmor_common::BLOCK_PERMANENT
                || e.blocked_until_ns > now_ns)
            {
                continue;
            }
            let ip = format_ip_key(&key);
            if let Some(needle) = &ip_needle {
                if !ip.to_lowercase().contains(needle) {
                    continue;
                }
            }
            let reason = e.block_reason as u16;
            // reason 支持按规则 ID（数字）或中文标签过滤，避免文案调整后外部调用失效。
            if let Some(want_id) = reason_id_filter {
                if reason != want_id {
                    continue;
                }
            } else if let Some(want_label) = reason_label_filter {
                if rule_display_name(reason) != want_label {
                    continue;
                }
            }
            let origin_label = block_origin_label(reason);
            if let Some(want) = origin_filter {
                if origin_label != want {
                    continue;
                }
            }
            rows.push(BlacklistRow {
                first_seen_ns: e.first_seen_ns,
                ip,
                reason,
                last_reason: e.last_reason as u16,
                expires_ns: if e.blocked_until_ns == xuanarmor_common::BLOCK_PERMANENT {
                    0
                } else {
                    e.blocked_until_ns
                },
                hits: e.hit_count,
            });
        }
        rows
    };
    // 按创建时间倒序、同时间按 IP，保证 offset 翻页顺序稳定（LRU map 遍历顺序不稳定）。
    rows.sort_by(|a, b| {
        b.first_seen_ns
            .cmp(&a.first_seen_ns)
            .then_with(|| a.ip.cmp(&b.ip))
    });
    let total = rows.len();
    let matched: Vec<serde_json::Value> = rows
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|r| {
            let reason_label = rule_display_name(r.reason);
            serde_json::json!({
                "ip": r.ip,
                "reason": reason_label,
                "origin": block_origin_label(r.reason),
                // 叠加原因：首次触发后，其它模块（自适应/威胁情报等）再命中的原因。
                "last_reason": if r.last_reason != 0 && r.last_reason != r.reason {
                    rule_display_name(r.last_reason)
                } else {
                    ""
                },
                "created_ns": r.first_seen_ns,
                "expires_ns": r.expires_ns,
                "hits": r.hits,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "entries": matched,
        "count": matched.len(),
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

/// 列出当前白名单 CIDR。
async fn list_whitelist_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let list = state.control.whitelist.lock().await;
    let entries: Vec<serde_json::Value> = list
        .iter()
        .map(|(key, prefix)| {
            let host = crate::ip::format_ip_key(key);
            let single = (*prefix == 32 && key.family() == Some(xuanarmor_common::IpFamily::Ipv4))
                || (*prefix == 128 && key.family() == Some(xuanarmor_common::IpFamily::Ipv6));
            serde_json::json!({
                "cidr": format!("{}/{}", host, prefix),
                "note": if single { "单主机" } else { "" },
            })
        })
        .collect();
    Json(serde_json::json!({
        "entries": entries,
        "count": entries.len(),
    }))
}

async fn block_ip_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<BlockIpReq>,
) -> Result<&'static str, ApiError> {
    state
        .control
        .block_ip(&req.ip, req.duration_s)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok("已封禁")
}

async fn unblock_ip_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<UnblockIpReq>,
) -> Result<&'static str, ApiError> {
    state
        .control
        .unblock_ip(&req.ip)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok("已解封")
}

async fn allow_cidr_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<AllowCidrReq>,
) -> Result<&'static str, ApiError> {
    state
        .control
        .allow_cidr(&req.cidr)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok("已加入白名单")
}

async fn disallow_cidr_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<DisallowCidrReq>,
) -> Result<&'static str, ApiError> {
    state
        .control
        .disallow_cidr(&req.cidr)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok("已移除白名单")
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "default_audit_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    filter: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    action: Option<String>,
    /// 操作者过滤（控制台「全部来源」下拉）
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
}

fn default_audit_limit() -> usize {
    100
}

/// 审计查询单页上限（v0.5.4）：历史实现未 clamp，外部可一次拉满 1 万条。
const MAX_AUDIT_LIMIT: usize = 1000;

#[derive(Deserialize)]
struct SeriesQuery {
    #[serde(default = "default_series_duration")]
    duration_s: u64,
    /// 期望返回的最大点数（0 = 不降采样）；缺省按 duration_s 自动选择。
    #[serde(default)]
    points: Option<usize>,
    /// 增量拉取（v0.5.7）：只返回晚于该 wall-clock 纳秒的时间点。
    ///
    /// 控制台每 3 秒轮询整个窗口会重复传输 99% 的旧数据（1h 窗口 gzip 4KB，其中新增只有 1 个点）。
    /// 带上上次响应里最后一点的 timestamp_ns 即可只取新点；增量模式下服务端不降采样，
    /// 因为降采样后的点无法与增量数据拼接。用 wall-clock ns 是为了让客户端直接复用
    /// 已经拿到的 timestamp_ns，不必自己维护单调时钟换算。
    #[serde(default)]
    since_ns: Option<u64>,
}

#[derive(Deserialize)]
struct RollupQuery {
    /// 回看小时数；缺省 168（7 天），上限 720（30 天）。
    #[serde(default = "default_rollup_hours")]
    hours: u64,
}

fn default_rollup_hours() -> u64 {
    168
}

#[derive(Deserialize)]
struct AttackerSeriesQuery {
    ip: String,
    #[serde(default = "default_series_duration")]
    duration_s: u64,
}

fn default_series_duration() -> u64 {
    3600
}

/// 趋势图默认降采样目标点数（v0.5.4）：
/// 15m 保持 10s 原始粒度（最多 90 点），1h 压到 360 点（10s→10s 仍原始粒度），
/// 24h 压到 720 点（120s 粒度），避免一次返回 8640 点、约 2.5 MB JSON。
fn default_series_points(duration_s: u64) -> usize {
    if duration_s <= 900 {
        0
    } else if duration_s <= 3600 {
        360
    } else {
        720
    }
}

fn max_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// 按时长等分桶降采样时序点（v0.5.4）。
///
/// 累计计数（*_blocked）取桶内最后一个值（单调递增，最后值即累计），
/// 速率字段（pps/dps）取桶内最大值以保留峰值，`has_data` 取桶内任意。
fn downsample_series(
    points: Vec<crate::timeseries::MetricPoint>,
    max_points: usize,
) -> Vec<crate::timeseries::MetricPoint> {
    if max_points == 0 || points.len() <= max_points {
        return points;
    }
    let bucket = points.len().div_ceil(max_points);
    let mut out = Vec::with_capacity(max_points.min(points.len()));
    let mut idx = 0;
    while idx < points.len() {
        let end = (idx + bucket).min(points.len());
        let slice = &points[idx..end];
        let mut acc = slice[slice.len() - 1].clone();
        let (mut pps_max, mut dps_max) = (None, None);
        let mut has_data = false;
        for p in slice {
            pps_max = max_opt(pps_max, p.pps);
            dps_max = max_opt(dps_max, p.dps);
            has_data |= p.has_data;
        }
        acc.pps = pps_max;
        acc.dps = dps_max;
        acc.pps_max = pps_max;
        acc.dps_max = dps_max;
        acc.has_data = has_data;
        out.push(acc);
        idx = end;
    }
    out
}

/// 趋势图用精简数据点：只保留 Dashboard 趋势图实际消费的字段，
/// 去掉 total_*、top_attackers / port_dropped 等冗余 HashMap，
/// 显著降低首屏 payload 大小和前端渲染耗时。
#[derive(Serialize)]
struct TrafficSeriesPoint {
    timestamp: u64,
    blacklist_blocked: u64,
    rate_limited: u64,
    syn_flood_blocked: u64,
    l7_blocked: u64,
    adaptive_blocked: u64,
    udp_flood_blocked: u64,
    icmp_flood_blocked: u64,
    geoip_blocked: u64,
    dps: Option<u64>,
    pps: Option<u64>,
    has_data: bool,
    // v0.5.5：补齐分析页需要但此前没暴露的计数
    port_rate_blocked: u64,
    fragment_blocked: u64,
    conn_track_blocked: u64,
    tcp_rst_sent: u64,
    trust_trusted: u64,
    trust_neutral: u64,
    trust_suspicious: u64,
    trust_malicious: u64,
}

impl From<&crate::timeseries::MetricPoint> for TrafficSeriesPoint {
    fn from(p: &crate::timeseries::MetricPoint) -> Self {
        Self {
            timestamp: p.timestamp,
            blacklist_blocked: p.blacklist_blocked,
            rate_limited: p.rate_limited,
            syn_flood_blocked: p.syn_flood_blocked,
            l7_blocked: p.l7_blocked,
            adaptive_blocked: p.adaptive_blocked,
            udp_flood_blocked: p.udp_flood_blocked,
            icmp_flood_blocked: p.icmp_flood_blocked,
            geoip_blocked: p.geoip_blocked,
            dps: p.dps,
            pps: p.pps,
            has_data: p.has_data,
            port_rate_blocked: p.port_rate_blocked,
            fragment_blocked: p.fragment_blocked,
            conn_track_blocked: p.conn_track_blocked,
            tcp_rst_sent: p.tcp_rst_sent,
            trust_trusted: p.trust_trusted,
            trust_neutral: p.trust_neutral,
            trust_suspicious: p.trust_suspicious,
            trust_malicious: p.trust_malicious,
        }
    }
}

async fn metrics_series_handler(
    State(state): State<Arc<WebState>>,
    Query(q): Query<SeriesQuery>,
) -> Json<serde_json::Value> {
    // duration_s 受窗口容量（8640 点）天然约束，这里只做防御性上限。
    let duration_s = q.duration_s.min(86_400 * 7);
    // wall-clock ns -> 单调秒：内部时间轴是 CLOCK_MONOTONIC。
    let offset_ns = wall_clock_offset_ns();
    let since_mono = q.since_ns.map(|ns| {
        let mono_ns = (ns as i128).saturating_sub(offset_ns).max(0) as u64;
        mono_ns / 1_000_000_000
    });
    let series = match since_mono {
        Some(since) => {
            let window = state.stats.timeseries.read().await.snapshot(duration_s);
            window
                .into_iter()
                .filter(|p| p.timestamp > since)
                .collect::<Vec<_>>()
        }
        None => state.stats.timeseries.read().await.snapshot(duration_s),
    };
    // v0.5.4：按时间范围降采样，避免 24h 视图一次返回 8640 点（约 2.5 MB）。
    // v0.5.7：增量请求不降采样（客户端要把新点拼到已有序列上）。
    let max_points = if q.since_ns.is_some() {
        0
    } else {
        q.points
            .map(|p| p.min(2000))
            .unwrap_or_else(|| default_series_points(duration_s))
    };
    let raw_len = series.len();
    let series = downsample_series(series, max_points);
    // 时序点内部使用单调秒；额外返回 wall-clock 纳秒，前端无需自行换算。
    let slim: Vec<serde_json::Value> = series
        .iter()
        .map(|p| {
            let mut value = serde_json::to_value(TrafficSeriesPoint::from(p)).unwrap_or_default();
            if let Some(obj) = value.as_object_mut() {
                obj.insert(
                    "timestamp_ns".to_string(),
                    serde_json::json!(monotonic_to_wall_ns(
                        p.timestamp.saturating_mul(1_000_000_000),
                        offset_ns
                    )),
                );
            }
            value
        })
        .collect();
    let point_count = slim.len();
    Json(serde_json::json!({
        "series": slim,
        "points": point_count,
        "downsampled": point_count < raw_len,
        // 增量模式下服务端保证不降采样；该字段让客户端明确能否拼接。
        "incremental": q.since_ns.is_some(),
    }))
}

/// 小时级回看（v0.5.5）：7d/30d 窗口由 rollup 桶支撑。
///
/// 返回的计数是窗口内的累计值（从最老的桶开始累加），这样前端仍用
/// “相邻两点相减 = 区间增量”的同一套逻辑，不需要区分两种数据源。
async fn metrics_rollup_handler(
    State(state): State<Arc<WebState>>,
    Query(q): Query<RollupQuery>,
) -> Json<serde_json::Value> {
    let hours = q.hours.clamp(1, 24 * 30);
    let buckets = state.stats.timeseries.read().await.rollup_snapshot(hours);
    let mut acc = [0u64; 12];
    let slim: Vec<serde_json::Value> = buckets
        .iter()
        .map(|b| {
            acc[0] += b.blacklist;
            acc[1] += b.rate_limit;
            acc[2] += b.syn_flood;
            acc[3] += b.l7;
            acc[4] += b.adaptive;
            acc[5] += b.udp_flood;
            acc[6] += b.icmp_flood;
            acc[7] += b.geoip;
            acc[8] += b.port_rate;
            acc[9] += b.fragment;
            acc[10] += b.conn_track;
            acc[11] += b.tcp_rst;
            serde_json::json!({
                "timestamp": b.hour_start,
                // hour_start 已经是 wall-clock 秒，不需要再叠加单调时钟偏移
                "timestamp_ns": b.hour_start.saturating_mul(1_000_000_000),
                "pps": b.passed / 3600,
                "dps": b.dropped / 3600,
                "has_data": b.passed + b.dropped > 0,
                "peak_pps": b.peak_pps,
                "peak_dps": b.peak_dps,
                "blacklist_blocked": acc[0],
                "rate_limited": acc[1],
                "syn_flood_blocked": acc[2],
                "l7_blocked": acc[3],
                "adaptive_blocked": acc[4],
                "udp_flood_blocked": acc[5],
                "icmp_flood_blocked": acc[6],
                "geoip_blocked": acc[7],
                "port_rate_blocked": acc[8],
                "fragment_blocked": acc[9],
                "conn_track_blocked": acc[10],
                "tcp_rst_sent": acc[11],
            })
        })
        .collect();
    Json(serde_json::json!({
        "buckets": slim,
        "hours": hours,
        "count": slim.len(),
    }))
}

async fn list_port_acl_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let rt = state.control.runtime.read().await;
    Json(serde_json::json!({ "items": rt.port_acl }))
}

async fn set_port_acl_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<SetPortAclReq>,
) -> Result<&'static str, ApiError> {
    if req.items.len() > xuanarmor_common::MAX_PORT_ACL {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "too many port_acl entries (max {})",
                xuanarmor_common::MAX_PORT_ACL
            ),
        ));
    }
    state
        .control
        .set_port_acl(req.items)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok("端口 ACL 已更新")
}

async fn list_protection_projects_handler(
    State(state): State<Arc<WebState>>,
) -> Json<serde_json::Value> {
    let rt = state.control.runtime.read().await;
    Json(serde_json::json!({ "projects": rt.protection_projects }))
}

async fn set_protection_projects_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<SetProtectionProjectsReq>,
) -> Result<&'static str, ApiError> {
    if req.projects.len() > 256 {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "too many protection projects (max 256)",
        ));
    }
    state
        .control
        .set_protection_projects(req.projects)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok("防护项目已更新")
}

/// 命名 IP 组（v0.5.8）：名单与项目目标用 `@组名` 引用，避免多处重复维护同一批地址。
async fn list_ip_groups_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let groups = state.control.ip_groups().await;
    Json(serde_json::json!({ "groups": groups }))
}

#[derive(Deserialize)]
struct SetIpGroupsReq {
    groups: Vec<crate::config::IpGroup>,
}

async fn set_ip_groups_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<SetIpGroupsReq>,
) -> Result<&'static str, ApiError> {
    if req.groups.len() > 256 {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "too many ip groups (max 256)",
        ));
    }
    state
        .control
        .set_ip_groups(req.groups)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok("IP 组已更新")
}

async fn list_l7_patterns_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let rt = state.control.runtime.read().await;
    Json(serde_json::json!({ "patterns": rt.l7_scan.patterns }))
}

async fn set_l7_patterns_handler(
    State(state): State<Arc<WebState>>,
    Json(req): Json<SetL7PatternsReq>,
) -> Result<&'static str, ApiError> {
    if req.patterns.len() > xuanarmor_common::MAX_L7_PATTERNS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "too many L7 patterns (max {})",
                xuanarmor_common::MAX_L7_PATTERNS
            ),
        ));
    }
    state
        .control
        .set_l7_patterns(req.patterns)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok("L7 指纹已更新")
}

async fn reload_geoip_handler(
    State(state): State<Arc<WebState>>,
) -> Result<&'static str, ApiError> {
    state
        .control
        .reload_geoip()
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok("GeoIP 已重新加载")
}

/// 威胁情报 feed 列表（v0.5.5）：配置里的 feed + 进程内的最近同步状态。
///
/// 之前只有 POST /sync，控制台无法知道有哪些 feed、上次同步是否成功，
/// 所以名单页的“情报源”只能显示一个数量。
async fn list_threat_intel_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let feeds = state
        .control
        .runtime
        .read()
        .await
        .threat_intel_feeds
        .clone();
    let status = crate::threat_intel::status_snapshot();
    let items: Vec<serde_json::Value> = feeds
        .iter()
        .map(|f| {
            let st = status.get(&f.name);
            serde_json::json!({
                "name": f.name,
                "url": f.url,
                "interval_s": f.interval_s,
                "action": f.action,
                "category": f.category,
                "confidence": f.confidence,
                "last_sync_ns": st.map(|s| s.last_sync_ns).unwrap_or(0),
                "last_added": st.map(|s| s.last_added).unwrap_or(0),
                "last_skipped": st.map(|s| s.last_skipped).unwrap_or(0),
                "last_ok": st.map(|s| s.last_ok).unwrap_or(false),
                "last_error": st.and_then(|s| s.last_error.clone()),
            })
        })
        .collect();
    Json(serde_json::json!({ "items": items, "count": items.len() }))
}

async fn sync_threat_intel_handler(State(state): State<Arc<WebState>>) -> &'static str {
    let feeds = state
        .control
        .runtime
        .read()
        .await
        .threat_intel_feeds
        .clone();
    for feed in feeds {
        let control = state.control.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::threat_intel::sync_feed_now(control, feed).await {
                tracing::warn!("manual threat intel sync failed: {}", e);
            }
        });
    }
    "威胁情报同步已触发"
}

async fn hub_status_handler(State(state): State<Arc<WebState>>) -> Json<serde_json::Value> {
    let cfg = &state.control.hub_config;
    let connected = state
        .control
        .hub_connected
        .load(std::sync::atomic::Ordering::Relaxed);
    let active_url = state
        .control
        .hub_active_url
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let configured = cfg.enabled && !cfg.token.is_empty();
    Json(serde_json::json!({
        "enabled": cfg.enabled,
        "configured": configured,
        "connected": connected,
        "active_url": active_url,
        "node_name": cfg.node_name,
        "urls": cfg.urls,
    }))
}

fn hub_active_url(cfg: &crate::config::HubConfig) -> String {
    cfg.urls
        .first()
        .cloned()
        .unwrap_or_else(|| "http://localhost:9930".to_string())
        .trim_end_matches('/')
        .to_string()
}

async fn hub_proxy(
    state: &WebState,
    path: &str,
    query: Option<&str>,
) -> Result<Response, ApiError> {
    let cfg = &state.control.hub_config;
    if !cfg.enabled || cfg.token.is_empty() {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "hub not configured",
        ));
    }
    let mut url = format!("{}{}", hub_active_url(cfg), path);
    if let Some(q) = query {
        url.push('?');
        url.push_str(q);
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let resp = client
        .get(&url)
        .header("Authorization", format!("Bearer {}", cfg.token))
        .send()
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let status = resp.status();
    let body = resp
        .bytes()
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e.to_string()))?;
    Ok((status, body).into_response())
}

async fn hub_proxy_stats_handler(
    State(state): State<Arc<WebState>>,
    request: Request,
) -> Result<Response, ApiError> {
    hub_proxy(&state, "/api/v1/stats", request.uri().query()).await
}

async fn hub_proxy_nodes_handler(
    State(state): State<Arc<WebState>>,
    request: Request,
) -> Result<Response, ApiError> {
    hub_proxy(&state, "/api/v1/nodes", request.uri().query()).await
}

async fn hub_proxy_policies_handler(
    State(state): State<Arc<WebState>>,
    request: Request,
) -> Result<Response, ApiError> {
    hub_proxy(&state, "/api/v1/policies", request.uri().query()).await
}

async fn audit_handler(
    State(state): State<Arc<WebState>>,
    axum::extract::Query(q): axum::extract::Query<AuditQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let limit = q.limit.clamp(1, MAX_AUDIT_LIMIT);
    let offset = q.offset.min(10_000);
    let entries = state
        .auditor
        .list(10_000)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let filter_text = q.filter.as_deref().map(|s| s.to_lowercase());
    let ip_filter = q.ip.as_deref().map(|s| s.to_lowercase());
    let action_filter = q.action.as_deref().map(|s| s.to_lowercase());
    let actor_filter = q.actor.as_deref().filter(|s| !s.is_empty());

    let filtered: Vec<_> = entries
        .into_iter()
        .filter(|e| {
            if let Some(want) = actor_filter {
                if e.actor != want {
                    return false;
                }
            }
            if let Some(ft) = &filter_text {
                // v0.5.4：搜索范围补上 source_ip，控制台顶部搜索框可搜来源地址。
                let hay = format!(
                    "{} {} {} {} {}",
                    e.timestamp,
                    e.actor,
                    e.source_ip.as_deref().unwrap_or(""),
                    serde_json::to_string(&e.action).unwrap_or_default(),
                    serde_json::to_string(&e.detail).unwrap_or_default()
                )
                .to_lowercase();
                if !hay.contains(ft) {
                    return false;
                }
            }
            if let Some(ip) = &ip_filter {
                let hay = format!(
                    "{} {} {}",
                    e.source_ip.as_deref().unwrap_or(""),
                    e.actor,
                    serde_json::to_string(&e.detail).unwrap_or_default()
                )
                .to_lowercase();
                if !hay.contains(ip) {
                    return false;
                }
            }
            if let Some(action) = &action_filter {
                let a = serde_json::to_value(&e.action)
                    .ok()
                    .and_then(|v| v.as_str().map(|s| s.to_lowercase()))
                    .unwrap_or_default();
                if a != *action {
                    return false;
                }
            }
            if let Some(from) = q.from.as_deref() {
                if e.timestamp.as_str() < from {
                    return false;
                }
            }
            if let Some(to) = q.to.as_deref() {
                if e.timestamp.as_str() > to {
                    return false;
                }
            }
            true
        })
        .collect::<Vec<_>>();

    let total = filtered.len();

    let paged: Vec<_> = filtered
        .into_iter()
        .rev()
        .skip(offset)
        .take(limit)
        .collect();

    Ok(Json(serde_json::json!({
        "entries": paged,
        "count": paged.len(),
        "total": total,
        "limit": limit,
        "offset": offset,
    })))
}

async fn audit_stream_handler(
    State(state): State<Arc<WebState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.auditor.subscribe();
    let stream = BroadcastStream::new(rx).map(|result| match result {
        Ok(entry) => {
            let data = serde_json::to_string(&entry).unwrap_or_default();
            Ok(Event::default().event("audit").data(data))
        }
        Err(_) => Ok(Event::default().event("ping").data("")),
    });
    Sse::new(stream).keep_alive(axum::response::sse::KeepAlive::default())
}

#[derive(Deserialize)]
struct PacketQuery {
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    protocol: Option<u8>,
    /// 动作过滤（API 语义）：1=DROP，2=PASS（兼容旧值 0=DROP）。
    #[serde(default)]
    action: Option<u8>,
    #[serde(default)]
    rule: Option<u16>,
    /// 时间游标：只返回早于该 wall-clock 纳秒的样本（v0.5.4 游标翻页）
    #[serde(default)]
    before_ns: Option<u64>,
    /// 分页偏移（v0.5.4，控制台服务端翻页）
    #[serde(default)]
    offset: usize,
    #[serde(default = "default_packet_limit")]
    limit: usize,
}

fn default_packet_limit() -> usize {
    100
}

/// 查询采样包日志（v0.5.4 支持服务端分页）。
///
/// 采样时间戳来自 eBPF 单调时钟，统一转换为 wall-clock 纳秒后返回。
async fn packets_handler(
    State(state): State<Arc<WebState>>,
    axum::extract::Query(q): axum::extract::Query<PacketQuery>,
) -> Json<serde_json::Value> {
    let limit = q.limit.clamp(1, 1000);
    let offset = q.offset.min(1_000_000);
    // API 语义 1=DROP/2=PASS → eBPF 样本语义 0=DROP/1=PASS。
    let raw_action = q.action.map(|a| if a == 2 { 1u8 } else { 0u8 });
    // before_ns 是 wall-clock 时间戳，样本内部是单调时钟，需要反向换算。
    // wall_clock_offset_ns 为 i128（wall − monotonic），这里做正负保护后再转回 u64。
    let before_monotonic = q.before_ns.map(|wall| {
        let offset = wall_clock_offset_ns();
        let mono = (wall as i128).saturating_sub(offset);
        if mono <= 0 {
            0
        } else {
            mono as u64
        }
    });
    let query = PacketLogQuery {
        ip: q.ip,
        port: q.port,
        protocol: q.protocol,
        action: raw_action,
        rule: q.rule,
        from_ns: None,
        to_ns: None,
        before_ns: before_monotonic,
        offset,
        limit,
    };
    let offset_ns = wall_clock_offset_ns();
    let (packet_log_entries, packet_log_bytes) = state.packet_log.usage();
    let (mut entries, total) = state.packet_log.query_page(&query);
    for e in &mut entries {
        e.timestamp_ns = monotonic_to_wall_ns(e.timestamp_ns, offset_ns);
    }
    Json(serde_json::json!({
        "entries": entries,
        "count": entries.len(),
        "total": total,
        "limit": limit,
        "offset": offset,
        "before_ns": q.before_ns,
        "usage": {
            "entries": packet_log_entries,
            "bytes": packet_log_bytes,
        },
    }))
}

#[derive(Deserialize)]
struct IpDetailQuery {
    ip: String,
}

#[derive(Serialize)]
struct IpPortCount {
    port: u16,
    count: u64,
}

#[derive(Serialize)]
struct IpDetailResponse {
    ip: String,
    blacklisted: bool,
    hit_count: u64,
    trust_score: u32,
    trust_level: u8,
    drop_count: u64,
    pass_count: u64,
    recent_samples: Vec<crate::packet_log::PacketSampleEntry>,
    top_ports: Vec<IpPortCount>,
}

/// 查询指定 IP 的实时状态：黑名单、信誉分、最近采样包、被攻击端口分布。
async fn ip_detail_handler(
    State(state): State<Arc<WebState>>,
    axum::extract::Query(q): axum::extract::Query<IpDetailQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let key = parse_ip(&q.ip).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;

    let (blacklisted, hit_count, trust_score, trust_level) = {
        let mut guard = state.control.ebpf.lock().await;

        let (blacklisted, hit_count) = {
            let blacklist: LruHashMap<_, IpKey, BlockEntry> = guard
                .map_mut("BLACKLIST")
                .ok_or_else(|| api_err(StatusCode::SERVICE_UNAVAILABLE, "BLACKLIST map not found"))?
                .try_into()
                .map_err(|e| {
                    api_err(
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!("BLACKLIST map: {}", e),
                    )
                })?;
            match blacklist.get(&key, 0) {
                Ok(entry) => (true, entry.hit_count as u64),
                Err(_) => (false, 0),
            }
        };

        let (trust_score, trust_level) = match guard.map_mut("TRUST_MAP") {
            Some(m) => match LruHashMap::<_, IpKey, TrustEntry>::try_from(m) {
                Ok(trust_map) => match trust_map.get(&key, 0) {
                    Ok(entry) => ((entry.trust_score / 10).min(100), entry.level),
                    Err(_) => (50, 0),
                },
                Err(e) => {
                    tracing::debug!("failed to open TRUST_MAP: {}", e);
                    (50, 0)
                }
            },
            None => (50, 0),
        };

        (blacklisted, hit_count, trust_score, trust_level)
    };

    let mut samples = state.packet_log.query(&PacketLogQuery {
        ip: Some(q.ip.clone()),
        port: None,
        protocol: None,
        action: None,
        rule: None,
        from_ns: None,
        to_ns: None,
        before_ns: None,
        offset: 0,
        limit: 100,
    });
    let offset_ns = wall_clock_offset_ns();
    for s in &mut samples {
        s.timestamp_ns = monotonic_to_wall_ns(s.timestamp_ns, offset_ns);
    }

    let mut drop_count = 0u64;
    let mut pass_count = 0u64;
    let mut port_counts: HashMap<u16, u64> = HashMap::new();
    for s in &samples {
        if s.action == 1 {
            // 1=DROP（API 语义，见 packet_log::PacketSampleEntry）
            drop_count += 1;
        } else {
            pass_count += 1;
        }
        *port_counts.entry(s.dst_port).or_insert(0) += 1;
    }
    let mut top_ports: Vec<IpPortCount> = port_counts
        .into_iter()
        .map(|(port, count)| IpPortCount { port, count })
        .collect();
    top_ports.sort_by_key(|p| std::cmp::Reverse(p.count));
    top_ports.truncate(10);

    let resp = IpDetailResponse {
        ip: q.ip,
        blacklisted,
        hit_count,
        trust_score,
        trust_level,
        drop_count,
        pass_count,
        recent_samples: samples,
        top_ports,
    };
    Ok(Json(serde_json::to_value(resp).unwrap_or_default()))
}

#[derive(Deserialize)]
struct IpSeriesQuery {
    ip: String,
    #[serde(default = "default_series_duration")]
    duration_s: u64,
}

#[derive(Serialize)]
struct IpSeriesPoint {
    timestamp: u64,
    drop_count: Option<u64>,
    pass_count: Option<u64>,
}

/// 将指定 IP 的采样包日志按 1 分钟桶聚合，用于详情页趋势图。
async fn ip_series_handler(
    State(state): State<Arc<WebState>>,
    axum::extract::Query(q): axum::extract::Query<IpSeriesQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let key = parse_ip(&q.ip).map_err(|e| api_err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let _ = key;

    let duration_s = q.duration_s.clamp(60, 86400);
    let now_ns = crate::time::monotonic_ns();
    let from_ns = now_ns.saturating_sub(duration_s * 1_000_000_000);

    let samples = state.packet_log.query(&PacketLogQuery {
        ip: Some(q.ip.clone()),
        port: None,
        protocol: None,
        action: None,
        rule: None,
        from_ns: Some(from_ns),
        to_ns: None,
        before_ns: None,
        offset: 0,
        limit: 10000,
    });

    // 将 eBPF 单调时钟转换为 wall-clock 秒，与 /api/metrics/series 保持一致。
    let wall_now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i128;
    let mono_now_ns = now_ns as i128;
    let offset_ns = wall_now_ns - mono_now_ns;

    let mut buckets: HashMap<u64, (u64, u64)> = HashMap::new();
    for s in &samples {
        let wall_ts_ns = (s.timestamp_ns as i128 + offset_ns).max(0) as u64;
        let minute = wall_ts_ns / 60_000_000_000;
        let entry = buckets.entry(minute).or_insert((0, 0));
        if s.action == 1 {
            // 1=DROP（API 语义）
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    }

    let start_minute = ((from_ns as i128 + offset_ns).max(0) as u64) / 60_000_000_000;
    let end_minute = (wall_now_ns as u64) / 60_000_000_000;
    let mut points = Vec::with_capacity(((end_minute - start_minute) + 1) as usize);
    for minute in start_minute..=end_minute {
        let ts = minute * 60;
        let (drop_count, pass_count) = match buckets.get(&minute) {
            Some(&(d, p)) => (Some(d), Some(p)),
            None => (None, None),
        };
        points.push(IpSeriesPoint {
            timestamp: ts,
            drop_count,
            pass_count,
        });
    }

    Ok(Json(serde_json::json!({ "ip": q.ip, "series": points })))
}

/// 攻击事件查询参数（v0.5.4：服务端分页 + 过滤）。
#[derive(Deserialize)]
struct AttackEventsQuery {
    #[serde(default = "default_attack_events_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    /// 匹配源 IP / 命中规则名
    #[serde(default)]
    q: Option<String>,
    /// 协议号（6=TCP / 17=UDP / 1=ICMP / 58=ICMPv6）
    #[serde(default)]
    protocol: Option<u8>,
    /// 按「源 IP + 规则」聚合成一条（v0.5.8）：
    /// 同一攻击源反复命中同一规则时不再刷屏，返回 hits/first_seen/ports。
    #[serde(default)]
    aggregate: bool,
    /// 聚合模式下的时间窗口（秒）：只统计最近 N 秒的事件；缺省 = 整个环形窗口。
    #[serde(default)]
    window_s: Option<u64>,
}

fn default_attack_events_limit() -> usize {
    50
}

/// 攻击事件环形缓冲容量：与 `Stats::push_attack_events` 的 1000 条保持一致。
const ATTACK_EVENT_WINDOW: usize = 1000;
/// 攻击事件单页上限（防止一次拉走整个窗口）。
const MAX_ATTACK_EVENT_LIMIT: usize = 200;

/// 返回最近攻击事件（DROP 事件流，v0.5.4 服务端分页）。
///
/// `DropEvent` 是数据面的精简结构（源 IP / 协议 / 规则 / 目的端口），
/// 不含目的 IP、包长等字段；返回体只暴露真实存在的维度，避免前端展示失真。
/// 响应：`{events, count, total, window, truncated}`，`total` 为窗口内过滤后总数。
async fn attack_events_handler(
    State(state): State<Arc<WebState>>,
    axum::extract::Query(q): axum::extract::Query<AttackEventsQuery>,
) -> Json<serde_json::Value> {
    // 单调时钟 → wall-clock 偏移，与 /api/ip-series 的换算方式保持一致。
    let offset_ns = wall_clock_offset_ns();
    let limit = q.limit.clamp(1, MAX_ATTACK_EVENT_LIMIT);
    let offset = q.offset.min(ATTACK_EVENT_WINDOW);
    let needle =
        q.q.as_deref()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());

    // 窗口内事件按「新 → 旧」返回；同时给出全局单调序号，前端可用作稳定 id。
    let window = state.stats.attack_events(ATTACK_EVENT_WINDOW);
    let latest_seq = state.stats.attack_seq();

    // 聚合模式：key = 源 IP + 规则 ID + 协议，统计命中次数与时间跨度
    struct Agg {
        src_ip: String,
        rule_name: &'static str,
        rule_id: u16,
        protocol: u8,
        hits: u64,
        first_ns: u64,
        last_ns: u64,
        seq: u64,
        ports: Vec<u16>,
        /// 该组事件是否都来自黑名单丢弃（v0.5.9）
        rule_id_all_blocked: bool,
    }
    let mut agg: Vec<Agg> = Vec::new();
    let mut agg_index: std::collections::HashMap<(String, u16, u8), usize> =
        std::collections::HashMap::new();

    // 聚合模式的时间下界（wall-clock ns）：window_s 换算成"现在 - N 秒"
    let since_wall_ns: Option<u64> = q.window_s.map(|s| {
        let now_wall = monotonic_to_wall_ns(crate::time::monotonic_ns(), offset_ns);
        now_wall.saturating_sub(s.saturating_mul(1_000_000_000))
    });

    let mut matched: Vec<serde_json::Value> = Vec::new();
    for (i, e) in window.iter().enumerate() {
        let src_ip = match xuanarmor_common::IpFamily::from_u8(e.family) {
            Some(xuanarmor_common::IpFamily::Ipv4) => {
                let octets = [e.src_ip[12], e.src_ip[13], e.src_ip[14], e.src_ip[15]];
                format!("{}.{}.{}.{}", octets[0], octets[1], octets[2], octets[3])
            }
            Some(xuanarmor_common::IpFamily::Ipv6) => {
                crate::ip::format_ip_key(&xuanarmor_common::IpKey::from_ipv6(e.src_ip))
            }
            None => "unknown".to_string(),
        };
        // 归因（v0.5.9）：被黑名单丢弃时回退到原始封禁原因，
        // 否则一次 SYN Flood 之后所有事件都被记成「黑名单」，看不出攻击类型。
        let eff_rule = xuanarmor_common::rules::effective_rule(e.rule_id, e.origin_rule);
        let rule_name = rule_display_name(eff_rule);
        if let Some(proto) = q.protocol {
            if e.protocol != proto {
                continue;
            }
        }
        if let Some(needle) = &needle {
            let hay = format!("{} {} {}", src_ip, rule_name, e.rule_id).to_lowercase();
            if !hay.contains(needle) {
                continue;
            }
        }
        let seq = latest_seq.saturating_sub(i as u64);
        let ts = monotonic_to_wall_ns(e.timestamp_ns, offset_ns);
        if let Some(since) = since_wall_ns {
            if ts < since {
                continue;
            }
        }
        if q.aggregate {
            let key = (src_ip.clone(), eff_rule, e.protocol);
            if let Some(&idx) = agg_index.get(&key) {
                let item = &mut agg[idx];
                item.hits += 1;
                // 窗口是「新 → 旧」，所以首条是 last，末条是 first
                item.first_ns = ts;
                if !item.ports.contains(&e.dst_port) && item.ports.len() < 6 {
                    item.ports.push(e.dst_port);
                }
            } else {
                agg_index.insert(key, agg.len());
                agg.push(Agg {
                    src_ip: src_ip.clone(),
                    rule_name,
                    rule_id: eff_rule,
                    protocol: e.protocol,
                    hits: 1,
                    first_ns: ts,
                    last_ns: ts,
                    seq,
                    ports: vec![e.dst_port],
                    rule_id_all_blocked: e.rule_id == xuanarmor_common::rules::BLACKLIST,
                });
            }
            continue;
        }
        matched.push(serde_json::json!({
            // 全局单调序号：跨页稳定，可作前端列表 key
            "seq": seq,
            "timestamp_ns": ts,
            "src_ip": src_ip,
            "protocol": e.protocol,
            // effective：用于展示的攻击类型；原样字段便于排查
            "rule_id": eff_rule,
            "final_rule_id": e.rule_id,
            "blocked": e.rule_id == xuanarmor_common::rules::BLACKLIST,
            "rule_name": rule_name,
            "dst_port": e.dst_port,
            // Ring Buffer 只上报 DROP 事件
            "action": "DROP",
        }));
    }

    if q.aggregate {
        // 攻击量最大的排前面（v0.5.8）：hits 降序 → 最近命中降序
        agg.sort_by(|a, b| b.hits.cmp(&a.hits).then(b.first_ns.cmp(&a.first_ns)));
        matched = agg
            .into_iter()
            .map(|a| {
                serde_json::json!({
                    "seq": a.seq,
                    "timestamp_ns": a.last_ns,
                    "first_seen_ns": a.first_ns,
                    "last_seen_ns": a.first_ns,
                    "src_ip": a.src_ip,
                    "protocol": a.protocol,
                    "rule_id": a.rule_id,
                    "rule_name": a.rule_name,
                    "hits": a.hits,
                    "blocked": a.rule_id_all_blocked,
                    "dst_ports": a.ports,
                    "dst_port": a.ports.first().copied().unwrap_or(0),
                    "action": "DROP",
                })
            })
            .collect();
    }

    let total = matched.len();
    let events: Vec<serde_json::Value> = matched.into_iter().skip(offset).take(limit).collect();

    Json(serde_json::json!({
        "events": events,
        "count": events.len(),
        "total": total,
        "window": ATTACK_EVENT_WINDOW,
        "truncated": total > offset + events.len(),
        "limit": limit,
        "offset": offset,
    }))
}

async fn attacker_series_handler(
    State(state): State<Arc<WebState>>,
    axum::extract::Query(q): axum::extract::Query<AttackerSeriesQuery>,
) -> Json<serde_json::Value> {
    let series = state.stats.timeseries.read().await.snapshot(q.duration_s);
    let points: Vec<serde_json::Value> = series
        .iter()
        .map(|p| {
            serde_json::json!({
                "timestamp": p.timestamp,
                "count": p.top_attackers.get(&q.ip).copied().unwrap_or(0),
            })
        })
        .collect();
    Json(serde_json::json!({ "ip": q.ip, "series": points }))
}

fn html_bytes(bytes: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::VARY, "accept-encoding")
        .body(Body::from(bytes))
        .unwrap()
}

/// 控制台 SPA 的 gzip 缓存（首次请求时压缩一次，之后复用）。
/// 1.26MB 的 HTML 压缩后约 420KB，明显降低首屏加载与内网带宽占用。
static APP_HTML_GZIP: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// 控制台 HTML 响应：支持 gzip 协商（带 Vary: Accept-Encoding）。
fn app_html_response(headers: &axum::http::HeaderMap) -> Response {
    if accepts_gzip(headers) {
        let gz = APP_HTML_GZIP.get_or_init(|| {
            use std::io::Write;
            let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            if enc.write_all(APP_HTML.as_bytes()).is_err() {
                return Vec::new();
            }
            enc.finish().unwrap_or_default()
        });
        if !gz.is_empty() {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header(header::CONTENT_ENCODING, "gzip")
                .header(header::VARY, "accept-encoding")
                .body(Body::from(gz.clone()))
                .unwrap();
        }
    }
    html_bytes(APP_HTML)
}

/// 控制台入口：嵌入的单文件 Vue 3 SPA（`console/` 构建产物）。
async fn index_handler(headers: axum::http::HeaderMap) -> Response {
    app_html_response(&headers)
}

/// Prometheus 指标路由：渲染逻辑在 node_stats 模块（P2-16 拆分）。
async fn metrics_handler(State(state): State<Arc<WebState>>) -> Response {
    crate::node_stats::prometheus_metrics(&state).await
}
