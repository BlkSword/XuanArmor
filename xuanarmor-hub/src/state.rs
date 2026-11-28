use crate::{
    audit::HubAuditor, auth::HubAuth, limiter::RateLimiter, registry::NodeRegistry, store::Store,
};
use std::sync::Arc;

pub struct AppState {
    pub store: Arc<Store>,
    pub registry: Arc<NodeRegistry>,
    pub auth: HubAuth,
    pub rate_limiter: RateLimiter,
    /// 审计落盘（P1-5）；`--no-audit` 时只有 tracing。
    pub auditor: Arc<HubAuditor>,
    /// `get_rules` 读审计去重：同一 actor 每小时最多落一条链记录。
    /// 节点默认每 `sync_rules_interval_s` 拉一次规则包，逐次落盘会把审计文件刷爆。
    pub rules_read_audit: dashmap::DashMap<String, u64>,
    pub started_at: std::time::Instant,
    pub node_timeout_ns: u64,
}
