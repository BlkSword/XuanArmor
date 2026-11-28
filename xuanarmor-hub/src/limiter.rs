use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};

const NS_PER_S: u64 = 1_000_000_000;
/// 清理过期桶的扫描间隔。
const SWEEP_INTERVAL_NS: u64 = 60 * NS_PER_S;
/// 空闲超过该时长的桶会被回收（默认 10 分钟）。
const DEFAULT_IDLE_TTL_NS: u64 = 600 * NS_PER_S;
/// 全局桶数量上限：达到上限后先清理过期桶，仍超限则淘汰最久未使用的桶。
const DEFAULT_MAX_BUCKETS: usize = 65_536;

/// 单个限流桶：令牌数 + 上次补充时间（refill 锚点）+ 最近访问时间（淘汰依据）。
struct Bucket {
    tokens: AtomicU64,
    last: AtomicU64,
    seen: AtomicU64,
}

/// 令牌桶限流器（按 key 分桶）。
///
/// key 必须由调用方从**不可伪造**的维度构造：认证后的节点名，或客户端源 IP。
/// 旧实现直接拿请求体里的 `node_name` 当 key（审阅问题 P1-4），
/// master token 下每次换个名字就是一个新桶，限流形同虚设；
/// 且 `buckets` 只增不减，长时间运行内存单调增长。
pub struct RateLimiter {
    buckets: DashMap<String, Bucket>,
    rate_per_s: u64,
    burst: u64,
    idle_ttl_ns: u64,
    max_buckets: usize,
    last_sweep_ns: AtomicU64,
}

impl RateLimiter {
    pub fn new(rate_per_s: u64, burst: u64) -> Self {
        Self::with_limits(rate_per_s, burst, DEFAULT_IDLE_TTL_NS, DEFAULT_MAX_BUCKETS)
    }

    /// 可调参数的构造器（测试用：缩小 TTL / 容量，让淘汰逻辑可被覆盖）。
    pub fn with_limits(rate_per_s: u64, burst: u64, idle_ttl_ns: u64, max_buckets: usize) -> Self {
        Self {
            buckets: DashMap::new(),
            rate_per_s: rate_per_s.max(1),
            burst: burst.max(1),
            idle_ttl_ns: idle_ttl_ns.max(1),
            max_buckets: max_buckets.max(1),
            last_sweep_ns: AtomicU64::new(0),
        }
    }

    /// 当前桶数量（仅测试断言用；生产路径不读，避免 clippy dead_code）。
    #[cfg(test)]
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// 主动清理空闲桶，返回清理数量。
    pub fn sweep(&self, now_ns: u64) -> usize {
        let before = self.buckets.len();
        self.buckets.retain(|_, bucket| {
            now_ns.saturating_sub(bucket.seen.load(Ordering::Relaxed)) < self.idle_ttl_ns
        });
        before - self.buckets.len()
    }

    /// 达到容量上限时淘汰最久未使用的桶。O(n) 扫描只在极端情况下发生。
    fn evict_oldest(&self) {
        let oldest = self
            .buckets
            .iter()
            .min_by_key(|entry| entry.value().seen.load(Ordering::Relaxed))
            .map(|entry| entry.key().clone());
        if let Some(key) = oldest {
            self.buckets.remove(&key);
        }
    }

    fn maybe_sweep(&self, now_ns: u64) {
        let last = self.last_sweep_ns.load(Ordering::Relaxed);
        if now_ns.saturating_sub(last) < SWEEP_INTERVAL_NS {
            return;
        }
        // 只有一个线程能推进扫描时间，避免每个请求都遍历整张表。
        if self
            .last_sweep_ns
            .compare_exchange(last, now_ns, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            self.sweep(now_ns);
        }
    }

    // clippy 1.99 起 `Atomic::fetch_update` 被标记 deprecated（新名字 try_update）。
    // 为兼容项目锁定的工具链继续用旧方法，并在函数级放行该 lint。
    #[allow(deprecated)]
    pub fn check(&self, key: &str, now_ns: u64) -> bool {
        self.maybe_sweep(now_ns);
        if self.buckets.len() >= self.max_buckets && !self.buckets.contains_key(key) {
            // 先尝试回收空闲桶；没有可回收的再淘汰最久未使用的桶，保证新 key 可被服务。
            let removed = self.sweep(now_ns);
            if removed == 0 && self.buckets.len() >= self.max_buckets {
                self.evict_oldest();
            }
        }

        let entry = self
            .buckets
            .entry(key.to_string())
            .or_insert_with(|| Bucket {
                tokens: AtomicU64::new(self.burst),
                last: AtomicU64::new(now_ns),
                seen: AtomicU64::new(now_ns),
            });

        let bucket = entry.value();
        let last_ns = bucket.last.load(Ordering::Relaxed);
        let elapsed_ns = now_ns.saturating_sub(last_ns);
        if elapsed_ns > 0 {
            // 按纳秒精确回填，且只在真正回填时更新 last：
            // 旧实现每次请求都重置 last 且按整秒取模，请求间隔 <1s 时永远不补充 token。
            let added = ((elapsed_ns as u128 * self.rate_per_s as u128) / NS_PER_S as u128) as u64;
            if added > 0 {
                let current = bucket.tokens.load(Ordering::Relaxed);
                bucket.tokens.store(
                    current.saturating_add(added).min(self.burst),
                    Ordering::Relaxed,
                );
                bucket.last.store(now_ns, Ordering::Relaxed);
            }
        }
        bucket.seen.store(now_ns, Ordering::Relaxed);

        bucket
            .tokens
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                if current > 0 {
                    Some(current - 1)
                } else {
                    None
                }
            })
            .is_ok()
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(100, 200)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumes_burst_then_rejects() {
        let limiter = RateLimiter::new(1, 3);
        assert!(limiter.check("node-a", 0));
        assert!(limiter.check("node-a", 0));
        assert!(limiter.check("node-a", 0));
        assert!(!limiter.check("node-a", 0), "突发额度用尽后应拒绝");
    }

    #[test]
    fn refills_at_sub_second_granularity() {
        let limiter = RateLimiter::new(10, 1);
        assert!(limiter.check("node-a", 0));
        assert!(!limiter.check("node-a", 0));
        // 100ms 应补 1 个令牌（旧实现按整秒取模，间隔 <1s 永远不补）。
        assert!(limiter.check("node-a", 100_000_000));
        assert!(!limiter.check("node-a", 100_000_000));
    }

    #[test]
    fn refill_is_capped_at_burst() {
        let limiter = RateLimiter::new(1000, 2);
        assert!(limiter.check("node-a", 0));
        // 闲 10 秒后最多回填到 burst=2，而不是 10000 个。
        assert!(limiter.check("node-a", 10 * NS_PER_S));
        assert!(limiter.check("node-a", 10 * NS_PER_S));
        assert!(!limiter.check("node-a", 10 * NS_PER_S));
    }

    #[test]
    fn keys_are_isolated() {
        let limiter = RateLimiter::new(1, 1);
        assert!(limiter.check("node-a", 0));
        assert!(limiter.check("node-b", 0), "不同 key 的桶必须相互独立");
        assert!(!limiter.check("node-a", 0));
    }

    #[test]
    fn idle_buckets_are_swept() {
        let limiter = RateLimiter::with_limits(10, 10, 60 * NS_PER_S, 1024);
        for i in 0..100 {
            assert!(limiter.check(&format!("ip:10.0.0.{i}"), 0));
        }
        assert_eq!(limiter.bucket_count(), 100);
        // 超过空闲 TTL 后主动清理，内存不随历史 key 单调增长。
        let removed = limiter.sweep(61 * NS_PER_S);
        assert_eq!(removed, 100);
        assert_eq!(limiter.bucket_count(), 0);
    }

    #[test]
    fn capacity_is_bounded_by_eviction() {
        let limiter = RateLimiter::with_limits(10, 10, 3600 * NS_PER_S, 8);
        for i in 0..8 {
            assert!(limiter.check(&format!("ip:10.0.0.{i}"), i as u64));
        }
        assert_eq!(limiter.bucket_count(), 8);
        // 容量满且没有过期桶：淘汰最久未使用的桶，桶数不越界。
        assert!(limiter.check("ip:10.0.0.99", 8));
        assert_eq!(limiter.bucket_count(), 8);
        assert!(
            !limiter.buckets.contains_key("ip:10.0.0.0"),
            "最久未使用的桶应被淘汰"
        );
        assert!(limiter.buckets.contains_key("ip:10.0.0.99"));
    }

    #[test]
    fn automatic_sweep_keeps_table_bounded() {
        let limiter = RateLimiter::with_limits(10, 10, 30 * NS_PER_S, 1024);
        assert!(limiter.check("ip:10.0.0.1", 0));
        // 首次调用会推进扫描时间；1 分钟后新 key 触发自动清理，旧桶被回收。
        assert!(limiter.check("ip:10.0.0.2", 60 * NS_PER_S));
        assert!(!limiter.buckets.contains_key("ip:10.0.0.1"));
    }
}
