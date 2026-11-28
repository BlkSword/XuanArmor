use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 默认持续速率（请求/秒/IP）。
const DEFAULT_RATE_PER_S: f64 = 200.0;
/// 单 IP 空闲多久后回收记录。
const IDLE_TTL: Duration = Duration::from_secs(600);
/// 记录表上限，防止大量源 IP 撑爆内存。
const MAX_TRACKED_IPS: usize = 8192;

struct Bucket {
    tokens: f64,
    last: Instant,
}

/// 全局 API 限流（审阅问题 P2-17）。
///
/// 此前只有登录接口做了 5 次/5 分钟的限制，其余 API 完全没有节流：
/// 拿到 Token 的脚本可以无成本把 `/api/stats`、`/api/packets` 打到 CPU 100%，
/// 未认证的请求也会先走完整中间件链。这里按源 IP 做令牌桶，超限返回 429。
///
/// 可用 `XUANARMOR_API_RATE_LIMIT=<req/s>` 调整（`0` 表示关闭）；
/// 突发额度取速率的 2 倍。
pub struct ApiRateLimiter {
    inner: Mutex<HashMap<IpAddr, Bucket>>,
    rate_per_s: f64,
}

impl Default for ApiRateLimiter {
    fn default() -> Self {
        Self::from_env()
    }
}

impl ApiRateLimiter {
    pub fn new(rate_per_s: f64) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            rate_per_s: if rate_per_s.is_finite() && rate_per_s > 0.0 {
                rate_per_s
            } else {
                0.0
            },
        }
    }

    /// 从环境变量构造，非法值回退默认速率。
    pub fn from_env() -> Self {
        match std::env::var("XUANARMOR_API_RATE_LIMIT")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
        {
            Some(rate) => Self::new(rate),
            None => Self::new(DEFAULT_RATE_PER_S),
        }
    }

    fn burst(&self) -> f64 {
        (self.rate_per_s * 2.0).max(1.0)
    }

    /// 是否允许该 IP 的本次请求。
    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> bool {
        // rate<=0 表示关闭限流（XUANARMOR_API_RATE_LIMIT=0）。
        // 必须放在 check_at 而不是 check：否则绕过 check 的内部调用会重新开始限流。
        if self.rate_per_s <= 0.0 {
            return true;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_TRACKED_IPS && !guard.contains_key(&ip) {
            guard.retain(|_, bucket| now.saturating_duration_since(bucket.last) < IDLE_TTL);
            if guard.len() >= MAX_TRACKED_IPS {
                // 仍然满：淘汰最久未使用的记录，保证新 IP 也能被服务。
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.last)
                    .map(|(ip, _)| *ip)
                {
                    guard.remove(&oldest);
                }
            }
        }

        let burst = self.burst();
        let bucket = guard.entry(ip).or_insert(Bucket {
            tokens: burst,
            last: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last);
        if !elapsed.is_zero() {
            bucket.tokens = (bucket.tokens + elapsed.as_secs_f64() * self.rate_per_s).min(burst);
            bucket.last = now;
        }
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// 当前记录表大小（仅测试断言用；生产路径不读，避免 clippy dead_code）。
    #[cfg(test)]
    pub fn tracked_ips(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn allows_burst_then_rejects() {
        let limiter = ApiRateLimiter::new(1.0); // 突发额度 = 2
        let now = Instant::now();
        assert!(limiter.check_at(ip(1), now));
        assert!(limiter.check_at(ip(1), now));
        assert!(!limiter.check_at(ip(1), now), "突发额度用尽后必须 429");
    }

    #[test]
    fn refills_over_time() {
        let limiter = ApiRateLimiter::new(10.0); // 突发额度 = 20
        let start = Instant::now();
        for _ in 0..20 {
            assert!(limiter.check_at(ip(1), start));
        }
        assert!(!limiter.check_at(ip(1), start));
        // 100ms 后按 10 req/s 回填 1 个令牌
        assert!(limiter.check_at(ip(1), start + Duration::from_millis(100)));
        assert!(!limiter.check_at(ip(1), start + Duration::from_millis(100)));
    }

    #[test]
    fn per_ip_limits_are_isolated() {
        let limiter = ApiRateLimiter::new(1.0);
        let now = Instant::now();
        assert!(limiter.check_at(ip(1), now));
        assert!(limiter.check_at(ip(1), now));
        assert!(!limiter.check_at(ip(1), now));
        assert!(limiter.check_at(ip(2), now), "不同源 IP 互不影响");
    }

    #[test]
    fn zero_rate_disables_limiting() {
        let limiter = ApiRateLimiter::new(0.0);
        let now = Instant::now();
        for _ in 0..1000 {
            assert!(limiter.check_at(ip(1), now));
        }
    }

    #[test]
    fn tracked_table_is_bounded() {
        let limiter = ApiRateLimiter::new(1.0);
        let now = Instant::now();
        for n in 0..=(MAX_TRACKED_IPS as u32) {
            let octets = n.to_be_bytes();
            let addr = IpAddr::from([10, octets[1], octets[2], octets[3]]);
            let _ = limiter.check_at(addr, now);
        }
        assert!(
            limiter.tracked_ips() <= MAX_TRACKED_IPS,
            "记录表必须有界，实际 {}",
            limiter.tracked_ips()
        );
    }
}
