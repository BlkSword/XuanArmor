use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// 最大允许连续失败次数。
const MAX_ATTEMPTS: usize = 5;
/// 内存中的 IP 记录上限：超过后清理已过期/无锁定的记录，避免大量源 IP 撑大 HashMap。
const MAX_TRACKED_IPS: usize = 4096;
/// 失败计数窗口时长。
const WINDOW: Duration = Duration::from_secs(60);
/// 触发锁定后的封禁时长。
const LOCKOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
struct AttemptEntry {
    attempts: Vec<Instant>,
    locked_until: Option<Instant>,
}

/// 登录接口暴力破解防护：按源 IP 统计失败次数并临时锁定。
#[derive(Debug)]
pub struct LoginLimiter {
    inner: Mutex<HashMap<IpAddr, AttemptEntry>>,
    /// 该实例的失败阈值/锁定窗口（默认 5 次 / 5 分钟）。
    max_attempts: usize,
    lockout: Duration,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_attempts: MAX_ATTEMPTS,
            lockout: LOCKOUT,
        }
    }
}

impl LoginLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// 自定义阈值的限流器：用于「反向代理后面的真实对端 IP」这种粗粒度兜底
    /// （阈值更大，只拦截真正的暴力破解，避免一个攻击者把整个控制台锁死）。
    pub fn with_limits(max_attempts: usize, lockout: Duration) -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            max_attempts,
            lockout,
        }
    }

    /// 检查该 IP 当前是否允许尝试登录。
    /// 若已被锁定或本次失败后将达到阈值，返回错误信息。
    /// 清理过期条目，保持记录表有界（在 check/record_failure 入口调用）。
    fn prune(&self, guard: &mut HashMap<IpAddr, AttemptEntry>, now: Instant) {
        if guard.len() <= MAX_TRACKED_IPS {
            return;
        }
        guard.retain(|_, entry| {
            let locked = entry.locked_until.map(|until| until > now).unwrap_or(false);
            locked
                || entry
                    .attempts
                    .iter()
                    .any(|t| now.duration_since(*t) < WINDOW)
        });
    }

    pub fn check(&self, ip: IpAddr) -> Result<(), &'static str> {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap();
        self.prune(&mut guard, now);
        let entry = guard.entry(ip).or_insert_with(|| AttemptEntry {
            attempts: Vec::new(),
            locked_until: None,
        });

        // 清除过期失败记录
        entry.attempts.retain(|t| now.duration_since(*t) < WINDOW);

        // 检查是否仍处于锁定状态
        if let Some(locked_until) = entry.locked_until {
            if now < locked_until {
                return Err("too many failed login attempts, please try again later");
            }
            // 锁定已过期，自动解锁
            entry.locked_until = None;
        }

        // 如果当前失败次数已达上限，立即锁定并拒绝
        if entry.attempts.len() >= self.max_attempts.max(1) {
            entry.locked_until = Some(now + self.lockout);
            return Err("too many failed login attempts, please try again later");
        }

        Ok(())
    }

    /// 记录一次失败的登录尝试。
    pub fn record_failure(&self, ip: IpAddr) {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap();
        self.prune(&mut guard, now);
        let entry = guard.entry(ip).or_insert_with(|| AttemptEntry {
            attempts: Vec::new(),
            locked_until: None,
        });
        entry.attempts.retain(|t| now.duration_since(*t) < WINDOW);
        entry.attempts.push(now);
        if entry.attempts.len() >= MAX_ATTEMPTS {
            entry.locked_until = Some(now + LOCKOUT);
        }
    }

    /// 记录一次成功的登录，清除该 IP 的失败记录。
    pub fn record_success(&self, ip: IpAddr) {
        let mut guard = self.inner.lock().unwrap();
        guard.remove(&ip);
    }
}
