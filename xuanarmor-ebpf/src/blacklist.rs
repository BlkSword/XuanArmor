use crate::maps::{BLACKLIST, CONFIG, GLOBAL_STATS, TRUST_MAP};
use xuanarmor_common::pure::merge_block_entry;
use xuanarmor_common::{IpKey, TrustEntry, BLOCK_PERMANENT, TRUST_DEFAULT, TRUST_MIN};

/// 新增黑名单时递增全局代数，供用户态即时同步。
#[inline(always)]
fn bump_blacklist_gen() {
    unsafe {
        if let Some(stats) = GLOBAL_STATS.get_ptr_mut(0) {
            (*stats).blacklist_gen = (*stats).blacklist_gen.wrapping_add(1);
        }
    }
}

/// 命中已有黑名单、更新 hit_count 时递增，供用户态降频持久化。
#[inline(always)]
fn bump_blacklist_hit_gen() {
    unsafe {
        if let Some(stats) = GLOBAL_STATS.get_ptr_mut(0) {
            (*stats).blacklist_hit_gen = (*stats).blacklist_hit_gen.wrapping_add(1);
        }
    }
}

/// 黑名单查询：命中返回该条目的**封禁原因**（rule id），未命中返回 None。
///
/// 返回原因而不是 bool，是为了让 DropEvent 能带上 origin_rule，
/// 控制台归因时不被“被黑名单丢”这一层覆盖（v0.5.9）。
pub fn is_blacklisted(src: &IpKey, now_ns: u64) -> Option<u8> {
    match unsafe { BLACKLIST.get(src) } {
        Some(entry) => {
            // BLOCK_PERMANENT 表示永久封禁
            if entry.blocked_until_ns == BLOCK_PERMANENT || entry.blocked_until_ns > now_ns {
                // 命中黑名单时按 1/16 采样写 hit_count，攻击期避免每包写 BLACKLIST。
                // 采样命中时一次性补 16，近似保持计数；Top 攻击源由主流程维护。
                let mut due = true;
                let mut sampled = false;
                unsafe {
                    if let Some(stats) = GLOBAL_STATS.get_ptr_mut(0) {
                        sampled = true;
                        (*stats).blacklist_hit_sample =
                            (*stats).blacklist_hit_sample.wrapping_add(1);
                        due = (*stats).blacklist_hit_sample & 0xf == 0;
                    }
                }
                if due {
                    let mut updated = *entry;
                    updated.hit_count =
                        updated
                            .hit_count
                            .saturating_add(if sampled { 16 } else { 1 });
                    let _ = BLACKLIST.insert(src, &updated, 0);
                    bump_blacklist_hit_gen();
                }
                return Some(entry.block_reason);
            }
        }
        None => return None,
    }

    // 已过期，从黑名单中移除；同时将 Trust Score 重置为默认中性值
    let _ = BLACKLIST.remove(src);
    reset_trust(src);
    None
}

/// 将源 IP 加入黑名单。同时将 Trust Score 强制归零，
/// 防止攻击者先积累信任再发起攻击的「信誉洗白」行为。
///
/// 已有有效条目时**保留首次触发原因**，只把新原因记到 `last_reason`，
/// 并取两者中更晚的到期时间 —— 否则后触发的模块（如自适应）会覆盖掉
/// 真正的触发源（速率限制/SYN Flood 等），控制台就查不到根因。
pub fn add_to_blacklist(src: &IpKey, now_ns: u64, block_duration_s: u64, reason: u8) {
    let new_until_ns = if block_duration_s == 0 {
        BLOCK_PERMANENT
    } else {
        let block_ns = if block_duration_s > u64::MAX / 1_000_000_000 {
            u64::MAX
        } else {
            block_duration_s * 1_000_000_000
        };
        now_ns.saturating_add(block_ns)
    };

    let entry = merge_block_entry(
        unsafe { BLACKLIST.get(src) }.copied(),
        now_ns,
        new_until_ns,
        reason,
        false,
    );

    let _ = BLACKLIST.insert(src, &entry, 0);
    bump_blacklist_gen();

    // Trust Score 归零：一旦被判定为攻击源，之前积累的信任全部作废。
    // Trust Score 关闭时 TRUST_MAP 不参与判定，跳过写入（加黑本身已生效）。
    if trust_enabled() {
        let trust_entry = TrustEntry {
            trust_score: TRUST_MIN,
            last_update_ns: now_ns,
            ..TrustEntry::default()
        };
        let _ = TRUST_MAP.insert(src, &trust_entry, 0);
    }
}

/// Trust Score 是否启用（读 CONFIG；仅在加黑/过期等低频路径调用）。
#[inline(always)]
fn trust_enabled() -> bool {
    match CONFIG.get(0) {
        Some(c) => c.trust_enabled != 0,
        None => false,
    }
}

/// 黑名单过期后，将 Trust Score 重置回默认中性值（给予重新观察的机会）。
#[inline(always)]
fn reset_trust(src: &IpKey) {
    if !trust_enabled() {
        return;
    }
    let entry = TrustEntry {
        trust_score: TRUST_DEFAULT,
        ..TrustEntry::default()
    };
    let _ = TRUST_MAP.insert(src, &entry, 0);
}
