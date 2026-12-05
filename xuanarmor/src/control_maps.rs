//! eBPF map 同步辅助函数（从 control.rs 拆出，缓解单文件过大：审阅问题 P2-16）。
//!
//! 这里只放「把配置写进 BPF map」的纯数据面同步逻辑：L7 指纹、防护项目、
//! 白名单、GeoIP LPM Trie。ControlState 的生命周期、锁与热加载仍在 control.rs。

use anyhow::Context;
use aya::{
    maps::{lpm_trie::Key as LpmKey, Array, HashMap as LruHashMap, LpmTrie},
    Ebpf,
};
use std::collections::HashSet;
use tracing::{info, warn};
use xuanarmor_common::{
    project_action, project_modules, rules, BlockEntry, GeoIpKeyV4, GeoIpKeyV6, IpFamily, IpKey,
    L7Pattern, PortAclEntry, ProjectPolicy, ProjectPolicyKey, RuntimeConfig, WhitelistKeyV4,
    WhitelistKeyV6, BLOCK_PERMANENT,
};

use crate::config::{Config, PortAclItem, ProtectionProject};
use crate::ip::{format_ip_key, parse_cidr, parse_ip_or_cidr};

pub(crate) fn init_l7_patterns_map(
    ebpf: &mut Ebpf,
    pattern_cfgs: &[crate::config::L7PatternConfig],
) -> anyhow::Result<()> {
    let mut patterns: Array<_, L7Pattern> = ebpf
        .map_mut("L7_PATTERNS")
        .context("L7_PATTERNS map not found")?
        .try_into()?;

    // 先清空旧模式
    for i in 0..xuanarmor_common::MAX_L7_PATTERNS as u32 {
        let _ = patterns.set(i, xuanarmor_common::L7Pattern::default(), 0);
    }

    for (i, pat_cfg) in pattern_cfgs
        .iter()
        .enumerate()
        .take(xuanarmor_common::MAX_L7_PATTERNS)
    {
        let pattern_bytes = pat_cfg.pattern.as_bytes();
        if pattern_bytes.len() > 8 {
            anyhow::bail!("L7 pattern {} exceeds 8 bytes", i);
        }

        let mut sig = [0u8; 8];
        let mut mask = [0u8; 8];

        if let Some(mask_str) = &pat_cfg.mask {
            let mask_bytes = mask_str.as_bytes();
            if mask_bytes.len() != pattern_bytes.len() {
                anyhow::bail!("L7 pattern {} mask length mismatch", i);
            }
            sig[..pattern_bytes.len()].copy_from_slice(pattern_bytes);
            mask[..mask_bytes.len()].copy_from_slice(mask_bytes);
        } else {
            sig[..pattern_bytes.len()].copy_from_slice(pattern_bytes);
            mask[..pattern_bytes.len()].fill(0xff);
        }

        patterns.set(
            i as u32,
            xuanarmor_common::L7Pattern {
                signature: u64::from_le_bytes(sig),
                mask: u64::from_le_bytes(mask),
                length: pattern_bytes.len() as u8,
                action: 0, // DROP
                padding: [0; 6],
            },
            0,
        )?;
    }

    // 同步实际模式条数到 CONFIG map，数据面据此跳过空表循环
    sync_config_count(ebpf, |cfg| {
        cfg.l7_pattern_count =
            (pattern_cfgs.len() as u8).min(xuanarmor_common::MAX_L7_PATTERNS as u8);
    })?;

    Ok(())
}

/// 在 CONFIG map 上应用计数同步闭包。
fn sync_config_count(ebpf: &mut Ebpf, f: impl FnOnce(&mut RuntimeConfig)) -> anyhow::Result<()> {
    let mut config_array: Array<_, RuntimeConfig> = ebpf
        .map_mut("CONFIG")
        .context("CONFIG map not found")?
        .try_into()?;
    if let Ok(mut cfg) = config_array.get(&0, 0) {
        f(&mut cfg);
        let _ = config_array.set(0, cfg, 0);
    }
    Ok(())
}

pub(crate) fn init_port_acl_map(ebpf: &mut Ebpf, items: &[PortAclItem]) -> anyhow::Result<()> {
    let mut port_acl: Array<_, PortAclEntry> = ebpf
        .map_mut("PORT_ACL")
        .context("PORT_ACL map not found")?
        .try_into()?;

    // 清空全部 PORT_ACL 槽位
    for i in 0..xuanarmor_common::MAX_PORT_ACL as u32 {
        let _ = port_acl.set(i, PortAclEntry::default(), 0);
    }

    for (i, item) in items.iter().enumerate() {
        if i >= xuanarmor_common::MAX_PORT_ACL {
            anyhow::bail!(
                "too many port_acl entries (max {})",
                xuanarmor_common::MAX_PORT_ACL
            );
        }
        let entry = item
            .to_entry()
            .with_context(|| format!("invalid port_acl entry {}", i))?;
        port_acl.set(i as u32, entry, 0)?;
    }

    // 同步实际规则条数到 CONFIG map，数据面据此跳过空表循环
    sync_config_count(ebpf, |cfg| {
        cfg.port_acl_count = (items.len() as u8).min(xuanarmor_common::MAX_PORT_ACL as u8);
    })?;

    Ok(())
}

pub(crate) fn init_protection_projects_map(
    ebpf: &mut Ebpf,
    projects: &[ProtectionProject],
    groups: &[crate::config::IpGroup],
) -> anyhow::Result<()> {
    const MAX_ENTRIES: usize = 8192;

    // 先在内存中完成全部展开与校验，确认不超容量后再清空/写入 map，
    // 避免中途出错把旧策略清掉却只写入一部分新策略。
    let mut entries: Vec<(ProjectPolicyKey, ProjectPolicy)> = Vec::new();
    for (i, proj) in projects.iter().enumerate() {
        // 停用的项目不写进 map：列表里保留配置，数据面不生效。
        if !proj.enabled {
            continue;
        }
        let protocol = match proj.protocol.to_lowercase().as_str() {
            "any" => 0u8,
            "tcp" => 6u8,
            "udp" => 17u8,
            "icmp" => 1u8,
            "icmpv6" => 58u8,
            _ => anyhow::bail!(
                "protection_projects[{}]: invalid protocol '{}'",
                i,
                proj.protocol
            ),
        };
        let dport: u16 = if proj.dport == "any" {
            0
        } else {
            proj.dport
                .parse()
                .with_context(|| format!("protection_projects[{}]: invalid dport", i))?
        };
        let action = match proj.action.to_lowercase().as_str() {
            "pass" => project_action::PASS,
            "drop" => project_action::DROP,
            "defend" => project_action::DEFEND,
            _ => anyhow::bail!(
                "protection_projects[{}]: invalid action '{}'",
                i,
                proj.action
            ),
        };

        // enabled_modules → 位图；未配置时用全开哨兵，保持旧 DEFEND 行为。
        let mut flags: u16 = 0;
        for m in &proj.enabled_modules {
            let bit = match m.as_str() {
                "syn_flood" => Some(project_modules::SYN_FLOOD),
                "udp_flood" => Some(project_modules::UDP_FLOOD),
                "icmp_flood" => Some(project_modules::ICMP_FLOOD),
                "rate_limit" => Some(project_modules::RATE_LIMIT),
                "adaptive" => Some(project_modules::ADAPTIVE),
                "l7_scan" => Some(project_modules::L7_SCAN),
                "geoip" => Some(project_modules::GEOIP),
                "tcp_reset" => Some(project_modules::TCP_RESET),
                "port_acl" => Some(project_modules::PORT_ACL),
                "conn_track" => Some(project_modules::CONN_TRACK),
                // 兼容旧前端/旧配置：syn_proxy 实际指 SYN Flood 模块
                "syn_proxy" => Some(project_modules::SYN_FLOOD),
                _ => None,
            };
            match bit {
                Some(b) => flags |= b,
                None => {
                    // 此前静默忽略，"勾了模块却不生效"很难发现。
                    warn!(
                        "protection project '{}': unknown module '{}' ignored (valid: syn_flood/udp_flood/icmp_flood/rate_limit/l7_scan/geoip/conn_track)",
                        proj.name, m
                    );
                }
            }
        }

        // v0.5.8：目标里的 `@组名` 先展开成组内地址（与名单共用同一套 IP 组）
        let proj_targets = crate::config::expand_group_refs(&proj.target_ips, groups);
        // v0.5.8：「所有目标」项目 —— target_ips 为空，或显式写成 "*" / "any"。
        // 数据面用 addr=0 作为通配键（优先级低于任何精确目标）。
        let wildcard = proj_targets.is_empty()
            || proj_targets
                .iter()
                .any(|t| matches!(t.trim(), "*" | "any" | "0.0.0.0/0"));
        if wildcard {
            if entries.len() + 1 > MAX_ENTRIES {
                anyhow::bail!(
                    "protection projects exceed PROJECT_POLICY map capacity ({} entries)",
                    MAX_ENTRIES
                );
            }
            entries.push((
                ProjectPolicyKey {
                    addr: 0,
                    // 与精确分支一致：key 里的端口必须是网络字节序，
                    // 否则数据面用 dport.to_be() 查找永远匹配不上。
                    dport: dport.to_be(),
                    protocol,
                    padding: 0,
                },
                ProjectPolicy {
                    action,
                    flags,
                    padding: [0; 5],
                },
            ));
        }

        for ip in &proj_targets {
            let (key, prefix) = if let Ok(k) = crate::ip::parse_ip(ip.as_str()) {
                (k, 32u32)
            } else {
                crate::ip::parse_cidr(ip.as_str()).with_context(|| {
                    format!("protection_projects[{}]: invalid target '{}'", i, ip)
                })?
            };
            if key.family() != Some(IpFamily::Ipv4) {
                info!(
                    "protection project '{}': IPv6 target {} skipped (data plane IPv4 only)",
                    proj.name, ip
                );
                continue;
            }
            if prefix < 24 {
                anyhow::bail!(
                    "protection_projects[{}]: target '{}' prefix /{} too broad (min /24)",
                    i,
                    ip,
                    prefix
                );
            }
            let base = key.ipv4();
            let host_bits = 32 - prefix;
            let count = 1u32 << host_bits;
            if entries.len() + count as usize > MAX_ENTRIES {
                anyhow::bail!(
                    "protection projects exceed PROJECT_POLICY map capacity ({} entries)",
                    MAX_ENTRIES
                );
            }
            for h in 0..count {
                entries.push((
                    ProjectPolicyKey {
                        addr: (base | h).to_be(),
                        dport: dport.to_be(),
                        protocol,
                        padding: 0,
                    },
                    ProjectPolicy {
                        flags,
                        action,
                        padding: [0; 5],
                    },
                ));
            }
        }
    }

    let mut map: LruHashMap<_, ProjectPolicyKey, ProjectPolicy> = ebpf
        .map_mut("PROJECT_POLICY")
        .context("PROJECT_POLICY map not found")?
        .try_into()?;
    // 全量清空旧条目后重建（项目数量小，重建比 diff 更简单可靠）
    let stale: Vec<ProjectPolicyKey> = map.iter().flatten().map(|(k, _)| k).collect();
    for key in stale {
        let _ = map.remove(&key);
    }
    let total = entries.len();
    let wildcard_entries = entries.iter().filter(|(k, _)| k.addr == 0).count();
    for (key, policy) in entries {
        map.insert(key, policy, 0)?;
    }

    if !projects.is_empty() {
        info!(
            "protection_projects loaded into data plane: projects={} entries={}",
            projects.len(),
            total
        );
    }

    // 同步 project_enabled 标志到 CONFIG map，数据面据此快速跳过空表查询
    let mut config_array: Array<_, RuntimeConfig> = ebpf
        .map_mut("CONFIG")
        .context("CONFIG map not found")?
        .try_into()?;
    if let Ok(mut cfg) = config_array.get(&0, 0) {
        cfg.project_enabled = u8::from(total > 0);
        // 「所有目标」项目存在时数据面才多查两档通配键（v0.5.8）
        cfg.project_wildcard = u8::from(wildcard_entries > 0);
        let _ = config_array.set(0, cfg, 0);
    }

    Ok(())
}

pub(crate) async fn apply_whitelist_map(
    ebpf: &mut Ebpf,
    config: &Config,
    current: &mut Vec<(IpKey, u32)>,
) -> anyhow::Result<()> {
    // v0.5.8：展开 `@组名` 引用（白名单里写 @cdn 等价于把该组的所有 CIDR 加进来）
    let expanded = crate::config::expand_group_refs(&config.whitelist, &config.ip_groups);
    let new: HashSet<(IpKey, u32)> = expanded
        .iter()
        .map(|s| parse_cidr(s))
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .collect();

    // 先分别收集 v4 / v6 的删除与新增项，避免同时借用两个 map
    let mut remove_v4 = Vec::new();
    let mut remove_v6 = Vec::new();
    for (key, prefix) in current.iter().copied() {
        if !new.contains(&(key, prefix)) {
            match key.family() {
                Some(IpFamily::Ipv4) => remove_v4.push((key.ipv4(), prefix)),
                Some(IpFamily::Ipv6) => remove_v6.push((key.addr, prefix)),
                _ => {}
            }
            info!(
                "removed whitelist entry: {}/{}",
                format_ip_key(&key),
                prefix
            );
        }
    }

    let mut add_v4 = Vec::new();
    let mut add_v6 = Vec::new();
    for (addr, prefix) in &new {
        if !current.contains(&(*addr, *prefix)) {
            match addr.family() {
                Some(IpFamily::Ipv4) => add_v4.push((addr.ipv4(), *prefix)),
                Some(IpFamily::Ipv6) => add_v6.push((addr.addr, *prefix)),
                _ => {}
            }
            info!("added whitelist entry: {}/{}", format_ip_key(addr), prefix);
        }
    }

    {
        let mut whitelist_v4: LpmTrie<_, WhitelistKeyV4, u8> = ebpf
            .map_mut("WHITELIST_V4")
            .context("WHITELIST_V4 map not found")?
            .try_into()?;
        for (addr, prefix) in remove_v4 {
            whitelist_v4.remove(&LpmKey::new(prefix, WhitelistKeyV4 { addr: addr.to_be() }))?;
        }
        for (addr, prefix) in add_v4 {
            whitelist_v4.insert(
                &LpmKey::new(prefix, WhitelistKeyV4 { addr: addr.to_be() }),
                1,
                0,
            )?;
        }
    }

    {
        let mut whitelist_v6: LpmTrie<_, WhitelistKeyV6, u8> = ebpf
            .map_mut("WHITELIST_V6")
            .context("WHITELIST_V6 map not found")?
            .try_into()?;
        for (addr, prefix) in remove_v6 {
            whitelist_v6.remove(&LpmKey::new(prefix, WhitelistKeyV6 { addr }))?;
        }
        for (addr, prefix) in add_v6 {
            whitelist_v6.insert(&LpmKey::new(prefix, WhitelistKeyV6 { addr }), 1, 0)?;
        }
    }

    current.clear();
    current.extend(new);
    Ok(())
}

pub(crate) async fn apply_blacklist_map(
    ebpf: &mut Ebpf,
    config: &Config,
    current: &mut Vec<IpKey>,
) -> anyhow::Result<()> {
    let mut blacklist: LruHashMap<_, IpKey, BlockEntry> = ebpf
        .map_mut("BLACKLIST")
        .context("BLACKLIST map not found")?
        .try_into()?;

    // v0.5.8：展开 `@组名` 引用
    let expanded = crate::config::expand_group_refs(&config.blacklist, &config.ip_groups);
    let new: HashSet<IpKey> = expanded
        .iter()
        .map(|s| parse_ip_or_cidr(s))
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .collect();

    // 仅移除由配置文件加入的静态黑名单（reason == BLACKLIST），保留 API / 自适应封禁
    for key in current.iter() {
        if !new.contains(key) {
            if let Ok(entry) = blacklist.get(key, 0) {
                if entry.block_reason == rules::BLACKLIST as u8 {
                    blacklist.remove(key)?;
                    info!("removed static blacklist entry: {}", format_ip_key(key));
                }
            }
        }
    }

    for key in &new {
        if !current.contains(key) {
            let entry = BlockEntry {
                blocked_until_ns: BLOCK_PERMANENT,
                block_reason: rules::BLACKLIST as u8,
                hit_count: 0,
                first_seen_ns: 0,
                last_reason: 0,
                padding: [0; 2],
            };
            blacklist.insert(*key, entry, 0)?;
            info!("added static blacklist entry: {}", format_ip_key(key));
        }
    }

    current.clear();
    current.extend(new);
    Ok(())
}

pub(crate) async fn apply_geoip_map(
    ebpf: &mut Ebpf,
    config: &Config,
    current_blocks: &mut Vec<(IpKey, u32)>,
    current_allows: &mut Vec<(IpKey, u32)>,
) -> anyhow::Result<()> {
    // 先分类旧条目，避免同时借用多个 map。
    let mut old_blocks_v4 = Vec::new();
    let mut old_blocks_v6 = Vec::new();
    let mut old_allows_v4 = Vec::new();
    let mut old_allows_v6 = Vec::new();
    for (key, prefix) in current_blocks.drain(..) {
        match key.family() {
            Some(IpFamily::Ipv4) => old_blocks_v4.push((key.ipv4(), prefix)),
            Some(IpFamily::Ipv6) => old_blocks_v6.push((key.addr, prefix)),
            _ => {}
        }
    }
    for (key, prefix) in current_allows.drain(..) {
        match key.family() {
            Some(IpFamily::Ipv4) => old_allows_v4.push((key.ipv4(), prefix)),
            Some(IpFamily::Ipv6) => old_allows_v6.push((key.addr, prefix)),
            _ => {}
        }
    }

    // 无论配置里的 enabled 是什么都重建规则表：enabled 只控制数据面是否启用
    // （CONFIG.geoip_enabled），规则本身必须与配置文件保持一致。
    // 旧实现会在 enabled=false 时直接清空表并返回 —— 于是「运行时用 API 打开
    // GeoIP + POST /api/geoip/reload」会静默把数据面规则清空且不报错。
    if config.geoip.db_path.is_some() {
        warn!(
            "geoip.db_path (MaxMind MMDB) is reserved but not supported yet; use CSV lists instead"
        );
    }

    let blocks = crate::geoip::load_geoip_blocks(&config.geoip)?;
    let allows = crate::geoip::load_geoip_allows(&config.geoip)?;
    if config.geoip.default_action == "drop" && allows.is_empty() {
        warn!(
            "geoip.default_action=drop but allow_countries/allow_asns is empty; all GeoIP traffic will be dropped"
        );
    }

    let mut new_blocks_v4 = Vec::new();
    let mut new_blocks_v6 = Vec::new();
    for block in blocks {
        match block.key.family() {
            Some(IpFamily::Ipv4) => new_blocks_v4.push((block.key.ipv4(), block.prefix)),
            Some(IpFamily::Ipv6) => new_blocks_v6.push((block.key.addr, block.prefix)),
            _ => continue,
        }
        info!(
            "added GeoIP block: {}/{} {}",
            format_ip_key(&block.key),
            block.prefix,
            block.reason
        );
        current_blocks.push((block.key, block.prefix));
    }

    let mut new_allows_v4 = Vec::new();
    let mut new_allows_v6 = Vec::new();
    for allow in allows {
        match allow.key.family() {
            Some(IpFamily::Ipv4) => new_allows_v4.push((allow.key.ipv4(), allow.prefix)),
            Some(IpFamily::Ipv6) => new_allows_v6.push((allow.key.addr, allow.prefix)),
            _ => continue,
        }
        info!(
            "added GeoIP allow: {}/{} {}",
            format_ip_key(&allow.key),
            allow.prefix,
            allow.reason
        );
        current_allows.push((allow.key, allow.prefix));
    }

    {
        let mut map: LpmTrie<_, GeoIpKeyV4, u8> = ebpf
            .map_mut("GEOIP_BLOCKED_V4")
            .context("GEOIP_BLOCKED_V4 map not found")?
            .try_into()?;
        for &(addr, prefix) in &new_blocks_v4 {
            map.insert(
                &LpmKey::new(prefix, GeoIpKeyV4 { addr: addr.to_be() }),
                1,
                0,
            )?;
        }
    }
    {
        let mut map: LpmTrie<_, GeoIpKeyV6, u8> = ebpf
            .map_mut("GEOIP_BLOCKED_V6")
            .context("GEOIP_BLOCKED_V6 map not found")?
            .try_into()?;
        for &(addr, prefix) in &new_blocks_v6 {
            map.insert(&LpmKey::new(prefix, GeoIpKeyV6 { addr }), 1, 0)?;
        }
    }
    {
        let mut map: LpmTrie<_, GeoIpKeyV4, u8> = ebpf
            .map_mut("GEOIP_ALLOWED_V4")
            .context("GEOIP_ALLOWED_V4 map not found")?
            .try_into()?;
        for &(addr, prefix) in &new_allows_v4 {
            map.insert(
                &LpmKey::new(prefix, GeoIpKeyV4 { addr: addr.to_be() }),
                1,
                0,
            )?;
        }
    }
    {
        let mut map: LpmTrie<_, GeoIpKeyV6, u8> = ebpf
            .map_mut("GEOIP_ALLOWED_V6")
            .context("GEOIP_ALLOWED_V6 map not found")?
            .try_into()?;
        for &(addr, prefix) in &new_allows_v6 {
            map.insert(&LpmKey::new(prefix, GeoIpKeyV6 { addr }), 1, 0)?;
        }
    }

    // 旧条目在新规则写入后再清理：顺序反过来会在 reload 期间出现
    // "allow 列表为空 + default_action=drop" 的窗口，把管理连接一起切断。
    let keep_blocks_v4: HashSet<(u32, u32)> = new_blocks_v4.iter().copied().collect();
    let keep_blocks_v6: HashSet<([u8; 16], u32)> = new_blocks_v6.iter().copied().collect();
    let keep_allows_v4: HashSet<(u32, u32)> = new_allows_v4.iter().copied().collect();
    let keep_allows_v6: HashSet<([u8; 16], u32)> = new_allows_v6.iter().copied().collect();
    let stale_blocks_v4: Vec<(u32, u32)> = old_blocks_v4
        .iter()
        .copied()
        .filter(|k| !keep_blocks_v4.contains(k))
        .collect();
    let stale_blocks_v6: Vec<([u8; 16], u32)> = old_blocks_v6
        .iter()
        .copied()
        .filter(|k| !keep_blocks_v6.contains(k))
        .collect();
    let stale_allows_v4: Vec<(u32, u32)> = old_allows_v4
        .iter()
        .copied()
        .filter(|k| !keep_allows_v4.contains(k))
        .collect();
    let stale_allows_v6: Vec<([u8; 16], u32)> = old_allows_v6
        .iter()
        .copied()
        .filter(|k| !keep_allows_v6.contains(k))
        .collect();
    remove_geoip_entries(
        ebpf,
        &stale_blocks_v4,
        &stale_blocks_v6,
        &stale_allows_v4,
        &stale_allows_v6,
    )?;

    // 容量预警：LPM Trie 上限 4096 条/族，接近上限时提醒用户收敛网段粒度。
    let v4_used = new_blocks_v4.len() + new_allows_v4.len();
    let v6_used = new_blocks_v6.len() + new_allows_v6.len();
    if v4_used > 3276 {
        warn!(
            "GeoIP IPv4 LPM tries are {}/4096 (>=80%), consider aggregating CIDRs to avoid insert failures",
            v4_used
        );
    }
    if v6_used > 3276 {
        warn!(
            "GeoIP IPv6 LPM tries are {}/4096 (>=80%), consider aggregating CIDRs to avoid insert failures",
            v6_used
        );
    }

    Ok(())
}

/// 从 4 张 GeoIP LPM Trie 中删除指定条目（幂等：条目不存在时忽略）。
pub(crate) fn remove_geoip_entries(
    ebpf: &mut Ebpf,
    blocks_v4: &[(u32, u32)],
    blocks_v6: &[([u8; 16], u32)],
    allows_v4: &[(u32, u32)],
    allows_v6: &[([u8; 16], u32)],
) -> anyhow::Result<()> {
    {
        let mut map: LpmTrie<_, GeoIpKeyV4, u8> = ebpf
            .map_mut("GEOIP_BLOCKED_V4")
            .context("GEOIP_BLOCKED_V4 map not found")?
            .try_into()?;
        for &(addr, prefix) in blocks_v4 {
            let _ = map.remove(&LpmKey::new(prefix, GeoIpKeyV4 { addr: addr.to_be() }));
        }
    }
    {
        let mut map: LpmTrie<_, GeoIpKeyV6, u8> = ebpf
            .map_mut("GEOIP_BLOCKED_V6")
            .context("GEOIP_BLOCKED_V6 map not found")?
            .try_into()?;
        for &(addr, prefix) in blocks_v6 {
            let _ = map.remove(&LpmKey::new(prefix, GeoIpKeyV6 { addr }));
        }
    }
    {
        let mut map: LpmTrie<_, GeoIpKeyV4, u8> = ebpf
            .map_mut("GEOIP_ALLOWED_V4")
            .context("GEOIP_ALLOWED_V4 map not found")?
            .try_into()?;
        for &(addr, prefix) in allows_v4 {
            let _ = map.remove(&LpmKey::new(prefix, GeoIpKeyV4 { addr: addr.to_be() }));
        }
    }
    {
        let mut map: LpmTrie<_, GeoIpKeyV6, u8> = ebpf
            .map_mut("GEOIP_ALLOWED_V6")
            .context("GEOIP_ALLOWED_V6 map not found")?
            .try_into()?;
        for &(addr, prefix) in allows_v6 {
            let _ = map.remove(&LpmKey::new(prefix, GeoIpKeyV6 { addr }));
        }
    }
    Ok(())
}
