//! Hub 侧审计日志（审阅问题 P1-5）。
//!
//! 节点侧（`xuanarmor::audit`）早就有 JSON Lines + 哈希链审计，Hub 却只写 tracing：
//! 谁在什么时候推了策略、改了规则包，落盘后无从追溯，也无法证明日志未被篡改。
//! 这里补齐同一套最小实现：
//!
//! - 每条记录 `hash = sha256(prev_hash | seq | timestamp | actor | action | detail | source_ip)`，
//!   形成只能追加、可校验的链；
//! - 文件格式为 JSON Lines，便于 `tail -f`、日志采集与离线核验；
//! - 进程重启时从文件尾恢复 `seq` / `prev_hash`，续写不破坏校验。

use anyhow::Context;
use chrono::SecondsFormat;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;

/// 单条 Hub 审计记录。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubAuditEntry {
    pub seq: u64,
    pub timestamp: String,
    pub actor: String,
    pub action: String,
    pub detail: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<String>,
    pub prev_hash: String,
    pub hash: String,
}

/// 审计链校验报告（与节点侧 `/api/audit/verify` 字段保持一致）。
#[derive(Debug, Clone, Serialize)]
pub struct HubAuditVerifyReport {
    pub ok: bool,
    /// 是否启用了文件审计（--no-audit 时为 false）。
    pub enabled: bool,
    pub checked: u64,
    pub first_bad_seq: Option<u64>,
    pub path: String,
}

struct AuditState {
    seq: u64,
    prev_hash: String,
    file: Option<tokio::fs::File>,
}

/// Hub 审计写入器。
///
/// `path = None` 表示未启用文件审计（仍会输出 tracing）。
pub struct HubAuditor {
    path: Option<PathBuf>,
    state: Mutex<AuditState>,
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

/// 审计记录规范化串：字段顺序固定，写入与校验必须完全一致。
fn canonical_entry(entry: &HubAuditEntry) -> anyhow::Result<String> {
    Ok(format!(
        "{}|{}|{}|{}|{}|{}",
        entry.seq,
        entry.timestamp,
        entry.actor,
        entry.action,
        serde_json::to_string(&entry.detail)?,
        entry.source_ip.clone().unwrap_or_default()
    ))
}

/// 计算链上哈希：prev_hash 参与计算，删改任意一条都会让后续全部断链。
fn chain_hash(prev_hash: &str, entry: &HubAuditEntry) -> anyhow::Result<String> {
    Ok(sha256_hex(&format!(
        "{}|{}",
        prev_hash,
        canonical_entry(entry)?
    )))
}

/// 从文件尾部恢复链状态，避免重启后 seq 归零、prev_hash 断链。
fn resume_chain(path: &Path) -> (u64, String) {
    let Some(line) = read_last_line(path) else {
        return (0, String::new());
    };
    match serde_json::from_str::<HubAuditEntry>(&line) {
        Ok(entry) => (entry.seq, entry.hash),
        Err(_) => (0, String::new()),
    }
}

/// 只读文件末尾 8KB 取最后一条非空行，避免大文件全量加载。
fn read_last_line(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    let start = len.saturating_sub(8192);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = String::new();
    // 非 UTF-8 截断时忽略错误，最多丢半个字符。
    let _ = file.read_to_string(&mut buf);
    buf.lines()
        .rfind(|line| !line.trim().is_empty())
        .map(|line| line.to_string())
}

impl HubAuditor {
    /// 创建审计写入器。
    ///
    /// 文件不可写时降级为「仅 tracing」，不阻断 Hub 启动（可用性优先），
    /// 但会输出 warn 让运维知道审计落盘失效。
    pub fn new(path: Option<PathBuf>) -> Self {
        let (seq, prev_hash) = match &path {
            Some(p) => {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        if let Err(err) = std::fs::create_dir_all(parent) {
                            tracing::warn!(
                                path = %p.display(),
                                "创建 Hub 审计目录失败，审计降级为仅 tracing: {err}"
                            );
                            return Self {
                                path: None,
                                state: Mutex::new(AuditState {
                                    seq: 0,
                                    prev_hash: String::new(),
                                    file: None,
                                }),
                            };
                        }
                    }
                }
                resume_chain(p)
            }
            None => (0, String::new()),
        };
        Self {
            path,
            state: Mutex::new(AuditState {
                seq,
                prev_hash,
                file: None,
            }),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 追加一条审计记录。
    ///
    /// 写盘失败只告警不返回错误：审计不应让策略下发失败，但必须留下痕迹。
    pub async fn log(
        &self,
        actor: &str,
        action: &str,
        detail: serde_json::Value,
        source_ip: Option<String>,
    ) {
        tracing::info!(
            event_type = "hub_audit",
            actor = %actor,
            action = %action,
            source_ip = source_ip.as_deref().unwrap_or("-"),
            detail = %detail,
            "hub audit"
        );

        let Some(path) = &self.path else { return };
        let mut st = self.state.lock().await;

        let entry = HubAuditEntry {
            seq: st.seq + 1,
            timestamp: chrono::Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true),
            actor: actor.to_string(),
            action: action.to_string(),
            detail,
            source_ip,
            prev_hash: st.prev_hash.clone(),
            hash: String::new(),
        };
        let hash = match chain_hash(&st.prev_hash, &entry) {
            Ok(h) => h,
            Err(err) => {
                tracing::warn!("Hub 审计记录序列化失败: {err:#}");
                return;
            }
        };
        let entry = HubAuditEntry { hash, ..entry };
        let Ok(line) = serde_json::to_string(&entry) else {
            tracing::warn!("Hub 审计记录序列化失败");
            return;
        };

        if st.file.is_none() {
            match tokio::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .await
            {
                Ok(f) => st.file = Some(f),
                Err(err) => {
                    tracing::warn!(path = %path.display(), "打开 Hub 审计文件失败: {err}");
                    return;
                }
            }
        }
        if let Some(file) = st.file.as_mut() {
            if let Err(err) = file.write_all(format!("{line}\n").as_bytes()).await {
                tracing::warn!(path = %path.display(), "写入 Hub 审计失败: {err}");
                st.file = None;
                return;
            }
            if let Err(err) = file.flush().await {
                tracing::warn!(path = %path.display(), "刷新 Hub 审计失败: {err}");
            }
        }
        st.seq = entry.seq;
        st.prev_hash = entry.hash;
    }
}

/// 校验审计文件哈希链。
pub fn verify_chain(path: &Path) -> anyhow::Result<HubAuditVerifyReport> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut checked = 0u64;
    let mut expected_seq = 1u64;
    let mut prev_hash = String::new();
    let mut first_bad = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry: HubAuditEntry = match serde_json::from_str(line) {
            Ok(e) => e,
            Err(_) => {
                first_bad = Some(expected_seq);
                break;
            }
        };
        checked += 1;
        let expected = chain_hash(prev_hash.as_str(), &entry).unwrap_or_default();
        if entry.seq != expected_seq || entry.hash != expected || entry.prev_hash != prev_hash {
            first_bad = Some(entry.seq);
            break;
        }
        expected_seq += 1;
        prev_hash = entry.hash;
    }

    Ok(HubAuditVerifyReport {
        ok: first_bad.is_none(),
        enabled: true,
        checked,
        first_bad_seq: first_bad,
        path: path.display().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn write_entries(path: &Path, n: u64) {
        let auditor = HubAuditor::new(Some(path.to_path_buf()));
        for i in 0..n {
            auditor
                .log(
                    "node-a",
                    "push_policies",
                    serde_json::json!({ "count": i }),
                    Some("10.0.0.1".to_string()),
                )
                .await;
        }
    }

    #[tokio::test]
    async fn chain_verifies_after_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        write_entries(&path, 3).await;

        let report = verify_chain(&path).unwrap();
        assert!(report.ok, "刚写入的链应校验通过: {report:?}");
        assert_eq!(report.checked, 3);

        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            content.lines().filter(|l| !l.trim().is_empty()).count(),
            3,
            "每条审计记录应独占一行"
        );
    }

    #[tokio::test]
    async fn seq_and_prev_hash_continue_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        write_entries(&path, 2).await;

        // 模拟进程重启：新实例从文件尾恢复 seq / prev_hash。
        let auditor = HubAuditor::new(Some(path.to_path_buf()));
        auditor
            .log("node-b", "set_rules", serde_json::json!({}), None)
            .await;

        let content = std::fs::read_to_string(&path).unwrap();
        let entries: Vec<HubAuditEntry> = content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].seq, 3);
        assert_eq!(entries[2].prev_hash, entries[1].hash);
        assert!(verify_chain(&path).unwrap().ok);
    }

    #[tokio::test]
    async fn tampering_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        write_entries(&path, 3).await;

        // 篡改中间一条记录的 actor：后续 prev_hash 对不上，必须报断链。
        let content = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = content.lines().map(|s| s.to_string()).collect();
        lines[1] = lines[1].replace("\"node-a\"", "\"attacker\"");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let report = verify_chain(&path).unwrap();
        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(2));
    }

    #[tokio::test]
    async fn disabled_auditor_is_a_noop() {
        let auditor = HubAuditor::new(None);
        assert!(auditor.path().is_none());
        auditor
            .log("node-a", "get_rules", serde_json::json!({}), None)
            .await;
    }
}
