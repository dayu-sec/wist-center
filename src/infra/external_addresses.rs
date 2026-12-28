//! 客户外部地址快照读取（Atlas → Center 快照文件）。
//!
//! 落盘位置与 `api::atlas_data` 一致：
//! `<artifact_dir>/atlas-snapshots/<tenant>/external-addresses.snapshot`（原样字节）与旁路
//! `<kind>.meta.json`（记录 `received_at` 等）。
//!
//! 缺失 / 解析失败 / schema 不符都**不报错中断**：返回空地址列表 + 可读 warning / error，
//! 由调用方决定展示或降级（调查不因外部地址快照损坏而失败）。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use wist_contracts::investigation::{
    ExternalAddress, ExternalAddressKind, parse_external_address_snapshot,
};

/// 快照 kind（与 field-api 分发的 `kind = "external-addresses"` 一致）。
pub const EXTERNAL_ADDRESSES_KIND: &str = "external-addresses";

const SNAPSHOT_SUBDIR: &str = "atlas-snapshots";
const MAX_SEGMENT_LEN: usize = 64;

/// 客户外部地址快照的管理面只读视图。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ExternalAddressesView {
    /// 快照接收时间（来自旁路 meta；缺失为 `None`）。
    pub received_at: Option<String>,
    /// 快照自报的观测时间（解析成功时存在）。
    pub observed_at: Option<String>,
    /// 解析后的有效地址条目（坏条目已跳过）。
    pub addresses: Vec<ExternalAddress>,
    /// 非致命问题（快照缺失、非法条目/子项被跳过、数组截断）。
    pub warnings: Vec<String>,
    /// 顶层错误（坏 JSON / schema 不符 / 读取失败）。
    pub errors: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SnapshotMeta {
    #[serde(default)]
    received_at: Option<String>,
}

/// 读取并解析客户外部地址快照；任何失败都降级为空列表 + warning/error。
pub fn load_external_addresses_snapshot(
    artifact_dir: &Path,
    tenant: &str,
) -> ExternalAddressesView {
    let (data_path, meta_path) = snapshot_paths(artifact_dir, tenant);
    let mut view = ExternalAddressesView {
        received_at: read_received_at(&meta_path),
        ..Default::default()
    };
    let bytes = match fs::read(&data_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            view.warnings.push(format!(
                "租户 {tenant} 还没有 {EXTERNAL_ADDRESSES_KIND} 快照"
            ));
            return view;
        }
        Err(err) => {
            view.errors.push(format!(
                "读取外部地址快照失败（{}）：{err}",
                data_path.display()
            ));
            return view;
        }
    };
    match parse_external_address_snapshot(&bytes) {
        Ok(parsed) => {
            view.observed_at = Some(parsed.snapshot.observed_at);
            view.addresses = parsed.snapshot.addresses;
            view.warnings.extend(parsed.warnings);
        }
        Err(err) => view.errors.push(err),
    }
    view
}

fn snapshot_paths(artifact_dir: &Path, tenant: &str) -> (PathBuf, PathBuf) {
    let dir = artifact_dir.join(SNAPSHOT_SUBDIR).join(tenant);
    (
        dir.join(format!("{EXTERNAL_ADDRESSES_KIND}.snapshot")),
        dir.join(format!("{EXTERNAL_ADDRESSES_KIND}.meta.json")),
    )
}

/// 客户 tenant 是否安全单层路径段（与 `api::atlas_data` 的 tenant 校验同口径）。
pub fn is_safe_tenant(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SEGMENT_LEN
        && !value.starts_with('.')
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

/// 列出中心收到过 Atlas 快照（任意 kind）的客户目录名（安全的单层目录、排序去重）。
pub fn list_snapshot_tenants(artifact_dir: &Path) -> Vec<String> {
    let root = artifact_dir.join(SNAPSHOT_SUBDIR);
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut tenants: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            is_safe_tenant(&name).then_some(name)
        })
        .collect();
    tenants.sort();
    tenants.dedup();
    tenants
}

/// 某客户是否已有 `external-addresses` 快照文件。
pub fn external_snapshot_exists(artifact_dir: &Path, tenant: &str) -> bool {
    is_safe_tenant(tenant) && snapshot_paths(artifact_dir, tenant).0.is_file()
}

fn read_received_at(meta_path: &Path) -> Option<String> {
    let text = fs::read_to_string(meta_path).ok()?;
    let meta: SnapshotMeta = serde_json::from_str(&text).ok()?;
    meta.received_at
}

/// 按 `[light]` 策略处理后的外部地址列表。
pub struct PreparedExternalAddresses {
    pub addresses: Vec<ExternalAddress>,
    /// 是否发生了截断（地址数或单地址端口提示数超限）。
    pub truncated: bool,
}

/// 去重 + 合并 + 按策略截断，用于 Center 下发灯塔许可。
///
/// - 同 IP 多条目合并：`sharing` 取更保守的 `shared`，`kind` 优先具体类型，`port_hints` /
///   `port_mappings` 取并集去重；
/// - 单地址 `port_hints` 截断到 `max_ports_per_address`；地址数截断到 `max_addresses`。
pub fn prepare_external_addresses(
    addresses: Vec<ExternalAddress>,
    max_addresses: usize,
    max_ports_per_address: usize,
) -> PreparedExternalAddresses {
    let mut truncated = false;
    let mut merged: Vec<ExternalAddress> = Vec::new();
    let mut index_by_ip: BTreeMap<String, usize> = BTreeMap::new();
    for mut address in addresses {
        if let Some(&index) = index_by_ip.get(&address.ip) {
            let existing = &mut merged[index];
            existing.sharing = existing.sharing.conservative(address.sharing);
            if matches!(existing.kind, ExternalAddressKind::Unknown)
                && !matches!(address.kind, ExternalAddressKind::Unknown)
            {
                existing.kind = address.kind;
            }
            if existing.provider.is_none() {
                existing.provider = address.provider.take();
            }
            if existing.external_ref.is_none() {
                existing.external_ref = address.external_ref.take();
            }
            existing.port_hints.append(&mut address.port_hints);
            existing.port_hints.sort_unstable();
            existing.port_hints.dedup();
            existing.port_mappings.append(&mut address.port_mappings);
            existing.port_mappings.sort_by(|left, right| {
                (
                    left.proto.as_str(),
                    left.external_port,
                    left.internal_ip.as_str(),
                    left.internal_port,
                )
                    .cmp(&(
                        right.proto.as_str(),
                        right.external_port,
                        right.internal_ip.as_str(),
                        right.internal_port,
                    ))
            });
            existing.port_mappings.dedup();
        } else {
            index_by_ip.insert(address.ip.clone(), merged.len());
            merged.push(address);
        }
    }
    for address in &mut merged {
        address.port_hints.sort_unstable();
        address.port_hints.dedup();
        if address.port_hints.len() > max_ports_per_address {
            address.port_hints.truncate(max_ports_per_address);
            truncated = true;
        }
    }
    if merged.len() > max_addresses {
        merged.truncate(max_addresses);
        truncated = true;
    }
    PreparedExternalAddresses {
        addresses: merged,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use wist_contracts::investigation::{
        AddressSharing, ExternalAddressFamily, ExternalAddressKind,
    };

    fn address(ip: &str, kind: ExternalAddressKind, sharing: AddressSharing) -> ExternalAddress {
        ExternalAddress {
            ip: ip.to_string(),
            family: ExternalAddressFamily::V4,
            kind,
            sharing,
            provider: None,
            external_ref: None,
            port_hints: Vec::new(),
            port_mappings: Vec::new(),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "wist-center-external-addresses-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn write_snapshot(dir: &Path, tenant: &str, body: &str, received_at: Option<&str>) {
        let (data_path, meta_path) = snapshot_paths(dir, tenant);
        fs::create_dir_all(data_path.parent().expect("parent")).expect("mkdir");
        fs::write(&data_path, body).expect("write snapshot");
        if let Some(received_at) = received_at {
            fs::write(
                &meta_path,
                format!(r#"{{"tenant":"{tenant}","kind":"external-addresses","received_at":"{received_at}"}}"#),
            )
            .expect("write meta");
        }
    }

    #[test]
    fn missing_snapshot_degrades_to_empty_with_warning() {
        let dir = temp_dir("missing");
        let view = load_external_addresses_snapshot(&dir, "c-a");
        assert!(view.addresses.is_empty());
        assert!(view.observed_at.is_none());
        assert!(view.received_at.is_none());
        assert!(view.errors.is_empty());
        assert_eq!(view.warnings.len(), 1);
        assert!(view.warnings[0].contains("还没有 external-addresses 快照"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn valid_snapshot_returns_addresses_warnings_and_received_at() {
        let dir = temp_dir("valid");
        write_snapshot(
            &dir,
            "c-a",
            r#"{
              "schema": "wist.external_addresses/v1",
              "observed_at": "2026-12-28T07:00:00Z",
              "addresses": [
                {"ip": "203.0.113.10", "family": "v4", "kind": "eip", "sharing": "dedicated",
                 "external_ref": "eip-1", "port_hints": [443, 80], "port_mappings": []},
                {"ip": "not-an-ip", "kind": "eip"}
              ]
            }"#,
            Some("2026-12-28T07:01:00Z"),
        );
        let view = load_external_addresses_snapshot(&dir, "c-a");
        assert_eq!(view.received_at.as_deref(), Some("2026-12-28T07:01:00Z"));
        assert_eq!(view.observed_at.as_deref(), Some("2026-12-28T07:00:00Z"));
        assert_eq!(view.addresses.len(), 1);
        assert_eq!(view.addresses[0].ip, "203.0.113.10");
        assert_eq!(view.addresses[0].port_hints, vec![80, 443]);
        assert_eq!(view.warnings.len(), 1);
        assert!(view.warnings[0].contains("addresses[1]"));
        assert!(view.errors.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_dedupes_merges_and_truncates() {
        let mut first = address(
            "203.0.113.10",
            ExternalAddressKind::Eip,
            AddressSharing::Dedicated,
        );
        first.provider = Some("tencentcloud".to_string());
        first.external_ref = Some("eip-1".to_string());
        first.port_hints = vec![80, 443];
        let mut duplicate = address(
            "203.0.113.10",
            ExternalAddressKind::Unknown,
            AddressSharing::Shared,
        );
        duplicate.external_ref = Some("eip-0".to_string());
        duplicate.port_hints = vec![443, 22];
        let mut second = address(
            "203.0.113.11",
            ExternalAddressKind::Eip,
            AddressSharing::Unknown,
        );
        second.port_hints = vec![1, 2, 3];
        let third = address(
            "203.0.113.12",
            ExternalAddressKind::Eip,
            AddressSharing::Dedicated,
        );

        let prepared = prepare_external_addresses(vec![first, duplicate, second, third], 2, 2);
        assert!(prepared.truncated);
        assert_eq!(prepared.addresses.len(), 2);
        let merged = &prepared.addresses[0];
        assert_eq!(merged.ip, "203.0.113.10");
        assert_eq!(merged.sharing, AddressSharing::Shared);
        assert_eq!(merged.kind, ExternalAddressKind::Eip);
        assert_eq!(merged.external_ref.as_deref(), Some("eip-1"));
        assert_eq!(merged.provider.as_deref(), Some("tencentcloud"));
        assert_eq!(merged.port_hints, vec![22, 80]);
        let truncated = &prepared.addresses[1];
        assert_eq!(truncated.ip, "203.0.113.11");
        assert_eq!(truncated.port_hints, vec![1, 2]);

        let untouched = prepare_external_addresses(
            vec![address(
                "203.0.113.20",
                ExternalAddressKind::Eip,
                AddressSharing::Dedicated,
            )],
            16,
            64,
        );
        assert!(!untouched.truncated);
        assert_eq!(untouched.addresses.len(), 1);

        // 重复 IP 合并不属于策略截断：在限额内不应标记 truncated。
        let mut one = address(
            "198.51.100.7",
            ExternalAddressKind::Eip,
            AddressSharing::Dedicated,
        );
        one.port_hints = vec![443];
        let mut dup = address(
            "198.51.100.7",
            ExternalAddressKind::Eip,
            AddressSharing::Shared,
        );
        dup.port_hints = vec![80];
        let merged = prepare_external_addresses(vec![one, dup], 16, 64);
        assert_eq!(merged.addresses.len(), 1);
        assert!(!merged.truncated, "去重合并不应被标成截断");
        assert_eq!(merged.addresses[0].port_hints, vec![80, 443]);
    }

    #[test]
    fn bad_json_and_bad_schema_report_errors_and_no_addresses() {
        let dir = temp_dir("bad");
        write_snapshot(&dir, "c-json", "not-json", None);
        let view = load_external_addresses_snapshot(&dir, "c-json");
        assert!(view.addresses.is_empty());
        assert_eq!(view.errors.len(), 1);

        write_snapshot(
            &dir,
            "c-schema",
            r#"{"schema":"wist.external_addresses/v2","observed_at":"2026-12-28T07:00:00Z","addresses":[]}"#,
            None,
        );
        let view = load_external_addresses_snapshot(&dir, "c-schema");
        assert!(view.addresses.is_empty());
        assert_eq!(view.errors.len(), 1);
        assert!(view.errors[0].contains("schema"));
        let _ = fs::remove_dir_all(&dir);
    }
}
