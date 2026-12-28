//! 灯塔节点与测试许可队列（中心侧）。
//!
//! 简单模型：中心是唯一任务权威与「测试许可」签发方；所有灯塔（共享互联网灯塔、
//! gateway-stack 办公灯塔）都以 gateway 节点身份注册，并出站从中心拉取发给自己的许可。
//!
//! 设计见 `wist-design/doc/design/center/exposure-reachability-lighthouse-plan.md`。

use serde::{Deserialize, Serialize};
use wist_contracts::investigation::{ExternalAddress, ExternalTargetPolicy};
use wist_control::types::DateTime;

/// 灯塔 vantage 类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LighthouseKind {
    /// 共享互联网灯塔（`wist-light-stack`）。
    Internet,
    /// gateway-stack 内集成的办公灯塔。
    Internal,
}

impl LighthouseKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Internal => "internal",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "internet" => Some(Self::Internet),
            "internal" => Some(Self::Internal),
            _ => None,
        }
    }
}

/// 注册到中心的灯塔节点。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LighthouseNode {
    /// 灯塔节点唯一 id（`internet` / `internal-<gateway_id>`，或注册方显式指定）。
    pub lighthouse_id: String,
    /// 上报此灯塔的节点身份（gateway mTLS 身份里的 `gateway_id`）。
    pub node_gateway_id: String,
    pub kind: LighthouseKind,
    /// 结果里的 vantage 标识（`internet` / `internal-<gateway_id>`）。
    pub vantage_id: String,
    /// 办公灯塔归属的客户 / 租户；共享互联网灯塔为 `None`。
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// 灯塔 mTLS 入口地址（agentd 用来关联）。
    pub endpoint: String,
    /// agentd 验证灯塔服务器证书的信任锚（PEM，可选）。
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// 灯塔侧所在网段 CIDR（可选；仅 internal 灯塔生效，internet 灯塔忽略）。
    #[serde(default)]
    pub network: Option<String>,
    pub registered_at: DateTime,
    pub updated_at: DateTime,
}

impl LighthouseNode {
    /// 生效的灯塔侧网段：仅 `internal` 灯塔有效；`internet` 灯塔忽略。
    ///
    /// 互联网灯塔的「侧」就是公网，宿主默认路由网卡通常是云 VPC 私网，不能代表灯塔侧网络。
    pub fn effective_network(&self) -> Option<&str> {
        (self.kind == LighthouseKind::Internal)
            .then_some(self.network.as_deref())
            .flatten()
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }
}

/// 灯塔队列里的一条测试许可。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LighthouseTask {
    /// 许可 id（灯塔侧 `probe_id`）。
    pub probe_id: String,
    pub lighthouse_id: String,
    pub vantage_id: String,
    pub kind: LighthouseKind,
    /// 被测试 agent 的租户。
    pub tenant_id: String,
    pub env_id: String,
    pub agent_id: String,
    /// 目标 agent 所属网关（灯塔按它核对认领者证书链上的网关中间 CA）。
    ///
    /// 旧数据 / 旧序列化可能没有：默认空 = 不启用 gateway 绑定校验（兼容旧任务）。
    #[serde(default)]
    pub gateway_id: String,
    /// 探测模式（v1：`existing_listener`）。
    pub mode: String,
    /// 目标端口（v1：TCP IPv4；已去重）。
    pub ports: Vec<u16>,
    /// 取件号（同一次调查所有灯塔共用；只是关联号，不承载范围）。
    pub probe_token: String,
    pub created_at: DateTime,
    pub expires_at: DateTime,
    /// 首次被灯塔拉走的时刻。
    #[serde(default)]
    pub pulled_at: Option<DateTime>,
    /// 客户外部地址（仅 `kind = internet` 且快照有有效地址时非空；按 `[light]` 策略截断）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_addresses: Vec<ExternalAddress>,
    /// 外部目标策略（与 `external_addresses` 同时出现；无外部地址时为 `None`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_target_policy: Option<ExternalTargetPolicy>,
    /// 下发的外部地址是否被 `[light]` 策略截断（仅管理面展示；不随灯塔许可下发）。
    #[serde(default)]
    pub external_addresses_truncated: bool,
}

/// 校验节点 / vantage 标识：非空、<=128 字节、只含 `[A-Za-z0-9._:-]`。
pub fn validate_lighthouse_identifier(label: &str, value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if trimmed.len() > 128 {
        return Err(format!("{label} is too long (max 128 bytes)"));
    }
    if !trimmed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
    {
        return Err(format!(
            "{label} contains unsupported characters: {value:?}"
        ));
    }
    Ok(())
}

/// 校验灯塔侧网段 CIDR：非空、无空白、<=128 字节、`addr/prefix` 合法。
pub fn validate_lighthouse_network(value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("network must not be empty".to_string());
    }
    if trimmed.len() > 128 {
        return Err("network is too long (max 128 bytes)".to_string());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("network must not contain whitespace".to_string());
    }
    let Some((addr, prefix)) = trimmed.split_once('/') else {
        return Err("network must be a CIDR like 10.0.0.0/24".to_string());
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return Err(format!("network has invalid address {addr:?}"));
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return Err(format!("network has invalid prefix {prefix:?}"));
    };
    let max = match ip {
        std::net::IpAddr::V4(_) => 32,
        std::net::IpAddr::V6(_) => 128,
    };
    if prefix > max {
        return Err(format!("network prefix must be 0..={max}, got {prefix}"));
    }
    Ok(())
}

/// 校验灯塔入口地址：非空、http(s):// 开头、无空白、<=512 字节。
/// 灯塔 endpoint：默认只收 `https://`（取件号与发现端口会走这条连接）；
/// 明文 `http://` 仅在 `[light].allow_insecure_http = true`（开发开关）时放行。
pub fn validate_lighthouse_endpoint(value: &str, allow_insecure_http: bool) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("endpoint must not be empty".to_string());
    }
    if trimmed.len() > 512 {
        return Err("endpoint is too long (max 512 bytes)".to_string());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("endpoint must not contain whitespace".to_string());
    }
    if trimmed.starts_with("https://") {
        return Ok(());
    }
    if trimmed.starts_with("http://") && allow_insecure_http {
        return Ok(());
    }
    if trimmed.starts_with("http://") {
        return Err(
            "endpoint must use https:// (plain http:// requires [light].allow_insecure_http = true)"
                .to_string(),
        );
    }
    Err("endpoint must start with https://".to_string())
}

/// 缺省 lighthouse_id：internet → `internet`；internal → `internal-<gateway_id>`。
pub fn default_lighthouse_id(kind: LighthouseKind, gateway_id: &str) -> String {
    match kind {
        LighthouseKind::Internet => "internet".to_string(),
        LighthouseKind::Internal => format!("internal-{gateway_id}"),
    }
}

/// 缺省 vantage_id：与缺省 lighthouse_id 同口径。
pub fn default_vantage_id(kind: LighthouseKind, gateway_id: &str) -> String {
    default_lighthouse_id(kind, gateway_id)
}

/// `DateTime` 往后推 `seconds` 秒（越界时退化为 now）。
pub fn date_time_after_seconds(seconds: u64) -> DateTime {
    let now = DateTime::now();
    let shifted = chrono::Duration::try_seconds(seconds as i64)
        .and_then(|delta| now.to_chrono().checked_add_signed(delta))
        .unwrap_or_else(|| now.to_chrono());
    DateTime::from_rfc3339(&shifted.to_rfc3339()).unwrap_or(now)
}

/// 过期许可在队列里继续留存的时长（供管理面查看「已签发给客户的授权」历史）。
/// 过了保留期才在拉取时顺手清理，避免队列表无限增长。
pub const LIGHTHOUSE_TASK_RETENTION_HOURS: i64 = 24 * 7;

/// 保留期截止时刻：`expires_at <= cutoff` 的许可可以从队列里清掉。
pub fn lighthouse_task_retention_cutoff(now: &DateTime) -> DateTime {
    let cutoff = now
        .to_chrono()
        .checked_sub_signed(chrono::Duration::hours(LIGHTHOUSE_TASK_RETENTION_HOURS))
        .unwrap_or_else(|| now.to_chrono());
    DateTime::from_rfc3339(&cutoff.to_rfc3339()).unwrap_or_else(|| now.clone())
}

/// 管理面查询灯塔许可的过滤条件（`limit` 由调用方 clamp）。
#[derive(Debug, Clone, Default)]
pub struct LighthouseTaskFilter {
    /// 客户 / 租户 id（许可签发对象）。
    pub tenant_id: Option<String>,
    pub lighthouse_id: Option<String>,
    pub agent_id: Option<String>,
    pub limit: usize,
}

impl LighthouseTaskFilter {
    pub fn matches(&self, task: &LighthouseTask) -> bool {
        self.tenant_id
            .as_deref()
            .is_none_or(|tenant| tenant == task.tenant_id)
            && self
                .lighthouse_id
                .as_deref()
                .is_none_or(|id| id == task.lighthouse_id)
            && self
                .agent_id
                .as_deref()
                .is_none_or(|id| id == task.agent_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_round_trips() {
        assert_eq!(
            LighthouseKind::parse("internet"),
            Some(LighthouseKind::Internet)
        );
        assert_eq!(
            LighthouseKind::parse("internal"),
            Some(LighthouseKind::Internal)
        );
        assert_eq!(LighthouseKind::parse(" other "), None);
        assert_eq!(LighthouseKind::Internet.as_str(), "internet");
        assert_eq!(LighthouseKind::Internal.as_str(), "internal");
    }

    #[test]
    fn network_cidr_validation_accepts_v4_v6_and_rejects_bad_input() {
        assert!(validate_lighthouse_network("10.168.0.0/24").is_ok());
        assert!(validate_lighthouse_network("2001:db8::/32").is_ok());
        for bad in [
            "",
            "   ",
            "not-cidr",
            "10.0.0.0/33",
            "10.0.0.0",
            "10.0.0.0/a",
            "10.1.0.0/24 x",
        ] {
            assert!(validate_lighthouse_network(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn identifiers_are_strict_but_allow_internal_vantage_shapes() {
        assert!(validate_lighthouse_identifier("lighthouse_id", "internet").is_ok());
        assert!(validate_lighthouse_identifier("lighthouse_id", "internal-gw-001").is_ok());
        assert!(validate_lighthouse_identifier("lighthouse_id", "a:b_c.d").is_ok());
        assert!(validate_lighthouse_identifier("lighthouse_id", "  ").is_err());
        assert!(validate_lighthouse_identifier("lighthouse_id", "a/b").is_err());
        assert!(validate_lighthouse_identifier("lighthouse_id", &"a".repeat(129)).is_err());
    }

    #[test]
    fn endpoints_must_be_https_without_spaces() {
        assert!(validate_lighthouse_endpoint("https://light.example.com:19500", false).is_ok());
        assert!(validate_lighthouse_endpoint("http://127.0.0.1:19500", false).is_err());
        assert!(validate_lighthouse_endpoint("http://127.0.0.1:19500", true).is_ok());
        assert!(validate_lighthouse_endpoint("light.example.com", false).is_err());
        assert!(validate_lighthouse_endpoint("https://light example.com", false).is_err());
        assert!(validate_lighthouse_endpoint("", false).is_err());
    }

    #[test]
    fn lighthouse_node_deserializes_legacy_json_without_network() {
        let now = DateTime::now();
        let node = LighthouseNode {
            lighthouse_id: "internal-gw-1".to_string(),
            node_gateway_id: "gw-1".to_string(),
            kind: LighthouseKind::Internal,
            vantage_id: "internal-gw-1".to_string(),
            tenant_id: Some("tenant-a".to_string()),
            endpoint: "https://internal.example:19600".to_string(),
            ca_pem: None,
            network: Some("10.168.0.0/24".to_string()),
            registered_at: now.clone(),
            updated_at: now,
        };
        let mut value = serde_json::to_value(&node).expect("encode node");
        value
            .as_object_mut()
            .expect("object")
            .remove("network")
            .expect("network field");
        let parsed: LighthouseNode = serde_json::from_value(value).expect("legacy node decodes");
        assert!(
            parsed.network.is_none(),
            "旧存档/旧序列化不带 network 时必须兼容为 None"
        );
        assert_eq!(parsed.endpoint, node.endpoint);
    }

    #[test]
    fn defaults_match_the_documented_vantage_ids() {
        assert_eq!(
            default_lighthouse_id(LighthouseKind::Internet, "gw-1"),
            "internet"
        );
        assert_eq!(
            default_lighthouse_id(LighthouseKind::Internal, "gw-1"),
            "internal-gw-1"
        );
        assert_eq!(
            default_vantage_id(LighthouseKind::Internal, "gw-1"),
            "internal-gw-1"
        );
    }

    #[test]
    fn expiry_moves_forward() {
        let now = DateTime::now();
        let later = date_time_after_seconds(300);
        assert!(later.to_chrono() > now.to_chrono());
    }

    #[test]
    fn old_lighthouse_task_defaults_external_fields() {
        let now = DateTime::now();
        let task = LighthouseTask {
            probe_id: "prb_old".to_string(),
            lighthouse_id: "internet".to_string(),
            vantage_id: "internet".to_string(),
            kind: LighthouseKind::Internet,
            tenant_id: "tenant-a".to_string(),
            env_id: "env-default".to_string(),
            agent_id: "agent-1".to_string(),
            gateway_id: "gw-001".to_string(),
            mode: "existing_listener".to_string(),
            ports: Vec::new(),
            probe_token: "plt_old".to_string(),
            created_at: now.clone(),
            expires_at: now,
            pulled_at: None,
            external_addresses: Vec::new(),
            external_target_policy: None,
            external_addresses_truncated: false,
        };
        let mut value = serde_json::to_value(&task).expect("json");
        let object = value.as_object_mut().expect("object");
        object.remove("external_addresses");
        object.remove("external_target_policy");
        object.remove("external_addresses_truncated");
        let parsed: LighthouseTask = serde_json::from_value(value).expect("old payload");
        assert!(parsed.external_addresses.is_empty());
        assert!(parsed.external_target_policy.is_none());
        assert!(!parsed.external_addresses_truncated);
    }
}
