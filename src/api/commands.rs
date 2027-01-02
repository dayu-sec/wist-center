//! 指令（Command）资源：`/api/v1/admin/commands`。
//!
//! 契约见 `wist-design/doc/design/center/center-open-api.md` §6：
//! - `create` 负责受理与冻结（只写 `commands`，不碰队列）；
//! - `dispatch` 负责展开目标并入 `gateway_commands` 队列；
//! - 网关回执由 `wparse_proxy_api::report_command_result` 回填到 `target_commands`。
//!
//! 本期只开放网关本机可执行的两个种类（`diagnose` / `restart-*`），
//! 它们在网关侧**已有实现**，不需要网关发版即可端到端验证。

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wist_control::types::DateTime;

use crate::infra::{
    COMMAND_STATE_CANCELLED, COMMAND_STATE_VALIDATED, CommandRecord, TARGET_STATE_FAILED,
    TARGET_STATE_QUEUED, TargetCommandRecord, aggregate_state, new_secret_token,
    validate_lighthouse_network,
};

use super::{
    ApiState, PeerConnectInfo,
    admin_auth::require_admin_bearer,
    codes,
    error::ApiError,
    extract::{ApiJson, ApiQuery},
    rate_limit,
};

/// 单次 create 的目标上限（与设计文档 §6.6 一致；超出请走 rollout-plans）。
pub const MAX_TARGETS: usize = 50;
/// 指令默认有效期 / 上限。
const DEFAULT_TTL_SECONDS: i64 = 24 * 60 * 60;
const MAX_TTL_SECONDS: i64 = 7 * 24 * 60 * 60;
/// `Idempotency-Key` 长度上限。
const MAX_IDEMPOTENCY_KEY: usize = 128;
/// payload 上限（序列化后字节数）。
const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// 身份尚未拆成多 subject（P0 的后续项）：本期审计主体固定为 `admin`。
const ADMIN_ACTOR: &str = "admin";

/// `report-agents` 需要 gwlinkd ≥ 0.21.0：它才知道这个 wire kind，并负责环回拉取 + 转报。
pub(super) const REPORT_AGENTS_MIN_GWLINKD: &str = "0.21.0";

/// `investigate-agent` 需要 gwlinkd ≥ 0.22.0：它才知道这个 wire kind，并负责环回转发。
pub(super) const INVESTIGATE_MIN_GWLINKD: &str = "0.22.0";
/// 迁出通道命令（自检/观测/事实）需要 gwlinkd ≥ 0.28.0：它才知道这三个 wire kind。
pub(super) const AGENT_CHANNELS_MIN_GWLINKD: &str =
    wist_contracts::agent_channel::AGENT_CHANNELS_MIN_GWLINKD;
/// 发现快照立即重采需要 gwlinkd ≥ 0.38.0（认识 `fact-refresh-agent` 并环回转发）。
pub(super) const FACT_REFRESH_MIN_GWLINKD: &str = "0.38.0";

/// 发现快照立即重采的调用方 kind（复用 agentd 既有的 `refresh_facts`，不进 contracts 注册表）。
pub(crate) const AGENT_FACT_REFRESH_KIND: &str = "gateway.agent-fact-refresh";

/// 中心管理面三条迁出通道的调用方 kind（词表真源在 `wist_contracts::agent_channel`）。
pub(crate) use wist_contracts::agent_channel::{
    FACT_EXTRACT_CENTER_KIND as AGENT_FACT_EXTRACT_KIND,
    SELF_CHECK_CENTER_KIND as AGENT_SELF_CHECK_KIND,
    WATCH_FLOW_CENTER_KIND as AGENT_WATCH_FLOW_KIND,
};

/// 调查题面词表：直接引用 `wist-contracts` 注册表（不再手写第二份）。
///
/// 只包含 7 个 `EvidenceTable` 调查题面：`flow-watch` 已迁出到独立限时观测通道
/// （`command_kind=watch_flow`），不再走调查下发。
pub(crate) const INVESTIGATE_TOPICS: &[&str] =
    wist_contracts::investigation::INVESTIGATION_TOPIC_IDS;

/// gwlinkd 版本是否 ≥ `min`。
///
/// `Some(true)` = 满足；`Some(false)` = 已知太旧；`None` = 版本未知 / 认不出来。
/// 调用方对 `None` 的取向：**不拦**（无法判定时不在中心制造假阴性，命令回执仍会说真话）。
pub(super) fn gwlinkd_at_least(version: Option<&str>, min: &str) -> Option<bool> {
    fn core(value: &str) -> Option<Vec<u64>> {
        let normalized = wist_release::package::normalize_version(value);
        let mut parts = wist_release::package::parse_version(&normalized)?;
        // 补齐到三段：`0.21` 与 `0.21.0` 必须等价（Vec 的逐段比较会把前者当更旧）。
        while parts.len() < 3 {
            parts.push(0);
        }
        Some(parts)
    }
    let version = version?.trim();
    if version.is_empty() {
        return None;
    }
    Some(core(version)? >= core(min)?)
}

/// gwlinkd 是否支持 `report-agents`。
pub(super) fn gwlinkd_supports_report_agents(version: Option<&str>) -> Option<bool> {
    gwlinkd_at_least(version, REPORT_AGENTS_MIN_GWLINKD)
}

/// gwlinkd 是否支持 `investigate-agent`。
pub(super) fn gwlinkd_supports_investigate(version: Option<&str>) -> Option<bool> {
    gwlinkd_at_least(version, INVESTIGATE_MIN_GWLINKD)
}

/// 校验 `on_busy`：缺省 / `null` = 不传（由网关默认 `reject`）；其它值必须在闭集内。
pub(crate) fn normalize_investigate_on_busy(
    raw: Option<&str>,
) -> Result<Option<&'static str>, String> {
    wist_contracts::investigation::normalize_investigation_on_busy(raw)
}

#[derive(Debug, Clone, Copy)]
struct KindSpec {
    /// 调用方词表里的种类。
    kind: &'static str,
    /// 只允许的目标类型。
    target_type: &'static str,
    /// 高危种类必须先 `create`（`dispatch_now=false`）、再显式 `dispatch`。
    requires_explicit_dispatch: bool,
}

/// 本期开放的 `kind`。迁出通道的 kind 由 `wist_contracts::agent_channel` 注册表派生，
/// 不在下面重复列出；新增通道只需改注册表（与 wire 映射）。
const KINDS: &[KindSpec] = &[
    KindSpec {
        kind: "gateway.diagnose",
        target_type: "gateway",
        requires_explicit_dispatch: false,
    },
    // 立即上报 Agent 明细 / 数据清单：R0、无载荷。gwlinkd 环回拉网关机队后 mTLS 转报中心。
    KindSpec {
        kind: "gateway.report-agents",
        target_type: "gateway",
        requires_explicit_dispatch: false,
    },
    KindSpec {
        kind: "gateway.restart-process",
        target_type: "gateway",
        requires_explicit_dispatch: true,
    },
    // 一次性调查：`target = gateway`，payload 带 `agent_id` + 题面；`command_id` 由中心铸、
    // dispatch 时注入 wire body（报告与证据库索引都用它）。
    KindSpec {
        kind: "gateway.agent-investigate",
        target_type: "gateway",
        requires_explicit_dispatch: true,
    },
    // 发现快照立即重采（`refresh_facts`）：R0、无参数（payload 只带 `agent_id`）。
    // 与迁出通道同一条搬运路径，但复用 agentd 既有的 `refresh_facts`，不进注册表。
    KindSpec {
        kind: AGENT_FACT_REFRESH_KIND,
        target_type: "gateway",
        requires_explicit_dispatch: false,
    },
];

/// 词表里存在、但本期**未启用**的种类（明确拒绝，而不是当成未知）。
const NOT_ENABLED_KINDS: &[&str] = &[
    "gateway.refresh-policy",
    "gateway.bind-tenant",
    "gateway.publish-rules",
    "agent.refresh-facts",
    "agent.rotate-identity",
    "investigation.run",
];

fn kind_spec(kind: &str) -> Option<KindSpec> {
    if let Some(spec) = wist_contracts::agent_channel::agent_channel_by_center_kind(kind) {
        return Some(KindSpec {
            kind: spec.center_kind,
            target_type: "gateway",
            requires_explicit_dispatch: true,
        });
    }
    KINDS.iter().find(|spec| spec.kind == kind).copied()
}

/// 把一个已受理的 kind + payload 翻译成「投给网关的 wire kind + body」。
///
/// 返回 `Err` 携带可直接展示给调用方的参数错误（中心 422 的 message）。
fn wire_for_detail(kind: &str, payload: &Value) -> Result<(&'static str, Option<String>), String> {
    // 迁出通道：字段白名单与参数校验以 `wist_contracts::agent_channel` 为唯一真源。
    if wist_contracts::agent_channel::agent_channel_by_center_kind(kind).is_some() {
        let (wire_kind, body) =
            wist_contracts::agent_channel::normalize_center_agent_payload(kind, payload)?;
        return Ok((wire_kind, Some(body.to_string())));
    }
    if kind == "gateway.agent-investigate" {
        return investigation_wire_for(payload);
    }
    if kind == AGENT_FACT_REFRESH_KIND {
        return fact_refresh_wire_for(payload);
    }
    legacy_wire_for(kind, payload).ok_or_else(|| format!("payload does not match kind `{kind}`"))
}

/// 调查下发：题面与参数按 contracts 的题面 `params` 元数据透传；`path` 不开放。
///
/// `command_id` 不在这里注入 —— 幂等重放的 payload 比较不能受它影响，dispatch 阶段再加。
fn investigation_wire_for(payload: &Value) -> Result<(&'static str, Option<String>), String> {
    // 暴露面灯塔通道字段（`probe_token` / `lighthouses[]`；旧单灯塔 `probe_id` 兼容）
    // 不是题面参数：contracts 的题面校验不认识它们，这里先摘出来、校验后再放回规范化结果里。
    let probe = extract_probe_channel_fields(payload)?;
    let mut sanitized = payload.clone();
    if probe.is_some()
        && let Some(object) = sanitized.as_object_mut()
    {
        object.remove("probe_id");
        object.remove("probe_token");
        object.remove("lighthouses");
    }
    let mut body =
        wist_contracts::investigation::normalize_center_investigation_payload(&sanitized)?;
    if let Some(probe) = probe
        && let Some(object) = body.as_object_mut()
    {
        object.insert("probe_token".to_string(), Value::String(probe.probe_token));
        if let Some(probe_id) = probe.probe_id {
            object.insert("probe_id".to_string(), Value::String(probe_id));
        }
        if let Some(lighthouses) = probe.lighthouses {
            object.insert("lighthouses".to_string(), Value::Array(lighthouses));
        }
    }
    Ok((
        crate::wparse_proxy::KIND_INVESTIGATE_AGENT,
        Some(body.to_string()),
    ))
}

/// 发现快照立即重采：payload 只有 `agent_id`（无参数）；`command_id` 在 dispatch 阶段注入。
fn fact_refresh_wire_for(payload: &Value) -> Result<(&'static str, Option<String>), String> {
    let object = payload
        .as_object()
        .ok_or_else(|| "发现快照指令 payload 必须是 JSON 对象".to_string())?;
    let agent_id = object
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "agent_id 必须是非空字符串".to_string())?;
    if let Some(key) = object.keys().find(|key| key.as_str() != "agent_id") {
        return Err(format!("发现快照指令不接受参数 `{key}`"));
    }
    Ok((
        crate::wparse_proxy::KIND_FACT_REFRESH_AGENT,
        Some(json!({ "agent_id": agent_id }).to_string()),
    ))
}

/// payload 里是否已带灯塔探测通道字段（调用方显式提供时不再自动签发）。
fn payload_has_probe_channel(payload: &Value) -> bool {
    payload.get("probe_token").is_some()
        || payload.get("probe_id").is_some()
        || payload.get("lighthouses").is_some()
}

/// 暴露面调查派发时补上的灯塔探测通道：要投给网关的 wire body + 回显给运维的签发摘要。
struct ExposureProbeAttachment {
    wire_body: Option<String>,
    view: Option<Value>,
}

/// 暴露面调查走通用 `/commands` 时，在**派发阶段、真正入队前**补齐灯塔探测通道字段：
/// 与 Agent 详情专用入口（`admin_launch_agent_investigation`）同一口径——中心向灯塔入队许可，
/// 再把 `probe_token` / `lighthouses[]` 随 wire payload 下发（不写回存储 payload，
/// 否则会破坏幂等重放的 payload 比较）。调用方已显式带 probe 字段时原样不动。
/// 回执里带上签发摘要（`view`）：与 Agent 详情入口一样，运维能看到签了哪些灯塔 / 为什么没签。
/// 应在网关版本闸等前置校验通过后再调，避免许可白签。
#[allow(clippy::result_large_err)]
async fn attach_exposure_probe_channel(
    state: &ApiState,
    command: &CommandRecord,
    gateway_id: &str,
    wire_body: Option<String>,
) -> Result<ExposureProbeAttachment, Response> {
    if command.payload.get("topic").and_then(Value::as_str) != Some("exposure")
        || payload_has_probe_channel(&command.payload)
    {
        return Ok(ExposureProbeAttachment {
            wire_body,
            view: None,
        });
    }
    let agent_id = command
        .payload
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let channel =
        super::agent_investigations::exposure_light_probe_channel(state, gateway_id, agent_id)
            .await?;
    let Some((token, lighthouses)) = channel.fields else {
        // 没签发（跳因在 `view` 里）：wire 原样下发，回执仍把原因带给运维。
        return Ok(ExposureProbeAttachment {
            wire_body,
            view: channel.view,
        });
    };
    let mut body: Value = wire_body
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok())
        .unwrap_or_else(|| json!({}));
    let Some(object) = body.as_object_mut() else {
        return Ok(ExposureProbeAttachment {
            wire_body,
            view: channel.view,
        });
    };
    object.insert("probe_token".to_string(), Value::String(token));
    object.insert("lighthouses".to_string(), Value::Array(lighthouses));
    Ok(ExposureProbeAttachment {
        wire_body: Some(body.to_string()),
        view: channel.view,
    })
}

struct ProbeChannelFields {
    probe_token: String,
    probe_id: Option<String>,
    lighthouses: Option<Vec<Value>>,
}

/// 摘出并校验灯塔通道字段：仅 `exposure` 题面；`probe_token` 必填且长度受限；
/// `lighthouses[]` 逐项规范化（只保留契约内字段）或旧单灯塔 `probe_id`；二者至少有一个。
fn extract_probe_channel_fields(payload: &Value) -> Result<Option<ProbeChannelFields>, String> {
    let Some(object) = payload.as_object() else {
        return Ok(None);
    };
    let has_probe_fields = object.contains_key("probe_id")
        || object.contains_key("probe_token")
        || object.contains_key("lighthouses");
    if !has_probe_fields {
        return Ok(None);
    }
    let topic = object
        .get("topic")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if topic != "exposure" {
        return Err(
            "probe_id/probe_token/lighthouses are only valid for topic `exposure`".to_string(),
        );
    }
    let probe_token = bounded_probe_string(object.get("probe_token"), "probe_token", 512, true)?;
    let probe_id = match object.get("probe_id") {
        None | Some(Value::Null) => None,
        Some(value) => Some(bounded_probe_string(Some(value), "probe_id", 512, true)?),
    };
    let lighthouses = match object.get("lighthouses") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            if items.is_empty() {
                return Err("lighthouses must not be empty".to_string());
            }
            let mut normalized = Vec::with_capacity(items.len());
            for item in items {
                normalized.push(normalize_lighthouse_entry(item)?);
            }
            Some(normalized)
        }
        Some(_) => return Err("lighthouses must be an array".to_string()),
    };
    if probe_id.is_none() && lighthouses.is_none() {
        return Err("probe_id or lighthouses must be provided with probe_token".to_string());
    }
    Ok(Some(ProbeChannelFields {
        probe_token,
        probe_id,
        lighthouses,
    }))
}

fn bounded_probe_string(
    value: Option<&Value>,
    label: &str,
    max_len: usize,
    required: bool,
) -> Result<String, String> {
    match value {
        None | Some(Value::Null) if !required => Ok(String::new()),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!(
                    "{label} must be a non-empty string (<= {max_len} bytes)"
                ));
            }
            if trimmed.len() > max_len {
                return Err(format!(
                    "{label} must be a non-empty string (<= {max_len} bytes)"
                ));
            }
            Ok(trimmed.to_string())
        }
        _ => Err(format!(
            "{label} must be a non-empty string (<= {max_len} bytes)"
        )),
    }
}

fn normalize_lighthouse_entry(value: &Value) -> Result<Value, String> {
    let Some(object) = value.as_object() else {
        return Err("lighthouses[] must be an object".to_string());
    };
    let lighthouse_id = bounded_probe_string(
        object.get("lighthouse_id"),
        "lighthouses[].lighthouse_id",
        128,
        true,
    )?;
    let vantage_id = bounded_probe_string(
        object.get("vantage_id"),
        "lighthouses[].vantage_id",
        128,
        true,
    )?;
    let probe_id =
        bounded_probe_string(object.get("probe_id"), "lighthouses[].probe_id", 512, true)?;
    let kind = object
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    if kind != "internet" && kind != "internal" {
        return Err("lighthouses[].kind must be `internet` or `internal`".to_string());
    }
    let endpoint =
        bounded_probe_string(object.get("endpoint"), "lighthouses[].endpoint", 512, true)?;
    let mut normalized = json!({
        "lighthouse_id": lighthouse_id,
        "vantage_id": vantage_id,
        "kind": kind,
        "endpoint": endpoint,
        "probe_id": probe_id,
    });
    match object.get("ca_pem") {
        None | Some(Value::Null) => {}
        Some(Value::String(ca_pem)) => {
            if ca_pem.len() > 32 * 1024 {
                return Err("lighthouses[].ca_pem is too long".to_string());
            }
            normalized["ca_pem"] = Value::String(ca_pem.clone());
        }
        Some(_) => return Err("lighthouses[].ca_pem must be a string".to_string()),
    }
    match object.get("network") {
        None | Some(Value::Null) => {}
        Some(Value::String(network)) => {
            let network = network.trim();
            validate_lighthouse_network(network)
                .map_err(|message| format!("lighthouses[].network invalid: {message}"))?;
            normalized["network"] = Value::String(network.to_string());
        }
        Some(_) => return Err("lighthouses[].network must be a string".to_string()),
    }
    Ok(normalized)
}

/// 旧兼容入口：返回 `None` 表示 payload 不合法（供现有调用点/测试使用）。
#[cfg(test)]
fn wire_for(kind: &str, payload: &Value) -> Option<(&'static str, Option<String>)> {
    wire_for_detail(kind, payload).ok()
}

fn legacy_wire_for(kind: &str, payload: &Value) -> Option<(&'static str, Option<String>)> {
    match kind {
        // `diagnose` 的载荷固定为空：gwlinkd 自己决定体检项。
        "gateway.diagnose" => Some(("diagnose", None)),
        // 立即上报 Agent 明细：载荷固定为空（要报什么由 gwlinkd 环回面决定）。
        "gateway.report-agents" => Some((crate::wparse_proxy::KIND_REPORT_AGENTS, None)),
        "gateway.restart-process" => {
            let process = payload.get("process").and_then(Value::as_str)?;
            match process {
                "gateway" => Some(("restart-gateway", None)),
                "gwlinkd" => Some(("restart-gwlinkd", None)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn wire_kind_carries_command_id(wire_kind: &str) -> bool {
    wire_kind == crate::wparse_proxy::KIND_INVESTIGATE_AGENT
        || wire_kind == crate::wparse_proxy::KIND_FACT_REFRESH_AGENT
        || wist_contracts::agent_channel::agent_channel_by_wire_kind(wire_kind).is_some()
}

/// 把中心铸的 `command_id` 放进 wire body（调查用）。
///
/// body 是一段由 [`wire_for_detail`] 生成的 JSON 对象；解析不了就当空对象重建，
/// 不因此让一条已受理的命令派不出去（真正的校验已在 `wire_for_detail` 里做过）。
fn inject_command_id(body: &str, command_id: &str) -> String {
    let mut value: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
    if let Some(map) = value.as_object_mut() {
        map.insert(
            "command_id".to_string(),
            Value::String(command_id.to_string()),
        );
    }
    value.to_string()
}

// ── 请求 / 响应 ──────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
pub struct CommandTargetSpec {
    #[serde(rename = "type")]
    pub target_type: String,
    pub ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateCommandRequest {
    pub kind: String,
    pub target: CommandTargetSpec,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default)]
    pub reason: Option<String>,
    /// 报文里自报的发起人：只用于展示与审计，**不参与授权**。
    #[serde(default)]
    pub requested_by: Option<String>,
    #[serde(default)]
    pub dispatch_now: Option<bool>,
    #[serde(default)]
    pub expires_at: Option<DateTime>,
}

#[derive(Debug, Default, Deserialize)]
pub struct DispatchCommandRequest {
    /// 只能在创建时冻结的目标集合内**收窄**；`None` = 全量。
    #[serde(default)]
    pub target_ids: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct CommandListQuery {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct CommandTargetView {
    #[serde(rename = "type")]
    pub target_type: String,
    pub ids: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct TargetCommandView {
    pub target_id: String,
    pub target_command_id: String,
    pub state: String,
    pub attempts: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_status: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CommandView {
    pub command_id: String,
    pub request_id: String,
    pub kind: String,
    pub state: String,
    pub target: CommandTargetView,
    pub payload: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    pub created_by: String,
    pub created_at: DateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatched_at: Option<DateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dispatched_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancelled_at: Option<DateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub targets: Vec<TargetCommandView>,
}

impl CommandView {
    fn from_records(command: &CommandRecord, targets: &[TargetCommandRecord]) -> Self {
        Self {
            command_id: command.command_id.clone(),
            request_id: command.request_id.clone(),
            kind: command.kind.clone(),
            state: command.state.clone(),
            target: CommandTargetView {
                target_type: command.target_type.clone(),
                ids: command.target_ids.clone(),
            },
            payload: command.payload.clone(),
            reason: command.reason.clone(),
            requested_by: command.requested_by.clone(),
            created_by: command.created_by.clone(),
            created_at: command.created_at.clone(),
            expires_at: command.expires_at.clone(),
            dispatched_at: command.dispatched_at.clone(),
            dispatched_by: command.dispatched_by.clone(),
            cancelled_at: command.cancelled_at.clone(),
            last_error: command.last_error.clone(),
            targets: targets
                .iter()
                .map(|target| TargetCommandView {
                    target_id: target.target_id.clone(),
                    target_command_id: target.target_command_id.clone(),
                    state: target.state.clone(),
                    attempts: target.attempts,
                    result_status: target.result_status,
                    result_error: target.result_error.clone(),
                })
                .collect(),
        }
    }
}

/// 指令响应体：`CommandView` + 派发时可能带上的 `light_probe` 摘要
/// （与 Agent 详情「调查」回执同口径；未签发 / 非暴露面调查时不带这个字段）。
fn command_view_body(
    command: &CommandRecord,
    targets: &[TargetCommandRecord],
    light_probe: Option<Value>,
) -> Value {
    let mut body = serde_json::to_value(CommandView::from_records(command, targets))
        .unwrap_or_else(|_| json!({}));
    if let Some(view) = light_probe
        && let Some(object) = body.as_object_mut()
    {
        object.insert("light_probe".to_string(), view);
    }
    body
}

/// `payload.agent_id` 在目标网关下是否存在：中心只知道上报过的 agent
/// （`agent_status` 里没有 = 没见过这台机器）。
///
/// 与 Agent 详情专用入口（`admin_launch_agent_investigation`）同一口径：建命令前就按网关逐个
/// 核对，直接回 404，不像以前那样等网关回 `agent_not_found`。
#[allow(clippy::result_large_err)]
async fn ensure_payload_agent_exists(
    state: &ApiState,
    target_ids: &[String],
    payload: &Value,
) -> Result<(), Response> {
    let Some(agent_id) = payload
        .get("agent_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return Ok(());
    };
    for gateway_id in target_ids {
        let agents = state
            .store
            .list_agents_by_gateway(gateway_id)
            .await
            .map_err(|err| store_error("failed to load agent status", err))?;
        if !agents.iter().any(|agent| agent.agent_id == agent_id) {
            return Err(ApiError::not_found(
                codes::AGENT_NOT_FOUND,
                format!("unknown agent `{agent_id}` on gateway `{gateway_id}`"),
            )
            .into_response());
        }
    }
    Ok(())
}

// ── 处理器 ───────────────────────────────────────────────────────────────

/// `POST /api/v1/admin/commands`
pub async fn create_command(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    ApiJson(request): ApiJson<CreateCommandRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }

    let Some(request_id) = idempotency_key(&headers) else {
        return ApiError::bad_request(
            codes::IDEMPOTENCY_KEY_REQUIRED,
            "Idempotency-Key header is required",
        )
        .into_response();
    };

    let kind = request.kind.trim();
    let Some(spec) = kind_spec(kind) else {
        let code = if NOT_ENABLED_KINDS.contains(&kind) {
            codes::COMMAND_KIND_NOT_ALLOWED
        } else {
            codes::COMMAND_KIND_UNKNOWN
        };
        return ApiError::bad_request(code, format!("kind `{kind}` is not accepted"))
            .into_response();
    };
    if request.target.target_type.trim() != spec.target_type {
        return ApiError::bad_request(
            codes::COMMAND_PAYLOAD_INVALID,
            format!(
                "kind `{kind}` only accepts target.type={}",
                spec.target_type
            ),
        )
        .into_response();
    }

    // 目标：去重（保序）+ 非空 + 上限。
    let mut seen = HashSet::new();
    let mut target_ids = Vec::new();
    for id in &request.target.ids {
        let id = id.trim();
        if id.is_empty() {
            return ApiError::bad_request(
                codes::COMMAND_TARGET_NOT_FOUND,
                "target ids must not be empty",
            )
            .into_response();
        }
        if seen.insert(id.to_string()) {
            target_ids.push(id.to_string());
        }
    }
    if target_ids.is_empty() {
        return ApiError::bad_request(
            codes::COMMAND_TARGET_NOT_FOUND,
            "target.ids must not be empty",
        )
        .into_response();
    }
    if target_ids.len() > MAX_TARGETS {
        return ApiError::bad_request(
            codes::COMMAND_TARGET_LIMIT_EXCEEDED,
            format!(
                "at most {MAX_TARGETS} targets per command; use /api/v1/admin/rollout-plans for larger batches"
            ),
        )
        .into_response();
    }
    // 一次取全量网关（FileStore 的 `get_gateway` 每次都重读整个快照，逐个查会放大 50 次）。
    let known_gateways: HashSet<String> = match state.store.list_gateways().await {
        Ok(gateways) => gateways
            .into_iter()
            .map(|gateway| gateway.gateway_id)
            .collect(),
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::COMMAND_STORE_UNAVAILABLE,
                "failed to load targets",
                err,
            )
            .into_response();
        }
    };
    if let Some(unknown) = target_ids
        .iter()
        .find(|target_id| !known_gateways.contains(target_id.as_str()))
    {
        return ApiError::not_found(
            codes::COMMAND_TARGET_NOT_FOUND,
            format!("unknown target `{unknown}`"),
        )
        .into_response();
    }

    let payload = request.payload.unwrap_or_else(|| json!({}));
    if serde_json::to_vec(&payload)
        .map(|raw| raw.len())
        .unwrap_or(usize::MAX)
        > MAX_PAYLOAD_BYTES
    {
        return ApiError::unprocessable(
            codes::COMMAND_PAYLOAD_INVALID,
            format!("payload exceeds {MAX_PAYLOAD_BYTES} bytes"),
        )
        .into_response();
    }
    if let Err(detail) = wire_for_detail(kind, &payload) {
        return ApiError::unprocessable(codes::COMMAND_PAYLOAD_INVALID, detail).into_response();
    }
    // 暴露面调查的灯塔探测通道（`probe_token` / `lighthouses[]`）由中心在派发时自动签发，
    // 一次只能对应一台目标网关（许可与取件号绑定到具体网关 + agent）。
    if kind == "gateway.agent-investigate"
        && payload.get("topic").and_then(Value::as_str) == Some("exposure")
        && !payload_has_probe_channel(&payload)
        && target_ids.len() != 1
    {
        return ApiError::unprocessable(
            codes::COMMAND_PAYLOAD_INVALID,
            format!(
                "暴露面调查自动签发灯塔探测授权仅支持单个目标网关（当前 {} 个）",
                target_ids.len()
            ),
        )
        .into_response();
    }

    let dispatch_now = request.dispatch_now.unwrap_or(true);
    if spec.requires_explicit_dispatch && dispatch_now {
        return ApiError::bad_request(
            codes::COMMAND_KIND_NOT_ALLOWED,
            format!(
                "kind `{kind}` must be created with dispatch_now=false, then dispatched explicitly"
            ),
        )
        .into_response();
    }

    let now = DateTime::now();
    let expires_at = match request.expires_at {
        Some(value) => {
            if value <= now {
                return ApiError::bad_request(
                    codes::COMMAND_PAYLOAD_INVALID,
                    "expires_at must be in the future",
                )
                .into_response();
            }
            let max = now.clone().to_chrono() + chrono::Duration::seconds(MAX_TTL_SECONDS);
            if value.to_chrono() > max {
                return ApiError::bad_request(
                    codes::COMMAND_PAYLOAD_INVALID,
                    format!("expires_at must be within {MAX_TTL_SECONDS} seconds"),
                )
                .into_response();
            }
            value
        }
        None => DateTime::from_rfc3339(
            &(now.clone().to_chrono() + chrono::Duration::seconds(DEFAULT_TTL_SECONDS))
                .to_rfc3339(),
        )
        .unwrap_or_else(|| now.clone()),
    };

    // 幂等重放：同 key 同 body 返回原指令；异 body 冲突。
    match state.store.find_command_by_request_id(&request_id).await {
        Ok(Some(existing)) => {
            let same = existing.kind == kind
                && existing.target_type == spec.target_type
                && existing.target_ids == target_ids
                && existing.payload == payload;
            if !same {
                return ApiError::conflict(
                    codes::COMMAND_IDEMPOTENCY_CONFLICT,
                    "Idempotency-Key was already used with a different body",
                )
                .into_response();
            }
            let targets = state
                .store
                .list_target_commands(&existing.command_id)
                .await
                .unwrap_or_default();
            return Json(CommandView::from_records(&existing, &targets)).into_response();
        }
        Ok(None) => {}
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::COMMAND_STORE_UNAVAILABLE,
                "failed to check idempotency key",
                err,
            )
            .into_response();
        }
    }

    // Agent 存在性：与 Agent 详情「调查」入口同一口径，建命令前按目标网关逐个核对（重放命中
    // 已有指令时不查，避免重试被误伤）。
    if let Err(response) = ensure_payload_agent_exists(&state, &target_ids, &payload).await {
        return response;
    }

    let command = CommandRecord {
        command_id: new_secret_token("cmd").unwrap_or_default(),
        request_id,
        kind: kind.to_string(),
        target_type: spec.target_type.to_string(),
        target_ids,
        payload,
        reason: request.reason.filter(|value| !value.trim().is_empty()),
        requested_by: request
            .requested_by
            .filter(|value| !value.trim().is_empty()),
        state: COMMAND_STATE_VALIDATED.to_string(),
        created_by: ADMIN_ACTOR.to_string(),
        created_at: now,
        dispatched_at: None,
        dispatched_by: None,
        expires_at: Some(expires_at),
        cancelled_at: None,
        last_error: None,
    };
    if let Err(err) = state.store.insert_command(&command, &[]).await {
        // 并发双发（同一 `Idempotency-Key`）可能同时越过了上面的重放检查：
        // 唯一约束会拒掉后到的一条，这里按“重放”再查一次，避免把正常的重试报成 500。
        if let Ok(Some(existing)) = state
            .store
            .find_command_by_request_id(&command.request_id)
            .await
        {
            let same = existing.kind == command.kind
                && existing.target_type == command.target_type
                && existing.target_ids == command.target_ids
                && existing.payload == command.payload;
            if same {
                let targets = state
                    .store
                    .list_target_commands(&existing.command_id)
                    .await
                    .unwrap_or_default();
                return Json(CommandView::from_records(&existing, &targets)).into_response();
            }
            return ApiError::conflict(
                codes::COMMAND_IDEMPOTENCY_CONFLICT,
                "Idempotency-Key was already used with a different body",
            )
            .into_response();
        }
        return store_error("failed to create command", err);
    }

    if dispatch_now {
        match dispatch_inner(&state, &command, None).await {
            Ok((updated, light_probe)) => {
                let targets = state
                    .store
                    .list_target_commands(&updated.command_id)
                    .await
                    .unwrap_or_default();
                (
                    StatusCode::CREATED,
                    Json(command_view_body(&updated, &targets, light_probe)),
                )
                    .into_response()
            }
            Err(response) => response,
        }
    } else {
        (
            StatusCode::CREATED,
            Json(CommandView::from_records(&command, &[])),
        )
            .into_response()
    }
}

/// `POST /api/v1/admin/commands/{command_id}:dispatch`
pub async fn dispatch_command(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    Path(command_id): Path<String>,
    ApiJson(request): ApiJson<DispatchCommandRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let command = match load_command(&state, &command_id).await {
        Ok(Some(command)) => command,
        Ok(None) => return command_not_found(&command_id),
        Err(response) => return response,
    };
    if command.state != COMMAND_STATE_VALIDATED {
        return ApiError::conflict(
            codes::COMMAND_STATE_CONFLICT,
            format!(
                "command is {}, only validated can be dispatched",
                command.state
            ),
        )
        .into_response();
    }
    if let Some(expires_at) = &command.expires_at
        && *expires_at <= DateTime::now()
    {
        return ApiError::conflict(codes::COMMAND_STATE_CONFLICT, "command is expired")
            .into_response();
    }

    match dispatch_inner(&state, &command, request.target_ids).await {
        Ok((updated, light_probe)) => {
            let targets = state
                .store
                .list_target_commands(&updated.command_id)
                .await
                .unwrap_or_default();
            (
                StatusCode::ACCEPTED,
                Json(command_view_body(&updated, &targets, light_probe)),
            )
                .into_response()
        }
        Err(response) => response,
    }
}

/// `POST /api/v1/admin/commands/{command_id}:cancel`
pub async fn cancel_command(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    Path(command_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let mut command = match load_command(&state, &command_id).await {
        Ok(Some(command)) => command,
        Ok(None) => return command_not_found(&command_id),
        Err(response) => return response,
    };
    if command.is_terminal() {
        return ApiError::conflict(
            codes::COMMAND_STATE_CONFLICT,
            format!("command is already {}", command.state),
        )
        .into_response();
    }
    // 本期只支持「未投递」的取消：已入队的行在 `gateway_commands` 里，
    // 队列没有撤回 API（gwlinkd 仍会取走执行）。不做“以为撤了其实没撤”的假承诺。
    if command.state != COMMAND_STATE_VALIDATED {
        return ApiError::conflict(
            codes::COMMAND_STATE_CONFLICT,
            format!(
                "command is {}; only validated (not dispatched) commands can be cancelled",
                command.state
            ),
        )
        .into_response();
    }
    command.state = COMMAND_STATE_CANCELLED.to_string();
    command.cancelled_at = Some(DateTime::now());
    if let Err(err) = state.store.save_command(&command).await {
        return store_error("failed to cancel command", err);
    }
    let targets = state
        .store
        .list_target_commands(&command.command_id)
        .await
        .unwrap_or_default();
    Json(CommandView::from_records(&command, &targets)).into_response()
}

/// `GET /api/v1/admin/commands`
pub async fn list_commands(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    ApiQuery(query): ApiQuery<CommandListQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let limit = query.limit.unwrap_or(20).clamp(1, 200);
    let normalized = |value: Option<String>| {
        value
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let state_filter = normalized(query.state);
    let kind = normalized(query.kind);
    match state
        .store
        .list_commands(state_filter.as_deref(), kind.as_deref(), limit)
        .await
    {
        Ok(commands) => {
            let mut views = Vec::with_capacity(commands.len());
            for command in commands {
                let targets = state
                    .store
                    .list_target_commands(&command.command_id)
                    .await
                    .unwrap_or_default();
                views.push(CommandView::from_records(&command, &targets));
            }
            Json(views).into_response()
        }
        Err(err) => store_error("failed to list commands", err),
    }
}

/// `GET /api/v1/admin/commands/{command_id}`
pub async fn get_command(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    Path(command_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let command = match load_command(&state, &command_id).await {
        Ok(Some(command)) => command,
        Ok(None) => return command_not_found(&command_id),
        Err(response) => return response,
    };
    let targets = state
        .store
        .list_target_commands(&command.command_id)
        .await
        .unwrap_or_default();
    Json(CommandView::from_records(&command, &targets)).into_response()
}

/// `GET /api/v1/admin/commands/{command_id}/targets/{target_command_id}`
pub async fn get_target_command(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    Path((command_id, target_command_id)): Path<(String, String)>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.get_target_command(&target_command_id).await {
        Ok(Some(target)) if target.command_id == command_id => Json(json!({
            "target_id": target.target_id,
            "target_command_id": target.target_command_id,
            "state": target.state,
            "attempts": target.attempts,
            "result_status": target.result_status,
            "result_error": target.result_error,
            "result_body": target.result_body,
        }))
        .into_response(),
        Ok(_) => ApiError::not_found(codes::COMMAND_NOT_FOUND, "target command not found")
            .into_response(),
        Err(err) => store_error("failed to load target command", err),
    }
}

/// 旧入口 `POST /api/v1/gateway/agents/dispatch`：一个发布周期后删除。
pub async fn agent_fleet_dispatch_moved() -> Response {
    let mut response = ApiError::new(
        StatusCode::GONE,
        codes::COMMAND_ENDPOINT_MOVED,
        "moved to POST /api/v1/admin/commands",
    )
    .into_response();
    response.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_static("/api/v1/admin/commands"),
    );
    response
}

/// 网关回执 → 回填逐目标记录并重算聚合状态。
///
/// 由 `wparse_proxy_api::report_command_result` 调用；对**不是**由本资源创建的队列命令
/// （如规则发布）直接忽略（查不到 target 行 → 返回）。
pub(crate) async fn reconcile_result(
    state: &ApiState,
    target_command_id: &str,
    status_code: u16,
    error: Option<String>,
    body: Option<String>,
) {
    let target = match state.store.get_target_command(target_command_id).await {
        Ok(Some(target)) => target,
        Ok(None) => return,
        Err(err) => {
            log::warn!(
                "event=CommandResultLoadFailed target_command_id={} err={}",
                target_command_id,
                err
            );
            return;
        }
    };
    let mut target = target;
    let succeeded = error.is_none() && status_code < 400;
    target.state = if succeeded {
        crate::infra::TARGET_STATE_SUCCEEDED.to_string()
    } else {
        TARGET_STATE_FAILED.to_string()
    };
    target.result_status = Some(i32::from(status_code));
    target.result_error = error;
    target.result_body = body;
    target.updated_at = DateTime::now();
    if let Err(err) = state.store.save_target_command(&target).await {
        log::warn!(
            "event=CommandResultSaveFailed target_command_id={} err={}",
            target_command_id,
            err
        );
        return;
    }

    let parent_id = target.command_id.clone();
    let mut command = match state.store.get_command(&parent_id).await {
        Ok(Some(command)) => command,
        Ok(None) => return,
        Err(err) => {
            log::warn!(
                "event=CommandAggregateLoadFailed command_id={} err={}",
                parent_id,
                err
            );
            return;
        }
    };
    let targets = match state.store.list_target_commands(&parent_id).await {
        Ok(targets) => targets,
        Err(err) => {
            log::warn!(
                "event=CommandAggregateTargetsFailed command_id={} err={}",
                parent_id,
                err
            );
            return;
        }
    };
    command.state = aggregate_state(&targets);
    if let Err(err) = state.store.save_command(&command).await {
        log::warn!(
            "event=CommandAggregateSaveFailed command_id={} err={}",
            parent_id,
            err
        );
    }
}

// ── 内部 ─────────────────────────────────────────────────────────────────

/// 铸号 → 落库 → 展开目标入队（供资源型端点复用，例如「发起调查」）。
///
/// 与 `POST /admin/commands` 的差别：没有调用方的 `Idempotency-Key`（资源端点自己定义幂等语义），
/// 用一个随机 `request_id` 占位（它只负担唯一约束）。
#[allow(clippy::result_large_err)]
pub(crate) async fn create_and_dispatch(
    state: &ApiState,
    kind: &str,
    target_ids: Vec<String>,
    payload: Value,
    reason: Option<String>,
    requested_by: Option<String>,
) -> Result<CommandRecord, Response> {
    let Some(spec) = kind_spec(kind) else {
        return Err(ApiError::bad_request(
            codes::COMMAND_KIND_UNKNOWN,
            format!("kind `{kind}` is not accepted"),
        )
        .into_response());
    };
    if target_ids.is_empty() {
        return Err(ApiError::bad_request(
            codes::COMMAND_TARGET_NOT_FOUND,
            "target.ids must not be empty",
        )
        .into_response());
    }
    if let Err(detail) = wire_for_detail(kind, &payload) {
        return Err(
            ApiError::unprocessable(codes::COMMAND_PAYLOAD_INVALID, detail).into_response(),
        );
    }
    let now = DateTime::now();
    let expires_at = DateTime::from_rfc3339(
        &(now.clone().to_chrono() + chrono::Duration::seconds(DEFAULT_TTL_SECONDS)).to_rfc3339(),
    )
    .unwrap_or_else(|| now.clone());
    let command = CommandRecord {
        command_id: new_secret_token("cmd").unwrap_or_default(),
        request_id: new_secret_token("req").unwrap_or_default(),
        kind: kind.to_string(),
        target_type: spec.target_type.to_string(),
        target_ids,
        payload,
        reason,
        requested_by: requested_by.filter(|value| !value.trim().is_empty()),
        state: COMMAND_STATE_VALIDATED.to_string(),
        created_by: ADMIN_ACTOR.to_string(),
        created_at: now,
        dispatched_at: None,
        dispatched_by: None,
        expires_at: Some(expires_at),
        cancelled_at: None,
        last_error: None,
    };
    if let Err(err) = state.store.insert_command(&command, &[]).await {
        return Err(store_error("failed to create command", err));
    }
    // 开放面回执不带灯塔探测摘要（它自己的响应体另行组装）。
    dispatch_inner(state, &command, None)
        .await
        .map(|(command, _)| command)
}

// axum `Response` 作为 Err 载荷是刻意设计：调用方直接 `if let Err(response) = ... { return response; }`。
#[allow(clippy::result_large_err)]
async fn load_command(
    state: &ApiState,
    command_id: &str,
) -> Result<Option<CommandRecord>, Response> {
    state.store.get_command(command_id).await.map_err(|err| {
        ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::COMMAND_STORE_UNAVAILABLE,
            "failed to load command",
            err,
        )
        .into_response()
    })
}

fn command_not_found(command_id: &str) -> Response {
    ApiError::not_found(
        codes::COMMAND_NOT_FOUND,
        format!("command `{command_id}` not found"),
    )
    .into_response()
}

fn store_error(message: &str, err: wist_error::StoreError) -> Response {
    ApiError::internal_with(
        StatusCode::INTERNAL_SERVER_ERROR,
        codes::COMMAND_STORE_UNAVAILABLE,
        message,
        err,
    )
    .into_response()
}

pub(super) fn idempotency_key(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get("Idempotency-Key")
        .and_then(|value| value.to_str().ok())?
        .trim();
    if raw.is_empty() || raw.len() > MAX_IDEMPOTENCY_KEY {
        return None;
    }
    Some(raw.to_string())
}

/// 中心内部入口（开放面）的「幂等创建 + 立即下发」。
///
/// 与 `create_command` 的差别：不跑管理面的 target 校验（调用方已经把唯一目标解析好了），
/// 也不接受 `dispatch_now=false`；`gateway.agent-investigate` 在这里是**内部可信调用**，
/// 不受「必须先冻结再显式派发」那条管理面规则限制。
#[allow(clippy::result_large_err)]
pub(super) async fn create_and_dispatch_idempotent(
    state: &ApiState,
    request_id: &str,
    kind: &str,
    target_ids: Vec<String>,
    payload: Value,
    reason: Option<String>,
    requested_by: Option<String>,
) -> Result<CommandRecord, Response> {
    let spec = kind_spec(kind).ok_or_else(|| {
        ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::COMMAND_KIND_UNKNOWN,
            format!("center-internal kind `{kind}` is not registered"),
            kind,
        )
        .into_response()
    })?;

    // 幂等重放：同 key 同 body 返回原指令；异 body 冲突。
    match state.store.find_command_by_request_id(request_id).await {
        Ok(Some(existing)) => {
            let existing =
                replay_or_conflict(existing, kind, spec.target_type, &target_ids, &payload)?;
            return redispatch_if_validated(state, existing).await;
        }
        Ok(None) => {}
        Err(err) => {
            return Err(ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::COMMAND_STORE_UNAVAILABLE,
                "failed to check idempotency key",
                err,
            )
            .into_response());
        }
    }

    let now = DateTime::now();
    let expires_at = DateTime::from_rfc3339(
        &(now.clone().to_chrono() + chrono::Duration::seconds(DEFAULT_TTL_SECONDS)).to_rfc3339(),
    )
    .unwrap_or_else(|| now.clone());
    let command = CommandRecord {
        command_id: new_secret_token("cmd").unwrap_or_default(),
        request_id: request_id.to_string(),
        kind: kind.to_string(),
        target_type: spec.target_type.to_string(),
        target_ids,
        payload,
        reason,
        requested_by,
        state: COMMAND_STATE_VALIDATED.to_string(),
        // 开放面的审计主体是凭据 subject；这里已经由调用方填进 `requested_by`，
        // `created_by` 只区分「中心内部下发」与「管理面手工下发」。
        created_by: "open-api".to_string(),
        created_at: now,
        dispatched_at: None,
        dispatched_by: None,
        expires_at: Some(expires_at),
        cancelled_at: None,
        last_error: None,
    };

    if let Err(err) = state.store.insert_command(&command, &[]).await {
        // 并发双发（同一 `Idempotency-Key`）可能同时越过上面的重放检查：
        // 唯一约束会拒掉后到的一条，这里按「重放」再查一次。
        if let Ok(Some(existing)) = state
            .store
            .find_command_by_request_id(&command.request_id)
            .await
        {
            let existing = replay_or_conflict(
                existing,
                &command.kind,
                &command.target_type,
                &command.target_ids,
                &command.payload,
            )?;
            return redispatch_if_validated(state, existing).await;
        }
        return Err(store_error("failed to create command", err));
    }

    // 开放面回执不带灯塔探测摘要（它自己的响应体另行组装）。
    dispatch_inner(state, &command, None)
        .await
        .map(|(command, _)| command)
}

/// 重放时：**只有「已冻结但没派发」的命令才补派发**。
///
/// 为什么需要：`insert_command` 成功、`dispatch_inner` 失败（队列不可用）时，命令会停在
/// `validated`。如果重放直接返回它，调用方会拿到 202 却什么也没下发 —— 静默丢失。
/// 过期 / 已取消 / 已在队列中的命令原样返回，**不因重试复活**。
#[allow(clippy::result_large_err)]
async fn redispatch_if_validated(
    state: &ApiState,
    command: CommandRecord,
) -> Result<CommandRecord, Response> {
    if command.state != COMMAND_STATE_VALIDATED {
        return Ok(command);
    }
    if let Some(expires_at) = &command.expires_at
        && *expires_at <= DateTime::now()
    {
        return Err(ApiError::conflict(
            codes::COMMAND_STATE_CONFLICT,
            "command expired; use a new Idempotency-Key",
        )
        .into_response());
    }
    dispatch_inner(state, &command, None)
        .await
        .map(|(command, _)| command)
}

/// 重放判定：同 kind / target / payload 视为同一请求，异则 409。
#[allow(clippy::result_large_err)]
fn replay_or_conflict(
    existing: CommandRecord,
    kind: &str,
    target_type: &str,
    target_ids: &[String],
    payload: &Value,
) -> Result<CommandRecord, Response> {
    let same = existing.kind == kind
        && existing.target_type == target_type
        && existing.target_ids == target_ids
        && &existing.payload == payload;
    if same {
        return Ok(existing);
    }
    Err(ApiError::conflict(
        codes::COMMAND_IDEMPOTENCY_CONFLICT,
        "Idempotency-Key was already used with a different body",
    )
    .into_response())
}

/// 展开目标并入队。调用方已做「状态必须是 validated」的判定。
///
/// 第二个返回值：派发时自动签发的灯塔探测授权摘要（仅暴露面调查会有）。
#[allow(clippy::result_large_err)]
async fn dispatch_inner(
    state: &ApiState,
    command: &CommandRecord,
    requested: Option<Vec<String>>,
) -> Result<(CommandRecord, Option<Value>), Response> {
    let Some(proxy) = state.proxy.as_ref() else {
        return Err(ApiError::unavailable(
            codes::COMMAND_STORE_UNAVAILABLE,
            "command queue is not enabled on this center (PostgreSQL required)",
        )
        .into_response());
    };

    // 收窄：只允许创建时冻结集合的子集，且顺序按冻结集合。
    let selected: Vec<String> = match requested {
        Some(ids) => {
            let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
            let mut out = Vec::new();
            for id in &command.target_ids {
                if wanted.contains(id.as_str()) {
                    out.push(id.clone());
                }
            }
            if out.is_empty() {
                return Err(ApiError::bad_request(
                    codes::COMMAND_TARGET_NOT_FOUND,
                    "no target selected from this command",
                )
                .into_response());
            }
            out
        }
        None => command.target_ids.clone(),
    };

    let (wire_kind, wire_body) =
        wire_for_detail(&command.kind, &command.payload).map_err(|detail| {
            ApiError::unprocessable(codes::COMMAND_PAYLOAD_INVALID, detail).into_response()
        })?;
    // 隔离闸门：隔离的网关**不进下发队列**。卡在「真正入队」这一步而不是 create：
    // create 只是冻结（不碰队列），先冻结、等解除隔离再派发是合理的工作流。
    let gateways = state
        .store
        .list_gateways()
        .await
        .map_err(|err| store_error("failed to load gateways", err))?;
    let quarantined: Vec<&str> = selected
        .iter()
        .map(String::as_str)
        .filter(|gateway_id| {
            gateways.iter().any(|gateway| {
                gateway.gateway_id == *gateway_id
                    && super::admin_ops::gateway_is_quarantined(gateway)
            })
        })
        .collect();
    if !quarantined.is_empty() {
        return Err(ApiError::conflict(
            codes::GATEWAY_QUARANTINED,
            format!(
                "quarantined target(s): {}（隔离中的网关不参与下发，先解除隔离）",
                quarantined.join(", ")
            ),
        )
        .into_response());
    }
    // 暴露面调查（走通用 `/commands` 时）：不在这里签发灯塔探测许可——
    // 先只确认只能单目标（许可/取件号绑定网关 + agent），真正入队前（版本闸等通过后）再签。
    let needs_exposure_probe = wire_kind == crate::wparse_proxy::KIND_INVESTIGATE_AGENT
        && command.payload.get("topic").and_then(Value::as_str) == Some("exposure")
        && !payload_has_probe_channel(&command.payload);
    if needs_exposure_probe && selected.len() != 1 {
        return Err(ApiError::unprocessable(
            codes::COMMAND_PAYLOAD_INVALID,
            format!(
                "暴露面调查自动签发灯塔探测授权仅支持单个目标网关（当前 {} 个）",
                selected.len()
            ),
        )
        .into_response());
    }
    // 调查：中心铸的 `command_id` 在**派发时**注入——它要一路贯通到报告正文与证据库索引。
    // 不放在 create 的 payload 里：幂等重放比较的是 payload，随机 id 会让重试变成冲突。
    let wire_body = if wire_kind_carries_command_id(wire_kind) {
        Some(inject_command_id(
            wire_body.as_deref().unwrap_or("{}"),
            &command.command_id,
        ))
    } else {
        wire_body
    };

    let now = DateTime::now();
    let mut targets = Vec::with_capacity(selected.len());
    let mut last_error = None;
    let mut light_probe_view: Option<Value> = None;
    for target_id in selected {
        // 网关目标：target_id 就是 gateway_id。
        let gateway_id = target_id.clone();
        // 旧 gwlinkd 不认识新 wire kind，会在**执行时**回 400。在中心先按上报的
        // `gwlinkd_version` 拦一道：能提前失败，就不让运维面对“已下发但没反应”。
        let min_version = match wire_kind {
            crate::wparse_proxy::KIND_REPORT_AGENTS => Some(REPORT_AGENTS_MIN_GWLINKD),
            crate::wparse_proxy::KIND_INVESTIGATE_AGENT => Some(INVESTIGATE_MIN_GWLINKD),
            crate::wparse_proxy::KIND_FACT_REFRESH_AGENT => Some(FACT_REFRESH_MIN_GWLINKD),
            _ if wist_contracts::agent_channel::agent_channel_by_wire_kind(wire_kind).is_some() => {
                Some(AGENT_CHANNELS_MIN_GWLINKD)
            }
            _ => None,
        };
        if let Some(min) = min_version {
            let gwlinkd_version = state
                .store
                .get_gateway(&gateway_id)
                .await
                .ok()
                .flatten()
                .and_then(|gateway| gateway.gwlinkd_version);
            if gwlinkd_at_least(gwlinkd_version.as_deref(), min) == Some(false) {
                let detail = format!(
                    "gwlinkd {} 不支持 {wire_kind}（需要 >= {min}）",
                    gwlinkd_version.as_deref().unwrap_or("?")
                );
                last_error = Some(detail.clone());
                targets.push(TargetCommandRecord {
                    target_command_id: new_secret_token("tcmd").unwrap_or_default(),
                    command_id: command.command_id.clone(),
                    target_id,
                    gateway_id,
                    wire_kind: wire_kind.to_string(),
                    state: TARGET_STATE_FAILED.to_string(),
                    attempts: 0,
                    result_status: None,
                    result_error: Some(detail),
                    result_body: None,
                    created_at: now.clone(),
                    updated_at: now.clone(),
                });
                continue;
            }
        }
        // 暴露面调查：版本闸等前置校验通过后、真正入队前才签发灯塔探测许可并补齐 wire 字段。
        let target_wire_body = if needs_exposure_probe {
            let attachment =
                attach_exposure_probe_channel(state, command, &gateway_id, wire_body.clone())
                    .await?;
            light_probe_view = attachment.view;
            attachment.wire_body
        } else {
            wire_body.clone()
        };
        match proxy
            .enqueue_control_with_body(&gateway_id, wire_kind, target_wire_body.as_deref())
            .await
        {
            Ok((target_command_id, _reused)) => targets.push(TargetCommandRecord {
                target_command_id,
                command_id: command.command_id.clone(),
                target_id,
                gateway_id,
                wire_kind: wire_kind.to_string(),
                state: TARGET_STATE_QUEUED.to_string(),
                attempts: 0,
                result_status: None,
                result_error: None,
                result_body: None,
                created_at: now.clone(),
                updated_at: now.clone(),
            }),
            Err(err) => {
                let detail = err.to_string();
                last_error = Some(detail.clone());
                targets.push(TargetCommandRecord {
                    target_command_id: new_secret_token("tcmd").unwrap_or_default(),
                    command_id: command.command_id.clone(),
                    target_id,
                    gateway_id,
                    wire_kind: wire_kind.to_string(),
                    state: TARGET_STATE_FAILED.to_string(),
                    attempts: 0,
                    result_status: None,
                    result_error: Some(detail),
                    result_body: None,
                    created_at: now.clone(),
                    updated_at: now.clone(),
                });
            }
        }
    }

    if let Err(err) = state.store.insert_target_commands(&targets).await {
        return Err(store_error("failed to persist targets", err));
    }

    let mut updated = command.clone();
    updated.state = aggregate_state(&targets);
    updated.dispatched_at = Some(now);
    updated.dispatched_by = Some(ADMIN_ACTOR.to_string());
    updated.last_error = last_error;
    if let Err(err) = state.store.save_command(&updated).await {
        return Err(store_error("failed to save command", err));
    }
    Ok((updated, light_probe_view))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnose_has_no_payload_and_maps_to_diagnose() {
        assert_eq!(
            wire_for("gateway.diagnose", &json!({})),
            Some(("diagnose", None))
        );
        assert_eq!(
            wire_for("gateway.diagnose", &Value::Null),
            Some(("diagnose", None))
        );
    }

    #[test]
    fn report_agents_requires_gwlinkd_0_21() {
        assert_eq!(gwlinkd_supports_report_agents(None), None, "未上报版本");
        assert_eq!(gwlinkd_supports_report_agents(Some("")), None);
        assert_eq!(gwlinkd_supports_report_agents(Some("dev")), None);
        assert_eq!(gwlinkd_supports_report_agents(Some("0.20.1")), Some(false));
        assert_eq!(gwlinkd_supports_report_agents(Some("0.21.0")), Some(true));
        // 两段版本要按等价处理（不能当成比 0.21.0 更旧）。
        assert_eq!(gwlinkd_supports_report_agents(Some("0.21")), Some(true));
        // 包内自报 / tag 可能带 `v` 与预发布后缀。
        assert_eq!(
            gwlinkd_supports_report_agents(Some("v0.21.0-alpha")),
            Some(true)
        );
        assert_eq!(gwlinkd_supports_report_agents(Some("0.22.0")), Some(true));
    }

    #[test]
    fn report_agents_has_no_payload_and_maps_to_the_periodic_kernel() {
        assert_eq!(
            wire_for("gateway.report-agents", &json!({})),
            Some((crate::wparse_proxy::KIND_REPORT_AGENTS, None))
        );
        assert_eq!(
            wire_for("gateway.report-agents", &Value::Null),
            Some((crate::wparse_proxy::KIND_REPORT_AGENTS, None))
        );
        // 词表里有它（R0，不需要二次 dispatch）。
        let spec = kind_spec("gateway.report-agents").expect("kind is enabled");
        assert!(!spec.requires_explicit_dispatch);
        assert_eq!(spec.target_type, "gateway");
    }

    #[test]
    fn restart_requires_a_known_process_and_maps_to_control_kinds() {
        assert_eq!(
            wire_for("gateway.restart-process", &json!({ "process": "gateway" })),
            Some(("restart-gateway", None))
        );
        assert_eq!(
            wire_for("gateway.restart-process", &json!({ "process": "gwlinkd" })),
            Some(("restart-gwlinkd", None))
        );
        assert!(wire_for("gateway.restart-process", &json!({ "process": "all" })).is_none());
        assert!(wire_for("gateway.restart-process", &json!({})).is_none());
    }

    #[test]
    fn unknown_kinds_have_no_wire_mapping() {
        assert!(wire_for("gateway.refresh-policy", &json!({})).is_none());
        assert!(wire_for("nope", &json!({})).is_none());
    }

    #[test]
    fn idempotency_key_is_trimmed_and_bounded() {
        let mut headers = HeaderMap::new();
        headers.insert("Idempotency-Key", "  key-1  ".parse().unwrap());
        assert_eq!(idempotency_key(&headers).as_deref(), Some("key-1"));

        let mut empty = HeaderMap::new();
        empty.insert("Idempotency-Key", "   ".parse().unwrap());
        assert!(idempotency_key(&empty).is_none());

        let mut long = HeaderMap::new();
        long.insert(
            "Idempotency-Key",
            "x".repeat(MAX_IDEMPOTENCY_KEY + 1).parse().unwrap(),
        );
        assert!(idempotency_key(&long).is_none());
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::config::{CenterConfig, GatewayCredentialSeed, WparseProxyConfig};
    use crate::infra::{
        COMMAND_STATE_VALIDATED, CommandRecord, FileStore, LocalArtifactStore, Store,
        release_job_queue, sha256_hex,
    };
    use serde_json::{Value, json};
    use wist_control::types::DateTime;

    fn test_state() -> ApiState {
        let store = FileStore::new(std::env::temp_dir().join(format!(
            "wic-command-test-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        )));
        store
            .seed(&[
                GatewayCredentialSeed {
                    gateway_id: "gw-001".to_string(),
                    token: "tok-a".to_string(),
                    expires_at: None,
                },
                GatewayCredentialSeed {
                    gateway_id: "gw-002".to_string(),
                    token: "tok-b".to_string(),
                    expires_at: None,
                },
            ])
            .expect("seed");
        let store: std::sync::Arc<dyn Store> = std::sync::Arc::new(store);
        let artifact_store: std::sync::Arc<dyn crate::infra::ArtifactStore> =
            std::sync::Arc::new(LocalArtifactStore::new(
                std::env::temp_dir().join("wic-artifacts"),
                "http://127.0.0.1:3100",
            ));
        let jobs = release_job_queue(store.clone(), artifact_store.clone());
        ApiState {
            config: CenterConfig {
                evidence: None,
                light: None,
                listen_addr: "127.0.0.1:3100".to_string(),
                admin_addr: None,
                internal_addr: None,
                open_addr: None,
                open_public_url: None,
                store_path: std::env::temp_dir().join("unused.json"),
                server_cert_path: None,
                server_key_path: None,
                gateway_credentials: Vec::new(),
                admin_token_hash: Some(sha256_hex("admin-tok")),
                database_url: None,
                victoriametrics_url: None,
                public_url: "http://127.0.0.1:3100".to_string(),
                gateway_image: "wist-gateway:latest".to_string(),
                gateway_project_repo: "https://example.test/gateway.git".to_string(),
                artifact_dir: std::env::temp_dir().join("wic-artifacts"),
                object_storage: None,
                package_sources: Vec::new(),
                package_hub: None,
                ca_cert: None,
                protocol_version: "1.0".to_string(),
                hmac_secret: "test-hmac-secret".to_string(),
                credential_ttl_seconds: 3600,
                link_ttl_seconds: 900,
                wparse_proxy: WparseProxyConfig {
                    enabled: false,
                    listen_addr: "0.0.0.0:3101".to_string(),
                },
                wparse_release: Default::default(),
                log: Default::default(),
                credentials: Default::default(),
            },
            store,
            artifact_store,
            gateway_ca: std::sync::Arc::new(
                crate::infra::gateway_ca::GatewayCa::generate("Wist Test Gateway CA")
                    .expect("gateway ca")
                    .0,
            ),
            proxy: None,
            rate_limits: std::sync::Arc::new(std::sync::Mutex::new(
                super::super::rate_limit::RateLimitState::default(),
            )),
            jobs,
            credentials: None,
        }
    }

    async fn send(method: &str, uri: &str, key: Option<&str>, body: &str) -> (StatusCode, Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", "Bearer admin-tok")
            .header("content-type", "application/json");
        if let Some(key) = key {
            builder = builder.header("Idempotency-Key", key);
        }
        let request = builder.body(Body::from(body.to_string())).expect("request");
        let response = super::super::router_for(test_state())
            .oneshot(request)
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    const DIAGNOSE_BODY: &str = r#"{
        "kind": "gateway.diagnose",
        "target": { "type": "gateway", "ids": ["gw-001", "gw-002"] },
        "payload": {},
        "dispatch_now": false
    }"#;

    #[tokio::test]
    async fn idempotency_key_is_required() {
        let (status, body) = send("POST", "/api/v1/admin/commands", None, DIAGNOSE_BODY).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "idempotency_key_required");
    }

    #[tokio::test]
    async fn create_returns_validated_and_replays_the_same_command() {
        let app = super::super::router_for(test_state());
        let make = |key: &'static str| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/commands")
                .header("authorization", "Bearer admin-tok")
                .header("content-type", "application/json")
                .header("Idempotency-Key", key)
                .body(Body::from(DIAGNOSE_BODY))
                .expect("request")
        };

        let first = app.clone().oneshot(make("key-1")).await.expect("first");
        assert_eq!(first.status(), StatusCode::CREATED);
        let first_body: Value =
            serde_json::from_slice(&first.into_body().collect().await.expect("body").to_bytes())
                .expect("json");
        assert_eq!(first_body["state"], "validated");
        assert_eq!(first_body["targets"].as_array().map(Vec::len), Some(0));

        let second = app.oneshot(make("key-1")).await.expect("second");
        assert_eq!(second.status(), StatusCode::OK);
        let second_body: Value =
            serde_json::from_slice(&second.into_body().collect().await.expect("body").to_bytes())
                .expect("json");
        assert_eq!(second_body["command_id"], first_body["command_id"]);
    }

    #[tokio::test]
    async fn same_key_with_a_different_body_conflicts() {
        let app = super::super::router_for(test_state());
        let make = |body: &'static str| {
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/commands")
                .header("authorization", "Bearer admin-tok")
                .header("content-type", "application/json")
                .header("Idempotency-Key", "key-2")
                .body(Body::from(body))
                .expect("request")
        };
        assert_eq!(
            app.clone()
                .oneshot(make(DIAGNOSE_BODY))
                .await
                .expect("first")
                .status(),
            StatusCode::CREATED
        );
        let different = r#"{
            "kind": "gateway.diagnose",
            "target": { "type": "gateway", "ids": ["gw-001"] },
            "payload": {},
            "dispatch_now": false
        }"#;
        let response = app.oneshot(make(different)).await.expect("second");
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body: Value = serde_json::from_slice(
            &response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes(),
        )
        .expect("json");
        assert_eq!(body["error"]["code"], "command_idempotency_conflict");
    }

    #[tokio::test]
    async fn unknown_and_not_enabled_kinds_are_rejected() {
        let unknown = r#"{
            "kind": "gateway.nope",
            "target": { "type": "gateway", "ids": ["gw-001"] },
            "dispatch_now": false
        }"#;
        let (status, body) =
            send("POST", "/api/v1/admin/commands", Some("k-unknown"), unknown).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "command_kind_unknown");

        let not_enabled = r#"{
            "kind": "investigation.run",
            "target": { "type": "agent", "ids": ["agent-1"] },
            "dispatch_now": false
        }"#;
        let (status, body) = send(
            "POST",
            "/api/v1/admin/commands",
            Some("k-not-enabled"),
            not_enabled,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "command_kind_not_allowed");
    }

    #[tokio::test]
    async fn restart_requires_an_explicit_dispatch() {
        let body = r#"{
            "kind": "gateway.restart-process",
            "target": { "type": "gateway", "ids": ["gw-001"] },
            "payload": { "process": "gateway" },
            "dispatch_now": true
        }"#;
        let (status, value) = send("POST", "/api/v1/admin/commands", Some("k-restart"), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], "command_kind_not_allowed");
    }

    #[tokio::test]
    async fn dispatch_without_a_queue_is_503() {
        let app = super::super::router_for(test_state());
        let create = Request::builder()
            .method("POST")
            .uri("/api/v1/admin/commands")
            .header("authorization", "Bearer admin-tok")
            .header("content-type", "application/json")
            .header("Idempotency-Key", "k-dispatch")
            .body(Body::from(DIAGNOSE_BODY))
            .expect("request");
        let created = app.clone().oneshot(create).await.expect("create");
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_body: Value = serde_json::from_slice(
            &created
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes(),
        )
        .expect("json");
        let command_id = created_body["command_id"].as_str().expect("command_id");

        let dispatch = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/admin/commands/{command_id}/dispatch"))
            .header("authorization", "Bearer admin-tok")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .expect("request");
        let response = app.oneshot(dispatch).await.expect("dispatch");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value = serde_json::from_slice(
            &response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes(),
        )
        .expect("json");
        assert_eq!(body["error"]["code"], "command_store_unavailable");
    }

    #[tokio::test]
    async fn cancel_only_accepts_validated_commands() {
        let app = super::super::router_for(test_state());
        let create = Request::builder()
            .method("POST")
            .uri("/api/v1/admin/commands")
            .header("authorization", "Bearer admin-tok")
            .header("content-type", "application/json")
            .header("Idempotency-Key", "k-cancel")
            .body(Body::from(DIAGNOSE_BODY))
            .expect("request");
        let created = app.clone().oneshot(create).await.expect("create");
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_body: Value = serde_json::from_slice(
            &created
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes(),
        )
        .expect("json");
        let command_id = created_body["command_id"].as_str().expect("command_id");

        let cancel = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/admin/commands/{command_id}/cancel"))
            .header("authorization", "Bearer admin-tok")
            .body(Body::empty())
            .expect("request");
        let cancelled = app.clone().oneshot(cancel).await.expect("cancel");
        assert_eq!(cancelled.status(), StatusCode::OK);
        let cancelled_body: Value = serde_json::from_slice(
            &cancelled
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes(),
        )
        .expect("json");
        assert_eq!(cancelled_body["state"], "cancelled");

        // 取消后不能再 dispatch。
        let dispatch = Request::builder()
            .method("POST")
            .uri(format!("/api/v1/admin/commands/{command_id}/dispatch"))
            .header("authorization", "Bearer admin-tok")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .expect("request");
        let response = app.oneshot(dispatch).await.expect("dispatch");
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    /// 只有显式配了 `WARP_INSIGHT_CENTER_DATABASE_URL` 才跑：CI 单测不依赖 PostgreSQL。
    #[tokio::test]
    async fn pg_command_round_trip_when_database_is_available() {
        let Ok(url) = std::env::var("WARP_INSIGHT_CENTER_DATABASE_URL") else {
            return;
        };
        let store = crate::infra::PgStore::connect(&url)
            .await
            .expect("connect pg");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let now = DateTime::now();
        let command = CommandRecord {
            command_id: format!("cmd-pg-{nanos}"),
            request_id: format!("req-pg-{nanos}"),
            kind: "gateway.diagnose".to_string(),
            target_type: "gateway".to_string(),
            target_ids: vec!["gw-001".to_string()],
            payload: json!({}),
            reason: None,
            requested_by: None,
            state: COMMAND_STATE_VALIDATED.to_string(),
            created_by: "admin".to_string(),
            created_at: now.clone(),
            dispatched_at: None,
            dispatched_by: None,
            expires_at: None,
            cancelled_at: None,
            last_error: None,
        };
        store.insert_command(&command, &[]).await.expect("insert");
        let loaded = store
            .get_command(&command.command_id)
            .await
            .expect("get")
            .expect("present");
        assert_eq!(loaded.request_id, command.request_id);
        let by_request = store
            .find_command_by_request_id(&command.request_id)
            .await
            .expect("by request")
            .expect("present");
        assert_eq!(by_request.command_id, command.command_id);
        // 同 request_id 再插一次 → Conflict。
        assert!(store.insert_command(&command, &[]).await.is_err());

        // list / save 也过一遍（SQL 里的 `$1::text IS NULL OR ...` 与 UPDATE 路径）。
        let listed = store
            .list_commands(Some(COMMAND_STATE_VALIDATED), None, 50)
            .await
            .expect("list by state");
        assert!(
            listed
                .iter()
                .any(|item| item.command_id == command.command_id)
        );
        let mut updated = loaded.clone();
        updated.state = "queued".to_string();
        store.save_command(&updated).await.expect("save command");
        assert_eq!(
            store
                .get_command(&command.command_id)
                .await
                .expect("get after save")
                .expect("present")
                .state,
            "queued"
        );

        let target = TargetCommandRecord {
            target_command_id: format!("tcmd-pg-{nanos}"),
            command_id: command.command_id.clone(),
            target_id: "gw-001".to_string(),
            gateway_id: "gw-001".to_string(),
            wire_kind: "diagnose".to_string(),
            state: TARGET_STATE_QUEUED.to_string(),
            attempts: 0,
            result_status: None,
            result_error: None,
            result_body: None,
            created_at: now.clone(),
            updated_at: now,
        };
        store
            .insert_target_commands(std::slice::from_ref(&target))
            .await
            .expect("insert target");
        let targets = store
            .list_target_commands(&command.command_id)
            .await
            .expect("list targets");
        assert_eq!(targets.len(), 1);
        assert_eq!(
            store
                .get_target_command(&target.target_command_id)
                .await
                .expect("get target")
                .expect("present")
                .target_id,
            "gw-001"
        );
        let mut saved = target.clone();
        saved.state = "succeeded".to_string();
        store
            .save_target_command(&saved)
            .await
            .expect("save target");
        assert_eq!(
            store
                .get_target_command(&target.target_command_id)
                .await
                .expect("get saved target")
                .expect("present")
                .state,
            "succeeded"
        );
    }

    #[tokio::test]
    async fn old_fleet_dispatch_route_is_gone() {
        let (status, _) = send("POST", "/api/v1/gateway/agents/dispatch", None, "{}").await;
        assert_eq!(status, StatusCode::GONE);
    }

    fn investigate_payload() -> Value {
        json!({"agent_id": "agent-1", "topic": "disk"})
    }

    /// 重放「已冻结但派发失败」的命令时必须**重试派发**，不能把 validated 当成功返回。
    #[tokio::test]
    async fn replay_of_an_undispatched_command_retries_dispatch() {
        let state = test_state();
        let payload = investigate_payload();
        let targets = vec!["gw-001".to_string()];

        let first = create_and_dispatch_idempotent(
            &state,
            "open:test:case-1",
            "gateway.agent-investigate",
            targets.clone(),
            payload.clone(),
            None,
            Some("svc-siem".to_string()),
        )
        .await;
        assert!(first.is_err(), "队列未启用时应报 503");

        let second = create_and_dispatch_idempotent(
            &state,
            "open:test:case-1",
            "gateway.agent-investigate",
            targets,
            payload,
            None,
            Some("svc-siem".to_string()),
        )
        .await;
        let response = second.expect_err("重放必须重新尝试派发");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 不能因为重放多建一条命令。
        let existing = state
            .store
            .find_command_by_request_id("open:test:case-1")
            .await
            .expect("find")
            .expect("present");
        assert_eq!(existing.state, COMMAND_STATE_VALIDATED);
    }

    /// 过期命令不会因为重试复活：重放回 409，让调用方换一个新的 Idempotency-Key。
    #[tokio::test]
    async fn replay_of_an_expired_command_is_a_conflict() {
        let state = test_state();
        let past = DateTime::from_rfc3339("2000-01-01T00:00:00Z").expect("time");
        let payload = investigate_payload();
        let command = CommandRecord {
            command_id: "cmd-old".to_string(),
            request_id: "open:test:old".to_string(),
            kind: "gateway.agent-investigate".to_string(),
            target_type: "gateway".to_string(),
            target_ids: vec!["gw-001".to_string()],
            payload: payload.clone(),
            reason: None,
            requested_by: Some("svc-siem".to_string()),
            state: COMMAND_STATE_VALIDATED.to_string(),
            created_by: "open-api".to_string(),
            created_at: past.clone(),
            dispatched_at: None,
            dispatched_by: None,
            expires_at: Some(past),
            cancelled_at: None,
            last_error: None,
        };
        state
            .store
            .insert_command(&command, &[])
            .await
            .expect("insert expired");

        let response = create_and_dispatch_idempotent(
            &state,
            "open:test:old",
            "gateway.agent-investigate",
            vec!["gw-001".to_string()],
            payload,
            None,
            Some("svc-siem".to_string()),
        )
        .await
        .expect_err("过期命令不得重发");
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    /// 暴露面调查（通用 `/commands`）：只能单目标网关（灯塔许可绑定到具体网关 + agent）。
    #[tokio::test]
    async fn exposure_investigation_requires_single_target_gateway() {
        let body = r#"{
            "kind": "gateway.agent-investigate",
            "target": { "type": "gateway", "ids": ["gw-001", "gw-002"] },
            "payload": { "agent_id": "agent-1", "topic": "exposure" },
            "dispatch_now": false
        }"#;
        let (status, response) = send(
            "POST",
            "/api/v1/admin/commands",
            Some("key-exposure-multi"),
            body,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{response}");
        assert_eq!(response["error"]["code"], "command_payload_invalid");
    }

    /// 暴露面调查（通用 `/commands`）：派发时自动签发灯塔探测通道字段（与专用入口同口径）。
    #[tokio::test]
    async fn exposure_investigation_dispatch_attaches_light_probe_channel() {
        let mut state = test_state();
        state.config.light = Some(crate::config::LightConfig {
            environment_id: "env-default".to_string(),
            task_ttl_seconds: 300,
            max_targets: 256,
            allow_insecure_http: false,
            external_scan_ttl_seconds: 3600,
            external_max_addresses: 16,
            external_max_ports_per_address: 64,
            external_max_targets: 256,
            external_port_scan_enabled: true,
        });
        state
            .store
            .bind_gateway_customer("gw-001", "tenant-dev", 100, "test")
            .await
            .expect("bind customer");
        let now = DateTime::now();
        state
            .store
            .upsert_lighthouse_node(&crate::infra::LighthouseNode {
                lighthouse_id: "internet".to_string(),
                node_gateway_id: "gw-001".to_string(),
                kind: crate::infra::LighthouseKind::Internet,
                vantage_id: "internet".to_string(),
                tenant_id: None,
                endpoint: "https://internet.example.test".to_string(),
                ca_pem: None,
                network: None,
                registered_at: now.clone(),
                updated_at: now,
            })
            .await
            .expect("lighthouse node");
        let command = CommandRecord {
            command_id: "cmd-test".to_string(),
            request_id: "req-test".to_string(),
            kind: "gateway.agent-investigate".to_string(),
            target_type: "gateway".to_string(),
            target_ids: vec!["gw-001".to_string()],
            payload: json!({"agent_id": "agent-1", "topic": "exposure"}),
            reason: None,
            requested_by: None,
            state: "validated".to_string(),
            created_by: "admin".to_string(),
            created_at: DateTime::now(),
            dispatched_at: None,
            dispatched_by: None,
            expires_at: None,
            cancelled_at: None,
            last_error: None,
        };
        let wire = Some(json!({"agent_id": "agent-1", "topic": "exposure"}).to_string());
        let attached = attach_exposure_probe_channel(&state, &command, "gw-001", wire)
            .await
            .expect("attach");
        let body: Value = serde_json::from_str(attached.wire_body.as_deref().expect("wire body"))
            .expect("json body");
        assert!(
            body["probe_token"]
                .as_str()
                .is_some_and(|token| token.starts_with("plt")),
            "缺少 probe_token：{body}"
        );
        let lighthouses = body["lighthouses"].as_array().expect("lighthouses");
        assert_eq!(lighthouses.len(), 1);
        assert_eq!(lighthouses[0]["lighthouse_id"], "internet");
        assert!(lighthouses[0]["probe_id"].is_string());
        // 回执摘要（与 Agent 详情「调查」回执同口径）：告诉了运维签给了哪座灯塔。
        let view = attached.view.expect("light_probe view");
        assert_eq!(view["queued"], true);
        assert_eq!(view["ports_source"], "discovered");
        assert_eq!(view["lighthouses"][0]["lighthouse_id"], "internet");
        let tasks = state
            .store
            .pull_lighthouse_tasks("internet", DateTime::now())
            .await
            .expect("pull tasks");
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].agent_id, "agent-1");
        assert_eq!(tasks[0].gateway_id, "gw-001");
    }

    /// 暴露面调查没签发灯塔授权（网关未绑定客户）时：wire 原样下发，回执仍带跳因。
    #[tokio::test]
    async fn exposure_investigation_attach_reports_skip_reason() {
        let mut state = test_state();
        state.config.light = Some(crate::config::LightConfig {
            environment_id: "env-default".to_string(),
            task_ttl_seconds: 300,
            max_targets: 256,
            allow_insecure_http: false,
            external_scan_ttl_seconds: 3600,
            external_max_addresses: 16,
            external_max_ports_per_address: 64,
            external_max_targets: 256,
            external_port_scan_enabled: true,
        });
        let command = CommandRecord {
            command_id: "cmd-test".to_string(),
            request_id: "req-test".to_string(),
            kind: "gateway.agent-investigate".to_string(),
            target_type: "gateway".to_string(),
            target_ids: vec!["gw-001".to_string()],
            payload: json!({"agent_id": "agent-1", "topic": "exposure"}),
            reason: None,
            requested_by: None,
            state: "validated".to_string(),
            created_by: "admin".to_string(),
            created_at: DateTime::now(),
            dispatched_at: None,
            dispatched_by: None,
            expires_at: None,
            cancelled_at: None,
            last_error: None,
        };
        let wire = Some(json!({"agent_id": "agent-1", "topic": "exposure"}).to_string());
        let attached = attach_exposure_probe_channel(&state, &command, "gw-001", wire.clone())
            .await
            .expect("attach");
        assert_eq!(attached.wire_body, wire, "没签发时 wire 原样下发");
        let view = attached.view.expect("skip view");
        assert_eq!(view["queued"], false);
        assert_eq!(view["reason"], "no_customer_binding");
    }

    /// 通用 `/commands` 建 Agent 指令：中心没见过的 agent 直接 404（与 Agent 详情入口同口径），
    /// 已上报过的照常冻结。
    #[tokio::test]
    async fn create_agent_command_requires_a_known_agent() {
        let state = test_state();
        let make = |key: &'static str, agent_id: &'static str| {
            let body = json!({
                "kind": "gateway.agent-investigate",
                "target": { "type": "gateway", "ids": ["gw-001"] },
                "payload": { "agent_id": agent_id, "topic": "disk" },
                "dispatch_now": false
            });
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/commands")
                .header("authorization", "Bearer admin-tok")
                .header("content-type", "application/json")
                .header("Idempotency-Key", key)
                .body(Body::from(body.to_string()))
                .expect("request")
        };

        let missing = super::super::router_for(state.clone())
            .oneshot(make("k-agent-missing", "agent-1"))
            .await
            .expect("response");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
        let body: Value = serde_json::from_slice(
            &missing
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes(),
        )
        .expect("json");
        assert_eq!(body["error"]["code"], "agent_not_found");

        let now = DateTime::now();
        state
            .store
            .upsert_agent_status(
                "gw-001",
                &[crate::infra::StoredAgent {
                    investigation_runtime: None,
                    investigations: Vec::new(),
                    agent_id: "agent-1".to_string(),
                    gateway_id: "gw-001".to_string(),
                    instance_id: "inst-1".to_string(),
                    version: "0.93.0".to_string(),
                    status: "online".to_string(),
                    health: "healthy".to_string(),
                    memory_bytes: None,
                    cpu_percent: None,
                    admin_latency_ms: None,
                    last_seen_at: now,
                    node_id: None,
                    hostname: None,
                    ip_addresses: None,
                    data_manifest: None,
                }],
            )
            .await
            .expect("upsert agent");
        let created = super::super::router_for(state)
            .oneshot(make("k-agent-known", "agent-1"))
            .await
            .expect("response");
        assert_eq!(created.status(), StatusCode::CREATED);
    }
}

#[cfg(test)]
mod investigate_tests {
    use super::*;

    /// 调查的 wire body：题面 + 参数原样搬运，`command_id` 在派发时注入。
    #[test]
    fn investigate_wire_body_carries_only_the_narrow_params() {
        let payload = json!({
            "agent_id": "agent-1",
            "topic": "disk",
            "top": 10,
            "min_size": 0,
            "depth": 16,
            "max_seconds": 120,
            "on_busy": "queue",
        });
        // 合法参数仍照常透传。
        let (wire_kind, body) = wire_for("gateway.agent-investigate", &payload).expect("wire");
        assert_eq!(wire_kind, crate::wparse_proxy::KIND_INVESTIGATE_AGENT);
        let body: Value = serde_json::from_str(body.as_deref().expect("body")).expect("json");
        assert_eq!(body["agent_id"], "agent-1");
        assert_eq!(body["topic"], "disk");
        assert_eq!(body["top"], 10);
        assert_eq!(body["on_busy"], "queue");
        assert!(
            body.get("command_id").is_none(),
            "幂等比较用的 payload 里不能有随机 id"
        );

        let injected = inject_command_id(&body.to_string(), "cmd_abc");
        let injected: Value = serde_json::from_str(&injected).expect("json");
        assert_eq!(injected["command_id"], "cmd_abc");
    }

    /// `logins` 参数必须透传到网关 wire：不能只搬磁盘参数而在中心侧静默丢掉。
    #[test]
    fn investigate_wire_forwards_logins_params() {
        let payload = json!({
            "agent_id": "agent-1",
            "topic": "logins",
            "since": 1_800_000_000,
            "limit": 20,
            "source": "10.0.0.0/24",
            "on_busy": "queue",
        });
        let (wire_kind, body) = wire_for("gateway.agent-investigate", &payload).expect("wire");
        assert_eq!(wire_kind, crate::wparse_proxy::KIND_INVESTIGATE_AGENT);
        let body: Value = serde_json::from_str(body.as_deref().expect("body")).expect("json");
        assert_eq!(body["topic"], "logins");
        assert_eq!(body["since"], 1_800_000_000);
        assert_eq!(body["limit"], 20);
        assert_eq!(body["source"], "10.0.0.0/24");
        assert_eq!(body["on_busy"], "queue");
    }

    /// 灯塔通道字段：`probe_token` + `lighthouses[]` 规范化透传（只保留契约内字段）。
    #[test]
    fn investigate_wire_forwards_lighthouse_channel_fields() {
        let payload = json!({
            "agent_id": "agent-1",
            "topic": "exposure",
            "probe_token": " plt_shared ",
            "lighthouses": [{
                "lighthouse_id": "internal-gw-001",
                "vantage_id": "internal-gw-001",
                "kind": "internal",
                "endpoint": "https://internal.example",
                "probe_id": "prb_1",
                "network": "10.168.0.0/24",
                "ca_pem": "-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
                "extra": "drop-me"
            }],
        });
        let (wire_kind, body) = wire_for("gateway.agent-investigate", &payload).expect("wire");
        assert_eq!(wire_kind, crate::wparse_proxy::KIND_INVESTIGATE_AGENT);
        let body: Value = serde_json::from_str(body.as_deref().expect("body")).expect("json");
        assert_eq!(body["topic"], "exposure");
        assert_eq!(body["probe_token"], "plt_shared");
        assert!(body.get("probe_id").is_none());
        let lighthouses = body["lighthouses"].as_array().expect("lighthouses");
        assert_eq!(lighthouses.len(), 1);
        assert_eq!(lighthouses[0]["probe_id"], "prb_1");
        assert_eq!(lighthouses[0]["endpoint"], "https://internal.example");
        assert_eq!(lighthouses[0]["network"], "10.168.0.0/24");
        assert!(lighthouses[0].get("extra").is_none(), "不能夹带契约外字段");
    }

    #[test]
    fn investigate_wire_rejects_bad_lighthouse_channel_fields() {
        for payload in [
            // 非 exposure 题面
            json!({"agent_id": "a", "topic": "disk", "probe_token": "t", "probe_id": "p"}),
            // 缺 probe_token
            json!({"agent_id": "a", "topic": "exposure", "probe_id": "p"}),
            // token 存在，但既无 lighthouses 也无 probe_id
            json!({"agent_id": "a", "topic": "exposure", "probe_token": "t"}),
            // 条目缺 probe_id
            json!({
                "agent_id": "a",
                "topic": "exposure",
                "probe_token": "t",
                "lighthouses": [{
                    "lighthouse_id": "x", "vantage_id": "x", "kind": "internet",
                    "endpoint": "https://x"
                }]
            }),
            // kind 词表外
            json!({
                "agent_id": "a",
                "topic": "exposure",
                "probe_token": "t",
                "lighthouses": [{
                    "lighthouse_id": "x", "vantage_id": "x", "kind": "weird",
                    "endpoint": "https://x", "probe_id": "p"
                }]
            }),
            // network 不是合法 CIDR
            json!({
                "agent_id": "a",
                "topic": "exposure",
                "probe_token": "t",
                "lighthouses": [{
                    "lighthouse_id": "x", "vantage_id": "x", "kind": "internal",
                    "endpoint": "https://x", "probe_id": "p", "network": "bad"
                }]
            }),
            // lighthouses 空数组
            json!({"agent_id": "a", "topic": "exposure", "probe_token": "t", "lighthouses": []}),
        ] {
            assert!(
                wire_for("gateway.agent-investigate", &payload).is_none(),
                "必须拒绝：{payload}"
            );
        }
        // 旧单灯塔字段仍兼容。
        assert!(
            wire_for(
                "gateway.agent-investigate",
                &json!({"agent_id": "a", "topic": "exposure", "probe_token": "t", "probe_id": "p"})
            )
            .is_some()
        );
    }

    /// 调查词表只包含 `EvidenceTable` 题面（`wist-contracts` 注册表）：
    /// `flow-watch` 已迁出到独立限时观测通道，不再走调查下发。
    #[test]
    fn investigate_topics_are_the_seven_evidence_table_topics() {
        assert_eq!(
            INVESTIGATE_TOPICS,
            &[
                "disk",
                "load",
                "accounts",
                "persistence",
                "exposure",
                "logins",
                "telemetry-health",
                "weak-passwords"
            ]
        );
        assert!(!INVESTIGATE_TOPICS.contains(&"flow-watch"));
    }

    /// `flow-watch` 迁出后：题面不再被接受；若把旧参数塞进调查 payload，D5 要求直接拒绝。
    #[test]
    fn investigate_wire_rejects_moved_flow_watch_and_its_params() {
        assert!(
            wire_for(
                "gateway.agent-investigate",
                &json!({"agent_id": "a", "topic": "flow-watch"}),
            )
            .is_none(),
            "flow-watch 已迁出调查通道"
        );
        for (key, payload) in [
            (
                "duration_seconds",
                json!({"agent_id": "a", "topic": "disk", "top": 5, "duration_seconds": 60}),
            ),
            (
                "cidrs",
                json!({"agent_id": "a", "topic": "disk", "top": 5, "cidrs": ["10.0.0.0/8"]}),
            ),
            (
                "ports",
                json!({"agent_id": "a", "topic": "disk", "top": 5, "ports": [22]}),
            ),
            (
                "ifname",
                json!({"agent_id": "a", "topic": "disk", "top": 5, "ifname": "eth0"}),
            ),
        ] {
            let err = wire_for_detail("gateway.agent-investigate", &payload)
                .expect_err("legacy param must be rejected");
            assert!(err.contains(key), "{key}: {err}");
        }
    }

    /// D5：跨题参数拒绝（`logins` 带磁盘参数；`disk` 带 logins 参数）。
    #[test]
    fn investigate_wire_rejects_cross_topic_params() {
        for payload in [
            json!({"agent_id": "a", "topic": "logins", "top": 5}),
            json!({"agent_id": "a", "topic": "disk", "source": "10.0.0.0/24"}),
            json!({"agent_id": "a", "topic": "load", "top": 5}),
        ] {
            let detail = wire_for_detail("gateway.agent-investigate", &payload)
                .expect_err("cross-topic param must be rejected");
            assert!(detail.contains("不适用于"), "{detail}");
        }
    }

    /// 发现快照立即重采：R0（不需显式下发）、payload 只允许 `agent_id`、wire 带 `command_id`。
    #[test]
    fn fact_refresh_wire_maps_and_validates() {
        let spec = kind_spec(AGENT_FACT_REFRESH_KIND).expect("kind is dispatchable");
        assert_eq!(spec.kind, AGENT_FACT_REFRESH_KIND);
        assert_eq!(spec.target_type, "gateway");
        assert!(!spec.requires_explicit_dispatch);
        let (wire, body) = wire_for(AGENT_FACT_REFRESH_KIND, &json!({"agent_id": "agent-1"}))
            .expect("fact-refresh wire");
        assert_eq!(wire, crate::wparse_proxy::KIND_FACT_REFRESH_AGENT);
        let body: Value = serde_json::from_str(body.as_deref().expect("body")).expect("json");
        assert_eq!(body["agent_id"], "agent-1");
        assert!(wire_kind_carries_command_id(wire));
        assert!(wire_for(AGENT_FACT_REFRESH_KIND, &json!({})).is_none());
        assert!(
            wire_for(
                AGENT_FACT_REFRESH_KIND,
                &json!({"agent_id": "a", "topic": "disk"})
            )
            .is_none()
        );
    }

    /// 三条迁出通道：wire 映射保留专属字段，未知/非法 payload 直接拒绝。
    #[test]
    fn agent_channel_wire_maps_and_validates() {
        for spec in wist_contracts::agent_channel::AGENT_CHANNELS {
            let found = kind_spec(spec.center_kind).expect("channel kind is dispatchable");
            assert_eq!(found.kind, spec.center_kind);
            assert!(found.requires_explicit_dispatch);
            assert_eq!(found.target_type, "gateway");
        }
        let (wire, body) = wire_for(AGENT_SELF_CHECK_KIND, &json!({"agent_id": "agent-1"}))
            .expect("self-check wire");
        assert_eq!(wire, crate::wparse_proxy::KIND_SELF_CHECK_AGENT);
        let body: Value = serde_json::from_str(body.as_deref().expect("body")).expect("json");
        assert_eq!(body["agent_id"], "agent-1");
        assert!(wire_kind_carries_command_id(wire));
        assert!(
            wire_for(
                AGENT_SELF_CHECK_KIND,
                &json!({"agent_id": "a", "profile": "x"})
            )
            .is_none()
        );

        let (wire, body) = wire_for(
            AGENT_WATCH_FLOW_KIND,
            &json!({
                "agent_id": "a",
                "duration_seconds": 60,
                "cidrs": ["10.0.0.0/8"],
                "ports": [22],
                "ifname": "eth0"
            }),
        )
        .expect("watch-flow wire");
        assert_eq!(wire, crate::wparse_proxy::KIND_WATCH_FLOW_AGENT);
        let body: Value = serde_json::from_str(body.as_deref().expect("body")).expect("json");
        assert_eq!(body["duration_seconds"], 60);
        assert_eq!(body["cidrs"], json!(["10.0.0.0/8"]));
        assert!(
            wire_for(
                AGENT_WATCH_FLOW_KIND,
                &json!({"agent_id": "a", "duration_seconds": 0})
            )
            .is_none()
        );
        let detail = wire_for_detail(
            AGENT_WATCH_FLOW_KIND,
            &json!({"agent_id": "a", "duration_seconds": 0}),
        )
        .expect_err("参数错误应携带细节");
        assert!(detail.contains("duration_seconds"), "{detail}");
        assert!(
            wire_for(
                AGENT_WATCH_FLOW_KIND,
                &json!({"agent_id": "a", "duration_seconds": 1801})
            )
            .is_none()
        );
        assert!(
            wire_for(
                AGENT_WATCH_FLOW_KIND,
                &json!({"agent_id": "a", "ports": [0]})
            )
            .is_none()
        );

        let (wire, body) = wire_for(
            AGENT_FACT_EXTRACT_KIND,
            &json!({"agent_id": "a", "fact_kind": "process", "max_entries": 7}),
        )
        .expect("fact wire");
        assert_eq!(wire, crate::wparse_proxy::KIND_FACT_EXTRACT_AGENT);
        let body: Value = serde_json::from_str(body.as_deref().expect("body")).expect("json");
        assert_eq!(body["fact_kind"], "process");
        assert_eq!(body["max_entries"], 7);
        assert!(
            wire_for(
                AGENT_FACT_EXTRACT_KIND,
                &json!({"agent_id": "a", "fact_kind": "net"})
            )
            .is_none()
        );
        assert!(
            wire_for(
                AGENT_FACT_EXTRACT_KIND,
                &json!({"agent_id": "a", "fact_kind": "process", "max_entries": 0})
            )
            .is_none()
        );
    }

    /// `path` 不开放：带上就不合法（目录名本身就是情报）。
    #[test]
    fn investigate_rejects_path_and_unknown_topics() {
        assert!(
            wire_for(
                "gateway.agent-investigate",
                &json!({"agent_id": "a", "topic": "disk", "path": "/var/log"}),
            )
            .is_none(),
            "path 必须被拒"
        );
        assert!(
            wire_for(
                "gateway.agent-investigate",
                &json!({"agent_id": "a", "topic": "memory"}),
            )
            .is_none(),
            "题面闭集之外必须被拒"
        );
        assert!(
            wire_for(
                "gateway.agent-investigate",
                &json!({"agent_id": " ", "topic": "disk"})
            )
            .is_none(),
            "agent_id 不能空白"
        );
        assert!(
            wire_for(
                "gateway.agent-investigate",
                &json!({"agent_id": "a", "topic": "disk", "on_busy": "wait"})
            )
            .is_none(),
            "on_busy 闭集之外必须被拒"
        );
    }

    /// gwlinkd 版本闸：0.22 起才认得 `investigate-agent`；版本未知不拦。
    #[test]
    fn investigate_version_gate_starts_at_0_22() {
        assert_eq!(gwlinkd_supports_investigate(Some("0.21.9")), Some(false));
        assert_eq!(gwlinkd_supports_investigate(Some("0.22")), Some(true));
        assert_eq!(
            gwlinkd_supports_investigate(Some("0.22.0-alpha")),
            Some(true)
        );
        assert_eq!(gwlinkd_supports_investigate(None), None);
        assert_eq!(gwlinkd_supports_investigate(Some("  ")), None);
    }
}
