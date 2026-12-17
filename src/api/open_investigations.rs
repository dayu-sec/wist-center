//! 第三方（开放面）下发调查：`POST /api/v1/open/investigations` + 任务状态查询。
//!
//! ## 契约形状（刻意只有一个）
//!
//! 寻址只有一种：`customer_id + host_ip`，三个业务字段全部必填。
//! 没有 `target` 包装、没有二选一；题面参数可选且全部显式等价于 `flow-watch` 的
//! 时限/关注范围（`duration_seconds` / `cidrs` / `ports` / `ifname`），
//! 能通过 schema 的报文就是能执行的报文。
//! 按 `agent_id` 下发是内部动作，走管理面路径参数
//! （`POST /api/v1/admin/gateways/{gw}/agents/{agent}/investigations`）。
//!
//! ## 结果在哪
//!
//! 中心只负责**下发**与**任务状态**；报告正文按 `command_id` 落在 `wist-field` 的证据库里
//! （数据面 `IVSREP → wparse → evidence`）。响应里的 `evidence.cmd_id` 就是去 field 查报告的键，
//! 中心不转存、也不代理正文。
//!
//! ## 幂等
//!
//! 外部系统重试是常态：`Idempotency-Key` 必填，同一个 key 的同参数重试返回**原 `command_id`**，
//! 不会在网关队列里多出一行。
//!
//! ## dry_run
//!
//! `?dry_run=true` 只做鉴权 / 幂等键 / 题面 / 参数 / 寻址 / gwlinkd 版本校验，返回 202 形状但**不写命令、
//! 不入队**。控制台「执行自检」用它验证写路径；第三方也可以拿它联调，能过 dry_run 的报文就是能
//! 真正下发的报文。

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::net::IpAddr;
use wist_control::types::DateTime;

use super::{
    ApiState, PeerConnectInfo,
    agent_investigations::{dispatch_details, task_state},
    codes,
    commands::{
        INVESTIGATE_MIN_GWLINKD, create_and_dispatch_idempotent, gwlinkd_supports_investigate,
        idempotency_key, normalize_investigate_on_busy,
    },
    error::ApiError,
    extract::ApiJson,
    open_auth::require_investigation_credential,
    open_lookup::{known_topics, resolve_launch_agent},
    rate_limit,
};

/// 指令种类（与管理面 / 网关同一字符串）。
const INVESTIGATE_KIND: &str = "gateway.agent-investigate";
/// 限时观测题面（参数校验只在它上面生效）。
const TOPIC_FLOW_WATCH: &str = "flow-watch";
/// `external_ref` 的上限：它只进中心审计 / 回显，不随 wire 下发。
const MAX_EXTERNAL_REF_CHARS: usize = 200;
/// 与 `wist-contracts::watch_flow_rule` 保持一致的范围 / 数量上限。
const FLOW_WATCH_MIN_SECONDS: u64 = 1;
const FLOW_WATCH_MAX_SECONDS: u64 = 1800;
const MAX_FLOW_WATCH_CIDRS: usize = 64;
const MAX_FLOW_WATCH_PORTS: usize = 64;
const FLOW_WATCH_IFNAME_MAX_LEN: usize = 15;

// ── 请求 / 响应 ──────────────────────────────────────────────────────────

/// 第三方发起一次调查。
///
/// 三个业务字段全部必填，另有一个可选的工单号：
///
/// - `customer_id`：客户 id，与网关绑定一致（租户隔离，不能省）；
/// - `host_ip`：agent 上报的地址之一；
/// - `topic`：题面闭集（见 `GET /api/v1/open/capabilities`）；
/// - `external_ref`：调用方自己的工单号，纯审计，不随 wire 下发。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenLaunchInvestigationRequest {
    pub customer_id: String,
    pub host_ip: String,
    pub topic: String,
    #[serde(default)]
    pub external_ref: Option<String>,
    /// 在飞时怎么办：缺省 / `reject` 直接拒绝；`queue` 排 FIFO 等待。
    #[serde(default)]
    pub on_busy: Option<String>,
    /// `flow-watch`：观测时长（秒，1..=1800；缺省 600）。
    #[serde(default)]
    pub duration_seconds: Option<u64>,
    /// `flow-watch`：关注网段。
    #[serde(default)]
    pub cidrs: Option<Vec<String>>,
    /// `flow-watch`：关注端口。
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
    /// `flow-watch`：限定网卡名。
    #[serde(default)]
    pub ifname: Option<String>,
}

/// `POST /api/v1/open/investigations?dry_run=true`
///
/// 只认这一个查询参数：只做校验、不写队列。请求体的形状与真实下发完全一致——
/// 能过 dry_run 的报文就是能真正下发的报文。
#[derive(Debug, Default, Deserialize)]
pub(super) struct OpenLaunchQuery {
    #[serde(default)]
    dry_run: bool,
}

/// 校验 `flow-watch` 的时限 / 网段 / 端口 / 网卡参数（与网关、agentd 同一口径）。
///
/// 非 `flow-watch` 题面不接受这些字段：静默忽略等于让调用方以为参数生效了。
fn validate_flow_watch_params(
    topic: &str,
    request: &OpenLaunchInvestigationRequest,
) -> Result<(), String> {
    let has_flow_params = request.duration_seconds.is_some()
        || request.cidrs.is_some()
        || request.ports.is_some()
        || request.ifname.is_some();
    if topic != TOPIC_FLOW_WATCH {
        if has_flow_params {
            return Err(
                "duration_seconds/cidrs/ports/ifname are only valid with topic \"flow-watch\""
                    .to_string(),
            );
        }
        return Ok(());
    }
    if let Some(duration) = request.duration_seconds
        && !(FLOW_WATCH_MIN_SECONDS..=FLOW_WATCH_MAX_SECONDS).contains(&duration)
    {
        return Err(format!(
            "duration_seconds must be in {FLOW_WATCH_MIN_SECONDS}..={FLOW_WATCH_MAX_SECONDS}"
        ));
    }
    if let Some(cidrs) = request.cidrs.as_deref() {
        if cidrs.len() > MAX_FLOW_WATCH_CIDRS {
            return Err(format!(
                "cidrs accepts at most {MAX_FLOW_WATCH_CIDRS} items"
            ));
        }
        let mut seen: Vec<(IpAddr, u8)> = Vec::with_capacity(cidrs.len());
        for raw in cidrs {
            let value = raw.trim();
            if value.is_empty() {
                return Err("cidrs must not contain blank items".to_string());
            }
            let parsed = parse_flow_watch_cidr(value)
                .map_err(|reason| format!("invalid cidr {value:?}: {reason}"))?;
            if seen.contains(&parsed) {
                return Err(format!("duplicate cidr {value:?}"));
            }
            seen.push(parsed);
        }
    }
    if let Some(ports) = request.ports.as_deref() {
        if ports.len() > MAX_FLOW_WATCH_PORTS {
            return Err(format!(
                "ports accepts at most {MAX_FLOW_WATCH_PORTS} items"
            ));
        }
        let mut seen: Vec<u16> = Vec::with_capacity(ports.len());
        for &port in ports {
            if port == 0 {
                return Err("ports must be in 1..=65535".to_string());
            }
            if seen.contains(&port) {
                return Err(format!("duplicate port {port}"));
            }
            seen.push(port);
        }
    }
    if let Some(ifname) = request.ifname.as_deref() {
        let value = ifname.trim();
        if value.is_empty() {
            return Err("ifname must not be blank".to_string());
        }
        if value.len() > FLOW_WATCH_IFNAME_MAX_LEN
            || value.eq_ignore_ascii_case("auto")
            || !value
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '@'))
        {
            return Err(
                "ifname must be 1..=15 chars of ASCII alphanumerics, `_`, `-`, `.`, `@` (not `auto`)"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// 解析一个 CIDR：必须带显式前缀、前缀合法、主机位为 0（与契约 `parse_watch_flow_target` 同口径）。
fn parse_flow_watch_cidr(value: &str) -> Result<(IpAddr, u8), &'static str> {
    let Some((addr_text, prefix_text)) = value.split_once('/') else {
        return Err("needs an IPv4/IPv6 CIDR with an explicit prefix (e.g. 10.0.0.0/8)");
    };
    let addr: IpAddr = addr_text.parse().map_err(|_| "not an IPv4/IPv6 address")?;
    let prefix_len: u8 = prefix_text
        .parse()
        .map_err(|_| "prefix must be an integer")?;
    match addr {
        IpAddr::V4(v4) => {
            if prefix_len > 32 {
                return Err("IPv4 prefix must be 0..=32");
            }
            let mask = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix_len))
            };
            if u32::from(v4) & !mask != 0 {
                return Err("CIDR has host bits set; write the network address");
            }
        }
        IpAddr::V6(v6) => {
            if prefix_len > 128 {
                return Err("IPv6 prefix must be 0..=128");
            }
            let mask = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix_len))
            };
            if u128::from(v6) & !mask != 0 {
                return Err("CIDR has host bits set; write the network address");
            }
        }
    }
    Ok((addr, prefix_len))
}

#[derive(Debug, Serialize)]
struct EvidencePointer {
    service: &'static str,
    cmd_id: String,
}

#[derive(Debug, Serialize)]
struct TaskView {
    state: &'static str,
    requested_at: DateTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    claimed_at: Option<DateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acked_at: Option<DateTime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct DispatchView {
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_status: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    in_flight: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quota: Option<Value>,
}

// ── 处理器 ───────────────────────────────────────────────────────────────

/// `POST /api/v1/open/investigations`
pub async fn open_launch_investigation(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Query(query): Query<OpenLaunchQuery>,
    ApiJson(request): ApiJson<OpenLaunchInvestigationRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    let credential = match require_investigation_credential(&state, &headers, &client_key) {
        Ok(credential) => credential,
        Err(response) => return response,
    };
    let Some(request_id) = idempotency_key(&headers) else {
        return ApiError::bad_request(
            codes::IDEMPOTENCY_KEY_REQUIRED,
            "Idempotency-Key header is required",
        )
        .into_response();
    };
    // 幂等键按调用方命名空间：两个第三方都用 `case-1` 时不能互相命中（否则会拿到别人的 command_id）。
    let request_id = scoped_request_id(&credential.subject, &request_id);

    let topic = request.topic.trim();
    if !super::open_lookup::is_known_topic(topic) {
        return ApiError::bad_request(
            codes::COMMAND_PAYLOAD_INVALID,
            format!(
                "unknown investigation topic {topic:?} (known: {})",
                known_topics().join(", ")
            ),
        )
        .into_response();
    }
    let on_busy = match normalize_investigate_on_busy(request.on_busy.as_deref()) {
        Ok(on_busy) => on_busy,
        Err(message) => {
            return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
        }
    };
    let external_ref = request
        .external_ref
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(value) = external_ref
        && value.chars().count() > MAX_EXTERNAL_REF_CHARS
    {
        return ApiError::bad_request(
            codes::COMMAND_PAYLOAD_INVALID,
            format!("external_ref exceeds {MAX_EXTERNAL_REF_CHARS} characters"),
        )
        .into_response();
    }
    if let Err(message) = validate_flow_watch_params(topic, &request) {
        return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
    }

    // 寻址只有一种：`customer_id + host_ip`；客户绑定、IP 匹配与唯一性在 resolver 里判。
    let agent = match resolve_launch_agent(&state, &request.customer_id, &request.host_ip).await {
        Ok(agent) => agent,
        Err(response) => return response,
    };
    let agent_id = agent.agent_id.as_str();
    let gateway_id = agent.gateway_id.clone();

    // 旧 gwlinkd 不认识 `investigate-agent`：能提前判定就提前拒。
    if let Ok(Some(gateway)) = state.store.get_gateway(&gateway_id).await
        && gwlinkd_supports_investigate(gateway.gwlinkd_version.as_deref()) == Some(false)
    {
        return ApiError::conflict(
            codes::AGENT_INVESTIGATE_UNSUPPORTED,
            format!(
                "gwlinkd {} 不支持下发调查（需要 >= {}）",
                gateway.gwlinkd_version.as_deref().unwrap_or("?"),
                INVESTIGATE_MIN_GWLINKD
            ),
        )
        .into_response();
    }

    // dry_run：走到这里说明鉴权、幂等键、题面、寻址、gwlinkd 版本都过了。
    // 返回与真实下发同形的 202，但**不写命令、不入队**（`command_id` / `evidence` 刻意缺席，
    // 避免调用方把自检结果当成一条真的任务）。
    if query.dry_run {
        log::info!(
            "event=OpenInvestigationDryRunValidated subject={} agent_id={} gateway_id={} topic={}",
            credential.subject,
            agent_id,
            gateway_id,
            topic
        );
        return (
            StatusCode::ACCEPTED,
            Json(json!({
                "dry_run": true,
                "agent_id": agent_id,
                "gateway_id": gateway_id,
                "topic": topic,
                "external_ref": external_ref,
                "on_busy": on_busy,
                "state": "validated",
                "target": { "type": "gateway", "ids": [gateway_id] },
            })),
        )
            .into_response();
    }

    // payload 只留「查什么」：`external_ref` 是中心侧对账字段，`wire_for` 不会把它带进网关 wire。
    let mut payload = Map::new();
    payload.insert("agent_id".to_string(), Value::String(agent_id.to_string()));
    payload.insert("topic".to_string(), Value::String(topic.to_string()));
    if let Some(value) = external_ref {
        payload.insert("external_ref".to_string(), Value::String(value.to_string()));
    }
    if let Some(value) = on_busy {
        payload.insert("on_busy".to_string(), Value::String(value.to_string()));
    }
    for (key, value) in [
        (
            "duration_seconds",
            request.duration_seconds.map(Value::from),
        ),
        (
            "cidrs",
            request.cidrs.as_ref().map(|values| {
                serde_json::json!(
                    values
                        .iter()
                        .map(|value| value.trim().to_string())
                        .collect::<Vec<_>>()
                )
            }),
        ),
        (
            "ports",
            request
                .ports
                .as_ref()
                .map(|values| serde_json::json!(values)),
        ),
        (
            "ifname",
            request
                .ifname
                .as_ref()
                .map(|value| Value::String(value.trim().to_string())),
        ),
    ] {
        if let Some(value) = value {
            payload.insert(key.to_string(), value);
        }
    }

    match create_and_dispatch_idempotent(
        &state,
        &request_id,
        INVESTIGATE_KIND,
        vec![gateway_id.clone()],
        Value::Object(payload),
        None,
        Some(credential.subject.clone()),
    )
    .await
    {
        Ok(command) => {
            log::info!(
                "event=OpenInvestigationDispatched subject={} agent_id={} gateway_id={} command_id={} topic={}",
                credential.subject,
                agent_id,
                gateway_id,
                command.command_id,
                topic
            );
            (
                StatusCode::ACCEPTED,
                Json(json!({
                    "command_id": command.command_id,
                    "agent_id": agent_id,
                    "gateway_id": gateway_id,
                    "topic": topic,
                    "external_ref": external_ref,
                    "on_busy": on_busy,
                    "state": command.state,
                    "target": { "type": "gateway", "ids": [gateway_id] },
                    "evidence": evidence_pointer(&command.command_id),
                })),
            )
                .into_response()
        }
        Err(response) => response,
    }
}

/// `GET /api/v1/open/investigations/{command_id}`
///
/// 任务状态来自随 `AgentRuntimeStatus` 上来的 `investigations`（≤60s 新鲜度）；
/// 下发回执来自中心自己的 `target_commands`。报告正文请按 `evidence.cmd_id` 去 `wist-field` 取。
///
/// ⚠ **不做归属校验**（2026-12-10 定）：本接口不比对令牌 `subject` 与命令的 `created_by`，
/// 也不看任何 `resources` —— 拿到 `api` 角色 + 知道 `command_id` 就能读。这是现场"先全开放"的
/// 选择，不是遗漏；要恢复隔离，改这里一处即可（不一致一律 404）。
/// 前提提醒：现场凭据的 `subject` 全都是 `default`，所以**基于 subject 的隔离在当前签发习惯下无效**。
pub async fn open_show_investigation(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Path(command_id): Path<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    // 认证 + `api` 角色闸；本期没有对象级授权，过了这关就是全量。
    if let Err(response) = require_investigation_credential(&state, &headers, &client_key) {
        return response;
    }

    let command = match state.store.get_command(&command_id).await {
        Ok(Some(command)) => command,
        Ok(None) => {
            return ApiError::not_found(
                codes::COMMAND_NOT_FOUND,
                format!("command `{command_id}` not found"),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::COMMAND_STORE_UNAVAILABLE,
                "failed to load command",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let Some(agent_id) = command
        .payload
        .get("agent_id")
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
    else {
        // 不是本入口创建的命令（或形状不认识）：不对第三方暴露。
        return ApiError::not_found(
            codes::COMMAND_NOT_FOUND,
            format!("command `{command_id}` not found"),
        )
        .into_response();
    };
    if command.kind != INVESTIGATE_KIND {
        return ApiError::not_found(
            codes::COMMAND_NOT_FOUND,
            format!("command `{command_id}` not found"),
        )
        .into_response();
    }
    let gateway_id = command
        .target_ids
        .first()
        .cloned()
        .unwrap_or_else(|| "?".to_string());

    let (runtime, task) = match state.store.list_agents_by_gateway(&gateway_id).await {
        Ok(agents) => agents
            .into_iter()
            .find(|agent| agent.agent_id == agent_id)
            .map(|agent| {
                let runtime = agent.investigation_runtime;
                let task = agent
                    .investigations
                    .into_iter()
                    .find(|task| task.command_id == command.command_id)
                    .map(|task| {
                        let state = task_state(&task);
                        TaskView {
                            state,
                            requested_at: task.requested_at,
                            claimed_at: task.claimed_at,
                            acked_at: task.acked_at,
                            outcome: task.outcome,
                            detail: task.detail,
                        }
                    });
                (runtime, task)
            })
            .unwrap_or((None, None)),
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::AGENT_STATUS_LOAD_FAILED,
                "failed to load agent status",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let target = match state.store.list_target_commands(&command.command_id).await {
        Ok(targets) => targets
            .into_iter()
            .find(|target| target.target_id == gateway_id)
            .map(|target| {
                let details = dispatch_details(target.result_body.as_deref());
                DispatchView {
                    state: target.state,
                    result_status: target.result_status,
                    result_error: target.result_error,
                    retry_after_seconds: details.retry_after_seconds,
                    in_flight: details.in_flight,
                    quota: details.quota,
                }
            }),
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::COMMAND_STORE_UNAVAILABLE,
                "failed to load target command",
                err.display_chain(),
            )
            .into_response();
        }
    };

    Json(json!({
        "command_id": command.command_id,
        "agent_id": agent_id,
        "gateway_id": gateway_id,
        "topic": command.payload.get("topic").cloned().unwrap_or(Value::Null),
        "external_ref": command.payload.get("external_ref").cloned().unwrap_or(Value::Null),
        "on_busy": command.payload.get("on_busy").cloned().unwrap_or(Value::Null),
        "state": command.state,
        "requested_at": command.created_at,
        "dispatched_at": command.dispatched_at,
        "target": target,
        "runtime": runtime,
        "task": task,
        "evidence": evidence_pointer(&command.command_id),
    }))
    .into_response()
}

// ── 内部 ─────────────────────────────────────────────────────────────────

/// 幂等键的调用方命名空间。
///
/// `request_id` 在中心是全局唯一键；多个第三方都用 `case-1` 这类常见值时不加命名空间就会
/// 互相命中（一个调用方会拿到另一个调用方的 `command_id` 与目标信息）。
/// 用 subject 的短摘要而不是原值：subject 可能很长，而键只用于去重与审计。
fn scoped_request_id(subject: &str, key: &str) -> String {
    let digest = crate::infra::sha256_hex(subject);
    format!("open:{}:{key}", &digest[..16])
}

/// 报告在 `wist-field` 的定位：第三方拿 `cmd_id` 去 field 的证据接口取正文。
fn evidence_pointer(command_id: &str) -> EvidencePointer {
    EvidencePointer {
        service: "wist-field",
        cmd_id: command_id.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use wist_cred_peer::{Config as PeerConfig, Peer};

    use crate::config::{
        CenterConfig, CredentialsConfig, GatewayCredentialSeed, WparseProxyConfig,
    };
    use crate::credentials::CredentialVerifier;
    use crate::infra::{FileStore, LocalArtifactStore, Store, StoredAgent};
    use wist_control::types::DateTime;

    use super::super::{ApiState, router_for};
    use super::scoped_request_id;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "wic-open-{tag}-{}-{seq}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ))
    }

    /// 造一个带 `api` 凭据的验证器：直接写摘要表文件，
    /// `Peer::open` 启动时加载（只存 sha256，不依赖 cred 推送）。
    fn verifier_with(token: &str, agents: &[&str]) -> CredentialVerifier {
        verifier_with_roles(token, &["api"], agents)
    }

    /// 造一个带任意角色的验证器（用来验证「只有 api 角色能进开放面」）。
    fn verifier_with_roles(token: &str, roles: &[&str], agents: &[&str]) -> CredentialVerifier {
        let store_path = temp_path("credentials");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_secs() as i64;
        let entry = json!({
            "revision": 1,
            "credentials": [{
                "credential_id": "cred_open_1",
                "digest": format!("sha256:{}", crate::infra::sha256_hex(token)),
                "subject": "svc-siem",
                "roles": roles,
                "resources": { "agents": agents },
                "audience": "wist-center",
                "issued_at": now,
                "expires_at": now + 3600,
                "revision": 1
            }]
        });
        std::fs::write(&store_path, entry.to_string()).expect("write credential store");
        let peer = Peer::open(PeerConfig::new("wist-center", store_path).known_roles([
            "api",
            "investigation:run",
            "admin",
            "read",
        ]))
        .expect("open peer");
        CredentialVerifier::new(peer)
    }

    fn test_state(verifier: CredentialVerifier) -> ApiState {
        test_state_with_gateways(verifier, &[])
    }

    /// 同 `test_state`，但额外多造几台（没有 Agent、也没有绑定的）网关。
    /// 用来覆盖跨网关列表 / 稳定排序 / `customer_id = null` 这些单网关用例碰不到的分支。
    fn test_state_with_gateways(verifier: CredentialVerifier, extra_gateways: &[&str]) -> ApiState {
        let path = temp_path("store");
        let store = FileStore::new(&path);
        let mut seeds = vec![GatewayCredentialSeed {
            gateway_id: "gw-001".to_string(),
            token: "tok-a".to_string(),
            expires_at: None,
        }];
        for (index, gateway_id) in extra_gateways.iter().enumerate() {
            seeds.push(GatewayCredentialSeed {
                gateway_id: (*gateway_id).to_string(),
                token: format!("tok-extra-{index}"),
                expires_at: None,
            });
        }
        store.seed(&seeds).expect("seed");
        let store: std::sync::Arc<dyn Store> = std::sync::Arc::new(store);
        let artifact_store: std::sync::Arc<dyn crate::infra::ArtifactStore> =
            std::sync::Arc::new(LocalArtifactStore::new(
                std::env::temp_dir().join("wic-artifacts"),
                "http://127.0.0.1:3100",
            ));
        ApiState {
            config: CenterConfig {
                evidence: None,
                listen_addr: "127.0.0.1:3100".to_string(),
                admin_addr: None,
                internal_addr: None,
                open_addr: None,
                open_public_url: None,
                store_path: path,
                server_cert_path: None,
                server_key_path: None,
                gateway_credentials: Vec::new(),
                admin_token_hash: None,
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
                credentials: CredentialsConfig::default(),
            },
            store: store.clone(),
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
            jobs: crate::infra::release_job_queue(
                store,
                std::sync::Arc::new(LocalArtifactStore::new(
                    std::env::temp_dir().join("wic-artifacts"),
                    "http://127.0.0.1:3100",
                )),
            ),
            credentials: Some(verifier),
        }
    }

    /// 一台绑定到 `cust-a`、上报了 `192.168.1.5` 的 Agent。
    async fn seed_agent(state: &ApiState) {
        seed_agent_with(state, None).await;
    }

    async fn seed_agent_with(
        state: &ApiState,
        data_manifest: Option<wist_control::AgentDataManifest>,
    ) {
        state
            .store
            .bind_gateway_customer("gw-001", "cust-a", 100, "admin")
            .await
            .expect("bind customer");
        state
            .store
            .upsert_agent_status(
                "gw-001",
                &[StoredAgent {
                    investigation_runtime: None,
                    investigations: Vec::new(),
                    agent_id: "agent-1".to_string(),
                    gateway_id: "gw-001".to_string(),
                    instance_id: "inst-1".to_string(),
                    version: "0.31.0".to_string(),
                    status: "online".to_string(),
                    health: "healthy".to_string(),
                    memory_bytes: None,
                    cpu_percent: None,
                    admin_latency_ms: None,
                    last_seen_at: DateTime::now(),
                    node_id: None,
                    hostname: Some("host-1".to_string()),
                    ip_addresses: Some(vec!["en0 192.168.1.5/24".to_string()]),
                    data_manifest,
                }],
            )
            .await
            .expect("seed agent");
    }

    async fn send(
        state: &ApiState,
        token: Option<&str>,
        idempotency_key: Option<&str>,
        method: &str,
        uri: &str,
        body: &str,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json");
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        if let Some(key) = idempotency_key {
            request = request.header("idempotency-key", key);
        }
        let response = router_for(state.clone())
            .oneshot(request.body(Body::from(body.to_string())).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    const BASE: &str = "/api/v1/open/investigations";

    fn launch_body() -> String {
        json!({
            "customer_id": "cust-a",
            "host_ip": "192.168.1.5",
            "topic": "disk"
        })
        .to_string()
    }

    /// 两个调用方用同一个 `Idempotency-Key` 不能互相命中。
    #[test]
    fn idempotency_keys_are_namespaced_per_caller() {
        assert_ne!(
            scoped_request_id("svc-a", "case-1"),
            scoped_request_id("svc-b", "case-1")
        );
        assert_eq!(
            scoped_request_id("svc-a", "case-1"),
            scoped_request_id("svc-a", "case-1")
        );
        assert!(scoped_request_id("svc-a", "case-1").ends_with(":case-1"));
    }

    #[tokio::test]
    async fn missing_token_and_wrong_role_are_rejected() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        let (status, body) = send(&state, None, Some("k1"), "POST", BASE, &launch_body()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "missing_open_bearer_token");

        let (status, body) = send(
            &state,
            Some("wcr_wrong"),
            Some("k1"),
            "POST",
            BASE,
            &launch_body(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "invalid_open_bearer_token");
    }

    /// 开放面是公网入口：无效令牌必须计入失败桶，连续尝试会被封（429）。
    #[tokio::test]
    async fn repeated_invalid_tokens_are_rate_limited() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        for _ in 0..5 {
            let (status, _) = send(
                &state,
                Some("wcr_not_registered"),
                Some("k"),
                "POST",
                BASE,
                &launch_body(),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, body) = send(
            &state,
            Some("wcr_not_registered"),
            Some("k"),
            "POST",
            BASE,
            &launch_body(),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["error"]["code"], "rate_limited");
    }

    #[tokio::test]
    async fn tokens_without_the_investigation_role_get_403() {
        let store_path = temp_path("credentials-read-only");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_secs() as i64;
        std::fs::write(
            &store_path,
            json!({
                "revision": 1,
                "credentials": [{
                    "credential_id": "cred_read",
                    "digest": format!("sha256:{}", crate::infra::sha256_hex("wcr_read")),
                    "subject": "svc-reader",
                    "roles": ["read"],
                    "resources": { "agents": ["agent-1"] },
                    "audience": "wist-center",
                    "issued_at": now,
                    "expires_at": now + 3600,
                    "revision": 1
                }]
            })
            .to_string(),
        )
        .expect("write store");
        let peer = Peer::open(
            PeerConfig::new("wist-center", store_path).known_roles(["investigation:run", "read"]),
        )
        .expect("peer");
        let state = test_state(CredentialVerifier::new(peer));
        let (status, body) = send(
            &state,
            Some("wcr_read"),
            Some("k1"),
            "POST",
            BASE,
            &launch_body(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "investigation_role_required");
    }

    #[tokio::test]
    async fn idempotency_key_is_required() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let (status, body) =
            send(&state, Some("wcr_open"), None, "POST", BASE, &launch_body()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "idempotency_key_required");
    }

    /// dry_run 走完鉴权 / 幂等键 / 题面 / 寻址 / gwlinkd 版本，但**不写命令**。
    /// 单测的 `FileStore` 没有命令队列（真实下发会 503）；dry_run 能 202 才说明它真的绕过了写入。
    #[tokio::test]
    async fn dry_run_validates_without_writing_a_command() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            Some("dry-1"),
            "POST",
            "/api/v1/open/investigations?dry_run=true",
            &launch_body(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["dry_run"], true);
        assert_eq!(body["state"], "validated");
        assert!(body.get("command_id").is_none(), "{body}");
        assert!(body.get("evidence").is_none(), "{body}");
        let commands = state
            .store
            .list_commands(None, None, 10)
            .await
            .expect("list commands");
        assert!(
            commands.is_empty(),
            "dry_run must not write commands: {commands:?}"
        );
    }

    /// `on_busy` 在开放面就被校验（闭集），dry_run 也回显；非法值直接 400。
    #[tokio::test]
    async fn dry_run_validates_and_echoes_on_busy() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let mut body: Value = serde_json::from_str(&launch_body()).expect("launch body");
        body["on_busy"] = json!("queue");
        let (status, response) = send(
            &state,
            Some("wcr_open"),
            Some("dry-on-busy"),
            "POST",
            "/api/v1/open/investigations?dry_run=true",
            &body.to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{response}");
        assert_eq!(response["on_busy"], "queue");

        body["on_busy"] = json!("wait");
        let (status, response) = send(
            &state,
            Some("wcr_open"),
            Some("dry-on-busy-bad"),
            "POST",
            "/api/v1/open/investigations?dry_run=true",
            &body.to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["error"]["code"], "command_payload_invalid");
    }

    /// dry_run 必须把 `flow-watch` 的时限 / 网段 / 端口 / 网卡参数提前校验掉；
    /// 合法参数通过，非法参数一律 400，不能拖到网关/agentd 才失败。
    #[tokio::test]
    async fn dry_run_validates_flow_watch_parameters() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let valid = json!({
            "customer_id": "cust-a",
            "host_ip": "192.168.1.5",
            "topic": "flow-watch",
            "duration_seconds": 600,
            "cidrs": ["10.0.0.0/8", "fd00::/8"],
            "ports": [22, 3389],
            "ifname": "eth0"
        });
        let (status, response) = send(
            &state,
            Some("wcr_open"),
            Some("flow-ok"),
            "POST",
            "/api/v1/open/investigations?dry_run=true",
            &valid.to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{response}");
        assert_eq!(response["dry_run"], true);
        assert_eq!(response["topic"], "flow-watch");

        let cases: Vec<(&str, Value)> = vec![
            ("duration-zero", json!({"duration_seconds": 0})),
            ("duration-too-long", json!({"duration_seconds": 1801})),
            ("cidr-no-prefix", json!({"cidrs": ["10.0.0.1"]})),
            ("cidr-host-bits", json!({"cidrs": ["10.0.0.1/8"]})),
            ("cidr-bad-address", json!({"cidrs": ["not-a-cidr/8"]})),
            ("cidr-bad-prefix", json!({"cidrs": ["10.0.0.0/33"]})),
            ("cidr-blank", json!({"cidrs": ["  "]})),
            (
                "cidr-duplicate",
                json!({"cidrs": ["10.0.0.0/8", "10.0.0.0/8"]}),
            ),
            (
                "cidr-too-many",
                json!({
                    "cidrs": (0..65).map(|index| format!("10.{index}.0.0/16")).collect::<Vec<_>>()
                }),
            ),
            ("port-zero", json!({"ports": [0]})),
            ("port-duplicate", json!({"ports": [22, 22]})),
            (
                "port-too-many",
                json!({"ports": (1..=65).collect::<Vec<_>>()}),
            ),
            ("ifname-blank", json!({"ifname": "  "})),
            ("ifname-auto", json!({"ifname": "AUTO"})),
            ("ifname-too-long", json!({"ifname": "abcdefghijklmnop"})),
            ("ifname-bad-char", json!({"ifname": "eth0/1"})),
        ];
        for (index, (label, extra)) in cases.into_iter().enumerate() {
            let mut payload = json!({
                "customer_id": "cust-a",
                "host_ip": "192.168.1.5",
                "topic": "flow-watch"
            });
            if let Value::Object(map) = extra {
                for (key, value) in map {
                    payload[key] = value;
                }
            }
            let key = format!("flow-bad-{index}");
            let (status, response) = send(
                &state,
                Some("wcr_open"),
                Some(&key),
                "POST",
                "/api/v1/open/investigations?dry_run=true",
                &payload.to_string(),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {response}");
            assert_eq!(
                response["error"]["code"], "command_payload_invalid",
                "{label}: {response}"
            );
        }

        // 非 flow-watch 题面带这些参数不是「被忽略」，而是明确报错。
        let misplaced = json!({
            "customer_id": "cust-a",
            "host_ip": "192.168.1.5",
            "topic": "disk",
            "duration_seconds": 60
        });
        let (status, response) = send(
            &state,
            Some("wcr_open"),
            Some("flow-misplaced"),
            "POST",
            "/api/v1/open/investigations?dry_run=true",
            &misplaced.to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["error"]["code"], "command_payload_invalid");

        // 真实下发路径同口径：非法参数同样 400（不会走到队列不可用的 503）。
        let invalid = json!({
            "customer_id": "cust-a",
            "host_ip": "192.168.1.5",
            "topic": "flow-watch",
            "cidrs": ["10.0.0.1/8"]
        });
        let (status, response) = send(
            &state,
            Some("wcr_open"),
            Some("flow-real-bad"),
            "POST",
            BASE,
            &invalid.to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{response}");
        assert_eq!(response["error"]["code"], "command_payload_invalid");
    }

    /// dry_run 不是「免校验」：寻址不存在仍然要 404。
    #[tokio::test]
    async fn dry_run_still_validates_addressing() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            Some("dry-2"),
            "POST",
            "/api/v1/open/investigations?dry_run=true",
            &json!({
                "customer_id": "cust-a",
                "host_ip": "10.0.0.99",
                "topic": "disk"
            })
            .to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "agent_not_found");
    }

    /// dry_run 与真实下发同口径：`Idempotency-Key` 仍然必填。
    #[tokio::test]
    async fn dry_run_still_requires_an_idempotency_key() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "POST",
            "/api/v1/open/investigations?dry_run=true",
            &launch_body(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "idempotency_key_required");
    }

    /// 本期不做对象级授权：令牌上的 `resources` 不参与判定 ——
    /// 列表里写的是别的 Agent，也照样走到下发那一步。
    ///
    /// 单测里的 `FileStore` 没有命令队列，所以这里只能看到「下发入口放行了」：
    /// 要么 200（将来换了带队列的 store），要么 `command_store_unavailable`（本仓库现状）。
    /// 以前这里是 403 `investigation_scope_denied`，那就说明 scope 闸又回来了。
    #[tokio::test]
    async fn credential_resources_are_ignored_on_launch() {
        let state = test_state(verifier_with("wcr_open", &["agent-2"]));
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            Some("k1"),
            "POST",
            BASE,
            &launch_body(),
        )
        .await;
        assert!(
            status == StatusCode::OK || body["error"]["code"] == "command_store_unavailable",
            "凭据的 resources 不该拦住下发: {status} {body}"
        );
    }

    #[tokio::test]
    async fn unknown_topics_and_unknown_ips_are_rejected() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;

        let (status, body) = send(
            &state,
            Some("wcr_open"),
            Some("k1"),
            "POST",
            BASE,
            &json!({"customer_id": "cust-a", "host_ip": "192.168.1.5", "topic": "memory"})
                .to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "command_payload_invalid");

        let (status, body) = send(
            &state,
            Some("wcr_open"),
            Some("k2"),
            "POST",
            BASE,
            &json!({"customer_id": "cust-a", "host_ip": "10.0.0.9", "topic": "disk"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "agent_not_found");
    }

    #[tokio::test]
    async fn path_is_still_not_accepted_on_the_open_face() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            Some("k1"),
            "POST",
            BASE,
            &json!({
                "customer_id": "cust-a",
                "host_ip": "192.168.1.5",
                "topic": "disk",
                "path": "/var/log"
            })
            .to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }

    /// 缺少必填字段是**形状错误**（422），不是「少带一个可选字段」。
    #[tokio::test]
    async fn missing_required_fields_are_shape_errors() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        for payload in [
            json!({}),
            json!({"customer_id": "cust-a"}),
            json!({"customer_id": "cust-a", "host_ip": "192.168.1.5"}),
        ] {
            let (status, _body) = send(
                &state,
                Some("wcr_open"),
                Some("shape"),
                "POST",
                BASE,
                &payload.to_string(),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        }
    }

    /// 授权全部通过后走到下发：测试环境没有命令队列（需要 PostgreSQL），
    /// 应明确回 503，而不是“看起来成功了”。
    #[tokio::test]
    async fn a_valid_request_reaches_the_queue_and_reports_it_disabled() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            Some("case-1"),
            "POST",
            BASE,
            &json!({
                "customer_id": "cust-a",
                "host_ip": "192.168.1.5",
                "topic": "disk",
                "external_ref": "case-1"
            })
            .to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"]["code"], "command_store_unavailable");
    }

    /// 状态读口把「下发回执」和「网关上来的任务状态」拼在一起，
    /// 并明确告诉调用方正文去 `wist-field` 按 `cmd_id` 取。
    ///
    /// 令牌的 `resources` 故意写成 `agent-2`：本期不做对象级授权，不匹配也能读。
    #[tokio::test]
    async fn status_returns_the_task_and_the_field_pointer() {
        use crate::infra::{COMMAND_STATE_QUEUED, CommandRecord};

        let state = test_state(verifier_with("wcr_open", &["agent-2"]));
        let now = DateTime::now();
        state
            .store
            .upsert_agent_status(
                "gw-001",
                &[StoredAgent {
                    investigations: vec![wist_control::AgentInvestigationTask {
                        command_id: "cmd_open_1".to_string(),
                        topic: "disk".to_string(),
                        requested_at: now.clone(),
                        claimed_at: Some(now.clone()),
                        acked_at: None,
                        outcome: None,
                        detail: Some("已取走，扫描中".to_string()),
                    }],
                    investigation_runtime: Some(wist_control::AgentInvestigationRuntime {
                        in_flight: Some(wist_control::AgentInvestigationTask {
                            command_id: "cmd_open_1".to_string(),
                            topic: "disk".to_string(),
                            requested_at: now.clone(),
                            claimed_at: Some(now.clone()),
                            acked_at: None,
                            outcome: None,
                            detail: Some("已取走，扫描中".to_string()),
                        }),
                        queue_depth: 3,
                        queued: 1,
                        quota: wist_control::AgentInvestigationQuota {
                            limit: 12,
                            remaining: Some(5),
                            reset_at: Some(now.clone()),
                        },
                    }),
                    agent_id: "agent-1".to_string(),
                    gateway_id: "gw-001".to_string(),
                    instance_id: "inst-1".to_string(),
                    version: "0.31.0".to_string(),
                    status: "online".to_string(),
                    health: "healthy".to_string(),
                    memory_bytes: None,
                    cpu_percent: None,
                    admin_latency_ms: None,
                    last_seen_at: now.clone(),
                    node_id: None,
                    hostname: None,
                    ip_addresses: None,
                    data_manifest: None,
                }],
            )
            .await
            .expect("seed agent");
        state
            .store
            .insert_command(
                &CommandRecord {
                    command_id: "cmd_open_1".to_string(),
                    request_id: "case-1".to_string(),
                    kind: "gateway.agent-investigate".to_string(),
                    target_type: "gateway".to_string(),
                    target_ids: vec!["gw-001".to_string()],
                    payload: json!({
                        "agent_id": "agent-1",
                        "topic": "disk",
                        "external_ref": "case-1"
                    }),
                    reason: None,
                    requested_by: Some("svc-siem".to_string()),
                    state: COMMAND_STATE_QUEUED.to_string(),
                    created_by: "svc-siem".to_string(),
                    created_at: now.clone(),
                    dispatched_at: Some(now.clone()),
                    dispatched_by: Some("svc-siem".to_string()),
                    expires_at: None,
                    cancelled_at: None,
                    last_error: None,
                },
                &[],
            )
            .await
            .expect("insert command");

        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            &format!("{BASE}/cmd_open_1"),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["command_id"], "cmd_open_1");
        assert_eq!(body["external_ref"], "case-1");
        assert_eq!(body["task"]["state"], "claimed");
        assert_eq!(body["task"]["detail"], "已取走，扫描中");
        assert_eq!(body["evidence"]["service"], "wist-field");
        assert_eq!(body["evidence"]["cmd_id"], "cmd_open_1");
        assert_eq!(body["runtime"]["queue_depth"], 3);
        assert_eq!(body["runtime"]["queued"], 1);
        assert_eq!(body["runtime"]["in_flight"]["command_id"], "cmd_open_1");
        assert_eq!(body["runtime"]["quota"]["remaining"], 5);
    }

    /// 网关 409 / 202 的结构化字段随 `target.result_body` 回到开放面，
    /// 不必拆 `result_error` 句子。
    #[tokio::test]
    async fn status_passes_through_gateway_quota_and_retry_fields() {
        use crate::infra::{
            COMMAND_STATE_FAILED, CommandRecord, TARGET_STATE_FAILED, TargetCommandRecord,
        };

        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent(&state).await;
        let now = DateTime::now();
        let result_body = json!({
            "error": {"code": "investigation_in_flight", "message": "still running"},
            "retry_after_seconds": 37,
            "in_flight": {"command_id": "cmd_prev", "topic": "accounts"},
            "quota": {"limit": 12, "remaining": 5, "reset_at": "2026-12-16T10:00:00Z"}
        })
        .to_string();
        state
            .store
            .insert_command(
                &CommandRecord {
                    command_id: "cmd_open_2".to_string(),
                    request_id: "case-2".to_string(),
                    kind: "gateway.agent-investigate".to_string(),
                    target_type: "gateway".to_string(),
                    target_ids: vec!["gw-001".to_string()],
                    payload: json!({"agent_id": "agent-1", "topic": "disk", "on_busy": "reject"}),
                    reason: None,
                    requested_by: Some("svc-siem".to_string()),
                    state: COMMAND_STATE_FAILED.to_string(),
                    created_by: "svc-siem".to_string(),
                    created_at: now.clone(),
                    dispatched_at: Some(now.clone()),
                    dispatched_by: Some("svc-siem".to_string()),
                    expires_at: None,
                    cancelled_at: None,
                    last_error: None,
                },
                &[TargetCommandRecord {
                    target_command_id: "tcmd_2".to_string(),
                    command_id: "cmd_open_2".to_string(),
                    target_id: "gw-001".to_string(),
                    gateway_id: "gw-001".to_string(),
                    wire_kind: "investigate-agent".to_string(),
                    state: TARGET_STATE_FAILED.to_string(),
                    attempts: 1,
                    result_status: Some(409),
                    result_error: Some("investigation_in_flight: still running".to_string()),
                    result_body: Some(result_body),
                    created_at: now.clone(),
                    updated_at: now,
                }],
            )
            .await
            .expect("insert command");

        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            &format!("{BASE}/cmd_open_2"),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["on_busy"], "reject");
        assert_eq!(body["target"]["result_status"], 409);
        assert_eq!(body["target"]["retry_after_seconds"], 37);
        assert_eq!(body["target"]["in_flight"]["command_id"], "cmd_prev");
        assert_eq!(body["target"]["in_flight"]["topic"], "accounts");
        assert_eq!(body["target"]["quota"]["limit"], 12);
        assert_eq!(body["target"]["quota"]["remaining"], 5);
        assert_eq!(body["target"]["quota"]["reset_at"], "2026-12-16T10:00:00Z");
    }

    /// 401 也要带 CORS：否则浏览器只会看到 `failed to fetch`，看不到
    /// `missing_open_bearer_token` 这个错误体 —— 现场排查就断在浏览器控制台里。
    #[tokio::test]
    async fn unauthorized_open_response_still_carries_cors_headers() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        let response = router_for(state)
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/open/investigation-grants?customer_id=cust-a&host_ip=192.168.1.5")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "*"
        );
    }

    #[tokio::test]
    async fn unknown_commands_look_missing() {
        let state = test_state(verifier_with("wcr_open", &["agent-2"]));
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            &format!("{BASE}/cmd_unknown"),
            "",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "command_not_found");
    }

    fn manifest(
        granted: Option<Vec<&str>>,
        capabilities: Option<Vec<&str>>,
    ) -> wist_control::AgentDataManifest {
        wist_control::AgentDataManifest {
            collected_at: DateTime::now(),
            collection: Vec::new(),
            investigations: Vec::new(),
            investigation_granted: granted
                .map(|values| values.into_iter().map(str::to_string).collect()),
            investigation_capabilities: capabilities
                .map(|values| values.into_iter().map(str::to_string).collect()),
        }
    }

    #[tokio::test]
    async fn capabilities_lists_the_closed_topic_set() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/capabilities",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let ids: Vec<&str> = body["topics"]
            .as_array()
            .expect("topics")
            .iter()
            .map(|topic| topic["id"].as_str().expect("id"))
            .collect();
        assert_eq!(
            ids,
            [
                "disk",
                "load",
                "accounts",
                "persistence",
                "exposure",
                "telemetry-health",
                "flow-watch"
            ]
        );
        // 题面参数不开放，capabilities 里也不该出现 parameters（否则是误导）。
        assert!(body["topics"][0].get("parameters").is_none());
    }

    #[tokio::test]
    async fn grants_resolve_customer_and_ip_and_intersect_capabilities() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent_with(
            &state,
            Some(manifest(
                Some(vec!["disk", "load"]),
                Some(vec!["disk", "accounts"]),
            )),
        )
        .await;

        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/investigation-grants?customer_id=cust-a&host_ip=192.168.1.5",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let agent = &body["agents"][0];
        assert_eq!(agent["agent_id"], "agent-1");
        assert_eq!(agent["grant_reported"], true);
        assert_eq!(agent["granted_topics"], json!(["disk", "load"]));
        assert_eq!(agent["capabilities"], json!(["disk", "accounts"]));
        assert_eq!(agent["usable_topics"], json!(["disk"]));
        assert_eq!(body["denied"], 0);
    }

    #[tokio::test]
    async fn grants_say_unreported_instead_of_pretending_all_off() {
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent_with(&state, Some(manifest(None, None))).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/investigation-grants?customer_id=cust-a&host_ip=192.168.1.5",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let agent = &body["agents"][0];
        assert_eq!(agent["grant_reported"], false);
        assert_eq!(
            agent["reason"],
            "gateway_has_not_reported_investigation_grants"
        );
    }

    #[tokio::test]
    async fn grants_ignore_credential_resources() {
        // 令牌列表里是 agent-2，但本期不做对象级授权：命中的 agent-1 照样返回。
        let state = test_state(verifier_with("wcr_open", &["agent-2"]));
        seed_agent_with(&state, Some(manifest(Some(vec!["disk"]), None))).await;
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/investigation-grants?customer_id=cust-a&host_ip=192.168.1.5",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["agents"][0]["agent_id"], "agent-1");
        assert_eq!(body["denied"], 0);
    }

    /// 给 `gw-001` 再补一台 Agent（发现接口的分页 / 排序用例）。
    async fn seed_second_agent(state: &ApiState) {
        state
            .store
            .upsert_agent_status(
                "gw-001",
                &[StoredAgent {
                    investigation_runtime: None,
                    investigations: Vec::new(),
                    agent_id: "agent-2".to_string(),
                    gateway_id: "gw-001".to_string(),
                    instance_id: "inst-2".to_string(),
                    version: "0.31.0".to_string(),
                    status: "offline".to_string(),
                    health: "unknown".to_string(),
                    memory_bytes: None,
                    cpu_percent: None,
                    admin_latency_ms: None,
                    last_seen_at: DateTime::now(),
                    node_id: None,
                    hostname: Some("host-2".to_string()),
                    ip_addresses: Some(vec!["en0 192.168.1.6/24".to_string()]),
                    data_manifest: None,
                }],
            )
            .await
            .expect("seed second agent");
    }

    #[tokio::test]
    async fn open_agents_lists_and_filters_agents() {
        // 即使凭据只写了一部分 resources，本期开放面仅按 api 角色鉴权，两台都应返回。
        let state = test_state(verifier_with("wcr_open", &["agent-1"]));
        seed_agent_with(
            &state,
            Some(manifest(Some(vec!["disk", "load"]), Some(vec!["disk"]))),
        )
        .await;
        seed_second_agent(&state).await;

        // 无筛选：返回 gw-001 下两台 Agent，并带上运行时 / 客户绑定字段。
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/agents",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 2);
        assert_eq!(body["truncated"], false);
        assert_eq!(body["agents"][0]["agent_id"], "agent-1");
        assert_eq!(body["agents"][0]["customer_id"], "cust-a");
        assert_eq!(body["agents"][0]["usable_topics"], json!(["disk"]));
        assert_eq!(body["agents"][0]["version"], "0.31.0");
        assert_eq!(body["agents"][0]["status"], "online");
        assert_eq!(body["agents"][0]["health"], "healthy");
        assert_eq!(body["agents"][1]["agent_id"], "agent-2");

        // 单 customer_id 过滤 / 单 gateway_id 过滤都命中两台。
        for uri in [
            "/api/v1/open/agents?customer_id=cust-a",
            "/api/v1/open/agents?gateway_id=gw-001",
            "/api/v1/open/agents?customer_id=cust-a&gateway_id=gw-001",
        ] {
            let (status, body) = send(&state, Some("wcr_open"), None, "GET", uri, "").await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            assert_eq!(body["total"], 2, "{uri}: {body}");
        }

        // 未知客户 / 未知网关：空列表（不是 404）。
        for uri in [
            "/api/v1/open/agents?customer_id=other-cust",
            "/api/v1/open/agents?gateway_id=gw-404",
        ] {
            let (status, body) = send(&state, Some("wcr_open"), None, "GET", uri, "").await;
            assert_eq!(status, StatusCode::OK, "{uri}: {body}");
            assert_eq!(body["total"], 0, "{uri}: {body}");
            assert_eq!(body["agents"], json!([]), "{uri}: {body}");
        }

        // limit 截断：total 仍是命中总数，truncated 标出还有更多。
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/agents?limit=1",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 2);
        assert_eq!(body["truncated"], true);
        assert_eq!(body["agents"].as_array().expect("agents").len(), 1);

        // 空白筛选 / 越界 limit 是 400：不能静默退化成全量查询。
        for (uri, message) in [
            ("/api/v1/open/agents?customer_id=", "customer_id"),
            ("/api/v1/open/agents?gateway_id=%20", "gateway_id"),
        ] {
            let (status, body) = send(&state, Some("wcr_open"), None, "GET", uri, "").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert_eq!(body["error"]["code"], "invalid_query", "{uri}: {body}");
            assert!(
                body["error"]["message"]
                    .as_str()
                    .is_some_and(|text| text.contains(message)),
                "{uri}: {body}"
            );
        }
        for uri in [
            "/api/v1/open/agents?limit=0",
            "/api/v1/open/agents?limit=1001",
        ] {
            let (status, body) = send(&state, Some("wcr_open"), None, "GET", uri, "").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {body}");
            assert_eq!(body["error"]["code"], "invalid_query", "{uri}: {body}");
        }

        // 归档网关是退役资产：不能把它的旧 Agent 当在线资产发给第三方。
        state
            .store
            .set_gateway_archived("gw-001", Some(DateTime::now()))
            .await
            .expect("archive gateway");
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/agents",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 0, "{body}");
        assert_eq!(body["agents"], json!([]));
    }

    #[tokio::test]
    async fn open_agents_requires_api_role_and_keeps_cors_on_401() {
        // 只有 read 角色 -> 403 investigation_role_required。
        let state = test_state(verifier_with_roles("wcr_read", &["read"], &[]));
        let (status, body) = send(
            &state,
            Some("wcr_read"),
            None,
            "GET",
            "/api/v1/open/agents",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "investigation_role_required");

        // 未带令牌 -> 401，且响应仍携带开放面 CORS 头。
        let response = router_for(state)
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/open/agents")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN],
            "*"
        );
    }

    #[tokio::test]
    async fn open_agents_lists_across_gateways_and_handles_unbound() {
        let state = test_state_with_gateways(verifier_with("wcr_open", &[]), &["gw-002"]);
        seed_agent_with(&state, None).await; // gw-001 -> cust-a / agent-1
        state
            .store
            .upsert_agent_status(
                "gw-002",
                &[StoredAgent {
                    investigation_runtime: None,
                    investigations: Vec::new(),
                    agent_id: "agent-2".to_string(),
                    gateway_id: "gw-002".to_string(),
                    instance_id: "inst-2".to_string(),
                    version: "0.31.0".to_string(),
                    status: "online".to_string(),
                    health: "healthy".to_string(),
                    memory_bytes: None,
                    cpu_percent: None,
                    admin_latency_ms: None,
                    last_seen_at: DateTime::now(),
                    node_id: None,
                    hostname: Some("host-2".to_string()),
                    ip_addresses: Some(vec!["en0 192.168.1.6/24".to_string()]),
                    data_manifest: None,
                }],
            )
            .await
            .expect("seed gw-002 agent");

        // 跨网关按 gateway_id + agent_id 稳定排序；未绑定网关的 customer_id 是 null。
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/agents",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 2);
        assert_eq!(body["agents"][0]["gateway_id"], "gw-001");
        assert_eq!(body["agents"][0]["customer_id"], "cust-a");
        assert_eq!(body["agents"][1]["gateway_id"], "gw-002");
        assert!(
            body["agents"][1]["customer_id"].is_null(),
            "未绑定网关的 customer_id 应该是 null: {body}"
        );

        // 绑定后按客户过滤只出该客户。
        state
            .store
            .bind_gateway_customer("gw-002", "cust-b", 101, "admin")
            .await
            .expect("bind gw-002");
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/agents?customer_id=cust-b",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 1);
        assert_eq!(body["agents"][0]["agent_id"], "agent-2");

        // 归档 gw-002 后只剩 gw-001。
        state
            .store
            .set_gateway_archived("gw-002", Some(DateTime::now()))
            .await
            .expect("archive gw-002");
        let (status, body) = send(
            &state,
            Some("wcr_open"),
            None,
            "GET",
            "/api/v1/open/agents",
            "",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["total"], 1);
        assert_eq!(body["agents"][0]["agent_id"], "agent-1");
    }
}
