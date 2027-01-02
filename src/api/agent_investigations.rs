//! 中心下发调查（`gateway.agent-investigate`）：发起 / 看任务状态 / 取报告正文。
//!
//! 链路（设计 `doc/design/center/investigation-center-relay.md`）：
//!
//! ```text
//! POST /admin/gateways/{gid}/agents/{aid}/investigations
//!   → commands（中心铸 command_id）
//!     → gateway_commands（wire kind = investigate-agent，body 带 command_id + agent_id + topic）
//!       → gwlinkd 环回 POST 网关 gateway-plane 端点
//!         → agentd 执行 → IVSREP → 证据库（键 = cmd_id）
//! ```
//!
//! 三条读口分工：
//!
//! | 端点 | 数据源 | 说明 |
//! | --- | --- | --- |
//! | GET `…/investigations` | 中心自己的 `agent_status.investigations` | 任务跑到哪了（≤60s 新鲜度） |
//! | GET `…/investigations/{cmd}/content` | 证据库 `/content` | 报告正文（边读边转，不落盘） |
//!
//! **两个来源分开说**：证据服务不可达 ≠ 没有报告；任务状态里没见过这个 id ≠ 命令没下发。

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use wist_control::types::DateTime;

use crate::infra::{
    EvidenceClient, EvidenceReadError, LighthouseKind, LighthouseNode, LighthouseTask, StoredAgent,
    date_time_after_seconds, new_secret_token,
};

use super::{
    ApiState, PeerConnectInfo,
    admin_auth::require_admin_bearer,
    codes,
    commands::{
        INVESTIGATE_MIN_GWLINKD, INVESTIGATE_TOPICS, create_and_dispatch,
        gwlinkd_supports_investigate, normalize_investigate_on_busy,
    },
    error::ApiError,
    extract::ApiJson,
    rate_limit,
    wparse_proxy_api::{ensure_gateway_dispatchable, ensure_gateway_exists},
};

/// Agent 调查任务的可见期：与网关侧同口径（7 天 / 最近 3 条）。
const TASK_RETENTION_DAYS: i64 = 7;
const MAX_TASKS: usize = 3;
/// 指令种类的调用方词表（与 `commands::KINDS` 同一个字符串）。
const INVESTIGATE_KIND: &str = "gateway.agent-investigate";

// ── 请求 / 响应 ──────────────────────────────────────────────────────────

/// 发起一次调查。**不接受 `path`**（`deny_unknown_fields` 会把带 `path` 的请求打成 400）：
/// 扫描根由题目在客户机上自己挑 —— 目录名本身就是情报。
///
/// 参数按题面 `params` 元数据透传（`disk`：`top/min_size/depth/max_seconds`；
/// `logins`：`since/limit/source`），最终由
/// [`wist_contracts::investigation::normalize_center_investigation_payload`] 过滤与校验。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchInvestigationRequest {
    pub topic: String,
    #[serde(default)]
    pub top: Option<u32>,
    #[serde(default)]
    pub min_size: Option<u64>,
    #[serde(default)]
    pub depth: Option<u32>,
    #[serde(default)]
    pub max_seconds: Option<u64>,
    /// `logins`：只看该 unix 秒（含）之后的事件。
    #[serde(default)]
    pub since: Option<u64>,
    /// `logins`：每节最多返回多少条（网关与 agentd 会夹紧到同一上界）。
    #[serde(default)]
    pub limit: Option<u32>,
    /// `logins`：只看命中的来源（IP 或 CIDR）。
    #[serde(default)]
    pub source: Option<String>,
    /// 为什么查（审计与页面回显）；可省。
    #[serde(default)]
    pub reason: Option<String>,
    /// 在飞时怎么办：缺省 / `reject` 直接拒绝；`queue` 排 FIFO 等待。
    #[serde(default)]
    pub on_busy: Option<String>,
}

/// 把管理面请求无损搬运成中心命令 payload（带 `agent_id`）。
///
/// 按题面过滤/校验在 wire 层（`normalize_center_investigation_payload`）统一做，
/// 这里避免手写白名单再漏掉某个题面的参数。
fn launch_payload(
    agent_id: &str,
    topic: &str,
    request: &LaunchInvestigationRequest,
    on_busy: Option<&str>,
) -> Value {
    let mut payload = serde_json::Map::new();
    payload.insert("agent_id".to_string(), Value::String(agent_id.to_string()));
    payload.insert("topic".to_string(), Value::String(topic.to_string()));
    for (key, value) in [
        ("top", request.top.map(Value::from)),
        ("min_size", request.min_size.map(Value::from)),
        ("depth", request.depth.map(Value::from)),
        ("max_seconds", request.max_seconds.map(Value::from)),
        ("since", request.since.map(Value::from)),
        ("limit", request.limit.map(Value::from)),
        ("source", request.source.as_deref().map(Value::from)),
    ] {
        if let Some(value) = value {
            payload.insert(key.to_string(), value);
        }
    }
    if let Some(value) = on_busy {
        payload.insert("on_busy".to_string(), Value::String(value.to_string()));
    }
    Value::Object(payload)
}

#[derive(Debug, Serialize)]
struct EvidenceView {
    available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sensitivity: Option<String>,
    /// 还剩几天可读（证据库的保留期到期时刻减去现在）。
    #[serde(skip_serializing_if = "Option::is_none")]
    retention_days: Option<i64>,
}

impl EvidenceView {
    fn unavailable(reason: &'static str) -> Self {
        Self {
            available: false,
            reason: Some(reason),
            kind: None,
            verdict: None,
            size_bytes: None,
            sensitivity: None,
            retention_days: None,
        }
    }
}

#[derive(Debug, Serialize)]
struct InvestigationTaskView {
    command_id: String,
    topic: String,
    /// `queued`（还没被 agentd 取走）/ `claimed`（在扫）/ `acked`（已回执，成功或失败）/\n    /// `expired`（过期未执行）/ `superseded`（被新命令取代）—— 后两者写了 `acked_at`，\n    /// 但**没跑过**，不能当「已完成」。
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
    evidence: EvidenceView,
}

/// 最近一次**下发**的回执（中心自己的命令队列）。
///
/// 为什么任务状态之外还要它：网关拒绝（未授权 / 能力不支持 / 在飞）时**不会有任务**
/// 上来 —— 只有 `target_commands.result_error` 说真话。不把它带出来，运维看到的就是
/// 「点了没反应」。
#[derive(Debug, Serialize)]
struct DispatchResultView {
    command_id: String,
    state: String,
    requested_at: DateTime,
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

/// `POST /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/investigations`
pub async fn admin_launch_agent_investigation(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Path((gateway_id, agent_id)): Path<(String, String)>,
    ApiJson(mut request): ApiJson<LaunchInvestigationRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = ensure_gateway_dispatchable(&state, &gateway_id).await {
        return response;
    }
    let topic = request.topic.trim();
    if !INVESTIGATE_TOPICS.contains(&topic) {
        return ApiError::bad_request(
            codes::COMMAND_PAYLOAD_INVALID,
            format!(
                "unknown investigation topic {topic:?} (known: {})",
                INVESTIGATE_TOPICS.join(", ")
            ),
        )
        .into_response();
    }
    // 目标存在性：中心只知道上报过的 agent（没有 `agent_status` 行 = 没见过这台机器）。
    match find_agent(&state, &gateway_id, &agent_id).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return ApiError::not_found(
                codes::AGENT_NOT_FOUND,
                format!("unknown agent `{agent_id}` on gateway `{gateway_id}`"),
            )
            .into_response();
        }
        Err(response) => return response,
    };
    // 旧 gwlinkd 不认识 `investigate-agent`，会在执行时回 400：能提前判定就提前拒。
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

    let on_busy = match normalize_investigate_on_busy(request.on_busy.as_deref()) {
        Ok(on_busy) => on_busy,
        Err(message) => {
            return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
        }
    };
    if let Some(raw) = request.source.as_deref() {
        match wist_contracts::investigation::normalize_investigation_source(raw) {
            Ok(normalized) => request.source = Some(normalized),
            Err(message) => {
                return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message)
                    .into_response();
            }
        }
    }
    // 暴露面外部可达性：先向灯塔登记授权，再把取件号随调查命令下发给目标 agent。
    // 端口由本次暴露面调查发现（agentd 本地扫描后随灯塔认领提交），接口不接受固定端口参数。
    let light_probe = match resolve_light_probe(&state, &gateway_id, &agent_id, topic).await {
        Ok(outcome) => outcome,
        Err(response) => return response,
    };

    // payload 只留「查什么」：`path` 不在词表里（见上方文档）。
    let mut payload = launch_payload(&agent_id, topic, &request, on_busy);
    if let Some((token, lighthouses)) = light_probe_channel_fields(&light_probe)
        && let Some(object) = payload.as_object_mut()
    {
        object.insert("probe_token".to_string(), Value::String(token));
        object.insert("lighthouses".to_string(), Value::Array(lighthouses));
    }
    match create_and_dispatch(
        &state,
        INVESTIGATE_KIND,
        vec![gateway_id.clone()],
        payload,
        request.reason.filter(|value| !value.trim().is_empty()),
        Some("admin".to_string()),
    )
    .await
    {
        Ok(command) => {
            log::info!(
                "event=AgentInvestigateDispatched gateway_id={} agent_id={} command_id={} topic={} light_permits={}",
                gateway_id,
                agent_id,
                command.command_id,
                topic,
                light_probe.permits.len()
            );
            let mut body = json!({
                "gateway_id": gateway_id,
                "agent_id": agent_id,
                "command_id": command.command_id,
                "topic": topic,
                "target": { "type": "gateway", "ids": [gateway_id] },
                "state": command.state,
                "last_error": command.last_error,
            });
            if let Some(view) = light_probe.view {
                body["light_probe"] = view;
            }
            (StatusCode::ACCEPTED, Json(body)).into_response()
        }
        Err(response) => {
            // 下发失败时登记记录只能等短 TTL 自然过期；这里不做二次网络调用，
            // 避免把失败路径再拖到另一个超时。
            response
        }
    }
}

/// 灯塔队列的结果：入队成功时带共用取件号与逐灯塔许可引用；跳过时只带可回显的原因。
struct LightProbeOutcome {
    token: Option<String>,
    permits: Vec<LighthousePermitRef>,
    view: Option<Value>,
}

struct LighthousePermitRef {
    node: LighthouseNode,
    probe_id: String,
}

/// 把灯塔通道结果转成要并入调查 payload 的字段（`probe_token` + `lighthouses[]`）。
/// 没有取件号或许可为空时返回 `None`。
fn light_probe_channel_fields(outcome: &LightProbeOutcome) -> Option<(String, Vec<Value>)> {
    let token = outcome.token.as_ref()?;
    if outcome.permits.is_empty() {
        return None;
    }
    let lighthouses: Vec<Value> = outcome
        .permits
        .iter()
        .map(|permit| {
            let mut item = json!({
                "lighthouse_id": permit.node.lighthouse_id,
                "vantage_id": permit.node.vantage_id,
                "kind": permit.node.kind.as_str(),
                "endpoint": permit.node.endpoint,
                "probe_id": permit.probe_id,
            });
            if let Some(ca_pem) = permit.node.ca_pem.as_ref() {
                item["ca_pem"] = Value::String(ca_pem.clone());
            }
            if let Some(network) = permit.node.effective_network() {
                item["network"] = Value::String(network.to_string());
            }
            item
        })
        .collect();
    Some((token.clone(), lighthouses))
}

/// 通用 `/commands` 路径派发「暴露面调查」时补齐灯塔探测通道的结果。
///
/// `fields`：要并入 wire payload 的 `probe_token` + `lighthouses[]`（跳过签发时为 `None`）；
/// `view`：回显给运维的签发摘要（与 Agent 详情专用入口同一口径，含跳因）。
pub(super) struct ExposureProbeChannel {
    pub(super) fields: Option<(String, Vec<Value>)>,
    pub(super) view: Option<Value>,
}

/// 通用 `/commands` 路径派发「暴露面调查」时补齐灯塔探测通道字段：
/// 与 Agent 详情专用入口（[`resolve_light_probe`]）同一口径：入队许可 + 返回 `probe_token` / `lighthouses[]`。
/// 跳过条件（未配灯塔 / 未绑定 / 无灯塔 / 灯塔开关关闭）时 `fields = None`，payload 原样下发。
#[allow(clippy::result_large_err)]
pub(super) async fn exposure_light_probe_channel(
    state: &ApiState,
    gateway_id: &str,
    agent_id: &str,
) -> Result<ExposureProbeChannel, Response> {
    let outcome = resolve_light_probe(state, gateway_id, agent_id, "exposure").await?;
    Ok(ExposureProbeChannel {
        fields: light_probe_channel_fields(&outcome),
        view: outcome.view,
    })
}

/// 决定要不要往各灯塔的许可队列入队。
///
/// 简单模型：中心不直接连灯塔；
/// - 只有 `exposure` 题面才可能入队；
/// - 未配 `[light]` → 直接跳过（保持既有只读行为）；
/// - 没有客户绑定 / 没有注册灯塔 → 跳过并记原因，不阻断本机调查；
/// - 端口由本次暴露面调查发现（agentd 本地扫描后随灯塔认领提交），许可不预置端口。
#[allow(clippy::result_large_err)]
async fn resolve_light_probe(
    state: &ApiState,
    gateway_id: &str,
    agent_id: &str,
    topic: &str,
) -> Result<LightProbeOutcome, Response> {
    let skipped = |reason: &str| LightProbeOutcome {
        token: None,
        permits: Vec::new(),
        view: Some(json!({"queued": false, "reason": reason})),
    };
    if topic != "exposure" {
        return Ok(LightProbeOutcome {
            token: None,
            permits: Vec::new(),
            view: None,
        });
    }
    let Some(light_config) = state.config.light.as_ref() else {
        return Ok(LightProbeOutcome {
            token: None,
            permits: Vec::new(),
            view: None,
        });
    };
    // 灯塔实测运行态总开关：关闭后不再签发许可（切换热生效，无需重启）。
    if !super::light_settings::effective_light_enabled(state).await {
        log::info!(
            "event=LightProbeSkipped gateway_id={} agent_id={} reason=\"light_disabled\"",
            gateway_id,
            agent_id
        );
        return Ok(skipped("light_disabled"));
    }
    let mode = crate::infra::light::MODE_EXISTING_LISTENER;
    // 端口由本次暴露面调查发现：许可 `ports` 留空，由 agentd 把发现到的监听端口随灯塔认领提交；
    // 中心不在签发前挑选 / 要求填写端口。
    let ports: Vec<u16> = Vec::new();
    // 许可要绑定到租户（被测试 agent 的 tenant）。租户权威值来自网关-客户绑定。
    let binding = match state.store.get_customer_binding(gateway_id).await {
        Ok(binding) => binding,
        Err(err) => {
            return Err(ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHT_REGISTER_FAILED,
                "failed to load customer binding",
                err.display_chain(),
            )
            .into_response());
        }
    };
    let Some(binding) = binding else {
        log::warn!(
            "event=LightProbeSkipped gateway_id={} agent_id={} reason=\"no_customer_binding\"",
            gateway_id,
            agent_id
        );
        return Ok(skipped("no_customer_binding"));
    };
    let tenant_id = binding.customer_id;
    // 目标灯塔：本客户的办公灯塔 + 所有共享互联网灯塔。
    let nodes = match state.store.list_lighthouse_nodes().await {
        Ok(nodes) => nodes,
        Err(err) => {
            return Err(ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHT_REGISTER_FAILED,
                "failed to load lighthouse nodes",
                err.display_chain(),
            )
            .into_response());
        }
    };
    let gateways = match state.store.list_gateways().await {
        Ok(gateways) => gateways,
        Err(err) => {
            return Err(ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::GATEWAY_INSTANCES_LOAD_FAILED,
                "failed to load gateways",
                err.display_chain(),
            )
            .into_response());
        }
    };
    let gateway_light_enabled = |gateway_id: &str| {
        gateways
            .iter()
            .find(|gateway| gateway.gateway_id == gateway_id)
            .is_none_or(|gateway| gateway.light_enabled)
    };
    let targets: Vec<LighthouseNode> = nodes
        .into_iter()
        .filter(|node| match node.kind {
            // 独立部署的 wist-light-stack 都是共享互联网灯塔，入队时全部收。
            LighthouseKind::Internet => true,
            // 办公灯塔按网关运行态开关：关闭的网关不再入队。
            LighthouseKind::Internal => {
                node.tenant_id.as_deref() == Some(tenant_id.as_str())
                    && gateway_light_enabled(&node.node_gateway_id)
            }
        })
        .collect();
    if targets.is_empty() {
        log::warn!(
            "event=LightProbeSkipped gateway_id={} agent_id={} reason=\"no_lighthouse_registered\"",
            gateway_id,
            agent_id
        );
        return Ok(skipped("no_lighthouse_registered"));
    }
    let env_id = light_config.environment_id.trim().to_string();
    let token = match new_secret_token("plt") {
        Ok(token) => token,
        Err(error) => {
            return Err(ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHT_REGISTER_FAILED,
                "failed to generate probe token",
                error,
            )
            .into_response());
        }
    };
    let created_at = DateTime::now();
    let expires_at = date_time_after_seconds(light_config.task_ttl_seconds);
    // 客户外部地址（Atlas → Center 快照）：仅随 `kind = internet` 的灯塔许可下发；
    // 无快照 / 无有效地址时两个字段都省略，旧 light 的 `PulledTask(deny_unknown_fields)` 不受影响。
    let external_view = crate::infra::external_addresses::load_external_addresses_snapshot(
        &state.config.artifact_dir,
        &tenant_id,
    );
    for warning in &external_view.warnings {
        log::warn!(
            "event=ExternalAddressesWarning tenant_id={} warning={warning}",
            tenant_id
        );
    }
    for error in &external_view.errors {
        log::warn!(
            "event=ExternalAddressesUnavailable tenant_id={} error={error}",
            tenant_id
        );
    }
    let prepared_external = crate::infra::external_addresses::prepare_external_addresses(
        external_view.addresses,
        light_config.external_max_addresses,
        light_config.external_max_ports_per_address,
    );
    let external_policy = wist_contracts::investigation::ExternalTargetPolicy {
        scan_ttl_seconds: light_config.external_scan_ttl_seconds,
        max_addresses: light_config.external_max_addresses,
        max_ports_per_address: light_config.external_max_ports_per_address,
        max_external_targets: light_config.external_max_targets,
        port_scan_enabled: light_config.external_port_scan_enabled,
    };
    let mut tasks: Vec<LighthouseTask> = Vec::new();
    let mut permits: Vec<LighthousePermitRef> = Vec::new();
    for node in targets {
        let probe_id = match new_secret_token("prb") {
            Ok(probe_id) => probe_id,
            Err(error) => {
                return Err(ApiError::internal_with(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    codes::LIGHT_REGISTER_FAILED,
                    "failed to generate probe id",
                    error,
                )
                .into_response());
            }
        };
        let (external_addresses, external_target_policy, external_addresses_truncated) =
            if node.kind == LighthouseKind::Internet && !prepared_external.addresses.is_empty() {
                (
                    prepared_external.addresses.clone(),
                    Some(external_policy.clone()),
                    prepared_external.truncated,
                )
            } else {
                (Vec::new(), None, false)
            };
        tasks.push(LighthouseTask {
            probe_id: probe_id.clone(),
            lighthouse_id: node.lighthouse_id.clone(),
            vantage_id: node.vantage_id.clone(),
            kind: node.kind,
            tenant_id: tenant_id.clone(),
            env_id: env_id.clone(),
            agent_id: agent_id.to_string(),
            gateway_id: gateway_id.to_string(),
            mode: mode.to_string(),
            ports: ports.clone(),
            probe_token: token.clone(),
            created_at: created_at.clone(),
            expires_at: expires_at.clone(),
            pulled_at: None,
            external_addresses,
            external_target_policy,
            external_addresses_truncated,
        });
        permits.push(LighthousePermitRef { node, probe_id });
    }
    if let Err(err) = state.store.enqueue_lighthouse_tasks(&tasks).await {
        return Err(ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::LIGHT_REGISTER_FAILED,
            "failed to enqueue lighthouse permits",
            err.display_chain(),
        )
        .into_response());
    }
    log::info!(
        "event=LightPermitsQueued gateway_id={} agent_id={} lighthouses={} mode={} targets={}",
        gateway_id,
        agent_id,
        permits.len(),
        mode,
        ports.len()
    );
    let lighthouses_view: Vec<Value> = permits
        .iter()
        .map(|permit| {
            let mut item = json!({
                "lighthouse_id": permit.node.lighthouse_id,
                "vantage_id": permit.node.vantage_id,
                "kind": permit.node.kind.as_str(),
                "probe_id": permit.probe_id,
                "endpoint": permit.node.endpoint,
            });
            if let Some(network) = permit.node.effective_network() {
                item["network"] = Value::String(network.to_string());
            }
            item
        })
        .collect();
    let view = json!({
        "queued": true,
        "mode": mode,
        "ports_source": "discovered",
        "targets": ports,
        "lighthouses": lighthouses_view,
        "expires_at": expires_at,
    });
    Ok(LightProbeOutcome {
        token: Some(token),
        permits,
        view: Some(view),
    })
}

/// `GET /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/investigations`
///
/// 任务状态来自随 `AgentRuntimeStatus` 上来的 `investigations`（≤60s 新鲜度）；
/// 每一行再现场问一次证据库「报告到了没有」——两者都不假装对方的数据。
pub async fn admin_show_agent_investigations(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Path((gateway_id, agent_id)): Path<(String, String)>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = ensure_gateway_exists(&state, &gateway_id).await {
        return response;
    }
    let agent = match find_agent(&state, &gateway_id, &agent_id).await {
        Ok(Some(agent)) => agent,
        Ok(None) => {
            return ApiError::not_found(
                codes::AGENT_NOT_FOUND,
                format!("unknown agent `{agent_id}` on gateway `{gateway_id}`"),
            )
            .into_response();
        }
        Err(response) => return response,
    };

    let evidence = match evidence_context(&state, &gateway_id).await {
        Ok(context) => context,
        Err(response) => return response,
    };
    let cutoff = DateTime::now().to_chrono() - chrono::Duration::days(TASK_RETENTION_DAYS);
    let tasks: Vec<&wist_control::AgentInvestigationTask> = agent
        .investigations
        .iter()
        .filter(|task| task.requested_at.to_chrono() >= cutoff)
        .take(MAX_TASKS)
        .collect();
    let mut evidence_by_id = look_up_evidence(&evidence, &tasks).await;
    let mut views = Vec::with_capacity(tasks.len());
    for task in tasks {
        let evidence = evidence_by_id
            .remove(&task.command_id)
            .unwrap_or_else(|| EvidenceView::unavailable("evidence_unavailable"));
        views.push(InvestigationTaskView {
            command_id: task.command_id.clone(),
            topic: task.topic.clone(),
            state: task_state(task),
            requested_at: task.requested_at.clone(),
            claimed_at: task.claimed_at.clone(),
            acked_at: task.acked_at.clone(),
            outcome: task.outcome.clone(),
            detail: task.detail.clone(),
            evidence,
        });
    }
    let last_dispatch = match last_dispatch(&state, &gateway_id, &agent_id).await {
        Ok(view) => view,
        Err(response) => return response,
    };
    Json(json!({
        "gateway_id": gateway_id,
        "agent_id": agent_id,
        "reported_at": agent.last_seen_at,
        "runtime": agent.investigation_runtime,
        "last_dispatch": last_dispatch,
        "tasks": views,
    }))
    .into_response()
}

/// `GET /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/investigations/{command_id}/content`
///
/// 代理证据库的 `/content`（边读边转，不落盘）。
pub async fn admin_read_investigation_content(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Path((gateway_id, agent_id, command_id)): Path<(String, String, String)>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    if let Some(response) = ensure_gateway_exists(&state, &gateway_id).await {
        return response;
    }
    // 只代理**这次调查**的证据：command_id 必须是中心为这台 Agent 发过的命令。
    // 否则这个端点就成了「随便拿一个证据 id 让中心替你取」的代理（跨租户泄露面）。
    match state.store.get_command(&command_id).await {
        Ok(Some(command)) if command_matches(&command, &gateway_id, &agent_id) => {}
        Ok(_) => {
            return ApiError::not_found(
                codes::COMMAND_NOT_FOUND,
                format!("no investigation `{command_id}` for agent `{agent_id}`"),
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
    }
    let client = match evidence_context(&state, &gateway_id).await {
        Ok(EvidenceLookup::Ready(client)) => client,
        Ok(EvidenceLookup::Unavailable(reason)) => return evidence_unavailable(reason),
        Err(response) => return response,
    };
    match client.content(&command_id).await {
        Ok(body) => (
            [
                (
                    axum::http::header::CONTENT_TYPE,
                    "application/json; charset=utf-8",
                ),
                (axum::http::header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        Err(EvidenceReadError::NotFound) => ApiError::not_found(
            codes::INVESTIGATION_REPORT_NOT_FOUND,
            "报告还没同步到证据库（可稍后重试）",
        )
        .into_response(),
        Err(EvidenceReadError::Unauthorized(err)) => {
            log::warn!(
                "event=InvestigationContentUnauthorized command_id={} err={}",
                command_id,
                err
            );
            evidence_unauthorized()
        }
        Err(EvidenceReadError::Unavailable(err)) => {
            log::warn!(
                "event=InvestigationContentUnavailable command_id={} err={}",
                command_id,
                err
            );
            evidence_unavailable("evidence_unavailable")
        }
    }
}

// ── 内部 ─────────────────────────────────────────────────────────────────

enum EvidenceLookup {
    Ready(EvidenceClient),
    /// 未配置 —— 页面显示「证据服务不可用」，而不是「没有报告」。
    Unavailable(&'static str),
}

/// 并发问证据库：一条任务一份元数据。
///
/// 为什么并发：证据服务不可达时每次调用都要等到超时（默认 10s），串行三条就是三倍等待。
/// 结果按 `command_id` 收回来 —— 并发完成顺序不可靠，不能拿它排序。
async fn look_up_evidence(
    lookup: &EvidenceLookup,
    tasks: &[&wist_control::AgentInvestigationTask],
) -> HashMap<String, EvidenceView> {
    let client = match lookup {
        EvidenceLookup::Ready(client) => client,
        EvidenceLookup::Unavailable(reason) => {
            return tasks
                .iter()
                .map(|task| (task.command_id.clone(), EvidenceView::unavailable(reason)))
                .collect();
        }
    };

    let mut set = tokio::task::JoinSet::new();
    for task in tasks {
        let client = client.clone();
        let command_id = task.command_id.clone();
        set.spawn(async move {
            let result = client.metadata(&command_id).await;
            (command_id, result)
        });
    }

    let mut views = HashMap::with_capacity(tasks.len());
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((command_id, Ok(artifact))) => {
                views.insert(
                    command_id,
                    EvidenceView {
                        available: true,
                        reason: None,
                        kind: Some(artifact.kind),
                        verdict: artifact.verdict,
                        size_bytes: Some(artifact.size_bytes),
                        sensitivity: Some(artifact.sensitivity),
                        retention_days: retention_days(&artifact.retention_until),
                    },
                );
            }
            Ok((command_id, Err(EvidenceReadError::NotFound))) => {
                views.insert(command_id, EvidenceView::unavailable("not_yet_available"));
            }
            Ok((command_id, Err(EvidenceReadError::Unauthorized(err)))) => {
                // 令牌错 / 过期 / 没该租户权限：与「服务挂了」分开，处置是换凭据。
                log::warn!(
                    "event=InvestigationEvidenceUnauthorized command_id={} err={}",
                    command_id,
                    err
                );
                views.insert(
                    command_id,
                    EvidenceView::unavailable("evidence_unauthorized"),
                );
            }
            Ok((command_id, Err(EvidenceReadError::Unavailable(err)))) => {
                log::warn!(
                    "event=InvestigationEvidenceUnavailable command_id={} err={}",
                    command_id,
                    err
                );
                views.insert(
                    command_id,
                    EvidenceView::unavailable("evidence_unavailable"),
                );
            }
            // 任务 panic：这个 id 没有结果，调用方会回落成「不可用」——不影响其它行。
            Err(err) => log::warn!("event=InvestigationEvidenceJoinFailed err={err}"),
        }
    }
    views
}

#[allow(clippy::result_large_err)]
async fn evidence_context(state: &ApiState, _gateway_id: &str) -> Result<EvidenceLookup, Response> {
    let Some(config) = state.config.evidence.as_ref() else {
        return Ok(EvidenceLookup::Unavailable("evidence_not_configured"));
    };
    let client = EvidenceClient::new(config).map_err(|err| {
        log::warn!("evidence client init failed: {err:?}");
        evidence_unavailable("evidence_unavailable")
    })?;
    Ok(EvidenceLookup::Ready(client))
}

fn evidence_unavailable(reason: &'static str) -> Response {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        codes::EVIDENCE_UNAVAILABLE,
        match reason {
            "evidence_not_configured" => "证据服务未配置：中心只能显示任务状态，看不到报告正文",
            _ => "证据服务不可达（不是“没有报告”：稍后重试）",
        },
    )
    .into_response()
}

/// 令牌错 / 过期 / 没权限：处置是换凭据，不是「等一下」。
fn evidence_unauthorized() -> Response {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        codes::EVIDENCE_UNAUTHORIZED,
        "读取证据的令牌无效或已过期（检查 [evidence].read_token / .wist/sec-value.yml）",
    )
    .into_response()
}

/// 从网关回执原文（`target_commands.result_body`）里取出给调用方的结构化字段。
///
/// 网关 `202` 回执带 `quota`，`409 investigation_in_flight` 带 `retry_after_seconds` +
/// `in_flight` + `quota`，`429` 带 `quota`；gwlinkd 把原文带回中心，这里按需提取，
/// 不改中心命令表结构（真值仍是 `result_body`）。
#[derive(Debug, Default)]
pub(super) struct DispatchDetails {
    pub(super) retry_after_seconds: Option<u64>,
    pub(super) in_flight: Option<Value>,
    pub(super) quota: Option<Value>,
}

pub(super) fn dispatch_details(result_body: Option<&str>) -> DispatchDetails {
    let Some(value) = result_body.and_then(|raw| serde_json::from_str::<Value>(raw).ok()) else {
        return DispatchDetails::default();
    };
    DispatchDetails {
        retry_after_seconds: value.get("retry_after_seconds").and_then(Value::as_u64),
        in_flight: value
            .get("in_flight")
            .filter(|value| value.is_object())
            .cloned(),
        quota: value
            .get("quota")
            .filter(|value| value.is_object())
            .cloned(),
    }
}

pub(super) fn task_state(task: &wist_control::AgentInvestigationTask) -> &'static str {
    // `expired` / `superseded` 也写了 `acked_at`，但它们**没执行过** —— 并进 `acked`
    // 会把「命令丢了」显示成「做完了」（与网关队列页同一口径）。
    match task.outcome.as_deref() {
        Some("expired") => "expired",
        Some("superseded") => "superseded",
        _ if task.outcome.is_some() || task.acked_at.is_some() => "acked",
        _ if task.claimed_at.is_some() => "claimed",
        _ => "queued",
    }
}

fn retention_days(retention_until: &str) -> Option<i64> {
    let until = DateTime::from_rfc3339(retention_until)?;
    let seconds = DateTime::now().seconds_until(&until);
    Some((seconds + 86_399) / 86_400)
}

/// 最近一次为这台 Agent 下发的调查指令 + 它的投递回执。
///
/// 读中心自己的命令队列（`commands` + `target_commands`）：网关拒绝时不会有任务上报，
/// 只有这里能说清「为什么没反应」。
#[allow(clippy::result_large_err)]
async fn last_dispatch(
    state: &ApiState,
    gateway_id: &str,
    agent_id: &str,
) -> Result<Option<DispatchResultView>, Response> {
    let commands = match state
        .store
        .list_commands(None, Some(INVESTIGATE_KIND), 200)
        .await
    {
        Ok(commands) => commands,
        Err(err) => {
            return Err(ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::COMMAND_STORE_UNAVAILABLE,
                "failed to list investigation commands",
                err.display_chain(),
            )
            .into_response());
        }
    };
    let Some(command) = commands
        .into_iter()
        .find(|command| command_matches(command, gateway_id, agent_id))
    else {
        return Ok(None);
    };
    let target = state
        .store
        .list_target_commands(&command.command_id)
        .await
        .ok()
        .and_then(|targets| {
            targets
                .into_iter()
                .find(|target| target.target_id == gateway_id)
        });
    let details = dispatch_details(
        target
            .as_ref()
            .and_then(|target| target.result_body.as_deref()),
    );
    Ok(Some(DispatchResultView {
        command_id: command.command_id,
        state: command.state,
        requested_at: command.created_at,
        result_status: target.as_ref().and_then(|target| target.result_status),
        result_error: target.and_then(|target| target.result_error),
        retry_after_seconds: details.retry_after_seconds,
        in_flight: details.in_flight,
        quota: details.quota,
    }))
}

fn command_matches(
    command: &crate::infra::CommandRecord,
    gateway_id: &str,
    agent_id: &str,
) -> bool {
    command.kind == INVESTIGATE_KIND
        && command.target_ids.iter().any(|id| id == gateway_id)
        && command
            .payload
            .get("agent_id")
            .and_then(Value::as_str)
            .is_some_and(|value| value == agent_id)
}

#[allow(clippy::result_large_err)]
async fn find_agent(
    state: &ApiState,
    gateway_id: &str,
    agent_id: &str,
) -> Result<Option<StoredAgent>, Response> {
    match state.store.list_agents_by_gateway(gateway_id).await {
        Ok(agents) => Ok(agents.into_iter().find(|agent| agent.agent_id == agent_id)),
        Err(err) => Err(ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::AGENT_STATUS_LOAD_FAILED,
            "failed to load agent status",
            err.display_chain(),
        )
        .into_response()),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use crate::config::{CenterConfig, GatewayCredentialSeed, WparseProxyConfig};
    use crate::infra::{
        FileStore, LighthouseKind, LighthouseNode, LocalArtifactStore, Store, StoredAgent,
        sha256_hex,
    };
    use wist_control::types::DateTime;

    use super::super::{ApiState, router_for};
    use super::INVESTIGATE_KIND;

    fn test_state() -> ApiState {
        static NEXT_TEST_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = NEXT_TEST_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wic-investigation-test-{}-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos(),
            serial
        ));
        let store = FileStore::new(&path);
        store
            .seed(&[GatewayCredentialSeed {
                gateway_id: "gw-001".to_string(),
                token: "tok-a".to_string(),
                expires_at: None,
            }])
            .expect("seed");
        let store: std::sync::Arc<dyn Store> = std::sync::Arc::new(store);
        let artifact_store: std::sync::Arc<dyn crate::infra::ArtifactStore> =
            std::sync::Arc::new(LocalArtifactStore::new(
                std::env::temp_dir().join("wic-artifacts"),
                "http://127.0.0.1:3100",
            ));
        ApiState {
            config: CenterConfig {
                evidence: None,
                light: None,
                listen_addr: "127.0.0.1:3100".to_string(),
                admin_addr: None,
                internal_addr: None,
                open_addr: None,
                open_public_url: None,
                store_path: path,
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
            credentials: None,
        }
    }

    async fn seed_agent(state: &ApiState) {
        let now = DateTime::now();
        state
            .store
            .upsert_agent_status(
                "gw-001",
                &[StoredAgent {
                    investigation_runtime: None,
                    investigations: vec![wist_control::AgentInvestigationTask {
                        command_id: "cmd_live_1".to_string(),
                        topic: "disk".to_string(),
                        requested_at: now.clone(),
                        claimed_at: Some(now.clone()),
                        acked_at: None,
                        outcome: None,
                        detail: Some("已取走，扫描中".to_string()),
                    }],
                    agent_id: "agent-1".to_string(),
                    gateway_id: "gw-001".to_string(),
                    instance_id: "inst-1".to_string(),
                    version: "0.31.0".to_string(),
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
            .expect("seed agent");
    }

    async fn send(state: &ApiState, method: &str, uri: &str, body: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", "Bearer admin-tok")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = router_for(state.clone())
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
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    const BASE: &str = "/api/v1/admin/gateways/gw-001/agents/agent-1/investigations";

    fn light_config() -> crate::config::LightConfig {
        crate::config::LightConfig {
            environment_id: "env-default".to_string(),
            task_ttl_seconds: 300,
            max_targets: 256,
            allow_insecure_http: false,
            external_scan_ttl_seconds: 3600,
            external_max_addresses: 16,
            external_max_ports_per_address: 64,
            external_max_targets: 256,
            external_port_scan_enabled: true,
        }
    }

    fn lighthouse_node(
        lighthouse_id: &str,
        kind: LighthouseKind,
        vantage_id: &str,
        tenant_id: Option<&str>,
    ) -> LighthouseNode {
        let now = DateTime::now();
        LighthouseNode {
            lighthouse_id: lighthouse_id.to_string(),
            node_gateway_id: "gw-001".to_string(),
            kind,
            vantage_id: vantage_id.to_string(),
            tenant_id: tenant_id.map(str::to_string),
            endpoint: format!("https://{lighthouse_id}.example.test"),
            ca_pem: None,
            network: Some("10.168.0.0/24".to_string()),
            registered_at: now.clone(),
            updated_at: now,
        }
    }

    async fn bind_customer(state: &ApiState) {
        state
            .store
            .bind_gateway_customer("gw-001", "tenant-dev", 100, "test")
            .await
            .expect("bind customer");
    }

    /// 调查把测试许可分别写入客户办公灯塔 + 共享互联网灯塔的队列，并把灯塔地址列表与取件号随命令下发。
    #[tokio::test]
    async fn launch_exposure_queues_per_lighthouse_permits_and_embeds_lighthouses_in_command() {
        let mut state = test_state();
        state.config.light = Some(light_config());
        seed_agent(&state).await;
        bind_customer(&state).await;
        state
            .store
            .upsert_lighthouse_node(&lighthouse_node(
                "internet",
                LighthouseKind::Internet,
                "internet",
                None,
            ))
            .await
            .expect("internet node");
        state
            .store
            .upsert_lighthouse_node(&lighthouse_node(
                "internal-gw-001",
                LighthouseKind::Internal,
                "internal-gw-001",
                Some("tenant-dev"),
            ))
            .await
            .expect("internal node");
        // 另一个客户的办公灯塔不应拿到本次许可。
        state
            .store
            .upsert_lighthouse_node(&lighthouse_node(
                "internal-gw-999",
                LighthouseKind::Internal,
                "internal-gw-999",
                Some("tenant-other"),
            ))
            .await
            .expect("other internal node");

        let (status, body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "exposure"}).to_string(),
        )
        .await;
        // 测试环境未启用中心命令队列：校验、入队、落库完成后在 dispatch 阶段回 503。
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

        let now = DateTime::now();
        let internet_tasks = state
            .store
            .pull_lighthouse_tasks("internet", now.clone())
            .await
            .expect("pull internet");
        let internal_tasks = state
            .store
            .pull_lighthouse_tasks("internal-gw-001", now.clone())
            .await
            .expect("pull internal");
        let other_tasks = state
            .store
            .pull_lighthouse_tasks("internal-gw-999", now)
            .await
            .expect("pull other internal");
        assert_eq!(internet_tasks.len(), 1, "{internet_tasks:?}");
        assert_eq!(internal_tasks.len(), 1, "{internal_tasks:?}");
        assert!(
            other_tasks.is_empty(),
            "other tenant internal must not get the permit"
        );
        let internet_task = &internet_tasks[0];
        let internal_task = &internal_tasks[0];
        assert_eq!(internet_task.tenant_id, "tenant-dev");
        assert_eq!(internet_task.env_id, "env-default");
        assert_eq!(internet_task.agent_id, "agent-1");
        // A 方案：许可绑定目标 agent 所属网关，灯塔按它核对认领者证书链上的中间 CA。
        assert_eq!(internet_task.gateway_id, "gw-001");
        assert_eq!(internal_task.gateway_id, "gw-001");
        assert_eq!(internet_task.mode, "existing_listener");
        assert!(
            internet_task.ports.is_empty(),
            "端口由本次暴露面调查发现，许可不预置：{internet_task:?}"
        );
        assert!(internal_task.ports.is_empty());
        assert_eq!(
            internet_task.probe_token, internal_task.probe_token,
            "一次调查共用一张取件号"
        );
        assert_ne!(internet_task.probe_id, internal_task.probe_id);

        let commands = state
            .store
            .list_commands(None, Some(INVESTIGATE_KIND), 10)
            .await
            .expect("list commands");
        let command = commands.first().expect("command persisted");
        assert_eq!(command.payload["topic"], "exposure");
        assert_eq!(
            command.payload["probe_token"],
            internet_task.probe_token.as_str()
        );
        let lighthouses = command.payload["lighthouses"]
            .as_array()
            .expect("lighthouses payload");
        assert_eq!(lighthouses.len(), 2, "internet + own internal only");
        let ids: Vec<&str> = lighthouses
            .iter()
            .filter_map(|item| item["lighthouse_id"].as_str())
            .collect();
        assert_eq!(ids, vec!["internal-gw-001", "internet"]);
        assert!(lighthouses.iter().all(|item| item["probe_id"].is_string()));
        assert_eq!(lighthouses[0]["network"], "10.168.0.0/24");
        assert!(
            lighthouses[1].get("network").is_none(),
            "internet 灯塔即使历史行残留 network 也不下发：{lighthouses:?}"
        );
    }

    /// 外部地址快照：按 `[light]` 策略截断后只随 internet 灯塔许可下发，办公灯塔不带。
    #[tokio::test]
    async fn exposure_internet_lighthouse_gets_truncated_external_addresses_only() {
        let mut state = test_state();
        let mut light = light_config();
        light.external_max_addresses = 2;
        light.external_max_ports_per_address = 2;
        light.external_max_targets = 8;
        light.external_scan_ttl_seconds = 120;
        light.external_port_scan_enabled = false;
        state.config.light = Some(light);
        let artifact_dir = std::env::temp_dir().join(format!(
            "wic-ext-addr-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let snapshot_dir = artifact_dir.join("atlas-snapshots").join("tenant-dev");
        std::fs::create_dir_all(&snapshot_dir).expect("snapshot dir");
        std::fs::write(
            snapshot_dir.join("external-addresses.snapshot"),
            r#"{"schema":"wist.external_addresses/v1","observed_at":"2026-12-28T07:00:00Z","addresses":[
                {"ip":"203.0.113.10","family":"v4","kind":"eip","sharing":"dedicated","external_ref":"eip-1","port_hints":[443,80,22]},
                {"ip":"203.0.113.11","family":"v4","kind":"eip","sharing":"unknown"},
                {"ip":"203.0.113.12","family":"v4","kind":"eip","sharing":"dedicated"}
            ]}"#,
        )
        .expect("snapshot");
        state.config.artifact_dir = artifact_dir.clone();
        seed_agent(&state).await;
        bind_customer(&state).await;
        state
            .store
            .upsert_lighthouse_node(&lighthouse_node(
                "internet",
                LighthouseKind::Internet,
                "internet",
                None,
            ))
            .await
            .expect("internet node");
        state
            .store
            .upsert_lighthouse_node(&lighthouse_node(
                "internal-gw-001",
                LighthouseKind::Internal,
                "internal-gw-001",
                Some("tenant-dev"),
            ))
            .await
            .expect("internal node");

        let (status, body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "exposure"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

        let now = DateTime::now();
        let internet_tasks = state
            .store
            .pull_lighthouse_tasks("internet", now.clone())
            .await
            .expect("pull internet");
        let internal_tasks = state
            .store
            .pull_lighthouse_tasks("internal-gw-001", now)
            .await
            .expect("pull internal");
        assert_eq!(internet_tasks.len(), 1);
        assert_eq!(internal_tasks.len(), 1);
        let internet_task = &internet_tasks[0];
        assert_eq!(
            internet_task.external_addresses.len(),
            2,
            "按策略截断地址数"
        );
        assert_eq!(internet_task.external_addresses[0].ip, "203.0.113.10");
        assert_eq!(internet_task.external_addresses[0].port_hints, vec![22, 80]);
        let policy = internet_task
            .external_target_policy
            .as_ref()
            .expect("policy attached");
        assert_eq!(policy.scan_ttl_seconds, 120);
        assert_eq!(policy.max_addresses, 2);
        assert_eq!(policy.max_ports_per_address, 2);
        assert_eq!(policy.max_external_targets, 8);
        assert!(!policy.port_scan_enabled, "显式关闭扫描");
        assert!(
            internet_task.external_addresses_truncated,
            "截断状态存入库内"
        );

        let internal_task = &internal_tasks[0];
        assert!(
            internal_task.external_addresses.is_empty(),
            "办公灯塔不接收外部地址"
        );
        assert!(internal_task.external_target_policy.is_none());
        let _ = std::fs::remove_dir_all(artifact_dir);
    }

    /// 快照缺失 / 无有效地址：两个字段都不写（旧 light 的 deny_unknown_fields 兼容）。
    #[tokio::test]
    async fn exposure_without_external_snapshot_omits_external_fields() {
        let mut state = test_state();
        state.config.light = Some(light_config());
        state.config.artifact_dir = std::env::temp_dir().join(format!(
            "wic-ext-empty-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        seed_agent(&state).await;
        bind_customer(&state).await;
        state
            .store
            .upsert_lighthouse_node(&lighthouse_node(
                "internet",
                LighthouseKind::Internet,
                "internet",
                None,
            ))
            .await
            .expect("internet node");
        let (status, body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "exposure"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        let tasks = state
            .store
            .pull_lighthouse_tasks("internet", DateTime::now())
            .await
            .expect("pull");
        assert_eq!(tasks.len(), 1);
        assert!(tasks[0].external_addresses.is_empty());
        assert!(tasks[0].external_target_policy.is_none());
    }

    /// 运行态总开关：关闭后不再向灯塔队列入队许可（切换热生效）。
    #[tokio::test]
    async fn runtime_light_switch_off_skips_exposure_permits() {
        let mut state = test_state();
        state.config.light = Some(light_config());
        seed_agent(&state).await;
        bind_customer(&state).await;
        state
            .store
            .upsert_lighthouse_node(&lighthouse_node(
                "internet",
                LighthouseKind::Internet,
                "internet",
                None,
            ))
            .await
            .expect("internet node");
        state
            .store
            .save_light_settings(&crate::infra::StoredLightSettings {
                setting_id: crate::infra::DEFAULT_LIGHT_SETTINGS_ID.to_string(),
                enabled: false,
                updated_by: "tester".to_string(),
                updated_at: DateTime::now().to_chrono().to_rfc3339(),
            })
            .await
            .expect("disable light");

        let (status, _body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "exposure"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let tasks = state
            .store
            .list_lighthouse_tasks(&crate::infra::LighthouseTaskFilter::default())
            .await
            .expect("list permits");
        assert!(tasks.is_empty(), "关闭后不应入队许可：{tasks:?}");
    }

    /// 管理面运行态开关：默认开启、PUT 落库热生效。
    #[tokio::test]
    async fn light_settings_api_toggles_at_runtime() {
        let state = test_state();
        let settings_url = "/api/v1/admin/light/settings";
        let (status, body) = send(&state, "GET", settings_url, "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], true, "缺省应开启：{body}");

        let (status, body) = send(
            &state,
            "PUT",
            settings_url,
            &json!({"enabled": false, "requested_by": "admin"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], false, "{body}");
        assert_eq!(body["updated_by"], "admin", "{body}");

        let (status, body) = send(&state, "GET", settings_url, "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["enabled"], false, "热生效结果应持久：{body}");

        let (status, body) = send(
            &state,
            "PUT",
            settings_url,
            &json!({"enabled": true, "requested_by": ""}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "requested_by_required");
    }

    /// 固定端口模式已删除：请求里出现 `probe`（含 `probe.ports`）直接按未知字段拒。
    #[tokio::test]
    async fn probe_options_are_rejected() {
        let state = test_state();
        seed_agent(&state).await;

        for body in [
            json!({"topic": "exposure", "probe": {"mode": "existing_listener", "ports": [443]}}),
            json!({"topic": "exposure", "probe": {"ports": [443]}}),
            json!({"topic": "disk", "probe": {"ports": [443]}}),
        ] {
            let (status, response) = send(&state, "POST", BASE, &body.to_string()).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{body} => {response}"
            );
        }
    }

    /// 暴露面调查不需要预置端口：自动签发的许可 `ports` 留空，由本次调查发现的监听端口决定。
    #[tokio::test]
    async fn exposure_probe_permits_leave_ports_to_discovery() {
        let mut state = test_state();
        state.config.light = Some(light_config());
        seed_agent(&state).await;
        bind_customer(&state).await;
        state
            .store
            .upsert_lighthouse_node(&lighthouse_node(
                "internet",
                LighthouseKind::Internet,
                "internet",
                None,
            ))
            .await
            .expect("internet node");

        let (_status, _body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "exposure"}).to_string(),
        )
        .await;
        let tasks = state
            .store
            .pull_lighthouse_tasks("internet", DateTime::now())
            .await
            .expect("pull lighthouse tasks");
        let task = tasks.first().expect("queued permit");
        assert!(
            task.ports.is_empty(),
            "端口应留给暴露面调查发现（许可 ports 为空）：{task:?}"
        );
        assert_eq!(task.mode, "existing_listener");
    }

    /// 题面闭集 + `path` 不接受：中心侧的下发面只允许「查什么」，不允许指定扫描根。
    #[tokio::test]
    async fn launch_rejects_unknown_topics_and_paths() {
        let state = test_state();
        seed_agent(&state).await;

        let (status, body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "memory"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "command_payload_invalid");

        // `path` 在词表外 → 请求体被拒（deny_unknown_fields）。
        let (status, body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "disk", "path": "/var/log"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    }

    /// `logins` 的参数必须经管理面完整进入命令 payload：
    /// 不能再被一份手写的字段白名单静默丢掉。
    #[tokio::test]
    async fn launch_forwards_logins_params_to_the_command_payload() {
        let state = test_state();
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            "POST",
            BASE,
            &json!({
                "topic": "logins",
                "since": 1_800_000_000,
                "limit": 20,
                "source": " 10.0.0.0/24 ",
            })
            .to_string(),
        )
        .await;
        // 测试环境未启用命令队列：校验与落库完成后在 dispatch 阶段回 503。
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

        let commands = state
            .store
            .list_commands(None, Some(INVESTIGATE_KIND), 10)
            .await
            .expect("list commands");
        let command = commands.first().expect("command persisted before dispatch");
        assert_eq!(command.payload["topic"], "logins");
        assert_eq!(command.payload["since"], 1_800_000_000);
        assert_eq!(command.payload["limit"], 20);
        assert_eq!(command.payload["source"], "10.0.0.0/24");

        let wire =
            wist_contracts::investigation::normalize_center_investigation_payload(&command.payload)
                .expect("center payload normalizes to wire");
        assert_eq!(wire["since"], 1_800_000_000);
        assert_eq!(wire["limit"], 20);
        assert_eq!(wire["source"], "10.0.0.0/24");
    }

    /// 非法 `source` 在中心管理面直接拒（400），不得写入命令队列。
    #[tokio::test]
    async fn launch_rejects_invalid_logins_source() {
        let state = test_state();
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "logins", "source": "bad"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "command_payload_invalid");
        let commands = state
            .store
            .list_commands(None, Some(INVESTIGATE_KIND), 10)
            .await
            .expect("list commands");
        assert!(commands.is_empty(), "非法请求不应落库");
    }

    /// D5：跨题参数在中心管理面直接拒（422），不得写入命令队列。
    #[tokio::test]
    async fn launch_rejects_cross_topic_params() {
        let state = test_state();
        seed_agent(&state).await;
        let (status, body) = send(
            &state,
            "POST",
            BASE,
            &json!({"topic": "logins", "top": 5}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["error"]["code"], "command_payload_invalid");
        let commands = state
            .store
            .list_commands(None, Some(INVESTIGATE_KIND), 10)
            .await
            .expect("list commands");
        assert!(commands.is_empty(), "跨题参数不应落库");
    }

    /// 没上报过的 Agent 一律 404（中心不猜目标）。
    #[tokio::test]
    async fn launch_rejects_unknown_agents() {
        let state = test_state();
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/admin/gateways/gw-001/agents/agent-x/investigations",
            &json!({"topic": "disk"}).to_string(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "agent_not_found");
    }

    /// 状态读口：任务来自网关上来的 `investigations`；证据未配置时**说清楚原因**，
    /// 不能让页面把「看不到」读成「没有报告」。
    #[tokio::test]
    async fn show_reports_task_state_and_says_evidence_is_not_configured() {
        let state = test_state();
        seed_agent(&state).await;
        let (status, body) = send(&state, "GET", BASE, "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tasks = body["tasks"].as_array().expect("tasks");
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0]["command_id"], "cmd_live_1");
        assert_eq!(tasks[0]["state"], "claimed");
        assert_eq!(tasks[0]["evidence"]["available"], false);
        assert_eq!(
            tasks[0]["evidence"]["reason"], "evidence_not_configured",
            "未配置证据服务 ≠ 没有报告"
        );
    }

    /// 正文读口只代理**本次调查**：没为这台 Agent 发过这个命令，就不替你取证据。
    #[tokio::test]
    async fn content_refuses_commands_that_were_never_dispatched() {
        let state = test_state();
        seed_agent(&state).await;
        let (status, body) = send(&state, "GET", &format!("{BASE}/cmd_unknown/content"), "").await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"]["code"], "command_not_found");
    }

    /// 网关拒绝（未授权等）时不会有任务上报 —— 只有中心命令回执能说清「为什么没反应」。
    #[tokio::test]
    async fn show_surfaces_the_last_dispatch_result() {
        use crate::infra::{
            COMMAND_STATE_FAILED, CommandRecord, TARGET_STATE_FAILED, TargetCommandRecord,
        };

        let state = test_state();
        seed_agent(&state).await;
        let now = DateTime::now();
        let command = CommandRecord {
            command_id: "cmd_dispatch_1".to_string(),
            request_id: "req_1".to_string(),
            kind: "gateway.agent-investigate".to_string(),
            target_type: "gateway".to_string(),
            target_ids: vec!["gw-001".to_string()],
            payload: json!({"agent_id": "agent-1", "topic": "disk"}),
            reason: None,
            requested_by: Some("admin".to_string()),
            state: COMMAND_STATE_FAILED.to_string(),
            created_by: "admin".to_string(),
            created_at: now.clone(),
            dispatched_at: Some(now.clone()),
            dispatched_by: Some("admin".to_string()),
            expires_at: None,
            cancelled_at: None,
            last_error: Some("investigation_not_granted".to_string()),
        };
        let target = TargetCommandRecord {
            target_command_id: "tcmd_1".to_string(),
            command_id: "cmd_dispatch_1".to_string(),
            target_id: "gw-001".to_string(),
            gateway_id: "gw-001".to_string(),
            wire_kind: "investigate-agent".to_string(),
            state: TARGET_STATE_FAILED.to_string(),
            attempts: 1,
            result_status: Some(403),
            result_error: Some(
                "investigation_not_granted: topic \"disk\" is not granted to agent agent-1"
                    .to_string(),
            ),
            result_body: None,
            created_at: now.clone(),
            updated_at: now,
        };
        state
            .store
            .insert_command(&command, &[target])
            .await
            .expect("insert command");

        let (status, body) = send(&state, "GET", BASE, "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["last_dispatch"]["command_id"], "cmd_dispatch_1");
        assert_eq!(body["last_dispatch"]["result_status"], 403);
        assert!(
            body["last_dispatch"]["result_error"]
                .as_str()
                .is_some_and(|value| value.contains("investigation_not_granted")),
            "拒绝原因要带出来：{}",
            body["last_dispatch"]
        );
    }

    /// 旧 gwlinkd 不认识 `investigate-agent`：中心**提前**拒（不让页面看到“已下发”却没反应）。
    #[tokio::test]
    async fn launch_refuses_a_too_old_gwlinkd() {
        use crate::infra::GatewayStatusUpdate;

        let state = test_state();
        seed_agent(&state).await;
        state
            .store
            .upsert_gateway_status(&GatewayStatusUpdate {
                gateway_id: "gw-001".to_string(),
                instance_id: "i".to_string(),
                version: "0.42.0".to_string(),
                gops_version: None,
                gx_version: None,
                gwlinkd_version: Some("0.21.0".to_string()),
                deployment_mode: None,
                status: "online".to_string(),
                health: "ok".to_string(),
                memory_bytes: None,
                cpu_percent: None,
                public_base_url: None,
                last_seen_at: DateTime::now(),
                uptime_seconds: None,
                agent_count: None,
                online_agents: None,
                offline_agents: None,
                last_seen_lag_seconds: None,
                store_bytes: None,
                ingest_accepted_total: None,
                ingest_rejected_total: None,
                last_ingest_at: None,
                memory_total_bytes: None,
                load_1m: None,
                load_5m: None,
                load_15m: None,
                disk_usage_percent: None,
                disk_total_bytes: None,
                disk_available_bytes: None,
            })
            .await
            .expect("gateway status");

        let (status, body) =
            send(&state, "POST", BASE, &json!({"topic": "disk"}).to_string()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "agent_investigate_unsupported");
    }

    /// 正文读口在证据服务未接入时回 503（而不是 404「没有报告」）。
    #[tokio::test]
    async fn content_reports_unavailable_when_evidence_is_not_configured() {
        use crate::infra::CommandRecord;

        let state = test_state();
        seed_agent(&state).await;
        let now = DateTime::now();
        state
            .store
            .insert_command(
                &CommandRecord {
                    command_id: "cmd_content_1".to_string(),
                    request_id: "req_content_1".to_string(),
                    kind: "gateway.agent-investigate".to_string(),
                    target_type: "gateway".to_string(),
                    target_ids: vec!["gw-001".to_string()],
                    payload: json!({"agent_id": "agent-1", "topic": "disk"}),
                    reason: None,
                    requested_by: Some("admin".to_string()),
                    state: "queued".to_string(),
                    created_by: "admin".to_string(),
                    created_at: now.clone(),
                    dispatched_at: None,
                    dispatched_by: None,
                    expires_at: None,
                    cancelled_at: None,
                    last_error: None,
                },
                &[],
            )
            .await
            .expect("insert command");

        let (status, body) =
            send(&state, "GET", &format!("{BASE}/cmd_content_1/content"), "").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert_eq!(body["error"]["code"], "evidence_unavailable");
    }

    /// 令牌错（BFF 401）要和「服务挂了」「没有报告」分开：页面处置是换凭据。
    #[tokio::test]
    async fn show_reports_unauthorized_evidence_with_its_own_reason() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = [0_u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let body = r#"{"error":{"code":"invalid_access_token","message":"bad token"}}"#;
                let response = format!(
                    "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });

        let mut state = test_state();
        state.config.evidence = Some(crate::config::EvidenceConfig {
            endpoint: format!("http://{addr}"),
            read_token: "wcr_bad".to_string(),
            timeout_seconds: 5,
            ca_file: None,
        });
        seed_agent(&state).await;

        let (status, body) = send(&state, "GET", BASE, "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let task = &body["tasks"][0];
        assert_eq!(task["evidence"]["available"], false);
        assert_eq!(
            task["evidence"]["reason"], "evidence_unauthorized",
            "401 不能写成「不可达」或「还没有报告」：{:?}",
            task["evidence"]
        );
    }

    /// 原文读口只认「中心为这台 Agent 发过的命令」：别的 agent / 别的 kind 都 404。
    #[test]
    fn content_authorization_matches_kind_target_and_agent() {
        let command = crate::infra::CommandRecord {
            command_id: "cmd_1".to_string(),
            request_id: "req_1".to_string(),
            kind: "gateway.agent-investigate".to_string(),
            target_type: "gateway".to_string(),
            target_ids: vec!["gw-001".to_string()],
            payload: json!({"agent_id": "agent-1", "topic": "disk"}),
            reason: None,
            requested_by: None,
            state: "queued".to_string(),
            created_by: "admin".to_string(),
            created_at: DateTime::now(),
            dispatched_at: None,
            dispatched_by: None,
            expires_at: None,
            cancelled_at: None,
            last_error: None,
        };
        assert!(super::command_matches(&command, "gw-001", "agent-1"));
        assert!(!super::command_matches(&command, "gw-002", "agent-1"));
        assert!(!super::command_matches(&command, "gw-001", "agent-2"));

        let mut other_kind = command.clone();
        other_kind.kind = "gateway.diagnose".to_string();
        assert!(!super::command_matches(&other_kind, "gw-001", "agent-1"));
    }

    /// 保留期向上取整：到期时刻还剩 1 小时也算「还有 1 天」，不显示成 0。
    #[test]
    fn retention_days_rounds_up_and_never_goes_negative() {
        let soon = DateTime::from_rfc3339(
            &(DateTime::now().to_chrono() + chrono::Duration::hours(1)).to_rfc3339(),
        )
        .expect("parse");
        assert_eq!(
            super::retention_days(&soon.to_chrono().to_rfc3339()),
            Some(1)
        );

        let past = DateTime::from_rfc3339(
            &(DateTime::now().to_chrono() - chrono::Duration::hours(5)).to_rfc3339(),
        )
        .expect("parse");
        assert_eq!(
            super::retention_days(&past.to_chrono().to_rfc3339()),
            Some(0)
        );
        assert_eq!(super::retention_days("not a timestamp"), None);
    }

    #[test]
    fn task_state_is_derived_from_timestamps() {
        let mut task = wist_control::AgentInvestigationTask {
            command_id: "c".to_string(),
            topic: "disk".to_string(),
            requested_at: DateTime::now(),
            claimed_at: None,
            acked_at: None,
            outcome: None,
            detail: None,
        };
        assert_eq!(super::task_state(&task), "queued");
        task.claimed_at = Some(DateTime::now());
        assert_eq!(super::task_state(&task), "claimed");
        task.outcome = Some("succeeded".to_string());
        assert_eq!(super::task_state(&task), "acked");
        // 终态但没执行：不能算「已回执」。
        task.outcome = Some("expired".to_string());
        task.acked_at = Some(DateTime::now());
        assert_eq!(super::task_state(&task), "expired");
        task.outcome = Some("superseded".to_string());
        assert_eq!(super::task_state(&task), "superseded");
        // 失败仍然是「跑过了」：状态是 acked，结论在 outcome 里。
        task.outcome = Some("failed".to_string());
        assert_eq!(super::task_state(&task), "acked");
    }
}
