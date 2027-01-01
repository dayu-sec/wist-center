//! 中心管理面：三条迁出通道的下发入口（自检 / 限时观测 / 事实抽取）。
//!
//! 与调查（`agent_investigations`）分开：各自用自己的 command kind 与 gateway-plane 端点，
//! 结果形态不混称"调查数据"：
//!
//! | 通道 | 中心 kind | 网关环回端点 | 结果去向 |
//! | --- | --- | --- | --- |
//! | 自检 | `gateway.agent-self-check` | `/api/v1/gateway/agents/{id}/self-check` | 证据 `agent_diagnose_report` |
//! | 限时观测 | `gateway.agent-watch-flow` | `…/watch-flows` | 流记录 + 证据 `watch_flow_report` |
//! | 事实抽取 | `gateway.agent-fact-extract` | `…/facts/extract` | Atlas 扩展事实（DSNAP） |
//! | 发现快照立即重采 | `gateway.agent-fact-refresh` | `…/fact-refresh` | 复用 agentd `refresh_facts`，重报一帧 DSNAP |

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{
    ApiState, PeerConnectInfo,
    admin_auth::require_admin_bearer,
    codes,
    commands::{
        AGENT_FACT_EXTRACT_KIND, AGENT_FACT_REFRESH_KIND, AGENT_SELF_CHECK_KIND,
        AGENT_WATCH_FLOW_KIND, create_and_dispatch,
    },
    error::ApiError,
    extract::ApiJson,
    rate_limit,
    wparse_proxy_api::ensure_gateway_dispatchable,
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchSelfCheckRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchWatchFlowRequest {
    #[serde(default)]
    pub duration_seconds: Option<u64>,
    #[serde(default)]
    pub cidrs: Option<Vec<String>>,
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
    #[serde(default)]
    pub ifname: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchExtractFactRequest {
    pub fact_kind: String,
    #[serde(default)]
    pub max_entries: Option<u32>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// 发现快照立即重采：复用 agentd 既有的 `refresh_facts`，无参数。
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchFactRefreshRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

fn push_optional(payload: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(value) = value.filter(|value| !value.is_null()) {
        payload.insert(key.to_string(), value);
    }
}

fn clean_reason(reason: Option<String>) -> Option<String> {
    reason.filter(|value| !value.trim().is_empty())
}

/// 管理面迁出通道的公共入口：鉴权 → 网关可下发 → 组 payload（带 `agent_id`）→ 下发。
#[allow(clippy::too_many_arguments)]
async fn launch_admin_channel(
    state: &ApiState,
    client: PeerConnectInfo,
    headers: &HeaderMap,
    gateway_id: &str,
    agent_id: &str,
    channel: &str,
    kind: &str,
    mut extra: Map<String, Value>,
    reason: Option<String>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(state, headers, &client_key) {
        return response;
    }
    if let Some(response) = ensure_gateway_dispatchable(state, gateway_id).await {
        return response;
    }
    let mut payload = Map::new();
    payload.insert("agent_id".to_string(), Value::String(agent_id.to_string()));
    payload.append(&mut extra);
    dispatch_channel_command(
        state,
        gateway_id,
        agent_id,
        channel,
        kind,
        payload,
        clean_reason(reason),
    )
    .await
}

/// 公共下发：鉴权 / 网关可下发 / 目标存在性 / 建命令并派发。
#[allow(clippy::result_large_err)]
async fn dispatch_channel_command(
    state: &ApiState,
    gateway_id: &str,
    agent_id: &str,
    channel: &str,
    kind: &str,
    payload: Map<String, Value>,
    reason: Option<String>,
) -> Response {
    let agents = match state.store.list_agents_by_gateway(gateway_id).await {
        Ok(agents) => agents,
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
    if !agents.iter().any(|agent| agent.agent_id == agent_id) {
        return ApiError::not_found(
            codes::AGENT_NOT_FOUND,
            format!("unknown agent `{agent_id}` on gateway `{gateway_id}`"),
        )
        .into_response();
    }
    match create_and_dispatch(
        state,
        kind,
        vec![gateway_id.to_string()],
        Value::Object(payload),
        reason,
        Some("admin".to_string()),
    )
    .await
    {
        Ok(command) => {
            log::info!(
                "event=AgentChannelDispatched gateway_id={} agent_id={} channel={} command_id={}",
                gateway_id,
                agent_id,
                channel,
                command.command_id
            );
            (
                StatusCode::ACCEPTED,
                Json(json!({
                    "gateway_id": gateway_id,
                    "agent_id": agent_id,
                    "channel": channel,
                    "command_id": command.command_id,
                    "target": { "type": "gateway", "ids": [gateway_id] },
                    "state": command.state,
                    "last_error": command.last_error,
                })),
            )
                .into_response()
        }
        Err(response) => response,
    }
}

/// `POST /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/self-check`
pub async fn admin_launch_agent_self_check(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Path((gateway_id, agent_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<LaunchSelfCheckRequest>,
) -> Response {
    launch_admin_channel(
        &state,
        client,
        &headers,
        &gateway_id,
        &agent_id,
        "self-check",
        AGENT_SELF_CHECK_KIND,
        Map::new(),
        request.reason,
    )
    .await
}

/// `POST /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/watch-flows`
pub async fn admin_launch_agent_watch_flow(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Path((gateway_id, agent_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<LaunchWatchFlowRequest>,
) -> Response {
    let mut extra = Map::new();
    push_optional(
        &mut extra,
        "duration_seconds",
        request.duration_seconds.map(Value::from),
    );
    push_optional(
        &mut extra,
        "cidrs",
        request.cidrs.map(|values| json!(values)),
    );
    push_optional(
        &mut extra,
        "ports",
        request.ports.map(|values| json!(values)),
    );
    push_optional(&mut extra, "ifname", request.ifname.map(Value::String));
    launch_admin_channel(
        &state,
        client,
        &headers,
        &gateway_id,
        &agent_id,
        "watch-flow",
        AGENT_WATCH_FLOW_KIND,
        extra,
        request.reason,
    )
    .await
}

/// `POST /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/facts/extract`
pub async fn admin_launch_agent_fact_extract(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Path((gateway_id, agent_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<LaunchExtractFactRequest>,
) -> Response {
    let mut extra = Map::new();
    extra.insert("fact_kind".to_string(), Value::String(request.fact_kind));
    push_optional(
        &mut extra,
        "max_entries",
        request.max_entries.map(Value::from),
    );
    launch_admin_channel(
        &state,
        client,
        &headers,
        &gateway_id,
        &agent_id,
        "fact-extract",
        AGENT_FACT_EXTRACT_KIND,
        extra,
        request.reason,
    )
    .await
}

/// `POST /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/fact-refresh`
///
/// 让 Agent 立即重采事实并上送一帧发现快照（DSNAP）——复用 `refresh_facts`。
pub async fn admin_launch_agent_fact_refresh(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    Path((gateway_id, agent_id)): Path<(String, String)>,
    ApiJson(request): ApiJson<LaunchFactRefreshRequest>,
) -> Response {
    launch_admin_channel(
        &state,
        client,
        &headers,
        &gateway_id,
        &agent_id,
        "fact-refresh",
        AGENT_FACT_REFRESH_KIND,
        Map::new(),
        request.reason,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_shapes_reject_unknown_fields() {
        let _: LaunchSelfCheckRequest = serde_json::from_str("{}").expect("empty self-check");
        assert!(serde_json::from_str::<LaunchSelfCheckRequest>(r#"{"profile":"x"}"#).is_err());
        let watch: LaunchWatchFlowRequest = serde_json::from_str(
            r#"{"duration_seconds":60,"cidrs":["10.0.0.0/8"],"ports":[22],"ifname":"eth0"}"#,
        )
        .expect("watch");
        assert_eq!(watch.duration_seconds, Some(60));
        assert!(
            serde_json::from_str::<LaunchWatchFlowRequest>(r#"{"topic":"flow-watch"}"#).is_err()
        );
        let facts: LaunchExtractFactRequest =
            serde_json::from_str(r#"{"fact_kind":"process","max_entries":5}"#).expect("facts");
        assert_eq!(facts.fact_kind, "process");
        assert!(serde_json::from_str::<LaunchExtractFactRequest>(r#"{"max_entries":5}"#).is_err());
    }
}
