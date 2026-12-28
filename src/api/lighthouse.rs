//! 灯塔节点注册与测试许可拉取（网关面，复用 gateway mTLS 身份）。
//!
//! 简单模型：所有灯塔（共享互联网灯塔、gateway-stack 办公灯塔）都作为 gateway 节点注册，
//! 主动向中心拉取发给自己的测试许可；中心不主动连灯塔。
//!
//! - `POST /api/v1/gateway/lighthouse/nodes`：注册 / 更新灯塔节点（地址、vantage、类型）
//! - `GET  /api/v1/gateway/lighthouse/tasks?lighthouse_id=…`：拉取发给自己的、未过期的许可

use std::collections::HashMap;

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use wist_control::types::DateTime;

use crate::infra::{
    LighthouseKind, LighthouseNode, LighthouseTask, LighthouseTaskFilter, VerifiedGatewayIdentity,
    default_lighthouse_id, default_vantage_id, validate_lighthouse_endpoint,
    validate_lighthouse_identifier, validate_lighthouse_network,
};

use super::{
    ApiState, PeerConnectInfo, admin_auth, codes,
    error::ApiError,
    extract::{ApiJson, ApiQuery},
    gateway_ops, rate_limit,
};

/// `POST /api/v1/gateway/lighthouse/nodes` 请求体。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegisterLighthouseNodeRequest {
    /// 可选 lighthouse_id；缺省按 kind 推导（internet → `internet`，internal → `internal-<gateway_id>`）。
    #[serde(default)]
    pub lighthouse_id: Option<String>,
    /// `internet` | `internal`。
    pub kind: String,
    /// 可选 vantage_id；缺省与 lighthouse_id 同值。
    #[serde(default)]
    pub vantage_id: Option<String>,
    /// 灯塔 mTLS 入口地址。
    pub endpoint: String,
    /// agentd 验证灯塔服务器证书的信任锚（PEM，可选）。
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// 灯塔侧所在网段 CIDR（可选，如 `10.168.0.0/24`）。
    #[serde(default)]
    pub network: Option<String>,
}

/// `GET /api/v1/gateway/lighthouse/tasks` 查询参数。
#[derive(Debug, Deserialize)]
pub struct LighthouseTasksQuery {
    pub lighthouse_id: String,
}

/// `GET /api/v1/gateway/lighthouse/external-addresses` 查询参数。
#[derive(Debug, Deserialize)]
pub struct LighthouseExternalAddressesQuery {
    pub lighthouse_id: String,
}

#[allow(clippy::result_large_err)]
async fn authorize_gateway(
    state: &ApiState,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client_key: &str,
) -> Result<VerifiedGatewayIdentity, Response> {
    let Some(Extension(identity)) = identity else {
        return Err(ApiError::unauthorized(
            codes::CERTIFICATE_REQUIRED,
            "gateway identity rejected: certificate_required",
        )
        .with_no_store()
        .into_response());
    };
    match gateway_ops::authorize_gateway_certificate(
        state,
        Some(&identity),
        &identity.gateway_id,
        client_key,
    )
    .await
    {
        Ok(_) => Ok(identity),
        Err(response) => Err(response),
    }
}

fn normalize_optional(raw: Option<String>) -> Option<String> {
    raw.map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// 注册 / 更新一个灯塔节点。
pub async fn register_lighthouse_node(
    State(state): State<ApiState>,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client: PeerConnectInfo,
    ApiJson(input): ApiJson<RegisterLighthouseNodeRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    let identity = match authorize_gateway(&state, identity, &client_key).await {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    let Some(kind) = LighthouseKind::parse(&input.kind) else {
        return ApiError::bad_request(
            codes::COMMAND_PAYLOAD_INVALID,
            format!(
                "unknown lighthouse kind {:?} (known: internet, internal)",
                input.kind
            ),
        )
        .into_response();
    };
    let lighthouse_id = normalize_optional(input.lighthouse_id)
        .unwrap_or_else(|| default_lighthouse_id(kind, &identity.gateway_id));
    if let Err(message) = validate_lighthouse_identifier("lighthouse_id", &lighthouse_id) {
        return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
    }
    let vantage_id = normalize_optional(input.vantage_id)
        .unwrap_or_else(|| default_vantage_id(kind, &identity.gateway_id));
    if let Err(message) = validate_lighthouse_identifier("vantage_id", &vantage_id) {
        return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
    }
    let requested_network = normalize_optional(input.network);
    if let Some(network) = requested_network.as_deref()
        && let Err(message) = validate_lighthouse_network(network)
    {
        return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
    }
    // 互联网灯塔没有「灯塔侧私网网段」语义（其侧就是公网）；旧客户端上报也忽略，
    // 注册时顺带把历史脏值清掉（upsert 会覆盖 network）。
    let network = match kind {
        LighthouseKind::Internet => None,
        LighthouseKind::Internal => requested_network,
    };
    let endpoint = input.endpoint.trim().to_string();
    let allow_insecure_http = state
        .config
        .light
        .as_ref()
        .is_some_and(|light| light.allow_insecure_http);
    if let Err(message) = validate_lighthouse_endpoint(&endpoint, allow_insecure_http) {
        return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
    }

    let tenant_id = match kind {
        LighthouseKind::Internet => None,
        LighthouseKind::Internal => {
            match state.store.get_customer_binding(&identity.gateway_id).await {
                Ok(Some(binding)) => Some(binding.customer_id),
                Ok(None) => {
                    return ApiError::conflict(
                    codes::LIGHTHOUSE_NODE_CONFLICT,
                    format!(
                        "gateway {} has no customer binding; bind a customer before registering an internal lighthouse",
                        identity.gateway_id
                    ),
                )
                .into_response();
                }
                Err(err) => {
                    return ApiError::internal_with(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                        "failed to load customer binding",
                        err.display_chain(),
                    )
                    .into_response();
                }
            }
        }
    };
    let existing = match state.store.get_lighthouse_node(&lighthouse_id).await {
        Ok(existing) => existing,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                "failed to load lighthouse node",
                err.display_chain(),
            )
            .into_response();
        }
    };
    if let Some(existing) = existing.as_ref()
        && existing.node_gateway_id != identity.gateway_id
    {
        return ApiError::conflict(
            codes::LIGHTHOUSE_NODE_CONFLICT,
            format!(
                "lighthouse {lighthouse_id} is already registered by gateway {}",
                existing.node_gateway_id
            ),
        )
        .into_response();
    }
    // kind 不可变：internal → internet 等于把本客户灯塔升级成共享灯塔（拿全租户许可）。
    if let Some(existing) = existing.as_ref()
        && existing.kind != kind
    {
        return ApiError::conflict(
            codes::LIGHTHOUSE_NODE_CONFLICT,
            format!(
                "lighthouse {lighthouse_id} is already registered as {}; kind cannot change",
                existing.kind.as_str()
            ),
        )
        .into_response();
    }
    let now = DateTime::now();
    let node = LighthouseNode {
        lighthouse_id,
        node_gateway_id: identity.gateway_id.clone(),
        kind,
        vantage_id,
        tenant_id,
        endpoint,
        ca_pem: normalize_optional(input.ca_pem),
        network,
        registered_at: existing
            .map(|existing| existing.registered_at)
            .unwrap_or_else(|| now.clone()),
        updated_at: now,
    };
    match state.store.upsert_lighthouse_node(&node).await {
        Ok(stored) => {
            log::info!(
                "event=LighthouseNodeRegistered lighthouse_id={} gateway_id={} kind={} vantage_id={} endpoint={} network={}",
                stored.lighthouse_id,
                stored.node_gateway_id,
                stored.kind.as_str(),
                stored.vantage_id,
                stored.endpoint,
                stored.network.as_deref().unwrap_or("-")
            );
            (StatusCode::OK, Json(stored)).into_response()
        }
        Err(err) => ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::LIGHTHOUSE_STORE_UNAVAILABLE,
            "failed to persist lighthouse node",
            err.display_chain(),
        )
        .into_response(),
    }
}

/// 灯塔拉取发给自己的、未过期的测试许可。
pub async fn pull_lighthouse_tasks(
    State(state): State<ApiState>,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client: PeerConnectInfo,
    ApiQuery(query): ApiQuery<LighthouseTasksQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    let identity = match authorize_gateway(&state, identity, &client_key).await {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if let Err(message) = validate_lighthouse_identifier("lighthouse_id", &query.lighthouse_id) {
        return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
    }
    // 灯塔实测运行态总开关：关闭后不再下发许可（返回空列表，等开关打开后再恢复）。
    if !super::light_settings::effective_light_enabled(&state).await {
        return (StatusCode::OK, Json(json!({ "tasks": [] }))).into_response();
    }
    let node = match state.store.get_lighthouse_node(&query.lighthouse_id).await {
        Ok(Some(node)) => node,
        Ok(None) => {
            return ApiError::not_found(
                codes::LIGHTHOUSE_NODE_NOT_FOUND,
                format!("lighthouse {} is not registered", query.lighthouse_id),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                "failed to load lighthouse node",
                err.display_chain(),
            )
            .into_response();
        }
    };
    // 节点归属校验：证书身份必须是注册这个灯塔的 gateway 节点。
    if node.node_gateway_id != identity.gateway_id {
        return ApiError::not_found(
            codes::LIGHTHOUSE_NODE_NOT_FOUND,
            format!("lighthouse {} is not registered", query.lighthouse_id),
        )
        .into_response();
    }

    // 办公灯塔按网关运行态开关：关闭后拒绝拉取（恢复后热生效，无需重启）。
    if node.kind == LighthouseKind::Internal {
        match state.store.get_gateway(&identity.gateway_id).await {
            Ok(Some(gateway)) if !gateway.light_enabled => {
                return ApiError::forbidden(
                    codes::LIGHTHOUSE_NODE_FORBIDDEN,
                    format!(
                        "gateway {} has disabled its office lighthouse",
                        identity.gateway_id
                    ),
                )
                .into_response();
            }
            Ok(_) => {}
            Err(err) => {
                return ApiError::internal_with(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                    "failed to load gateway light settings",
                    err.display_chain(),
                )
                .into_response();
            }
        }
    }
    // 办公灯塔的租户必须与当前网关-客户绑定一致：绑定变更后先重新注册（拉取跟随新租户）。
    if node.kind == LighthouseKind::Internal {
        let binding = match state.store.get_customer_binding(&identity.gateway_id).await {
            Ok(binding) => binding,
            Err(err) => {
                return ApiError::internal_with(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                    "failed to load customer binding",
                    err.display_chain(),
                )
                .into_response();
            }
        };
        let current_tenant = binding.map(|binding| binding.customer_id);
        if current_tenant.as_deref() != node.tenant_id.as_deref() {
            return ApiError::conflict(
                codes::LIGHTHOUSE_NODE_CONFLICT,
                format!(
                    "customer binding of gateway {} changed; re-register lighthouse {}",
                    identity.gateway_id, query.lighthouse_id
                ),
            )
            .into_response();
        }
    }
    let tasks = match state
        .store
        .pull_lighthouse_tasks(&query.lighthouse_id, DateTime::now())
        .await
    {
        Ok(tasks) => tasks,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                "failed to pull lighthouse tasks",
                err.display_chain(),
            )
            .into_response();
        }
    };
    // 办公灯塔只拿本客户 / 本栈许可（历史队列里别的租户任务不得因为绑定变更被带走）。
    let tasks: Vec<_> = tasks
        .into_iter()
        .filter(|task| {
            node.kind != LighthouseKind::Internal
                || node.tenant_id.as_deref() == Some(task.tenant_id.as_str())
        })
        .collect();
    let max_targets = state
        .config
        .light
        .as_ref()
        .map(|light| light.max_targets)
        .unwrap_or(256);
    let views: Vec<Value> = tasks
        .into_iter()
        .map(|task| task_view(task, max_targets))
        .collect();
    (StatusCode::OK, Json(json!({ "tasks": views }))).into_response()
}

/// 灯塔周期同步客户外部地址清单：`GET /api/v1/gateway/lighthouse/external-addresses`。
///
/// 共享 `internet` 灯塔返回 Center 快照中所有有外部地址的客户（按 `[light]` 策略截断）；
/// `internal` 办公灯塔按设计不扫描公网地址，返回空清单。
pub async fn pull_lighthouse_external_addresses(
    State(state): State<ApiState>,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client: PeerConnectInfo,
    ApiQuery(query): ApiQuery<LighthouseExternalAddressesQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    let identity = match authorize_gateway(&state, identity, &client_key).await {
        Ok(identity) => identity,
        Err(response) => return response,
    };
    if let Err(message) = validate_lighthouse_identifier("lighthouse_id", &query.lighthouse_id) {
        return ApiError::bad_request(codes::COMMAND_PAYLOAD_INVALID, message).into_response();
    }
    let node = match state.store.get_lighthouse_node(&query.lighthouse_id).await {
        Ok(Some(node)) => node,
        Ok(None) => {
            return ApiError::not_found(
                codes::LIGHTHOUSE_NODE_NOT_FOUND,
                format!("lighthouse {} is not registered", query.lighthouse_id),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                "failed to load lighthouse node",
                err.display_chain(),
            )
            .into_response();
        }
    };
    if node.node_gateway_id != identity.gateway_id {
        return ApiError::not_found(
            codes::LIGHTHOUSE_NODE_NOT_FOUND,
            format!("lighthouse {} is not registered", query.lighthouse_id),
        )
        .into_response();
    }
    let light_config = state.config.light.as_ref();
    let scan_ttl_seconds = light_config
        .map(|config| config.external_scan_ttl_seconds)
        .unwrap_or(wist_contracts::investigation::EXTERNAL_SCAN_DEFAULT_TTL_SECONDS);
    let max_addresses = light_config
        .map(|config| config.external_max_addresses)
        .unwrap_or(wist_contracts::investigation::EXTERNAL_SCAN_DEFAULT_MAX_ADDRESSES);
    let max_ports_per_address = light_config
        .map(|config| config.external_max_ports_per_address)
        .unwrap_or(wist_contracts::investigation::EXTERNAL_SCAN_DEFAULT_MAX_PORTS_PER_ADDRESS);
    let max_external_targets = light_config
        .map(|config| config.external_max_targets)
        .unwrap_or(wist_contracts::investigation::EXTERNAL_SCAN_DEFAULT_MAX_EXTERNAL_TARGETS);
    let port_scan_enabled = light_config
        .map(|config| config.external_port_scan_enabled)
        .unwrap_or(wist_contracts::investigation::EXTERNAL_SCAN_DEFAULT_PORT_SCAN_ENABLED);
    let policy = json!({
        "scan_ttl_seconds": scan_ttl_seconds,
        "max_addresses": max_addresses,
        "max_ports_per_address": max_ports_per_address,
        "max_external_targets": max_external_targets,
        "port_scan_enabled": port_scan_enabled,
    });
    let mut tenants = Vec::new();
    if node.kind == LighthouseKind::Internet {
        let artifact_dir = &state.config.artifact_dir;
        for tenant in crate::infra::external_addresses::list_snapshot_tenants(artifact_dir) {
            if !crate::infra::external_addresses::external_snapshot_exists(artifact_dir, &tenant) {
                continue;
            }
            let view = crate::infra::external_addresses::load_external_addresses_snapshot(
                artifact_dir,
                &tenant,
            );
            if !view.errors.is_empty() {
                log::warn!(
                    "event=ExternalAddressesUnavailable tenant_id={} error={}",
                    tenant,
                    view.errors.join("; ")
                );
                continue;
            }
            let prepared = crate::infra::external_addresses::prepare_external_addresses(
                view.addresses,
                max_addresses,
                max_ports_per_address,
            );
            if prepared.addresses.is_empty() {
                continue;
            }
            tenants.push(json!({
                "tenant_id": tenant,
                "observed_at": view.observed_at,
                "received_at": view.received_at,
                "truncated": prepared.truncated,
                "addresses": prepared.addresses,
                "policy": policy,
            }));
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "lighthouse_id": query.lighthouse_id,
            "generated_at": chrono::Utc::now().to_rfc3339(),
            "tenants": tenants,
        })),
    )
        .into_response()
}

/// 管理面灯塔节点视图：不返回 `ca_pem`（节点列表不展示信任锚，避免载荷过大）。
fn admin_lighthouse_node_view(node: &LighthouseNode) -> Value {
    json!({
        "lighthouse_id": node.lighthouse_id,
        "node_gateway_id": node.node_gateway_id,
        "kind": node.kind.as_str(),
        "vantage_id": node.vantage_id,
        "tenant_id": node.tenant_id,
        "endpoint": node.endpoint,
        "network": node.effective_network(),
        "registered_at": node.registered_at,
        "updated_at": node.updated_at,
    })
}

/// 已注册灯塔节点列表：`GET /api/v1/admin/lighthouse/nodes`。
///
/// 只读视图；管理面（节点态势 / 节点管理）按 `node_gateway_id` 关联到网关，
/// 区分「网关 / 探灯」（`kind=internet`）与办公灯塔（`kind=internal`）。
pub async fn admin_list_lighthouse_nodes(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let nodes = match state.store.list_lighthouse_nodes().await {
        Ok(nodes) => nodes,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                "failed to list lighthouse nodes",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let views: Vec<Value> = nodes.iter().map(admin_lighthouse_node_view).collect();
    Json(json!({ "nodes": views })).into_response()
}

/// `GET /api/v1/admin/lighthouse/tasks` 查询参数。
#[derive(Debug, Deserialize)]
pub struct AdminLighthouseTasksQuery {
    /// 顾客 / 租户 id（许可签发对象）。
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub lighthouse_id: Option<String>,
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

const ADMIN_TASKS_DEFAULT_LIMIT: usize = 200;
const ADMIN_TASKS_MAX_LIMIT: usize = 500;

fn admin_task_status(task: &LighthouseTask, now: chrono::DateTime<chrono::Utc>) -> &'static str {
    if task.expires_at.to_chrono() <= now {
        "expired"
    } else if task.pulled_at.is_some() {
        "pulled"
    } else {
        "pending"
    }
}

/// 管理面视图：不返回 `probe_token`（明文取件号只给灯塔拉取用）。
fn admin_task_view(
    task: &LighthouseTask,
    node: Option<&LighthouseNode>,
    now: chrono::DateTime<chrono::Utc>,
) -> Value {
    json!({
        "probe_id": task.probe_id,
        "lighthouse_id": task.lighthouse_id,
        "vantage_id": task.vantage_id,
        "kind": task.kind.as_str(),
        "tenant_id": task.tenant_id,
        "env_id": task.env_id,
        "agent_id": task.agent_id,
        "gateway_id": task.gateway_id,
        "mode": task.mode,
        "ports": task.ports,
        "status": admin_task_status(task, now),
        "created_at": task.created_at,
        "expires_at": task.expires_at,
        "pulled_at": task.pulled_at,
        "lighthouse_endpoint": node.map(|node| node.endpoint.clone()),
        "node_gateway_id": node.map(|node| node.node_gateway_id.clone()),
        "external_addresses_count": task.external_addresses.len(),
        "external_addresses_truncated": task.external_addresses_truncated,
    })
}

/// 列出中心签发给客户的探测授权（灯塔测试许可）：`GET /api/v1/admin/lighthouse/tasks`。
///
/// 只读视图，新→旧；保留期内的过期许可也会列出（`status=expired`），供回看授权历史。
pub async fn admin_list_lighthouse_tasks(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    ApiQuery(query): ApiQuery<AdminLighthouseTasksQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let limit = query
        .limit
        .map(|value| value as usize)
        .unwrap_or(ADMIN_TASKS_DEFAULT_LIMIT)
        .clamp(1, ADMIN_TASKS_MAX_LIMIT);
    let filter = LighthouseTaskFilter {
        tenant_id: normalize_optional(query.tenant_id),
        lighthouse_id: normalize_optional(query.lighthouse_id),
        agent_id: normalize_optional(query.agent_id),
        limit,
    };
    let tasks = match state.store.list_lighthouse_tasks(&filter).await {
        Ok(tasks) => tasks,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                "failed to list lighthouse tasks",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let nodes = match state.store.list_lighthouse_nodes().await {
        Ok(nodes) => nodes,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::LIGHTHOUSE_STORE_UNAVAILABLE,
                "failed to list lighthouse nodes",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let nodes: HashMap<String, LighthouseNode> = nodes
        .into_iter()
        .map(|node| (node.lighthouse_id.clone(), node))
        .collect();
    let now = DateTime::now();
    let now_chrono = now.to_chrono();
    let views: Vec<Value> = tasks
        .iter()
        .map(|task| admin_task_view(task, nodes.get(&task.lighthouse_id), now_chrono))
        .collect();
    Json(json!({ "now": now, "tasks": views })).into_response()
}

fn task_view(task: LighthouseTask, max_targets: usize) -> Value {
    let targets: Vec<Value> = task
        .ports
        .iter()
        .map(|port| json!({ "proto": "tcp", "family": "v4", "port": port }))
        .collect();
    let mut view = json!({
        "probe_id": task.probe_id,
        "lighthouse_id": task.lighthouse_id,
        "vantage_id": task.vantage_id,
        "kind": task.kind.as_str(),
        "tenant_id": task.tenant_id,
        "env_id": task.env_id,
        "agent_id": task.agent_id,
        "gateway_id": task.gateway_id,
        "mode": task.mode,
        "targets": targets,
        // 中心配置的单任务端口上限：发现模式下灯塔按此截断（同时受灯塔本地安全上限约束）。
        "max_targets": max_targets,
        "probe_token": task.probe_token,
        "created_at": task.created_at,
        "expires_at": task.expires_at,
    });
    // 无外部地址（或非 internet 灯塔）时两个字段都不出现：旧 light 的
    // `PulledTask(deny_unknown_fields)` 不受影响。
    if !task.external_addresses.is_empty() {
        view["external_addresses"] = json!(task.external_addresses);
        if let Some(policy) = task.external_target_policy.as_ref() {
            view["external_target_policy"] = json!(policy);
        }
    }
    view
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use wist_control::types::DateTime;

    use crate::config::{CenterConfig, GatewayCredentialSeed, LightConfig, WparseProxyConfig};
    use crate::infra::{
        FileStore, LighthouseKind, LighthouseNode, LighthouseTask, LocalArtifactStore, Store,
        VerifiedGatewayIdentity, sha256_hex,
    };

    use super::super::{ApiState, router_for};

    const TEST_FINGERPRINT: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TEST_EXPIRES_AT: &str = "2099-01-01T00:00:00+00:00";

    fn temp_state_path(label: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "{label}-{}-{serial}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ))
    }

    fn identity_for(gateway_id: &str) -> VerifiedGatewayIdentity {
        VerifiedGatewayIdentity {
            gateway_id: gateway_id.to_string(),
            fingerprint_sha256: TEST_FINGERPRINT.to_string(),
            serial_hex: "01".to_string(),
            not_before: "2026-01-01T00:00:00+00:00".to_string(),
            not_after: TEST_EXPIRES_AT.to_string(),
        }
    }

    fn test_state() -> ApiState {
        let path = temp_state_path("wic-lighthouse-test");
        let store = FileStore::new(&path);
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
        for gateway_id in ["gw-001", "gw-002"] {
            store
                .update_gateway_credential(
                    gateway_id,
                    TEST_FINGERPRINT,
                    Some(TEST_EXPIRES_AT.to_string()),
                )
                .expect("credential");
        }

        let store: Arc<dyn Store> = Arc::new(store);
        let artifact_store: Arc<dyn crate::infra::ArtifactStore> =
            Arc::new(LocalArtifactStore::new(
                std::env::temp_dir().join("wic-artifacts"),
                "http://127.0.0.1:3100",
            ));
        let jobs = crate::infra::release_job_queue(store.clone(), artifact_store.clone());
        ApiState {
            config: CenterConfig {
                evidence: None,
                light: Some(LightConfig {
                    environment_id: "env-default".to_string(),
                    task_ttl_seconds: 300,
                    max_targets: 256,
                    allow_insecure_http: false,
                    external_scan_ttl_seconds: 3600,
                    external_max_addresses: 16,
                    external_max_ports_per_address: 64,
                    external_max_targets: 256,
                    external_port_scan_enabled: true,
                }),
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
            store,
            artifact_store,
            rate_limits: Arc::new(Mutex::new(
                super::super::rate_limit::RateLimitState::default(),
            )),
            gateway_ca: Arc::new(
                crate::infra::gateway_ca::GatewayCa::generate("Wist Test Gateway CA")
                    .expect("gateway ca")
                    .0,
            ),
            proxy: None,
            jobs,
            credentials: None,
        }
    }

    async fn send(
        state: &ApiState,
        method: &str,
        uri: &str,
        body: &str,
        identity: Option<VerifiedGatewayIdentity>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        if let Some(identity) = identity {
            request.extensions_mut().insert(identity);
        }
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

    async fn send_admin(state: &ApiState, uri: &str) -> (StatusCode, Value) {
        let request = Request::builder()
            .method("GET")
            .uri(uri)
            .header("authorization", "Bearer admin-tok")
            .body(Body::empty())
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

    #[tokio::test]
    async fn registration_requires_gateway_identity_and_internal_customer_binding() {
        let state = test_state();
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({"kind": "internet", "endpoint": "https://light.example"}).to_string(),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"]["code"], "certificate_required");

        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({"kind": "weird", "endpoint": "https://light.example"}).to_string(),
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        // internal 灯塔必须绑定客户后才能注册（许可要绑到租户）。
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({"kind": "internal", "endpoint": "https://internal.example"}).to_string(),
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "lighthouse_node_conflict");

        state
            .store
            .bind_gateway_customer("gw-001", "tenant-a", 100, "test")
            .await
            .expect("bind");
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({
                "kind": "internal",
                "endpoint": "https://internal.example",
                "network": "10.168.0.0/24"
            })
            .to_string(),
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["lighthouse_id"], "internal-gw-001");
        assert_eq!(body["vantage_id"], "internal-gw-001");
        assert_eq!(body["kind"], "internal");
        assert_eq!(body["tenant_id"], "tenant-a");
        assert_eq!(body["network"], "10.168.0.0/24");

        // network 可选，但给了就必须是合法 CIDR。
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({
                "kind": "internal",
                "endpoint": "https://internal.example",
                "network": "not-a-cidr"
            })
            .to_string(),
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        // 已被 gw-001 注册的灯塔 id 不能被 gw-002 接管。
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({
                "lighthouse_id": "internal-gw-001",
                "kind": "internal",
                "endpoint": "https://other.example"
            })
            .to_string(),
            Some(identity_for("gw-002")),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");

        // 共享互联网灯塔不需要客户绑定（独立的 wist-light-stack 注册 kind=internet）。
        // 互联网灯塔的 network 会被忽略（其侧就是公网，不应上报 VPC 私网网段）。
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({
                "kind": "internet",
                "endpoint": "https://light.example",
                "network": "10.168.0.0/24"
            })
            .to_string(),
            Some(identity_for("gw-002")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["lighthouse_id"], "internet");
        assert_eq!(body["tenant_id"], Value::Null);
        assert!(
            body["network"].is_null(),
            "internet 灯塔注册时应忽略 network：{body}"
        );

        // 已被注册的 kind 不可变：internal 不能原地改成 internet（否则会拿全租户许可）。
        state
            .store
            .bind_gateway_customer("gw-002", "tenant-b", 101, "test")
            .await
            .expect("bind gw-002");
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({"kind": "internal", "endpoint": "https://internal-b.example"}).to_string(),
            Some(identity_for("gw-002")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({
                "lighthouse_id": "internal-gw-002",
                "kind": "internet",
                "endpoint": "https://internal-b.example"
            })
            .to_string(),
            Some(identity_for("gw-002")),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "lighthouse_node_conflict");
    }

    #[tokio::test]
    async fn pull_returns_only_own_unexpired_permits() {
        let state = test_state();
        state
            .store
            .bind_gateway_customer("gw-001", "tenant-a", 100, "test")
            .await
            .expect("bind");
        let now = DateTime::now();
        state
            .store
            .upsert_lighthouse_node(&LighthouseNode {
                lighthouse_id: "internal-gw-001".to_string(),
                node_gateway_id: "gw-001".to_string(),
                kind: LighthouseKind::Internal,
                vantage_id: "internal-gw-001".to_string(),
                tenant_id: Some("tenant-a".to_string()),
                endpoint: "https://internal.example".to_string(),
                ca_pem: None,
                network: None,
                registered_at: now.clone(),
                updated_at: now.clone(),
            })
            .await
            .expect("node");
        let expires = crate::infra::date_time_after_seconds(60);
        let past = chrono::Utc::now() - chrono::Duration::seconds(1);
        let expired = DateTime::from_rfc3339(&past.to_rfc3339()).expect("past");
        let task = |probe_id: &str, expires_at: DateTime| LighthouseTask {
            probe_id: probe_id.to_string(),
            lighthouse_id: "internal-gw-001".to_string(),
            vantage_id: "internal-gw-001".to_string(),
            kind: LighthouseKind::Internal,
            tenant_id: "tenant-a".to_string(),
            env_id: "env-default".to_string(),
            agent_id: "agent-1".to_string(),
            gateway_id: "gw-001".to_string(),
            mode: "existing_listener".to_string(),
            ports: vec![443],
            probe_token: "plt_shared".to_string(),
            created_at: now.clone(),
            expires_at,
            pulled_at: None,
            external_addresses: Vec::new(),
            external_target_policy: None,
            external_addresses_truncated: false,
        };
        state
            .store
            .enqueue_lighthouse_tasks(&[task("prb_ok", expires), task("prb_expired", expired)])
            .await
            .expect("enqueue");

        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/gateway/lighthouse/tasks?lighthouse_id=internal-gw-001",
            "",
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tasks = body["tasks"].as_array().expect("tasks");
        assert_eq!(tasks.len(), 1, "过期的许可不返回：{body}");
        assert_eq!(tasks[0]["probe_id"], "prb_ok");
        assert_eq!(tasks[0]["targets"][0]["port"], 443);
        assert_eq!(tasks[0]["max_targets"], 256);
        assert_eq!(tasks[0]["probe_token"], "plt_shared");

        // 别的 gateway 节点不能拉这台灯塔的许可。
        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/gateway/lighthouse/tasks?lighthouse_id=internal-gw-001",
            "",
            Some(identity_for("gw-002")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }

    #[tokio::test]
    async fn internet_lighthouse_pull_and_internal_pull_requires_current_binding() {
        let state = test_state();
        let now = DateTime::now();

        let (status, body) = send(
            &state,
            "POST",
            "/api/v1/gateway/lighthouse/nodes",
            &json!({"kind": "internet", "endpoint": "https://light.example"}).to_string(),
            Some(identity_for("gw-002")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        state
            .store
            .upsert_lighthouse_node(&LighthouseNode {
                lighthouse_id: "internet".to_string(),
                node_gateway_id: "gw-002".to_string(),
                kind: LighthouseKind::Internet,
                vantage_id: "internet".to_string(),
                tenant_id: None,
                endpoint: "https://light.example".to_string(),
                ca_pem: None,
                network: None,
                registered_at: now.clone(),
                updated_at: now.clone(),
            })
            .await
            .expect("internet node");
        let intern = LighthouseNode {
            lighthouse_id: "internal-gw-001".to_string(),
            node_gateway_id: "gw-001".to_string(),
            kind: LighthouseKind::Internal,
            vantage_id: "internal-gw-001".to_string(),
            tenant_id: Some("tenant-a".to_string()),
            endpoint: "https://internal.example".to_string(),
            ca_pem: None,
            network: None,
            registered_at: now.clone(),
            updated_at: now.clone(),
        };
        state
            .store
            .upsert_lighthouse_node(&intern)
            .await
            .expect("internal node");

        // 没有客户绑定：拉取被拒（绑定变更 / 缺失时必须重新注册）。
        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/gateway/lighthouse/tasks?lighthouse_id=internal-gw-001",
            "",
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "lighthouse_node_conflict");

        // 绑定到 tenant-a：可以拉；但队列里别的租户任务会被过滤掉。
        state
            .store
            .bind_gateway_customer("gw-001", "tenant-a", 100, "test")
            .await
            .expect("bind");
        let expires = crate::infra::date_time_after_seconds(60);
        let task = |tenant: &str| LighthouseTask {
            probe_id: format!("prb_{tenant}"),
            lighthouse_id: "internal-gw-001".to_string(),
            vantage_id: "internal-gw-001".to_string(),
            kind: LighthouseKind::Internal,
            tenant_id: tenant.to_string(),
            env_id: "env-default".to_string(),
            agent_id: "agent-1".to_string(),
            gateway_id: "gw-001".to_string(),
            mode: "existing_listener".to_string(),
            ports: vec![443],
            probe_token: "plt_shared".to_string(),
            created_at: now.clone(),
            expires_at: expires.clone(),
            pulled_at: None,
            external_addresses: Vec::new(),
            external_target_policy: None,
            external_addresses_truncated: false,
        };
        state
            .store
            .enqueue_lighthouse_tasks(&[task("tenant-a"), task("tenant-b")])
            .await
            .expect("enqueue");
        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/gateway/lighthouse/tasks?lighthouse_id=internal-gw-001",
            "",
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tasks = body["tasks"].as_array().expect("tasks");
        assert_eq!(tasks.len(), 1, "只能拿本租户的许可：{body}");
        assert_eq!(tasks[0]["tenant_id"], "tenant-a");

        // 绑定换到 tenant-b：旧绑定下登记的灯塔必须先重新注册，不能继续拉。
        state
            .store
            .bind_gateway_customer("gw-001", "tenant-b", 100, "test")
            .await
            .expect("rebind");
        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/gateway/lighthouse/tasks?lighthouse_id=internal-gw-001",
            "",
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
    }

    #[tokio::test]
    async fn external_addresses_sync_returns_internet_tenants_and_empty_for_internal() {
        let mut state = test_state();
        let dir = std::env::temp_dir().join(format!(
            "wic-ext-sync-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let tenant_dir = dir.join("atlas-snapshots").join("tenant-a");
        std::fs::create_dir_all(&tenant_dir).expect("mkdir");
        std::fs::write(
            tenant_dir.join("external-addresses.snapshot"),
            r#"{"schema":"wist.external_addresses/v1","observed_at":"2026-12-27T16:31:01Z","addresses":[{"ip":"203.0.113.10","family":"v4","kind":"eip","sharing":"dedicated"}]}"#,
        )
        .expect("write snapshot");
        state.config.artifact_dir = dir.clone();
        let now = DateTime::now();
        state
            .store
            .upsert_lighthouse_node(&LighthouseNode {
                lighthouse_id: "internet".to_string(),
                node_gateway_id: "gw-001".to_string(),
                kind: LighthouseKind::Internet,
                vantage_id: "internet".to_string(),
                tenant_id: None,
                endpoint: "https://light.example".to_string(),
                ca_pem: None,
                network: None,
                registered_at: now.clone(),
                updated_at: now.clone(),
            })
            .await
            .expect("internet node");
        state
            .store
            .upsert_lighthouse_node(&LighthouseNode {
                lighthouse_id: "internal-gw-001".to_string(),
                node_gateway_id: "gw-001".to_string(),
                kind: LighthouseKind::Internal,
                vantage_id: "internal-gw-001".to_string(),
                tenant_id: Some("tenant-a".to_string()),
                endpoint: "https://internal.example".to_string(),
                ca_pem: None,
                network: None,
                registered_at: now.clone(),
                updated_at: now.clone(),
            })
            .await
            .expect("internal node");
        state
            .store
            .bind_gateway_customer("gw-001", "tenant-a", 100, "test")
            .await
            .expect("bind");

        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/gateway/lighthouse/external-addresses?lighthouse_id=internet",
            "",
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tenants = body["tenants"].as_array().expect("tenants");
        assert_eq!(tenants.len(), 1, "{body}");
        assert_eq!(tenants[0]["tenant_id"], "tenant-a");
        assert_eq!(tenants[0]["addresses"][0]["ip"], "203.0.113.10");
        assert_eq!(tenants[0]["policy"]["scan_ttl_seconds"], 3600);

        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/gateway/lighthouse/external-addresses?lighthouse_id=internal-gw-001",
            "",
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["tenants"].as_array().expect("tenants").is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn admin_lists_issued_authorizations_without_probe_token() {
        let state = test_state();
        let now = DateTime::now();
        state
            .store
            .upsert_lighthouse_node(&LighthouseNode {
                lighthouse_id: "internal-gw-001".to_string(),
                node_gateway_id: "gw-001".to_string(),
                kind: LighthouseKind::Internal,
                vantage_id: "internal-gw-001".to_string(),
                tenant_id: Some("tenant-a".to_string()),
                endpoint: "https://internal.example".to_string(),
                ca_pem: None,
                network: None,
                registered_at: now.clone(),
                updated_at: now.clone(),
            })
            .await
            .expect("node");
        let expires = crate::infra::date_time_after_seconds(60);
        let past = chrono::Utc::now() - chrono::Duration::seconds(1);
        let expired = DateTime::from_rfc3339(&past.to_rfc3339()).expect("past");
        let task = |probe_id: &str,
                    tenant: &str,
                    expires_at: DateTime,
                    pulled_at: Option<DateTime>| LighthouseTask {
            probe_id: probe_id.to_string(),
            lighthouse_id: "internal-gw-001".to_string(),
            vantage_id: "internal-gw-001".to_string(),
            kind: LighthouseKind::Internal,
            tenant_id: tenant.to_string(),
            env_id: "env-default".to_string(),
            agent_id: format!("agent-{tenant}"),
            gateway_id: "gw-001".to_string(),
            mode: "existing_listener".to_string(),
            ports: vec![443],
            probe_token: "plt_shared".to_string(),
            created_at: now.clone(),
            expires_at,
            pulled_at,
            external_addresses: Vec::new(),
            external_target_policy: None,
            external_addresses_truncated: false,
        };
        state
            .store
            .enqueue_lighthouse_tasks(&[
                task("prb_pending", "tenant-a", expires.clone(), None),
                task("prb_pulled", "tenant-a", expires.clone(), Some(now.clone())),
                task("prb_expired", "tenant-b", expired, None),
            ])
            .await
            .expect("enqueue");

        // 未带管理令牌 → 401。
        let (status, body) = send(&state, "GET", "/api/v1/admin/lighthouse/tasks", "", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        // 全量授权列表：状态由过期 / 拉取时刻推导，不泄露取件号。
        let (status, body) = send_admin(&state, "/api/v1/admin/lighthouse/tasks").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tasks = body["tasks"].as_array().expect("tasks");
        assert_eq!(tasks.len(), 3, "{body}");
        assert!(!body.to_string().contains("plt_shared"), "{body}");
        assert!(
            tasks.iter().all(|task| task.get("probe_token").is_none()),
            "{body}"
        );
        let status_of = |probe_id: &str| {
            tasks
                .iter()
                .find(|task| task["probe_id"] == probe_id)
                .map(|task| task["status"].as_str().unwrap_or_default().to_string())
                .unwrap_or_default()
        };
        assert_eq!(status_of("prb_pending"), "pending");
        assert_eq!(status_of("prb_pulled"), "pulled");
        assert_eq!(status_of("prb_expired"), "expired");
        assert_eq!(tasks[0]["lighthouse_endpoint"], "https://internal.example");
        assert_eq!(tasks[0]["node_gateway_id"], "gw-001");

        // 按客户过滤 + limit 截断。
        let (status, body) =
            send_admin(&state, "/api/v1/admin/lighthouse/tasks?tenant_id=tenant-b").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["tasks"].as_array().expect("tasks").len(), 1);
        assert_eq!(body["tasks"][0]["probe_id"], "prb_expired");
        let (status, body) = send_admin(&state, "/api/v1/admin/lighthouse/tasks?limit=1").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["tasks"].as_array().expect("tasks").len(), 1);
    }

    #[tokio::test]
    async fn admin_lists_registered_lighthouse_nodes_without_ca_pem() {
        let state = test_state();
        let now = DateTime::now();
        state
            .store
            .upsert_lighthouse_node(&LighthouseNode {
                lighthouse_id: "internet".to_string(),
                node_gateway_id: "gw-light".to_string(),
                kind: LighthouseKind::Internet,
                vantage_id: "internet".to_string(),
                tenant_id: None,
                endpoint: "https://light.example.test:2034".to_string(),
                ca_pem: Some(
                    "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----".to_string(),
                ),
                network: Some("10.168.0.0/24".to_string()),
                registered_at: now.clone(),
                updated_at: now.clone(),
            })
            .await
            .expect("node");

        // 未带管理令牌 → 401。
        let (status, body) = send(&state, "GET", "/api/v1/admin/lighthouse/nodes", "", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

        let (status, body) = send_admin(&state, "/api/v1/admin/lighthouse/nodes").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let nodes = body["nodes"].as_array().expect("nodes");
        assert_eq!(nodes.len(), 1, "{body}");
        assert_eq!(nodes[0]["lighthouse_id"], "internet");
        assert_eq!(nodes[0]["node_gateway_id"], "gw-light");
        assert_eq!(nodes[0]["kind"], "internet");
        assert_eq!(nodes[0]["vantage_id"], "internet");
        assert_eq!(nodes[0]["endpoint"], "https://light.example.test:2034");
        assert!(
            nodes[0]["network"].is_null(),
            "internet 灯塔即使历史行有脏值也不展示 network：{body}"
        );
        assert!(
            nodes[0].get("ca_pem").is_none(),
            "管理面节点列表不带信任锚 PEM：{body}"
        );
    }

    /// 外部地址字段只随带地址的 internet 许可下发；空字段在 wire 上完全省略；
    /// 管理视图展示数量与截断。
    #[tokio::test]
    async fn pull_and_admin_views_expose_external_addresses_and_omit_empty() {
        let state = test_state();
        let now = DateTime::now();
        state
            .store
            .upsert_lighthouse_node(&LighthouseNode {
                lighthouse_id: "internet".to_string(),
                node_gateway_id: "gw-001".to_string(),
                kind: LighthouseKind::Internet,
                vantage_id: "internet".to_string(),
                tenant_id: None,
                endpoint: "https://light.example.test:2034".to_string(),
                ca_pem: None,
                network: None,
                registered_at: now.clone(),
                updated_at: now.clone(),
            })
            .await
            .expect("node");
        let expires = crate::infra::date_time_after_seconds(60);
        let address: wist_contracts::investigation::ExternalAddress =
            serde_json::from_value(json!({
                "ip": "203.0.113.10",
                "family": "v4",
                "kind": "eip",
                "sharing": "dedicated",
                "port_hints": [443]
            }))
            .expect("address");
        let policy = wist_contracts::investigation::ExternalTargetPolicy {
            scan_ttl_seconds: 3600,
            max_addresses: 1,
            max_ports_per_address: 1,
            max_external_targets: 8,
            port_scan_enabled: true,
        };
        let task = |probe_id: &str,
                    external_addresses: Vec<wist_contracts::investigation::ExternalAddress>,
                    external_target_policy: Option<
            wist_contracts::investigation::ExternalTargetPolicy,
        >| LighthouseTask {
            probe_id: probe_id.to_string(),
            lighthouse_id: "internet".to_string(),
            vantage_id: "internet".to_string(),
            kind: LighthouseKind::Internet,
            tenant_id: "tenant-a".to_string(),
            env_id: "env-default".to_string(),
            agent_id: "agent-1".to_string(),
            gateway_id: "gw-001".to_string(),
            mode: "existing_listener".to_string(),
            ports: vec![443],
            probe_token: "plt_shared".to_string(),
            created_at: now.clone(),
            expires_at: expires.clone(),
            pulled_at: None,
            external_addresses_truncated: !external_addresses.is_empty(),
            external_addresses,
            external_target_policy,
        };
        state
            .store
            .enqueue_lighthouse_tasks(&[
                task("prb_ext", vec![address], Some(policy)),
                task("prb_old", Vec::new(), None),
            ])
            .await
            .expect("enqueue");

        let (status, body) = send(
            &state,
            "GET",
            "/api/v1/gateway/lighthouse/tasks?lighthouse_id=internet",
            "",
            Some(identity_for("gw-001")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let tasks = body["tasks"].as_array().expect("tasks");
        let ext = tasks
            .iter()
            .find(|task| task["probe_id"] == "prb_ext")
            .expect("ext task");
        assert_eq!(ext["external_addresses"][0]["ip"], "203.0.113.10");
        assert_eq!(ext["external_target_policy"]["max_external_targets"], 8);
        assert_eq!(ext["external_target_policy"]["port_scan_enabled"], true);
        let old = tasks
            .iter()
            .find(|task| task["probe_id"] == "prb_old")
            .expect("old task");
        assert!(
            old.get("external_addresses").is_none() && old.get("external_target_policy").is_none(),
            "无外部地址的许可不写两个字段（旧 light 兼容）：{old}"
        );

        let (status, body) = send_admin(&state, "/api/v1/admin/lighthouse/tasks").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let views = body["tasks"].as_array().expect("tasks");
        let ext_view = views
            .iter()
            .find(|task| task["probe_id"] == "prb_ext")
            .expect("ext view");
        assert_eq!(ext_view["external_addresses_count"], 1);
        assert_eq!(ext_view["external_addresses_truncated"], true);
        let old_view = views
            .iter()
            .find(|task| task["probe_id"] == "prb_old")
            .expect("old view");
        assert_eq!(old_view["external_addresses_count"], 0);
        assert_eq!(old_view["external_addresses_truncated"], false);
    }
}
