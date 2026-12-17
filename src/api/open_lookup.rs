//! 开放面的**发现能力**：全局调查题面、按客户 + 主机 IP 找 Agent、读调查授权。
//!
//! 为什么单独一层：第三方不知道中心的 `agent_id`，只知道「客户 + 主机 IP」；
//! 而授权（grant）与能力（capabilities）是网关按机器判的，中心只把它们**如实转述**。
//! 解析与授权判定放在这里，`open_investigations` 只负责下发 / 查状态。

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use wist_control::types::DateTime;

use crate::infra::{GatewayCustomerBindingRecord, StoredAgent};

use super::{
    ApiState, PeerConnectInfo, codes, error::ApiError, extract::ApiQuery,
    open_auth::require_investigation_credential, rate_limit,
};

/// 全局调查题面（与 agentd `TOPICS` / 网关 `[investigations] allowed_topics` 同一闭集）。
///
/// 只放**题面本身的说明**；具体能跑哪些要看 agent 自报能力与网关 grant（见 `/investigation-grants`）。
struct TopicSpec {
    id: &'static str,
    label: &'static str,
    summary: &'static str,
    platforms: &'static [&'static str],
}

const TOPIC_SPECS: &[TopicSpec] = &[
    TopicSpec {
        id: "disk",
        label: "磁盘",
        summary: "哪些文件 / 目录占空间、文件系统是否快满",
        platforms: &["linux", "macos"],
    },
    TopicSpec {
        id: "load",
        label: "负载",
        summary: "谁在吃 CPU / 内存 / IO",
        platforms: &["linux", "macos"],
    },
    TopicSpec {
        id: "accounts",
        label: "账号与授权",
        summary: "谁能登录本机、谁能提权（Linux）",
        platforms: &["linux"],
    },
    TopicSpec {
        id: "persistence",
        label: "持久化",
        summary: "重启后还有什么会自己跑起来（Linux）",
        platforms: &["linux"],
    },
    TopicSpec {
        id: "exposure",
        label: "暴露面",
        summary: "谁在监听、绑在哪个地址（只出证据，不做安全判定；Linux）",
        platforms: &["linux"],
    },
    TopicSpec {
        id: "telemetry-health",
        label: "遥测健康",
        summary: "配好的安全日志源还活着吗（“我们瞎了多久”）",
        platforms: &["linux", "macos"],
    },
    TopicSpec {
        id: "flow-watch",
        label: "限时流量观测",
        summary: "按网段/端口在一段时间内采集内网会话，到期自动停止（WatchFlow）",
        platforms: &["linux"],
    },
];

/// 题面 id 是否在闭集里（下发接口用同一个词表）。
pub(super) fn is_known_topic(topic: &str) -> bool {
    TOPIC_SPECS.iter().any(|spec| spec.id == topic)
}

/// 题面 id 列表（错误信息里列出可选值）。
pub(super) fn known_topics() -> Vec<&'static str> {
    TOPIC_SPECS.iter().map(|spec| spec.id).collect()
}

/// `GET /api/v1/open/capabilities`
///
/// 全局题面清单。它回答「平台**提供**哪些调查能力」，不回答「这台机器开了哪些」；
/// 后者用 `/investigation-grants`。
pub async fn open_capabilities(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_investigation_credential(&state, &headers, &client_key) {
        return response;
    }
    let topics: Vec<Value> = TOPIC_SPECS
        .iter()
        .map(|topic| {
            json!({
                "id": topic.id,
                "label": topic.label,
                "summary": topic.summary,
                "platforms": topic.platforms,
            })
        })
        .collect();
    Json(json!({
        "source": "center",
        "version": env!("CARGO_PKG_VERSION"),
        "topics": topics,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct OpenAgentsQuery {
    #[serde(default)]
    pub customer_id: Option<String>,
    #[serde(default)]
    pub gateway_id: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

/// 单次返回条数默认值：开放面是公网入口，不能一次把整机队都吐出来。
const DEFAULT_AGENT_LIMIT: usize = 200;
/// 单次返回条数上限（调用方显式要更多时封顶到这里）。
const MAX_AGENT_LIMIT: usize = 1000;

/// `GET /api/v1/open/agents?customer_id=…&gateway_id=…&limit=…`
///
/// 列出开放面可见的中心托管 Agent：让第三方系统（AI MCP / 资产协同）不必先知道
/// 每个 `customer_id` + `host_ip` 也能发现纳管主机。本期开放面仅按 `api` 角色鉴权
/// （不按 `resources` 过滤，见 `open_auth`），已归档网关不在结果里。
pub async fn open_list_agents(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<OpenAgentsQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_investigation_credential(&state, &headers, &client_key) {
        return response;
    }

    // 空白串不是「不过滤」：`?customer_id=` 静默退化成全量查询，调用方很难察觉筛选没生效。
    let customer_filter = match non_empty(query.customer_id.as_deref(), "customer_id") {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::INVALID_QUERY, message).into_response();
        }
    };
    let gateway_filter = match non_empty(query.gateway_id.as_deref(), "gateway_id") {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::INVALID_QUERY, message).into_response();
        }
    };
    let limit = match query.limit {
        None => DEFAULT_AGENT_LIMIT,
        Some(value) if (1..=MAX_AGENT_LIMIT).contains(&value) => value,
        Some(_) => {
            return ApiError::bad_request(
                codes::INVALID_QUERY,
                format!("limit must be between 1 and {MAX_AGENT_LIMIT}"),
            )
            .into_response();
        }
    };

    let bindings = match state.store.list_customer_bindings().await {
        Ok(bindings) => bindings,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::GATEWAY_STORE_UNAVAILABLE,
                "failed to load customer bindings",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let gateways = match state.store.list_gateways().await {
        Ok(gateways) => gateways,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::GATEWAY_STORE_UNAVAILABLE,
                "failed to load gateways",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let agents = match state.store.list_agents().await {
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

    // 归档是标记（网关可能重新上线）：管理面默认不展示，开放面也不能把退役网关的旧 Agent
    // 当成在线资产发给第三方。
    let archived: HashSet<&str> = gateways
        .iter()
        .filter(|gateway| gateway.archived_at.is_some())
        .map(|gateway| gateway.gateway_id.as_str())
        .collect();
    let mut visible: HashSet<&str> = gateways
        .iter()
        .filter(|gateway| gateway.archived_at.is_none())
        .map(|gateway| gateway.gateway_id.as_str())
        .collect();
    // 有绑定但网关记录缺失时仍纳入：宁可多一台，也别让已授权的机器「看不见」。
    for binding in &bindings {
        if !archived.contains(binding.gateway_id.as_str()) {
            visible.insert(binding.gateway_id.as_str());
        }
    }

    let binding_for: HashMap<&str, &GatewayCustomerBindingRecord> = bindings
        .iter()
        .map(|binding| (binding.gateway_id.as_str(), binding))
        .collect();

    if let Some(gateway_id) = gateway_filter {
        visible.retain(|candidate| *candidate == gateway_id);
    }
    if let Some(customer_id) = customer_filter {
        visible.retain(|candidate| {
            binding_for
                .get(candidate)
                .is_some_and(|binding| binding.customer_id == customer_id)
        });
    }

    let mut items = Vec::new();
    let mut matched = 0usize;
    for agent in &agents {
        if !visible.contains(agent.gateway_id.as_str()) {
            continue;
        }
        matched += 1;
        if items.len() < limit {
            let binding = binding_for.get(agent.gateway_id.as_str()).copied();
            items.push(AgentListItem::new(agent, binding));
        }
    }

    Json(json!({
        // 命中筛选的总数：可能大于 `agents` 长度（被 `limit` 截断），见 `truncated`。
        "total": matched,
        "truncated": matched > items.len(),
        "agents": items,
    }))
    .into_response()
}

/// 可选筛选参数：`None` = 不筛；空白串是**错误**（不是「不过滤」）。
fn non_empty<'a>(value: Option<&'a str>, name: &str) -> Result<Option<&'a str>, String> {
    match value {
        None => Ok(None),
        Some(raw) if raw.trim().is_empty() => Err(format!("{name} must not be empty")),
        Some(raw) => Ok(Some(raw.trim())),
    }
}

#[derive(Debug, Deserialize)]
pub struct InvestigationGrantsQuery {
    pub customer_id: String,
    pub host_ip: String,
}

/// `GET /api/v1/open/investigation-grants?customer_id=…&host_ip=…`
///
/// 按「客户 + 主机 IP」找 Agent，并转述网关上报的调查授权与能力：
/// `granted_topics`（实际开的面）、`capabilities`（agent 认得的题）、`usable_topics`（两者交集）。
///
/// `granted_topics` 为空且 `grant_reported=false` 表示**旧网关还没上报**，不是「全关」；
/// 这是中心与网关版本差最常见的误读，响应里单独说清楚。
pub async fn open_investigation_grants(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    ApiQuery(query): ApiQuery<InvestigationGrantsQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_investigation_credential(&state, &headers, &client_key) {
        return response;
    }
    let customer_id = query.customer_id.trim();
    let host_ip = query.host_ip.trim();
    if customer_id.is_empty() || host_ip.is_empty() {
        return ApiError::bad_request(codes::INVALID_QUERY, "customer_id and host_ip are required")
            .into_response();
    }

    let agents = match agents_by_customer_ip(&state, customer_id, host_ip).await {
        Ok(agents) => agents,
        Err(response) => return response,
    };
    if agents.is_empty() {
        return ApiError::not_found(
            codes::AGENT_NOT_FOUND,
            format!("no agent for customer `{customer_id}` with ip `{host_ip}`"),
        )
        .into_response();
    }

    let bindings = match state.store.list_customer_bindings().await {
        Ok(bindings) => bindings,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::GATEWAY_STORE_UNAVAILABLE,
                "failed to load customer bindings",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let binding_for = |gateway_id: &str| {
        bindings
            .iter()
            .find(|binding| binding.gateway_id == gateway_id)
    };

    // 本期不做对象级授权：命中「客户 + IP」的 Agent 全部返回（`resources` 不参与判定）。
    let allowed: Vec<AgentGrantView> = agents
        .iter()
        .map(|agent| AgentGrantView::new(agent, binding_for(&agent.gateway_id)))
        .collect();

    Json(json!({
        "customer_id": customer_id,
        "host_ip": host_ip,
        "agents": allowed,
        // 恒为 0：字段留在契约里只是为了不让已按它解析的调用方报错。
        "denied": 0,
    }))
    .into_response()
}

/// 按客户 + 主机 IP 找 Agent。
///
/// 客户绑定是网关级的（`gateway.customer_id`），IP 是 Agent 级的（`agent.ip_addresses`）；
/// 两者都必须命中。一个 IP 可能对应多台 Agent（同一主机的多个实例），调用方自己决定怎么用。
#[allow(clippy::result_large_err)]
pub(super) async fn agents_by_customer_ip(
    state: &ApiState,
    customer_id: &str,
    host_ip: &str,
) -> Result<Vec<StoredAgent>, Response> {
    let bindings = state.store.list_customer_bindings().await.map_err(|err| {
        ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::GATEWAY_STORE_UNAVAILABLE,
            "failed to load customer bindings",
            err.display_chain(),
        )
        .into_response()
    })?;
    let gateways: Vec<&str> = bindings
        .iter()
        .filter(|binding| binding.customer_id == customer_id)
        .map(|binding| binding.gateway_id.as_str())
        .collect();
    if gateways.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for gateway_id in gateways {
        let agents = state
            .store
            .list_agents_by_gateway(gateway_id)
            .await
            .map_err(|err| {
                ApiError::internal_with(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    codes::AGENT_STATUS_LOAD_FAILED,
                    "failed to load agent status",
                    err.display_chain(),
                )
                .into_response()
            })?;
        out.extend(
            agents
                .into_iter()
                .filter(|agent| agent_matches_ip(agent, host_ip)),
        );
    }
    out.sort_by(|left, right| left.agent_id.cmp(&right.agent_id));
    out.dedup_by(|left, right| left.agent_id == right.agent_id);
    Ok(out)
}

/// Agent 的 `ip_addresses` 形如 `en0 192.168.1.5/24`，也可能只是裸 IP。
///
/// 比较时去掉前缀长度（`/24`）与网卡名，按文本比较；IPv6 不在这里做规范化——
/// 中心只做「同一串地址」的匹配，不做网段判断。
pub(super) fn agent_matches_ip(agent: &StoredAgent, requested: &str) -> bool {
    let requested = requested.trim();
    let requested = requested.split('/').next().unwrap_or(requested);
    agent.ip_addresses.as_ref().is_some_and(|addresses| {
        addresses
            .iter()
            .any(|entry| ip_part(entry).eq_ignore_ascii_case(requested))
    })
}

/// Agent 的 `ip_addresses` 形如 `en0 192.168.1.5/24`，也可能只是裸 IP。
pub(super) fn ip_part(entry: &str) -> &str {
    let token = entry.split_whitespace().last().unwrap_or(entry);
    token.split('/').next().unwrap_or(token)
}

/// 网关上报的授权 + agent 自报能力 → 对第三方的授权视图。字段集合与 OpenAPI 的
/// `OpenInvestigationAgentGrant` 一一对应；发现清单在此基础上再包一层 `AgentListItem`
/// （对应 `OpenAgentView`）。
///
/// 为什么用结构体而不是 `json!`：开放面的 spec 是手写的，类型化视图让「少写一个字段」
/// 在编译期或契约测试里就能被发现。
#[derive(Debug, Serialize)]
struct AgentGrantView {
    agent_id: String,
    gateway_id: String,
    hostname: Option<String>,
    ip_addresses: Option<Vec<String>>,
    reported_at: DateTime,
    binding_status: Option<String>,
    binding_revision: Option<i64>,
    grant_reported: bool,
    granted_topics: Vec<String>,
    capabilities_reported: bool,
    capabilities: Vec<String>,
    usable_topics: Vec<String>,
    reason: Option<&'static str>,
    /// 网关上报的调查运行态（在飞 / 容量 / 配额）；`None` = 旧网关还没上报。
    investigation_runtime: Option<wist_control::AgentInvestigationRuntime>,
}

impl AgentGrantView {
    fn new(agent: &StoredAgent, binding: Option<&GatewayCustomerBindingRecord>) -> Self {
        let manifest = agent.data_manifest.as_ref();
        let granted = manifest.and_then(|manifest| manifest.investigation_granted.clone());
        let capabilities =
            manifest.and_then(|manifest| manifest.investigation_capabilities.clone());
        let usable = match (&granted, &capabilities) {
            (Some(granted), Some(capabilities)) => Some(
                granted
                    .iter()
                    .filter(|topic| capabilities.iter().any(|capability| capability == *topic))
                    .cloned()
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        };
        let reason = if granted.is_none() {
            Some("gateway_has_not_reported_investigation_grants")
        } else if capabilities.is_none() {
            Some("agent_has_not_reported_investigation_capabilities")
        } else {
            None
        };
        let grant_reported = granted.is_some();
        let capabilities_reported = capabilities.is_some();
        Self {
            agent_id: agent.agent_id.clone(),
            gateway_id: agent.gateway_id.clone(),
            hostname: agent.hostname.clone(),
            ip_addresses: agent.ip_addresses.clone(),
            reported_at: agent.last_seen_at.clone(),
            binding_status: binding.map(|binding| binding.status.clone()),
            binding_revision: binding.map(|binding| binding.revision),
            grant_reported,
            granted_topics: granted.unwrap_or_default(),
            capabilities_reported,
            capabilities: capabilities.unwrap_or_default(),
            usable_topics: usable.unwrap_or_default(),
            reason,
            investigation_runtime: agent.investigation_runtime.clone(),
        }
    }
}

/// 发现清单里的一条：授权视图 + 运行时 / 客户绑定字段。
///
/// 比 `/investigation-grants` 多出 `customer_id` / `version` / `status` / `health`：
/// 发现接口要能直接回答「这是谁的机器、还活着吗」，不需要调用方再查一次。
#[derive(Debug, Serialize)]
struct AgentListItem {
    #[serde(flatten)]
    grant: AgentGrantView,
    customer_id: Option<String>,
    version: String,
    status: String,
    health: String,
}

impl AgentListItem {
    fn new(agent: &StoredAgent, binding: Option<&GatewayCustomerBindingRecord>) -> Self {
        Self {
            grant: AgentGrantView::new(agent, binding),
            customer_id: binding.map(|binding| binding.customer_id.clone()),
            version: agent.version.clone(),
            status: agent.status.clone(),
            health: agent.health.clone(),
        }
    }
}

/// 下发入口的寻址：`customer_id + host_ip`，必须唯一命中（本期不做对象级授权）。
#[allow(clippy::result_large_err)]
pub(super) async fn resolve_launch_agent(
    state: &ApiState,
    customer_id: &str,
    host_ip: &str,
) -> Result<StoredAgent, Response> {
    let customer_id = customer_id.trim();
    let host_ip = host_ip.trim();
    if customer_id.is_empty() || host_ip.is_empty() {
        return Err(ApiError::bad_request(
            codes::COMMAND_PAYLOAD_INVALID,
            "customer_id and host_ip are required",
        )
        .into_response());
    }

    let mut agents = agents_by_customer_ip(state, customer_id, host_ip).await?;
    match agents.len() {
        0 => Err(ApiError::not_found(
            codes::AGENT_NOT_FOUND,
            format!("no agent for customer `{customer_id}` with ip `{host_ip}`"),
        )
        .into_response()),
        1 => Ok(agents.remove(0)),
        _ => {
            let ids: Vec<&str> = agents.iter().map(|agent| agent.agent_id.as_str()).collect();
            Err(ApiError::conflict(
                codes::INVESTIGATION_AGENT_AMBIGUOUS,
                format!(
                    "multiple agents match customer `{customer_id}` / ip `{host_ip}`: {}",
                    ids.join(", ")
                ),
            )
            .with_field("agents", ids.join(","))
            .into_response())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wist_control::types::DateTime;

    fn agent(ips: Option<Vec<&str>>) -> StoredAgent {
        StoredAgent {
            investigation_runtime: None,
            agent_id: "agent-1".to_string(),
            gateway_id: "gw-1".to_string(),
            instance_id: "inst-1".to_string(),
            version: "1".to_string(),
            status: "online".to_string(),
            health: "healthy".to_string(),
            memory_bytes: None,
            cpu_percent: None,
            admin_latency_ms: None,
            last_seen_at: DateTime::now(),
            node_id: None,
            hostname: Some("host-1".to_string()),
            ip_addresses: ips.map(|values| values.into_iter().map(str::to_string).collect()),
            data_manifest: None,
            investigations: Vec::new(),
        }
    }

    #[test]
    fn ip_matching_strips_interface_and_prefix() {
        let machine = agent(Some(vec!["en0 192.168.1.5/24", "fe80::1/64"]));
        assert!(agent_matches_ip(&machine, "192.168.1.5"));
        assert!(agent_matches_ip(&machine, " 192.168.1.5/24 "));
        assert!(agent_matches_ip(&machine, "FE80::1"));
        assert!(!agent_matches_ip(&machine, "192.168.1.6"));
        assert!(!agent_matches_ip(&agent(Some(vec![])), "192.168.1.5"));
        assert!(!agent_matches_ip(&agent(None), "192.168.1.5"));
    }

    #[test]
    fn topic_catalog_is_the_closed_set() {
        let ids: Vec<&str> = TOPIC_SPECS.iter().map(|spec| spec.id).collect();
        assert_eq!(
            ids,
            vec![
                "disk",
                "load",
                "accounts",
                "persistence",
                "exposure",
                "telemetry-health",
                "flow-watch"
            ]
        );
        assert!(is_known_topic("disk"));
        assert!(!is_known_topic("memory"));
    }

    /// capabilities 对外广告的题面必须与下发校验用的是同一份词表：
    /// 两份拷贝一旦漂移，会出现「页面能选、下发 422」或反过来。
    #[test]
    fn topic_catalog_matches_the_dispatch_vocabulary() {
        let mut advertised = known_topics();
        let mut dispatch = crate::api::commands::INVESTIGATE_TOPICS.to_vec();
        advertised.sort_unstable();
        dispatch.sort_unstable();
        assert_eq!(advertised, dispatch, "capabilities 与下发词表漂移了");
    }

    /// 空白筛选值是错误，不是「不过滤」：否则 `?customer_id=` 会静默退化成全量查询。
    #[test]
    fn filters_reject_blanks_instead_of_ignoring_them() {
        assert_eq!(non_empty(None, "customer_id"), Ok(None));
        assert_eq!(
            non_empty(Some("  cust-a "), "customer_id"),
            Ok(Some("cust-a"))
        );
        assert!(non_empty(Some(""), "customer_id").is_err());
        assert!(non_empty(Some("   "), "customer_id").is_err());
    }

    /// 运行时字段必须和 spec 一一对上：少写一个，按 spec 生成的客户端就拿不到。
    /// 这是「spec 手写」的代价，用契约测试盯住。
    #[test]
    fn agent_list_view_matches_the_openapi_schema() {
        let stored = agent(Some(vec!["en0 192.168.1.5/24"]));
        let value = serde_json::to_value(AgentListItem::new(&stored, None)).expect("serialize");
        assert_view_matches_schema(value, "OpenAgentView");
    }

    /// 授权视图（`/investigation-grants`）同样盯住：两个端点共用同一组授权字段。
    #[test]
    fn grant_view_matches_the_openapi_schema() {
        let stored = agent(None);
        let value = serde_json::to_value(AgentGrantView::new(&stored, None)).expect("serialize");
        assert_view_matches_schema(value, "OpenInvestigationAgentGrant");
    }

    /// 调查运行态随授权视图透出：开放面在发起前就能看到在飞 / 容量 / 剩余配额。
    #[test]
    fn grant_view_exposes_investigation_runtime() {
        let mut stored = agent(Some(vec!["en0 192.168.1.5/24"]));
        stored.investigation_runtime = Some(wist_control::AgentInvestigationRuntime {
            in_flight: None,
            queue_depth: 3,
            queued: 2,
            quota: wist_control::AgentInvestigationQuota {
                limit: 12,
                remaining: Some(4),
                reset_at: None,
            },
        });
        let value = serde_json::to_value(AgentGrantView::new(&stored, None)).expect("serialize");
        assert_eq!(value["investigation_runtime"]["queue_depth"], 3);
        assert_eq!(value["investigation_runtime"]["queued"], 2);
        assert_eq!(value["investigation_runtime"]["quota"]["remaining"], 4);
        assert_view_matches_schema(value, "OpenInvestigationAgentGrant");
    }

    fn assert_view_matches_schema(value: serde_json::Value, schema_name: &str) {
        let runtime: std::collections::BTreeSet<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();

        let document = crate::api::open_api_admin::openapi_document(None);
        let declared: std::collections::BTreeSet<&str> = document["components"]["schemas"]
            [schema_name]["properties"]
            .as_object()
            .expect("schema properties")
            .keys()
            .map(String::as_str)
            .collect();

        assert_eq!(runtime, declared, "{schema_name} 与运行时视图漂移了");
    }
}
