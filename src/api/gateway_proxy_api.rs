//! 管理面 → 网关管理面（gateway-api）的代理：经 gwlinkd 出站长轮询隧道。
//!
//! - 管理面入口（center admin + `x-wist-gateway-token: wmg_…` 维护码）：
//!   `ANY /api/v1/admin/gateways/{gateway_id}/proxy/{*path}`
//! - 网关面（gwlinkd，mTLS）：
//!   `GET  /api/v1/gateway/proxy-requests?gateway_id=…`（长轮询；204 = 暂无）
//!   `POST /api/v1/gateway/proxy-requests/{request_id}/result`
//!
//! 维护码**原样转发**给网关（作为 gateway-api 的 `Authorization: Bearer`），中心不保存、不预校验。
//!
//! **路径白名单**：只允许 gateway-web 控制台实际使用的管理面路径。gateway 还有一批仅凭
//! 「来源是本机 host」放行的环回接口（`/api/v1/gateway/**`、`/api/v1/ingest/**` 等），
//! 经 gwlinkd 转发时来源天然是本机，若不限制路径就会被代理绕过环回守卫。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Extension, Json,
    body::Body,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::Engine;
use serde::Deserialize;

use crate::gateway_proxy::{
    self, ProxyLimits, ProxyRequest, ProxyResponse, REQUEST_TIMEOUT, request_wire_size,
};
use crate::infra::{Store, VerifiedGatewayIdentity};

use super::{
    ApiState, PeerConnectInfo, codes,
    error::ApiError,
    extract::{ApiJson, ApiQuery},
    gateway_ops, rate_limit, wparse_proxy_api,
};

/// 调用方携带的网关维护授权码（与中心自己的 `Authorization` 分开，避免两把凭据抢同一个头）。
const MAINTENANCE_HEADER: &str = "x-wist-gateway-token";
/// 中心给网关的“可信代理客户端身份”（中心 admin 凭据灰度指纹），用于网关侧按人分限流桶。
const PROXY_CLIENT_HEADER: &str = "x-wist-proxy-client";
/// 单次代理请求/响应体上限。
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
/// 转发给网关的请求头白名单（其余头（尤其中心自己的 Authorization）不透传）。
const FORWARDED_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "range",
    "if-none-match",
    "if-modified-since",
];
/// 回传给调用方的响应头白名单。
const RETURNED_HEADERS: &[&str] = &["content-type", "retry-after", "content-disposition"];
/// 允许经代理访问的路径前缀（gateway-web 管理面）。
const ALLOWED_PATH_PREFIXES: &[&str] = &["/api/v1/admin/"];
/// 代理层明确禁止的路径前缀：维护授权码的签发/列表/撤销只能在网关直连管理面完成，
/// 中心托管阶段（即使带管理员 token）也不开放。
const DENIED_PATH_PREFIXES: &[&str] = &["/api/v1/admin/maintenance-grants"];
/// 允许经代理访问的非 `/admin/` 精确路径（gateway-web 既有接口）。
const ALLOWED_EXACT_PATHS: &[&str] = &[
    "/api/v1/agent/install-code",
    "/api/v1/agent/install-code/batch",
    "/api/v1/agent/install-code/batch/revoke",
    "/api/v1/version",
];
/// 允许经代理转发的方法（排除 CONNECT/TRACE 等隧道/回显方法）。
const ALLOWED_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_path_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return None;
            }
            let high = hex_value(bytes[index + 1])?;
            let low = hex_value(bytes[index + 2])?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// 对原始（仍是 percent-encoded 的）base path 逐段解码后做安全检查，返回解码后的路径。
///
/// 拒绝：`.` / `..` 段（防 reqwest URL 归一化逃出前缀）、解码后含 `/` `\` 的段（防 `%2F`
/// 构造新分段）、控制字符与非法编码。`%3F` / `%23` / `%20` 等单段内字符允许，
/// 因为转发时保留原编码，不会变成 query / fragment。
fn decoded_proxy_path(raw_base: &str) -> Option<String> {
    if !raw_base.starts_with('/')
        || raw_base.contains('\\')
        || raw_base.contains('?')
        || raw_base.contains('#')
        || raw_base.contains("//")
        || raw_base.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return None;
    }
    let mut decoded = String::new();
    for (index, segment) in raw_base.split('/').enumerate() {
        if segment.is_empty() {
            if index == 0 {
                continue;
            }
            return None;
        }
        let segment = decode_path_segment(segment)?;
        if segment == "."
            || segment == ".."
            || segment.contains('/')
            || segment.contains('\\')
            || segment.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
        {
            return None;
        }
        decoded.push('/');
        decoded.push_str(&segment);
    }
    Some(decoded)
}

/// 管理面等待网关回执时的轮询间隔（队列在共享 Store 里，多实例下不能依赖本地通知）。
const PROXY_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// 代理响应（含 4xx / 5xx 错误）一律不缓存：可能含敏感数据 / 一次性凭据。
fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response
}

/// 代理路径是否允许转发（输入为原始 percent-encoded path，不含 query）。
pub(crate) fn proxy_path_allowed(raw_base: &str) -> bool {
    let Some(decoded) = decoded_proxy_path(raw_base) else {
        return false;
    };
    if DENIED_PATH_PREFIXES
        .iter()
        .any(|prefix| decoded.starts_with(prefix))
    {
        return false;
    }
    ALLOWED_PATH_PREFIXES
        .iter()
        .any(|prefix| decoded.starts_with(prefix))
        || ALLOWED_EXACT_PATHS.contains(&decoded.as_str())
}

fn proxy_method_allowed(method: &str) -> bool {
    ALLOWED_METHODS.contains(&method)
}

#[derive(Debug, Deserialize)]
pub struct ProxyRequestsQuery {
    pub gateway_id: String,
}

fn bearer_maintenance_code(headers: &HeaderMap) -> Option<String> {
    headers
        .get(MAINTENANCE_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// 解析本次维护码：**优先请求头**；请求头缺省时，从宿主内嵌 peer 的内存安全资源里取。
///
/// 资源集合名来自 `[credentials].maintenance_secret_collection`，条目 key 是 `gateway_id`。
/// 没有配置 `[credentials]` / 订阅里没这个网关 / 值为空 → 返回 `None`（调用方回原来的缺头错误）。
fn maintenance_code_for(state: &ApiState, headers: &HeaderMap, gateway_id: &str) -> Option<String> {
    if let Some(code) = bearer_maintenance_code(headers) {
        return Some(code);
    }
    let verifier = state.credentials.as_ref()?;
    let value = verifier.peer().secret_value(
        &state.config.credentials.maintenance_secret_collection,
        gateway_id,
    )?;
    let code = String::from_utf8(value.value.to_vec()).ok()?;
    let code = code.trim().to_string();
    if code.is_empty() { None } else { Some(code) }
}

async fn ensure_gateway_not_archived(state: &ApiState, gateway_id: &str) -> Option<Response> {
    match state.store.get_gateway(gateway_id).await {
        Ok(Some(stored)) if stored.archived_at.is_some() => Some(
            ApiError::conflict(
                codes::GATEWAY_ARCHIVED,
                format!(
                    "gateway {gateway_id} is archived; unarchive it before opening the console"
                ),
            )
            .into_response(),
        ),
        Ok(_) => None,
        Err(err) => Some(
            ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::GATEWAY_STORE_UNAVAILABLE,
                "failed to load gateway",
                err.display_chain(),
            )
            .into_response(),
        ),
    }
}

/// 管理面：把请求代理到指定网关的 gateway-api。
pub async fn admin_proxy_gateway(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    Path((gateway_id, rest)): Path<(String, String)>,
    request: Request,
) -> Response {
    no_store(admin_proxy_gateway_inner(state, client, gateway_id, rest, request).await)
}

async fn admin_proxy_gateway_inner(
    state: ApiState,
    client: PeerConnectInfo,
    gateway_id: String,
    _rest: String,
    request: Request,
) -> Response {
    let client_key = rate_limit::client_key(client);
    let headers = request.headers();
    if let Err(response) = super::admin_auth::require_admin_bearer(&state, headers, &client_key) {
        return response;
    }
    let Some(code) = maintenance_code_for(&state, headers, &gateway_id) else {
        let collection = &state.config.credentials.maintenance_secret_collection;
        let source = if state.credentials.is_some() {
            format!("secret collection {collection:?}")
        } else {
            "credentials integration is disabled".to_string()
        };
        return ApiError::bad_request(
            codes::GATEWAY_PROXY_MAINTENANCE_CODE_REQUIRED,
            format!(
                "missing {MAINTENANCE_HEADER} header and no shipped maintenance code for gateway {gateway_id} ({source})"
            ),
        )
        .into_response();
    };
    if let Some(response) = wparse_proxy_api::ensure_gateway_dispatchable(&state, &gateway_id).await
    {
        return response;
    }
    // 归档网关已从日常视图收起：控制台不能再连（需先取消归档）。
    if let Some(response) = ensure_gateway_not_archived(&state, &gateway_id).await {
        return response;
    }

    let method = request.method().clone();
    if !proxy_method_allowed(method.as_str()) {
        return ApiError::forbidden(
            codes::GATEWAY_PROXY_PATH_NOT_ALLOWED,
            format!("proxy method {method} is not allowed"),
        )
        .into_response();
    }
    // 用原始 URI path（保留 percent-encoding）而不是 axum 已解码的 wildcard，
    // 避免段内含 `?` / `#` / 空格 / 中文时被误解码或拼成 query/fragment。
    let raw_uri_path = request.uri().path();
    let raw_rest = raw_uri_path
        .strip_prefix("/api/v1/admin/gateways/")
        .and_then(|tail| tail.split_once("/proxy/"))
        .map(|(_, rest)| rest);
    let Some(raw_rest) = raw_rest else {
        return ApiError::forbidden(
            codes::GATEWAY_PROXY_PATH_NOT_ALLOWED,
            "malformed gateway proxy path",
        )
        .into_response();
    };
    let base_path = format!("/{}", raw_rest.trim_start_matches('/'));
    if !proxy_path_allowed(&base_path) {
        return ApiError::forbidden(
            codes::GATEWAY_PROXY_PATH_NOT_ALLOWED,
            format!("proxy path {base_path} is not allowed"),
        )
        .into_response();
    }
    let mut path = base_path;
    if let Some(query) = request.uri().query() {
        path.push('?');
        path.push_str(query);
    }
    let mut forwarded_headers = BTreeMap::new();
    for name in FORWARDED_HEADERS {
        if let Some(value) = headers.get(*name).and_then(|value| value.to_str().ok()) {
            forwarded_headers.insert((*name).to_string(), value.to_string());
        }
    }
    forwarded_headers.insert("authorization".to_string(), format!("Bearer {code}"));
    // 网关侧维护码限流桶按中心 admin 凭据隔离（不信任浏览器自带的同名头，这里由中心覆盖/写入）。
    if let Some(center_token) = wist_auth::bearer_token(headers) {
        let fingerprint = crate::infra::sha256_hex(center_token);
        let short: String = fingerprint.chars().take(16).collect();
        forwarded_headers.insert(PROXY_CLIENT_HEADER.to_string(), format!("admin:{short}"));
    }

    let body = match axum::body::to_bytes(request.into_body(), MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return ApiError::bad_request(
                codes::GATEWAY_PROXY_BODY_TOO_LARGE,
                "gateway proxy request body is too large or invalid",
            )
            .into_response();
        }
    };
    let request_id = match crate::infra::new_secret_token("gpr") {
        Ok(id) => id,
        Err(err) => {
            return ApiError::internal(
                codes::GATEWAY_PROXY_UNAVAILABLE,
                "failed to allocate proxy request id",
                err,
            )
            .into_response();
        }
    };
    let proxy_request = ProxyRequest {
        id: request_id.clone(),
        method: method.to_string(),
        path,
        headers: forwarded_headers,
        body_b64: base64::engine::general_purpose::STANDARD.encode(&body),
    };
    let wire_size = request_wire_size(&proxy_request);
    if let Err(err) = state
        .store
        .enqueue_proxy_request(
            &gateway_id,
            &proxy_request,
            wire_size,
            ProxyLimits::default(),
        )
        .await
    {
        log::warn!("gateway proxy enqueue failed: {}", err.display_chain());
        return ApiError::unavailable(
            codes::GATEWAY_PROXY_UNAVAILABLE,
            "gateway proxy queue is full or unavailable",
        )
        .into_response();
    }
    // 无论正常返回、超时，还是客户端断连导致 handler future 被 drop，都要把排队项清掉。
    // Drop 不能 `await`，所以 spawn 一个 best-effort 的取消任务。
    struct PendingProxyGuard {
        request_id: String,
        store: Arc<dyn Store>,
    }
    impl Drop for PendingProxyGuard {
        fn drop(&mut self) {
            let store = self.store.clone();
            let request_id = std::mem::take(&mut self.request_id);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = store.cancel_proxy_request(&request_id).await;
                });
            }
        }
    }
    let _pending = PendingProxyGuard {
        request_id: request_id.clone(),
        store: state.store.clone(),
    };
    enum ProxyWait {
        Response(ProxyResponse),
        StoreError(crate::infra::StoreError),
    }
    let wait = async {
        loop {
            match state
                .store
                .poll_proxy_response(&request_id, &gateway_id)
                .await
            {
                Ok(Some(response)) => return ProxyWait::Response(response),
                Ok(None) => {}
                Err(err) => return ProxyWait::StoreError(err),
            }
            tokio::time::sleep(PROXY_POLL_INTERVAL).await;
        }
    };
    let response = match tokio::time::timeout(REQUEST_TIMEOUT, wait).await {
        Ok(ProxyWait::Response(response)) => response,
        Ok(ProxyWait::StoreError(err)) => {
            return ApiError::internal(
                codes::GATEWAY_PROXY_UNAVAILABLE,
                "failed to read gateway proxy response",
                err.display_chain(),
            )
            .into_response();
        }
        Err(_) => {
            return ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                codes::GATEWAY_PROXY_TIMEOUT,
                "gateway did not answer the proxy request in time",
            )
            .into_response();
        }
    };
    if let Some(error) = response.error {
        return ApiError::bad_gateway(codes::GATEWAY_PROXY_UPSTREAM_ERROR, error).into_response();
    }
    let body = match base64::engine::general_purpose::STANDARD.decode(response.body_b64.as_bytes())
    {
        Ok(bytes) => bytes,
        Err(_) => {
            return ApiError::bad_gateway(
                codes::GATEWAY_PROXY_UPSTREAM_ERROR,
                "gateway returned a malformed body",
            )
            .into_response();
        }
    };
    let status = StatusCode::from_u16(response.status).unwrap_or(StatusCode::BAD_GATEWAY);
    // 标明这是网关上游的响应（含 401）：前端据此区分中心会话失效与网关维护码失效；
    // 管理面响应一律不缓存（敏感数据 / 一次性凭据）。
    let mut builder = Response::builder()
        .status(status)
        .header("x-wist-proxy-upstream", "gateway")
        .header("cache-control", "no-store");
    for name in RETURNED_HEADERS {
        if let Some(value) = response.headers.get(*name)
            && let Ok(value) = axum::http::HeaderValue::from_str(value)
        {
            builder = builder.header(*name, value);
        }
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
}

/// 网关面（gwlinkd）：长轮询取一条代理请求；没有则 204。
pub async fn poll_proxy_request(
    State(state): State<ApiState>,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client: PeerConnectInfo,
    ApiQuery(query): ApiQuery<ProxyRequestsQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = gateway_ops::authorize_gateway_certificate(
        &state,
        identity.as_ref().map(|extension| &extension.0),
        &query.gateway_id,
        &client_key,
    )
    .await
    {
        return response;
    }
    let deadline = tokio::time::Instant::now() + gateway_proxy::LONG_POLL_WAIT;
    loop {
        match state.store.lease_proxy_request(&query.gateway_id).await {
            Ok(Some(request)) => return Json(request).into_response(),
            Ok(None) => {}
            Err(err) => {
                return ApiError::internal(
                    codes::GATEWAY_PROXY_UNAVAILABLE,
                    "failed to lease gateway proxy request",
                    err.display_chain(),
                )
                .into_response();
            }
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return StatusCode::NO_CONTENT.into_response();
        }
        tokio::time::sleep(std::cmp::min(deadline - now, PROXY_POLL_INTERVAL)).await;
    }
}

/// 网关面（gwlinkd）：回填代理结果。
pub async fn report_proxy_result(
    State(state): State<ApiState>,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client: PeerConnectInfo,
    Path(request_id): Path<String>,
    ApiJson(response): ApiJson<ProxyResponse>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    let Some(identity) = identity else {
        return ApiError::unauthorized(codes::CERTIFICATE_REQUIRED, "gateway identity rejected")
            .into_response();
    };
    let gateway_id = identity.0.gateway_id.clone();
    if let Err(response) = gateway_ops::authorize_gateway_certificate(
        &state,
        Some(&identity.0),
        &gateway_id,
        &client_key,
    )
    .await
    {
        return response;
    }
    match state
        .store
        .complete_proxy_request(&request_id, &gateway_id, &response)
        .await
    {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => ApiError::not_found(
            codes::GATEWAY_PROXY_REQUEST_NOT_FOUND,
            "unknown or expired gateway proxy request",
        )
        .into_response(),
        Err(err) => ApiError::internal(
            codes::GATEWAY_PROXY_UNAVAILABLE,
            "failed to store gateway proxy response",
            err.display_chain(),
        )
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use base64::Engine;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    use crate::config::{CenterConfig, GatewayCredentialSeed, WparseProxyConfig};
    use crate::infra::FileStore;

    #[test]
    fn proxy_path_allowlist_blocks_loopback_and_traversal() {
        assert!(proxy_path_allowed("/api/v1/admin/agents"));
        assert!(proxy_path_allowed(
            "/api/v1/admin/agents/a-1/investigations"
        ));
        assert!(proxy_path_allowed(
            "/api/v1/admin/agents/a%20b/investigations"
        ));
        assert!(proxy_path_allowed("/api/v1/admin/agents/a%3Fb"));
        assert!(proxy_path_allowed("/api/v1/agent/install-code"));
        assert!(proxy_path_allowed(
            "/api/v1/agent/install-code/batch/revoke"
        ));
        assert!(proxy_path_allowed("/api/v1/version"));

        assert!(!proxy_path_allowed("/api/v1/gateway/link-request"));
        assert!(!proxy_path_allowed("/api/v1/gateway/self-state"));
        assert!(!proxy_path_allowed("/api/v1/gateway/agents"));
        assert!(!proxy_path_allowed("/api/v1/ingest/agent-facts"));
        assert!(!proxy_path_allowed("/api/v1/agent/initial-config"));
        assert!(!proxy_path_allowed("/api/v1/admin/../gateway/link-request"));
        assert!(!proxy_path_allowed(
            "/api/v1/admin/%2e%2e/gateway/link-request"
        ));
        assert!(!proxy_path_allowed("/api/v1/admin/maintenance-grants"));
        assert!(!proxy_path_allowed(
            "/api/v1/admin/maintenance-grants/mg-1/revoke"
        ));
        assert!(!proxy_path_allowed("/api/v1/admin/agents/a%2Fb"));
        assert!(!proxy_path_allowed("/api/v1/admin/agents/a%2fb"));
        assert!(!proxy_path_allowed("/api/v1/admin/agents/a%5cb"));
        assert!(!proxy_path_allowed("/api/v1/admin/agents/a%00b"));
        assert!(!proxy_path_allowed("/api/v1/admin/%2e/agents"));
        assert!(!proxy_path_allowed("/api/v1/admin/maintenance%2Dgrants"));
        assert!(!proxy_path_allowed("/api/v1/admin%2Fmaintenance-grants"));
        assert!(!proxy_path_allowed("/api/v1/admin\\..\\gateway"));
        assert!(!proxy_path_allowed("/api/v1/admin//agents"));
        assert!(!proxy_path_allowed("/"));
    }

    #[test]
    fn proxy_method_allowlist_rejects_connect_and_trace() {
        for method in ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] {
            assert!(proxy_method_allowed(method), "{method} 应允许");
        }
        for method in ["CONNECT", "TRACE", "get", "CUSTOM"] {
            assert!(!proxy_method_allowed(method), "{method} 应拒绝");
        }
    }

    #[test]
    fn maintenance_code_header_is_trimmed_and_blank_is_rejected() {
        let mut headers = HeaderMap::new();
        headers.insert(
            MAINTENANCE_HEADER,
            axum::http::HeaderValue::from_static("  wmg_abc  "),
        );
        assert_eq!(
            bearer_maintenance_code(&headers).as_deref(),
            Some("wmg_abc")
        );
        headers.insert(
            MAINTENANCE_HEADER,
            axum::http::HeaderValue::from_static("   "),
        );
        assert_eq!(bearer_maintenance_code(&headers), None);
    }

    const TEST_FINGERPRINT: &str =
        "abababababababababababababababababababababababababababababababab";
    const TEST_EXPIRES_AT: &str = "2099-01-01T00:00:00+00:00";

    fn temp_state_path(prefix: &str) -> std::path::PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let sequence = COUNTER.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!("{prefix}-{nanos}-{sequence}.json"))
    }

    fn test_gateway_ca() -> Arc<crate::infra::gateway_ca::GatewayCa> {
        Arc::new(
            crate::infra::gateway_ca::GatewayCa::generate("Wist Test Gateway CA")
                .expect("gateway ca")
                .0,
        )
    }

    /// 最小可用的 ApiState：FileStore + 种子网关（已登记 mTLS 指纹），不带 admin token（dev 直通）。
    fn test_state_with_store() -> (ApiState, FileStore) {
        let path = temp_state_path("wic-proxy-api-test");
        let store = FileStore::new(&path);
        store
            .seed(&[GatewayCredentialSeed {
                gateway_id: "gw-001".to_string(),
                token: "secret-token".to_string(),
                expires_at: None,
            }])
            .expect("seed");
        store
            .update_gateway_credential(
                "gw-001",
                TEST_FINGERPRINT,
                Some(TEST_EXPIRES_AT.to_string()),
            )
            .expect("credential");
        let artifact_store: Arc<dyn crate::infra::ArtifactStore> =
            Arc::new(crate::infra::LocalArtifactStore::new(
                std::env::temp_dir().join("wic-artifacts"),
                "http://127.0.0.1:3100",
            ));
        let jobs = crate::infra::release_job_queue(
            Arc::new(FileStore::new(temp_state_path("wic-proxy-jobs-test"))),
            artifact_store.clone(),
        );
        let state = ApiState {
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
                admin_token_hash: None,
                database_url: None,
                victoriametrics_url: None,
                public_url: "http://127.0.0.1:3100".to_string(),
                gateway_image: "wist-gateway:latest".to_string(),
                gateway_project_repo: "https://example.invalid/gateway.git".to_string(),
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
            store: Arc::new(store.clone()),
            artifact_store,
            rate_limits: Arc::new(Mutex::new(rate_limit::RateLimitState::default())),
            gateway_ca: test_gateway_ca(),
            proxy: None,
            jobs,
            credentials: None,
        };
        (state, store)
    }

    fn test_state() -> ApiState {
        test_state_with_store().0
    }

    fn identity() -> VerifiedGatewayIdentity {
        VerifiedGatewayIdentity {
            gateway_id: "gw-001".to_string(),
            fingerprint_sha256: TEST_FINGERPRINT.to_string(),
            serial_hex: "01".to_string(),
            not_before: "2026-01-01T00:00:00+00:00".to_string(),
            not_after: TEST_EXPIRES_AT.to_string(),
        }
    }

    #[tokio::test]
    async fn admin_proxy_round_trips_via_shared_store() {
        let (state, file_store) = test_state_with_store();
        let gateway_store = state.store.clone();
        let gateway_task = tokio::spawn(async move {
            loop {
                if let Some(request) = gateway_store
                    .lease_proxy_request("gw-001")
                    .await
                    .expect("lease")
                {
                    let response = ProxyResponse {
                        status: 200,
                        headers: BTreeMap::from([
                            ("content-type".to_string(), "application/json".to_string()),
                            ("retry-after".to_string(), "3".to_string()),
                            (
                                "content-disposition".to_string(),
                                "attachment; filename=\"agents.json\"".to_string(),
                            ),
                            ("set-cookie".to_string(), "session=hidden".to_string()),
                            ("x-upstream-only".to_string(), "hidden".to_string()),
                        ]),
                        body_b64: base64::engine::general_purpose::STANDARD
                            .encode(br#"{"agents":[]}"#),
                        error: None,
                    };
                    assert!(
                        gateway_store
                            .complete_proxy_request(&request.id, "gw-001", &response)
                            .await
                            .expect("complete")
                    );
                    return request;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let response = crate::api::router_for(state)
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/admin/gateways/gw-001/proxy/api/v1/admin/agents")
                    .header(MAINTENANCE_HEADER, "wmg_test")
                    .header(PROXY_CLIENT_HEADER, "admin:spoofed")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("x-wist-proxy-upstream")
                .and_then(|value| value.to_str().ok()),
            Some("gateway")
        );
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .and_then(|value| value.to_str().ok()),
            Some("3")
        );
        assert_eq!(
            response
                .headers()
                .get("content-disposition")
                .and_then(|value| value.to_str().ok()),
            Some("attachment; filename=\"agents.json\"")
        );
        // 白名单之外的响应头（含 cookie）一律不透传。
        assert!(response.headers().get("set-cookie").is_none());
        assert!(response.headers().get("x-upstream-only").is_none());
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        assert_eq!(&body[..], br#"{"agents":[]}"#);

        let forwarded = gateway_task.await.expect("gateway task");
        assert_eq!(forwarded.method, "GET");
        assert_eq!(forwarded.path, "/api/v1/admin/agents");
        assert_eq!(
            forwarded.headers.get("authorization").map(String::as_str),
            Some("Bearer wmg_test")
        );
        // 浏览器伪造的代理客户端身份头不会被透传（只由中心按 admin 凭据写入）。
        assert!(forwarded.headers.get(PROXY_CLIENT_HEADER).is_none());
        // handler 返回后 guard 会把排队项清掉（spawn 的 best-effort 清理）。
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(file_store.load().expect("load").proxy_requests.is_empty());
    }

    #[tokio::test]
    async fn admin_proxy_rejections_carry_no_store() {
        let state = test_state();
        let call = |uri: &str, maintenance: Option<&str>| {
            let mut builder = Request::builder().method("GET").uri(uri);
            if let Some(code) = maintenance {
                builder = builder.header(MAINTENANCE_HEADER, code);
            }
            let request = builder.body(Body::empty()).expect("request");
            let router = crate::api::router_for(state.clone());
            async move { router.oneshot(request).await.expect("response") }
        };

        let response = call(
            "/api/v1/admin/gateways/gw-001/proxy/api/v1/admin/agents",
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );

        let response = call(
            "/api/v1/admin/gateways/gw-001/proxy/api/v1/gateway/link-request",
            Some("wmg_test"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );

        let response = call(
            "/api/v1/admin/gateways/gw-001/proxy/api/v1/admin/maintenance-grants",
            Some("wmg_test"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        state
            .store
            .set_gateway_archived("gw-001", Some(wist_control::types::DateTime::now()))
            .await
            .expect("archive");
        let response = call(
            "/api/v1/admin/gateways/gw-001/proxy/api/v1/admin/agents",
            Some("wmg_test"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], codes::GATEWAY_ARCHIVED);
    }

    #[tokio::test]
    async fn gateway_proxy_poll_and_report_use_shared_store() {
        let state = test_state();
        let request = ProxyRequest {
            id: "req-1".to_string(),
            method: "POST".to_string(),
            path: "/api/v1/admin/agents".to_string(),
            headers: BTreeMap::from([("authorization".to_string(), "Bearer wmg_test".to_string())]),
            body_b64: base64::engine::general_purpose::STANDARD.encode(b"hello"),
        };
        state
            .store
            .enqueue_proxy_request(
                "gw-001",
                &request,
                request_wire_size(&request),
                ProxyLimits::default(),
            )
            .await
            .expect("enqueue");

        let mut poll = Request::builder()
            .method("GET")
            .uri("/api/v1/gateway/proxy-requests?gateway_id=gw-001")
            .body(Body::empty())
            .expect("poll request");
        poll.extensions_mut().insert(identity());
        let response = crate::api::router_for(state.clone())
            .oneshot(poll)
            .await
            .expect("poll response");
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["id"], "req-1");
        assert_eq!(json["headers"]["authorization"], "Bearer wmg_test");

        let result = ProxyResponse {
            status: 201,
            headers: BTreeMap::from([("content-type".to_string(), "application/json".to_string())]),
            body_b64: base64::engine::general_purpose::STANDARD.encode(b"{}"),
            error: None,
        };
        let make_report = || {
            let mut report = Request::builder()
                .method("POST")
                .uri("/api/v1/gateway/proxy-requests/req-1/result")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&result).expect("result json"),
                ))
                .expect("report request");
            report.extensions_mut().insert(identity());
            report
        };
        let response = crate::api::router_for(state.clone())
            .oneshot(make_report())
            .await
            .expect("report response");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let stored = state
            .store
            .poll_proxy_response("req-1", "gw-001")
            .await
            .expect("poll stored")
            .expect("stored response");
        assert_eq!(stored.status, 201);

        // 重复回填 → 404（请求已经回填过）。
        let response = crate::api::router_for(state)
            .oneshot(make_report())
            .await
            .expect("duplicate report response");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    fn peer_with_shipped_secret(
        tag: &str,
        collection: &str,
        key: &str,
        code: &str,
    ) -> Arc<wist_cred_peer::Peer> {
        use wist_cred_peer::{Config as PeerConfig, Peer};

        let dir = std::env::temp_dir().join(format!(
            "wic-maintenance-secret-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let peer = Peer::open(
            PeerConfig::new("wist-center", dir.join("credentials.json"))
                .secret_store(dir.join("secrets.json"), dir.join("secret.key")),
        )
        .expect("open peer");
        let public_hex = peer.secret_public_key_hex().expect("public key");
        let kid = peer.secret_kid().expect("kid").to_string();
        let mut public = [0u8; 32];
        for (index, chunk) in public_hex.as_bytes().chunks(2).enumerate() {
            public[index] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
        }
        let aad = wist_auth::envelope::secret_aad(collection, key, "cek-1");
        let envelope = wist_auth::envelope::encrypt(
            code.as_bytes(),
            &aad,
            &[wist_auth::envelope::RecipientKey::new(kid, public)],
        )
        .expect("encrypt");
        peer.secret_store()
            .expect("secret store")
            .apply(collection, key, 1, "cek-1", &envelope)
            .expect("apply");
        peer
    }

    /// 模拟网关侧：领走请求、回填给定响应，返回被转发的请求。
    async fn exchange_with_gateway(
        state: &ApiState,
        maintenance: Option<&str>,
        extra_headers: &[(&str, &str)],
        respond: impl FnOnce() -> ProxyResponse + Send + 'static,
    ) -> (Response, ProxyRequest) {
        let store = state.store.clone();
        let gateway_task = tokio::spawn(async move {
            loop {
                if let Some(request) = store.lease_proxy_request("gw-001").await.expect("lease") {
                    let response = respond();
                    assert!(
                        store
                            .complete_proxy_request(&request.id, "gw-001", &response)
                            .await
                            .expect("complete")
                    );
                    return request;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let mut builder = Request::builder()
            .method("GET")
            .uri("/api/v1/admin/gateways/gw-001/proxy/api/v1/admin/agents");
        if let Some(code) = maintenance {
            builder = builder.header(MAINTENANCE_HEADER, code);
        }
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        let response = crate::api::router_for(state.clone())
            .oneshot(builder.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let forwarded = tokio::time::timeout(Duration::from_secs(2), gateway_task)
            .await
            .expect("gateway task timed out")
            .expect("gateway task");
        (response, forwarded)
    }

    #[test]
    fn maintenance_code_falls_back_to_shipped_secret_and_header_wins() {
        use crate::credentials::CredentialVerifier;

        let peer =
            peer_with_shipped_secret("fallback", "gateway-maintenance", "gw-001", "wmg_shipped");
        let mut state = test_state();
        state.credentials = Some(CredentialVerifier::new(peer));

        let empty = HeaderMap::new();
        assert_eq!(
            maintenance_code_for(&state, &empty, "gw-001").as_deref(),
            Some("wmg_shipped")
        );
        assert_eq!(maintenance_code_for(&state, &empty, "gw-unknown"), None);

        let mut headers = HeaderMap::new();
        headers.insert(MAINTENANCE_HEADER, "wmg_header".parse().unwrap());
        assert_eq!(
            maintenance_code_for(&state, &headers, "gw-001").as_deref(),
            Some("wmg_header")
        );
    }

    #[tokio::test]
    async fn admin_proxy_hosted_console_uses_shipped_code_and_client_fingerprint() {
        use crate::credentials::CredentialVerifier;

        let peer =
            peer_with_shipped_secret("hosted", "gateway-maintenance", "gw-001", "wmg_shipped");
        let (mut state, _) = test_state_with_store();
        state.config.admin_token_hash = Some(crate::infra::sha256_hex("center-admin-token"));
        state.config.credentials.enabled = true;
        state.credentials = Some(CredentialVerifier::new(peer));

        let (response, forwarded) = exchange_with_gateway(
            &state,
            None,
            &[
                ("authorization", "Bearer center-admin-token"),
                (PROXY_CLIENT_HEADER, "admin:spoofed"),
            ],
            || ProxyResponse {
                status: 200,
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
                body_b64: base64::engine::general_purpose::STANDARD.encode(b"{}"),
                error: None,
            },
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        // 托管模式：不要求浏览器带维护码；中心从安全资源取并覆盖 Authorization。
        assert_eq!(
            forwarded.headers.get("authorization").map(String::as_str),
            Some("Bearer wmg_shipped")
        );
        let fingerprint = crate::infra::sha256_hex("center-admin-token");
        let expected_client = format!("admin:{}", &fingerprint[..16]);
        assert_eq!(
            forwarded
                .headers
                .get(PROXY_CLIENT_HEADER)
                .map(String::as_str),
            Some(expected_client.as_str())
        );
        // 中心 admin token 不得转发给网关。
        assert!(
            !forwarded
                .headers
                .values()
                .any(|value| value.contains("center-admin-token"))
        );
    }

    #[tokio::test]
    async fn admin_proxy_missing_maintenance_code_error_names_collection_and_gateway() {
        use crate::credentials::CredentialVerifier;

        let peer =
            peer_with_shipped_secret("missing", "gateway-maintenance", "gw-other", "wmg_other");
        let (mut state, file_store) = test_state_with_store();
        state.config.admin_token_hash = Some(crate::infra::sha256_hex("center-admin-token"));
        state.config.credentials.enabled = true;
        state.credentials = Some(CredentialVerifier::new(peer));

        let response = crate::api::router_for(state.clone())
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/v1/admin/gateways/gw-001/proxy/api/v1/admin/agents")
                    .header("authorization", "Bearer center-admin-token")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            json["error"]["code"],
            codes::GATEWAY_PROXY_MAINTENANCE_CODE_REQUIRED
        );
        let message = json["error"]["message"].as_str().expect("message");
        assert!(message.contains("gw-001"), "{message}");
        assert!(message.contains("gateway-maintenance"), "{message}");
        assert!(file_store.load().expect("load").proxy_requests.is_empty());
    }

    #[tokio::test]
    async fn admin_proxy_passes_through_gateway_401_with_marker() {
        let state = test_state();
        let (response, _) =
            exchange_with_gateway(&state, Some("wmg_test"), &[], || ProxyResponse {
                status: 401,
                headers: BTreeMap::from([(
                    "content-type".to_string(),
                    "application/json".to_string(),
                )]),
                body_b64: base64::engine::general_purpose::STANDARD
                    .encode(br#"{"error":{"code":"admin_credential_revoked"}}"#),
                error: None,
            })
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get("x-wist-proxy-upstream")
                .and_then(|value| value.to_str().ok()),
            Some("gateway")
        );
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body");
        assert_eq!(
            &body[..],
            br#"{"error":{"code":"admin_credential_revoked"}}"#
        );
    }

    #[tokio::test]
    async fn admin_proxy_maps_gateway_transport_errors_to_502() {
        for (tag, respond) in [
            (
                "error",
                ProxyResponse {
                    status: 502,
                    headers: BTreeMap::new(),
                    body_b64: String::new(),
                    error: Some("gateway request failed: connect refused".to_string()),
                },
            ),
            (
                "bad-body",
                ProxyResponse {
                    status: 200,
                    headers: BTreeMap::new(),
                    body_b64: "not-base64!".to_string(),
                    error: None,
                },
            ),
        ] {
            let state = test_state();
            let (response, _) =
                exchange_with_gateway(&state, Some("wmg_test"), &[], move || ProxyResponse {
                    status: respond.status,
                    headers: respond.headers.clone(),
                    body_b64: respond.body_b64.clone(),
                    error: respond.error.clone(),
                })
                .await;
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{tag}");
            let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .expect("body");
            let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
            assert_eq!(
                json["error"]["code"],
                codes::GATEWAY_PROXY_UPSTREAM_ERROR,
                "{tag}"
            );
        }
    }
}
