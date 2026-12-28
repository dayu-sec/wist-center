//! Atlas 推送数据快照：内网接收、落文件、按字典序读回。
//!
//! 背景：Atlas 在计算区，gateway 不能直连 Atlas；Center 在内网 listener 上开一个窄口子，
//! 由 Atlas 的推送服务决定推什么数据、以什么 `kind` 命名。Center 不解析业务语义，
//! 只做鉴权、大小校验、原子落文件与 ETag 版本化读回。
//!
//! 路径：
//! - `PUT  /api/v1/open/atlas/snapshots/{kind}?tenant=<cust_id>`
//! - `GET  /api/v1/open/atlas/snapshots/{kind}?tenant=<cust_id>`
//!
//! 落盘位置：`<artifact_dir>/atlas-snapshots/<tenant>/<kind>.snapshot`（原样字节），
//! 旁路 `<kind>.meta.json` 记录内容类型、sha256、字节数与收到时间。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Extension, Json,
    body::Bytes,
    extract::{DefaultBodyLimit, Path as AxumPath, State, rejection::BytesRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    ApiState, PeerConnectInfo, admin_auth::require_atlas_data_bearer, codes, error::ApiError,
    extract::ApiQuery, gateway_ops, rate_limit,
};
use crate::infra::{VerifiedGatewayIdentity, sha256_hex_bytes};

/// 单个快照的大小上限（与 Atlas 写入口同档：够放快照，但不会让内网把它当文件服务器）。
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

const SNAPSHOT_SUBDIR: &str = "atlas-snapshots";
const MAX_SEGMENT_LEN: usize = 64;
const MAX_CONTENT_TYPE_LEN: usize = 200;

#[derive(Debug, Deserialize)]
pub struct AtlasSnapshotQuery {
    tenant: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GatewayAtlasSnapshotQuery {
    gateway_id: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminExternalAddressesQuery {
    tenant: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotMeta {
    tenant: String,
    kind: String,
    sha256: String,
    bytes: u64,
    content_type: String,
    received_at: String,
}

/// `PUT /api/v1/open/atlas/snapshots/{kind}?tenant=<cust_id>`
pub async fn put_atlas_snapshot(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    AxumPath(kind): AxumPath<String>,
    ApiQuery(query): ApiQuery<AtlasSnapshotQuery>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_atlas_data_bearer(&state, &headers, &client_key) {
        return response;
    }

    let tenant = match require_safe_segment(query.tenant.as_deref(), "tenant") {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::ATLAS_SNAPSHOT_TENANT_INVALID, message)
                .into_response();
        }
    };
    let kind = match require_safe_segment(Some(&kind), "kind") {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::ATLAS_SNAPSHOT_KIND_INVALID, message)
                .into_response();
        }
    };
    let body = match body {
        Ok(body) => body,
        Err(rejection) => {
            let status = rejection.into_response().status();
            let code = if status == StatusCode::PAYLOAD_TOO_LARGE {
                codes::ATLAS_SNAPSHOT_TOO_LARGE
            } else {
                codes::INVALID_REQUEST_BODY
            };
            let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "snapshot body exceeds the size limit"
            } else {
                "invalid request body"
            };
            return ApiError::handled(status, code, message).into_response();
        }
    };
    if body.is_empty() {
        return ApiError::bad_request(codes::INVALID_REQUEST_BODY, "snapshot body is empty")
            .into_response();
    }

    let sha256 = sha256_hex_bytes(&body);
    let bytes_len = body.len() as u64;
    let content_type = content_type_from_headers(&headers);
    let (data_path, meta_path) = snapshot_paths(&state.config.artifact_dir, &tenant, &kind);

    // 同一份内容再推一次：幂等，不重写文件、不改 received_at。
    if let Ok(existing) = read_meta(&meta_path)
        && existing.sha256 == sha256
        && existing.bytes == bytes_len
        && data_path.is_file()
    {
        log::info!(
            "event=AtlasSnapshotUnchanged tenant={tenant} kind={kind} sha256={sha256} bytes={bytes_len}"
        );
        return Json(json!({
            "tenant": tenant,
            "kind": kind,
            "sha256": sha256,
            "bytes": bytes_len,
            "content_type": existing.content_type,
            "received_at": existing.received_at,
            "changed": false,
        }))
        .into_response();
    }

    if let Err(err) = write_atomic(&data_path, &body) {
        return ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::ATLAS_SNAPSHOT_STORE_FAILED,
            "failed to store atlas snapshot",
            format!("write {}: {err}", data_path.display()),
        )
        .into_response();
    }

    let received_at = chrono::Utc::now().to_rfc3339();
    let meta = SnapshotMeta {
        tenant: tenant.clone(),
        kind: kind.clone(),
        sha256: sha256.clone(),
        bytes: bytes_len,
        content_type: content_type.clone(),
        received_at: received_at.clone(),
    };
    let meta_bytes = match serde_json::to_vec_pretty(&meta) {
        Ok(bytes) => bytes,
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::ATLAS_SNAPSHOT_STORE_FAILED,
                "failed to encode atlas snapshot metadata",
                err,
            )
            .into_response();
        }
    };
    if let Err(err) = write_atomic(&meta_path, &meta_bytes) {
        return ApiError::internal_with(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::ATLAS_SNAPSHOT_STORE_FAILED,
            "failed to store atlas snapshot metadata",
            format!("write {}: {err}", meta_path.display()),
        )
        .into_response();
    }

    log::info!(
        "event=AtlasSnapshotStored tenant={tenant} kind={kind} sha256={sha256} bytes={bytes_len}"
    );
    Json(json!({
        "tenant": tenant,
        "kind": kind,
        "sha256": sha256,
        "bytes": bytes_len,
        "content_type": content_type,
        "received_at": received_at,
        "changed": true,
    }))
    .into_response()
}

/// `GET /api/v1/open/atlas/snapshots/{kind}?tenant=<cust_id>`
pub async fn get_atlas_snapshot(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    AxumPath(kind): AxumPath<String>,
    ApiQuery(query): ApiQuery<AtlasSnapshotQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_atlas_data_bearer(&state, &headers, &client_key) {
        return response;
    }

    let tenant = match require_safe_segment(query.tenant.as_deref(), "tenant") {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::ATLAS_SNAPSHOT_TENANT_INVALID, message)
                .into_response();
        }
    };
    let kind = match require_safe_segment(Some(&kind), "kind") {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::ATLAS_SNAPSHOT_KIND_INVALID, message)
                .into_response();
        }
    };

    snapshot_response(&state.config.artifact_dir, &tenant, &kind, &headers)
}

/// `GET /api/v1/gateway/atlas/snapshots/{kind}?gateway_id=<gateway_id>`
///
/// 网关面（mTLS，调用方是本机 gwlinkd）。租户不来自查询参数，而是中心绑定表里
/// 这台网关的 `customer_id`（与 Atlas 推送时的 `tenant` 同一 ID 空间）。
pub async fn get_gateway_atlas_snapshot(
    State(state): State<ApiState>,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    AxumPath(kind): AxumPath<String>,
    ApiQuery(query): ApiQuery<GatewayAtlasSnapshotQuery>,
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

    let kind = match require_safe_segment(Some(&kind), "kind") {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::ATLAS_SNAPSHOT_KIND_INVALID, message)
                .into_response();
        }
    };

    let binding = match state.store.get_customer_binding(&query.gateway_id).await {
        Ok(Some(binding)) => binding,
        Ok(None) => {
            return ApiError::not_found(
                codes::GATEWAY_BINDING_NOT_FOUND,
                format!("gateway {} has no customer binding", query.gateway_id),
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::GATEWAY_STORE_UNAVAILABLE,
                "failed to load gateway binding",
                err.display_chain(),
            )
            .into_response();
        }
    };
    let tenant = match require_safe_segment(Some(&binding.customer_id), "tenant") {
        Ok(value) => value,
        Err(message) => {
            log::warn!(
                "event=AtlasSnapshotUnsafeTenant gateway_id={} customer_id={} reason={message}",
                query.gateway_id,
                binding.customer_id,
            );
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::ATLAS_SNAPSHOT_STORE_FAILED,
                "gateway customer binding has an unsafe tenant id",
                message,
            )
            .into_response();
        }
    };

    snapshot_response(&state.config.artifact_dir, &tenant, &kind, &headers)
}

/// `GET /api/v1/admin/external-addresses?tenant=<cust_id>`
///
/// 客户外部地址快照的只读解析视图（不挂在 `exposure` 命名下；不限于暴露面调查）。
/// 快照缺失 / 解析失败 / schema 不符返回空列表 + warning/error，不 500。
pub async fn admin_get_external_addresses(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    ApiQuery(query): ApiQuery<AdminExternalAddressesQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = super::admin_auth::require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }

    let tenant = match require_safe_segment(query.tenant.as_deref(), "tenant") {
        Ok(value) => value,
        Err(message) => {
            return ApiError::bad_request(codes::ATLAS_SNAPSHOT_TENANT_INVALID, message)
                .into_response();
        }
    };
    let view = crate::infra::external_addresses::load_external_addresses_snapshot(
        &state.config.artifact_dir,
        &tenant,
    );
    Json(json!({
        "tenant": tenant,
        "received_at": view.received_at,
        "observed_at": view.observed_at,
        "addresses": view.addresses,
        "warnings": view.warnings,
        "errors": view.errors,
    }))
    .into_response()
}

fn snapshot_response(
    artifact_dir: &Path,
    tenant: &str,
    kind: &str,
    request_headers: &HeaderMap,
) -> Response {
    let (data_path, meta_path) = snapshot_paths(artifact_dir, tenant, kind);
    let bytes = match fs::read(&data_path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return ApiError::not_found(
                codes::ATLAS_SNAPSHOT_NOT_FOUND,
                "no atlas snapshot stored for this tenant/kind",
            )
            .into_response();
        }
        Err(err) => {
            return ApiError::internal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::ATLAS_SNAPSHOT_STORE_FAILED,
                "failed to read atlas snapshot",
                format!("read {}: {err}", data_path.display()),
            )
            .into_response();
        }
    };

    let meta = read_meta(&meta_path).ok();
    let sha256 = sha256_hex_bytes(&bytes);
    let etag = format!("\"{sha256}\"");
    if if_none_match(request_headers, &sha256) {
        let mut response = Response::new(axum::body::Body::empty());
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        if let Ok(value) = HeaderValue::from_str(&etag) {
            response.headers_mut().insert(header::ETAG, value);
        }
        return response;
    }

    let content_type = meta
        .as_ref()
        .map(|meta| meta.content_type.as_str())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("application/json");
    let mut response = Response::new(axum::body::Body::from(bytes));
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&etag) {
        headers.insert(header::ETAG, value);
    }
    if let Some(received_at) = meta.as_ref().map(|meta| meta.received_at.as_str())
        && let Ok(value) = HeaderValue::from_str(received_at)
    {
        headers.insert("x-received-at", value);
    }
    response
}

/// 路由注册时给 PUT 单独放宽 body 上限（全局默认 2 MiB 不够）。
pub fn snapshot_body_limit() -> DefaultBodyLimit {
    DefaultBodyLimit::max(MAX_SNAPSHOT_BYTES)
}

fn snapshot_paths(artifact_dir: &Path, tenant: &str, kind: &str) -> (PathBuf, PathBuf) {
    let dir = artifact_dir.join(SNAPSHOT_SUBDIR).join(tenant);
    (
        dir.join(format!("{kind}.snapshot")),
        dir.join(format!("{kind}.meta.json")),
    )
}

fn require_safe_segment(value: Option<&str>, label: &str) -> Result<String, String> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Err(format!("{label} is required"));
    };
    if !is_safe_segment(value) {
        return Err(format!(
            "{label} must be 1..={MAX_SEGMENT_LEN} ascii letters/digits/./_/- and must not start with a dot"
        ));
    }
    Ok(value.to_string())
}

/// 只允许单层路径段：不能包含 `/`、`\`、空白，且不能以 `.` 开头（挡掉 `..` 与隐藏文件）。
fn is_safe_segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_SEGMENT_LEN
        && !value.starts_with('.')
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn content_type_from_headers(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(MAX_CONTENT_TYPE_LEN).collect())
        .unwrap_or_else(|| "application/json".to_string())
}

fn read_meta(path: &Path) -> std::io::Result<SnapshotMeta> {
    let text = fs::read_to_string(path)?;
    serde_json::from_str(&text)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

/// 同目录临时文件 → fsync → rename：读方永远看不到半文件。
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("snapshot");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{name}.tmp.{}.{nanos}", std::process::id()));
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn if_none_match(headers: &HeaderMap, sha256: &str) -> bool {
    let Some(raw) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    raw.split(',').any(|part| {
        let candidate = part.trim().trim_start_matches("W/").trim();
        candidate == "*" || candidate.trim_matches('"') == sha256
    })
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::super::{ApiState, router_for};
    use super::*;
    use crate::config::{CenterConfig, GatewayCredentialSeed, WparseProxyConfig};
    use crate::credentials::CredentialVerifier;
    use crate::infra::{FileStore, LocalArtifactStore, Store, release_job_queue, sha256_hex};

    const GATEWAY_FINGERPRINT: &str =
        "abababababababababababababababababababababababababababababababab";

    fn gateway_identity(gateway_id: &str) -> VerifiedGatewayIdentity {
        VerifiedGatewayIdentity {
            gateway_id: gateway_id.to_string(),
            fingerprint_sha256: GATEWAY_FINGERPRINT.to_string(),
            serial_hex: "01".to_string(),
            not_before: "2026-01-01T00:00:00+00:00".to_string(),
            not_after: "2099-01-01T00:00:00+00:00".to_string(),
        }
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("wist-center-atlas-data-{tag}-{nanos}"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn state(dir: &std::path::Path, credentials: Option<Arc<wist_cred_peer::Peer>>) -> ApiState {
        let store = FileStore::new(dir.join("store.json"));
        store
            .seed(&[GatewayCredentialSeed {
                gateway_id: "gw-001".to_string(),
                token: "tok-a".to_string(),
                expires_at: None,
            }])
            .expect("seed");
        store
            .update_gateway_credential(
                "gw-001",
                GATEWAY_FINGERPRINT,
                Some("2099-01-01T00:00:00+00:00".to_string()),
            )
            .expect("credential fingerprint");
        let store: Arc<dyn Store> = Arc::new(store);
        let artifacts = dir.join("artifacts");
        let artifact_store: Arc<dyn crate::infra::ArtifactStore> = Arc::new(
            LocalArtifactStore::new(artifacts.clone(), "http://127.0.0.1:3100"),
        );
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
                store_path: dir.join("store.json"),
                server_cert_path: None,
                server_key_path: None,
                gateway_credentials: Vec::new(),
                admin_token_hash: Some(sha256_hex("admin-tok")),
                database_url: None,
                victoriametrics_url: None,
                public_url: "http://127.0.0.1:3100".to_string(),
                gateway_image: "wist-gateway:latest".to_string(),
                gateway_project_repo: "https://example.test/gateway.git".to_string(),
                artifact_dir: artifacts,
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
                credentials: Default::default(),
                log: Default::default(),
            },
            store,
            artifact_store,
            gateway_ca: Arc::new(
                crate::infra::gateway_ca::GatewayCa::generate("Wist Test Gateway CA")
                    .expect("gateway ca")
                    .0,
            ),
            proxy: None,
            rate_limits: Arc::new(Mutex::new(
                super::super::rate_limit::RateLimitState::default(),
            )),
            jobs,
            credentials: credentials.map(CredentialVerifier::new),
        }
    }

    fn empty_peer(tag: &str) -> Arc<wist_cred_peer::Peer> {
        let config =
            wist_cred_peer::Config::new("wist-center", temp_dir(tag).join("credentials.json"))
                .allow_issuer("wist-cred")
                .known_roles(["admin", "read", "api"]);
        wist_cred_peer::Peer::open(config).expect("open peer")
    }

    fn identity() -> wist_pki::PeerIdentity {
        wist_pki::PeerIdentity {
            id: "wist-cred".to_string(),
            uri: None,
            cn: Some("wist-cred".to_string()),
            fingerprint_sha256: "00".repeat(32),
            serial_hex: "01".to_string(),
            not_before: "2026-01-01T00:00:00Z".to_string(),
            not_after: "2027-01-01T00:00:00Z".to_string(),
        }
    }

    async fn register(
        peer: &Arc<wist_cred_peer::Peer>,
        token: &str,
        subject: &str,
        roles: &[&str],
    ) {
        let now = chrono::Utc::now().timestamp();
        let entry = wist_auth::credential::CredentialEntry {
            credential_id: format!("cred-{subject}"),
            digest: format!("sha256:{}", wist_auth::sha256_hex(token)),
            subject: subject.to_string(),
            roles: roles.iter().map(|role| role.to_string()).collect(),
            resources: Default::default(),
            audience: "wist-center".to_string(),
            issued_at: now,
            expires_at: now + 3600,
            revision: 1,
            revoked_at: None,
            signature_algorithm: None,
            signature: None,
        };
        let mut request = Request::builder()
            .method("POST")
            .uri(wist_cred_peer::DEFAULT_BASE_PATH)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&entry).expect("json")))
            .expect("request");
        request.extensions_mut().insert(identity());
        let response = peer.router().oneshot(request).await.expect("register");
        assert_eq!(response.status(), StatusCode::OK);
    }

    async fn send(
        state: ApiState,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        body: Option<&[u8]>,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut builder = Request::builder().method(method).uri(path);
        if let Some(token) = bearer {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        let body = body
            .map(|bytes| Body::from(bytes.to_vec()))
            .unwrap_or_else(Body::empty);
        let response = router_for(state)
            .oneshot(builder.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }

    #[tokio::test]
    async fn put_then_get_round_trips_and_is_idempotent() {
        let dir = temp_dir("round-trip");
        let state = state(&dir, None);
        let payload = br#"{"status":"ok","data":{"units":[{"id":"u1","addrs":["10.0.0.1"]}]}}"#;
        let path = "/api/v1/open/atlas/snapshots/secure-access-units?tenant=c-a";

        let (status, _, body) = send(
            state.clone(),
            "PUT",
            path,
            Some("admin-tok"),
            Some(payload),
            &[("content-type", "application/json")],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["changed"], true);
        assert_eq!(json["tenant"], "c-a");
        assert_eq!(json["kind"], "secure-access-units");
        let sha = json["sha256"].as_str().expect("sha").to_string();
        assert_eq!(sha, sha256_hex_bytes(payload));

        let (status, _, body) = send(
            state.clone(),
            "PUT",
            path,
            Some("admin-tok"),
            Some(payload),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["changed"], false, "same bytes should be a no-op");

        let (status, headers, body) =
            send(state.clone(), "GET", path, Some("admin-tok"), None, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, payload);
        assert_eq!(
            headers[header::ETAG].to_str().expect("etag"),
            format!("\"{sha}\"")
        );

        let (status, _, body) = send(
            state,
            "GET",
            path,
            Some("admin-tok"),
            None,
            &[("if-none-match", &format!("\"{sha}\""))],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_MODIFIED,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert!(body.is_empty());
    }

    async fn send_gateway(
        state: ApiState,
        path: &str,
        gateway_id: &str,
        if_none_match_value: Option<&str>,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut builder = Request::builder().method("GET").uri(path);
        if let Some(value) = if_none_match_value {
            builder = builder.header("if-none-match", value);
        }
        let mut request = builder.body(Body::empty()).expect("request");
        request
            .extensions_mut()
            .insert(gateway_identity(gateway_id));
        let response = router_for(state).oneshot(request).await.expect("response");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        (status, headers, bytes)
    }

    #[tokio::test]
    async fn gateway_face_serves_snapshot_for_its_bound_customer() {
        let dir = temp_dir("gateway");
        let state = state(&dir, None);
        let payload = br#"{"status":"ok","data":{"units":[]}}"#;
        let push_path = "/api/v1/open/atlas/snapshots/secure-access-units?tenant=tenant-acme";
        let (status, _, body) = send(
            state.clone(),
            "PUT",
            push_path,
            Some("admin-tok"),
            Some(payload),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));

        let gw_path = "/api/v1/gateway/atlas/snapshots/secure-access-units?gateway_id=gw-001";
        // 未绑定客户 → 明确 404，不猜测租户。
        let (status, _, body) = send_gateway(state.clone(), gw_path, "gw-001", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], codes::GATEWAY_BINDING_NOT_FOUND);

        state
            .store
            .bind_gateway_customer("gw-001", "tenant-acme", 100, "test")
            .await
            .expect("bind");

        let (status, headers, bytes) = send_gateway(state.clone(), gw_path, "gw-001", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(bytes, payload);
        let etag = headers[header::ETAG].to_str().expect("etag").to_string();
        assert_eq!(etag, format!("\"{}\"", sha256_hex_bytes(payload)));

        let (status, _, bytes) = send_gateway(state, gw_path, "gw-001", Some(&etag)).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn gateway_face_rejects_a_certificate_for_another_gateway() {
        let dir = temp_dir("gateway-mismatch");
        let state = state(&dir, None);
        let path = "/api/v1/gateway/atlas/snapshots/secure-access-units?gateway_id=gw-001";
        let (status, _, body) = send_gateway(state, path, "gw-999", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], codes::CERTIFICATE_MISMATCH);
    }

    #[tokio::test]
    async fn get_missing_snapshot_is_404_envelope() {
        let dir = temp_dir("missing");
        let state = state(&dir, None);
        let (status, _, body) = send(
            state,
            "GET",
            "/api/v1/open/atlas/snapshots/secure-access-units?tenant=c-a",
            Some("admin-tok"),
            None,
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], codes::ATLAS_SNAPSHOT_NOT_FOUND);
    }

    #[tokio::test]
    async fn invalid_tenant_and_kind_are_rejected() {
        let dir = temp_dir("invalid");
        let state = state(&dir, None);
        let (status, _, body) = send(
            state.clone(),
            "PUT",
            "/api/v1/open/atlas/snapshots/secure-access-units",
            Some("admin-tok"),
            Some(b"{}"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], codes::ATLAS_SNAPSHOT_TENANT_INVALID);

        let (status, _, body) = send(
            state.clone(),
            "PUT",
            "/api/v1/open/atlas/snapshots/..?tenant=c-a",
            Some("admin-tok"),
            Some(b"{}"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], codes::ATLAS_SNAPSHOT_KIND_INVALID);

        let (status, _, _) = send(
            state,
            "PUT",
            "/api/v1/open/atlas/snapshots/secure-access-units?tenant=../c-a",
            Some("admin-tok"),
            Some(b"{}"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn auth_accepts_admin_or_api_bearer_and_rejects_others() {
        let dir = temp_dir("auth");
        let peer = empty_peer("auth-peer");
        register(&peer, "wcr-admin-token", "ops", &["admin"]).await;
        register(&peer, "wcr-api-token", "atlas", &["api"]).await;
        register(&peer, "wcr-read-token", "viewer", &["read"]).await;
        let state = state(&dir, Some(peer));
        let path = "/api/v1/open/atlas/snapshots/secure-access-units?tenant=c-a";

        for token in ["wcr-admin-token", "wcr-api-token"] {
            let (status, _, body) = send(
                state.clone(),
                "PUT",
                path,
                Some(token),
                Some(b"{\"ok\":true}"),
                &[],
            )
            .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "{token}: {}",
                String::from_utf8_lossy(&body)
            );
        }

        let (status, _, body) = send(
            state.clone(),
            "PUT",
            path,
            Some("wcr-read-token"),
            Some(b"{\"ok\":true}"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], codes::ATLAS_DATA_ROLE_REQUIRED);

        let (status, _, body) = send(state.clone(), "PUT", path, None, Some(b"{}"), &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(
            json["error"]["code"],
            codes::MISSING_ATLAS_DATA_BEARER_TOKEN
        );

        let (status, _, body) =
            send(state, "PUT", path, Some("wcr-unknown"), Some(b"{}"), &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["error"]["code"], codes::ADMIN_CREDENTIAL_UNKNOWN);
    }

    #[tokio::test]
    async fn snapshot_is_stored_under_artifact_dir_and_keeps_content_type() {
        let dir = temp_dir("files");
        let state = state(&dir, None);
        let path = "/api/v1/open/atlas/snapshots/ztna-asset-model?tenant=c-a";
        let (status, _, _) = send(
            state.clone(),
            "PUT",
            path,
            Some("admin-tok"),
            Some(b"{\"v\":1}"),
            &[("content-type", "application/vnd.wist.snapshot+json")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let data = dir
            .join("artifacts")
            .join("atlas-snapshots")
            .join("c-a")
            .join("ztna-asset-model.snapshot");
        let meta = dir
            .join("artifacts")
            .join("atlas-snapshots")
            .join("c-a")
            .join("ztna-asset-model.meta.json");
        assert_eq!(std::fs::read(&data).expect("snapshot file"), b"{\"v\":1}");
        assert!(meta.is_file(), "meta sidecar should be written");
        let (status, headers, _) = send(state, "GET", path, Some("admin-tok"), None, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers[header::CONTENT_TYPE]
                .to_str()
                .expect("content type"),
            "application/vnd.wist.snapshot+json"
        );
    }

    #[test]
    fn safe_segments_reject_traversal_and_hidden_names() {
        assert!(is_safe_segment("secure-access-units"));
        assert!(is_safe_segment("c-a_1.0"));
        assert!(!is_safe_segment(""));
        assert!(!is_safe_segment(".."));
        assert!(!is_safe_segment("../c-a"));
        assert!(!is_safe_segment("a/b"));
        assert!(!is_safe_segment(".hidden"));
        assert!(!is_safe_segment("has space"));
    }

    #[tokio::test]
    async fn admin_customers_lists_bindings_and_snapshot_tenants_with_external_ips() {
        let dir = temp_dir("customers");
        let state = state(&dir, None);
        state
            .store
            .bind_gateway_customer("gw-001", "cust-bound", 100, "test")
            .await
            .expect("bind customer");
        let snapshots = state.config.artifact_dir.join("atlas-snapshots");
        let snap_dir = snapshots.join("cust-snap");
        std::fs::create_dir_all(&snap_dir).expect("snap dir");
        std::fs::write(
            snap_dir.join("external-addresses.snapshot"),
            br#"{"schema":"wist.external_addresses/v1","observed_at":"2026-12-28T07:00:00Z","addresses":[{"ip":"203.0.113.10","family":"v4","kind":"eip","sharing":"dedicated","external_ref":"eip-1","port_hints":[443]}]}"#,
        )
        .expect("snapshot");
        std::fs::write(
            snap_dir.join("external-addresses.meta.json"),
            br#"{"tenant":"cust-snap","kind":"external-addresses","received_at":"2026-12-28T07:01:00Z"}"#,
        )
        .expect("meta");
        let empty_dir = snapshots.join("cust-empty");
        std::fs::create_dir_all(&empty_dir).expect("empty dir");
        std::fs::write(empty_dir.join("ztna-asset-model.snapshot"), b"{}").expect("other");

        let (status, _, body) = send(
            state.clone(),
            "GET",
            "/api/v1/admin/customers",
            Some("admin-tok"),
            None,
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        let customers = json["customers"].as_array().expect("customers");
        let ids: Vec<&str> = customers
            .iter()
            .map(|customer| customer["tenant_id"].as_str().expect("tenant"))
            .collect();
        assert_eq!(ids, vec!["cust-bound", "cust-empty", "cust-snap"]);

        let bound = customers
            .iter()
            .find(|customer| customer["tenant_id"] == "cust-bound")
            .expect("bound");
        assert_eq!(bound["gateway_ids"], serde_json::json!(["gw-001"]));
        assert_eq!(bound["external_addresses"], serde_json::json!([]));
        assert!(bound["external_addresses_observed_at"].is_null());

        let empty = customers
            .iter()
            .find(|customer| customer["tenant_id"] == "cust-empty")
            .expect("empty");
        assert_eq!(empty["external_addresses"], serde_json::json!([]));
        assert_eq!(empty["warnings"], serde_json::json!([]));

        let snap = customers
            .iter()
            .find(|customer| customer["tenant_id"] == "cust-snap")
            .expect("snap");
        assert_eq!(
            snap["external_addresses_received_at"],
            "2026-12-28T07:01:00Z"
        );
        assert_eq!(
            snap["external_addresses_observed_at"],
            "2026-12-28T07:00:00Z"
        );
        assert_eq!(snap["external_addresses"][0]["ip"], "203.0.113.10");
        assert_eq!(snap["errors"], serde_json::json!([]));

        let (status, _, _) = send(state, "GET", "/api/v1/admin/customers", None, None, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn admin_external_addresses_returns_parsed_snapshot_and_degrades_when_missing() {
        let dir = temp_dir("external-addresses");
        let state = state(&dir, None);
        let admin_path = "/api/v1/admin/external-addresses?tenant=c-a";

        // 快照缺失：空列表 + warning，不 500。
        let (status, _, body) = send(
            state.clone(),
            "GET",
            admin_path,
            Some("admin-tok"),
            None,
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["tenant"], "c-a");
        assert_eq!(json["addresses"], serde_json::json!([]));
        assert_eq!(json["warnings"].as_array().unwrap().len(), 1);

        // 推入快照后返回解析结果与 received_at / observed_at。
        let snapshot = br#"{"schema":"wist.external_addresses/v1","observed_at":"2026-12-28T07:00:00Z","addresses":[{"ip":"203.0.113.10","family":"v4","kind":"eip","sharing":"dedicated","port_hints":[443,80]}]}"#;
        let put_path = "/api/v1/open/atlas/snapshots/external-addresses?tenant=c-a";
        let (status, _, _) = send(
            state.clone(),
            "PUT",
            put_path,
            Some("admin-tok"),
            Some(snapshot),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, body) = send(
            state.clone(),
            "GET",
            admin_path,
            Some("admin-tok"),
            None,
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["observed_at"], "2026-12-28T07:00:00Z");
        assert!(json["received_at"].is_string());
        assert_eq!(json["addresses"][0]["ip"], "203.0.113.10");
        assert_eq!(
            json["addresses"][0]["port_hints"],
            serde_json::json!([80, 443])
        );
        assert_eq!(json["warnings"], serde_json::json!([]));
        assert_eq!(json["errors"], serde_json::json!([]));

        // 坏 JSON 快照：仍 200，空列表 + errors（不阻断调查）。
        let (status, _, _) = send(
            state.clone(),
            "PUT",
            put_path,
            Some("admin-tok"),
            Some(b"not-json"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, body) = send(
            state.clone(),
            "GET",
            admin_path,
            Some("admin-tok"),
            None,
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(json["addresses"], serde_json::json!([]));
        assert_eq!(json["errors"].as_array().unwrap().len(), 1);
        assert!(json["observed_at"].is_null());

        // 未带 tenant / 缺令牌。
        let (status, _, _) = send(
            state.clone(),
            "GET",
            "/api/v1/admin/external-addresses",
            Some("admin-tok"),
            None,
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, _) = send(state, "GET", admin_path, None, None, &[]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}
