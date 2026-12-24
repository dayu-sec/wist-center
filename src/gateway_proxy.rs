//! 网关控制台代理（经 gwlinkd 的出站长轮询隧道）。
//!
//! 链路：管理面（center admin + `x-wist-gateway-token` 维护码）
//!   → 共享存储队列（PgStore 落表 / FileStore 落快照）→ gwlinkd `GET /api/v1/gateway/proxy-requests`
//!   （mTLS 长轮询）→ gwlinkd 回环调 gateway-api →
//!   `POST /api/v1/gateway/proxy-requests/{id}/result`。
//!
//! 队列放在 Store 里而不是进程内存：center 多实例 / 滚动发布时，管理面入队与 gwlinkd 轮询
//! 落到不同实例也能拿到同一条请求；行在 `PENDING_TTL_SECONDS` 后过期清理。

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// 每个网关排队可容纳的代理请求上限。
pub const MAX_PENDING_PER_GATEWAY: usize = 64;
/// 每个网关排队请求的**字节预算**（请求体 base64 后按实际内存估算）。
/// 单条请求体上限 32MiB（base64 约 43MiB），这里允许一条大请求 + 若干小请求。
pub const MAX_PENDING_BYTES_PER_GATEWAY: usize = 64 * 1024 * 1024;
/// 全中心（所有网关合计）排队请求的字节预算，防多网关叠加占满内存。
pub const MAX_PENDING_BYTES_TOTAL: usize = 256 * 1024 * 1024;
/// 管理面等待网关回执的最长时间（超时 504）。
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// gwlinkd 长轮询挂起时长（中心持有一段连接，有请求立刻回）。
pub const LONG_POLL_WAIT: Duration = Duration::from_secs(25);
/// 排队 / 等待槽超过这个时长视作失联（调用方早已超时）。
pub const PENDING_TTL_SECONDS: i64 = 60;

/// 管理面 → gwlinkd 的代理请求（body 用 base64，支持任意二进制）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyRequest {
    pub id: String,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
}

/// gwlinkd → 管理面的代理结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
    #[serde(default)]
    pub error: Option<String>,
}

/// 队列配额（store 侧入队时校验）。
#[derive(Debug, Clone, Copy)]
pub struct ProxyLimits {
    pub max_count_per_gateway: usize,
    pub max_bytes_per_gateway: usize,
    pub max_bytes_total: usize,
}

impl Default for ProxyLimits {
    fn default() -> Self {
        Self {
            max_count_per_gateway: MAX_PENDING_PER_GATEWAY,
            max_bytes_per_gateway: MAX_PENDING_BYTES_PER_GATEWAY,
            max_bytes_total: MAX_PENDING_BYTES_TOTAL,
        }
    }
}

/// 单条请求的近似内存占用（base64 body + path/headers/固定开销）。
pub fn request_wire_size(request: &ProxyRequest) -> usize {
    let headers: usize = request
        .headers
        .iter()
        .map(|(name, value)| name.len() + value.len())
        .sum();
    request.body_b64.len() + request.path.len() + request.method.len() + headers + 128
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::{CenterStoreSnapshot, FileStore, Store, StoredProxyRequest};
    use std::sync::Arc;

    fn request(id: &str) -> ProxyRequest {
        ProxyRequest {
            id: id.to_string(),
            method: "GET".to_string(),
            path: "/api/v1/admin/agents".to_string(),
            headers: BTreeMap::new(),
            body_b64: String::new(),
        }
    }

    fn response(status: u16) -> ProxyResponse {
        ProxyResponse {
            status,
            headers: BTreeMap::new(),
            body_b64: String::new(),
            error: None,
        }
    }

    #[tokio::test]
    async fn file_store_proxy_queue_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "wist-center-proxy-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let store: Arc<dyn Store> = Arc::new(FileStore::new(dir.join("store.json")));
        let mut req = request("req-1");
        req.headers
            .insert("authorization".to_string(), "Bearer wmg_secret".to_string());

        store
            .enqueue_proxy_request(
                "gw-1",
                &req,
                request_wire_size(&req),
                ProxyLimits::default(),
            )
            .await
            .expect("enqueue");
        let leased = store
            .lease_proxy_request("gw-1")
            .await
            .expect("lease")
            .expect("queued request");
        assert_eq!(leased.id, "req-1");
        assert_eq!(
            leased.headers.get("authorization").map(String::as_str),
            Some("Bearer wmg_secret")
        );
        // 租出后存储里的请求体已脱敏（不长期留存维护码）。
        let stored = FileStore::new(dir.join("store.json")).load().expect("load");
        assert_eq!(stored.proxy_requests.len(), 1);
        assert_eq!(stored.proxy_requests[0].request.id, "req-1");
        assert!(stored.proxy_requests[0].request.headers.is_empty());
        assert!(stored.proxy_requests[0].request.body_b64.is_empty());
        // 已租出的请求不会被再次租出去。
        assert!(
            store
                .lease_proxy_request("gw-1")
                .await
                .expect("lease")
                .is_none()
        );
        assert!(
            store
                .poll_proxy_response("req-1", "gw-1")
                .await
                .expect("poll")
                .is_none()
        );
        assert!(
            !store
                .complete_proxy_request("req-1", "gw-other", &response(200))
                .await
                .expect("complete wrong gateway")
        );
        assert!(
            store
                .complete_proxy_request("req-1", "gw-1", &response(201))
                .await
                .expect("complete")
        );
        let got = store
            .poll_proxy_response("req-1", "gw-1")
            .await
            .expect("poll")
            .expect("response");
        assert_eq!(got.status, 201);
        // 响应只读一次：读完即删行，不把响应体留在共享存储里。
        assert!(
            FileStore::new(dir.join("store.json"))
                .load()
                .expect("load")
                .proxy_requests
                .is_empty()
        );
        assert!(
            store
                .poll_proxy_response("req-1", "gw-1")
                .await
                .expect("second poll")
                .is_none()
        );

        // cancel 清掉排队请求。
        let req2 = request("req-2");
        store
            .enqueue_proxy_request(
                "gw-1",
                &req2,
                request_wire_size(&req2),
                ProxyLimits::default(),
            )
            .await
            .expect("enqueue 2");
        store.cancel_proxy_request("req-2").await.expect("cancel");
        assert!(
            store
                .lease_proxy_request("gw-1")
                .await
                .expect("lease")
                .is_none()
        );
    }

    #[tokio::test]
    async fn file_store_proxy_queue_enforces_limits() {
        let dir = std::env::temp_dir().join(format!(
            "wist-center-proxy-limit-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let store: Arc<dyn Store> = Arc::new(FileStore::new(dir.join("store.json")));
        let limits = ProxyLimits {
            max_count_per_gateway: 1,
            max_bytes_per_gateway: 200,
            max_bytes_total: 300,
        };
        let req1 = request("req-1");
        store
            .enqueue_proxy_request("gw-1", &req1, request_wire_size(&req1), limits)
            .await
            .expect("first");
        let req2 = request("req-2");
        assert!(
            store
                .enqueue_proxy_request("gw-1", &req2, request_wire_size(&req2), limits)
                .await
                .is_err()
        );
        // 另一网关超全量字节预算（单条 ~152B，两条 >300B）。
        let req3 = request("req-3");
        assert!(
            store
                .enqueue_proxy_request("gw-2", &req3, request_wire_size(&req3), limits)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn file_store_proxy_queue_expires_stale_requests() {
        let dir = std::env::temp_dir().join(format!(
            "wist-center-proxy-ttl-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let store = FileStore::new(dir.join("store.json"));
        let stale = request("req-stale");
        let now = chrono::Utc::now().timestamp();
        let snapshot = CenterStoreSnapshot {
            proxy_requests: vec![StoredProxyRequest {
                gateway_id: "gw-1".to_string(),
                bytes: request_wire_size(&stale),
                request: stale,
                created_at: now - PENDING_TTL_SECONDS - 5,
                leased_at: None,
                response: None,
            }],
            ..Default::default()
        };
        store.save(&snapshot).expect("save stale snapshot");

        // 过期请求不会被租出，并在这次 update 里被清掉。
        assert!(
            store
                .lease_proxy_request("gw-1")
                .expect("lease stale")
                .is_none()
        );
        assert!(store.load().expect("load").proxy_requests.is_empty());
    }

    #[tokio::test]
    async fn file_store_proxy_queue_isolates_gateways_and_frees_quota() {
        let dir = std::env::temp_dir().join(format!(
            "wist-center-proxy-quota-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let store: Arc<dyn Store> = Arc::new(FileStore::new(dir.join("store.json")));
        let limits = ProxyLimits {
            max_count_per_gateway: 1,
            max_bytes_per_gateway: 1024,
            max_bytes_total: 1024,
        };

        let req1 = request("req-1");
        store
            .enqueue_proxy_request("gw-1", &req1, request_wire_size(&req1), limits)
            .await
            .expect("gw-1 enqueue");
        // 网关 A 满了不影响网关 B。
        let req2 = request("req-2");
        store
            .enqueue_proxy_request("gw-2", &req2, request_wire_size(&req2), limits)
            .await
            .expect("gw-2 enqueue");
        assert_eq!(
            store
                .lease_proxy_request("gw-1")
                .await
                .expect("lease")
                .expect("leased")
                .id,
            "req-1"
        );
        assert_eq!(
            store
                .lease_proxy_request("gw-2")
                .await
                .expect("lease")
                .expect("leased")
                .id,
            "req-2"
        );
        // 响应只对所属网关可见；错网关 complete 失败。
        assert!(
            store
                .poll_proxy_response("req-1", "gw-2")
                .await
                .expect("wrong gw poll")
                .is_none()
        );
        assert!(
            !store
                .complete_proxy_request("req-1", "gw-2", &response(200))
                .await
                .expect("wrong gw complete")
        );
        assert!(
            store
                .complete_proxy_request("req-1", "gw-1", &response(200))
                .await
                .expect("complete")
        );
        // 重复回填 → false。
        assert!(
            !store
                .complete_proxy_request("req-1", "gw-1", &response(500))
                .await
                .expect("duplicate complete")
        );
        // 回填后配额释放：可再入队同一网关。
        let req3 = request("req-3");
        store
            .enqueue_proxy_request("gw-1", &req3, request_wire_size(&req3), limits)
            .await
            .expect("quota freed after complete");
        // cancel 也能释放配额。
        store.cancel_proxy_request("req-3").await.expect("cancel");
        let req4 = request("req-4");
        store
            .enqueue_proxy_request("gw-1", &req4, request_wire_size(&req4), limits)
            .await
            .expect("quota freed after cancel");
        // 重复 id 入队 → 冲突。
        assert!(
            store
                .enqueue_proxy_request("gw-2", &req4, request_wire_size(&req4), limits)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn file_store_proxy_queue_global_bytes_limit_spans_gateways() {
        let dir = std::env::temp_dir().join(format!(
            "wist-center-proxy-global-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let store: Arc<dyn Store> = Arc::new(FileStore::new(dir.join("store.json")));
        let req1 = request("req-1");
        let one = request_wire_size(&req1);
        let limits = ProxyLimits {
            max_count_per_gateway: 10,
            max_bytes_per_gateway: 10_000,
            max_bytes_total: one * 2 - 1,
        };
        store
            .enqueue_proxy_request("gw-1", &req1, one, limits)
            .await
            .expect("first within global budget");
        let req2 = request("req-2");
        assert!(
            store
                .enqueue_proxy_request("gw-2", &req2, one, limits)
                .await
                .is_err()
        );
    }
}
