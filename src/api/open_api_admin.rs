//! 开放面的**自述**：探活 + OpenAPI 3.1 清单 + 「拿一把 token 真调一次」。
//!
//! 三个入口：
//!
//! | 入口 | 鉴权 | 用途 |
//! |---|---|---|
//! | `GET /api/v1/open/openapi.json` | 无 | 第三方生成客户端 / 核对参数 |
//! | `GET /api/v1/admin/open-api` | admin token | 控制台「接口可用性」页（探活 + spec） |
//! | `POST /api/v1/admin/open-api/exe` | admin token | 控制台「执行」：拿第三方令牌**回环**调一次，把真实返回体回给页面 |
//!
//! spec 只有这一份：页面读它，第三方也读它，不维护第二份路径表。
//!
//! 「执行」为什么在中心而不是浏览器：开放面绑内网 IP + 独立端口（3104），员工电脑
//! 根本连不到，而中心自己一定连得到本机 listener。它**只收令牌、不收 URL / 方法** ——
//! 调哪几条由本文件写死，否则管理面就成了“能替任何人打任意路径”的通用代理（那是真的洞）。

use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    ApiState, PeerConnectInfo, admin_auth::require_admin_bearer, codes, error::ApiError,
    extract::ApiJson, rate_limit,
};

/// 开放面接受的角色（与 `open_auth` 同口径）：`api` 是主名，`investigation:run` 是旧名。
const REQUIRED_ROLE: &str = "api";
/// 单条探活的超时：自我探测必须比任何调用方都短，不能把页面拖住。
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// `GET /api/v1/open/openapi.json`（公开，无需令牌）。
pub async fn open_openapi_document(State(state): State<ApiState>) -> Response {
    Json(openapi_document(state.config.open_public_url.as_deref())).into_response()
}

/// `GET /api/v1/admin/open-api`（admin token）。
///
/// 中心自己**回环**探活开放面（listener + 调查路由），并把 spec 一并返回；
/// 页面据此渲染接口清单与可用性，不依赖浏览器能直连开放面。
pub async fn admin_open_api(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }

    let checked_at_ms = chrono::Utc::now().timestamp_millis();
    let open_addr = state.config.open_addr.clone();
    let enabled = open_addr.is_some();
    let interfaces = match open_addr.as_deref() {
        Some(addr) => probe_open_face(&state, addr, checked_at_ms).await,
        None => Vec::new(),
    };

    Json(json!({
        "enabled": enabled,
        "listen_addr": open_addr,
        "base_url": state.config.open_public_url,
        "credentials_enabled": state.config.credentials.enabled,
        "required_role": REQUIRED_ROLE,
        "checked_at_ms": checked_at_ms,
        "interfaces": interfaces,
        "openapi": openapi_document(state.config.open_public_url.as_deref()),
    }))
    .into_response()
}

/// 两条探活：listener 起没起、调查路由挂没挂（并确认鉴权闸在工作）。
///
/// 探活是**回环**发起的：外部系统可能连不到开放面（防火墙 / NAT），
/// 但中心自己一定连得到本机 listener。
async fn probe_open_face(state: &ApiState, open_addr: &str, checked_at_ms: i64) -> Vec<Value> {
    let scheme =
        if state.config.server_cert_path.is_some() && state.config.server_key_path.is_some() {
            "https"
        } else {
            "http"
        };
    let host_port = loopback_host_port(open_addr);
    let base = format!("{scheme}://{host_port}");

    let client = match reqwest::Client::builder()
        // 回环自签证书：探活不承载业务数据，接受本机自签是刻意的。
        .danger_accept_invalid_certs(true)
        // 本机回环不能走系统代理（`HTTP_PROXY` 会把 127.0.0.1 发出去）。
        .no_proxy()
        .timeout(PROBE_TIMEOUT)
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            log::warn!("open-api probe client failed: {err}");
            return vec![probe_entry(
                &LISTENER_PROBE,
                format!("{base}/api/v1/version"),
                ProbeOutcome {
                    status: "unavailable",
                    latency_ms: None,
                    detail: format!("probe client: {err}"),
                },
                checked_at_ms,
            )];
        }
    };

    let version = probe(&client, &format!("{base}/api/v1/version"), Expect::Ok).await;
    let investigate = probe(
        &client,
        &format!("{base}/api/v1/open/investigations/probe"),
        Expect::MissingToken,
    )
    .await;

    vec![
        probe_entry(
            &LISTENER_PROBE,
            format!("{base}/api/v1/version"),
            version,
            checked_at_ms,
        ),
        probe_entry(
            &INVESTIGATION_PROBE,
            format!("{base}/api/v1/open/investigations/probe"),
            investigate,
            checked_at_ms,
        ),
    ]
}

struct ProbeOutcome {
    status: &'static str,
    latency_ms: Option<u64>,
    detail: String,
}

enum Expect {
    Ok,
    /// 不带令牌时必须回 401 `missing_open_bearer_token`：证明路由在、鉴权闸也在。
    MissingToken,
}

async fn probe(client: &reqwest::Client, url: &str, expect: Expect) -> ProbeOutcome {
    let started = Instant::now();
    let response = client.get(url).send().await;
    let latency = started.elapsed().as_millis() as u64;
    match response {
        Ok(response) => {
            let status = response.status();
            match expect {
                Expect::Ok if status.is_success() => ProbeOutcome {
                    status: "ok",
                    latency_ms: Some(latency),
                    detail: format!(
                        "GET {} → {} {}",
                        path_of(url),
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("")
                    ),
                },
                Expect::MissingToken if status == reqwest::StatusCode::UNAUTHORIZED => {
                    let code = error_code(response).await;
                    match code.as_deref() {
                        Some(codes::MISSING_OPEN_BEARER_TOKEN) => ProbeOutcome {
                            status: "ok",
                            latency_ms: Some(latency),
                            detail: format!(
                                "未带令牌 → 401 {}（符合预期）",
                                codes::MISSING_OPEN_BEARER_TOKEN
                            ),
                        },
                        // 401 但错误码不对：这条链路已经不是「缺令牌」了，不能报绿。
                        Some(other) => ProbeOutcome {
                            status: "unavailable",
                            latency_ms: Some(latency),
                            detail: format!(
                                "未带令牌 → 401 {other}（预期 missing_open_bearer_token）"
                            ),
                        },
                        None => ProbeOutcome {
                            status: "unavailable",
                            latency_ms: Some(latency),
                            detail: "未带令牌 → 401（无错误码）".to_string(),
                        },
                    }
                }
                // 429 也是「闸门在工作」：探活与真实调用共用一个按 IP 的失败桶，
                // 不能因为别人刚把本机打限流，就把健康的开放面报成故障。
                Expect::MissingToken if status == reqwest::StatusCode::TOO_MANY_REQUESTS => {
                    ProbeOutcome {
                        status: "ok",
                        latency_ms: Some(latency),
                        detail: "未带令牌 → 429（鉴权限流在生效；路由与闸门都在）".to_string(),
                    }
                }
                _ => ProbeOutcome {
                    status: "unavailable",
                    latency_ms: Some(latency),
                    detail: format!(
                        "GET {} → {} {}（不符合预期）",
                        path_of(url),
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("")
                    ),
                },
            }
        }
        Err(err) => ProbeOutcome {
            status: "unavailable",
            latency_ms: Some(latency),
            detail: format!("GET {} 失败：{err}", path_of(url)),
        },
    }
}

async fn error_code(response: reqwest::Response) -> Option<String> {
    let body: Value = response.json().await.ok()?;
    body.get("error")?.get("code")?.as_str().map(str::to_string)
}

fn path_of(url: &str) -> &str {
    url.split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|index| &rest[index..]))
        .unwrap_or(url)
}

/// 一条探活的固定描述（与每次的数据分开，避免参数堆一堆）。
struct ProbeSpec {
    id: &'static str,
    label: &'static str,
    covers: &'static str,
}

const LISTENER_PROBE: ProbeSpec = ProbeSpec {
    id: "open_listener",
    label: "开放面 listener",
    covers: "监听 / 路由前缀 / TLS 握手",
};

const INVESTIGATION_PROBE: ProbeSpec = ProbeSpec {
    id: "open_investigations",
    label: "调查下发路由",
    covers: "路由挂载 / Bearer 鉴权闸",
};

fn probe_entry(spec: &ProbeSpec, url: String, outcome: ProbeOutcome, checked_at_ms: i64) -> Value {
    json!({
        "id": spec.id,
        "label": spec.label,
        "covers": spec.covers,
        "url": url,
        "status": outcome.status,
        "latency_ms": outcome.latency_ms,
        "detail": outcome.detail,
        "checked_at_ms": checked_at_ms,
    })
}

/// 探活走本机回环：`0.0.0.0:3104` / `[::]:3104` → `127.0.0.1:3104`；
/// 已经绑具体地址的保持原样（可能是 unix socket 之外的 host name）。
fn loopback_host_port(addr: &str) -> String {
    if let Some(port) = addr.strip_prefix("0.0.0.0:") {
        return format!("127.0.0.1:{port}");
    }
    if let Some(port) = addr.strip_prefix("[::]:") {
        return format!("127.0.0.1:{port}");
    }
    addr.to_string()
}

// ── 「执行」：拿一把第三方令牌，回环真调一次 ────────────────────────────

/// 令牌形状上限：cred 签出来的是 `wcr_` + 64 个十六进制。
const TOKEN_MAX_CHARS: usize = 200;
/// 单次调用的超时：连续五条，页面最多等这么久。
const EXE_TIMEOUT: Duration = Duration::from_millis(2500);
/// 返回体只回前这么多字符：这是给人看的自检，不是数据通道。
const EXE_BODY_LIMIT: usize = 4096;
/// 状态读口用一个**不存在**的 id：`404 command_not_found` 才能证明「鉴权已经过了」。
const MISSING_COMMAND_ID: &str = "00000000-0000-4000-8000-000000000000";

/// `POST /api/v1/admin/open-api/exe` 的请求体：**只有令牌**。
///
/// 没有 path / method / body —— 调哪几条由本文件写死。多给字段直接 422
/// （`deny_unknown_fields`），不静默忽略。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenExeRequest {
    token: String,
}

/// `POST /api/v1/admin/open-api/exe`（admin token）。
///
/// 为什么不是浏览器直连开放面：开放面绑内网 IP + 独立端口，员工电脑连不到；
/// 而中心自己一定连得到本机 listener。令牌只在内存里用一次：**不进日志、不回显**。
pub async fn admin_open_api_exe(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
    ApiJson(request): ApiJson<OpenExeRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let token = request.token.trim();
    if !token_is_plausible(token) {
        return ApiError::bad_request(
            codes::INVALID_REQUEST_BODY,
            "token must be a single non-empty credential string",
        )
        .into_response();
    }
    let Some(open_addr) = state.config.open_addr.as_deref() else {
        return ApiError::unavailable(
            codes::OPEN_API_DISABLED,
            "open API listener is not enabled (server.open_addr is empty)",
        )
        .into_response();
    };

    let scheme =
        if state.config.server_cert_path.is_some() && state.config.server_key_path.is_some() {
            "https"
        } else {
            "http"
        };
    let base = format!("{scheme}://{}", loopback_host_port(open_addr));
    let client = match reqwest::Client::builder()
        // 回环自签证书：与探活同口径（同一张站点证书，这条链不出本机）。
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .timeout(EXE_TIMEOUT)
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            log::warn!("open-api exe client failed: {err}");
            return Json(json!({
                "checked_at_ms": chrono::Utc::now().timestamp_millis(),
                "listen_addr": open_addr,
                "base_url": state.config.open_public_url,
                "required_role": REQUIRED_ROLE,
                "results": [{
                    "id": "client",
                    "label": "自检客户端",
                    "ok": false,
                    "detail": format!("构建回环客户端失败：{err}"),
                }],
            }))
            .into_response();
        }
    };

    let mut results = Vec::with_capacity(5);

    // 1) 带令牌：题面清单。这一关只验「令牌 + 角色」。
    results.push(
        run_exe(
            &client,
            "capabilities",
            "调查题面清单",
            &format!("{base}/api/v1/open/capabilities"),
            Some(token),
            200,
        )
        .await,
    );

    // 2) 带令牌：Agent 发现清单（无筛选）。
    results.push(
        run_exe(
            &client,
            "agents",
            "Agent 清单（发现）",
            &format!("{base}/api/v1/open/agents"),
            Some(token),
            200,
        )
        .await,
    );

    // 3) 带令牌：按「客户 + 主机 IP」查授权。样机取库里第一台，拼不出参数就明说跳过。
    match sample_customer_host(&state).await {
        Some((customer_id, host_ip)) => {
            let url = format!(
                "{base}/api/v1/open/investigation-grants?customer_id={}&host_ip={}",
                query_encode(&customer_id),
                query_encode(&host_ip)
            );
            results.push(
                run_exe(
                    &client,
                    "grants",
                    "按客户 + 主机 IP 查授权",
                    &url,
                    Some(token),
                    200,
                )
                .await,
            );
        }
        None => results.push(json!({
            "id": "grants",
            "label": "按客户 + 主机 IP 查授权",
            "method": "GET",
            "path": "/api/v1/open/investigation-grants",
            "expect": 200,
            "http_status": Value::Null,
            "ok": Value::Null,
            "detail": "跳过：库里没有「客户绑定 + 上报过 IP」的 Agent，拼不出寻址参数",
            "body": Value::Null,
        })),
    }

    // 4) 带令牌：读一个不存在的命令 —— 404 说明鉴权过了，401 说明令牌不行。
    results.push(
        run_exe(
            &client,
            "status",
            "任务状态（不存在的 id）",
            &format!("{base}/api/v1/open/investigations/{MISSING_COMMAND_ID}"),
            Some(token),
            404,
        )
        .await,
    );

    // 5) 基线：不带令牌 —— 401 才能证明鉴权闸在工作。
    results.push(
        run_exe(
            &client,
            "no_token",
            "不带令牌（基线）",
            &format!("{base}/api/v1/open/capabilities"),
            None,
            401,
        )
        .await,
    );

    Json(json!({
        "checked_at_ms": chrono::Utc::now().timestamp_millis(),
        "listen_addr": open_addr,
        "base_url": state.config.open_public_url,
        "required_role": REQUIRED_ROLE,
        "results": results,
    }))
    .into_response()
}

/// 一条固定调用：GET + 固定路径，看状态码是否等于预期。
///
/// 令牌只进请求头，**不进返回值、不进日志**（`detail` 里只有状态码与路径）。
async fn run_exe(
    client: &reqwest::Client,
    id: &'static str,
    label: &'static str,
    url: &str,
    token: Option<&str>,
    expect: u16,
) -> Value {
    let started = Instant::now();
    let mut request = client.get(url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    match request.send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let raw = response.text().await.unwrap_or_default();
            let latency = started.elapsed().as_millis() as u64;
            let ok = status == expect;
            json!({
                "id": id,
                "label": label,
                "method": "GET",
                "path": path_of(url),
                "expect": expect,
                "http_status": status,
                "ok": ok,
                "latency_ms": latency,
                "detail": if ok {
                    format!("GET {} → {status}（符合预期）", path_of(url))
                } else {
                    format!("GET {} → {status}（预期 {expect}）", path_of(url))
                },
                "body": body_view(&raw),
            })
        }
        Err(err) => {
            let latency = started.elapsed().as_millis() as u64;
            json!({
                "id": id,
                "label": label,
                "method": "GET",
                "path": path_of(url),
                "expect": expect,
                "http_status": Value::Null,
                "ok": false,
                "latency_ms": latency,
                "detail": format!("GET {} 失败：{err}", path_of(url)),
                "body": Value::Null,
            })
        }
    }
}

/// 令牌形状：非空、无空白、纯 ASCII、不超长。对不对由开放面回答（那才是被测对象）。
fn token_is_plausible(token: &str) -> bool {
    !token.is_empty()
        && token.chars().count() <= TOKEN_MAX_CHARS
        && token.is_ascii()
        && !token.chars().any(char::is_whitespace)
}

/// 返回体：能解成 JSON 就给 JSON；太大就截断并标记；空体给 `null`。
fn body_view(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Value::Null;
    }
    if trimmed.chars().count() > EXE_BODY_LIMIT {
        return json!({
            "truncated": true,
            "text": trimmed.chars().take(EXE_BODY_LIMIT).collect::<String>(),
        });
    }
    serde_json::from_str(trimmed).unwrap_or_else(|_| Value::String(trimmed.to_string()))
}

/// 查询参数编码：只放 unreserved（`A-Za-z0-9-_.~`），其余一律 `%XX`。
fn query_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// 自检用的样机：库里第一台「客户已绑定 + 上报过 IP」的 Agent。
async fn sample_customer_host(state: &ApiState) -> Option<(String, String)> {
    let Ok(bindings) = state.store.list_customer_bindings().await else {
        return None;
    };
    for binding in bindings {
        let Ok(agents) = state
            .store
            .list_agents_by_gateway(&binding.gateway_id)
            .await
        else {
            continue;
        };
        for agent in agents {
            let ip = agent.ip_addresses.as_ref().and_then(|addresses| {
                addresses
                    .iter()
                    .map(|entry| super::open_lookup::ip_part(entry))
                    .find(|value| !value.is_empty())
                    .map(str::to_string)
            });
            if let Some(ip) = ip {
                return Some((binding.customer_id.clone(), ip));
            }
        }
    }
    None
}

/// 开放面的 OpenAPI 3.1 文档（五个业务接口，手写比引入生成器更可控）。
///
/// `servers[0].url` 用 `open_public_url`；没配时给占位符 —— 页面据此生成 curl，
/// 让调用方知道要替换哪一段。
pub(super) fn openapi_document(base_url: Option<&str>) -> Value {
    let server = base_url
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("https://<开放面地址>");
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "WistCenter 第三方调查 API",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "第三方系统按「客户 + 主机 IP」发起调查。报告正文不在中心：按返回的 evidence.cmd_id 去 wist-field 取。"
        },
        "servers": [{ "url": server }],
        "security": [{ "bearer": [] }],
        "paths": {
            "/api/v1/open/agents": {
                "get": {
                    "summary": "列出开放面可见的 Agent 清单",
                    "description": "按可选 customer_id / gateway_id 筛选，返回中心托管的 Agent 及其可用调查能力。结果按 gateway_id + agent_id 排序后取前 limit 条（默认 200、上限 1000）；truncated=true 表示还有未返回的结果。status / health 是网关最后一次上报的值，用 reported_at 判断新鲜度。本期开放面仅按 api 角色鉴权（不按 resources 过滤），已归档网关不在结果里。",
                    "tags": ["investigation"],
                    "parameters": [
                        {
                            "name": "customer_id",
                            "in": "query",
                            "required": false,
                            "description": "可选：按客户 id 筛选（空白串 → 400）",
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "gateway_id",
                            "in": "query",
                            "required": false,
                            "description": "可选：按站点网关 id 筛选（空白串 → 400）",
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "limit",
                            "in": "query",
                            "required": false,
                            "description": "最多返回多少条（默认 200，上限 1000）",
                            "schema": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 200 }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "开放面可见的 Agent 列表",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/OpenAgentsListResponse" } } }
                        },
                        "400": {
                            "description": "筛选参数为空白串 / limit 越界",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "401": {
                            "description": "缺失 / 过期 / 撤销 / 不认识的 Bearer token",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "403": {
                            "description": "token 没有 api 角色",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        }
                    }
                }
            },
            "/api/v1/open/capabilities": {
                "get": {
                    "summary": "列出可用的调查能力",
                    "description": "平台提供的调查题面闭集（全局）。具体某台机器能不能跑，要看 /investigation-grants 返回的 granted_topics / capabilities / usable_topics。",
                    "tags": ["investigation"],
                    "responses": {
                        "200": {
                            "description": "调查题面清单",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/OpenInvestigationCapabilities" } } }
                        },
                        "401": {
                            "description": "缺失 / 过期 / 撤销 / 不认识的 Bearer token",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "403": {
                            "description": "token 没有 api 角色",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        }
                    }
                }
            },
            "/api/v1/open/investigation-grants": {
                "get": {
                    "summary": "按客户 + 主机 IP 查调查授权",
                    "description": "按客户绑定与 agent 上报的 IP 找机器，转述网关上报的 granted_topics / capabilities / usable_topics。grant_reported=false 表示旧网关还没上报，不等于全关。",
                    "tags": ["investigation"],
                    "parameters": [
                        {
                            "name": "customer_id",
                            "in": "query",
                            "required": true,
                            "description": "客户 id（与网关绑定一致）",
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "host_ip",
                            "in": "query",
                            "required": true,
                            "description": "主机 IP（agent 上报的地址之一）",
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "匹配到的 agent 及其调查授权",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/OpenInvestigationGrants" } } }
                        },
                        "400": {
                            "description": "缺少 customer_id / host_ip",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "401": {
                            "description": "缺失 / 过期 / 撤销 / 不认识的 Bearer token",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "403": {
                            "description": "token 没有 api 角色",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "404": {
                            "description": "该客户下没有匹配此 IP 的 Agent",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        }
                    }
                }
            },
            "/api/v1/open/investigations": {
                "post": {
                    "summary": "发起一次调查",
                    "description": "按「客户 + 主机 IP」寻址：三个业务字段全部必填。中心铸 command_id 并投到网关队列；必须带 Idempotency-Key，同 key 同参数重试返回原 command_id。",
                    "tags": ["investigation"],
                    "parameters": [
                        {
                            "name": "Idempotency-Key",
                            "in": "header",
                            "required": true,
                            "description": "调用方生成的幂等键（≤128 字节）",
                            "schema": { "type": "string" }
                        }
                    ],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/OpenLaunchInvestigationRequest" },
                                "example": {
                                    "customer_id": "cust-1024",
                                    "host_ip": "192.168.1.5",
                                    "topic": "disk",
                                    "external_ref": "case-2026-0001"
                                }
                            }
                        }
                    },
                    "responses": {
                        "202": {
                            "description": "已受理（只代表网关队列收到，不代表 agentd 已执行）",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/OpenLaunchInvestigationResponse" } } }
                        },
                        "400": {
                            "description": "题面不合法，或缺 Idempotency-Key",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "401": {
                            "description": "缺失 / 过期 / 撤销 / 不认识的 Bearer token",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "403": {
                            "description": "token 没有 api 角色",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "404": {
                            "description": "该客户下没有匹配此 IP 的 Agent",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "409": {
                            "description": "同一客户 + IP 命中多台 Agent / gwlinkd 版本不支持 / 幂等键冲突",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "503": {
                            "description": "命令队列 / 凭据摘要表不可用",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        }
                    }
                }
            },
            "/api/v1/open/investigations/{command_id}": {
                "get": {
                    "summary": "查任务状态",
                    "description": "下发回执来自中心命令队列，任务状态来自网关每 60s 上报；两者分开呈现。报告正文按 evidence.cmd_id 去 wist-field 取。",
                    "tags": ["investigation"],
                    "parameters": [
                        {
                            "name": "command_id",
                            "in": "path",
                            "required": true,
                            "description": "发起调查时返回的 command_id",
                            "schema": { "type": "string" }
                        }
                    ],
                    "responses": {
                        "200": {
                            "description": "任务状态",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/OpenInvestigationStatus" } } }
                        },
                        "401": {
                            "description": "缺失 / 过期 / 撤销 / 不认识的 Bearer token",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        },
                        "404": {
                            "description": "命令不存在（本期无对象级授权，不存在就是 404）",
                            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
                        }
                    }
                }
            }
        },
        "components": {
            "securitySchemes": {
                "bearer": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "wcr_…（wist-cred 签发，audience = wist-center）"
                }
            },
            "schemas": {
                "ErrorEnvelope": {
                    "type": "object",
                    "properties": {
                        "error": {
                            "type": "object",
                            "properties": {
                                "code": { "type": "string" },
                                "message": { "type": "string" },
                                "retryable": { "type": "boolean" },
                                "severity": { "type": "string" },
                                "fields": { "type": ["object", "null"] }
                            }
                        }
                    }
                },
                "OpenInvestigationCapabilities": {
                    "type": "object",
                    "properties": {
                        "source": { "type": "string", "enum": ["center"] },
                        "version": { "type": "string" },
                        "topics": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/OpenInvestigationTopic" }
                        }
                    }
                },
                "OpenInvestigationTopic": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" },
                        "label": { "type": "string" },
                        "summary": { "type": "string" },
                        "platforms": { "type": "array", "items": { "type": "string" } }
                    }
                },
                "OpenAgentsListResponse": {
                    "type": "object",
                    "properties": {
                        "total": {
                            "type": "integer",
                            "description": "命中筛选的 Agent 总数，可能大于 agents 长度（被 limit 截断）"
                        },
                        "truncated": {
                            "type": "boolean",
                            "description": "true = 还有未返回的 Agent；调大 limit 或按 customer_id / gateway_id 收窄"
                        },
                        "agents": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/OpenAgentView" }
                        }
                    }
                },
                "OpenAgentView": {
                    "type": "object",
                    "description": "开放面可见的 Agent：授权视图 + 运行时 / 客户绑定字段。",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "gateway_id": { "type": "string" },
                        "customer_id": {
                            "type": ["string", "null"],
                            "description": "网关当前绑定的客户；null = 未绑定"
                        },
                        "hostname": { "type": ["string", "null"] },
                        "ip_addresses": { "type": ["array", "null"], "items": { "type": "string" } },
                        "reported_at": { "type": "string", "format": "date-time" },
                        "version": { "type": "string" },
                        "status": { "type": "string" },
                        "health": { "type": "string" },
                        "binding_status": { "type": ["string", "null"] },
                        "binding_revision": { "type": ["integer", "null"] },
                        "grant_reported": { "type": "boolean" },
                        "granted_topics": { "type": "array", "items": { "type": "string" } },
                        "capabilities_reported": { "type": "boolean" },
                        "capabilities": { "type": "array", "items": { "type": "string" } },
                        "usable_topics": { "type": "array", "items": { "type": "string" } },
                        "reason": { "type": ["string", "null"], "description": "未上报时的原因；grant_reported=false 不等于全关" }
                    }
                },
                "OpenInvestigationGrants": {
                    "type": "object",
                    "properties": {
                        "customer_id": { "type": "string" },
                        "host_ip": { "type": "string" },
                        "denied": {
                            "type": "integer",
                            "description": "恒为 0：本期不做对象级授权（字段留在契约里，避免已解析它的调用方报错）"
                        },
                        "agents": {
                            "type": "array",
                            "items": { "$ref": "#/components/schemas/OpenInvestigationAgentGrant" }
                        }
                    }
                },
                "OpenInvestigationAgentGrant": {
                    "type": "object",
                    "properties": {
                        "agent_id": { "type": "string" },
                        "gateway_id": { "type": "string" },
                        "hostname": { "type": ["string", "null"] },
                        "ip_addresses": { "type": ["array", "null"], "items": { "type": "string" } },
                        "reported_at": { "type": "string", "format": "date-time" },
                        "binding_status": { "type": ["string", "null"] },
                        "binding_revision": { "type": ["integer", "null"] },
                        "grant_reported": { "type": "boolean" },
                        "granted_topics": { "type": "array", "items": { "type": "string" } },
                        "capabilities_reported": { "type": "boolean" },
                        "capabilities": { "type": "array", "items": { "type": "string" } },
                        "usable_topics": { "type": "array", "items": { "type": "string" } },
                        "reason": { "type": ["string", "null"], "description": "未上报时的原因；grant_reported=false 不等于全关" }
                    }
                },
                "OpenLaunchInvestigationRequest": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["customer_id", "host_ip", "topic"],
                    "description": "按「客户 + 主机 IP」寻址：customer_id / host_ip / topic 全部必填。",
                    "properties": {
                        "customer_id": {
                            "type": "string",
                            "minLength": 1,
                            "description": "客户 id（与网关绑定一致）"
                        },
                        "host_ip": {
                            "type": "string",
                            "minLength": 1,
                            "description": "主机 IP（agent 上报的地址之一）"
                        },
                        "topic": {
                            "type": "string",
                            "enum": ["disk", "load", "accounts", "persistence", "exposure", "telemetry-health"],
                            "description": "调查题面（闭集）"
                        },
                        "external_ref": {
                            "type": "string",
                            "maxLength": 200,
                            "description": "调用方自己的工单 / 事件号（只做对账，不随 wire 下发）"
                        }
                    }
                },
                "OpenLaunchInvestigationResponse": {
                    "type": "object",
                    "properties": {
                        "command_id": { "type": "string" },
                        "agent_id": { "type": "string" },
                        "gateway_id": { "type": "string" },
                        "topic": { "type": "string" },
                        "external_ref": { "type": ["string", "null"] },
                        "state": { "type": "string", "description": "中心命令聚合状态（如 queued）" },
                        "target": {
                            "type": "object",
                            "properties": {
                                "type": { "type": "string" },
                                "ids": { "type": "array", "items": { "type": "string" } }
                            }
                        },
                        "evidence": { "$ref": "#/components/schemas/EvidencePointer" }
                    }
                },
                "OpenInvestigationStatus": {
                    "type": "object",
                    "properties": {
                        "command_id": { "type": "string" },
                        "agent_id": { "type": "string" },
                        "gateway_id": { "type": "string" },
                        "topic": { "type": "string" },
                        "external_ref": { "type": ["string", "null"] },
                        "state": { "type": "string" },
                        "requested_at": { "type": "string", "format": "date-time" },
                        "dispatched_at": { "type": ["string", "null"], "format": "date-time" },
                        "target": {
                            "type": ["object", "null"],
                            "description": "下发回执（中心命令队列）",
                            "properties": {
                                "state": { "type": "string" },
                                "result_status": { "type": ["integer", "null"] },
                                "result_error": { "type": ["string", "null"] }
                            }
                        },
                        "task": {
                            "type": ["object", "null"],
                            "description": "网关上来的任务状态；null = 还没上报，不等于没下发",
                            "properties": {
                                "state": { "type": "string", "enum": ["queued", "claimed", "acked", "expired", "superseded"] },
                                "requested_at": { "type": "string", "format": "date-time" },
                                "claimed_at": { "type": ["string", "null"], "format": "date-time" },
                                "acked_at": { "type": ["string", "null"], "format": "date-time" },
                                "outcome": { "type": ["string", "null"] },
                                "detail": { "type": ["string", "null"] }
                            }
                        },
                        "evidence": { "$ref": "#/components/schemas/EvidencePointer" }
                    }
                },
                "EvidencePointer": {
                    "type": "object",
                    "properties": {
                        "service": { "type": "string", "enum": ["wist-field"] },
                        "cmd_id": { "type": "string", "description": "去 wist-field 取报告正文的键" }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 令牌形状只是防「随手把别的东西当令牌填进来」，不是鉴权。
    #[test]
    fn token_shape_guard_is_about_shape_only() {
        assert!(token_is_plausible("wcr_130c88b334d23090"));
        assert!(!token_is_plausible(""));
        assert!(!token_is_plausible("   "));
        assert!(!token_is_plausible("wcr_a b"));
        assert!(!token_is_plausible("令牌"));
        assert!(!token_is_plausible(&"x".repeat(TOKEN_MAX_CHARS + 1)));
    }

    /// 返回体：能解 JSON 就给 JSON，太大就截断，空体给 null。
    #[test]
    fn body_view_parses_truncates_and_empties() {
        assert_eq!(body_view("  "), Value::Null);
        assert_eq!(body_view(r#"{"a":1}"#), json!({"a": 1}));
        assert_eq!(body_view("not json"), json!("not json"));
        let big = "x".repeat(EXE_BODY_LIMIT + 10);
        let view = body_view(&big);
        assert_eq!(view["truncated"], true);
        assert_eq!(
            view["text"].as_str().unwrap().chars().count(),
            EXE_BODY_LIMIT
        );
    }

    /// 寻址参数拼进 query 前要编码：客户 id / IPv6 里的 `:` 都必须转义。
    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(query_encode("10.168.0.112"), "10.168.0.112");
        assert_eq!(query_encode("fd00::1"), "fd00%3A%3A1");
        assert_eq!(query_encode("a b&c"), "a%20b%26c");
    }

    #[test]
    fn loopback_replacement_only_touches_wildcard_bindings() {
        assert_eq!(loopback_host_port("0.0.0.0:3104"), "127.0.0.1:3104");
        assert_eq!(loopback_host_port("[::]:3104"), "127.0.0.1:3104");
        assert_eq!(loopback_host_port("127.0.0.1:3104"), "127.0.0.1:3104");
        assert_eq!(
            loopback_host_port("open.internal:3104"),
            "open.internal:3104"
        );
    }

    #[test]
    fn the_spec_uses_the_configured_public_base_url() {
        let document = openapi_document(Some("https://open.example.com"));
        assert_eq!(document["servers"][0]["url"], "https://open.example.com");
        let document = openapi_document(None);
        assert_eq!(document["servers"][0]["url"], "https://<开放面地址>");
    }

    /// 下发请求体只有一个形状：三个必填字段，拒绝一切多余字段。
    #[test]
    fn the_launch_schema_has_one_shape() {
        let document = openapi_document(None);
        let request = &document["components"]["schemas"]["OpenLaunchInvestigationRequest"];
        assert_eq!(
            request["required"],
            json!(["customer_id", "host_ip", "topic"]),
            "{request}"
        );
        assert_eq!(request["additionalProperties"], json!(false));
        let properties = request["properties"].as_object().expect("properties");
        assert_eq!(
            properties.keys().cloned().collect::<Vec<_>>(),
            vec!["customer_id", "external_ref", "host_ip", "topic"]
        );
        // 旧设计的两层包装与题面参数都不该再出现。
        assert!(
            document["components"]["schemas"]
                .get("OpenInvestigationTarget")
                .is_none()
        );
        assert!(properties.get("params").is_none());
    }

    #[test]
    fn the_spec_documents_the_five_business_endpoints() {
        let document = openapi_document(None);
        let paths = document["paths"].as_object().expect("paths");
        let mut names: Vec<&str> = paths.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            vec![
                "/api/v1/open/agents",
                "/api/v1/open/capabilities",
                "/api/v1/open/investigation-grants",
                "/api/v1/open/investigations",
                "/api/v1/open/investigations/{command_id}",
            ]
        );
    }
}
