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

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::Deserialize;
use serde_json::{Value, json};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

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
/// 中心自己**回环**探活开放面（listener + 调查路由 + 对外 TLS 证书），并把 spec 一并返回；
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
    let groups =
        super::interface_specs::build_groups(&state, checked_at_ms, interfaces.clone(), enabled)
            .await;

    Json(json!({
        "enabled": enabled,
        "listen_addr": open_addr,
        "base_url": state.config.open_public_url,
        "credentials_enabled": state.config.credentials.enabled,
        "required_role": REQUIRED_ROLE,
        "checked_at_ms": checked_at_ms,
        "interfaces": interfaces,
        "openapi": openapi_document(state.config.open_public_url.as_deref()),
        "groups": groups,
    }))
    .into_response()
}

/// 三条探活：listener 起没起、调查路由挂没挂（并确认鉴权闸在工作）、对外证书能不能过。
///
/// 前两条是**回环**发起的：外部系统可能连不到开放面（防火墙 / NAT），
/// 但中心自己一定连得到本机 listener；TLS 那条按对外主机名校验证书，连接同样由中心发起。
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

    let version_url = format!("{base}/api/v1/version");
    let investigate_url = format!("{base}/api/v1/open/investigations/probe");
    // 三条探活互不依赖：并行发起，页面最多等单条超时，而不是串行累加。
    let (version, investigate, tls) = tokio::join!(
        probe(&client, &version_url, Expect::Ok),
        probe(&client, &investigate_url, Expect::MissingToken),
        probe_tls(state, open_addr, checked_at_ms),
    );

    vec![
        probe_entry(&LISTENER_PROBE, version_url, version, checked_at_ms),
        probe_entry(
            &INVESTIGATION_PROBE,
            investigate_url,
            investigate,
            checked_at_ms,
        ),
        tls,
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

const TLS_PROBE: ProbeSpec = ProbeSpec {
    id: "open_tls",
    label: "对外 TLS 证书",
    covers: "证书链 / 主机名 / 到期时间",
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
pub(super) fn loopback_host_port(addr: &str) -> String {
    if let Some(port) = addr.strip_prefix("0.0.0.0:") {
        return format!("127.0.0.1:{port}");
    }
    if let Some(port) = addr.strip_prefix("[::]:") {
        return format!("127.0.0.1:{port}");
    }
    addr.to_string()
}

// ── 对外 TLS：证书链 / 主机名 / 到期时间 ───────────────────────────────────

/// 对外 TLS：按 `server.open_public_url` 的主机名做 SNI，直连 listener 完成一次
/// **开启证书校验**的握手，并单独读一次叶证书拿到期时间。
///
/// 为什么不用现有探活客户端：那条链吃自签证书（`danger_accept_invalid_certs`），
/// 只能证明 listener 活着，证明不了第三方能连——证书过期 / 主机名不对 / 根不受信
/// 恰恰是开放面最典型的现场故障。
async fn probe_tls(state: &ApiState, open_addr: &str, checked_at_ms: i64) -> Value {
    let public_url = state.config.open_public_url.as_deref();
    let display_url = public_url
        .map(|base| format!("{}/api/v1/version", base.trim_end_matches('/')))
        .unwrap_or_else(|| "https://<开放面地址>/api/v1/version".to_string());

    let Some(base) = public_url else {
        return probe_entry(
            &TLS_PROBE,
            display_url,
            ProbeOutcome {
                status: "not_configured",
                latency_ms: None,
                detail: "未配置 server.open_public_url，无法按对外主机名校验证书".to_string(),
            },
            checked_at_ms,
        );
    };
    if base.starts_with("http://") {
        return probe_entry(
            &TLS_PROBE,
            display_url,
            ProbeOutcome {
                status: "unavailable",
                latency_ms: None,
                detail: "对外地址是 http://，第三方会明文发送 Bearer 令牌；请改用 https 并配置证书"
                    .to_string(),
            },
            checked_at_ms,
        );
    }
    if !(state.config.server_cert_path.is_some() && state.config.server_key_path.is_some()) {
        return probe_entry(
            &TLS_PROBE,
            display_url,
            ProbeOutcome {
                // 不是故障：中心没有可校验证书的 listener（TLS 可能在 LB 终止）。
                status: "not_verified",
                latency_ms: None,
                detail:
                    "开放面 listener 未启用 TLS（TLS 可能在负载均衡终止，中心无法回环校验证书）"
                        .to_string(),
            },
            checked_at_ms,
        );
    }
    let Some(host) = host_of_public_url(base) else {
        return probe_entry(
            &TLS_PROBE,
            display_url,
            ProbeOutcome {
                status: "unavailable",
                latency_ms: None,
                detail: format!("无法从 server.open_public_url 解析主机名：{base}"),
            },
            checked_at_ms,
        );
    };
    let Some(listener) = listener_socket(open_addr) else {
        return probe_entry(
            &TLS_PROBE,
            display_url,
            ProbeOutcome {
                status: "unavailable",
                latency_ms: None,
                detail: format!("无法从 server.open_addr 解析出可连接的监听地址：{open_addr}"),
            },
            checked_at_ms,
        );
    };

    let started = Instant::now();
    // 详情（不校验证书，只读叶证书）与有效性（系统根 / 站点 CA + 主机名）互不依赖，并行发起。
    let (meta, verify) = tokio::join!(
        tls_certificate_metadata(&host, listener, PROBE_TIMEOUT),
        verify_tls_handshake(
            &host,
            listener,
            PROBE_TIMEOUT,
            state.config.ca_cert.as_deref()
        ),
    );
    let latency = started.elapsed().as_millis() as u64;

    let outcome = match (verify, meta) {
        (Ok(_), Ok(meta)) => {
            let days = days_until(meta.not_after_ts);
            if days < 0 {
                ProbeOutcome {
                    status: "unavailable",
                    latency_ms: Some(latency),
                    detail: format!("证书已过期：{}", cert_label(&meta)),
                }
            } else if days <= 30 {
                ProbeOutcome {
                    status: "warning",
                    latency_ms: Some(latency),
                    detail: format!("证书校验通过，但 {days} 天后到期：{}", cert_label(&meta)),
                }
            } else {
                ProbeOutcome {
                    status: "ok",
                    latency_ms: Some(latency),
                    detail: format!(
                        "证书校验通过（系统根 / 站点 CA / 主机名）；{}",
                        cert_label(&meta)
                    ),
                }
            }
        }
        (Ok(_), Err(meta_err)) => ProbeOutcome {
            status: "ok",
            latency_ms: Some(latency),
            detail: format!(
                "证书校验通过（系统根 / 站点 CA / 主机名）；未能读取证书详情：{meta_err}"
            ),
        },
        (Err(verify_err), Ok(meta)) => ProbeOutcome {
            status: "unavailable",
            latency_ms: Some(latency),
            detail: format!(
                "证书校验失败（系统根与站点 CA 均不信任，或主机名不匹配）：{verify_err}；{}",
                cert_label(&meta)
            ),
        },
        (Err(verify_err), Err(meta_err)) => ProbeOutcome {
            status: "unavailable",
            latency_ms: Some(latency),
            detail: format!("TLS 校验失败：{verify_err}；证书读取失败：{meta_err}"),
        },
    };
    probe_entry(&TLS_PROBE, display_url, outcome, checked_at_ms)
}

/// 从 `http(s)://host[:port][/...]` 里取主机名；IPv6 去掉方括号。
fn host_of_public_url(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    // 去掉 `user:pass@`（开放面的对外地址不应该带，但别让解析炸掉）。
    let authority = authority.rsplit('@').next()?;
    if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']')?;
        return Some(inner[..end].to_string());
    }
    let host = authority.split(':').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// listener 的**可连接地址**：通配绑定回环，具体 IP 原样用。
fn listener_socket(addr: &str) -> Option<SocketAddr> {
    loopback_host_port(addr).parse().ok()
}

/// 一条**开启证书校验**的请求：系统根（或站点 CA）+ 主机名都要过。
///
/// URL 里用对外主机名（SNI / Host），DNS 用 `resolve` 覆盖到 listener 的地址与端口——
/// 这样证书按第三方看到的名字校验，连接却仍在本机完成。
/// 站点证书通常由 Control Center CA 签发（内网 CA），它不在系统根里，
/// 所以把配置的站点 CA 也加入信任锚，否则私有 CA 部署下永远误报 UnknownIssuer。
async fn verify_tls_handshake(
    host: &str,
    listener: SocketAddr,
    timeout: Duration,
    ca_cert_pem: Option<&str>,
) -> Result<u16, String> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .resolve(host, listener);
    if let Some(pem) = ca_cert_pem
        && let Ok(cert) = reqwest::Certificate::from_pem(pem.as_bytes())
    {
        builder = builder.add_root_certificate(cert);
    }
    let client = builder.build().map_err(|err| format!("client: {err}"))?;
    let url = format!(
        "https://{}:{}/api/v1/version",
        url_host(host),
        listener.port()
    );
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|err| error_chain(&err))?;
    Ok(response.status().as_u16())
}

/// IPv6 字面量在 URL 里要加方括号。
fn url_host(host: &str) -> String {
    match host.parse::<IpAddr>() {
        Ok(ip) if ip.is_ipv6() => format!("[{host}]"),
        _ => host.to_string(),
    }
}

#[derive(Debug)]
struct CertMeta {
    subject: String,
    issuer: String,
    not_after_ts: i64,
}

/// 只读叶证书：这条连接**不发送业务数据**，所以用接受任意证书的验证器；
/// 真正的信任判定由并行的 `verify_tls_handshake` 负责。
async fn tls_certificate_metadata(
    host: &str,
    listener: SocketAddr,
    timeout: Duration,
) -> Result<CertMeta, String> {
    // 服务端启动时已经装过；单测 / 未走启动路径时兜底，避免 `builder()` 拿不到 provider。
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|err| format!("server name {host:?}: {err}"))?;
    let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(listener))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|err| format!("connect {listener}: {err}"))?;
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| "TLS handshake timeout".to_string())?
        .map_err(|err| format!("TLS handshake: {err}"))?;
    let certificates = tls
        .get_ref()
        .1
        .peer_certificates()
        .ok_or("server sent no certificate")?;
    let leaf = certificates
        .first()
        .ok_or("server sent an empty certificate chain")?;
    let (_, cert) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|err| format!("parse certificate: {err}"))?;
    Ok(CertMeta {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_after_ts: cert.validity().not_after.timestamp(),
    })
}

/// 只用于读证书，**不做信任判定**。
#[derive(Debug)]
struct AcceptAnyCertificate;

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 把 reqwest 的错误链摊平：证书错误经常藏在 source 里。
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(inner) = source {
        let piece = inner.to_string();
        if !piece.is_empty() && !text.contains(&piece) {
            text.push_str(": ");
            text.push_str(&piece);
        }
        source = inner.source();
    }
    text
}

fn cert_label(meta: &CertMeta) -> String {
    format!(
        "subject={} issuer={} 到期={}（{}）",
        meta.subject,
        meta.issuer,
        not_after_label(meta.not_after_ts),
        days_label(meta.not_after_ts)
    )
}

fn not_after_label(timestamp: i64) -> String {
    chrono::DateTime::from_timestamp(timestamp, 0)
        .map(|value| value.to_rfc3339())
        .unwrap_or_else(|| timestamp.to_string())
}

fn days_until(timestamp: i64) -> i64 {
    (timestamp - chrono::Utc::now().timestamp()) / 86_400
}

fn days_label(timestamp: i64) -> String {
    let days = days_until(timestamp);
    if days < 0 {
        format!("已过期 {} 天", -days)
    } else {
        format!("{days} 天后到期")
    }
}

// ── 「执行」：拿一把第三方令牌，回环真调一次 ────────────────────────────

/// 令牌形状上限：cred 签出来的是 `wcr_` + 64 个十六进制。
const TOKEN_MAX_CHARS: usize = 200;
/// 单次调用的超时：连续七条，页面最多等这么久。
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

    // 样机取库里第一台「客户绑定 + 上报过 IP」的 Agent；grants 与 dry_run 共用。
    let sample = sample_customer_host(&state).await;

    let mut results = Vec::with_capacity(7);

    // 1) 带令牌：题面清单。这一关只验「令牌 + 角色」。
    results.push(
        run_exe(
            &client,
            ExeCall {
                id: "capabilities",
                label: "调查题面清单",
                method: "GET",
                url: format!("{base}/api/v1/open/capabilities"),
                token: Some(token),
                expect: &[200],
                body: None,
                idempotency_key: None,
            },
        )
        .await,
    );

    // 2) 带令牌：Agent 发现清单（无筛选）。
    results.push(
        run_exe(
            &client,
            ExeCall {
                id: "agents",
                label: "Agent 清单（发现）",
                method: "GET",
                url: format!("{base}/api/v1/open/agents"),
                token: Some(token),
                expect: &[200],
                body: None,
                idempotency_key: None,
            },
        )
        .await,
    );

    // 3) 带令牌：按「客户 + 主机 IP」查授权。拼不出参数就明说跳过。
    match sample.as_ref() {
        Some((customer_id, host_ip)) => {
            let url = format!(
                "{base}/api/v1/open/investigation-grants?customer_id={}&host_ip={}",
                query_encode(customer_id),
                query_encode(host_ip)
            );
            results.push(
                run_exe(
                    &client,
                    ExeCall {
                        id: "grants",
                        label: "按客户 + 主机 IP 查授权",
                        method: "GET",
                        url,
                        token: Some(token),
                        expect: &[200],
                        body: None,
                        idempotency_key: None,
                    },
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

    // 4) 带令牌：写路径 dry_run —— 覆盖 POST 的鉴权 / 幂等键 / 题面 / 寻址 / gwlinkd 版本，
    //    但**不入队**。这是自检里唯一能验证「真正下发那条路」的检查。
    match sample.as_ref() {
        Some((customer_id, host_ip)) => {
            let topic = super::open_lookup::known_topics()
                .into_iter()
                .next()
                .unwrap_or("disk");
            let body = json!({
                "customer_id": customer_id,
                "host_ip": host_ip,
                "topic": topic,
            });
            let result = run_exe(
                &client,
                ExeCall {
                    id: "dry_run",
                    label: "写路径校验（dry_run，不入队）",
                    method: "POST",
                    url: format!("{base}/api/v1/open/investigations?dry_run=true"),
                    token: Some(token),
                    expect: &[202],
                    body: Some(body),
                    idempotency_key: Some("self-check-dry-run"),
                },
            )
            .await;
            results.push(skip_unsupported_sample(result));
        }
        None => results.push(json!({
            "id": "dry_run",
            "label": "写路径校验（dry_run，不入队）",
            "method": "POST",
            "path": "/api/v1/open/investigations?dry_run=true",
            "expect": 202,
            "http_status": Value::Null,
            "ok": Value::Null,
            "detail": "跳过：库里没有「客户绑定 + 上报过 IP」的 Agent，拼不出寻址参数",
            "body": Value::Null,
        })),
    }

    // 5) 带令牌：读一个不存在的命令 —— 404 说明鉴权过了，401 说明令牌不行。
    results.push(
        run_exe(
            &client,
            ExeCall {
                id: "status",
                label: "任务状态（不存在的 id）",
                method: "GET",
                url: format!("{base}/api/v1/open/investigations/{MISSING_COMMAND_ID}"),
                token: Some(token),
                expect: &[404],
                body: None,
                idempotency_key: None,
            },
        )
        .await,
    );

    // 6) 带令牌：平台服务面 Atlas 快照读口 —— 200/404 都说明路由挂了且鉴权已通过
    //    （404 只是这个自检 kind 还没人写过，不算故障）。
    results.push(
        run_exe(
            &client,
            ExeCall {
                id: "atlas_snapshot",
                label: "Atlas 快照读口（自检 kind）",
                method: "GET",
                url: format!("{base}/api/v1/open/atlas/snapshots/self-check?tenant=self-check"),
                token: Some(token),
                expect: &[200, 404],
                body: None,
                idempotency_key: None,
            },
        )
        .await,
    );

    // 7) 基线：不带令牌 —— 401 才能证明鉴权闸在工作。
    results.push(
        run_exe(
            &client,
            ExeCall {
                id: "no_token",
                label: "不带令牌（基线）",
                method: "GET",
                url: format!("{base}/api/v1/open/capabilities"),
                token: None,
                expect: &[401],
                body: None,
                idempotency_key: None,
            },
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

/// 一条固定调用：方法 + 固定路径 + 可选请求体 / 幂等键，看状态码是否等于预期。
///
/// 令牌只进请求头，**不进返回值、不进日志**（`detail` 里只有状态码与路径）。
struct ExeCall<'a> {
    id: &'static str,
    label: &'static str,
    method: &'static str,
    url: String,
    token: Option<&'a str>,
    /// 任一状态码都在预期内（如 Atlas 读口 200/404 都算正常）。
    expect: &'static [u16],
    body: Option<Value>,
    idempotency_key: Option<&'a str>,
}

/// 样机只是「库里第一台」：它的网关可能太旧，dry_run 会 409。这不是开放面故障，
/// 如实标「跳过」，别让自检因为随机样机亮红灯。
fn skip_unsupported_sample(mut result: Value) -> Value {
    let unsupported = result["http_status"] == 409
        && result["body"]["error"]["code"] == codes::AGENT_INVESTIGATE_UNSUPPORTED;
    if unsupported {
        result["ok"] = Value::Null;
        result["detail"] = Value::String("跳过：样机网关的 gwlinkd 版本不支持调查下发".to_string());
    }
    result
}

async fn run_exe(client: &reqwest::Client, call: ExeCall<'_>) -> Value {
    let ExeCall {
        id,
        label,
        method,
        url,
        token,
        expect,
        body,
        idempotency_key,
    } = call;
    let started = Instant::now();
    let expect_value = if expect.len() == 1 {
        json!(expect[0])
    } else {
        json!(expect)
    };
    let expect_text = expect
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(" / ");
    let mut request = if method.eq_ignore_ascii_case("POST") {
        client.post(&url)
    } else {
        client.get(&url)
    };
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(key) = idempotency_key {
        request = request.header("idempotency-key", key);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    match request.send().await {
        Ok(response) => {
            let status = response.status().as_u16();
            let raw = response.text().await.unwrap_or_default();
            let latency = started.elapsed().as_millis() as u64;
            let ok = expect.contains(&status);
            json!({
                "id": id,
                "label": label,
                "method": method,
                "path": path_of(&url),
                "expect": expect_value,
                "http_status": status,
                "ok": ok,
                "latency_ms": latency,
                "detail": if ok {
                    format!("{method} {} → {status}（符合预期）", path_of(&url))
                } else {
                    format!("{method} {} → {status}（预期 {expect_text}）", path_of(&url))
                },
                "body": body_view(&raw),
            })
        }
        Err(err) => {
            let latency = started.elapsed().as_millis() as u64;
            json!({
                "id": id,
                "label": label,
                "method": method,
                "path": path_of(&url),
                "expect": expect_value,
                "http_status": Value::Null,
                "ok": false,
                "latency_ms": latency,
                "detail": format!("{method} {} 失败：{err}", path_of(&url)),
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
                    "description": "按「客户 + 主机 IP」寻址：三个业务字段全部必填。中心铸 command_id 并投到网关队列；必须带 Idempotency-Key，同 key 同参数重试返回原 command_id。`?dry_run=true` 只做鉴权 / 幂等键 / 题面 / 寻址 / gwlinkd 版本校验，返回 202 形状但不写命令、不入队。",
                    "tags": ["investigation"],
                    "parameters": [
                        {
                            "name": "Idempotency-Key",
                            "in": "header",
                            "required": true,
                            "description": "调用方生成的幂等键（≤128 字节）",
                            "schema": { "type": "string" }
                        },
                        {
                            "name": "dry_run",
                            "in": "query",
                            "required": false,
                            "description": "true = 只做校验、返回 202 形状但不入队（自检 / 联调用）；默认 false",
                            "schema": { "type": "boolean", "default": false }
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
                            "description": "已受理（只代表网关队列收到，不代表 agentd 已执行）；dry_run=true 时返回校验形状，不含 command_id / evidence",
                            "content": { "application/json": { "schema": { "oneOf": [
                                { "$ref": "#/components/schemas/OpenLaunchInvestigationResponse" },
                                { "$ref": "#/components/schemas/OpenLaunchInvestigationDryRun" }
                            ] } } }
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
                        "reason": { "type": ["string", "null"], "description": "未上报时的原因；grant_reported=false 不等于全关" },
                        "investigation_runtime": { "$ref": "#/components/schemas/OpenInvestigationRuntime" }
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
                        "reason": { "type": ["string", "null"], "description": "未上报时的原因；grant_reported=false 不等于全关" },
                        "investigation_runtime": { "$ref": "#/components/schemas/OpenInvestigationRuntime" }
                    }
                },
                "OpenInvestigationRuntime": {
                    "type": ["object", "null"],
                    "description": "网关上报的调查运行态（≤60s 新鲜度）：在飞队列头、等待容量/排队数、配额快照。null = 旧网关还没上报。",
                    "properties": {
                        "in_flight": {
                            "type": ["object", "null"],
                            "properties": {
                                "command_id": { "type": "string" },
                                "topic": { "type": "string" },
                                "requested_at": { "type": "string", "format": "date-time" },
                                "claimed_at": { "type": ["string", "null"], "format": "date-time" },
                                "acked_at": { "type": ["string", "null"], "format": "date-time" },
                                "outcome": { "type": ["string", "null"] },
                                "detail": { "type": ["string", "null"] }
                            }
                        },
                        "queue_depth": { "type": "integer", "description": "等待队列容量（不含在飞那条；固定 3）" },
                        "queued": { "type": "integer", "description": "当前等待条数（不含在飞那条）" },
                        "quota": {
                            "type": "object",
                            "properties": {
                                "limit": { "type": "integer" },
                                "remaining": { "type": ["integer", "null"] },
                                "reset_at": { "type": ["string", "null"], "format": "date-time" }
                            }
                        }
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
                            "enum": ["disk", "load", "accounts", "persistence", "exposure", "telemetry-health", "flow-watch"],
                            "description": "调查题面（闭集）"
                        },
                        "external_ref": {
                            "type": "string",
                            "maxLength": 200,
                            "description": "调用方自己的工单 / 事件号（只做对账，不随 wire 下发）"
                        },
                        "on_busy": {
                            "type": "string",
                            "enum": ["reject", "queue"],
                            "default": "reject",
                            "description": "同一主机已有未回执调查时的行为：reject 直接 409；queue 排 FIFO 等待（深度由网关固定为 3）"
                        },
                        "duration_seconds": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 1800,
                            "description": "flow-watch：限时观测时长（1..=1800 秒，缺省 600）；仅 topic=flow-watch"
                        },
                        "cidrs": {
                            "type": "array",
                            "maxItems": 64,
                            "items": { "type": "string" },
                            "description": "flow-watch：关注网段（IPv4/IPv6 CIDR，主机位为 0、不重复；缺省 RFC1918 + IPv6 ULA）"
                        },
                        "ports": {
                            "type": "array",
                            "maxItems": 64,
                            "items": { "type": "integer", "minimum": 1, "maximum": 65535 },
                            "description": "flow-watch：关注端口（1..=65535、不重复；缺省常见横向移动端口）"
                        },
                        "ifname": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": 15,
                            "pattern": "^[A-Za-z0-9_.@-]+$",
                            "description": "flow-watch：限定网卡名（1..=15 字符，不能为 auto；缺省全部物理网卡）"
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
                        "on_busy": { "type": ["string", "null"], "enum": ["reject", "queue", null] },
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
                "OpenLaunchInvestigationDryRun": {
                    "type": "object",
                    "description": "dry_run=true 的 202 回执：只证明报文能通过校验，不代表任务已下发。",
                    "properties": {
                        "dry_run": { "type": "boolean", "enum": [true] },
                        "agent_id": { "type": "string" },
                        "gateway_id": { "type": "string" },
                        "topic": { "type": "string" },
                        "external_ref": { "type": ["string", "null"] },
                        "on_busy": { "type": ["string", "null"], "enum": ["reject", "queue", null] },
                        "state": { "type": "string", "enum": ["validated"] },
                        "target": {
                            "type": "object",
                            "properties": {
                                "type": { "type": "string" },
                                "ids": { "type": "array", "items": { "type": "string" } }
                            }
                        }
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
                        "on_busy": { "type": ["string", "null"], "enum": ["reject", "queue", null] },
                        "state": { "type": "string" },
                        "requested_at": { "type": "string", "format": "date-time" },
                        "dispatched_at": { "type": ["string", "null"], "format": "date-time" },
                        "runtime": { "$ref": "#/components/schemas/OpenInvestigationRuntime" },
                        "target": {
                            "type": ["object", "null"],
                            "description": "下发回执（中心命令队列）",
                            "properties": {
                                "state": { "type": "string" },
                                "result_status": { "type": ["integer", "null"] },
                                "result_error": { "type": ["string", "null"] },
                                "retry_after_seconds": {
                                    "type": ["integer", "null"],
                                    "description": "409 investigation_in_flight 时按在飞命令估算的等待秒数"
                                },
                                "in_flight": {
                                    "type": ["object", "null"],
                                    "description": "409 时被拦住的那条在飞命令",
                                    "properties": {
                                        "command_id": { "type": "string" },
                                        "topic": { "type": "string" },
                                        "requested_at": { "type": ["string", "null"], "format": "date-time" },
                                        "claimed_at": { "type": ["string", "null"], "format": "date-time" }
                                    }
                                },
                                "quota": {
                                    "type": ["object", "null"],
                                    "description": "网关受理（202）或拒绝（409/429）时的配额快照",
                                    "properties": {
                                        "limit": { "type": "integer" },
                                        "remaining": { "type": ["integer", "null"] },
                                        "reset_at": { "type": ["string", "null"], "format": "date-time" }
                                    }
                                }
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
            vec![
                "cidrs",
                "customer_id",
                "duration_seconds",
                "external_ref",
                "host_ip",
                "ifname",
                "on_busy",
                "ports",
                "topic"
            ]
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

    /// dry_run 是契约的一部分：查询参数与返回形状都要在 spec 里，
    /// 否则控制台 / 第三方按文档生成的客户端会漏掉它。
    #[test]
    fn the_spec_documents_dry_run_and_its_shape() {
        let document = openapi_document(None);
        let parameters = document["paths"]["/api/v1/open/investigations"]["post"]["parameters"]
            .as_array()
            .expect("parameters");
        let dry_run = parameters
            .iter()
            .find(|parameter| parameter["name"] == "dry_run")
            .expect("dry_run parameter");
        assert_eq!(dry_run["in"], "query");
        assert_eq!(dry_run["schema"]["type"], "boolean");
        assert_eq!(
            document["components"]["schemas"]["OpenLaunchInvestigationDryRun"]["properties"]["state"]
                ["enum"],
            json!(["validated"])
        );
    }

    #[test]
    fn public_url_and_listener_helpers_cover_the_shapes_we_accept() {
        assert_eq!(
            host_of_public_url("https://open.example.com").as_deref(),
            Some("open.example.com")
        );
        assert_eq!(
            host_of_public_url("https://open.example.com:443/path").as_deref(),
            Some("open.example.com")
        );
        assert_eq!(
            host_of_public_url("https://user:pass@open.example.com:443").as_deref(),
            Some("open.example.com")
        );
        assert_eq!(
            host_of_public_url("https://[2001:db8::1]:443").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(host_of_public_url("ftp://open.example.com"), None);
        assert_eq!(
            listener_socket("0.0.0.0:3104")
                .map(|addr| addr.to_string())
                .as_deref(),
            Some("127.0.0.1:3104")
        );
        assert_eq!(
            listener_socket("[::]:3104")
                .map(|addr| addr.to_string())
                .as_deref(),
            Some("127.0.0.1:3104")
        );
        assert_eq!(
            listener_socket("10.0.0.5:3104")
                .map(|addr| addr.to_string())
                .as_deref(),
            Some("10.0.0.5:3104")
        );
    }

    #[test]
    fn expiry_labels_are_human_readable() {
        let now = chrono::Utc::now().timestamp();
        assert!(days_label(now + 10 * 86_400).contains("10 天后到期"));
        assert!(days_label(now - 2 * 86_400).contains("已过期"));
        assert!(!not_after_label(now).is_empty());
    }

    /// 自签证书：详情读得到，但系统信任链不认 —— 两条链路必须分开。
    /// 这条测试防的是「能握手 = 证书有效」的误报。
    #[tokio::test]
    async fn tls_metadata_and_verification_are_separate() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["open.example.com".to_string()])
                .expect("self-signed cert");
        let cert_der = cert.der().clone();
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            // 两次：一次读详情（不校验证书），一次做系统信任链校验。
            for _ in 0..2 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let _ = acceptor.accept(stream).await;
            }
        });

        let meta = tls_certificate_metadata("open.example.com", addr, Duration::from_secs(2))
            .await
            .expect("metadata");
        assert!(!meta.subject.is_empty(), "{meta:?}");
        assert!(meta.not_after_ts > chrono::Utc::now().timestamp());

        let verify =
            verify_tls_handshake("open.example.com", addr, Duration::from_secs(2), None).await;
        assert!(verify.is_err(), "self-signed must not verify: {verify:?}");

        let _ = server.await;
    }
}
