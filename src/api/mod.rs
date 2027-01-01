// WistCenter 管理面 / 网关面 HTTP API。

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::{
    Router,
    extract::{Extension, OriginalUri, Request, connect_info::ConnectInfo},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{Next, from_fn},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};

use wist_contracts::agent_channel::{FACT_EXTRACT_SEGMENT, SELF_CHECK_SEGMENT, WATCH_FLOW_SEGMENT};
use wist_control::ControlCenterTrustBundle;

use crate::{
    config::CenterConfig, credentials::CredentialVerifier, infra::ArtifactStore, infra::Store,
};

mod admin_auth;
mod admin_ops;
/// 中心下发调查：发起 / 任务状态 / 报告正文（`gateway.agent-investigate`）。
mod agent_channels;
mod agent_investigations;
/// Atlas 推送数据快照：内网接收、落文件、读回。
mod atlas_data;
/// 稳定错误码词表（`{ "error": { "code": … } }` 里 `code` 的唯一来源）。
pub mod codes;
mod commands;
mod customers;
pub mod error;
pub use error::{ApiError, ProtocolError, ProtocolErrorEnvelope, Severity};
mod agent_ca;
mod extract;
mod gateway_ops;
/// 网关控制台代理（经 gwlinkd 出站长轮询隧道）。
mod gateway_proxy_api;
mod install;
mod interface_specs;
/// 中心灯塔实测运行态开关（管理面热切换）。
mod light_settings;
/// 灯塔节点注册与测试许可拉取（网关面）。
mod lighthouse;
/// 开放面探活 + OpenAPI 文档（管理面「接口可用性」页的数据源）。
mod open_api_admin;
/// 开放面鉴权：wist-cred Bearer token + `api` 角色 + 对象级授权。
mod open_auth;
/// 第三方下发调查：发起 / 任务状态。
mod open_investigations;
/// 开放面的发现能力：全局题面 / 按客户+IP 找 Agent / 调查授权。
mod open_lookup;
mod rate_limit;
mod rollout;
mod version;
mod wparse_proxy_api;
mod wparse_release_api;

/// 网关上报的日志摘要上限（字节）。
///
/// gwlinkd 自己已经截到 8 KiB；这里是**服务端的第二道闸** —— 不信任上报方的大小
/// （一个被改的网关可以把整库撑成 TB）。超了就按字符边界截，不让半个 UTF-8 字入库。
pub(crate) const MAX_LOG_EXCERPT_BYTES: usize = 16 * 1024;

/// 截断并清洗上报的日志摘要（空串 → `None`）。
pub(crate) fn bounded_log_excerpt(excerpt: Option<String>) -> Option<String> {
    let mut text = excerpt?;
    if text.trim().is_empty() {
        return None;
    }
    if text.len() > MAX_LOG_EXCERPT_BYTES {
        let mut cut = MAX_LOG_EXCERPT_BYTES;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n…\n");
    }
    Some(text)
}

/// `tenant_id` / `customer_id` 会成为 wparse tag 的 value：只允许 tag-safe 字符集
/// （D2，与 wparse `validate_tags` 同口径；gwlinkd 写 `.env` 前还会再校验一次）。
pub(crate) fn is_tag_safe(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(ch, '_' | '.' | ':' | '/' | '=' | '@' | '+' | ',' | '-')
        })
}

use admin_ops::{
    admin_advance_upgrade_plan, admin_approve_upgrade_plan, admin_bind_gateway_customer,
    admin_cancel_job, admin_cancel_upgrade_plan, admin_create_gateway_instance,
    admin_create_upgrade_plan, admin_delete_upgrade_plan, admin_dispatch_global_policy,
    admin_get_agent_history, admin_get_gateway_history, admin_get_gateway_initial_config,
    admin_get_gateway_uptime, admin_get_job, admin_get_release_job, admin_latest_bind_command,
    admin_list_agents, admin_list_gateway_agents, admin_list_gateway_binding_history,
    admin_list_gateway_instances, admin_list_gateway_lifecycle, admin_list_gateway_status,
    admin_list_jobs, admin_list_package_sources, admin_list_release_jobs, admin_list_releases,
    admin_list_upgrade_plans, admin_package_source_latest, admin_publish_release,
    admin_publish_release_batch, admin_release_gateway_wp_ins_id, admin_resolve_cos,
    admin_resolve_github_release, admin_resolve_hub, admin_retry_upgrade_plan,
    admin_rotate_gateway_link_token, admin_set_gateway_archived, admin_set_gateway_quarantined,
    admin_set_release_status, admin_set_upgrade_plan_archived, admin_show_gateway_status,
    admin_view_gateway_list, admin_view_upgrade_plan,
};
use atlas_data::{
    admin_get_external_addresses, get_atlas_snapshot, get_gateway_atlas_snapshot,
    put_atlas_snapshot,
};
use gateway_ops::{
    download_release_artifact, get_gateway_initial_config, get_gateway_upgrade_plan,
    options_gateway_initial_config, query_gateway_initialization_status, register_gateway,
    renew_gateway_credential, report_gateway_upgrade_result, submit_agent_status,
    submit_gateway_status, verify_gateway_credential,
};
use wparse_proxy_api::{
    admin_command_status, admin_latest_diagnose, admin_report_agents, admin_restart_gateway,
    admin_run_diagnose, issue_proxy_token, poll_command, report_command_result, revoke_proxy_token,
};
use wparse_release_api::{
    admin_list_wparse_repos, admin_list_wparse_tags, admin_publish_wparse_release,
};

/// 提取 peer 连接信息（限流按 IP 分桶用；忽略可伪造的 `x-real-ip` / `x-forwarded-for`）。
///
/// axum 0.8 起 `Option<T>` 要求 `T: OptionalFromRequestParts`，而 `ConnectInfo<T>` 只实现了
/// `FromRequestParts`（0.8 里实现了前者的只有 `MatchedPath` / `Path` / `Extension`），
/// 因此包一层 `Extension`。语义与原来一致：取不到连接信息即 `None`（测试里 `oneshot`
/// 不带 connect info 走的就是这条）。
pub type PeerConnectInfo = Option<Extension<ConnectInfo<SocketAddr>>>;

#[derive(Debug, Clone)]
pub struct ApiState {
    pub config: CenterConfig,
    pub store: Arc<dyn Store>,
    pub artifact_store: Arc<dyn ArtifactStore>,
    pub rate_limits: Arc<Mutex<rate_limit::RateLimitState>>,
    /// 网关客户端证书 CA（CA-G）：`register` 据此按 CSR 签每网关一张客户端证书。
    pub gateway_ca: Arc<crate::infra::gateway_ca::GatewayCa>,
    /// 规则发布兼容入口（命令队列 + proxy token）；未启用时为 `None`。
    pub proxy: Option<Arc<crate::wparse_proxy::WparseProxy>>,
    /// 远程包下载任务的串行队列（发布端点只入队，worker 后台取包 / 校验 / 镜像 / 落库）。
    pub jobs: Arc<crate::infra::JobQueue>,
    /// 程序访问凭据（`[credentials]` 启用时存在）：管理面 Bearer token 先在这里验。
    pub credentials: Option<CredentialVerifier>,
}

/// 控制中心是否要求 TLS：按 `public_url` scheme 推导（https → true，http → false）。
/// 避免 HTTP 演示端点被网关按"必须 TLS"连接而失败。
pub(crate) fn control_center_tls_required(config: &CenterConfig) -> bool {
    config.public_url.trim_start().starts_with("https://")
}

/// 从 center 配置构造控制中心信任包：`ca_cert`（PEM）→ `ca_bundle`（公钥），
/// `public_url` → 端点 / server_name / expected_san。未配置 CA → None。
pub(crate) fn build_control_center_trust_bundle(
    config: &CenterConfig,
    gateway_id: &str,
) -> Option<ControlCenterTrustBundle> {
    let ca_bundle = config.ca_cert.clone()?;
    let host = config
        .public_url
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split(':')
        .next()
        .unwrap_or_default()
        .to_string();
    Some(ControlCenterTrustBundle {
        trust_bundle_id: format!("trust-{gateway_id}-1"),
        control_endpoint: config.public_url.clone(),
        ca_bundle,
        server_name: host.clone(),
        expected_san: host,
        issued_at: None,
        expires_at: None,
    })
}

/// 为 Gateway 初始化相关端点统一补 CORS 响应头，确保浏览器能读取状态与认证失败。
async fn gateway_initial_config_cors(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, accept"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("cache-control"),
    );
    response
}

/// 开放面的 CORS：控制台「接口可用性」页要**从浏览器里直接执行**接口（页面在 `:8443`，
/// 开放面在 `:3104`），跨域没这组头就一个都跑不了。
///
/// 只对 `/api/v1/open/**` 生效 —— 管理面 / 网关面不吃这套头，避免外部网页"能调管理面"的错觉。
/// 预检（`OPTIONS`）直接答 `204`：不让它落进鉴权与 `405` 兵底，否则浏览器连预检都过不去。
///
/// 为什么是 `*` 而不是白名单：开放面的身份全在 `Authorization` 头里（没有 cookie、没有客户端
/// 证书），浏览器不会替第三方自动带上；而现场对外地址可能是域名 / NAT / 回环任意组合，
/// 白名单只会变成"换个地址就调不动"。要收窄请用角色，不要指望 CORS。
async fn open_api_cors(request: Request, next: Next) -> Response {
    let path = request.uri().path().to_string();
    if !(path == "/api/v1/open" || path.starts_with("/api/v1/open/")) {
        return next.run(request).await;
    }
    let preflight = request.method() == Method::OPTIONS;
    let mut response = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    if preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        // 第三方会带的就这三个：令牌、JSON、幂等键（少一个，预检就把请求拦下了）。
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("authorization, content-type, idempotency-key"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
    }
    response
}

/// 未命中任何路由（`404`）：也折成统一信封 —— 默认 axum 回的是空体 `404`，绕过 `{ "error": … }` 契约。
async fn fallback_not_found(OriginalUri(uri): OriginalUri) -> Response {
    log::warn!("unmatched route: {uri}");
    ApiError::not_found(codes::ROUTE_NOT_FOUND, "route not found").into_response()
}

/// 路由存在但方法不允许（`405`）：同样折成信封（axum 默认给裸 `405`）。
async fn fallback_method_not_allowed(method: Method, OriginalUri(uri): OriginalUri) -> Response {
    log::warn!("method not allowed: {method} {uri}");
    ApiError::new(
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        codes::METHOD_NOT_ALLOWED,
        "method not allowed",
    )
    .into_response()
}

pub fn router(
    config: CenterConfig,
    store: Arc<dyn Store>,
    gateway_ca: Arc<crate::infra::gateway_ca::GatewayCa>,
    proxy: Option<Arc<crate::wparse_proxy::WparseProxy>>,
    credentials: Option<CredentialVerifier>,
) -> Router {
    // 未拆面的单 listener：网关面 + 管理面；**不**含开放面（见 `ListenerScope::Combined`）。
    scoped_router(
        state_of(config, store, gateway_ca, proxy, credentials, true),
        ListenerScope::Combined,
    )
}

/// 构造共享状态（两个监听面各用一份，字段都是 `Arc` / `Clone`）。
///
/// `start_release_worker`：只在**管理面**（或单 listener 模式）起下载 worker —— 网关面虽然也
/// 共享同一个 store，但不接发布请求，没必要再起一个空转的 worker。
fn state_of(
    config: CenterConfig,
    store: Arc<dyn Store>,
    gateway_ca: Arc<crate::infra::gateway_ca::GatewayCa>,
    proxy: Option<Arc<crate::wparse_proxy::WparseProxy>>,
    credentials: Option<CredentialVerifier>,
    start_release_worker: bool,
) -> ApiState {
    let artifact_store = crate::infra::build_artifact_store(&config);
    let package_hub = config.package_hub.clone().map(Arc::new);
    let jobs = crate::infra::release_job_queue_with_hub(
        store.clone(),
        artifact_store.clone(),
        package_hub,
    );
    // 管理面起 worker；网关面虽然共享同一个 store，但不接发布请求，没必要再起一个空转的 worker。
    // 测试想检查「排队中」的形状就直接 `store.create_job`，不要走 HTTP 发布端点 ——
    // `JobQueue::enqueue` 里的懒启动会把 worker 拉起来把任务跑掉。
    if start_release_worker {
        jobs.start();
    }
    ApiState {
        config,
        store,
        artifact_store,
        rate_limits: Arc::new(Mutex::new(rate_limit::RateLimitState::default())),
        gateway_ca,
        proxy,
        jobs,
        credentials,
    }
}

/// 监听面：决定一个 listener 只允许哪些路由（**默认拒绝**）。
///
/// 公网 listener 只挂网关面，管理面永远不在公网上——即使 admin token 泄露，攻击面也不包含
/// `/api/v1/admin/**`。新增路由**不会**自动出现在任何一面，必须显式加进 [`ListenerScope::allows`]。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerScope {
    /// 公网：`/api/v1/gateway/**` + `/api/v1/releases/artifact/**` + `/api/v1/version`。
    Gateway,
    /// 内网：`/api/v1/admin/**` + `/api/v1/interfaces/**`（公开 AI 文档）+ `/api/v1/version`。
    Admin,
    /// 可选独立内网 listener：只放平台服务路由（`/api/v1/open/atlas/**`）+ `/api/v1/version`。
    /// 面向 Atlas / ingest 等平台内部服务；未配置 `server.internal_addr` 时这些路由
    /// 随 [Self::Open] listener 暴露（同在 `/api/v1/open` 前缀下）。
    Internal,
    /// 开放面：`/api/v1/open/**`（含平台服务路由 `/api/v1/open/atlas/**`）+ `/api/v1/version`。
    Open,
    /// 未拆面的单 listener（旧行为）：网关面 + 管理面，**刻意不含开放面**。
    ///
    /// 第三方入口必须独立 listener（独立端口 / 独立白名单 / 独立 TLS 证书）；
    /// 平台服务路由也走开放面 listener（除非显式配了独立 `server.internal_addr`）。
    Combined,
}

impl ListenerScope {
    /// 前缀白名单。`/api/v1/version` 两侧都放（页面左下角版本号，未登录也要答）。
    fn allows(self, path: &str) -> bool {
        if path == "/api/v1/version" {
            return true;
        }
        match self {
            ListenerScope::Gateway => {
                path == "/api/v1/gateway"
                    || path.starts_with("/api/v1/gateway/")
                    // 制品下载：gwlinkd 的升级流程要从中心取包
                    // （`/api/v1/releases/artifact/{component}/{version}/{filename}`）。
                    // 它不是管理面 —— 只按已发布的 component/version/filename 读文件，
                    // 且路由层自己做段校验（拒 `..`、分隔符）。
                    || path.starts_with("/api/v1/releases/artifact/")
            }
            ListenerScope::Admin => {
                path == "/api/v1/admin"
                    || path.starts_with("/api/v1/admin/")
                    || path == "/api/v1/interfaces"
                    || path.starts_with("/api/v1/interfaces/")
            }
            ListenerScope::Internal => {
                path == "/api/v1/open/atlas" || path.starts_with("/api/v1/open/atlas/")
            }
            ListenerScope::Open => path == "/api/v1/open" || path.starts_with("/api/v1/open/"),
            ListenerScope::Combined => {
                ListenerScope::Gateway.allows(path) || ListenerScope::Admin.allows(path)
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ListenerScope::Gateway => "gateway",
            ListenerScope::Admin => "admin",
            ListenerScope::Internal => "internal",
            ListenerScope::Open => "open",
            ListenerScope::Combined => "combined",
        }
    }
}

/// 公网面：只挂网关路由（mTLS 由调用方的 TLS 配置保证）。
pub fn gateway_router(
    config: CenterConfig,
    store: Arc<dyn Store>,
    gateway_ca: Arc<crate::infra::gateway_ca::GatewayCa>,
    proxy: Option<Arc<crate::wparse_proxy::WparseProxy>>,
    credentials: Option<CredentialVerifier>,
) -> Router {
    scoped_router(
        state_of(config, store, gateway_ca, proxy, credentials, false),
        ListenerScope::Gateway,
    )
}

/// 内网面：只挂管理路由（浏览器不带客户端证书，用服务器证书 TLS + Bearer admin token）。
pub fn admin_router(
    config: CenterConfig,
    store: Arc<dyn Store>,
    gateway_ca: Arc<crate::infra::gateway_ca::GatewayCa>,
    proxy: Option<Arc<crate::wparse_proxy::WparseProxy>>,
    credentials: Option<CredentialVerifier>,
) -> Router {
    scoped_router(
        state_of(config, store, gateway_ca, proxy, credentials, true),
        ListenerScope::Admin,
    )
}

/// 可选独立平台服务面（**内网**）：只挂 `/api/v1/open/atlas/**` + `/api/v1/version`。
///
/// 未配置 `server.internal_addr` 时，平台服务路由随 [open_router]（`/api/v1/open/**`）
/// 一起暴露。第一阶段鉴权复用 admin / api bearer（见 `admin_auth::require_atlas_data_bearer`）。
pub fn internal_router(
    config: CenterConfig,
    store: Arc<dyn Store>,
    gateway_ca: Arc<crate::infra::gateway_ca::GatewayCa>,
    proxy: Option<Arc<crate::wparse_proxy::WparseProxy>>,
    credentials: Option<CredentialVerifier>,
) -> Router {
    scoped_router(
        state_of(config, store, gateway_ca, proxy, credentials, false),
        ListenerScope::Internal,
    )
}

/// 开放面：只挂 `/api/v1/open/**` + `/api/v1/version`（含平台服务路由 `/api/v1/open/atlas/**`）。
///
/// 第三方没有网关客户端证书，身份只来自 wis-cred 的 Bearer token；
/// 因此 main 里用 server-only TLS（不校客户端证书）。
pub fn open_router(
    config: CenterConfig,
    store: Arc<dyn Store>,
    gateway_ca: Arc<crate::infra::gateway_ca::GatewayCa>,
    proxy: Option<Arc<crate::wparse_proxy::WparseProxy>>,
    credentials: Option<CredentialVerifier>,
) -> Router {
    scoped_router(
        state_of(config, store, gateway_ca, proxy, credentials, false),
        ListenerScope::Open,
    )
}

/// 在完整路由外面套一层前缀闸：不在本面白名单里的路径一律 404（统一错误信封）。
fn scoped_router(state: ApiState, scope: ListenerScope) -> Router {
    router_for(state).layer(from_fn(move |req: Request, next: Next| {
        scope_guard(scope, req, next)
    }))
}

async fn scope_guard(scope: ListenerScope, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if scope.allows(&path) {
        next.run(req).await
    } else {
        log::warn!(
            "route not exposed on the {} listener: {path}",
            scope.as_str()
        );
        ApiError::not_found(codes::ROUTE_NOT_FOUND, "route not found").into_response()
    }
}

/// 以给定 state 构建路由（测试与运行共用）。
pub fn router_for(state: ApiState) -> Router {
    Router::new()
        // 中心版本（**公开、无鉴权**）：页面左下角常驻显示前后端版本，未登录也要答。见 api/version.rs。
        .route("/api/v1/version", get(version::center_version))
        // 网关面：ReceiveGatewayStatusReport
        .route("/api/v1/gateway/status", post(submit_gateway_status))
        // 网关面：Gateway 上报其下 Agent 状态
        .route("/api/v1/gateway/agents/status", post(submit_agent_status))
        // 网关面：WarpGateway 持注册 Token 注册（RegisterGatewayFlow）
        .route("/api/v1/gateway/register", post(register_gateway))
        // 网关面：前置环境准备脚本（curl ... | bash）——公开、无令牌（补 tar/docker/compose）
        .route(
            "/api/v1/gateway/prepare-script",
            get(install::get_gateway_prepare_script),
        )
        // 网关面：全量安装（curl ... | bash）——一次性接入券鉴权，返回 shell 脚本
        .route(
            "/api/v1/gateway/install-all",
            get(install::get_gateway_install_all),
        )
        // 网关面：只装宿主侧 gwlinkd（网关已部署时用；curl ... | bash）——一次性接入券鉴权
        .route(
            "/api/v1/gateway/install-linkd",
            get(install::get_gateway_install_linkd),
        )
        // 网关面：手动升级脚本（短命签名；`curl ... | bash` 打开的就是它）
        .route(
            "/api/v1/gateway/upgrade-script",
            get(install::get_gateway_upgrade_script),
        )
        // 网关面：链接上级 link-upstream（初始化 URL 指向此端点；返回 application/json）
        .route(
            "/api/v1/gateway/link-upstream",
            get(get_gateway_initial_config)
                .options(options_gateway_initial_config)
                .layer(from_fn(gateway_initial_config_cors)),
        )
        // 网关面：轮换网关客户端证书（RenewGatewayCredential，旧证书作废）
        .route(
            "/api/v1/gateway/credentials:renew",
            post(renew_gateway_credential),
        )
        // 网关面：给网关本地 agent CA 公钥签中间 CA 证书（A 方案：中心 CA-G 背书）
        .route(
            "/api/v1/gateway/agent-ca",
            post(agent_ca::sign_gateway_agent_ca),
        )
        .route(
            "/api/v1/gateway/agent-ca/root",
            get(agent_ca::get_agent_ca_root),
        )
        // 网关面：校验通讯凭据（VerifyGatewayCredentialFlow）。
        // 路径用斜杠形式是历史原因：axum ≤0.7 把段首 `:` 当路径参数，无法与 credentials:renew 共存。
        // axum 0.8（matchit 0.8）已把 `:` 当字面量，该限制不再存在；路径保持不变以免破坏网关侧 wire 兼容。
        .route(
            "/api/v1/gateway/credentials/verify",
            post(verify_gateway_credential),
        )
        // 网关面：查询网关初始化状态（QueryGatewayInitializationStatus）
        .route(
            "/api/v1/gateway/initialization-status",
            get(query_gateway_initialization_status)
                .options(options_gateway_initial_config)
                .layer(from_fn(gateway_initial_config_cors)),
        )
        // 网关面：取升级目标（GetGatewayUpgradePlan，CR-002 C2）
        .route(
            "/api/v1/gateway/upgrade-plan",
            get(get_gateway_upgrade_plan),
        )
        // 网关面：升级结果回执（ReportGatewayUpgradeResult，CR-002 C2）
        .route(
            "/api/v1/gateway/upgrade-result",
            post(report_gateway_upgrade_result),
        )
        // 管理面：下发全局策略（DispatchGlobalPolicyFlow）
        .route(
            "/api/v1/admin/policies/global",
            post(admin_dispatch_global_policy),
        )
        // 管理面：指令资源（center-open-api.md §6）。create / dispatch / cancel / 查询。
        .route(
            "/api/v1/admin/commands",
            post(commands::create_command).get(commands::list_commands),
        )
        .route(
            "/api/v1/admin/commands/{command_id}",
            get(commands::get_command),
        )
        .route(
            "/api/v1/admin/commands/{command_id}/targets/{target_command_id}",
            get(commands::get_target_command),
        )
        .route(
            "/api/v1/admin/commands/{command_id}/dispatch",
            post(commands::dispatch_command),
        )
        .route(
            "/api/v1/admin/commands/{command_id}/cancel",
            post(commands::cancel_command),
        )
        // 旧入口：一个发布周期后删除（410 + Location）。
        .route(
            "/api/v1/gateway/agents/dispatch",
            post(commands::agent_fleet_dispatch_moved),
        )
        // 管理面：创建网关实例（AdminCreateGatewayInstance，POST /api/v1/admin/gateways/instances）
        .route(
            "/api/v1/admin/gateways/instances",
            post(admin_create_gateway_instance),
        )
        // 管理面：实例列表（含生命周期状态）
        .route(
            "/api/v1/admin/gateways/instances",
            get(admin_list_gateway_instances),
        )
        // 管理面：绑定网关到客户
        .route(
            "/api/v1/admin/gateways/bind",
            post(admin_bind_gateway_customer),
        )
        // 管理面：显式释放已归档网关的实例号（释放后可被其他网关使用）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/wp-ins-id:release",
            post(admin_release_gateway_wp_ins_id),
        )
        // 管理面：实例初始配置（admin 侧查询）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/config",
            get(admin_get_gateway_initial_config),
        )
        // 管理面：生成/轮换一次性接入券（LINK_TOKEN，明文仅返回一次）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/link-token",
            post(admin_rotate_gateway_link_token),
        )
        // 管理面：wparse-proxy token（WarpStation 设备 Token；明文仅返回一次）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/wparse-proxy-token",
            post(issue_proxy_token).delete(revoke_proxy_token),
        )
        // 网关面：规则发布命令通道（mTLS；gwlinkd 短轮询）
        .route("/api/v1/gateway/commands", get(poll_command))
        .route(
            "/api/v1/gateway/commands/{command_id}/result",
            post(report_command_result),
        )
        // 网关面：灯塔节点注册 + 测试许可拉取（mTLS；复用 gateway 节点身份）
        .route(
            "/api/v1/gateway/lighthouse/nodes",
            post(lighthouse::register_lighthouse_node),
        )
        .route(
            "/api/v1/gateway/lighthouse/tasks",
            get(lighthouse::pull_lighthouse_tasks),
        )
        .route(
            "/api/v1/gateway/lighthouse/external-addresses",
            get(lighthouse::pull_lighthouse_external_addresses),
        )
        // 管理面：已注册灯塔节点列表（节点态势按 node_gateway_id 关联区分网关 / 探灯）
        .route(
            "/api/v1/admin/lighthouse/nodes",
            get(lighthouse::admin_list_lighthouse_nodes),
        )
        // 管理面：中心签发给客户的探测授权列表（只读，不返回取件号）
        .route(
            "/api/v1/admin/lighthouse/tasks",
            get(lighthouse::admin_list_lighthouse_tasks),
        )
        // 管理面：客户外部地址快照视图（Atlas → Center 快照，按 tenant 解析后只读返回）
        .route(
            "/api/v1/admin/external-addresses",
            get(admin_get_external_addresses),
        )
        // 管理面：客户列表 + 每个客户的外部地址（去重合并绑定/快照来源）
        .route(
            "/api/v1/admin/customers",
            get(customers::admin_list_customers),
        )
        // 管理面：中心灯塔实测运行态开关（热生效，不重启）
        .route(
            "/api/v1/admin/light/settings",
            get(light_settings::view_light_settings)
                .put(light_settings::update_light_settings),
        )
        // 网关面：控制台代理（gwlinkd 长轮询 + 结果回填，mTLS）
        .route(
            "/api/v1/gateway/proxy-requests",
            get(gateway_proxy_api::poll_proxy_request),
        )
        .route(
            "/api/v1/gateway/proxy-requests/{request_id}/result",
            post(gateway_proxy_api::report_proxy_result),
        )
        // 管理面：网关控制台代理（center admin + x-wist-gateway-token 维护码）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/proxy/{*path}",
            any(gateway_proxy_api::admin_proxy_gateway),
        )
        // 管理面：规则 / 配置发布入口（wparse-rules / wparse-infra）。
        // 发布复用 wparse-proxy 的命令队列；gwlinkd relay 原样执行。
        .route("/api/v1/admin/wparse/repos", get(admin_list_wparse_repos))
        .route(
            "/api/v1/admin/wparse/repos/{name}/tags",
            get(admin_list_wparse_tags),
        )
        .route(
            "/api/v1/admin/wparse/repos/{name}/publish",
            post(admin_publish_wparse_release),
        )
        // 管理面：触发一次体检 / 取最近一次报告（kind=diagnose 走同一条命令队列）。
        .route(
            "/api/v1/admin/gateways/{gateway_id}/diagnose",
            post(admin_run_diagnose).get(admin_latest_diagnose),
        )
        // 管理面：下发重启指令 / 查控制命令状态。
        .route(
            "/api/v1/admin/gateways/{gateway_id}/restart",
            post(admin_restart_gateway),
        )
        // 管理面：让网关立即上报一次 Agent 明细 / 数据清单（60s 周期之外的按需刷新）。
        .route(
            "/api/v1/admin/gateways/{gateway_id}/agents/refresh",
            post(admin_report_agents),
        )
        .route(
            "/api/v1/admin/gateways/{gateway_id}/commands/{command_id}",
            get(admin_command_status),
        )
        // 管理面：网关列表聚合（AdminViewGatewayList，GET /api/v1/admin/gateways）
        .route("/api/v1/admin/gateways", get(admin_view_gateway_list))
        // 管理面：状态卡片列表（AdminListGatewayStatus）
        .route(
            "/api/v1/admin/gateways/status",
            get(admin_list_gateway_status),
        )
        // 管理面：单网关状态（AdminShowGatewayStatus）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/status",
            get(admin_show_gateway_status),
        )
        // 管理面：网关在线率（转发 VM avg_over_time）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/status/uptime",
            get(admin_get_gateway_uptime),
        )
        // 管理面：网关历史趋势（转发 VM query_range）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/status/history",
            get(admin_get_gateway_history),
        )
        // 管理面：单 Agent 历史趋势（转发 VM query_range）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/history",
            get(admin_get_agent_history),
        )
        // 管理面：全中心 Agent 状态列表（总览页：版本分布 + 按 agentd_id / IP / 主机名定位）
        .route("/api/v1/admin/agents", get(admin_list_agents))
        // 管理面：某 gateway 下的 Agent 状态列表
        .route(
            "/api/v1/admin/gateways/{gateway_id}/agents",
            get(admin_list_gateway_agents),
        )
        // 管理面：对某台 Agent 下发调查 / 看任务状态（GET）/ 取报告正文（下级路径）。
        // 中心铸 `command_id` 透传给网关（贯通到报告正文与证据库索引）。
        .route(
            "/api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/investigations",
            get(agent_investigations::admin_show_agent_investigations)
                .post(agent_investigations::admin_launch_agent_investigation),
        )
        .route(
            "/api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/investigations/{command_id}/content",
            get(agent_investigations::admin_read_investigation_content),
        )
        // 管理面：三条迁出通道的下发入口（自检 / 限时观测 / 事实抽取）。
        .route(
            &format!(
                "/api/v1/admin/gateways/{{gateway_id}}/agents/{{agent_id}}/{SELF_CHECK_SEGMENT}"
            ),
            post(agent_channels::admin_launch_agent_self_check),
        )
        .route(
            &format!(
                "/api/v1/admin/gateways/{{gateway_id}}/agents/{{agent_id}}/{WATCH_FLOW_SEGMENT}"
            ),
            post(agent_channels::admin_launch_agent_watch_flow),
        )
        .route(
            &format!(
                "/api/v1/admin/gateways/{{gateway_id}}/agents/{{agent_id}}/{FACT_EXTRACT_SEGMENT}"
            ),
            post(agent_channels::admin_launch_agent_fact_extract),
        )
        // 管理面：发现快照立即重采（复用 `refresh_facts`，环回网关 gateway-plane `…/fact-refresh`）。
        .route(
            "/api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/fact-refresh",
            post(agent_channels::admin_launch_agent_fact_refresh),
        )
        // 管理面：某 gateway 生命周期转变历史
        .route(
            "/api/v1/admin/gateways/{gateway_id}/lifecycle",
            get(admin_list_gateway_lifecycle),
        )
        // 管理面：某 gateway 的换绑审计（bind / 换绑历史）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/bindings",
            get(admin_list_gateway_binding_history),
        )
        // 管理面：最近一次 `bind-tenant` 命令的下发记录（命令 ID / 状态 / 回执 / 是否真生效）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/bind-command",
            get(admin_latest_bind_command),
        )
        // 管理面：归档 / 取消归档一台网关（标记，不删除；只允许归档离线网关）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/archive",
            post(admin_set_gateway_archived),
        )
        // 管理面：隔离 / 解除隔离一台网关（运维闸门：隔离后不再向它发起任何下发，在线也合法）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/quarantine",
            post(admin_set_gateway_quarantined),
        )
        // 管理面：生成单台网关的「手动升级」执行脚本（按组件 + 版本命名；只生成脚本，不建计划）
        .route(
            "/api/v1/admin/gateways/{gateway_id}/upgrade-script",
            post(install::admin_gateway_upgrade_script),
        )
        // 管理面：版本发布（wist-agentd / wist-approve / wist-gateway-stack / galaxy-ops / galaxy-flow，镜像外部制品）
        .route(
            "/api/v1/admin/releases/{component}",
            post(admin_publish_release).get(admin_list_releases),
        )
        // 管理面：多平台批量录入（wist-agentd / wist-approve / galaxy-ops / galaxy-flow / wist-gwlinkd 一次覆盖三平台，先全校验再落库）
        .route(
            "/api/v1/admin/releases/{component}/batch",
            post(admin_publish_release_batch),
        )
        // 管理面：远程包下载任务（发布端点只入队；这里查进度 / 列最近任务）
        .route("/api/v1/admin/release-jobs", get(admin_list_release_jobs))
        .route(
            "/api/v1/admin/release-jobs/{job_id}",
            get(admin_get_release_job),
        )
        // 通用任务面：列 / 查 / 取消（只取消排队中的任务）。
        .route("/api/v1/admin/jobs", get(admin_list_jobs))
        .route("/api/v1/admin/jobs/{job_id}", get(admin_get_job))
        .route("/api/v1/admin/jobs/{job_id}/cancel", post(admin_cancel_job))
        // 管理面：安装包来源（录入页按版本号拼 URL 做探活）
        .route(
            "/api/v1/admin/package-sources",
            get(admin_list_package_sources),
        )
        // 管理面：自动探测最新版本（GitHub 列 releases；只有 COS 时从已知版本往后探测）
        .route(
            "/api/v1/admin/package-sources/latest",
            get(admin_package_source_latest),
        )
        // 管理面：解析 GitHub Release（拉 tag + 多平台制品地址，供录入页一键填充）
        .route(
            "/api/v1/admin/github-release/resolve",
            post(admin_resolve_github_release),
        )
        // 管理面：解析腾讯 COS 路径（列对象 + 每制品地址 / sha256 / 平台，供录入页一键填充）
        .route("/api/v1/admin/cos/resolve", post(admin_resolve_cos))
        // 管理面：解析 wist-hub 组件/版本（下载地址 / sha256 / 平台，供录入页一键填充）
        .route("/api/v1/admin/hub/resolve", post(admin_resolve_hub))
        // 管理面：改托管状态（published / expired）
        .route(
            "/api/v1/admin/releases/{component}/{version}/status",
            post(admin_set_release_status),
        )
        // 制品下载（本地镜像）
        .route(
            "/api/v1/releases/artifact/{component}/{version}/{filename}",
            get(download_release_artifact),
        )
        // 管理面：灰度发布计划（模型 `Control.Rollout`；创建/列表/批准/推进/查看，阶段由服务端切，
        // 路径与网关同一套）
        .route(
            "/api/v1/admin/rollout-plans",
            post(admin_create_upgrade_plan).get(admin_list_upgrade_plans),
        )
        .route(
            "/api/v1/admin/rollout-plans/approve",
            post(admin_approve_upgrade_plan),
        )
        .route(
            "/api/v1/admin/rollout-plans/advance",
            post(admin_advance_upgrade_plan),
        )
        // 取消尚未终结的计划：draft / rolling → canceled；取消后不再下发后续阶段。
        .route(
            "/api/v1/admin/rollout-plans/cancel",
            post(admin_cancel_upgrade_plan),
        )
        // 重派失败目标：**新建**一份补跑计划（新 plan_id —— 网关按 plan_id 去重，同一份改状态是假重试）
        .route(
            "/api/v1/admin/rollout-plans/retry",
            post(admin_retry_upgrade_plan),
        )
        .route(
            "/api/v1/admin/rollout-plans/{plan_id}",
            get(admin_view_upgrade_plan).delete(admin_delete_upgrade_plan),
        )
        // 归档 / 取消归档执行记录：只受理终结态（completed / failed / canceled）。
        .route(
            "/api/v1/admin/rollout-plans/{plan_id}/archive",
            post(admin_set_upgrade_plan_archived),
        )
        // ── 开放面（第三方调查 API）───────────────────────────────────────
        // 只有独立 listeners（`ListenerScope::Open`）才暴露；单 listener 模式刻意不挂。
        .route(
            "/api/v1/open/agents",
            get(open_lookup::open_list_agents),
        )
        .route(
            "/api/v1/open/capabilities",
            get(open_lookup::open_capabilities),
        )
        .route(
            "/api/v1/open/investigation-grants",
            get(open_lookup::open_investigation_grants),
        )
        .route(
            "/api/v1/open/investigations",
            post(open_investigations::open_launch_investigation),
        )
        .route(
            "/api/v1/open/investigations/{command_id}",
            get(open_investigations::open_show_investigation),
        )
        .route(
            "/api/v1/open/openapi.json",
            get(open_api_admin::open_openapi_document),
        )
        // 平台服务面：Atlas 推送的数据快照（内网接收 + 文件落盘 + ETag 读回）。
        // `kind` 由 Atlas 推送服务决定，Center 不解析业务语义。鉴权接受 admin 或 api bearer。
        .route(
            "/api/v1/open/atlas/snapshots/{kind}",
            get(get_atlas_snapshot)
                .put(put_atlas_snapshot)
                .layer(atlas_data::snapshot_body_limit()),
        )
        // 网关面：同一份快照的 mTLS 读取口（gwlinkd 代表网关拉取；租户取自绑定表）。
        .route(
            "/api/v1/gateway/atlas/snapshots/{kind}",
            get(get_gateway_atlas_snapshot),
        )
        // 管理面：开放面探活 + OpenAPI（控制台「接口可用性」页的数据源）。
        .route("/api/v1/admin/open-api", get(open_api_admin::admin_open_api))
        // 公开 AI 文档（无需令牌）：汇总全部接口面的 OpenAPI 3.1 JSON / 紧凑 Markdown。
        .route(
            "/api/v1/interfaces/openapi.json",
            get(interface_specs::public_openapi),
        )
        .route(
            "/api/v1/interfaces/llms.txt",
            get(interface_specs::public_llms),
        )
        // 管理面：客户侧 / 平台服务面接口清单（AI 读取：OpenAPI 3.1 + 紧凑 llms.txt）。
        .route(
            "/api/v1/admin/interfaces/gateway/openapi.json",
            get(interface_specs::admin_gateway_openapi),
        )
        .route(
            "/api/v1/admin/interfaces/gateway/llms.txt",
            get(interface_specs::admin_gateway_llms),
        )
        .route(
            "/api/v1/admin/interfaces/internal/openapi.json",
            get(interface_specs::admin_internal_openapi),
        )
        .route(
            "/api/v1/admin/interfaces/internal/llms.txt",
            get(interface_specs::admin_internal_llms),
        )
        // 管理面：拿第三方的 `api` 令牌**回环**真调一次（控制台「执行」按钮）。
        // 只收令牌：调哪几条写在 handler 里，调用方给不了 URL / 方法。
        .route(
            "/api/v1/admin/open-api/exe",
            post(open_api_admin::admin_open_api_exe),
        )
        // 兜底：未命中的路径 / 方法也回统一错误信封（默认 axum 是空体）。
        .fallback(fallback_not_found)
        .method_not_allowed_fallback(fallback_method_not_allowed)
        // 开放面的 CORS（控制台页面里直接「执行」接口用）；其余面不受影响。
        .layer(from_fn(open_api_cors))
        .with_state(state)
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use tower::ServiceExt;

    /// 只练“面”的路由闸门，不构建完整 ApiState（store / CA 与分流无关）。
    fn probe_router(scope: ListenerScope) -> Router {
        Router::new()
            .route("/api/v1/version", get(|| async { "v" }))
            .route("/api/v1/gateway/status", post(|| async { "gw" }))
            .route("/api/v1/admin/gateways", get(|| async { "admin" }))
            .route("/api/v1/interfaces/llms.txt", get(|| async { "llms" }))
            .route(
                "/api/v1/open/atlas/snapshots/{kind}",
                get(|| async { "internal" }),
            )
            .route("/api/v1/open/capabilities", get(|| async { "open" }))
            .route(
                "/api/v1/releases/artifact/{component}/{version}/{filename}",
                get(|| async { "artifact" }),
            )
            .layer(from_fn(open_api_cors))
            .layer(from_fn(move |req: Request, next: Next| {
                scope_guard(scope, req, next)
            }))
    }

    async fn respond(scope: ListenerScope, method: Method, path: &str) -> Response {
        probe_router(scope)
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn open_face_answers_cors_for_the_console_page() {
        // 预检：不鉴权、不落 405，直接 204 + 三件套。
        let response = respond(
            ListenerScope::Open,
            Method::OPTIONS,
            "/api/v1/open/capabilities",
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        let allowed = response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS]
            .to_str()
            .unwrap()
            .to_string();
        for name in ["authorization", "content-type", "idempotency-key"] {
            assert!(allowed.contains(name), "预检必须放行 {name}：{allowed}");
        }

        // 真请求：响应上也得带 ACAO —— 否刚浏览器拿得到状态码也读不到。
        let response = respond(
            ListenerScope::Open,
            Method::GET,
            "/api/v1/open/capabilities",
        )
        .await;
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");

        // 管理面 / 网关面不吃这套头：别让页面以为管理面也能被外部网页调。
        for scope in [
            ListenerScope::Admin,
            ListenerScope::Internal,
            ListenerScope::Gateway,
        ] {
            let response = respond(scope, Method::GET, "/api/v1/admin/gateways").await;
            assert!(
                response
                    .headers()
                    .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                    .is_none(),
                "{scope:?} 面不该带 CORS 头"
            );
        }
    }

    async fn status(scope: ListenerScope, method: Method, path: &str) -> StatusCode {
        probe_router(scope)
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn gateway_face_exposes_only_gateway_routes() {
        let gw = ListenerScope::Gateway;
        assert_eq!(
            status(gw, Method::POST, "/api/v1/gateway/status").await,
            StatusCode::OK
        );
        assert_eq!(
            status(gw, Method::GET, "/api/v1/version").await,
            StatusCode::OK
        );
        // 管理面在公网 listener 上必须 404（即使路径存在）。
        assert_eq!(
            status(gw, Method::GET, "/api/v1/admin/gateways").await,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn gateway_face_exposes_artifact_downloads() {
        let path = "/api/v1/releases/artifact/wist-gwlinkd/v0.15.0-alpha/pkg.tar.gz";
        assert_eq!(
            status(ListenerScope::Gateway, Method::GET, path).await,
            StatusCode::OK,
            "网关面必须能下载升级制品（gwlinkd 升级链路）"
        );
        assert_eq!(
            status(ListenerScope::Admin, Method::GET, path).await,
            StatusCode::NOT_FOUND,
            "制品下载按设计只在网关面"
        );
    }

    /// 从源码里抽 `.route("<path>"` 的字面量（兼容 `.route(` 后换行）。
    fn route_literals(source: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = source;
        while let Some(idx) = rest.find(".route(") {
            rest = &rest[idx + ".route(".len()..];
            let Some(start) = rest.find('"') else {
                continue;
            };
            let after = &rest[start + 1..];
            let Some(end) = after.find('"') else { continue };
            let path = &after[..end];
            if path.starts_with("/api/") {
                out.push(path.to_string());
            }
            rest = &after[end + 1..];
        }
        out.sort();
        out.dedup();
        out
    }

    /// **回归保障**：`router_for` 里注册的每一条 `/api/...` 路由必须落在某个面的白名单里。
    ///
    /// 0.19.0 的事故就是这么漏的：`/api/v1/releases/artifact/...` 两个面都没放行，
    /// 文件明明在磁盘上，请求永远 404 —— 直到真去下载才发现。
    /// 这里直接扫源码的 `.route("…")` 字面量：以后新增一条路由却忘了分配面，
    /// 或者写成既不是 `/api/v1/admin/` 也不是 `/api/v1/gateway/` 的前缀，测试当场失败。
    #[test]
    fn every_registered_api_route_is_assigned_to_a_face() {
        let paths = route_literals(include_str!("mod.rs"));
        assert!(
            paths.len() >= 40,
            "只扫到 {} 条路由，解析逻辑可能失效了",
            paths.len()
        );

        let mut unassigned = Vec::new();
        for path in &paths {
            if !ListenerScope::Gateway.allows(path)
                && !ListenerScope::Admin.allows(path)
                && !ListenerScope::Internal.allows(path)
                && !ListenerScope::Open.allows(path)
            {
                unassigned.push(path.clone());
            }
            // 方向性：管理面路由绝不能落到公网 listener 上。
            if path.starts_with("/api/v1/admin") {
                assert!(
                    !ListenerScope::Gateway.allows(path),
                    "管理面路由 {path} 不能出现在网关面"
                );
            }
            // 方向性：平台服务路由（`/api/v1/open/atlas/**`）走开放面 listener
            // （可选独立 internal listener 也放行）；不能出现在网关面 / 管理面 / 单 listener 上。
            if path.starts_with("/api/v1/open/atlas/") {
                assert!(
                    ListenerScope::Open.allows(path) && ListenerScope::Internal.allows(path),
                    "平台服务路由 {path} 必须由开放面（以及可选 internal）listener 放行"
                );
                assert!(
                    !ListenerScope::Gateway.allows(path) && !ListenerScope::Admin.allows(path),
                    "平台服务路由 {path} 不能出现在网关面 / 管理面"
                );
                assert!(
                    !ListenerScope::Combined.allows(path),
                    "平台服务路由 {path} 不能出现在未拆面的单 listener 上"
                );
            }
            // 方向性：开放面路由只属于开放 listener，且**不能**被单 listener 模式带出去。
            if path.starts_with("/api/v1/open/") {
                assert!(
                    !ListenerScope::Gateway.allows(path) && !ListenerScope::Admin.allows(path),
                    "开放面路由 {path} 不能出现在网关面 / 管理面"
                );
                assert!(
                    !ListenerScope::Combined.allows(path),
                    "开放面路由 {path} 不能出现在未拆面的单 listener 上"
                );
            }
        }
        assert!(
            unassigned.is_empty(),
            "这些路由三个 listener 都不放行（会被静默 404）：{unassigned:#?}\n\
             要么把它归到 /api/v1/admin、/api/v1/gateway、/api/v1/interfaces 或 /api/v1/open 前缀，\
             要么明确加进 ListenerScope 的白名单"
        );
    }

    /// 白名单里的每个“额外前缀”都必须有真实路由 —— 否则就是一个永远等不到请求的门。
    #[test]
    fn scope_allowlist_has_no_dead_entries() {
        let paths = route_literals(include_str!("mod.rs"));
        for prefix in [
            "/api/v1/gateway/",
            "/api/v1/admin/",
            "/api/v1/interfaces/",
            "/api/v1/open/",
            "/api/v1/open/atlas/",
            "/api/v1/releases/artifact/",
        ] {
            assert!(
                paths.iter().any(|p| p.starts_with(prefix)),
                "白名单前缀 {prefix} 没有任何路由"
            );
        }
    }

    #[tokio::test]
    async fn admin_face_exposes_only_admin_routes() {
        let admin = ListenerScope::Admin;
        assert_eq!(
            status(admin, Method::GET, "/api/v1/admin/gateways").await,
            StatusCode::OK
        );
        assert_eq!(
            status(admin, Method::GET, "/api/v1/version").await,
            StatusCode::OK
        );
        assert_eq!(
            status(admin, Method::GET, "/api/v1/interfaces/llms.txt").await,
            StatusCode::OK
        );
        // 网关面路由不在管理 listener 上（反向隔离，避免管理口被当成网关口用）。
        assert_eq!(
            status(admin, Method::POST, "/api/v1/gateway/status").await,
            StatusCode::NOT_FOUND
        );
    }

    /// 开放面只挂 `/api/v1/open/**`：管理面 / 网关面都不能从这个 listener 进来。
    #[tokio::test]
    async fn open_face_exposes_only_open_routes() {
        let open = ListenerScope::Open;
        assert_eq!(
            status(open, Method::GET, "/api/v1/open/capabilities").await,
            StatusCode::OK
        );
        assert_eq!(
            status(open, Method::GET, "/api/v1/version").await,
            StatusCode::OK
        );
        assert_eq!(
            status(open, Method::GET, "/api/v1/open/atlas/snapshots/s").await,
            StatusCode::OK,
            "平台服务路由随开放 listener 暴露"
        );
        assert_eq!(
            status(open, Method::GET, "/api/v1/admin/gateways").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(open, Method::POST, "/api/v1/gateway/status").await,
            StatusCode::NOT_FOUND
        );
    }

    /// 未拆面的单 listener（旧行为）**不**附带平台服务面 / 开放面：两者必须独立 listener。
    #[tokio::test]
    async fn combined_face_does_not_expose_the_open_routes() {
        let combined = ListenerScope::Combined;
        assert_eq!(
            status(combined, Method::GET, "/api/v1/open/capabilities").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(combined, Method::GET, "/api/v1/open/atlas/snapshots/s").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(combined, Method::GET, "/api/v1/admin/gateways").await,
            StatusCode::OK
        );
    }

    /// 可选独立平台服务面只挂 `/api/v1/open/atlas/**`：管理面 / 网关面 / 开放面业务路由都不通。
    #[tokio::test]
    async fn internal_face_exposes_only_internal_routes() {
        let internal = ListenerScope::Internal;
        assert_eq!(
            status(internal, Method::GET, "/api/v1/open/atlas/snapshots/s").await,
            StatusCode::OK
        );
        assert_eq!(
            status(internal, Method::GET, "/api/v1/version").await,
            StatusCode::OK
        );
        assert_eq!(
            status(internal, Method::GET, "/api/v1/admin/gateways").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(internal, Method::POST, "/api/v1/gateway/status").await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            status(internal, Method::GET, "/api/v1/open/capabilities").await,
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn bounded_log_excerpt_caps_untrusted_input() {
        assert_eq!(bounded_log_excerpt(None), None);
        assert_eq!(bounded_log_excerpt(Some("   \n".into())), None);
        assert_eq!(
            bounded_log_excerpt(Some("boom".into())).as_deref(),
            Some("boom")
        );

        // 超限时按字符边界截断（`字` 占 3 字节，16 KiB 不是 3 的倍数）。
        let huge = "字".repeat(MAX_LOG_EXCERPT_BYTES);
        let capped = bounded_log_excerpt(Some(huge)).expect("capped");
        assert!(
            capped.len() <= MAX_LOG_EXCERPT_BYTES + 4,
            "{}",
            capped.len()
        );
        assert!(capped.is_char_boundary(capped.len()));
        assert!(capped.ends_with("…\n"), "{capped}");
    }

    /// 两份面规格必须真实覆盖各自前缀下的每一条路由（新增路由却没进文档 = 漏宣）。
    #[test]
    fn face_specs_cover_every_route_and_llms_is_complete() {
        let paths = route_literals(include_str!("mod.rs"));
        let gateway_doc = super::interface_specs::gateway_openapi_document("https://gw.example");
        let internal_doc =
            super::interface_specs::internal_openapi_document("https://internal.example");
        for path in &paths {
            if path.starts_with("/api/v1/gateway/") || path == "/api/v1/version" {
                assert!(
                    gateway_doc["paths"].get(path).is_some(),
                    "客户侧 OpenAPI 漏了路由 {path}"
                );
            }
            if path.starts_with("/api/v1/open/atlas/") {
                assert!(
                    internal_doc["paths"].get(path).is_some(),
                    "平台服务面 OpenAPI 漏了路由 {path}"
                );
            }
        }
        let llms = super::interface_specs::render_llms_txt(
            "客户侧接口",
            "描述",
            Some("https://gw.example"),
            "mTLS",
            &gateway_doc,
        );
        assert!(llms.contains("Base URL: https://gw.example"), "{llms}");
        assert!(llms.contains("鉴权: mTLS"), "{llms}");
        assert!(llms.contains("### GET /api/v1/gateway/commands"), "{llms}");
        assert!(llms.contains("### POST /api/v1/gateway/status"), "{llms}");
        assert!(llms.contains("401"), "错误码 / 响应应写入 llms.txt");
        let internal_llms = super::interface_specs::render_llms_txt(
            "平台服务接口",
            "描述",
            Some("https://internal.example"),
            "Bearer",
            &internal_doc,
        );
        assert!(
            internal_llms.contains("### PUT /api/v1/open/atlas/snapshots/{kind}"),
            "{internal_llms}"
        );
        assert!(
            internal_llms.contains("### GET /api/v1/open/atlas/snapshots/{kind}"),
            "{internal_llms}"
        );
    }

    #[test]
    fn scope_prefix_matching_has_no_false_positives() {
        // 只有精确前缀或 `/` 分隔的子路径算命中：`gatewayfoo` 不能被 `gateway` 放行。
        assert!(ListenerScope::Gateway.allows("/api/v1/gateway"));
        assert!(ListenerScope::Gateway.allows("/api/v1/gateway/status"));
        assert!(!ListenerScope::Gateway.allows("/api/v1/gatewayfoo"));
        assert!(!ListenerScope::Gateway.allows("/api/v1/admin/gateways"));
        assert!(ListenerScope::Admin.allows("/api/v1/admin"));
        assert!(ListenerScope::Admin.allows("/api/v1/admin/gateways"));
        assert!(!ListenerScope::Admin.allows("/api/v1/adminx"));
        assert!(ListenerScope::Admin.allows("/api/v1/interfaces/llms.txt"));
        assert!(!ListenerScope::Admin.allows("/api/v1/interfacesfoo"));
        assert!(!ListenerScope::Gateway.allows("/api/v1/interfaces/llms.txt"));
        assert!(!ListenerScope::Admin.allows("/api/v1/gateway/status"));
        assert!(ListenerScope::Internal.allows("/api/v1/open/atlas"));
        assert!(ListenerScope::Internal.allows("/api/v1/open/atlas/snapshots/s"));
        assert!(!ListenerScope::Internal.allows("/api/v1/open/atlasx"));
        assert!(!ListenerScope::Internal.allows("/api/v1/open/capabilities"));
        assert!(!ListenerScope::Internal.allows("/api/v1/admin/gateways"));
        assert!(ListenerScope::Open.allows("/api/v1/open/capabilities"));
        assert!(ListenerScope::Open.allows("/api/v1/open/atlas/snapshots/s"));
    }
}
