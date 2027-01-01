// 网关「全量安装」：GET /api/v1/gateway/install-all?gateway_id=<id>&token=<token>
//
// 面向脚本安装形态的网关实例：中心生成一段可直接 `curl ... | bash` 的安装脚本，脚本在目标主机上
// 把 gops / gx（取中心**最新已发布**制品）装好，再用它们拉取并启动 gateway-stack：
//   a) 下载并安装 center 最新的 gops / gx 包；
//   b) `git clone` 部署工程仓库（不再用 `gops prj new` 现生成）；
//   c) `gops prj import` 导入最新 gateway-stack 包；
//   c.1) 设定网关对外域名 `WEB_DOMAIN`（全新安装必需：站点证书 SAN + 网关 public_base_url 的 host）
//        与部署模式 `GATEWAY_MODE`（platform/self，写入网关配置 `[deployment] mode`），并按模式写入
//       对应的 `WPARSE_PROJECT_INFRA_REPO`（自建 = WP_INFRA_REPO_URL，平台 = PLATFORM_INFRA_REPO_URL）；
//   d) `gops sys localize`；
//   e) `gops run download`；
//   f) `gops run start`；
//   g) 装宿主侧 `wist-gwlinkd`（把本网关接入中心；系统服务常驻）。
//
// 鉴权：URL 里携带的一次性接入券（LINK_TOKEN，与「链接上级」同一张、短 TTL、中心只存 hash）。
// 本端点**只校验不消费** —— 券仍留给随后的 link-upstream 使用（本脚本不做接入）。

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::config::{CenterConfig, TagProviderKind, WparseRepoConfig};
use crate::infra::{ReleasePackageRecord, group_release_packages, normalize_version, sha256_hex};

use super::{
    ApiState, PeerConnectInfo, admin_auth, codes,
    error::ApiError,
    extract::{ApiJson, ApiQuery},
    rate_limit,
};

/// 全量安装端点限流桶：token 在 URL 里，独立桶防暴力枚举。
const GATEWAY_INSTALL_ALL_SCOPE: &str = "gateway-install-all";
/// 手动升级脚本（网关面，短命签名）限流桶。
const GATEWAY_UPGRADE_SCRIPT_SCOPE: &str = "gateway-upgrade-script";
/// `curl ... | bash` 手动升级命令的有效期（秒）：够复制到网关宿主执行，又不长期可重放。
const GATEWAY_UPGRADE_SCRIPT_TTL_SECONDS: i64 = 30 * 60;

/// 需要解析「最新已发布」制品的组件：gops、gx、部署栈、宿主接入器。
const GOPS_COMPONENT: &str = "galaxy-ops";
const GX_COMPONENT: &str = "galaxy-flow";
const STACK_COMPONENT: &str = "wist-gateway-stack";
/// 宿主侧接入器：装了它网关才能接入中心（页面路「链接上级」）。
/// **可选**：未发布时脚本仍生成，只是跳过这一步并明确提示（不阻塞网关本体安装）。
const GWLINKD_COMPONENT: &str = "wist-gwlinkd";

/// 脚本安装默认部署模式：自建模式（客户管理）。
const DEFAULT_GATEWAY_MODE: &str = "self";

/// 脚本安装查询参数：`gateway_id` + 一次性 `token`（+ 可选 `domain` / `mode`）。
#[derive(serde::Deserialize)]
pub struct InstallScriptQueryParams {
    pub gateway_id: String,
    #[serde(default)]
    pub token: Option<String>,
    /// 网关对外域名（`WEB_DOMAIN`）：全新安装必须先设定；可在这里预置，否则脚本运行时再解析。
    #[serde(default)]
    pub domain: Option<String>,
    /// 网关部署模式：`platform`（平台模式，运营平台管理）/ `self`（自建模式，客户管理）。
    /// 缺省 `self`；安装脚本也接受运行时环境变量 `GATEWAY_MODE=platform|self` 覆盖。
    #[serde(default)]
    pub mode: Option<String>,
}

/// 安装脚本要写入 Gateway `values/sys_value.yml` 的 project_remote 仓库地址。
#[derive(Debug, Default)]
struct InstallGatewayRepos {
    models: Option<String>,
    infra_self: Option<String>,
    infra_platform: Option<String>,
}

/// 校验并归一查询参数里的部署模式。
#[allow(clippy::result_large_err)]
pub(super) fn parse_gateway_mode(raw: Option<&str>) -> Result<&'static str, Response> {
    match raw.map(str::trim).unwrap_or("") {
        "" => Ok(DEFAULT_GATEWAY_MODE),
        "platform" => Ok("platform"),
        "self" => Ok("self"),
        other => Err(ApiError::bad_request(
            super::codes::INVALID_REQUEST_BODY,
            format!("mode must be `platform` or `self`, got {other:?}"),
        )
        .into_response()),
    }
}

/// 把 `[wparse_release]` 里对应 group/mode 的 repo 拼成 Gateway 可拉取的 Git Proxy 地址。
fn gateway_repo_url(base: Option<&str>, repo: Option<&WparseRepoConfig>) -> Option<String> {
    let base = base?.trim().trim_end_matches('/');
    let repo = repo?;
    if base.is_empty() || repo.provider == TagProviderKind::Manual {
        return None;
    }
    let slug = repo.repo.trim().trim_start_matches('/');
    if slug.is_empty() {
        return None;
    }
    Some(format!("{base}/{slug}"))
}

fn install_gateway_repos(config: &CenterConfig) -> InstallGatewayRepos {
    let release = &config.wparse_release;
    let base = release.git_proxy_base.as_deref();
    let models_repo = release
        .repos
        .iter()
        .find(|repo| repo.group == "models" && repo.mode.is_none())
        .or_else(|| release.repos.iter().find(|repo| repo.group == "models"));
    let infra_for = |mode: &str| {
        release
            .repos
            .iter()
            .find(|repo| repo.group == "infra" && repo.mode.as_deref() == Some(mode))
    };
    let generic_infra = release
        .repos
        .iter()
        .find(|repo| repo.group == "infra" && repo.mode.is_none());
    // 单边配置（例如只有自建 infra 仓）时，另一种模式回落到已配置的那个，不留下空仓库地址。
    let self_infra = infra_for("self")
        .or(generic_infra)
        .or_else(|| infra_for("platform"));
    let platform_infra = infra_for("platform")
        .or(generic_infra)
        .or_else(|| infra_for("self"));
    InstallGatewayRepos {
        models: gateway_repo_url(base, models_repo),
        infra_self: gateway_repo_url(base, self_infra),
        infra_platform: gateway_repo_url(base, platform_infra),
    }
}

/// 生成「全量安装」命令（放进安装指引，供 admin 页面展示/复制）。
/// 形如 `curl -fsSLk '<center>/api/v1/gateway/install-all?gateway_id=..&token=..&mode=self' | bash`。
///
/// `mode` 只是 `self` / `platform`（调用方先过 [`parse_gateway_mode`]），直接拼进 URL。
pub fn build_install_all_command(
    public_url: &str,
    gateway_id: &str,
    link_token: &str,
    mode: &str,
) -> String {
    let endpoint = format!(
        "{}/api/v1/gateway/install-all?gateway_id={}&token={}&mode={}",
        public_url.trim_end_matches('/'),
        url_encode(gateway_id),
        url_encode(link_token),
        url_encode(mode),
    );
    // -k：新主机尚不信任中心自签 CA，脚本下载走 TLS 传输即可（端点内容由一次性 token 限定）；
    // 与网关 docker 安装命令取同一口径。
    format!("curl -fsSLk '{endpoint}' | bash")
}

/// 取脚本：校验一次性接入券（只校验不消费）→ 解析最新制品 → 渲染脚本。
/// 取全量安装脚本：GET /api/v1/gateway/install-all（一次性接入券鉴权，返回 shell 脚本）。
pub async fn get_gateway_install_all(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    ApiQuery(params): ApiQuery<InstallScriptQueryParams>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Some(response) =
        rate_limit::check_rate_limit(&state, &client_key, GATEWAY_INSTALL_ALL_SCOPE)
    {
        return response;
    }
    // 一次性接入券：网关存在、券 hash 匹配、未过期。**只校验不消费**（券留给 link-upstream）。
    let (gateway_id, _token) = match validate_install_request(
        &state,
        &client_key,
        GATEWAY_INSTALL_ALL_SCOPE,
        params.gateway_id.as_str(),
        params.token.as_deref(),
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    let mode = match parse_gateway_mode(params.mode.as_deref()) {
        Ok(mode) => mode,
        Err(response) => return response,
    };

    let gops = match package_availability(&state, GOPS_COMPONENT).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let gx = match package_availability(&state, GX_COMPONENT).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    let stack = match package_availability(&state, STACK_COMPONENT).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    // 必需组件齐了才渲染：缺的那个**点名**，并区分「没录过」与「被标过期」
    // （旧文案把三个组件一并列出来，现场看不出到底是哪个）。
    let (gops, gx, stack) = match (gops, gx, stack) {
        (
            PackageAvailability::Published(gops),
            PackageAvailability::Published(gx),
            PackageAvailability::Published(stack),
        ) => (gops, gx, stack),
        (gops, gx, stack) => {
            let detail = missing_install_components(&[
                (GOPS_COMPONENT, &gops),
                (GX_COMPONENT, &gx),
                (STACK_COMPONENT, &stack),
            ])
            .unwrap_or_else(|| "install packages are not ready".to_string());
            return super::error::ApiError::unavailable(
                super::codes::INSTALL_ALL_UNAVAILABLE,
                format!("install-all unavailable: {detail}"),
            )
            .into_response();
        }
    };
    // 宿主接入器：**可选** —— 未发布时脚本照常生成，只是跳过这一步（见脚本内的可读提示）。
    let gwlinkd = match latest_published_package(&state, GWLINKD_COMPONENT).await {
        Ok(package) => package,
        Err(response) => return response,
    };

    let gateway_repos = install_gateway_repos(&state.config);
    let script = render_install_all_script(
        state.config.public_url.trim_end_matches('/'),
        &state.config.gateway_project_repo,
        &gateway_id,
        &gops,
        &gx,
        &stack,
        gwlinkd.as_ref(),
        sanitize_domain(params.domain.as_deref()),
        mode,
        &gateway_repos,
        state.config.ca_cert.clone(),
    );
    (
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        script,
    )
        .into_response()
}

/// 某组件「能不能装」：用于 503 时点名缺的是「没录过」还是「被标过期」。
enum PackageAvailability {
    /// 有 `published` 的版本（多个时取最新的那一个）；Box 掉大结构体，避免枚举撑大。
    Published(Box<ReleasePackageRecord>),
    /// 录过，但一条 `published` 都没有（多数是在「包管理」里被标成了过期）。
    AllExpired { newest: String },
    /// 还没录过任何版本。
    Missing,
}

/// 解析某组件的可安装状态（`list_releases` 新→旧，取最新的 `published`）。
#[allow(clippy::result_large_err)]
async fn package_availability(
    state: &ApiState,
    component: &str,
) -> Result<PackageAvailability, Response> {
    let records = state.store.list_releases(component).await.map_err(|err| {
        super::error::internal_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            super::codes::RELEASE_LIST_FAILED,
            "failed to load releases",
            err.display_chain(),
        )
    })?;
    let mut packages = group_release_packages(component, records);
    if let Some(index) = packages
        .iter()
        .position(|package| package.status == "published")
    {
        return Ok(PackageAvailability::Published(Box::new(
            packages.swap_remove(index),
        )));
    }
    Ok(match packages.first() {
        Some(newest) => PackageAvailability::AllExpired {
            newest: newest.package.version.clone(),
        },
        None => PackageAvailability::Missing,
    })
}

/// 把「不能装」的组件拼成一句可执行的提示（全齐 → `None`）。
fn missing_install_components(entries: &[(&str, &PackageAvailability)]) -> Option<String> {
    let mut missing: Vec<String> = Vec::new();
    for (component, availability) in entries {
        match availability {
            PackageAvailability::Published(_) => {}
            PackageAvailability::AllExpired { newest } => missing.push(format!(
                "{component} (newest {newest} is expired — restore it to `published` or publish a new version)"
            )),
            PackageAvailability::Missing => {
                missing.push(format!("{component} (no release recorded)"));
            }
        }
    }
    (!missing.is_empty()).then(|| missing.join("; "))
}

/// 解析某组件**最新已发布**的安装包（`list_releases` 新→旧，取首个 `published`）。
#[allow(clippy::result_large_err)]
async fn latest_published_package(
    state: &ApiState,
    component: &str,
) -> Result<Option<ReleasePackageRecord>, Response> {
    Ok(match package_availability(state, component).await? {
        PackageAvailability::Published(package) => Some(*package),
        PackageAvailability::AllExpired { .. } | PackageAvailability::Missing => None,
    })
}

/// 券是否过期（RFC3339；`None` = 无过期时间 → 视为未过期）。
fn link_token_expired(expires_at: Option<&str>) -> bool {
    let Some(value) = expires_at else {
        return false;
    };
    match chrono::DateTime::parse_from_rfc3339(value) {
        Ok(expiry) => expiry.with_timezone(&chrono::Utc) <= chrono::Utc::now(),
        // 解析不出来（脏数据）按过期处理：宁可要求重新轮换。
        Err(_) => true,
    }
}

/// 渲染平台 → 制品地址的 `case` 分支（供脚本内按 `PLATFORM` 选件）。
fn platform_case_branches(package: &ReleasePackageRecord) -> String {
    let mut branches = String::new();
    for artifact in &package.package.artifacts {
        let Some(platform) = artifact.platform.as_deref() else {
            continue;
        };
        branches.push_str(&format!(
            "    {platform}) printf '%s' '{}' ;;\n",
            shell_single_quote_escape(&artifact.source)
        ));
    }
    branches
}

/// 渲染平台 → 制品 sha256 的 `case` 分支（供脚本内按 `PLATFORM` 校验下载）。
/// 与 [`platform_case_branches`] 同平台集；缺失摘要的制品不发分支（脚本会跳过校验）。
fn platform_sha_case_branches(package: &ReleasePackageRecord) -> String {
    let mut branches = String::new();
    for artifact in &package.package.artifacts {
        let Some(platform) = artifact.platform.as_deref() else {
            continue;
        };
        if artifact.sha256.is_empty() {
            continue;
        }
        branches.push_str(&format!(
            "    {platform}) printf '%s' '{}' ;;\n",
            shell_single_quote_escape(&artifact.sha256)
        ));
    }
    branches
}

/// 把字符串安全地放进 shell 单引号里（`'` → `'\''`）。
fn shell_single_quote_escape(value: &str) -> String {
    value.replace('\'', "'\\''")
}

/// 工程名 / 目录名清洗：只留 `[A-Za-z0-9._-]`，其余换 `-`。
fn sanitize_project_name(gateway_id: &str) -> String {
    let cleaned: String = gateway_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("gateway-{}", cleaned.trim_matches('-'))
}

/// URL query 值的最小编码（网关 ID / token 都只是字母数字与 `_.-`，其余转义）。
fn url_encode(value: &str) -> String {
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

/// 全量安装脚本模板：正文放在 `install.sh` 里用 `include_str!` 内联
/// （改脚本不必动 Rust 字符串转义；`__XXX__` 占位符由 [`render_install_all_script`] 替换）。
const INSTALL_ALL_SCRIPT_TEMPLATE: &str = include_str!("install.sh");

/// 域名清洗：只留 `[A-Za-z0-9.-]`（空/无有效字符 → `None`）。
/// 既要能安全地嵌进 shell（`${GATEWAY_DOMAIN:-…}` 双引号里），也要能安全地进 `sed` 的 `|` 分隔替换。
fn sanitize_domain(domain: Option<&str>) -> Option<String> {
    let cleaned: String = domain?
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// 渲染全量安装脚本：把中心地址、网关身份、各组件制品（地址 + 摘要）与域名填进模板。
#[allow(clippy::too_many_arguments)]
fn render_install_all_script(
    center_url: &str,
    project_repo: &str,
    gateway_id: &str,
    gops: &ReleasePackageRecord,
    gx: &ReleasePackageRecord,
    stack: &ReleasePackageRecord,
    gwlinkd: Option<&ReleasePackageRecord>,
    domain: Option<String>,
    mode: &str,
    repos: &InstallGatewayRepos,
    ca_pem: Option<String>,
) -> String {
    let stack_url = stack
        .package
        .artifacts
        .first()
        .map(|artifact| artifact.source.clone())
        .unwrap_or_default();
    // gwlinkd 未发布 → 空分支：脚本内 `gwlinkd_url` 对任何平台都失败，于是跳过这一步并提示。
    let (gwlinkd_url_case, gwlinkd_sha_case) = match gwlinkd {
        Some(package) => (
            platform_case_branches(package),
            platform_sha_case_branches(package),
        ),
        None => (String::new(), String::new()),
    };
    INSTALL_ALL_SCRIPT_TEMPLATE
        .replace("__CENTER_URL__", &shell_single_quote_escape(center_url))
        .replace("__GATEWAY_ID__", &shell_single_quote_escape(gateway_id))
        .replace("__PRJ_REPO__", &shell_single_quote_escape(project_repo))
        .replace(
            "__PROJECT_NAME__",
            &shell_single_quote_escape(&sanitize_project_name(gateway_id)),
        )
        .replace("__GOPS_CASE__", &platform_case_branches(gops))
        .replace("__GOPS_SHA_CASE__", &platform_sha_case_branches(gops))
        .replace("__GX_CASE__", &platform_case_branches(gx))
        .replace("__GX_SHA_CASE__", &platform_sha_case_branches(gx))
        .replace("__GWLINKD_CASE__", &gwlinkd_url_case)
        .replace("__GWLINKD_SHA_CASE__", &gwlinkd_sha_case)
        .replace("__STACK_URL__", &shell_single_quote_escape(&stack_url))
        .replace("__DOMAIN__", domain.as_deref().unwrap_or(""))
        .replace("__GATEWAY_MODE__", &shell_single_quote_escape(mode))
        .replace(
            "__MODELS_REPO__",
            &shell_single_quote_escape(repos.models.as_deref().unwrap_or("")),
        )
        .replace(
            "__INFRA_REPO_SELF__",
            &shell_single_quote_escape(repos.infra_self.as_deref().unwrap_or("")),
        )
        .replace(
            "__INFRA_REPO_PLATFORM__",
            &shell_single_quote_escape(repos.infra_platform.as_deref().unwrap_or("")),
        )
        .replace("__CENTER_CA_PEM__", ca_pem.as_deref().unwrap_or(""))
}

/// 前置环境准备脚本模板（**独立于安装脚本**）：补齐 tar/curl/gzip/python3/docker/docker compose。
const PREPARE_SCRIPT_TEMPLATE: &str = r#"#!/usr/bin/env bash
# WistCenter · 网关前置环境准备
# 补齐 tar / curl / gzip / python3 / docker / docker compose（缺则装），可重复执行。
set -euo pipefail

log() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }

ensure_prereqs() {
  local need_bins=''
  for c in tar curl gzip python3 git; do
    command -v "$c" >/dev/null 2>&1 || need_bins="$need_bins $c"
  done
  local need_docker=0 need_compose=0
  if command -v docker >/dev/null 2>&1; then
    docker compose version >/dev/null 2>&1 || need_compose=1
  else
    need_docker=1; need_compose=1
  fi
  if [ -z "$need_bins" ] && [ "$need_docker" = 0 ] && [ "$need_compose" = 0 ]; then
    log "前置就绪：tar/curl/gzip/python3/git/docker/docker compose"
    return 0
  fi
  log "补齐前置：${need_bins}${need_docker:+ docker docker-compose}"
  if ! command -v sudo >/dev/null 2>&1; then
    echo "缺少前置（${need_bins} docker docker-compose）且无 sudo；请用 root 跑，或先手动安装。" >&2
    exit 1
  fi
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -qq || true
    if [ -n "$need_bins" ]; then sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need_bins; fi
    if [ "$need_docker" = 1 ] || [ "$need_compose" = 1 ]; then
      if ! sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose-v2; then
        log "apt 装不到 docker/compose → get.docker.com"
        curl -fsSL https://get.docker.com | sudo sh || { echo "docker 安装失败" >&2; exit 1; }
      fi
    fi
  elif command -v dnf >/dev/null 2>&1; then
    if [ -n "$need_bins" ]; then sudo dnf install -y $need_bins; fi
    if [ "$need_docker" = 1 ] || [ "$need_compose" = 1 ]; then
      sudo dnf install -y docker docker-compose-plugin || { curl -fsSL https://get.docker.com | sudo sh || { echo "docker 安装失败" >&2; exit 1; }; }
    fi
  elif command -v yum >/dev/null 2>&1; then
    if [ -n "$need_bins" ]; then sudo yum install -y $need_bins; fi
    if [ "$need_docker" = 1 ] || [ "$need_compose" = 1 ]; then
      sudo yum install -y docker docker-compose-plugin || { curl -fsSL https://get.docker.com | sudo sh || { echo "docker 安装失败" >&2; exit 1; }; }
    fi
  elif command -v apk >/dev/null 2>&1; then
    if [ -n "$need_bins" ]; then sudo apk add $need_bins; fi
    if [ "$need_docker" = 1 ] || [ "$need_compose" = 1 ]; then sudo apk add docker docker-cli-compose || true; fi
  else
    if [ -n "$need_bins" ]; then echo "未知发行版且缺少 ${need_bins}，请手动安装。" >&2; exit 1; fi
    curl -fsSL https://get.docker.com | sudo sh || { echo "docker 安装失败" >&2; exit 1; }
  fi
  # 启动 docker + 把当前用户加进 docker 组（新会话生效）。
  if command -v systemctl >/dev/null 2>&1; then sudo systemctl enable --now docker 2>/dev/null || true;
  elif command -v service >/dev/null 2>&1; then sudo service docker start 2>/dev/null || true; fi
  sudo usermod -aG docker "$USER" 2>/dev/null || true
  command -v docker >/dev/null 2>&1 || { echo "docker 仍不可用" >&2; exit 1; }
  docker compose version >/dev/null 2>&1 || { echo "docker compose 插件仍不可用" >&2; exit 1; }
  if ! docker info >/dev/null 2>&1; then
    # 尽力让当前会话立刻可用：把 docker.sock 交给当前用户（权限等价 docker 组；免重新登录）。
    sudo chown "$USER" /var/run/docker.sock 2>/dev/null || true
    docker info >/dev/null 2>&1 || {
      echo "docker 已装但当前会话无权限（已加入 docker 组，需重新登录生效）。请重开一个 shell 后重跑本命令。" >&2
      exit 1
    }
  fi
  log "前置就绪：$(docker --version)"
}
ensure_prereqs

# 中心 CA（自签）→ **系统信任库**：之后 git / curl / docker / gops 都直接信任这套中心。
# 为什么不只靠环境变量：`SSL_CERT_FILE` 只对 OpenSSL 生效，Debian/Ubuntu 的 git 链接的是
# libcurl-gnutls（**GnuTLS 不认它**），`git clone` 会报 `server certificate verification failed.
# CAfile: none`；系统信任库对所有 TLS 后端都生效。
# 跳过：`WIST_TRUST_CENTER_CA=0`（例如现场已经手工装过别的 CA）。
trust_center_ca() {
  if [ "${WIST_TRUST_CENTER_CA:-1}" = "0" ]; then
    log "跳过中心 CA（WIST_TRUST_CENTER_CA=0）"
    return 0
  fi
  ca_tmp="$(mktemp)"
  cat > "$ca_tmp" <<'WIST_CENTER_CA_EOF'
__CENTER_CA_PEM__
WIST_CENTER_CA_EOF
  if ! grep -q 'BEGIN CERTIFICATE' "$ca_tmp" 2>/dev/null; then
    log "中心未提供 CA（公网 CA 或未配置）→ 跳过系统信任库"
    rm -f "$ca_tmp"
    return 0
  fi
  # 文件名带中心主机名：同一台机器连多套中心时互不覆盖。
  ca_name="wist-control-center-__CENTER_HOST__.crt"
  if [ "$(id -u)" = "0" ]; then ca_sudo=""
  elif command -v sudo >/dev/null 2>&1; then ca_sudo="sudo"
  else
    log "非 root 且无 sudo → 跳过系统信任库（git 仍需 GIT_SSL_CAINFO）"
    rm -f "$ca_tmp"
    return 0
  fi
  if command -v update-ca-certificates >/dev/null 2>&1; then
    $ca_sudo install -m 0644 "$ca_tmp" "/usr/local/share/ca-certificates/$ca_name" \
      && $ca_sudo update-ca-certificates >/dev/null \
      && log "已信任中心 CA（系统库）：/usr/local/share/ca-certificates/$ca_name" \
      || log "写系统信任库失败（不阻断；git 仍可用 GIT_SSL_CAINFO）"
  elif command -v update-ca-trust >/dev/null 2>&1; then
    $ca_sudo install -m 0644 "$ca_tmp" "/etc/pki/ca-trust/source/anchors/$ca_name" \
      && $ca_sudo update-ca-trust \
      && log "已信任中心 CA（系统库）：/etc/pki/ca-trust/source/anchors/$ca_name" \
      || log "写系统信任库失败（不阻断；git 仍可用 GIT_SSL_CAINFO）"
  else
    log "本机无 update-ca-certificates / update-ca-trust → 跳过系统信任库"
  fi
  rm -f "$ca_tmp"
}
trust_center_ca

log "环境准备完成；接下来运行「安装」命令。"
"#;

/// 生成前置环境准备命令：`curl -fsSLk '<center>/api/v1/gateway/prepare-script' | bash`。
pub fn build_prepare_script_command(public_url: &str) -> String {
    let endpoint = format!(
        "{}/api/v1/gateway/prepare-script",
        public_url.trim_end_matches('/')
    );
    format!("curl -fsSLk '{endpoint}' | bash")
}

/// 处理前置环境准备脚本：内嵌中心 CA（→ 系统信任库），并把中心主机名烘进 CA 文件名。
fn render_prepare_script(ca_pem: Option<&str>, public_url: &str) -> String {
    PREPARE_SCRIPT_TEMPLATE
        .replace("__CENTER_CA_PEM__", ca_pem.unwrap_or(""))
        .replace("__CENTER_HOST__", &ca_file_host(public_url))
}

/// 系统信任库里 CA 文件名的后缀（中心主机名）：同一台机器连多套中心时不能互相覆盖。
fn ca_file_host(public_url: &str) -> String {
    let host = public_url
        .split("://")
        .nth(1)
        .unwrap_or(public_url)
        .split(['/', ':'])
        .next()
        .unwrap_or("");
    let mut out = String::new();
    for ch in host.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "center".to_string()
    } else {
        out
    }
}

/// 前置环境准备端点限流桶（公开、无令牌）。
const GATEWAY_PREPARE_SCRIPT_SCOPE: &str = "gateway-prepare-script";

/// 取前置环境准备脚本：GET /api/v1/gateway/prepare-script（公开，无需令牌，仅限流）。
pub async fn get_gateway_prepare_script(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Some(response) =
        rate_limit::check_rate_limit(&state, &client_key, GATEWAY_PREPARE_SCRIPT_SCOPE)
    {
        return response;
    }
    (
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        render_prepare_script(
            state.config.ca_cert.as_deref(),
            state.config.public_url.as_str(),
        ),
    )
        .into_response()
}

// ─────────────────────────── 「只装 gwlinkd」（网关已部署时） ───────────────────────────

/// 「只装 gwlinkd」端点限流桶：与完整安装脚本分开计数（token 在 URL 里，独立桶防暴力枚举）。
const GATEWAY_INSTALL_LINKD_SCOPE: &str = "gateway-install-linkd";

/// 「只装 gwlinkd」查询参数：`gateway_id` + 一次性 `token`（无 `domain` —— 不装网关本体）。
#[derive(serde::Deserialize)]
pub struct InstallLinkdQueryParams {
    pub gateway_id: String,
    #[serde(default)]
    pub token: Option<String>,
}

/// `install-all` / `install-linkd` 的公共入参校验：非空 `gateway_id` + 一次性接入券。
/// 券**只校验、不消费**（留给 link-upstream）：网关存在 + 券 hash 匹配 + 未过期。
/// 失败时按 `scope` 记一次鉴权失败并返回构造好的错误响应；成功时清失败计数。
#[allow(clippy::result_large_err)]
async fn validate_install_request(
    state: &ApiState,
    client_key: &str,
    scope: &str,
    gateway_id_param: &str,
    token_param: Option<&str>,
) -> Result<(String, String), Response> {
    let gateway_id = gateway_id_param.trim().to_string();
    if gateway_id.is_empty() {
        return Err(super::error::ApiError::bad_request(
            super::codes::GATEWAY_ID_REQUIRED,
            "gateway_id must not be empty",
        )
        .into_response());
    }
    let Some(token) = token_param.map(str::trim).filter(|t| !t.is_empty()) else {
        rate_limit::record_auth_failure(state, client_key, scope);
        return Err(super::error::ApiError::unauthorized(
            super::codes::MISSING_INSTALL_TOKEN,
            "missing install token",
        )
        .with_no_store()
        .into_response());
    };
    let gateway = match state.store.get_gateway(&gateway_id).await {
        Ok(Some(gateway)) => gateway,
        Ok(None) => {
            rate_limit::record_auth_failure(state, client_key, scope);
            return Err(super::error::ApiError::unauthorized(
                super::codes::UNKNOWN_GATEWAY,
                "unknown gateway",
            )
            .with_no_store()
            .into_response());
        }
        Err(err) => {
            return Err(super::error::internal_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                super::codes::GATEWAY_STORE_UNAVAILABLE,
                "failed to load gateway store",
                err.display_chain(),
            ));
        }
    };
    if gateway.link_token_hash.is_empty() || sha256_hex(token) != gateway.link_token_hash {
        rate_limit::record_auth_failure(state, client_key, scope);
        return Err(super::error::ApiError::unauthorized(
            super::codes::INVALID_INSTALL_TOKEN,
            "invalid install token",
        )
        .with_no_store()
        .into_response());
    }
    if link_token_expired(gateway.link_token_expires_at.as_deref()) {
        rate_limit::record_auth_failure(state, client_key, scope);
        return Err(super::error::ApiError::unauthorized(
            super::codes::INSTALL_TOKEN_EXPIRED,
            "install token expired",
        )
        .with_no_store()
        .into_response());
    }
    rate_limit::clear_auth_failures(state, client_key, scope);
    Ok((gateway_id, token.to_string()))
}

/// 生成「只装 gwlinkd」命令：
/// `curl -fsSLk '<center>/api/v1/gateway/install-linkd?gateway_id=..&token=..' | bash`。
pub fn build_install_linkd_command(public_url: &str, gateway_id: &str, link_token: &str) -> String {
    let endpoint = format!(
        "{}/api/v1/gateway/install-linkd?gateway_id={}&token={}",
        public_url.trim_end_matches('/'),
        url_encode(gateway_id),
        url_encode(link_token),
    );
    format!("curl -fsSLk '{endpoint}' | bash")
}

/// 取「只装 gwlinkd」脚本：GET /api/v1/gateway/install-linkd（一次性接入券鉴权，返回 shell 脚本）。
///
/// 面向**网关已部署**的机器：只补装宿主侧 `wist-gwlinkd`（**不装** gops/gx/gateway-stack）。
/// 在**已部署的网关工程**里补齐 gwlinkd 配置（走栈的 `gops sys localize`）再装二进制 + 系统服务；
/// 本脚本**不做接入**（接入仍走网关「链接上级」页/gwlinkd）。
pub async fn get_gateway_install_linkd(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    ApiQuery(params): ApiQuery<InstallLinkdQueryParams>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Some(response) =
        rate_limit::check_rate_limit(&state, &client_key, GATEWAY_INSTALL_LINKD_SCOPE)
    {
        return response;
    }
    let (gateway_id, _token) = match validate_install_request(
        &state,
        &client_key,
        GATEWAY_INSTALL_LINKD_SCOPE,
        params.gateway_id.as_str(),
        params.token.as_deref(),
    )
    .await
    {
        Ok(value) => value,
        Err(response) => return response,
    };
    // 本端点**就是**装 gwlinkd：未发布该组件 → 明确不可用（不像完整脚本那样可跳过）。
    let Some(gwlinkd) = (match latest_published_package(&state, GWLINKD_COMPONENT).await {
        Ok(package) => package,
        Err(response) => return response,
    }) else {
        return super::error::ApiError::unavailable(
            super::codes::INSTALL_ALL_UNAVAILABLE,
            "install-linkd unavailable: publish a wist-gwlinkd release first",
        )
        .into_response();
    };
    let script = render_linkd_script(
        state.config.public_url.trim_end_matches('/'),
        &gateway_id,
        &gwlinkd,
        state.config.ca_cert.clone(),
    );
    (
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        script,
    )
        .into_response()
}

/// 手动升级请求：组件 + 版本（版本可带 `v` 前缀）。
#[derive(serde::Deserialize)]
pub struct GatewayUpgradeScriptRequest {
    pub component: String,
    #[serde(default)]
    pub version: String,
}

/// 手动升级脚本回执：页面展示 `curl ... | bash` 一行命令，同时附脚本内容（便于预览 / 排查）。
#[derive(serde::Serialize)]
pub struct GatewayUpgradeScriptResponse {
    pub gateway_id: String,
    pub component: String,
    pub version: String,
    pub filename: String,
    pub script: String,
    /// `curl ... | bash` 一行命令（短命签名，默认 30 分钟有效）。
    pub command: String,
    /// 命令过期时刻（RFC3339）。
    pub expires_at: String,
}

/// 网关面「手动升级脚本」查询：`curl ... | bash` 打开的那条 URL。
#[derive(serde::Deserialize)]
pub struct GatewayUpgradeScriptQuery {
    pub gateway_id: String,
    pub component: String,
    pub version: String,
    pub expires: i64,
    pub signature: String,
}

/// 生成单台网关的**手动升级执行脚本**：
/// `POST /api/v1/admin/gateways/{gateway_id}/upgrade-script`。
///
/// 只生成脚本 / 一行命令，**不建计划、不下发任务** —— 运维把 `curl ... | bash` 粘到网关宿主执行，
/// 与首次安装同一套下载 / 校验 / 安装逻辑。支持 `gwlink` / `wist-gwlinkd` 与
/// `gateway-stack` / `wist-gateway-stack` 两种命名。
pub async fn admin_gateway_upgrade_script(
    State(state): State<ApiState>,
    Path(gateway_id): Path<String>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    ApiJson(request): ApiJson<GatewayUpgradeScriptRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }

    // 目标网关必须存在（与建计划同一道校验：物化到不存在的网关只会静默落库、永不命中）。
    let known = match state.store.list_gateways().await {
        Ok(gateways) => gateways
            .iter()
            .any(|gateway| gateway.gateway_id == gateway_id),
        Err(err) => {
            return super::error::internal_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                codes::GATEWAY_LIST_FAILED,
                "failed to list gateways",
                err.display_chain(),
            );
        }
    };
    if !known {
        return ApiError::not_found(
            codes::GATEWAY_NOT_FOUND,
            format!("unknown gateway: {gateway_id}"),
        )
        .into_response();
    }

    // 组件命名：同时接受中心组件名与页面上的简称。
    let component = match request.component.trim() {
        GWLINKD_COMPONENT | "gwlink" => GWLINKD_COMPONENT,
        STACK_COMPONENT | "gateway-stack" => STACK_COMPONENT,
        other => {
            return ApiError::bad_request(
                codes::INVALID_COMPONENT,
                format!("unsupported upgrade component: {other}（可用：gwlink / gateway-stack）"),
            )
            .into_response();
        }
    };
    // 版本命名：中心 release 记录通常不带 `v`，手敲 tag 常带；统一去掉。
    let version = normalize_version(request.version.trim());
    if version.is_empty() {
        return ApiError::bad_request(codes::INVALID_VERSION, "version is required")
            .into_response();
    }

    let (release_version, script) =
        match build_upgrade_script(&state, &gateway_id, component, &version).await {
            Ok(value) => value,
            Err(error) => return error.into_response(),
        };

    // 一行命令：URL 里只带短命签名（不塞 admin token）；网关面端点验签后直接回脚本。
    let expires = chrono::Utc::now().timestamp() + GATEWAY_UPGRADE_SCRIPT_TTL_SECONDS;
    let signature = crate::infra::derive_upgrade_script_token(
        &state.config.hmac_secret,
        &gateway_id,
        component,
        &release_version,
        expires,
    );
    let endpoint = format!(
        "{}/api/v1/gateway/upgrade-script?gateway_id={}&component={}&version={}&expires={}&signature={}",
        state.config.public_url.trim_end_matches('/'),
        url_encode(&gateway_id),
        url_encode(component),
        url_encode(&release_version),
        expires,
        signature,
    );
    let command = format!("curl -fsSLk '{endpoint}' | bash");
    let expires_at = chrono::DateTime::<chrono::Utc>::from_timestamp(expires, 0)
        .map(|value| value.to_rfc3339())
        .unwrap_or_default();
    let filename = format!("upgrade-{component}-{release_version}.sh");

    (
        StatusCode::OK,
        Json(GatewayUpgradeScriptResponse {
            gateway_id,
            component: component.to_string(),
            version: release_version,
            filename,
            script,
            command,
            expires_at,
        }),
    )
        .into_response()
}

/// 网关面：验短命签名后回升级脚本（`curl ... | bash` 打开的就是它）。
pub async fn get_gateway_upgrade_script(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    ApiQuery(params): ApiQuery<GatewayUpgradeScriptQuery>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Some(response) =
        rate_limit::check_rate_limit(&state, &client_key, GATEWAY_UPGRADE_SCRIPT_SCOPE)
    {
        return response;
    }
    let now = chrono::Utc::now().timestamp();
    if params.expires <= now {
        rate_limit::record_auth_failure(&state, &client_key, GATEWAY_UPGRADE_SCRIPT_SCOPE);
        return ApiError::unauthorized(
            codes::UPGRADE_SCRIPT_TOKEN_EXPIRED,
            "upgrade script token expired",
        )
        .with_no_store()
        .into_response();
    }
    if !crate::infra::verify_upgrade_script_token(
        &state.config.hmac_secret,
        &params.gateway_id,
        &params.component,
        &params.version,
        params.expires,
        &params.signature,
    ) {
        rate_limit::record_auth_failure(&state, &client_key, GATEWAY_UPGRADE_SCRIPT_SCOPE);
        return ApiError::unauthorized(
            codes::UPGRADE_SCRIPT_TOKEN_INVALID,
            "invalid upgrade script token",
        )
        .with_no_store()
        .into_response();
    }
    rate_limit::clear_auth_failures(&state, &client_key, GATEWAY_UPGRADE_SCRIPT_SCOPE);

    let component = match params.component.as_str() {
        GWLINKD_COMPONENT => GWLINKD_COMPONENT,
        STACK_COMPONENT => STACK_COMPONENT,
        _ => {
            return ApiError::bad_request(
                codes::INVALID_COMPONENT,
                "unsupported upgrade component",
            )
            .into_response();
        }
    };
    let version = normalize_version(params.version.trim());
    let (_release_version, script) =
        match build_upgrade_script(&state, &params.gateway_id, component, &version).await {
            Ok(value) => value,
            Err(error) => return error.into_response(),
        };
    (
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        script,
    )
        .into_response()
}

/// 管理面与网关面共用的脚本生成：按组件 + 归一化版本解析发布记录并渲染。
#[allow(clippy::result_large_err)]
async fn build_upgrade_script(
    state: &ApiState,
    gateway_id: &str,
    component: &'static str,
    version: &str,
) -> Result<(String, String), ApiError> {
    let records = state.store.list_releases(component).await.map_err(|err| {
        ApiError::internal(
            codes::RELEASE_LIST_FAILED,
            "failed to load releases",
            err.display_chain(),
        )
    })?;
    let package = group_release_packages(component, records)
        .into_iter()
        .find(|package| {
            // 发布记录里的版本可能带 `v`（包名 / 顶层目录名带 `v` 时原样保留）；
            // 请求侧已归一，这里也归一后比 —— 两边写不写 `v` 都能命中同一条记录。
            package.status != "expired" && normalize_version(&package.package.version) == version
        })
        .ok_or_else(|| {
            ApiError::not_found(
                codes::RELEASE_NOT_FOUND,
                format!("no dispatchable {component} release: {version}"),
            )
        })?;
    // 回执与文件名用**发布记录里的原始版本**（可能带 `v`）—— 与页面上看到的一致。
    let release_version = package.package.version.clone();
    let script = match component {
        GWLINKD_COMPONENT => render_linkd_script(
            state.config.public_url.trim_end_matches('/'),
            gateway_id,
            &package,
            state.config.ca_cert.clone(),
        ),
        _ => render_stack_upgrade_script(
            state.config.public_url.trim_end_matches('/'),
            gateway_id,
            &release_version,
            &package,
            state.config.ca_cert.clone(),
        )
        .ok_or_else(|| {
            ApiError::not_found(
                codes::RELEASE_NOT_FOUND,
                format!("no artifact for {component} release: {release_version}"),
            )
        })?,
    };
    Ok((release_version, script))
}

/// 渲染「手动升级 gateway-stack」脚本：填中心地址 / 网关身份 / 指定版本制品（地址 + 摘要）与 CA。
fn render_stack_upgrade_script(
    center_url: &str,
    gateway_id: &str,
    version: &str,
    package: &ReleasePackageRecord,
    ca_pem: Option<String>,
) -> Option<String> {
    // gateway-stack 是单制品（无平台概念）；历史/异常数据里若只有带平台的制品，取第一条。
    let artifact = package
        .package
        .artifacts
        .iter()
        .find(|artifact| artifact.platform.is_none())
        .or_else(|| package.package.artifacts.first())?;
    Some(
        STACK_UPGRADE_SCRIPT_TEMPLATE
            .replace("__CENTER_URL__", &shell_single_quote_escape(center_url))
            .replace("__GATEWAY_ID__", &shell_single_quote_escape(gateway_id))
            .replace("__STACK_VERSION__", &shell_single_quote_escape(version))
            .replace(
                "__STACK_URL__",
                &shell_single_quote_escape(&artifact.source),
            )
            .replace(
                "__STACK_SHA__",
                &shell_single_quote_escape(&artifact.sha256),
            )
            .replace("__CENTER_CA_PEM__", ca_pem.as_deref().unwrap_or("")),
    )
}

/// 「手动升级 gateway-stack」脚本模板：在网关宿主的 gops 工程根下载指定版本、校验摘要，
/// 再交给 `gops prj upgrade`（与 gwlinkd 的升级驱动同一命令）。
const STACK_UPGRADE_SCRIPT_TEMPLATE: &str = r#"#!/usr/bin/env bash
# WistCenter · 手动升级网关栈（wist-gateway-stack）到 __STACK_VERSION__
#
# 在网关宿主上的 gops 工程根执行（含 ops-prj.yml）；可用 PROJECT_ROOT=<工程根> 覆盖。
# 执行者是 gops，与宿主侧 gwlinkd 的升级驱动同一命令；失败默认整份回滚。
set -euo pipefail

CENTER_URL='__CENTER_URL__'
GATEWAY_ID='__GATEWAY_ID__'
STACK_VERSION='__STACK_VERSION__'
STACK_URL='__STACK_URL__'
STACK_SHA='__STACK_SHA__'

log() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }

command -v gops >/dev/null 2>&1 || { echo '缺少 gops（网关由 gops 部署；请确认 PATH 含 $HOME/bin）' >&2; exit 1; }
command -v curl >/dev/null 2>&1 || { echo '缺少 curl' >&2; exit 1; }

# 中心 CA（自签）：与 install-all / install-linkd 同口径（信任锚 + bundle）。
CA_DIR="$HOME/.wist/ca"
CA_CENTER="$CA_DIR/control-center.pem"
CA_BUNDLE="$CA_DIR/ca-bundle.pem"
mkdir -p "$CA_DIR"
cat > "$CA_CENTER" <<'WIST_CENTER_CA_EOF'
__CENTER_CA_PEM__
WIST_CENTER_CA_EOF
if grep -q 'BEGIN CERTIFICATE' "$CA_CENTER" 2>/dev/null; then
  sys_bundle=''
  for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    [ -f "$f" ] && sys_bundle="$f" && break
  done
  if [ -n "$sys_bundle" ]; then cat "$sys_bundle" "$CA_CENTER" > "$CA_BUNDLE"; else cp "$CA_CENTER" "$CA_BUNDLE"; fi
  export SSL_CERT_FILE="$CA_BUNDLE" CURL_CA_BUNDLE="$CA_BUNDLE"
  CURL_TLS=(--cacert "$CA_BUNDLE")
  log "已载入中心 CA：$CA_BUNDLE"
else
  CURL_TLS=(-k)
  log "中心未提供 CA（明文 / 未配 CA）→ curl 回退 -k"
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}';
  else return 1; fi
}

# 定位已部署的 gops 工程：默认当前目录；可用 PROJECT_ROOT 覆盖。
PROJECT_ROOT="$(cd "${PROJECT_ROOT:-$PWD}" && pwd)"
[ -f "$PROJECT_ROOT/ops-prj.yml" ] || {
  echo "找不到 gops 工程：$PROJECT_ROOT/ops-prj.yml（请在工程根执行，或设 PROJECT_ROOT=<工程根>）" >&2
  exit 1
}

log "下载 wist-gateway-stack ${STACK_VERSION}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
curl -fsSL "${CURL_TLS[@]}" "$STACK_URL" -o "$WORK/stack.tar.gz"
if [ -n "$STACK_SHA" ]; then
  have="$(sha256_of "$WORK/stack.tar.gz" || true)"
  if [ -z "$have" ]; then log '提示：本机无 sha256sum/shasum，跳过摘要校验';
  elif [ "$have" != "$STACK_SHA" ]; then
    echo "下载校验失败 wist-gateway-stack：期望 ${STACK_SHA}，实际 ${have}" >&2
    exit 1
  fi
fi

# 健康检查：优先沿用本机 gwlinkd 已渲染的 upgrade_health_cmd（与宿主侧驱动同一口径）；
# 没配就不加（gops 只会在命令失败时回滚）。
HEALTH_CMD=''
HEALTH_TIMEOUT=120
GWLINKD_TOML="$PROJECT_ROOT/configs/gwlinkd/gwlinkd.toml"
if [ -f "$GWLINKD_TOML" ]; then
  HEALTH_CMD="$(sed -n 's/^[[:space:]]*upgrade_health_cmd[[:space:]]*=[[:space:]]*"\(.*\)".*/\1/p' "$GWLINKD_TOML" | head -n1)"
  parsed_timeout="$(sed -n 's/^[[:space:]]*upgrade_health_timeout_seconds[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$GWLINKD_TOML" | head -n1)"
  if [ -n "$parsed_timeout" ]; then HEALTH_TIMEOUT="$parsed_timeout"; fi
fi

log "gops prj upgrade --to <本地制品> --on-failure rollback-all"
cd "$PROJECT_ROOT"
# `--force 1` 跳过确认：`curl ... | bash` 时 stdin 是脚本管道，不能等交互提示。
if [ -n "$HEALTH_CMD" ]; then
  gops prj upgrade --to "$WORK/stack.tar.gz" --on-failure rollback-all --force 1 \
    --health-cmd "$HEALTH_CMD" --health-timeout "$HEALTH_TIMEOUT" --json
else
  gops prj upgrade --to "$WORK/stack.tar.gz" --on-failure rollback-all --force 1 --json
fi
log "完成：${GATEWAY_ID} 已升级到 wist-gateway-stack ${STACK_VERSION}"
"#;

/// 渲染「只装 gwlinkd」脚本：填中心地址、网关身份、宿主接入器制品（地址 + 摘要）与 CA。
fn render_linkd_script(
    center_url: &str,
    gateway_id: &str,
    gwlinkd: &ReleasePackageRecord,
    ca_pem: Option<String>,
) -> String {
    LINKD_SCRIPT_TEMPLATE
        .replace("__CENTER_URL__", &shell_single_quote_escape(center_url))
        .replace("__GATEWAY_ID__", &shell_single_quote_escape(gateway_id))
        .replace("__GWLINKD_CASE__", &platform_case_branches(gwlinkd))
        .replace("__GWLINKD_SHA_CASE__", &platform_sha_case_branches(gwlinkd))
        .replace("__CENTER_CA_PEM__", ca_pem.as_deref().unwrap_or(""))
}

/// 「只装 gwlinkd」脚本模板：在**已部署的网关工程**里补齐 gwlinkd 配置并装宿主侧接入器。
///
/// 定位工程：默认当前目录（gops 工程根，含 `ops-prj.yml`），可用 `STACK_DIR` / `PROJECT_ROOT` 覆盖。
/// 配置：把 gwlinkd 现场值写进 `values/<stack>/sys_value.yml`，跑 `gops sys localize` 渲染出
/// `configs/gwlinkd/gwlinkd.toml` 与 `identity/gwlinkd/gwlinkd-pub.toml`（+ `.env`）。
/// 不做接入：只装二进制 + 系统服务；接入仍由「链接上级」页/gwlinkd 完成。
const LINKD_SCRIPT_TEMPLATE: &str = r#"#!/usr/bin/env bash
# WistCenter · 只装宿主侧 wist-gwlinkd（网关已部署时用）
#
# 由中心自动生成：在**已部署的网关工程**里补齐 gwlinkd 配置（走栈的 `gops sys localize`）并装
# 宿主侧接入器。**不装** gops / gx / gateway-stack —— 那些由「全量安装（install-all）」负责。
# 本脚本**不做接入**：接入仍走网关「链接上级」页（或 gwlinkd 自联）。
set -euo pipefail

CENTER_URL='__CENTER_URL__'
GATEWAY_ID='__GATEWAY_ID__'
CA_DIR="$HOME/.wist/ca"
CA_CENTER="$CA_DIR/control-center.pem"
CA_BUNDLE="$CA_DIR/ca-bundle.pem"

log() { printf '\033[1;36m==> %s\033[0m\n' "$*"; }
mkdir -p "$CA_DIR"
# 宿主工具默认落 /usr/local/bin（与 install-all 同口径）；$HOME/bin 留着兼容老现场。
export PATH="/usr/local/bin:$HOME/bin:$HOME/.local/bin:$PATH"

# 中心 CA（自签）：写盘 + 组「系统根 + 中心CA」bundle（与 install-all 同口径）。
cat > "$CA_CENTER" <<'WIST_CENTER_CA_EOF'
__CENTER_CA_PEM__
WIST_CENTER_CA_EOF
if grep -q 'BEGIN CERTIFICATE' "$CA_CENTER" 2>/dev/null; then
  sys_bundle=''
  for f in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/cert.pem; do
    [ -f "$f" ] && sys_bundle="$f" && break
  done
  if [ -n "$sys_bundle" ]; then cat "$sys_bundle" "$CA_CENTER" > "$CA_BUNDLE"; else cp "$CA_CENTER" "$CA_BUNDLE"; fi
  export SSL_CERT_FILE="$CA_BUNDLE" CURL_CA_BUNDLE="$CA_BUNDLE"
  CURL_TLS=(--cacert "$CA_BUNDLE")
  log "已载入中心 CA：$CA_BUNDLE"
else
  CURL_TLS=(-k)
  log "中心未提供 CA（明文 / 未配 CA）→ curl 回退 -k"
fi

# 前置：curl / 解包工具 / gops。
command -v curl >/dev/null 2>&1 || { echo '缺少 curl' >&2; exit 1; }
if ! command -v tar >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
  echo '缺少 tar 与 python3（至少一个用于解包）' >&2; exit 1
fi
# 捕获**可执行文件**的绝对路径：`type -P` 只查 PATH，不会把 shell 函数/别名当成程序。
# gwlinkd 是系统服务，PATH 不含 $HOME/bin；配置里写相对名 `gops` 会在 spawn 时 ENOENT（os error 2）。
GOPS_BIN="$(type -P gops || true)"
[ -n "$GOPS_BIN" ] || { echo '缺少 gops（网关由 gops 部署；请确认 PATH 含 /usr/local/bin 或 $HOME/bin）' >&2; exit 1; }

# 平台探测 → target-triple（与中心制品的平台对齐）。
case "$(uname -s)/$(uname -m)" in
  Darwin/arm64)              PLATFORM='aarch64-apple-darwin' ;;
  Linux/x86_64)              PLATFORM='x86_64-unknown-linux-musl' ;;
  Linux/aarch64|Linux/arm64) PLATFORM='aarch64-unknown-linux-musl' ;;
  *) echo "unsupported platform: $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac

# 宿主接入器制品地址 / 摘要（按平台，取自中心最新发布 wist-gwlinkd）。
gwlinkd_url() { case "$PLATFORM" in
__GWLINKD_CASE__    *) return 1 ;;
  esac; }
gwlinkd_sha() { case "$PLATFORM" in
__GWLINKD_SHA_CASE__    *) return 1 ;;
  esac; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}';
  else return 1; fi
}

# 定位**已部署的网关工程**：默认当前目录（gops 工程根，含 ops-prj.yml）；
# 可用 STACK_DIR（栈目录）或 PROJECT_ROOT（工程根）覆盖。
PROJECT_ROOT="$(cd "${PROJECT_ROOT:-$PWD}" && pwd)"
if [ -n "${STACK_DIR:-}" ]; then
  STACK_DIR="$(cd "$STACK_DIR" && pwd)"
elif [ -d "$PROJECT_ROOT/wist-gateway-stack" ]; then
  STACK_DIR="$PROJECT_ROOT/wist-gateway-stack"
else
  echo "找不到网关栈目录：$PROJECT_ROOT/wist-gateway-stack" >&2
  echo '请在 gops 工程根（含 ops-prj.yml）下运行，或设 STACK_DIR=<栈目录>。' >&2
  exit 1
fi
[ -f "$STACK_DIR/sys-prj.yml" ] || { echo "STACK_DIR 不像网关栈（缺 sys-prj.yml）：$STACK_DIR" >&2; exit 1; }
VALUES_FILE="$PROJECT_ROOT/values/wist-gateway-stack/sys_value.yml"

# 现场值写进 values（gops 覆盖机制）：一份值，localize 时一致地烘进渲染配置。
set_value() {
  local file="$1" key="$2" value="$3"
  mkdir -p "$(dirname "$file")"
  if grep -qE "^${key}:" "$file" 2>/dev/null; then
    sed -E "s|^${key}:.*|${key}: ${value}|" "$file" > "$file.tmp"
    mv "$file.tmp" "$file"
  else
    printf '%s: %s\n' "$key" "$value" >> "$file"
  fi
}

# gwlinkd 现场值（与完整安装脚本同一口径）。路径一律**绝对**：gwlinkd 是系统服务，cwd 不确定。
GATEWAY_PORT_VALUE="$(sed -n 's/^GATEWAY_PORT:[[:space:]]*//p' "$VALUES_FILE" 2>/dev/null | head -n1)"
[ -n "$GATEWAY_PORT_VALUE" ] || GATEWAY_PORT_VALUE=443
if [ -z "${GATEWAY_SELF_ENDPOINT:-}" ]; then
  if [ "$GATEWAY_PORT_VALUE" = "443" ]; then GATEWAY_SELF_ENDPOINT='https://127.0.0.1'
  else GATEWAY_SELF_ENDPOINT="https://127.0.0.1:$GATEWAY_PORT_VALUE"; fi
fi
set_value "$VALUES_FILE" GWLINKD_CENTER_ENDPOINT "$CENTER_URL"
set_value "$VALUES_FILE" GWLINKD_GATEWAY_ID "$GATEWAY_ID"
set_value "$VALUES_FILE" GWLINKD_TRUST_BUNDLE "$STACK_DIR/identity/gwlinkd/control-center.pem"
set_value "$VALUES_FILE" GWLINKD_IDENTITY_DIR "$STACK_DIR/identity/gwlinkd"
set_value "$VALUES_FILE" GWLINKD_STATE_DIR "$STACK_DIR/configs/gwlinkd/state"
set_value "$VALUES_FILE" GATEWAY_SELF_ENDPOINT "$GATEWAY_SELF_ENDPOINT"
set_value "$VALUES_FILE" GATEWAY_SELF_CA "$STACK_DIR/identity/gateway/public/gateway-ca.crt.pem"
set_value "$VALUES_FILE" GWLINKD_UPGRADER_PROGRAM "$GOPS_BIN"
set_value "$VALUES_FILE" GWLINKD_UPGRADE_PROJECT_DIR "$PROJECT_ROOT"

# 渲染 gwlinkd 配置（主配置 + 现场态声明/值）—— 复用栈的 localize。
log 'gops sys localize（渲染 gwlinkd 配置）'
( cd "$STACK_DIR" && gops sys localize )

# 安装宿主侧 wist-gwlinkd（系统服务常驻，非 root 运行）—— 与完整安装脚本 g) 同口径。
GWLINKD_URL="$(gwlinkd_url || true)"
if [ -z "$GWLINKD_URL" ]; then
  echo "中心未发布本平台（${PLATFORM}）的 wist-gwlinkd 制品 —— 请先在中心「包管理」发布，再重试。" >&2
  exit 1
fi
log '安装 wist-gwlinkd（宿主侧接入器）'
DEPLOY_USER="$(id -un)"
if [ "$(id -u)" = "0" ]; then SUDO=''
elif command -v sudo >/dev/null 2>&1; then SUDO='sudo'
else echo '安装 wist-gwlinkd 需要 root 或 sudo（写 /usr/local/lib、/usr/local/bin 与系统服务定义）' >&2; exit 1; fi

install_gwlinkd() {
  url="$1"; want_sha="${2:-}"; use_sudo="${3:-}"; dest="${4:-/usr/local/bin}"; name='wist-gwlinkd'
  d="$(mktemp -d)"
  log "下载 wist-gwlinkd：$url"
  curl -fsSL "${CURL_TLS[@]}" "$url" -o "$d/pkg"
  if [ -n "$want_sha" ]; then
    have="$(sha256_of "$d/pkg" || true)"
    if [ -z "$have" ]; then log '提示：本机无 sha256sum/shasum，跳过 wist-gwlinkd 的摘要校验';
    elif [ "$have" != "$want_sha" ]; then echo "下载校验失败 wist-gwlinkd：期望 ${want_sha}，实际 $have" >&2; rm -rf "$d"; return 1; fi
  fi
  tar -xzf "$d/pkg" -C "$d" 2>/dev/null || true
  bin="$(find "$d" -type f -name "$name" -print -quit 2>/dev/null)"
  if [ -z "$bin" ] && command -v python3 >/dev/null 2>&1; then
    python3 -c 'import sys,tarfile; tarfile.open(sys.argv[1]).extractall(sys.argv[2])' "$d/pkg" "$d" 2>/dev/null || true
    bin="$(find "$d" -type f -name "$name" -print -quit 2>/dev/null)"
  fi
  if [ -z "$bin" ]; then echo "解包 wist-gwlinkd 失败（${url}）" >&2; rm -rf "$d"; return 1; fi
  $use_sudo install -m 0755 "$bin" "$dest/$name"
  rm -rf "$d"
}

GWLINKD_BIN='/usr/local/bin/wist-gwlinkd'
# 真实二进制放**运行用户可写**的目录（自更新要在进程内覆盖它）；`/usr/local/bin` 留符号链接。
GWLINKD_REAL_DIR='/usr/local/lib/wist-gwlinkd'
GWLINKD_REAL="$GWLINKD_REAL_DIR/wist-gwlinkd"
GWLINKD_TOML="$STACK_DIR/configs/gwlinkd/gwlinkd.toml"
GWLINKD_PUB="$STACK_DIR/identity/gwlinkd/gwlinkd-pub.toml"
GWLINKD_CA="$STACK_DIR/identity/gwlinkd/control-center.pem"

$SUDO install -d -m 0755 "$GWLINKD_REAL_DIR"
install_gwlinkd "$GWLINKD_URL" "$(gwlinkd_sha || true)" "$SUDO" "$GWLINKD_REAL_DIR"
# 交给运行身份：**目录与文件都归它**（原子 rename 需要目录可写，只给文件写权限不够）。
$SUDO chown "$DEPLOY_USER" "$GWLINKD_REAL_DIR" "$GWLINKD_REAL"
$SUDO ln -sfn "$GWLINKD_REAL" "$GWLINKD_BIN"

# 中心 CA 信任锚：写到渲染配置里 GWLINKD_TRUST_BUNDLE 指向的路径（自签中心必需）。
if grep -q 'BEGIN CERTIFICATE' "$CA_CENTER" 2>/dev/null; then
  mkdir -p "$(dirname "$GWLINKD_CA")"
  install -m 0644 "$CA_CENTER" "$GWLINKD_CA"
fi

[ -f "$GWLINKD_TOML" ] || { echo "未找到渲染后的 $GWLINKD_TOML —— 该网关栈版本可能还不支持 gwlinkd（请先升级 wist-gateway-stack 再重跑）。" >&2; exit 1; }
[ -f "$GWLINKD_PUB" ] || { echo "未找到现场态配置 $GWLINKD_PUB —— localize 没跑成？" >&2; exit 1; }

# 装成**系统级服务**：开机自启 / 崩溃拉起（system 作用域固定以 root 运行，无 --run-as）。
$SUDO "$GWLINKD_BIN" service install --system --bin "$GWLINKD_BIN" --config "$GWLINKD_TOML" --pub-config "$GWLINKD_PUB" --force
$SUDO "$GWLINKD_BIN" service status --system || true
# 自检（只提示，不阻断）：安装 / 升级完立刻把「信任锚 / 中心可达 / 环回面」的问题摆出来。
# 信任锚是**现场值**（identity/gwlinkd/.env），站点搬过目录时可能还指着旧路径 —— 这里能直接看到 FAIL。
log '自检：wist-gwlinkd diagnose'
"$GWLINKD_BIN" diagnose 2>&1 | sed 's/^/  /' || true
log "wist-gwlinkd 已安装并常驻（user=${DEPLOY_USER}，config=${GWLINKD_TOML}，pub=${GWLINKD_PUB}）；到网关页「链接上级」完成接入（gateway_id=${GATEWAY_ID}）"
log '完成。'
"#;

#[cfg(test)]
mod tests {
    use super::{ca_file_host, render_prepare_script};

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

    #[test]
    fn prepare_script_installs_center_ca_into_system_store() {
        let script = render_prepare_script(Some(PEM), "https://center.dev.wist.lab:3100");

        // CA 内嵌进脚本（heredoc），文件名带中心主机名 —— 同一台机器连多套中心不互相覆盖。
        assert!(script.contains(PEM.trim_end()), "CA 必须内嵌：\n{script}");
        assert!(script.contains("wist-control-center-center.dev.wist.lab.crt"));
        assert!(script.contains("/usr/local/share/ca-certificates/"));
        assert!(script.contains("update-ca-trust"));
        // 默认装；可用环境变量关掉。
        assert!(script.contains("WIST_TRUST_CENTER_CA"));
        // 占位符必须全部替换完，否则脚本会把 `__CENTER_HOST__` 当文件名写下去。
        assert!(!script.contains("__CENTER_"), "残留占位符：\n{script}");
    }

    #[test]
    fn prepare_script_skips_ca_when_center_has_none() {
        let script = render_prepare_script(None, "https://center.example.test");

        assert!(script.contains("中心未提供 CA"));
        assert!(
            !script.contains("BEGIN CERTIFICATE-----MIIB"),
            "不该有假 CA"
        );
    }

    #[test]
    fn ca_file_host_keeps_hostname_and_sanitizes() {
        assert_eq!(
            ca_file_host("https://center.alpha.jingang.cloud:3100"),
            "center.alpha.jingang.cloud"
        );
        assert_eq!(ca_file_host("http://10.0.0.5:3100/base"), "10.0.0.5");
        assert_eq!(ca_file_host(""), "center");
        // 畸形/带方括号的 host 不能把路径带进文件名。
        assert!(!ca_file_host("https://[::1]:3100").contains('/'));
    }
}
