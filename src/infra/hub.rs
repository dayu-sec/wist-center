//! wist-hub 软件源：调用 Hub 开放面 API 取「最新版本 + 制品清单」，并把 Hub 稳定下载链接
//! 变成可用的 `ResolvedAsset`。
//!
//! ## 调用契约
//!
//! ```text
//! GET {base}/open/v1/components/{component}/downloads[?version=<tag>]
//! ```
//! 省略 `version` = Hub 账本里的最新版本；指定 `version` = 查该版本的制品。
//!
//! 鉴权是 `Authorization: Bearer <wcr_…>`（`download` 角色 + `resources.components`）；
//! `base_url` 取 Hub 控制台「接口清单」页的只读「调用基地址」（`[open].public_base_url`）。
//! 也接受控制台入口（`.../api`）：此时按管理面 `/api/components/{component}/downloads` 解析，
//! token 需要 admin 角色或 break-glass。响应形状在两个面上一致。
//!
//! ## `artifact_url` 取 Hub 返回的下载地址
//!
//! 优先用 `packages[].url`（Hub 现签的实际下载地址，`expires_in` 默认 300 秒）；
//! 缺失时回落 `download_path` 对应的稳定入口（`/open/v1/download/...`），下载 worker 取件时
//! 带 Bearer 令牌由 Hub 现签并 302 到对象存储（见 [`read_hub_source`]）。

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;

use crate::config::PackageHubConfig;
use crate::infra::PackageError;
use crate::infra::github::{ResolvedAsset, ResolvedRelease};

const HUB_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_REDIRECTS: usize = 4;

/// wist-hub 有限 target 目录（云 × 大区，与 Hub OpenAPI 枚举一致）。
pub const HUB_TARGETS: &[&str] = &["txc-cn", "txc-hk", "ali-cn", "ali-hk", "aws-cn", "aws-hk"];

#[derive(Debug, Deserialize)]
pub(crate) struct HubDownloadsResponse {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    packages: Vec<HubPackage>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct HubPackage {
    #[serde(default)]
    file: String,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    download_path: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Clone)]
struct HubSurface {
    /// 组件下载清单接口前缀：`.../open/v1` 或 `.../api`。
    api_base: String,
    /// 站点根：拼 `download_path` 用（`/open/v1/...` 或 `/api/...`）。
    root: String,
}

/// 归一 Hub 基地址：
/// - `https://host`（开放面基址，Hub 接口清单页显示的调用基地址）→ `.../open/v1`；
/// - `https://host/open/v1` → 直接用；
/// - `https://host/api`（控制台入口下的管理面）→ 直接用。
fn resolve_surface(base_url: &str) -> HubSurface {
    let base = base_url.trim().trim_end_matches('/');
    if let Some(root) = base.strip_suffix("/api") {
        HubSurface {
            api_base: base.to_string(),
            root: root.to_string(),
        }
    } else if let Some(root) = base.strip_suffix("/open/v1") {
        HubSurface {
            api_base: base.to_string(),
            root: root.to_string(),
        }
    } else {
        HubSurface {
            api_base: format!("{base}/open/v1"),
            root: base.to_string(),
        }
    }
}

fn encode_path_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char);
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// 组件下载清单接口地址（省略 `version` = 最新）。
pub fn hub_downloads_url(hub: &PackageHubConfig, component: &str) -> String {
    let surface = resolve_surface(&hub.base_url);
    format!(
        "{}/components/{}/downloads",
        surface.api_base,
        encode_path_segment(component)
    )
}

/// 同 [`hub_downloads_url`]，可指定版本（`?version=<tag>`）与目标云/地域（`?target=<name>`）。
/// 两者都可省略：省略 version = 最新，省略 target = 返回全部 target。
pub fn hub_downloads_url_for(
    hub: &PackageHubConfig,
    component: &str,
    version: Option<&str>,
    target: Option<&str>,
) -> String {
    let base = hub_downloads_url(hub, component);
    let mut params = Vec::new();
    if let Some(version) = version.map(str::trim).filter(|value| !value.is_empty()) {
        params.push(format!("version={}", encode_path_segment(version)));
    }
    if let Some(target) = target.map(str::trim).filter(|value| !value.is_empty()) {
        params.push(format!("target={}", encode_path_segment(target)));
    }
    if params.is_empty() {
        base
    } else {
        format!("{base}?{}", params.join("&"))
    }
}

/// 把 Hub 响应里的 `download_path`（绝对路径）拼到配置的站点根上。
pub fn hub_join_download_path(hub: &PackageHubConfig, download_path: &str) -> String {
    let path = download_path.trim();
    if path.starts_with("http://") || path.starts_with("https://") {
        return path.to_string();
    }
    let root = resolve_surface(&hub.base_url).root;
    format!(
        "{}/{}",
        root.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// URL 是否是该 Hub 的「稳定下载入口」（这些请求需要带 Bearer 令牌；
/// 预签名对象存储 URL 不需要，也绝不能带令牌）。
pub fn hub_url_matches(hub: &PackageHubConfig, url: &str) -> bool {
    let surface = resolve_surface(&hub.base_url);
    let prefix = if surface.api_base.ends_with("/api") {
        format!("{}/downloads/", surface.api_base)
    } else {
        format!("{}/download/", surface.api_base)
    };
    url.starts_with(&prefix)
}

fn normalize_sha256(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let hex = match value.split_once(':') {
        Some((prefix, rest)) if prefix.eq_ignore_ascii_case("sha256") => rest.trim(),
        Some(_) => return None,
        None => value,
    };
    let hex = hex.to_ascii_lowercase();
    (!hex.is_empty()).then_some(hex)
}

/// 纯映射：Hub 响应 → `ResolvedRelease`（便于单测，不需要网络）。
pub(crate) fn map_hub_downloads(
    hub: &PackageHubConfig,
    response: HubDownloadsResponse,
) -> Result<ResolvedRelease, String> {
    let version = response
        .version
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "hub response is missing version".to_string())?;

    // 同一文件可能被同步到多个 storage：按文件名去重，优先保留带 sha256 的那条。
    let mut assets: BTreeMap<String, ResolvedAsset> = BTreeMap::new();
    for package in response.packages {
        if let Some(state) = package.state.as_deref()
            && !matches!(state, "ok" | "skipped")
        {
            continue;
        }
        if package.error.is_some() {
            continue;
        }
        let file = package.file.trim();
        if file.is_empty() {
            continue;
        }
        // 优先用 Hub 返回的实际下载地址（`url`，预签名）；缺失时才回落稳定下载入口。
        let artifact_url = match package
            .url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
        {
            Some(url) => url.to_string(),
            None => match package
                .download_path
                .as_deref()
                .map(str::trim)
                .filter(|path| !path.is_empty())
            {
                Some(path) => hub_join_download_path(hub, path),
                None => continue,
            },
        };
        let sha256 = package.sha256.as_deref().and_then(normalize_sha256);
        let (_, arch) = crate::infra::read_package_identity(file, &[]);
        let platform = (!arch.is_empty()).then_some(arch);
        let asset = ResolvedAsset {
            name: file.to_string(),
            artifact_url,
            sha256,
            platform,
        };
        match assets.get(file) {
            Some(existing) if existing.sha256.is_some() => {}
            _ => {
                assets.insert(file.to_string(), asset);
            }
        }
    }
    Ok(ResolvedRelease {
        version,
        assets: assets.into_values().collect(),
    })
}

/// Hub 明确返回 404（组件 / 版本 / target 不存在或未配置）——调用方可以把它当成“没有数据”，
/// 而不一定是故障。
pub fn hub_error_is_missing(err: &str) -> bool {
    err.starts_with("hub API returned 404")
}

async fn hub_response_error(status: reqwest::StatusCode, response: reqwest::Response) -> String {
    let body = response.text().await.unwrap_or_default();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&body)
        && let Some(error) = value.get("error")
    {
        let code = error.get("code").and_then(|v| v.as_str()).unwrap_or("");
        let message = error.get("message").and_then(|v| v.as_str()).unwrap_or("");
        if !code.is_empty() || !message.is_empty() {
            return format!("hub API returned {status} ({code}: {message})");
        }
    }
    let snippet: String = body.trim().chars().take(200).collect();
    if snippet.is_empty() {
        format!("hub API returned {status}")
    } else {
        format!("hub API returned {status}: {snippet}")
    }
}

/// 构造 Hub HTTP 客户端：可选私有 CA（信任锚只加不替换系统根），与 `[evidence]` 同口径。
/// `insecure_skip_tls_verify` 只给本地开发自签证书联调用。
fn hub_client_builder(
    hub: &PackageHubConfig,
    timeout: Duration,
) -> Result<reqwest::ClientBuilder, String> {
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if hub.insecure_skip_tls_verify {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            log::warn!(
                "event=HubInsecureTls base_url={} TLS certificate verification is disabled",
                hub.base_url
            );
        });
        builder = builder.danger_accept_invalid_certs(true);
    } else if let Some(path) = hub.ca_file.as_deref() {
        let pem = std::fs::read(path)
            .map_err(|err| format!("failed to read hub ca_file {}: {err}", path.display()))?;
        let cert = reqwest::Certificate::from_pem(&pem)
            .map_err(|err| format!("failed to parse hub ca_file {}: {err}", path.display()))?;
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder)
}

async fn fetch_hub_downloads(
    hub: &PackageHubConfig,
    component: &str,
    version: Option<&str>,
    target: Option<&str>,
) -> Result<ResolvedRelease, String> {
    let url = hub_downloads_url_for(hub, component, version, target);
    let client = hub_client_builder(hub, HUB_REQUEST_TIMEOUT)?
        .build()
        .map_err(|err| format!("failed to build hub http client: {err}"))?;
    let response = client
        .get(&url)
        .bearer_auth(&hub.token)
        .header("user-agent", "wist-center")
        .header("accept", "application/json")
        .send()
        .await
        .map_err(|err| format!("failed to reach hub at {url}: {err}"))?;
    if !response.status().is_success() {
        return Err(hub_response_error(response.status(), response).await);
    }
    let payload: HubDownloadsResponse = response
        .json()
        .await
        .map_err(|err| format!("failed to parse hub response from {url}: {err}"))?;
    map_hub_downloads(hub, payload)
}

/// 查 Hub 上某组件的最新版本与制品清单。
///
/// 返回的 `assets` 可能为空（Hub 有版本账本但没有可用包对象）：
/// 调用方在「不是 up_to_date 且 assets 为空」时继续回退 GitHub / COS。
pub async fn fetch_latest_from_hub(
    hub: &PackageHubConfig,
    component: &str,
    target: Option<&str>,
) -> Result<ResolvedRelease, String> {
    fetch_hub_downloads(hub, component, None, target).await
}

/// 查 Hub 上某组件的指定版本（`version` 为空时等同于最新版本）。
pub async fn resolve_hub_version(
    hub: &PackageHubConfig,
    component: &str,
    version: &str,
    target: Option<&str>,
) -> Result<ResolvedRelease, String> {
    fetch_hub_downloads(hub, component, Some(version), target).await
}

fn redirect_target(
    hub: &PackageHubConfig,
    current: &str,
    location: &str,
) -> Result<String, PackageError> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if location.starts_with('/') {
        let root = resolve_surface(&hub.base_url).root;
        return Ok(format!("{}{}", root.trim_end_matches('/'), location));
    }
    if let Some(index) = current.rfind('/') {
        return Ok(format!("{}/{}", &current[..index], location));
    }
    Err(PackageError::SourceUnavailable(format!(
        "cannot resolve hub redirect location: {location}"
    )))
}

/// 从 Hub 稳定下载链接取制品字节：带 Bearer 令牌请求 Hub，拿到 302 后**去掉令牌**
/// 跟随到预签名对象存储地址（令牌不能带到第三方 URL）。
pub async fn read_hub_source(
    hub: &PackageHubConfig,
    source: &str,
    max_bytes: u64,
    timeout: Duration,
) -> Result<Vec<u8>, PackageError> {
    let client = hub_client_builder(hub, timeout)
        .and_then(|builder| {
            builder
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|err| format!("failed to build hub http client: {err}"))
        })
        .map_err(PackageError::SourceUnavailable)?;
    let mut current = source.to_string();
    let mut attach_token = true;
    for _ in 0..MAX_REDIRECTS {
        let mut request = client.get(&current).timeout(timeout);
        if attach_token {
            request = request.bearer_auth(&hub.token);
        }
        let response = request.send().await.map_err(|err| {
            PackageError::SourceUnavailable(format!(
                "failed to fetch artifact from {current}: {err}"
            ))
        })?;
        if response.status().is_redirection() {
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    PackageError::SourceUnavailable(format!(
                        "hub redirect from {current} has no Location header"
                    ))
                })?;
            current = redirect_target(hub, &current, location)?;
            attach_token = false;
            continue;
        }
        if !response.status().is_success() {
            let message = hub_response_error(response.status(), response).await;
            return Err(PackageError::SourceUnavailable(format!(
                "artifact source {current}: {message}"
            )));
        }
        if let Some(len) = response.content_length()
            && len > max_bytes
        {
            return Err(PackageError::TooLarge(format!(
                "artifact at {current} is {len} bytes, over the {max_bytes} byte limit"
            )));
        }
        let bytes = response.bytes().await.map_err(|err| {
            PackageError::SourceUnavailable(format!(
                "failed to read artifact body from {current}: {err}"
            ))
        })?;
        if bytes.len() as u64 > max_bytes {
            return Err(PackageError::TooLarge(format!(
                "artifact at {current} is {} bytes, over the {max_bytes} byte limit",
                bytes.len()
            )));
        }
        return Ok(bytes.to_vec());
    }
    Err(PackageError::SourceUnavailable(format!(
        "too many redirects fetching hub artifact {source}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hub(base_url: &str) -> PackageHubConfig {
        PackageHubConfig {
            base_url: base_url.to_string(),
            token: "wcr_test".to_string(),
            ca_file: None,
            insecure_skip_tls_verify: false,
        }
    }

    fn response(value: serde_json::Value) -> HubDownloadsResponse {
        serde_json::from_value(value).expect("hub response")
    }

    #[test]
    fn resolves_open_and_admin_base_urls() {
        let open = hub("https://hub.example:19445");
        assert_eq!(
            hub_downloads_url(&open, "wist-agentd"),
            "https://hub.example:19445/open/v1/components/wist-agentd/downloads"
        );
        assert!(hub_url_matches(
            &open,
            "https://hub.example:19445/open/v1/download/wist-agentd/v1/file.tar.gz?storage=txc-cn"
        ));
        assert!(!hub_url_matches(
            &open,
            "https://cos.example/wist-agentd/v1/file.tar.gz?sign=abc"
        ));

        let open_explicit = hub("https://hub.example/open/v1/");
        assert_eq!(
            hub_downloads_url(&open_explicit, "wist agentd"),
            "https://hub.example/open/v1/components/wist%20agentd/downloads"
        );
        assert_eq!(
            hub_downloads_url_for(&open, "wist-agentd", Some("v1.0.0"), None),
            "https://hub.example:19445/open/v1/components/wist-agentd/downloads?version=v1.0.0"
        );
        assert_eq!(
            hub_downloads_url_for(&open, "wist-agentd", None, Some("txc-hk")),
            "https://hub.example:19445/open/v1/components/wist-agentd/downloads?target=txc-hk"
        );
        assert_eq!(
            hub_downloads_url_for(&open, "wist-agentd", Some("v1.0.0"), Some("ali-cn")),
            "https://hub.example:19445/open/v1/components/wist-agentd/downloads?version=v1.0.0&target=ali-cn"
        );
        assert_eq!(
            hub_downloads_url_for(&open, "wist-agentd", None, None),
            hub_downloads_url(&open, "wist-agentd")
        );

        let admin = hub("https://hub.example:8443/api");
        assert_eq!(
            hub_downloads_url(&admin, "wist-agentd"),
            "https://hub.example:8443/api/components/wist-agentd/downloads"
        );
        assert_eq!(
            hub_join_download_path(
                &admin,
                "/api/downloads/wist-agentd/v1/wist-agentd-v1-x86_64-unknown-linux-musl.tar.gz?storage=txc-cn"
            ),
            "https://hub.example:8443/api/downloads/wist-agentd/v1/wist-agentd-v1-x86_64-unknown-linux-musl.tar.gz?storage=txc-cn"
        );
    }

    #[test]
    fn maps_hub_packages_to_resolved_assets() {
        let base = hub("https://hub.example");
        let mapped = map_hub_downloads(
            &base,
            response(serde_json::json!({
                "component": "wist-agentd",
                "version": "v1.2.3",
                "packages": [
                    {
                        "storage": "txc-cn",
                        "file": "wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz",
                        "sha256": "sha256:AABBCC",
                        "state": "ok",
                        "download_path": "/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz?storage=txc-cn",
                        "url": "https://cos.example/presigned"
                    },
                    {
                        "storage": "other",
                        "file": "wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz",
                        "sha256": "aabbcc",
                        "state": "ok",
                        "download_path": "/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-aarch64-apple-darwin.tar.gz?storage=other"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-x86_64-unknown-linux-musl.tar.gz",
                        "sha256": null,
                        "state": "ok",
                        "url": "https://cos.example/linux"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-broken.tar.gz",
                        "state": "failed",
                        "download_path": "/open/v1/download/x"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-errored.tar.gz",
                        "state": "ok",
                        "error": "storage is no longer configured",
                        "download_path": "/open/v1/download/y"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-aarch64-unknown-linux-musl.tar.gz",
                        "sha256": "sha256:dd",
                        "state": "ok",
                        "download_path": "/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-aarch64-unknown-linux-musl.tar.gz?storage=txc-cn"
                    },
                    {
                        "file": "wist-agentd-v1.2.3-x86_64-pc-windows-msvc.zip",
                        "sha256": "sha256:ee",
                        "state": "skipped",
                        "url": "https://cos.example/windows"
                    }
                ]
            })),
        )
        .expect("mapped");
        assert_eq!(mapped.version, "v1.2.3");
        assert_eq!(mapped.assets.len(), 4);
        let mac = mapped
            .assets
            .iter()
            .find(|asset| asset.name.contains("aarch64-apple-darwin"))
            .expect("mac asset");
        assert_eq!(mac.sha256.as_deref(), Some("aabbcc"));
        assert_eq!(mac.platform.as_deref(), Some("aarch64-apple-darwin"));
        assert_eq!(
            mac.artifact_url, "https://cos.example/presigned",
            "优先使用 Hub 返回的下载地址（url）"
        );
        let linux = mapped
            .assets
            .iter()
            .find(|asset| asset.name.contains("x86_64-unknown-linux-musl"))
            .expect("linux asset");
        assert_eq!(
            linux.artifact_url, "https://cos.example/linux",
            "有 url 时直接使用 Hub 返回的下载地址"
        );
        assert_eq!(linux.sha256, None);
        assert_eq!(linux.platform.as_deref(), Some("x86_64-unknown-linux-musl"));
        let fallback = mapped
            .assets
            .iter()
            .find(|asset| asset.name.contains("aarch64-unknown-linux-musl"))
            .expect("fallback asset");
        assert_eq!(
            fallback.artifact_url,
            "https://hub.example/open/v1/download/wist-agentd/v1.2.3/wist-agentd-v1.2.3-aarch64-unknown-linux-musl.tar.gz?storage=txc-cn",
            "无 url 时回落 download_path 稳定入口"
        );
        let windows = mapped
            .assets
            .iter()
            .find(|asset| asset.name.contains("x86_64-pc-windows-msvc"))
            .expect("windows asset");
        assert_eq!(windows.platform.as_deref(), Some("x86_64-pc-windows-msvc"));
        assert_eq!(windows.artifact_url, "https://cos.example/windows");
    }

    #[test]
    fn rejects_a_payload_without_version() {
        let base = hub("https://hub.example");
        let err = map_hub_downloads(&base, response(serde_json::json!({ "packages": [] })))
            .expect_err("missing version");
        assert!(err.contains("missing version"), "{err}");
    }

    #[test]
    fn target_catalog_and_missing_error_helper_are_stable() {
        assert_eq!(
            HUB_TARGETS,
            &["txc-cn", "txc-hk", "ali-cn", "ali-hk", "aws-cn", "aws-hk"]
        );
        assert!(hub_error_is_missing(
            "hub API returned 404 Not Found (target_not_configured: x)"
        ));
        assert!(hub_error_is_missing(
            "hub API returned 404 Not Found (source_not_found: x)"
        ));
        assert!(!hub_error_is_missing("hub API returned 502 Bad Gateway"));
        assert!(!hub_error_is_missing("hub API returned 401 Unauthorized"));
    }

    #[tokio::test]
    async fn read_hub_source_sends_token_only_to_hub_and_follows_redirect() {
        use axum::http::{HeaderMap, StatusCode};
        use axum::response::IntoResponse;
        use axum::{Router, routing::get};

        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(bool, Option<String>)>::new()));
        let seen_hub = seen.clone();
        let seen_object = seen.clone();
        let app = Router::new()
            .route(
                "/open/v1/download/wist-agentd/v1/file.tar.gz",
                get(move |headers: HeaderMap| {
                    let seen = seen_hub.clone();
                    async move {
                        seen.lock().unwrap().push((
                            true,
                            headers
                                .get("authorization")
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_string),
                        ));
                        (
                            StatusCode::FOUND,
                            [(axum::http::header::LOCATION, "/object/file")],
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/object/file",
                get(move |headers: HeaderMap| {
                    let seen = seen_object.clone();
                    async move {
                        seen.lock().unwrap().push((
                            false,
                            headers
                                .get("authorization")
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_string),
                        ));
                        (StatusCode::OK, b"payload".to_vec()).into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base = hub(&format!("http://{addr}"));
        let url = format!("http://{addr}/open/v1/download/wist-agentd/v1/file.tar.gz");
        let bytes = read_hub_source(&base, &url, 1024, Duration::from_secs(5))
            .await
            .expect("read hub source");
        assert_eq!(bytes, b"payload");
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen.len(),
            2,
            "should hit hub then redirect target: {seen:?}"
        );
        assert_eq!(seen[0], (true, Some("Bearer wcr_test".to_string())));
        assert_eq!(
            seen[1],
            (false, None),
            "object storage must not receive bearer token"
        );
        server.abort();
    }
}
