//! 程序访问凭据（`wist-cred`）接入：接收摘要 + 本地校验。
//!
//! 中心在这里扮演 cred 的**验证方（X）**：cred 通过 mTLS 把凭据摘要推过来，中心落到本地
//! `state/credentials.json`（只存 sha256），之后管理面的 Bearer token 先在这张表里验。
//!
//! 三件事都在本模块：
//!
//! | 能力 | 实现 |
//! |---|---|
//! | 接收 `register` / `revoke` + `/healthz` | [`wist_cred_peer::serve_router`]（独立 mTLS listener） |
//! | 自己的状态（摘要表） | [`wist_cred_peer::Peer`] |
//! | 管理面鉴权用的句柄 | [`CredentialVerifier`] |
//!
//! 边界：摘要表是**验证侧私有状态**，不进 PG、不给业务读；换库 / 备份不影响认证。
//! 服务器证书必须由 **CA-S** 签（cred 的 `[push].ca` 是唯一信任锚），与网关面那张
//! `server.server_cert_path` 不是同一张（中心的 CA 不被 cred 信任）。

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use wist_cred_peer::{
    Config as PeerConfig, Peer, SECRET_SCHEMA_VERSION, SecretSchema, SecretSchemaCollection,
};

use crate::config::{CenterConfig, CredentialsConfig};
use crate::infra::Store;

/// 已装配好的凭据服务：listener 地址 + 已建好的 mTLS 配置 + 摘要表。
///
/// TLS 在**启动期**就建好（而不是交给 listener 任务里做）：证书不存在 / 读不了 / 链不对，
/// 进程直接拒绝启动，不会出现「管理面只认凭据、但凭据 listener 起不来」的半启用状态。
pub struct CredentialService {
    pub peer: Arc<Peer>,
    pub listen: SocketAddr,
    pub tls: rustls::ServerConfig,
}

/// `ApiState` 里保存的验证器句柄。
///
/// 薄包装只为一件事：`Peer` 不实现 `Debug`（内部有摘要表锁），而 `ApiState` 要保持 `Debug`。
#[derive(Clone)]
pub struct CredentialVerifier(Arc<Peer>);

impl std::fmt::Debug for CredentialVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialVerifier")
            .field("audience", &self.0.config().audience)
            .field("registered", &self.0.registered())
            .finish()
    }
}

impl CredentialVerifier {
    pub fn new(peer: Arc<Peer>) -> Self {
        Self(peer)
    }

    pub fn peer(&self) -> &Peer {
        &self.0
    }
}

/// 按配置装配。未启用 → `Ok(None)`；启用但材料/地址不成立 → 启动期直接失败。
pub fn build(config: &CenterConfig) -> Result<Option<CredentialService>, String> {
    let credentials = &config.credentials;
    if !credentials.enabled {
        return Ok(None);
    }

    let listen: SocketAddr = credentials
        .listen()
        .parse()
        .map_err(|err| format!("credentials.listen_addr {:?}: {err}", credentials.listen()))?;

    let cert = require_path(
        credentials.server_cert_path.as_ref(),
        "credentials.server_cert_path",
    )?;
    let key = require_path(
        credentials.server_key_path.as_ref(),
        "credentials.server_key_path",
    )?;
    let client_ca = require_path(
        credentials.client_ca_path.as_ref(),
        "credentials.client_ca_path",
    )?;
    let client_ca_pem = std::fs::read_to_string(&client_ca)
        .map_err(|err| format!("read {}: {err}", client_ca.display()))?;
    // 严格模式（`allow_unauthenticated = false`）：cred 必须出示 CA-I 签的客户端证书。
    let tls = wist_pki::tls::server_config_mtls(&cert, &key, &client_ca_pem, false)?;

    let mut peer_config =
        PeerConfig::new(credentials.audience.clone(), credentials.store_path.clone())
            .known_roles(credentials.known_roles.clone())
            .require_signature(credentials.require_signature)
            .secret_store(
                credentials.secrets_store_path.clone(),
                credentials.secrets_key_path.clone(),
            )
            .secret_schema(credentials.secret_schema_path.clone());
    for issuer in &credentials.allowed_issuers {
        peer_config = peer_config.allow_issuer(issuer.clone());
    }
    if let Some(path) = &credentials.issuer_public_key_path {
        for key in load_issuer_keys(path, credentials.require_signature)? {
            peer_config = peer_config.issuer_verifier_key(key);
        }
        let dir = path.parent().unwrap_or_else(|| std::path::Path::new("."));
        // 同目录的 trust bundle / keyset 公钥（由接入脚本或 peer 初始化写入）。
        for key in load_optional_verifier_keys(&dir.join("trust-bundle-signing.pub"))? {
            peer_config = peer_config.trust_bundle_verifier_key(key);
        }
        for key in load_optional_verifier_keys(&dir.join("issuer-root.pub"))? {
            peer_config = peer_config.issuer_root_key(key);
        }
        // 开启 trust-bundle / keyset 接收路由；bundle 落凭据状态表同目录。
        peer_config = peer_config
            .trust_bundle_store(credentials.store_path.with_file_name("trust-bundle.json"));
    }
    // cred 主动拉取的信任锚：配置里显式列出的文件（如 control-center.pem）。
    for anchor in &credentials.trust_anchors {
        let mut file =
            wist_cred_peer::TrustAnchorFile::new(&anchor.file).hosts(anchor.hosts.iter().cloned());
        if let Some(id) = &anchor.id {
            file = file.id(id.clone());
        }
        peer_config = peer_config.trust_anchor(file);
    }
    let peer = Peer::open(peer_config).map_err(|err| err.to_string())?;
    if peer.rejected_on_load() > 0 {
        // 非 0 意味着磁盘上的授权记录被改过（或签名密钥换过）。
        // 已经被丢弃，不会进内存表；但必须让运维看见。
        log::error!(
            "credentials: {} authorization record(s) were rejected on load \
             (invalid signature, missing key, or malformed entry)",
            peer.rejected_on_load()
        );
    }

    Ok(Some(CredentialService { peer, listen, tls }))
}

/// 网关维护码集合的展示名（只用于页面展示；集合的稳定标识仍是 key）。
pub const MAINTENANCE_SECRET_DISPLAY_NAME: &str = "网关维护码";

/// 集合定义表刷新周期（秒）：网关列表变化后最多延迟这么久被 cred 看到。
pub const SECRET_SCHEMA_REFRESH_SECONDS: u64 = 30;

/// 网关 ID 同时是安全资源条目 key：必须满足 key 命名规则才能进定义表。
///
/// 历史数据 / 手输网关名可能带空格或中文；一条非法 key 会让整份定义表校验失败，
/// 所以生成时按 key 规则过滤，避免一个坏网关拖垮全部网关的定义表。
fn secret_item_key_valid(gateway_id: &str) -> bool {
    wist_auth::envelope::validate_secret_name(gateway_id).is_ok()
}

/// 构造本期期望的定义表：一个维护码集合，条目 key = 未归档网关的 `gateway_id`。
pub fn maintenance_schema<I, S>(collection: &str, gateway_ids: I, now: i64) -> SecretSchema
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut items: Vec<String> = gateway_ids
        .into_iter()
        .map(|id| id.into().trim().to_string())
        .filter(|id| secret_item_key_valid(id))
        .collect();
    items.sort();
    items.dedup();
    SecretSchema {
        version: SECRET_SCHEMA_VERSION,
        generated_at: now,
        collections: vec![SecretSchemaCollection {
            key: collection.trim().to_string(),
            display_name: Some(MAINTENANCE_SECRET_DISPLAY_NAME.to_string()),
            items,
        }],
    }
}

/// 按当前存储的网关列表刷新定义表；内容没变时不重写（避免 revision 抖动）。
///
/// 返回 `Ok(true)` 表示文件被更新，`Ok(false)` 表示内容未变、保持原文件。
pub async fn refresh_secret_schema(
    store: &dyn Store,
    config: &CenterConfig,
) -> Result<bool, String> {
    refresh_secret_schema_for(store, &config.credentials).await
}

async fn refresh_secret_schema_for(
    store: &dyn Store,
    credentials: &CredentialsConfig,
) -> Result<bool, String> {
    if !credentials.enabled {
        return Ok(false);
    }
    let gateways = store
        .list_gateways()
        .await
        .map_err(|error| format!("list gateways: {error}"))?;
    let mut gateway_ids = Vec::new();
    let mut skipped = Vec::new();
    for gateway in gateways
        .into_iter()
        .filter(|gateway| gateway.archived_at.is_none())
    {
        let id = gateway.gateway_id.trim();
        if secret_item_key_valid(id) {
            gateway_ids.push(id.to_string());
        } else {
            skipped.push(gateway.gateway_id);
        }
    }
    if !skipped.is_empty() {
        skipped.sort();
        log::warn!(
            "secret schema: ignoring {} gateway id(s) that are not valid secret keys: {skipped:?}",
            skipped.len()
        );
    }
    let schema = maintenance_schema(
        &credentials.maintenance_secret_collection,
        gateway_ids,
        chrono::Utc::now().timestamp(),
    );
    write_schema_if_changed(&credentials.secret_schema_path, &schema)
}

/// 只有在规范化的集合内容变化时才写文件；写入走临时文件 + rename。
fn write_schema_if_changed(path: &Path, schema: &SecretSchema) -> Result<bool, String> {
    let next = schema
        .clone()
        .normalize()
        .map_err(|error| format!("invalid generated secret schema: {error}"))?;
    if let Ok(text) = std::fs::read_to_string(path)
        && let Ok(existing) = serde_json::from_str::<SecretSchema>(&text)
        && let Ok(existing) = existing.normalize()
        && existing.version == next.version
        && existing.collections == next.collections
    {
        return Ok(false);
    }
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("create secret schema dir {}: {error}", parent.display()))?;
    }
    let body = serde_json::to_string_pretty(&next)
        .map_err(|error| format!("serialize secret schema: {error}"))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body)
        .map_err(|error| format!("write secret schema {}: {error}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|error| format!("rename secret schema {}: {error}", path.display()))?;
    Ok(true)
}

fn require_path(
    value: Option<&std::path::PathBuf>,
    label: &str,
) -> Result<std::path::PathBuf, String> {
    value
        .cloned()
        .ok_or_else(|| format!("{label} is required when credentials.enabled = true"))
}

/// 读签发方公钥：**一行一把**（轮换期可同时信任新旧两把）。
/// 支持旧裸 64-hex（Ed25519）与 `ecdsa-p384-sha384:<194-hex>` 双格式行。
///
/// `required = false`（灰度窗口，验签关着）时文件缺失不致命：现场可能还没重新接入。
fn load_issuer_keys(
    path: &std::path::Path,
    required: bool,
) -> Result<Vec<wist_auth::signing::VerifierKey>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if !required => {
            log::warn!(
                "credentials: issuer public key {} is not readable ({err}); \
                 signature verification is disabled, so this is not fatal",
                path.display()
            );
            return Ok(Vec::new());
        }
        Err(err) => return Err(format!("read {}: {err}", path.display())),
    };
    let keys = wist_auth::signing::parse_verifier_keys(&text)
        .map_err(|err| format!("{}: {err}", path.display()))?;
    if keys.is_empty() {
        if required {
            return Err(format!("{} contains no public key", path.display()));
        }
        log::warn!(
            "credentials: issuer public key {} is empty; \
             signature verification is disabled, so this is not fatal",
            path.display()
        );
    }
    Ok(keys)
}

fn load_optional_verifier_keys(
    path: &std::path::Path,
) -> Result<Vec<wist_auth::signing::VerifierKey>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => wist_auth::signing::parse_verifier_keys(&text)
            .map_err(|err| format!("{}: {err}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(format!("read {}: {err}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_file(tag: &str, content: Option<&str>) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wist-center-cred-keys-{tag}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("issuer-signing.pub");
        if let Some(content) = content {
            std::fs::write(&path, content).expect("write key file");
        }
        path
    }

    #[test]
    fn one_key_per_line_supports_rotation() {
        let path = temp_file(
            "two",
            Some(&format!("{}\n{}\n", "aa".repeat(32), "bb".repeat(32))),
        );
        let keys = load_issuer_keys(&path, true).expect("load");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].public_key_hex(), "aa".repeat(32));
        assert_eq!(keys[1].public_key_hex(), "bb".repeat(32));
    }

    #[test]
    fn an_empty_key_file_is_rejected_when_signatures_are_required() {
        let path = temp_file("empty", Some("\n\n"));
        assert!(load_issuer_keys(&path, true).is_err());
    }

    #[test]
    fn an_empty_key_file_is_tolerated_during_the_rollout_window() {
        let path = temp_file("empty-optional", Some("\n\n"));
        assert!(
            load_issuer_keys(&path, false)
                .expect("tolerated")
                .is_empty()
        );
    }

    #[test]
    fn a_missing_key_file_is_fatal_when_signatures_are_required() {
        let path = temp_file("missing-required", None);
        assert!(load_issuer_keys(&path, true).is_err());
    }

    #[test]
    fn a_missing_key_file_is_tolerated_during_the_rollout_window() {
        let path = temp_file("missing-optional", None);
        let keys = load_issuer_keys(&path, false).expect("tolerated");
        assert!(keys.is_empty());
    }

    #[test]
    fn maintenance_schema_sorts_dedupes_and_filters_blank_gateway_ids() {
        let schema = maintenance_schema(
            " gateway-maintenance ",
            ["gw-002", "gw-001", "gw-002", "", "  "],
            100,
        );
        let schema = schema.normalize().expect("normalize");
        assert_eq!(schema.collections.len(), 1);
        assert_eq!(schema.collections[0].key, "gateway-maintenance");
        assert_eq!(
            schema.collections[0].display_name.as_deref(),
            Some(MAINTENANCE_SECRET_DISPLAY_NAME)
        );
        assert_eq!(schema.collections[0].items, vec!["gw-001", "gw-002"]);
    }

    #[test]
    fn maintenance_schema_filters_gateway_ids_that_cannot_be_secret_keys() {
        let long_id = "g".repeat(129);
        let schema = maintenance_schema(
            "gateway-maintenance",
            [
                "gw-ok",
                "网关一",
                "gw with space",
                "..",
                long_id.as_str(),
                "gw-ok2",
            ],
            100,
        );
        let schema = schema.normalize().expect("normalize");
        assert_eq!(schema.collections[0].items, vec!["gw-ok", "gw-ok2"]);
    }

    #[tokio::test]
    async fn refresh_secret_schema_tracks_active_gateways_without_churn() {
        use crate::infra::FileStore;

        let dir = std::env::temp_dir().join(format!(
            "wist-center-secret-schema-refresh-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let store = FileStore::new(dir.join("store.json"));
        store.create_gateway("gw-002", "").expect("create gw-002");
        store.create_gateway("gw-001", "").expect("create gw-001");
        store
            .create_gateway("gw with space", "")
            .expect("create invalid");
        store
            .create_gateway("gw-archived", "")
            .expect("create archived");
        store
            .set_gateway_archived("gw-archived", Some(wist_control::types::DateTime::now()))
            .expect("archive");

        let schema_path = dir.join("state/secret-schema.json");
        let mut credentials = CredentialsConfig {
            enabled: true,
            secret_schema_path: schema_path.clone(),
            ..CredentialsConfig::default()
        };
        assert!(
            refresh_secret_schema_for(&store, &credentials)
                .await
                .expect("first refresh")
        );
        let stored: SecretSchema =
            serde_json::from_str(&std::fs::read_to_string(&schema_path).expect("read schema"))
                .expect("parse schema");
        assert_eq!(stored.collections[0].key, "gateway-maintenance");
        assert_eq!(
            stored.collections[0].display_name.as_deref(),
            Some(MAINTENANCE_SECRET_DISPLAY_NAME)
        );
        assert_eq!(stored.collections[0].items, vec!["gw-001", "gw-002"]);

        // 网关列表没变：不重写（generated_at 保持不变，revision 不抖）。
        assert!(
            !refresh_secret_schema_for(&store, &credentials)
                .await
                .expect("second refresh")
        );
        let again: SecretSchema =
            serde_json::from_str(&std::fs::read_to_string(&schema_path).expect("read schema"))
                .expect("parse schema");
        assert_eq!(again.generated_at, stored.generated_at);

        // 新增网关：重写并包含新条目。
        store.create_gateway("gw-003", "").expect("create gw-003");
        assert!(
            refresh_secret_schema_for(&store, &credentials)
                .await
                .expect("third refresh")
        );
        let stored: SecretSchema =
            serde_json::from_str(&std::fs::read_to_string(&schema_path).expect("read schema"))
                .expect("parse schema");
        assert_eq!(
            stored.collections[0].items,
            vec!["gw-001", "gw-002", "gw-003"]
        );

        // 关闭凭据面：不生成 / 不改文件。
        let disabled_path = dir.join("state/disabled-schema.json");
        credentials.enabled = false;
        credentials.secret_schema_path = disabled_path.clone();
        assert!(
            !refresh_secret_schema_for(&store, &credentials)
                .await
                .expect("disabled refresh")
        );
        assert!(!disabled_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_file_is_rewritten_only_when_collections_change() {
        let dir = std::env::temp_dir().join(format!(
            "wist-center-secret-schema-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let path = dir.join("secret-schema.json");
        let first = maintenance_schema("gateway-maintenance", ["gw-001"], 10);
        assert!(write_schema_if_changed(&path, &first).expect("first write"));

        // 只有 generated_at 变化、集合内容没变：不重写，revision 保持稳定。
        let same = maintenance_schema("gateway-maintenance", ["gw-001"], 20);
        assert!(!write_schema_if_changed(&path, &same).expect("same"));
        let stored: SecretSchema =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("parse");
        assert_eq!(stored.generated_at, 10);

        // 条目变更：重写。
        let changed = maintenance_schema("gateway-maintenance", ["gw-001", "gw-002"], 30);
        assert!(write_schema_if_changed(&path, &changed).expect("changed"));
        let stored: SecretSchema =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("parse");
        assert_eq!(stored.collections[0].items, vec!["gw-001", "gw-002"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schema_file_is_recreated_when_existing_file_is_corrupt_or_empty_list() {
        let dir = std::env::temp_dir().join(format!(
            "wist-center-secret-schema-corrupt-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let path = dir.join("secret-schema.json");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(&path, "not json").expect("write corrupt");
        let empty = maintenance_schema("gateway-maintenance", Vec::<String>::new(), 10);
        assert!(write_schema_if_changed(&path, &empty).expect("rewrite corrupt"));
        let stored: SecretSchema =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read"))
                .expect("parse rewritten");
        assert_eq!(stored.collections.len(), 1);
        assert!(stored.collections[0].items.is_empty());
        // 内容是空列表→同一份内容不重复写。
        assert!(!write_schema_if_changed(&path, &empty).expect("same empty"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
