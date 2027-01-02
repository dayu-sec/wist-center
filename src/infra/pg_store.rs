// WistCenter 状态存储：PostgreSQL 实现（开发期）。
// 连接 compose 提供的 postgres:16（127.0.0.1:55432，demo/demo，库 insight_demo），
// schema 由 docker/initdb/01_schema.sql 在首次启动时建表。

use orion_error::{conversion::ToStructError, prelude::*};
use sqlx::{FromRow, PgPool, Row, postgres::PgPoolOptions};
use wist_control::GatewayInstanceLifecycleState;
use wist_control::types::DateTime;
use wist_error::{StoreError, StoreReason};

use crate::config::GatewayCredentialSeed;
use crate::gateway_proxy::{PENDING_TTL_SECONDS, ProxyLimits, ProxyRequest, ProxyResponse};

use super::commands::{CommandRecord, TargetCommandRecord};
use super::{
    AllocateWpInsIdOutcome, BindGatewayCustomerError, CancelOutcome, EnrollmentTokenIssue,
    GatewayBindingAuditEvent, GatewayCustomerBindingRecord, GatewayStatusUpdate, JobProgress,
    JobRecord, LifecycleEvent, LighthouseKind, LighthouseNode, LighthouseTask,
    LighthouseTaskFilter, ReleaseRecord, ReleaseWpInsIdError, Store, StoredAgent,
    StoredEnrollmentToken, StoredGateway, StoredGatewayCredentialStatus, StoredLightSettings,
    UpgradePlanRecord, lighthouse_task_retention_cutoff, normalize_upgrade_plan, sha256_hex,
};

#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

/// 绑定事务里用来串行化 `wp_ins_id` 分配的 advisory lock 键（字面量 `WPINSID`）。
/// 只影响并发 bind（低频管理操作），不影响 30s 一次的状态心跳写入。
const WP_INS_ID_ADVISORY_LOCK: i64 = 0x0057_5049_4E53_4944;
/// 代理队列入队事务的 advisory lock 键（字面量 `PRXQUEUE`）：
/// 让「统计当前待处理条数/字节」与「插入新请求」在多实例间串行，配额才不会被并发突破。
const PROXY_QUEUE_ADVISORY_LOCK: i64 = 0x5052_5851_5545_5545;

impl PgStore {
    pub async fn connect(database_url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(database_url)
            .await
            .source_raw_err(StoreReason::Sql, "connect postgres")?;
        // **每次启动**都过一遍 schema（与 `docker/initdb/01_schema.sql` 同一份文件，全部
        // `IF NOT EXISTS` 幂等）：initdb 只在数据卷**首次**初始化时跑，所以「新加一列」这种事
        // 在已存在的库上不会自动到位 —— 而列名写在 `GATEWAY_COLUMNS` 里，缺列会让**读列表**
        // 直接报 SQL 错（2026-10-09 真实踩过：加了 `archived_at` 没迁移，网关联表全 500）。
        // 失败**只告警不中断**：生产库可能不给应用 DDL 权限（那时由运维按同一份 SQL 迁移），
        // 不能让中心因为「迁移不了」而起不来。
        if let Err(err) = apply_schema(&pool).await {
            log::warn!(
                "failed to apply postgres schema (continuing; run docker/initdb/01_schema.sql by hand if columns are missing): {err}"
            );
        }
        Ok(Self { pool })
    }
}

/// 把随二进制编译进来的 `01_schema.sql` 整份执行一遍（幂等：建表 / 补列 / 建索引）。
async fn apply_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(include_str!("../../docker/initdb/01_schema.sql"))
        .execute(pool)
        .await?;
    Ok(())
}

/// gateways 表行（与 docker/initdb/01_schema.sql 列一一对应）。
/// 时间列直接读为 chrono（sqlx postgres+chrono 特性映射 TIMESTAMPTZ）。
#[derive(Debug, FromRow)]
struct GatewayRow {
    gateway_id: String,
    instance_id: String,
    credential_token_hash: String,
    credential_status: String,
    credential_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    previous_credential_token_hash: String,
    previous_credential_valid_until: Option<chrono::DateTime<chrono::Utc>>,
    link_token_hash: String,
    link_token_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    version: Option<String>,
    gops_version: Option<String>,
    gx_version: Option<String>,
    gwlinkd_version: Option<String>,
    deployment_mode: Option<String>,
    status: Option<String>,
    health: Option<String>,
    memory_bytes: Option<i64>,
    cpu_percent: Option<f64>,
    public_base_url: Option<String>,
    uptime_seconds: Option<i64>,
    agent_count: Option<i64>,
    online_agents: Option<i64>,
    offline_agents: Option<i64>,
    last_seen_lag_seconds: Option<i64>,
    store_bytes: Option<i64>,
    ingest_accepted_total: Option<i64>,
    ingest_rejected_total: Option<i64>,
    last_ingest_at: Option<chrono::DateTime<chrono::Utc>>,
    memory_total_bytes: Option<i64>,
    load_1m: Option<f64>,
    load_5m: Option<f64>,
    load_15m: Option<f64>,
    disk_usage_percent: Option<f64>,
    disk_total_bytes: Option<i64>,
    disk_available_bytes: Option<i64>,
    lifecycle_state: Option<String>,
    initialized_at: Option<chrono::DateTime<chrono::Utc>>,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    last_seen_at: Option<chrono::DateTime<chrono::Utc>>,
    archived_at: Option<chrono::DateTime<chrono::Utc>>,
    quarantined_at: Option<chrono::DateTime<chrono::Utc>>,
    quarantine_reason: Option<String>,
    light_enabled: bool,
}

/// 旧库里的历史值（`Running` 改名成 `Linked`；`Failed` 已从契约删除）在这里归一：
/// 读到旧值不影响使用，下次状态上报会把行改写为新值。
fn parse_lifecycle(value: &str) -> GatewayInstanceLifecycleState {
    match value {
        "Initializing" => GatewayInstanceLifecycleState::Initializing,
        // `Linked` = 已接入并在上报；旧名 `Running` 与它同义。
        "Linked" | "Running" => GatewayInstanceLifecycleState::Linked,
        // 旧 `Failed` 没有任何写入方（见 docs/design/gateway-instance-states.md G1），
        // 落到下面的兜底：当作未接入。
        _ => GatewayInstanceLifecycleState::Provisioned,
    }
}

fn lifecycle_name(state: GatewayInstanceLifecycleState) -> &'static str {
    match state {
        GatewayInstanceLifecycleState::Provisioned => "Provisioned",
        GatewayInstanceLifecycleState::Initializing => "Initializing",
        GatewayInstanceLifecycleState::Linked => "Linked",
    }
}

/// gateway_binding_audit 表行。
#[derive(Debug, FromRow)]
struct BindingAuditRow {
    gateway_id: String,
    customer_id: String,
    previous_customer_id: Option<String>,
    wp_ins_id: i64,
    revision: i64,
    requested_by: String,
    at: chrono::DateTime<chrono::Utc>,
}

impl BindingAuditRow {
    fn into_event(self) -> GatewayBindingAuditEvent {
        GatewayBindingAuditEvent {
            gateway_id: self.gateway_id,
            customer_id: self.customer_id,
            previous_customer_id: self.previous_customer_id,
            wp_ins_id: self.wp_ins_id,
            revision: self.revision,
            requested_by: self.requested_by,
            at: DateTime::from_rfc3339(&self.at.to_rfc3339()).unwrap_or_else(DateTime::now),
        }
    }
}

/// gateway_lifecycle_events 表行。
#[derive(Debug, FromRow)]
struct LifecycleEventRow {
    gateway_id: String,
    from_state: Option<String>,
    to_state: String,
    at: chrono::DateTime<chrono::Utc>,
}

impl LifecycleEventRow {
    fn into_event(self) -> LifecycleEvent {
        LifecycleEvent {
            gateway_id: self.gateway_id,
            from_state: self.from_state.as_deref().map(parse_lifecycle),
            to_state: parse_lifecycle(&self.to_state),
            at: DateTime::from_rfc3339(&self.at.to_rfc3339()).unwrap_or_else(DateTime::now),
        }
    }
}

impl GatewayRow {
    fn into_stored(self) -> StoredGateway {
        StoredGateway {
            gateway_id: self.gateway_id,
            instance_id: self.instance_id,
            credential_token_hash: self.credential_token_hash,
            credential_status: parse_credential_status(&self.credential_status),
            credential_expires_at: self.credential_expires_at.map(|value| value.to_rfc3339()),
            previous_credential_token_hash: self.previous_credential_token_hash,
            previous_credential_valid_until: self
                .previous_credential_valid_until
                .map(|value| value.to_rfc3339()),
            link_token_hash: self.link_token_hash,
            link_token_expires_at: self.link_token_expires_at.map(|value| value.to_rfc3339()),
            version: self.version,
            gops_version: self.gops_version,
            gx_version: self.gx_version,
            gwlinkd_version: self.gwlinkd_version,
            deployment_mode: self.deployment_mode,
            status: self.status,
            health: self.health,
            memory_bytes: self.memory_bytes,
            cpu_percent: self.cpu_percent,
            public_base_url: self.public_base_url,
            uptime_seconds: self.uptime_seconds,
            agent_count: self.agent_count,
            online_agents: self.online_agents,
            offline_agents: self.offline_agents,
            last_seen_lag_seconds: self.last_seen_lag_seconds,
            store_bytes: self.store_bytes,
            ingest_accepted_total: self.ingest_accepted_total,
            ingest_rejected_total: self.ingest_rejected_total,
            last_ingest_at: self.last_ingest_at.map(|value| {
                DateTime::from_rfc3339(&value.to_rfc3339()).unwrap_or_else(DateTime::now)
            }),
            memory_total_bytes: self.memory_total_bytes,
            load_1m: self.load_1m,
            load_5m: self.load_5m,
            load_15m: self.load_15m,
            disk_usage_percent: self.disk_usage_percent,
            disk_total_bytes: self.disk_total_bytes,
            disk_available_bytes: self.disk_available_bytes,
            lifecycle_state: self.lifecycle_state.as_deref().map(parse_lifecycle),
            initialized_at: self.initialized_at.map(|value| {
                DateTime::from_rfc3339(&value.to_rfc3339()).unwrap_or_else(DateTime::now)
            }),
            created_at: self.created_at.map(|value| {
                DateTime::from_rfc3339(&value.to_rfc3339()).unwrap_or_else(DateTime::now)
            }),
            last_seen_at: self.last_seen_at.map(|value| {
                DateTime::from_rfc3339(&value.to_rfc3339()).unwrap_or_else(DateTime::now)
            }),
            archived_at: self.archived_at.map(|value| {
                DateTime::from_rfc3339(&value.to_rfc3339()).unwrap_or_else(DateTime::now)
            }),
            quarantined_at: self.quarantined_at.map(|value| {
                DateTime::from_rfc3339(&value.to_rfc3339()).unwrap_or_else(DateTime::now)
            }),
            quarantine_reason: self.quarantine_reason,
            light_enabled: self.light_enabled,
        }
    }
}

/// agent_status 表行（与 docker/initdb/01_schema.sql 列对应）。
#[derive(Debug, FromRow)]
struct AgentRow {
    agent_id: String,
    gateway_id: String,
    instance_id: String,
    version: String,
    status: String,
    health: String,
    memory_bytes: Option<i64>,
    cpu_percent: Option<f64>,
    admin_latency_ms: Option<i64>,
    last_seen_at: chrono::DateTime<chrono::Utc>,
    node_id: Option<String>,
    hostname: Option<String>,
    ip_addresses: Option<Vec<String>>,
    data_manifest: Option<serde_json::Value>,
    investigations: Option<serde_json::Value>,
    investigation_runtime: Option<serde_json::Value>,
}

impl AgentRow {
    fn into_stored(self) -> StoredAgent {
        StoredAgent {
            agent_id: self.agent_id,
            gateway_id: self.gateway_id,
            instance_id: self.instance_id,
            version: self.version,
            status: self.status,
            health: self.health,
            memory_bytes: self.memory_bytes,
            cpu_percent: self.cpu_percent,
            admin_latency_ms: self.admin_latency_ms,
            last_seen_at: DateTime::from_rfc3339(&self.last_seen_at.to_rfc3339())
                .unwrap_or_else(DateTime::now),
            node_id: self.node_id,
            hostname: self.hostname,
            ip_addresses: self.ip_addresses,
            // 库里是 JSONB；旧行 / 形状不认识时按「还没上报」处理（不因此把整行读失败）。
            data_manifest: self
                .data_manifest
                .and_then(|value| serde_json::from_value(value).ok()),
            // 同 data_manifest：形状不认识就当空表，不让一行脏数据搞挂整个列表。
            investigations: self
                .investigations
                .and_then(|value| serde_json::from_value(value).ok())
                .unwrap_or_default(),
            investigation_runtime: self
                .investigation_runtime
                .and_then(|value| serde_json::from_value(value).ok()),
        }
    }
}

/// DB 里 TEXT 存的枚举名 → 域枚举（未知值按 active 兜底，保持前向兼容）。
fn parse_credential_status(value: &str) -> StoredGatewayCredentialStatus {
    match value {
        "expired" => StoredGatewayCredentialStatus::Expired,
        "revoked" => StoredGatewayCredentialStatus::Revoked,
        _ => StoredGatewayCredentialStatus::Active,
    }
}

/// chrono TIMESTAMPTZ → 共享 DateTime。
fn to_shared_dt(value: chrono::DateTime<chrono::Utc>) -> DateTime {
    DateTime::from_rfc3339(&value.to_rfc3339()).unwrap_or_else(DateTime::now)
}

/// enrollment_tokens 行 → StoredEnrollmentToken（create/consume/revoke 共用）。
fn enrollment_token_from_row(row: &sqlx::postgres::PgRow) -> StoredEnrollmentToken {
    let issued_at: chrono::DateTime<chrono::Utc> = row.get("issued_at");
    let expires_at: Option<chrono::DateTime<chrono::Utc>> = row.get("expires_at");
    let revoked_at: Option<chrono::DateTime<chrono::Utc>> = row.get("revoked_at");
    StoredEnrollmentToken {
        token_id: row.get("token_id"),
        token_hash: row.get("token_hash"),
        gateway_id: row.get("gateway_id"),
        tenant_id: row.get("tenant_id"),
        environment_id: row.get("environment_id"),
        issued_by: row.get("issued_by"),
        control_center_trust_bundle: row.get("control_center_trust_bundle"),
        max_uses: row.get("max_uses"),
        used_count: row.get("used_count"),
        status: row.get("status"),
        issued_at: to_shared_dt(issued_at),
        expires_at: expires_at.map(to_shared_dt),
        revoked_at: revoked_at.map(to_shared_dt),
    }
}

fn parse_optional_timestamptz(value: &Option<String>) -> Option<chrono::DateTime<chrono::Utc>> {
    value
        .as_deref()
        .and_then(|text| chrono::DateTime::parse_from_rfc3339(text).ok())
        .map(|value| value.with_timezone(&chrono::Utc))
}

const GATEWAY_COLUMNS: &str = "gateway_id, instance_id, credential_token_hash, \
                               credential_status, credential_expires_at, \
                               previous_credential_token_hash, previous_credential_valid_until, \
                               link_token_hash, \
                               link_token_expires_at, version, gops_version, gx_version, gwlinkd_version, deployment_mode, status, health, memory_bytes, cpu_percent, \
                               public_base_url, \
                               uptime_seconds, agent_count, online_agents, offline_agents, last_seen_lag_seconds, \
                               store_bytes, ingest_accepted_total, ingest_rejected_total, last_ingest_at, \
                               memory_total_bytes, load_1m, load_5m, load_15m, \
                               disk_usage_percent, disk_total_bytes, disk_available_bytes, \
                               lifecycle_state, initialized_at, created_at, last_seen_at, \
                               archived_at, quarantined_at, quarantine_reason, light_enabled";

/// Upsert 一台 Agent 的运行状态。
///
/// 用 **raw string + 真换行**，不用 `\` 续行符：续行符会吃掉换行和下一行缩进，
/// 既让行内的 `--` 注释把后续代码整体吃掉（0.34.0 因此整句失效、agent 状态全部写不进去），
/// 也会让漏写行尾空格时两个 token 默默粘在一起。真换行下两者都不会发生。
/// 仍然保持**不在 SQL 里写注释**：SQL 的注释一旦被换行语义影响就是隐形故障，要写写在 Rust 这边。
const AGENT_STATUS_UPSERT_SQL: &str = r#"
INSERT INTO agent_status
    (agent_id, gateway_id, instance_id, version, status, health,
     memory_bytes, cpu_percent, admin_latency_ms, last_seen_at,
     node_id, hostname, ip_addresses, data_manifest, investigations, investigation_runtime)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
ON CONFLICT (agent_id) DO UPDATE SET
    gateway_id = EXCLUDED.gateway_id,
    instance_id = EXCLUDED.instance_id,
    version = EXCLUDED.version,
    status = EXCLUDED.status,
    health = EXCLUDED.health,
    memory_bytes = EXCLUDED.memory_bytes,
    cpu_percent = EXCLUDED.cpu_percent,
    admin_latency_ms = EXCLUDED.admin_latency_ms,
    last_seen_at = EXCLUDED.last_seen_at,
    node_id = EXCLUDED.node_id,
    hostname = EXCLUDED.hostname,
    ip_addresses = EXCLUDED.ip_addresses,
    data_manifest = COALESCE(EXCLUDED.data_manifest, agent_status.data_manifest),
    investigations = COALESCE(
        NULLIF(EXCLUDED.investigations, '[]'::jsonb), agent_status.investigations),
    investigation_runtime = COALESCE(
        EXCLUDED.investigation_runtime, agent_status.investigation_runtime)
"#;

/// 绑参数并 upsert 一行 Agent 状态（独立连接与事务内共用）。
async fn upsert_agent_row(
    conn: &mut sqlx::PgConnection,
    gateway_id: &str,
    agent: &StoredAgent,
) -> Result<(), StoreError> {
    let last_seen_at = agent.last_seen_at.to_chrono();
    let data_manifest = agent
        .data_manifest
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .source_err(StoreReason::Json, "serialize agent data manifest")?;
    let investigations = serde_json::to_value(&agent.investigations)
        .source_err(StoreReason::Json, "serialize agent investigations")?;
    let investigation_runtime = agent
        .investigation_runtime
        .as_ref()
        .map(serde_json::to_value)
        .transpose()
        .source_err(StoreReason::Json, "serialize agent investigation runtime")?;
    // 旧 / 降级生产者不带清单（`NULL`）：保留上一次可信值，不把中心页擦成「从未上报」。
    // 新网关总是 `Some`（哪怕空列表），所以 `NULL` 只可能来自旧报文。
    sqlx::query(AGENT_STATUS_UPSERT_SQL)
        .bind(&agent.agent_id)
        .bind(gateway_id)
        .bind(&agent.instance_id)
        .bind(&agent.version)
        .bind(&agent.status)
        .bind(&agent.health)
        .bind(agent.memory_bytes)
        .bind(agent.cpu_percent)
        .bind(agent.admin_latency_ms)
        .bind(last_seen_at)
        .bind(&agent.node_id)
        .bind(&agent.hostname)
        .bind(agent.ip_addresses.as_deref())
        .bind(data_manifest)
        .bind(investigations)
        .bind(investigation_runtime)
        .execute(conn)
        .await
        .source_raw_err(StoreReason::Sql, "upsert agent status")?;
    Ok(())
}

#[async_trait::async_trait]
impl Store for PgStore {
    async fn seed(&self, seeds: &[GatewayCredentialSeed]) -> Result<bool, StoreError> {
        let mut added = false;
        for seed in seeds {
            let token_hash = sha256_hex(&seed.token);
            let expires_at = parse_optional_timestamptz(&seed.expires_at);
            let result = sqlx::query(
                "INSERT INTO gateways \
                    (gateway_id, instance_id, credential_token_hash, credential_expires_at, \
                     lifecycle_state, created_at) \
                 VALUES ($1, '', $2, $3, 'Provisioned', NOW()) \
                 ON CONFLICT (gateway_id) DO NOTHING",
            )
            .bind(&seed.gateway_id)
            .bind(token_hash)
            .bind(expires_at)
            .execute(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "seed gateway")?;
            added |= result.rows_affected() > 0;
        }
        Ok(added)
    }

    async fn list_gateways(&self) -> Result<Vec<StoredGateway>, StoreError> {
        // 动态部分只有固定列名常量 GATEWAY_COLUMNS，无外部输入，故显式断言 SQL 安全
        // （sqlx 0.9 起非字面量 SQL 需 AssertSqlSafe 或 QueryBuilder）。
        let rows: Vec<GatewayRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {GATEWAY_COLUMNS} FROM gateways ORDER BY gateway_id"
        )))
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list gateways")?;
        Ok(rows.into_iter().map(GatewayRow::into_stored).collect())
    }

    async fn get_gateway(&self, gateway_id: &str) -> Result<Option<StoredGateway>, StoreError> {
        // 同上：动态部分只有固定列名常量，用户输入走 `$1` 绑定参数。
        let row: Option<GatewayRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {GATEWAY_COLUMNS} FROM gateways WHERE gateway_id = $1"
        )))
        .bind(gateway_id)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "get gateway")?;
        Ok(row.map(GatewayRow::into_stored))
    }

    async fn upsert_gateway_status(&self, update: &GatewayStatusUpdate) -> Result<(), StoreError> {
        let current = self.get_gateway(&update.gateway_id).await?;
        let prev = current.and_then(|gateway| gateway.lifecycle_state);
        let last_seen_at = update.last_seen_at.to_chrono();
        sqlx::query(
            "UPDATE gateways \
             SET instance_id = $2, version = $3, gops_version = $26, gx_version = $27, \
                 gwlinkd_version = $28, \
                 deployment_mode = COALESCE($29, deployment_mode), \
                 status = $4, health = $5, \
                 memory_bytes = $6, cpu_percent = $7, \
                 public_base_url = COALESCE($25, public_base_url), \
                 uptime_seconds = $8, agent_count = $9, online_agents = $10, \
                 offline_agents = $11, last_seen_lag_seconds = $12, \
                 store_bytes = $13, ingest_accepted_total = $14, ingest_rejected_total = $15, \
                 last_ingest_at = $16, memory_total_bytes = $17, \
                 load_1m = $18, load_5m = $19, load_15m = $20, \
                 disk_usage_percent = $21, disk_total_bytes = $22, disk_available_bytes = $23, \
                 lifecycle_state = 'Linked', \
                 initialized_at = COALESCE(initialized_at, NOW()), \
                 archived_at = CASE WHEN $4 = 'online' THEN NULL ELSE archived_at END, \
                 last_seen_at = $24 \
             WHERE gateway_id = $1",
        )
        .bind(&update.gateway_id)
        .bind(&update.instance_id)
        .bind(&update.version)
        .bind(&update.status)
        .bind(&update.health)
        .bind(update.memory_bytes)
        .bind(update.cpu_percent)
        .bind(update.uptime_seconds)
        .bind(update.agent_count)
        .bind(update.online_agents)
        .bind(update.offline_agents)
        .bind(update.last_seen_lag_seconds)
        .bind(update.store_bytes)
        .bind(update.ingest_accepted_total)
        .bind(update.ingest_rejected_total)
        .bind(
            update
                .last_ingest_at
                .as_ref()
                .map(|value| value.to_chrono()),
        )
        .bind(update.memory_total_bytes)
        .bind(update.load_1m)
        .bind(update.load_5m)
        .bind(update.load_15m)
        .bind(update.disk_usage_percent)
        .bind(update.disk_total_bytes)
        .bind(update.disk_available_bytes)
        .bind(last_seen_at)
        .bind(update.public_base_url.as_deref())
        .bind(update.gops_version.as_deref())
        .bind(update.gx_version.as_deref())
        .bind(update.gwlinkd_version.as_deref())
        .bind(update.deployment_mode.as_deref())
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "upsert gateway status")?;
        // 首次上报 → Linked（记录转变事件）。
        if prev != Some(GatewayInstanceLifecycleState::Linked) {
            self.record_lifecycle_event(
                &update.gateway_id,
                prev,
                GatewayInstanceLifecycleState::Linked,
            )
            .await?;
        }
        Ok(())
    }

    async fn set_gateway_public_base_url(
        &self,
        gateway_id: &str,
        public_base_url: &str,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE gateways SET public_base_url = $2 WHERE gateway_id = $1")
            .bind(gateway_id)
            .bind(public_base_url)
            .execute(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "set gateway public_base_url")?;
        Ok(())
    }

    async fn set_gateway_archived(
        &self,
        gateway_id: &str,
        archived_at: Option<DateTime>,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE gateways SET archived_at = $2 WHERE gateway_id = $1")
            .bind(gateway_id)
            .bind(archived_at.map(|value| value.to_chrono()))
            .execute(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "set gateway archived_at")?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_gateway_quarantined(
        &self,
        gateway_id: &str,
        quarantined_at: Option<DateTime>,
        reason: Option<String>,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE gateways SET quarantined_at = $2, quarantine_reason = $3 WHERE gateway_id = $1",
        )
        .bind(gateway_id)
        .bind(quarantined_at.map(|value| value.to_chrono()))
        .bind(reason)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "set gateway quarantined_at")?;
        Ok(result.rows_affected() > 0)
    }

    async fn set_gateway_light_enabled(
        &self,
        gateway_id: &str,
        enabled: bool,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query("UPDATE gateways SET light_enabled = $2 WHERE gateway_id = $1")
            .bind(gateway_id)
            .bind(enabled)
            .execute(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "set gateway light_enabled")?;
        Ok(result.rows_affected() > 0)
    }

    async fn create_gateway(
        &self,
        gateway_id: &str,
        token: &str,
    ) -> Result<StoredGateway, StoreError> {
        let link_hash = if token.is_empty() {
            String::new()
        } else {
            sha256_hex(token)
        };
        let result = sqlx::query(
            "INSERT INTO gateways (gateway_id, instance_id, link_token_hash, lifecycle_state, created_at) \
             VALUES ($1, '', $2, 'Provisioned', NOW()) \
             ON CONFLICT (gateway_id) DO NOTHING",
        )
        .bind(gateway_id)
        .bind(&link_hash)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "insert gateway")?;
        if result.rows_affected() == 0 {
            return Err(StoreReason::Conflict
                .to_err()
                .with_detail(gateway_id.to_string()));
        }
        self.record_lifecycle_event(gateway_id, None, GatewayInstanceLifecycleState::Provisioned)
            .await?;
        let mut stored =
            StoredGateway::provisioned(gateway_id.to_string(), String::new(), String::new(), None);
        stored.link_token_hash = link_hash;
        Ok(stored)
    }

    async fn consume_link_token(
        &self,
        gateway_id: &str,
        link_token: &str,
    ) -> Result<bool, StoreError> {
        let link_hash = sha256_hex(link_token);
        let result = sqlx::query(
            "UPDATE gateways SET link_token_hash = '', link_token_expires_at = NULL \
             WHERE gateway_id = $1 AND link_token_hash = $2 \
               AND link_token_hash <> '' AND lifecycle_state = 'Provisioned' \
               AND (link_token_expires_at IS NULL OR link_token_expires_at > NOW())",
        )
        .bind(gateway_id)
        .bind(link_hash)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "consume link token")?;
        Ok(result.rows_affected() > 0)
    }

    async fn rotate_link_token(
        &self,
        gateway_id: &str,
        link_hash: &str,
        expires_at: Option<String>,
    ) -> Result<bool, StoreError> {
        let expires = parse_optional_timestamptz(&expires_at);
        let result = sqlx::query(
            "UPDATE gateways SET link_token_hash = $2, link_token_expires_at = $3 \
             WHERE gateway_id = $1",
        )
        .bind(gateway_id)
        .bind(link_hash)
        .bind(expires)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "rotate link token")?;
        Ok(result.rows_affected() > 0)
    }

    async fn update_gateway_credential(
        &self,
        gateway_id: &str,
        token_hash: &str,
        expires_at: Option<String>,
    ) -> Result<bool, StoreError> {
        let expires_at = parse_optional_timestamptz(&expires_at);
        let result = sqlx::query(
            "UPDATE gateways SET credential_token_hash = $2, credential_status = 'active', \
                 credential_expires_at = $3, previous_credential_token_hash = '', \
                 previous_credential_valid_until = NULL, archived_at = NULL \
             WHERE gateway_id = $1",
        )
        .bind(gateway_id)
        .bind(token_hash)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "update gateway credential")?;
        Ok(result.rows_affected() > 0)
    }

    async fn rotate_gateway_credential(
        &self,
        gateway_id: &str,
        token_hash: &str,
        expires_at: Option<String>,
        previous_valid_until: Option<String>,
    ) -> Result<bool, StoreError> {
        let expires_at = parse_optional_timestamptz(&expires_at);
        let previous_valid_until = parse_optional_timestamptz(&previous_valid_until);
        // 旧指纹降级成「上一份」（单条 UPDATE，避免读到「已换新、旧还没记」的空窗）。
        let result = sqlx::query(
            "UPDATE gateways SET previous_credential_token_hash = credential_token_hash, \
                 previous_credential_valid_until = $4, credential_token_hash = $2, \
                 credential_status = 'active', credential_expires_at = $3, archived_at = NULL \
             WHERE gateway_id = $1",
        )
        .bind(gateway_id)
        .bind(token_hash)
        .bind(expires_at)
        .bind(previous_valid_until)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "rotate gateway credential")?;
        Ok(result.rows_affected() > 0)
    }

    async fn create_enrollment_token(
        &self,
        gateway_id: &str,
        issue: &EnrollmentTokenIssue,
    ) -> Result<StoredEnrollmentToken, StoreError> {
        let token_hash = sha256_hex(&issue.token);
        let token_id = format!(
            "enroll-{gateway_id}-{}",
            DateTime::now().to_chrono().timestamp()
        );
        let row = sqlx::query(
            "INSERT INTO enrollment_tokens \
               (token_id, token_hash, gateway_id, tenant_id, environment_id, issued_by, \
                control_center_trust_bundle, max_uses, used_count, status, issued_at, expires_at) \
             VALUES ($1, $2, $3, 'tenant-default', 'env-default', $4, $5, 1, 0, 'Active', \
                     NOW(), NOW() + INTERVAL '30 days') \
             RETURNING token_id, token_hash, gateway_id, tenant_id, environment_id, issued_by, \
                       control_center_trust_bundle, max_uses, used_count, status, issued_at, \
                       expires_at, revoked_at",
        )
        .bind(&token_id)
        .bind(&token_hash)
        .bind(gateway_id)
        .bind(&issue.issued_by)
        .bind(&issue.control_center_trust_bundle)
        .fetch_one(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "insert enrollment token")?;
        Ok(enrollment_token_from_row(&row))
    }

    async fn consume_enrollment_token(
        &self,
        token: &str,
    ) -> Result<StoredEnrollmentToken, StoreError> {
        let token_hash = sha256_hex(token);
        let now = chrono::Utc::now();
        let row = sqlx::query(
            "SELECT token_id, token_hash, gateway_id, tenant_id, environment_id, issued_by, \
                    control_center_trust_bundle, max_uses, used_count, status, issued_at, \
                    expires_at, revoked_at \
             FROM enrollment_tokens WHERE token_hash = $1 FOR UPDATE",
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "select enrollment token")?
        .ok_or_else(|| {
            StoreReason::Enrollment
                .to_err()
                .with_detail("token not found")
        })?;
        let status: String = row.get("status");
        let used_count: i64 = row.get("used_count");
        let max_uses: i64 = row.get("max_uses");
        let expires_at: Option<chrono::DateTime<chrono::Utc>> = row.get("expires_at");
        if status != "Active" && status != "Used" {
            return Err(StoreReason::Enrollment
                .to_err()
                .with_detail(format!("token status {status}")));
        }
        if expires_at.as_ref().is_some_and(|exp| *exp < now) {
            return Err(StoreReason::Enrollment
                .to_err()
                .with_detail("token expired"));
        }
        if used_count >= max_uses {
            return Err(StoreReason::Enrollment
                .to_err()
                .with_detail("token exhausted"));
        }
        let new_used = used_count + 1;
        let new_status = if new_used >= max_uses {
            "Exhausted"
        } else {
            "Used"
        };
        sqlx::query(
            "UPDATE enrollment_tokens SET used_count = $1, status = $2 WHERE token_id = $3",
        )
        .bind(new_used)
        .bind(new_status)
        .bind(row.get::<String, _>("token_id"))
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "update enrollment token")?;
        let mut token = enrollment_token_from_row(&row);
        token.used_count = new_used;
        token.status = new_status.to_string();
        Ok(token)
    }

    async fn revoke_enrollment_token(
        &self,
        gateway_id: &str,
        token_id: &str,
    ) -> Result<StoredEnrollmentToken, StoreError> {
        let row = sqlx::query(
            "UPDATE enrollment_tokens SET status = 'Revoked', revoked_at = NOW() \
             WHERE token_id = $1 AND gateway_id = $2 \
             RETURNING token_id, token_hash, gateway_id, tenant_id, environment_id, issued_by, \
                       control_center_trust_bundle, max_uses, used_count, status, issued_at, \
                       expires_at, revoked_at",
        )
        .bind(token_id)
        .bind(gateway_id)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "revoke enrollment token")?
        .ok_or_else(|| {
            StoreReason::Enrollment
                .to_err()
                .with_detail("token not found")
        })?;
        Ok(enrollment_token_from_row(&row))
    }

    async fn get_enrollment_token_for_gateway(
        &self,
        gateway_id: &str,
    ) -> Result<Option<StoredEnrollmentToken>, StoreError> {
        let row = sqlx::query(
            "SELECT token_id, token_hash, gateway_id, tenant_id, environment_id, issued_by, \
                    control_center_trust_bundle, max_uses, used_count, status, issued_at, \
                    expires_at, revoked_at \
             FROM enrollment_tokens WHERE gateway_id = $1 \
             ORDER BY issued_at DESC LIMIT 1",
        )
        .bind(gateway_id)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "get enrollment token")?;
        Ok(row.map(|row| enrollment_token_from_row(&row)))
    }

    async fn upsert_agent_status(
        &self,
        gateway_id: &str,
        agents: &[StoredAgent],
    ) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin agent status upsert")?;
        for agent in agents {
            upsert_agent_row(&mut tx, gateway_id, agent).await?;
        }
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit agent status upsert")?;
        Ok(())
    }

    async fn sync_agent_status(
        &self,
        gateway_id: &str,
        agents: &[StoredAgent],
    ) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin agent status sync")?;
        for agent in agents {
            upsert_agent_row(&mut tx, gateway_id, agent).await?;
        }
        // 网关上报的是**全量注册表**：本次没出现的 Agent 已在网关侧删除 / 吊销，中心不再留残行。
        let keep: Vec<String> = agents.iter().map(|agent| agent.agent_id.clone()).collect();
        sqlx::query("DELETE FROM agent_status WHERE gateway_id = $1 AND NOT (agent_id = ANY($2))")
            .bind(gateway_id)
            .bind(&keep)
            .execute(&mut *tx)
            .await
            .source_raw_err(StoreReason::Sql, "prune stale agent status")?;
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit agent status sync")?;
        Ok(())
    }

    async fn list_agents_by_gateway(
        &self,
        gateway_id: &str,
    ) -> Result<Vec<StoredAgent>, StoreError> {
        let rows: Vec<AgentRow> = sqlx::query_as(
            "SELECT agent_id, gateway_id, instance_id, version, status, health, \
                    memory_bytes, cpu_percent, admin_latency_ms, last_seen_at, \
                    node_id, hostname, ip_addresses, data_manifest, investigations, investigation_runtime \
             FROM agent_status WHERE gateway_id = $1 ORDER BY agent_id",
        )
        .bind(gateway_id)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list agents")?;
        Ok(rows.into_iter().map(AgentRow::into_stored).collect())
    }

    async fn list_agents(&self) -> Result<Vec<StoredAgent>, StoreError> {
        let rows: Vec<AgentRow> = sqlx::query_as(
            "SELECT agent_id, gateway_id, instance_id, version, status, health, \
                    memory_bytes, cpu_percent, admin_latency_ms, last_seen_at, \
                    node_id, hostname, ip_addresses, data_manifest, investigations, investigation_runtime \
             FROM agent_status ORDER BY gateway_id, agent_id",
        )
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list agents")?;
        Ok(rows.into_iter().map(AgentRow::into_stored).collect())
    }

    // ── 指令（Command）资源：整条记录进 payload，只把查询列单独落库 ──────────

    async fn insert_command(
        &self,
        command: &CommandRecord,
        targets: &[TargetCommandRecord],
    ) -> Result<(), StoreError> {
        let payload =
            serde_json::to_value(command).source_err(StoreReason::Json, "serialize command")?;
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin command insert")?;
        sqlx::query(
            "INSERT INTO commands (command_id, request_id, kind, state, payload, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&command.command_id)
        .bind(&command.request_id)
        .bind(&command.kind)
        .bind(&command.state)
        .bind(payload)
        .bind(command.created_at.to_chrono())
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            // 唯一键冲突（request_id / command_id）→ Conflict，由 API 映射 409。
            if let sqlx::Error::Database(db) = &err
                && db.code().as_deref() == Some("23505")
            {
                return StoreReason::Conflict
                    .to_err()
                    .with_detail(command.request_id.clone());
            }
            StoreReason::Sql.to_err().with_detail(err.to_string())
        })?;
        for target in targets {
            let payload = serde_json::to_value(target)
                .source_err(StoreReason::Json, "serialize target command")?;
            sqlx::query(
                "INSERT INTO target_commands \
                     (target_command_id, command_id, target_id, state, payload, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&target.target_command_id)
            .bind(&target.command_id)
            .bind(&target.target_id)
            .bind(&target.state)
            .bind(payload)
            .bind(target.updated_at.to_chrono())
            .execute(&mut *tx)
            .await
            .source_raw_err(StoreReason::Sql, "insert target command")?;
        }
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit command insert")?;
        Ok(())
    }

    async fn get_command(&self, command_id: &str) -> Result<Option<CommandRecord>, StoreError> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT payload FROM commands WHERE command_id = $1")
                .bind(command_id)
                .fetch_optional(&self.pool)
                .await
                .source_raw_err(StoreReason::Sql, "select command")?;
        row.map(|(payload,)| serde_json::from_value(payload))
            .transpose()
            .source_err(StoreReason::Json, "deserialize command")
    }

    async fn find_command_by_request_id(
        &self,
        request_id: &str,
    ) -> Result<Option<CommandRecord>, StoreError> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT payload FROM commands WHERE request_id = $1")
                .bind(request_id)
                .fetch_optional(&self.pool)
                .await
                .source_raw_err(StoreReason::Sql, "select command by request_id")?;
        row.map(|(payload,)| serde_json::from_value(payload))
            .transpose()
            .source_err(StoreReason::Json, "deserialize command")
    }

    async fn list_commands(
        &self,
        state: Option<&str>,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CommandRecord>, StoreError> {
        let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT payload FROM commands \
             WHERE ($1::text IS NULL OR state = $1) \
               AND ($2::text IS NULL OR kind = $2) \
             ORDER BY created_at DESC LIMIT $3",
        )
        .bind(state)
        .bind(kind)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list commands")?;
        rows.into_iter()
            .map(|(payload,)| {
                serde_json::from_value(payload).source_err(StoreReason::Json, "deserialize command")
            })
            .collect()
    }

    async fn save_command(&self, command: &CommandRecord) -> Result<(), StoreError> {
        let payload =
            serde_json::to_value(command).source_err(StoreReason::Json, "serialize command")?;
        let affected =
            sqlx::query("UPDATE commands SET payload = $2, state = $3 WHERE command_id = $1")
                .bind(&command.command_id)
                .bind(payload)
                .bind(&command.state)
                .execute(&self.pool)
                .await
                .source_raw_err(StoreReason::Sql, "update command")?;
        if affected.rows_affected() == 0 {
            return Err(StoreReason::Conflict
                .to_err()
                .with_detail(command.command_id.clone()));
        }
        Ok(())
    }

    async fn list_target_commands(
        &self,
        command_id: &str,
    ) -> Result<Vec<TargetCommandRecord>, StoreError> {
        let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
            "SELECT payload FROM target_commands WHERE command_id = $1 ORDER BY target_id",
        )
        .bind(command_id)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list target commands")?;
        rows.into_iter()
            .map(|(payload,)| {
                serde_json::from_value(payload)
                    .source_err(StoreReason::Json, "deserialize target command")
            })
            .collect()
    }

    async fn get_target_command(
        &self,
        target_command_id: &str,
    ) -> Result<Option<TargetCommandRecord>, StoreError> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT payload FROM target_commands WHERE target_command_id = $1")
                .bind(target_command_id)
                .fetch_optional(&self.pool)
                .await
                .source_raw_err(StoreReason::Sql, "select target command")?;
        row.map(|(payload,)| serde_json::from_value(payload))
            .transpose()
            .source_err(StoreReason::Json, "deserialize target command")
    }

    async fn save_target_command(&self, target: &TargetCommandRecord) -> Result<(), StoreError> {
        let payload = serde_json::to_value(target)
            .source_err(StoreReason::Json, "serialize target command")?;
        let affected = sqlx::query(
            "UPDATE target_commands SET payload = $2, state = $3, updated_at = $4 \
             WHERE target_command_id = $1",
        )
        .bind(&target.target_command_id)
        .bind(payload)
        .bind(&target.state)
        .bind(target.updated_at.to_chrono())
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "update target command")?;
        if affected.rows_affected() == 0 {
            return Err(StoreReason::Conflict
                .to_err()
                .with_detail(target.target_command_id.clone()));
        }
        Ok(())
    }

    async fn insert_target_commands(
        &self,
        targets: &[TargetCommandRecord],
    ) -> Result<(), StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin target insert")?;
        for target in targets {
            let payload = serde_json::to_value(target)
                .source_err(StoreReason::Json, "serialize target command")?;
            sqlx::query(
                "INSERT INTO target_commands \
                     (target_command_id, command_id, target_id, state, payload, updated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&target.target_command_id)
            .bind(&target.command_id)
            .bind(&target.target_id)
            .bind(&target.state)
            .bind(payload)
            .bind(target.updated_at.to_chrono())
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                if let sqlx::Error::Database(db) = &err
                    && db.code().as_deref() == Some("23505")
                {
                    return StoreReason::Conflict
                        .to_err()
                        .with_detail(target.target_command_id.clone());
                }
                StoreReason::Sql.to_err().with_detail(err.to_string())
            })?;
        }
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit target insert")?;
        Ok(())
    }

    async fn mark_gateway_initializing(&self, gateway_id: &str) -> Result<(), StoreError> {
        let result = sqlx::query(
            "UPDATE gateways SET lifecycle_state = 'Initializing' \
             WHERE gateway_id = $1 AND lifecycle_state = 'Provisioned'",
        )
        .bind(gateway_id)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "mark gateway initializing")?;
        if result.rows_affected() > 0 {
            self.record_lifecycle_event(
                gateway_id,
                Some(GatewayInstanceLifecycleState::Provisioned),
                GatewayInstanceLifecycleState::Initializing,
            )
            .await?;
        }
        Ok(())
    }

    async fn record_lifecycle_event(
        &self,
        gateway_id: &str,
        from: Option<GatewayInstanceLifecycleState>,
        to: GatewayInstanceLifecycleState,
    ) -> Result<(), StoreError> {
        let at = chrono::Utc::now();
        let from_state = from.map(lifecycle_name);
        let to_state = lifecycle_name(to);
        sqlx::query(
            "INSERT INTO gateway_lifecycle_events (gateway_id, from_state, to_state, at) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(gateway_id)
        .bind(from_state)
        .bind(to_state)
        .bind(at)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "insert lifecycle event")?;
        Ok(())
    }

    async fn list_lifecycle_events(
        &self,
        gateway_id: &str,
    ) -> Result<Vec<LifecycleEvent>, StoreError> {
        let rows: Vec<LifecycleEventRow> = sqlx::query_as(
            "SELECT gateway_id, from_state, to_state, at FROM gateway_lifecycle_events \
             WHERE gateway_id = $1 ORDER BY at",
        )
        .bind(gateway_id)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list lifecycle events")?;
        Ok(rows
            .into_iter()
            .map(LifecycleEventRow::into_event)
            .collect())
    }

    async fn publish_release_with_compat(
        &self,
        component: &str,
        version: &str,
        artifact_url: &str,
        package_sha256: Option<&str>,
        platform: Option<&str>,
        compat: Option<wist_release::compat::CompatManifest>,
    ) -> Result<ReleaseRecord, StoreError> {
        let published_at = chrono::Utc::now();
        let compat_json = compat
            .as_ref()
            .and_then(|manifest| serde_json::to_string(manifest).ok());
        sqlx::query(
            "INSERT INTO release_records (component, version, artifact_url, package_sha256, platform, compat_json, status, published_at) \
             VALUES ($1, $2, $3, $4, $5, $6, 'published', $7)",
        )
        .bind(component)
        .bind(version)
        .bind(artifact_url)
        .bind(package_sha256)
        .bind(platform)
        .bind(compat_json.as_deref())
        .bind(published_at)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "insert release")?;
        Ok(ReleaseRecord {
            version: version.to_string(),
            artifact_url: artifact_url.to_string(),
            package_sha256: package_sha256.map(str::to_string),
            platform: platform.map(str::to_string),
            status: "published".to_string(),
            published_at: DateTime::from_rfc3339(&published_at.to_rfc3339())
                .unwrap_or_else(DateTime::now),
            compat,
        })
    }

    async fn list_releases(&self, component: &str) -> Result<Vec<ReleaseRecord>, StoreError> {
        let rows: Vec<ReleaseRow> = sqlx::query_as(
            "SELECT version, artifact_url, package_sha256, platform, compat_json, status, published_at FROM release_records \
             WHERE component = $1 ORDER BY published_at DESC",
        )
        .bind(component)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list releases")?;
        Ok(rows.into_iter().map(ReleaseRow::into_record).collect())
    }

    async fn set_release_status(
        &self,
        component: &str,
        version: &str,
        status: &str,
    ) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "UPDATE release_records SET status = $1 WHERE component = $2 AND version = $3",
        )
        .bind(status)
        .bind(component)
        .bind(version)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "update release status")?;
        Ok(result.rows_affected())
    }

    async fn set_release_platform(
        &self,
        component: &str,
        version: &str,
        package_sha256: &str,
        platform: Option<&str>,
    ) -> Result<Option<ReleaseRecord>, StoreError> {
        let row: Option<ReleaseRow> = sqlx::query_as(
            "UPDATE release_records SET platform = $1 WHERE component = $2 AND version = $3 AND package_sha256 = $4 \
             RETURNING version, artifact_url, package_sha256, platform, compat_json, status, published_at",
        )
        .bind(platform)
        .bind(component)
        .bind(version)
        .bind(package_sha256)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "update release platform")?;
        Ok(row.map(ReleaseRow::into_record))
    }

    async fn create_upgrade_plan(
        &self,
        plan: &UpgradePlanRecord,
    ) -> Result<UpgradePlanRecord, StoreError> {
        let payload =
            serde_json::to_value(plan).source_err(StoreReason::Json, "serialize upgrade plan")?;
        sqlx::query(
            "INSERT INTO upgrade_plans (plan_id, payload, status) VALUES ($1, $2, 'draft')",
        )
        .bind(&plan.plan_id)
        .bind(payload)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "insert upgrade plan")?;
        Ok(plan.clone())
    }

    async fn list_upgrade_plans(&self) -> Result<Vec<UpgradePlanRecord>, StoreError> {
        let rows = sqlx::query("SELECT payload FROM upgrade_plans ORDER BY created_at DESC")
            .fetch_all(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "list upgrade plans")?;
        let mut plans = Vec::new();
        for row in rows {
            let value: serde_json::Value = row
                .try_get("payload")
                .source_raw_err(StoreReason::Sql, "read upgrade plan payload")?;
            let mut plan: UpgradePlanRecord = serde_json::from_value(value)
                .source_err(StoreReason::Json, "deserialize upgrade plan")?;
            // 迁移：把模型升级前的旧记录（pending/approved + steps）折算成新形状。
            normalize_upgrade_plan(&mut plan);
            plans.push(plan);
        }
        Ok(plans)
    }

    async fn get_upgrade_plan(
        &self,
        plan_id: &str,
    ) -> Result<Option<UpgradePlanRecord>, StoreError> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT payload FROM upgrade_plans WHERE plan_id = $1")
                .bind(plan_id)
                .fetch_optional(&self.pool)
                .await
                .source_raw_err(StoreReason::Sql, "select upgrade plan")?;
        let Some((payload,)) = row else {
            return Ok(None);
        };
        let mut plan: UpgradePlanRecord = serde_json::from_value(payload)
            .source_err(StoreReason::Json, "deserialize upgrade plan")?;
        normalize_upgrade_plan(&mut plan);
        Ok(Some(plan))
    }

    async fn save_upgrade_plan(&self, plan: &UpgradePlanRecord) -> Result<(), StoreError> {
        let payload =
            serde_json::to_value(plan).source_err(StoreReason::Json, "serialize upgrade plan")?;
        let affected =
            sqlx::query("UPDATE upgrade_plans SET payload = $2, status = $3 WHERE plan_id = $1")
                .bind(&plan.plan_id)
                .bind(payload)
                .bind(&plan.status)
                .execute(&self.pool)
                .await
                .source_raw_err(StoreReason::Sql, "update upgrade plan")?;
        if affected.rows_affected() == 0 {
            return Err(StoreReason::Conflict
                .to_err()
                .with_detail(plan.plan_id.clone()));
        }
        Ok(())
    }

    async fn delete_upgrade_plan(&self, plan_id: &str) -> Result<bool, StoreError> {
        let affected = sqlx::query("DELETE FROM upgrade_plans WHERE plan_id = $1")
            .bind(plan_id)
            .execute(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "delete upgrade plan")?;
        Ok(affected.rows_affected() > 0)
    }

    async fn create_job(&self, job: &JobRecord) -> Result<(), StoreError> {
        let payload = serde_json::to_value(job).source_err(StoreReason::Json, "serialize job")?;
        sqlx::query(
            "INSERT INTO jobs (job_id, kind, queue, subject, state, priority, payload, finished_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&job.job_id)
        .bind(&job.kind)
        .bind(&job.queue)
        .bind(&job.subject)
        .bind(&job.state)
        .bind(job.priority)
        .bind(payload)
        .bind(job.finished_at.as_ref().map(|value| value.to_chrono()))
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "insert job")?;
        Ok(())
    }

    async fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>, StoreError> {
        let row: Option<(serde_json::Value,)> =
            sqlx::query_as("SELECT payload FROM jobs WHERE job_id = $1")
                .bind(job_id)
                .fetch_optional(&self.pool)
                .await
                .source_raw_err(StoreReason::Sql, "select job")?;
        let Some((payload,)) = row else {
            return Ok(None);
        };
        let job: JobRecord =
            serde_json::from_value(payload).source_err(StoreReason::Json, "deserialize job")?;
        Ok(Some(job))
    }

    async fn list_jobs(&self, queue: &str, limit: usize) -> Result<Vec<JobRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT payload FROM jobs WHERE queue = $1 ORDER BY created_at DESC LIMIT $2",
        )
        .bind(queue)
        .bind(limit.clamp(1, 200) as i64)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list jobs")?;
        let mut jobs = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: serde_json::Value = row
                .try_get("payload")
                .source_raw_err(StoreReason::Sql, "read job payload")?;
            jobs.push(
                serde_json::from_value(payload).source_err(StoreReason::Json, "deserialize job")?,
            );
        }
        Ok(jobs)
    }

    async fn list_jobs_filtered(
        &self,
        queue: Option<&str>,
        kind: Option<&str>,
        state: Option<&str>,
        subject: Option<&str>,
        limit: usize,
    ) -> Result<Vec<JobRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT payload FROM jobs \
             WHERE ($1::text IS NULL OR queue = $1) \
               AND ($2::text IS NULL OR kind = $2) \
               AND ($3::text IS NULL OR state = $3) \
               AND ($4::text IS NULL OR subject = $4) \
             ORDER BY created_at DESC LIMIT $5",
        )
        .bind(queue)
        .bind(kind)
        .bind(state)
        .bind(subject)
        .bind(limit.clamp(1, 200) as i64)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list jobs filtered")?;
        let mut jobs = Vec::with_capacity(rows.len());
        for row in rows {
            let payload: serde_json::Value = row
                .try_get("payload")
                .source_raw_err(StoreReason::Sql, "read job payload")?;
            jobs.push(
                serde_json::from_value(payload).source_err(StoreReason::Json, "deserialize job")?,
            );
        }
        Ok(jobs)
    }

    async fn claim_next_job(&self, queue: &str) -> Result<Option<JobRecord>, StoreError> {
        // `FOR UPDATE SKIP LOCKED`：多实例部署时一条任务只会被一个 worker 认领。
        let row: Option<(serde_json::Value,)> = sqlx::query_as(
            "UPDATE jobs SET state = 'running', \
             payload = jsonb_set(payload, '{state}', '\"running\"'::jsonb) \
             WHERE job_id = (\
               SELECT job_id FROM jobs \
               WHERE queue = $1 AND state = 'queued' \
               ORDER BY priority DESC, created_at ASC LIMIT 1 FOR UPDATE SKIP LOCKED\
             ) RETURNING payload",
        )
        .bind(queue)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "claim job")?;
        let Some((payload,)) = row else {
            return Ok(None);
        };
        let mut job: JobRecord = serde_json::from_value(payload)
            .source_err(StoreReason::Json, "deserialize claimed job")?;
        job.state = super::jobs::JOB_RUNNING.to_string();
        job.started_at = Some(DateTime::now());
        // 把 `started_at` 一并落回 payload（claim 只改了 state）。
        self.save_job(&job).await?;
        Ok(Some(job))
    }

    async fn save_job(&self, job: &JobRecord) -> Result<(), StoreError> {
        let payload = serde_json::to_value(job).source_err(StoreReason::Json, "serialize job")?;
        sqlx::query(
            "INSERT INTO jobs (job_id, kind, queue, subject, state, priority, payload, finished_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (job_id) DO UPDATE SET \
               kind = EXCLUDED.kind, queue = EXCLUDED.queue, subject = EXCLUDED.subject, \
               state = EXCLUDED.state, priority = EXCLUDED.priority, \
               payload = EXCLUDED.payload, finished_at = EXCLUDED.finished_at",
        )
        .bind(&job.job_id)
        .bind(&job.kind)
        .bind(&job.queue)
        .bind(&job.subject)
        .bind(&job.state)
        .bind(job.priority)
        .bind(payload)
        .bind(job.finished_at.as_ref().map(|value| value.to_chrono()))
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "save job")?;
        Ok(())
    }

    async fn update_job_progress(
        &self,
        job_id: &str,
        progress: &JobProgress,
    ) -> Result<(), StoreError> {
        let value = serde_json::to_value(progress)
            .source_err(StoreReason::Json, "serialize job progress")?;
        sqlx::query(
            "UPDATE jobs SET payload = jsonb_set(payload, '{progress}', $2) WHERE job_id = $1",
        )
        .bind(job_id)
        .bind(value)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "update job progress")?;
        Ok(())
    }

    async fn requeue_running_jobs(&self, queue: &str) -> Result<u64, StoreError> {
        let rows = sqlx::query("SELECT payload FROM jobs WHERE queue = $1 AND state = 'running'")
            .bind(queue)
            .fetch_all(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "list running jobs")?;
        let mut count = 0_u64;
        for row in rows {
            let payload: serde_json::Value = row
                .try_get("payload")
                .source_raw_err(StoreReason::Sql, "read running job payload")?;
            let mut job: JobRecord = serde_json::from_value(payload)
                .source_err(StoreReason::Json, "deserialize running job")?;
            job.state = super::jobs::JOB_QUEUED.to_string();
            job.started_at = None;
            // 重启后重新开始：旧的进度不能留在「排队中」的任务上。
            job.progress = JobProgress {
                message: Some("重新排队中".to_string()),
                ..JobProgress::default()
            };
            self.save_job(&job).await?;
            count += 1;
        }
        Ok(count)
    }

    async fn cancel_queued_job(&self, job_id: &str) -> Result<CancelOutcome, StoreError> {
        // 条件更新：只有 `queued` 能被取消；与 worker 的认领互斥，只有一个能成功。
        let row: Option<(serde_json::Value,)> = sqlx::query_as(
            "UPDATE jobs SET state = 'canceled', \
             payload = jsonb_set(payload, '{state}', '\"canceled\"'::jsonb) \
             WHERE job_id = $1 AND state = 'queued' RETURNING payload",
        )
        .bind(job_id)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "cancel queued job")?;
        if let Some((payload,)) = row {
            let mut job: JobRecord = serde_json::from_value(payload)
                .source_err(StoreReason::Json, "deserialize canceled job")?;
            job.state = super::jobs::JOB_CANCELED.to_string();
            job.finished_at = Some(DateTime::now());
            job.progress.message = Some("已取消".to_string());
            self.save_job(&job).await?;
            return Ok(CancelOutcome::Canceled(job));
        }
        Ok(match self.get_job(job_id).await? {
            Some(job) => CancelOutcome::NotCancelable(job),
            None => CancelOutcome::NotFound,
        })
    }

    async fn delete_terminal_jobs_before(
        &self,
        queue: &str,
        before: &DateTime,
    ) -> Result<u64, StoreError> {
        let affected = sqlx::query(
            "DELETE FROM jobs WHERE queue = $1 \
             AND state IN ('succeeded', 'failed', 'canceled') \
             AND finished_at IS NOT NULL AND finished_at < $2",
        )
        .bind(queue)
        .bind(before.to_chrono())
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "delete terminal jobs")?;
        Ok(affected.rows_affected())
    }

    async fn bind_gateway_customer(
        &self,
        gateway_id: &str,
        customer_id: &str,
        wp_ins_id: i64,
        requested_by: &str,
    ) -> Result<GatewayCustomerBindingRecord, BindGatewayCustomerError> {
        let bound_at = chrono::Utc::now();
        // 事务 + 行锁：读旧值、改绑定、写审计必须原子，否则并发两次换绑会写出错的 previous。
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin bind transaction")?;
        // 全中心唯一：分配车道是低频管理操作，用固定 advisory lock 串行化
        // （不能用“先 SELECT 再 INSERT”：两个并发 bind 会同时查到空闲）。
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(WP_INS_ID_ADVISORY_LOCK)
            .execute(&mut *tx)
            .await
            .source_raw_err(StoreReason::Sql, "lock wp_ins_id allocation")?;
        let occupant: Option<String> = sqlx::query_scalar(
            "SELECT gateway_id FROM gateway_customer_bindings \
              WHERE wp_ins_id = $1 AND gateway_id <> $2 AND wp_ins_id_released_at IS NULL LIMIT 1",
        )
        .bind(wp_ins_id)
        .bind(gateway_id)
        .fetch_optional(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "check wp_ins_id uniqueness")?;
        if let Some(occupant) = occupant {
            tx.rollback()
                .await
                .source_raw_err(StoreReason::Sql, "rollback bind conflict")?;
            return Err(BindGatewayCustomerError::LaneTaken {
                gateway_id: occupant,
                wp_ins_id,
            });
        }
        let previous: Option<(String, i64, bool)> = sqlx::query_as(
            "SELECT customer_id, wp_ins_id, (wp_ins_id_released_at IS NOT NULL) \
               FROM gateway_customer_bindings WHERE gateway_id = $1 FOR UPDATE",
        )
        .bind(gateway_id)
        .fetch_optional(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "lock customer binding")?;
        // 同客户且同实例号重绑：revision 不递增、保留 applied 证据，但回到「待生效」（重新下发语义）。
        // 客户或实例号任一变化都递增 —— 数据面得按新值重落 `.env` 并重启 wparse。
        let row = sqlx::query(
            "INSERT INTO gateway_customer_bindings \
                 (gateway_id, customer_id, wp_ins_id, status, bound_at, revision) \
             VALUES ($1, $2, $3, 'bound', $4, 1) \
             ON CONFLICT (gateway_id) DO UPDATE SET \
                 customer_id = EXCLUDED.customer_id, \
                 wp_ins_id = EXCLUDED.wp_ins_id, \
                 status = 'bound', \
                 bound_at = EXCLUDED.bound_at, \
                 wp_ins_id_released_at = CASE WHEN gateway_customer_bindings.customer_id = EXCLUDED.customer_id \
                                                   AND gateway_customer_bindings.wp_ins_id = EXCLUDED.wp_ins_id \
                                                   AND gateway_customer_bindings.wp_ins_id_released_at IS NULL \
                                              THEN gateway_customer_bindings.wp_ins_id_released_at ELSE NULL END, \
                 wp_ins_id_released_by = CASE WHEN gateway_customer_bindings.customer_id = EXCLUDED.customer_id \
                                                   AND gateway_customer_bindings.wp_ins_id = EXCLUDED.wp_ins_id \
                                                   AND gateway_customer_bindings.wp_ins_id_released_at IS NULL \
                                              THEN gateway_customer_bindings.wp_ins_id_released_by ELSE NULL END, \
                 revision = CASE WHEN gateway_customer_bindings.customer_id = EXCLUDED.customer_id \
                                      AND gateway_customer_bindings.wp_ins_id = EXCLUDED.wp_ins_id \
                                      AND gateway_customer_bindings.wp_ins_id_released_at IS NULL \
                                 THEN gateway_customer_bindings.revision \
                                 ELSE gateway_customer_bindings.revision + 1 END, \
                 applied_revision = CASE WHEN gateway_customer_bindings.customer_id = EXCLUDED.customer_id \
                                              AND gateway_customer_bindings.wp_ins_id = EXCLUDED.wp_ins_id \
                                              AND gateway_customer_bindings.wp_ins_id_released_at IS NULL \
                                         THEN gateway_customer_bindings.applied_revision ELSE NULL END, \
                 applied_at = CASE WHEN gateway_customer_bindings.customer_id = EXCLUDED.customer_id \
                                        AND gateway_customer_bindings.wp_ins_id = EXCLUDED.wp_ins_id \
                                        AND gateway_customer_bindings.wp_ins_id_released_at IS NULL \
                                   THEN gateway_customer_bindings.applied_at ELSE NULL END, \
                 reported_tenant_id = CASE WHEN gateway_customer_bindings.customer_id = EXCLUDED.customer_id \
                                                AND gateway_customer_bindings.wp_ins_id = EXCLUDED.wp_ins_id \
                                                AND gateway_customer_bindings.wp_ins_id_released_at IS NULL \
                                           THEN gateway_customer_bindings.reported_tenant_id ELSE NULL END, \
                 last_error = NULL \
             RETURNING gateway_id, customer_id, wp_ins_id, wp_ins_id_released_at, wp_ins_id_released_by, \
                       status, bound_at, revision, \
                       applied_revision, applied_at, reported_tenant_id, last_error",
        )
        .bind(gateway_id)
        .bind(customer_id)
        .bind(wp_ins_id)
        .bind(bound_at)
        .fetch_one(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "bind gateway customer")?;
        let binding = binding_from_row(&row);
        // 只有**归属或实例号变化**才记审计（同客户同实例号重绑不刷屏）。
        let changed = match previous.as_ref() {
            None => true,
            Some((customer, ins_id, released)) => {
                customer != customer_id || *ins_id != wp_ins_id || *released
            }
        };
        if changed {
            sqlx::query(
                "INSERT INTO gateway_binding_audit \
                     (gateway_id, customer_id, previous_customer_id, wp_ins_id, revision, requested_by, at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .bind(&binding.gateway_id)
            .bind(&binding.customer_id)
            .bind(previous.as_ref().map(|(customer, _, _)| customer.as_str()))
            .bind(binding.wp_ins_id)
            .bind(binding.revision)
            .bind(requested_by.trim())
            .bind(bound_at)
            .execute(&mut *tx)
            .await
            .source_raw_err(StoreReason::Sql, "insert binding audit")?;
        }
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit bind transaction")?;
        Ok(binding)
    }

    async fn list_customer_bindings(
        &self,
    ) -> Result<Vec<GatewayCustomerBindingRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT gateway_id, customer_id, wp_ins_id, wp_ins_id_released_at, wp_ins_id_released_by, \
                    status, bound_at, revision, \
                    applied_revision, applied_at, reported_tenant_id, last_error \
               FROM gateway_customer_bindings",
        )
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list customer bindings")?;
        Ok(rows.iter().map(binding_from_row).collect())
    }

    async fn get_customer_binding(
        &self,
        gateway_id: &str,
    ) -> Result<Option<GatewayCustomerBindingRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT gateway_id, customer_id, wp_ins_id, wp_ins_id_released_at, wp_ins_id_released_by, \
                    status, bound_at, revision, \
                    applied_revision, applied_at, reported_tenant_id, last_error \
               FROM gateway_customer_bindings WHERE gateway_id = $1",
        )
        .bind(gateway_id)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "get customer binding")?;
        Ok(row.as_ref().map(binding_from_row))
    }

    async fn record_customer_binding_report(
        &self,
        gateway_id: &str,
        reported_tenant_id: &str,
        reported_revision: i64,
    ) -> Result<Option<GatewayCustomerBindingRecord>, StoreError> {
        // 状态机与 FileStore 逐条对齐（`applied_at` 只在**变为**已生效时刷新）。
        let row = sqlx::query(
            "UPDATE gateway_customer_bindings \
                SET reported_tenant_id = $2, \
                    applied_revision = CASE WHEN customer_id = $2 AND $3 = revision \
                                            THEN $3 ELSE applied_revision END, \
                    applied_at = CASE WHEN customer_id = $2 AND $3 = revision \
                                       AND applied_revision IS DISTINCT FROM $3 \
                                      THEN NOW() ELSE applied_at END, \
                    status = CASE WHEN customer_id <> $2 THEN 'drift' \
                                  WHEN $3 = revision THEN 'applied' \
                                  ELSE 'bound' END, \
                    last_error = CASE WHEN customer_id <> $2 THEN 'reported tenant_id mismatch' \
                                      WHEN $3 < revision THEN 'gateway reported older revision' \
                                      WHEN $3 > revision THEN 'gateway reported newer revision' \
                                      ELSE NULL END \
              WHERE gateway_id = $1 \
                AND wp_ins_id_released_at IS NULL \
             RETURNING gateway_id, customer_id, wp_ins_id, wp_ins_id_released_at, wp_ins_id_released_by, \
                       status, bound_at, revision, \
                       applied_revision, applied_at, reported_tenant_id, last_error",
        )
        .bind(gateway_id)
        .bind(reported_tenant_id)
        .bind(reported_revision)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "record customer binding report")?;
        Ok(row.as_ref().map(binding_from_row))
    }

    async fn mark_binding_failed(
        &self,
        gateway_id: &str,
        revision: i64,
        error: &str,
    ) -> Result<bool, StoreError> {
        let affected = sqlx::query(
            "UPDATE gateway_customer_bindings \
                SET status = 'failed', last_error = $3 \
              WHERE gateway_id = $1 AND revision = $2 \
                AND wp_ins_id_released_at IS NULL",
        )
        .bind(gateway_id)
        .bind(revision)
        // 与 FileStore 同口径：截断到 300 字符（不多字段，CHAR_LENGTH 简单截断由应用层做）。
        .bind(error.trim().chars().take(300).collect::<String>())
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "mark binding failed")?
        .rows_affected();
        Ok(affected > 0)
    }

    async fn list_binding_audit(
        &self,
        gateway_id: &str,
    ) -> Result<Vec<GatewayBindingAuditEvent>, StoreError> {
        let rows: Vec<BindingAuditRow> = sqlx::query_as(
            "SELECT gateway_id, customer_id, previous_customer_id, wp_ins_id, revision, requested_by, at \
               FROM gateway_binding_audit WHERE gateway_id = $1 ORDER BY at DESC, id DESC LIMIT 100",
        )
        .bind(gateway_id)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list binding audit")?;
        let mut events: Vec<GatewayBindingAuditEvent> =
            rows.into_iter().map(BindingAuditRow::into_event).collect();
        // 与 FileStore 一致：**升序**返回（新→旧取自 SQL），前端自己决定怎么展示。
        events.reverse();
        Ok(events)
    }

    async fn release_gateway_wp_ins_id(
        &self,
        gateway_id: &str,
        requested_by: &str,
    ) -> Result<GatewayCustomerBindingRecord, ReleaseWpInsIdError> {
        // 统一锁序：advisory → 行锁，避免与 bind / allocate 反向加锁死锁。
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin release transaction")?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(WP_INS_ID_ADVISORY_LOCK)
            .execute(&mut *tx)
            .await
            .source_raw_err(StoreReason::Sql, "lock wp_ins_id release")?;
        let archived: Option<Option<chrono::DateTime<chrono::Utc>>> =
            sqlx::query_scalar("SELECT archived_at FROM gateways WHERE gateway_id = $1 FOR UPDATE")
                .bind(gateway_id)
                .fetch_optional(&mut *tx)
                .await
                .source_raw_err(StoreReason::Sql, "check gateway archived")?;
        let Some(archived_at) = archived else {
            tx.rollback()
                .await
                .source_raw_err(StoreReason::Sql, "rollback release")?;
            return Err(ReleaseWpInsIdError::BindingNotFound);
        };
        if archived_at.is_none() {
            tx.rollback()
                .await
                .source_raw_err(StoreReason::Sql, "rollback release")?;
            return Err(ReleaseWpInsIdError::GatewayNotArchived);
        }
        let released_at = chrono::Utc::now();
        let released_by: String = requested_by.trim().chars().take(128).collect();
        let row = sqlx::query(
            "UPDATE gateway_customer_bindings \
                SET wp_ins_id_released_at = COALESCE(wp_ins_id_released_at, $2), \
                    wp_ins_id_released_by = COALESCE(wp_ins_id_released_by, $3), \
                    status = CASE WHEN wp_ins_id_released_at IS NULL THEN 'released' ELSE status END, \
                    last_error = CASE WHEN wp_ins_id_released_at IS NULL THEN NULL ELSE last_error END \
              WHERE gateway_id = $1 \
             RETURNING gateway_id, customer_id, wp_ins_id, wp_ins_id_released_at, wp_ins_id_released_by, \
                       status, bound_at, revision, \
                       applied_revision, applied_at, reported_tenant_id, last_error",
        )
        .bind(gateway_id)
        .bind(released_at)
        .bind(&released_by)
        .fetch_optional(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "release wp_ins_id")?;
        let Some(row) = row else {
            tx.rollback()
                .await
                .source_raw_err(StoreReason::Sql, "rollback release")?;
            return Err(ReleaseWpInsIdError::BindingNotFound);
        };
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit release transaction")?;
        Ok(binding_from_row(&row))
    }

    async fn allocate_wp_ins_id_if_released(
        &self,
        gateway_id: &str,
    ) -> Result<AllocateWpInsIdOutcome, StoreError> {
        // 统一锁序：advisory → 行锁（与 bind / release 一致）。
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin allocate transaction")?;
        // 常见路径（未释放）先做一次无锁读：不给 30s 一次的心跳加 advisory 锁竞争。
        let peek: Option<Option<chrono::DateTime<chrono::Utc>>> = sqlx::query_scalar(
            "SELECT wp_ins_id_released_at FROM gateway_customer_bindings WHERE gateway_id = $1",
        )
        .bind(gateway_id)
        .fetch_optional(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "peek released binding")?;
        let Some(peeked) = peek else {
            tx.rollback()
                .await
                .source_raw_err(StoreReason::Sql, "rollback allocate")?;
            return Ok(AllocateWpInsIdOutcome::NotReleased);
        };
        if peeked.is_none() {
            tx.rollback()
                .await
                .source_raw_err(StoreReason::Sql, "rollback allocate")?;
            return Ok(AllocateWpInsIdOutcome::NotReleased);
        }
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(WP_INS_ID_ADVISORY_LOCK)
            .execute(&mut *tx)
            .await
            .source_raw_err(StoreReason::Sql, "lock wp_ins_id allocation")?;
        let released: Option<Option<chrono::DateTime<chrono::Utc>>> = sqlx::query_scalar(
            "SELECT wp_ins_id_released_at FROM gateway_customer_bindings \
              WHERE gateway_id = $1 FOR UPDATE",
        )
        .bind(gateway_id)
        .fetch_optional(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "lock released binding")?;
        let Some(released_at) = released else {
            tx.rollback()
                .await
                .source_raw_err(StoreReason::Sql, "rollback allocate")?;
            return Ok(AllocateWpInsIdOutcome::NotReleased);
        };
        if released_at.is_none() {
            tx.rollback()
                .await
                .source_raw_err(StoreReason::Sql, "rollback allocate")?;
            return Ok(AllocateWpInsIdOutcome::NotReleased);
        }
        let lane: Option<i64> = sqlx::query_scalar(
            "SELECT candidate FROM generate_series($1::bigint, $2::bigint) AS candidate \
              WHERE NOT EXISTS ( \
                    SELECT 1 FROM gateway_customer_bindings b \
                     WHERE b.wp_ins_id = candidate \
                       AND b.gateway_id <> $3 \
                       AND b.wp_ins_id_released_at IS NULL) \
              ORDER BY candidate LIMIT 1",
        )
        .bind(wist_control::WP_INS_ID_MIN)
        .bind(wist_control::WP_INS_ID_MAX)
        .bind(gateway_id)
        .fetch_optional(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "pick free wp_ins_id")?;
        let Some(lane) = lane else {
            sqlx::query(
                "UPDATE gateway_customer_bindings \
                    SET status = 'failed', last_error = $2 \
                  WHERE gateway_id = $1",
            )
            .bind(gateway_id)
            .bind("no free wp_ins_id (100..=1123 all in use)")
            .execute(&mut *tx)
            .await
            .source_raw_err(StoreReason::Sql, "mark wp_ins_id exhausted")?;
            tx.commit()
                .await
                .source_raw_err(StoreReason::Sql, "commit allocate transaction")?;
            return Ok(AllocateWpInsIdOutcome::Exhausted);
        };
        let bound_at = chrono::Utc::now();
        let row = sqlx::query(
            "UPDATE gateway_customer_bindings \
                SET wp_ins_id = $2, wp_ins_id_released_at = NULL, wp_ins_id_released_by = NULL, \
                    revision = revision + 1, applied_revision = NULL, applied_at = NULL, \
                    reported_tenant_id = NULL, status = 'bound', last_error = NULL, bound_at = $3 \
              WHERE gateway_id = $1 \
             RETURNING gateway_id, customer_id, wp_ins_id, wp_ins_id_released_at, wp_ins_id_released_by, \
                       status, bound_at, revision, \
                       applied_revision, applied_at, reported_tenant_id, last_error",
        )
        .bind(gateway_id)
        .bind(lane)
        .bind(bound_at)
        .fetch_one(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "allocate wp_ins_id")?;
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit allocate transaction")?;
        Ok(AllocateWpInsIdOutcome::Allocated(binding_from_row(&row)))
    }

    // ── 网关代理队列 ────────────────────────────────────────────────

    async fn enqueue_proxy_request(
        &self,
        gateway_id: &str,
        request: &ProxyRequest,
        bytes: usize,
        limits: ProxyLimits,
    ) -> Result<(), StoreError> {
        let payload = serde_json::to_value(request)
            .source_err(StoreReason::Json, "serialize proxy request")?;
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin proxy enqueue")?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(PROXY_QUEUE_ADVISORY_LOCK)
            .execute(&mut *tx)
            .await
            .source_raw_err(StoreReason::Sql, "lock proxy queue")?;
        sqlx::query(
            "DELETE FROM gateway_proxy_requests \
              WHERE created_at < NOW() - ($1::bigint * INTERVAL '1 second')",
        )
        .bind(PENDING_TTL_SECONDS)
        .execute(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "prune expired proxy requests")?;
        let (gateway_count, gateway_bytes, total_bytes): (i64, i64, i64) = sqlx::query_as(
            "SELECT \
                COUNT(*) FILTER (WHERE gateway_id = $1)::bigint, \
                COALESCE(SUM(bytes) FILTER (WHERE gateway_id = $1), 0)::bigint, \
                COALESCE(SUM(bytes), 0)::bigint \
             FROM gateway_proxy_requests WHERE response IS NULL",
        )
        .bind(gateway_id)
        .fetch_one(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "sum pending proxy requests")?;
        let bytes_i64 = bytes as i64;
        if gateway_count >= limits.max_count_per_gateway as i64 {
            return Err(StoreReason::Conflict.to_err().with_detail(format!(
                "proxy queue full for gateway {gateway_id} ({gateway_count} pending)"
            )));
        }
        if gateway_bytes + bytes_i64 > limits.max_bytes_per_gateway as i64 {
            return Err(StoreReason::Conflict.to_err().with_detail(format!(
                "proxy queue byte budget exceeded for gateway {gateway_id}"
            )));
        }
        if total_bytes + bytes_i64 > limits.max_bytes_total as i64 {
            return Err(StoreReason::Conflict
                .to_err()
                .with_detail("proxy queue global byte budget exceeded"));
        }
        let inserted = sqlx::query(
            "INSERT INTO gateway_proxy_requests \
                (request_id, gateway_id, payload, bytes, created_at) \
             VALUES ($1, $2, $3, $4, NOW())",
        )
        .bind(&request.id)
        .bind(gateway_id)
        .bind(payload)
        .bind(bytes_i64)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            if let sqlx::Error::Database(db) = &err
                && db.code().as_deref() == Some("23505")
            {
                return StoreReason::Conflict
                    .to_err()
                    .with_detail(request.id.clone());
            }
            StoreReason::Sql.to_err().with_detail(err.to_string())
        })?;
        let _ = inserted;
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit proxy enqueue")?;
        Ok(())
    }

    async fn lease_proxy_request(
        &self,
        gateway_id: &str,
    ) -> Result<Option<ProxyRequest>, StoreError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .source_raw_err(StoreReason::Sql, "begin proxy lease")?;
        // 长轮询也顺带清过期行：不依赖下一次入队，避免异常退出留下的行长期滞留。
        sqlx::query(
            "DELETE FROM gateway_proxy_requests \
              WHERE created_at < NOW() - ($1::bigint * INTERVAL '1 second')",
        )
        .bind(PENDING_TTL_SECONDS)
        .execute(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "prune expired proxy requests")?;
        let row: Option<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT request_id, payload FROM gateway_proxy_requests \
              WHERE gateway_id = $1 \
                AND response IS NULL \
                AND leased_at IS NULL \
                AND created_at > NOW() - ($2::bigint * INTERVAL '1 second') \
              ORDER BY created_at \
              FOR UPDATE SKIP LOCKED \
              LIMIT 1",
        )
        .bind(gateway_id)
        .bind(PENDING_TTL_SECONDS)
        .fetch_optional(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "lease proxy request")?;
        let Some((request_id, payload)) = row else {
            tx.commit()
                .await
                .source_raw_err(StoreReason::Sql, "commit proxy lease")?;
            return Ok(None);
        };
        // 租出即脱敏：维护码 / 请求体只留在内存里的这次返回，
        // 不继续落在共享库的 payload 列；保留 id 供回填 / 取消定位。
        sqlx::query(
            "UPDATE gateway_proxy_requests \
                SET leased_at = NOW(), \
                    payload = jsonb_build_object( \
                        'id', payload->'id', \
                        'method', '', \
                        'path', '', \
                        'headers', '{}'::jsonb, \
                        'body_b64', '' \
                    ) \
              WHERE request_id = $1",
        )
        .bind(&request_id)
        .execute(&mut *tx)
        .await
        .source_raw_err(StoreReason::Sql, "redact proxy request")?;
        tx.commit()
            .await
            .source_raw_err(StoreReason::Sql, "commit proxy lease")?;
        serde_json::from_value(payload)
            .source_err(StoreReason::Json, "deserialize proxy request")
            .map(Some)
    }

    async fn poll_proxy_response(
        &self,
        request_id: &str,
        gateway_id: &str,
    ) -> Result<Option<ProxyResponse>, StoreError> {
        // 响应只读一次：读到即删行，避免响应体（可能含敏感数据）滞留库里。
        let row: Option<(serde_json::Value,)> = sqlx::query_as(
            "DELETE FROM gateway_proxy_requests \
              WHERE request_id = $1 AND gateway_id = $2 AND response IS NOT NULL \
              RETURNING response",
        )
        .bind(request_id)
        .bind(gateway_id)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "poll proxy response")?;
        let Some((response,)) = row else {
            return Ok(None);
        };
        serde_json::from_value(response)
            .map(Some)
            .source_err(StoreReason::Json, "deserialize proxy response")
    }

    async fn complete_proxy_request(
        &self,
        request_id: &str,
        gateway_id: &str,
        response: &ProxyResponse,
    ) -> Result<bool, StoreError> {
        let payload = serde_json::to_value(response)
            .source_err(StoreReason::Json, "serialize proxy response")?;
        let affected = sqlx::query(
            "UPDATE gateway_proxy_requests SET response = $3 \
              WHERE request_id = $1 AND gateway_id = $2 AND response IS NULL",
        )
        .bind(request_id)
        .bind(gateway_id)
        .bind(payload)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "complete proxy request")?;
        Ok(affected.rows_affected() > 0)
    }

    async fn cancel_proxy_request(&self, request_id: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM gateway_proxy_requests WHERE request_id = $1")
            .bind(request_id)
            .execute(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "cancel proxy request")?;
        Ok(())
    }

    async fn upsert_lighthouse_node(
        &self,
        node: &LighthouseNode,
    ) -> Result<LighthouseNode, StoreError> {
        sqlx::query(
            "INSERT INTO lighthouse_nodes \
                (lighthouse_id, node_gateway_id, kind, vantage_id, tenant_id, endpoint, ca_pem, network, registered_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (lighthouse_id) DO UPDATE SET \
                node_gateway_id = EXCLUDED.node_gateway_id, \
                kind = EXCLUDED.kind, \
                vantage_id = EXCLUDED.vantage_id, \
                tenant_id = EXCLUDED.tenant_id, \
                endpoint = EXCLUDED.endpoint, \
                ca_pem = EXCLUDED.ca_pem, \
                network = EXCLUDED.network, \
                updated_at = EXCLUDED.updated_at",
        )
        .bind(&node.lighthouse_id)
        .bind(&node.node_gateway_id)
        .bind(node.kind.as_str())
        .bind(&node.vantage_id)
        .bind(node.tenant_id.as_deref())
        .bind(&node.endpoint)
        .bind(node.ca_pem.as_deref())
        .bind(node.network.as_deref())
        .bind(node.registered_at.to_chrono())
        .bind(node.updated_at.to_chrono())
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "upsert lighthouse node")?;
        self.get_lighthouse_node(&node.lighthouse_id)
            .await?
            .ok_or_else(|| {
                StoreReason::Sql.to_err().with_detail(format!(
                    "lighthouse node {} missing after upsert",
                    node.lighthouse_id
                ))
            })
    }

    async fn get_lighthouse_node(
        &self,
        lighthouse_id: &str,
    ) -> Result<Option<LighthouseNode>, StoreError> {
        let row = sqlx::query(
            "SELECT lighthouse_id, node_gateway_id, kind, vantage_id, tenant_id, endpoint, ca_pem, network, \
                    registered_at, updated_at \
             FROM lighthouse_nodes WHERE lighthouse_id = $1",
        )
        .bind(lighthouse_id)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "load lighthouse node")?;
        match row {
            Some(row) => Ok(Some(lighthouse_node_from_row(&row)?)),
            None => Ok(None),
        }
    }

    async fn list_lighthouse_nodes(&self) -> Result<Vec<LighthouseNode>, StoreError> {
        let rows = sqlx::query(
            "SELECT lighthouse_id, node_gateway_id, kind, vantage_id, tenant_id, endpoint, ca_pem, network, \
                    registered_at, updated_at \
             FROM lighthouse_nodes ORDER BY lighthouse_id",
        )
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list lighthouse nodes")?;
        rows.iter().map(lighthouse_node_from_row).collect()
    }

    async fn enqueue_lighthouse_tasks(&self, tasks: &[LighthouseTask]) -> Result<(), StoreError> {
        for task in tasks {
            let ports = serde_json::to_value(&task.ports)
                .source_err(StoreReason::Json, "serialize lighthouse task ports")?;
            let external_addresses = serde_json::to_value(&task.external_addresses).source_err(
                StoreReason::Json,
                "serialize lighthouse task external addresses",
            )?;
            let external_target_policy = task
                .external_target_policy
                .as_ref()
                .map(serde_json::to_value)
                .transpose()
                .source_err(
                    StoreReason::Json,
                    "serialize lighthouse task external policy",
                )?;
            sqlx::query(
                "INSERT INTO lighthouse_tasks \
                    (probe_id, lighthouse_id, vantage_id, kind, tenant_id, env_id, agent_id, gateway_id, mode, ports, probe_token, created_at, expires_at, pulled_at, external_addresses, external_target_policy, external_addresses_truncated) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
                 ON CONFLICT (probe_id) DO NOTHING",
            )
            .bind(&task.probe_id)
            .bind(&task.lighthouse_id)
            .bind(&task.vantage_id)
            .bind(task.kind.as_str())
            .bind(&task.tenant_id)
            .bind(&task.env_id)
            .bind(&task.agent_id)
            .bind(&task.gateway_id)
            .bind(&task.mode)
            .bind(ports)
            .bind(&task.probe_token)
            .bind(task.created_at.to_chrono())
            .bind(task.expires_at.to_chrono())
            .bind(task.pulled_at.as_ref().map(|at| at.to_chrono()))
            .bind(external_addresses)
            .bind(external_target_policy)
            .bind(task.external_addresses_truncated)
            .execute(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "enqueue lighthouse task")?;
        }
        Ok(())
    }

    async fn pull_lighthouse_tasks(
        &self,
        lighthouse_id: &str,
        now: DateTime,
    ) -> Result<Vec<LighthouseTask>, StoreError> {
        let cutoff = lighthouse_task_retention_cutoff(&now).to_chrono();
        let now = now.to_chrono();
        // 过期许可保留一段时间（管理面要能回看授权历史），只清理过了保留期的。
        sqlx::query("DELETE FROM lighthouse_tasks WHERE expires_at <= $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await
            .source_raw_err(StoreReason::Sql, "purge expired lighthouse tasks")?;
        sqlx::query(
            "UPDATE lighthouse_tasks SET pulled_at = COALESCE(pulled_at, $2) \
              WHERE lighthouse_id = $1 AND expires_at > $2",
        )
        .bind(lighthouse_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "mark lighthouse tasks pulled")?;
        let rows = sqlx::query(
            "SELECT probe_id, lighthouse_id, vantage_id, kind, tenant_id, env_id, agent_id, gateway_id, mode, ports, \
                    probe_token, created_at, expires_at, pulled_at, external_addresses, external_target_policy, external_addresses_truncated \
             FROM lighthouse_tasks \
             WHERE lighthouse_id = $1 AND expires_at > $2 \
             ORDER BY created_at, probe_id",
        )
        .bind(lighthouse_id)
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "pull lighthouse tasks")?;
        rows.iter().map(lighthouse_task_from_row).collect()
    }

    async fn list_lighthouse_tasks(
        &self,
        filter: &LighthouseTaskFilter,
    ) -> Result<Vec<LighthouseTask>, StoreError> {
        let rows = sqlx::query(
            "SELECT probe_id, lighthouse_id, vantage_id, kind, tenant_id, env_id, agent_id, gateway_id, mode, ports, \
                    probe_token, created_at, expires_at, pulled_at, external_addresses, external_target_policy, external_addresses_truncated \
             FROM lighthouse_tasks \
             WHERE ($1::text IS NULL OR tenant_id = $1) \
               AND ($2::text IS NULL OR lighthouse_id = $2) \
               AND ($3::text IS NULL OR agent_id = $3) \
             ORDER BY created_at DESC, probe_id DESC \
             LIMIT NULLIF($4, 0)",
        )
        .bind(filter.tenant_id.as_deref())
        .bind(filter.lighthouse_id.as_deref())
        .bind(filter.agent_id.as_deref())
        .bind(filter.limit as i64)
        .fetch_all(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "list lighthouse tasks")?;
        rows.iter().map(lighthouse_task_from_row).collect()
    }

    async fn get_light_settings(&self) -> Result<Option<StoredLightSettings>, StoreError> {
        let row = sqlx::query(
            "SELECT setting_id, enabled, updated_by, updated_at \
             FROM light_settings WHERE setting_id = $1",
        )
        .bind(super::DEFAULT_LIGHT_SETTINGS_ID)
        .fetch_optional(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "load light settings")?;
        match row {
            Some(row) => Ok(Some(light_settings_from_row(&row))),
            None => Ok(None),
        }
    }

    async fn save_light_settings(&self, settings: &StoredLightSettings) -> Result<(), StoreError> {
        let updated_at = DateTime::from_rfc3339(&settings.updated_at)
            .unwrap_or_else(DateTime::now)
            .to_chrono();
        sqlx::query(
            "INSERT INTO light_settings (setting_id, enabled, updated_by, updated_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (setting_id) DO UPDATE SET \
                enabled = EXCLUDED.enabled, \
                updated_by = EXCLUDED.updated_by, \
                updated_at = EXCLUDED.updated_at",
        )
        .bind(&settings.setting_id)
        .bind(settings.enabled)
        .bind(&settings.updated_by)
        .bind(updated_at)
        .execute(&self.pool)
        .await
        .source_raw_err(StoreReason::Sql, "save light settings")?;
        Ok(())
    }
}

fn light_settings_from_row(row: &sqlx::postgres::PgRow) -> StoredLightSettings {
    let updated_at: chrono::DateTime<chrono::Utc> = row.get("updated_at");
    StoredLightSettings {
        setting_id: row.get("setting_id"),
        enabled: row.get("enabled"),
        updated_by: row.get("updated_by"),
        updated_at: updated_at.to_rfc3339(),
    }
}

fn decode_lighthouse_kind(raw: &str) -> Result<LighthouseKind, StoreError> {
    LighthouseKind::parse(raw).ok_or_else(|| {
        StoreReason::Json
            .to_err()
            .with_detail(format!("unknown lighthouse kind in store: {raw:?}"))
    })
}

fn lighthouse_node_from_row(row: &sqlx::postgres::PgRow) -> Result<LighthouseNode, StoreError> {
    let registered_at: chrono::DateTime<chrono::Utc> = row.get("registered_at");
    let updated_at: chrono::DateTime<chrono::Utc> = row.get("updated_at");
    let kind_raw: String = row.get("kind");
    Ok(LighthouseNode {
        lighthouse_id: row.get("lighthouse_id"),
        node_gateway_id: row.get("node_gateway_id"),
        kind: decode_lighthouse_kind(&kind_raw)?,
        vantage_id: row.get("vantage_id"),
        tenant_id: row.get("tenant_id"),
        endpoint: row.get("endpoint"),
        ca_pem: row.get("ca_pem"),
        network: row.get("network"),
        registered_at: DateTime::from_rfc3339(&registered_at.to_rfc3339())
            .unwrap_or_else(DateTime::now),
        updated_at: DateTime::from_rfc3339(&updated_at.to_rfc3339()).unwrap_or_else(DateTime::now),
    })
}

fn lighthouse_task_from_row(row: &sqlx::postgres::PgRow) -> Result<LighthouseTask, StoreError> {
    let kind_raw: String = row.get("kind");
    let ports_value: serde_json::Value = row.get("ports");
    let ports: Vec<u16> = serde_json::from_value(ports_value)
        .source_err(StoreReason::Json, "decode lighthouse task ports")?;
    let created_at: chrono::DateTime<chrono::Utc> = row.get("created_at");
    let expires_at: chrono::DateTime<chrono::Utc> = row.get("expires_at");
    let pulled_at: Option<chrono::DateTime<chrono::Utc>> = row.get("pulled_at");
    let external_addresses_value: serde_json::Value = row.get("external_addresses");
    let external_addresses: Vec<wist_contracts::investigation::ExternalAddress> =
        serde_json::from_value(external_addresses_value).source_err(
            StoreReason::Json,
            "decode lighthouse task external addresses",
        )?;
    let external_target_policy_value: Option<serde_json::Value> = row.get("external_target_policy");
    let external_addresses_truncated: bool = row.get("external_addresses_truncated");
    let external_target_policy = external_target_policy_value
        .map(serde_json::from_value::<wist_contracts::investigation::ExternalTargetPolicy>)
        .transpose()
        .source_err(StoreReason::Json, "decode lighthouse task external policy")?;
    Ok(LighthouseTask {
        probe_id: row.get("probe_id"),
        lighthouse_id: row.get("lighthouse_id"),
        vantage_id: row.get("vantage_id"),
        kind: decode_lighthouse_kind(&kind_raw)?,
        tenant_id: row.get("tenant_id"),
        env_id: row.get("env_id"),
        agent_id: row.get("agent_id"),
        gateway_id: row.get("gateway_id"),
        mode: row.get("mode"),
        ports,
        probe_token: row.get("probe_token"),
        created_at: DateTime::from_rfc3339(&created_at.to_rfc3339()).unwrap_or_else(DateTime::now),
        expires_at: DateTime::from_rfc3339(&expires_at.to_rfc3339()).unwrap_or_else(DateTime::now),
        pulled_at: pulled_at.and_then(|at| DateTime::from_rfc3339(&at.to_rfc3339())),
        external_addresses,
        external_target_policy,
        external_addresses_truncated,
    })
}

/// `gateway_customer_bindings` 行 → 记录（时间列直接读 chrono）。
fn binding_from_row(row: &sqlx::postgres::PgRow) -> GatewayCustomerBindingRecord {
    let bound_at: chrono::DateTime<chrono::Utc> = row.get("bound_at");
    let applied_at: Option<chrono::DateTime<chrono::Utc>> = row.get("applied_at");
    GatewayCustomerBindingRecord {
        gateway_id: row.get("gateway_id"),
        customer_id: row.get("customer_id"),
        status: row.get("status"),
        bound_at: DateTime::from_rfc3339(&bound_at.to_rfc3339()).unwrap_or_else(DateTime::now),
        revision: row.get("revision"),
        wp_ins_id: row.get("wp_ins_id"),
        wp_ins_id_released_at: row
            .get::<Option<chrono::DateTime<chrono::Utc>>, _>("wp_ins_id_released_at")
            .and_then(|at| DateTime::from_rfc3339(&at.to_rfc3339())),
        wp_ins_id_released_by: row.get("wp_ins_id_released_by"),
        applied_revision: row.get("applied_revision"),
        applied_at: applied_at.and_then(|at| DateTime::from_rfc3339(&at.to_rfc3339())),
        reported_tenant_id: row.get("reported_tenant_id"),
        last_error: row.get("last_error"),
    }
}

/// release_records 表行。
#[derive(Debug, FromRow)]
struct ReleaseRow {
    version: String,
    artifact_url: String,
    package_sha256: Option<String>,
    platform: Option<String>,
    compat_json: Option<String>,
    status: String,
    published_at: chrono::DateTime<chrono::Utc>,
}

impl ReleaseRow {
    fn into_record(self) -> ReleaseRecord {
        ReleaseRecord {
            version: self.version,
            artifact_url: self.artifact_url,
            package_sha256: self.package_sha256,
            platform: self.platform,
            status: self.status,
            published_at: DateTime::from_rfc3339(&self.published_at.to_rfc3339())
                .unwrap_or_else(DateTime::now),
            compat: self
                .compat_json
                .and_then(|json| serde_json::from_str(&json).ok()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 灯塔表的静态形状（启动时幂等建表）+ 未知 kind 不得 fail-open 成 internet。
    #[test]
    fn schema_carries_lighthouse_tables_and_unknown_kind_is_rejected() {
        let schema = include_str!("../../docker/initdb/01_schema.sql");
        assert!(schema.contains("CREATE TABLE IF NOT EXISTS lighthouse_nodes"));
        assert!(
            schema.contains("ALTER TABLE lighthouse_nodes ADD COLUMN IF NOT EXISTS network TEXT"),
            "启动幂等加列必须随 schema 编译进来（既有库升级不丢 network）"
        );
        assert!(schema.contains("CREATE TABLE IF NOT EXISTS lighthouse_tasks"));
        assert!(schema.contains("idx_lighthouse_tasks_pending"));
        assert!(
            schema.contains(
                "ALTER TABLE lighthouse_tasks ADD COLUMN IF NOT EXISTS external_addresses JSONB NOT NULL DEFAULT '[]'::jsonb"
            ),
            "启动幂等加列必须随 schema 编译进来（既有库升级不丢外部地址）"
        );
        assert!(schema.contains(
            "ALTER TABLE lighthouse_tasks ADD COLUMN IF NOT EXISTS external_target_policy JSONB"
        ));
        assert!(schema.contains(
            "ALTER TABLE lighthouse_tasks ADD COLUMN IF NOT EXISTS external_addresses_truncated BOOLEAN NOT NULL DEFAULT FALSE"
        ));
        assert_eq!(
            decode_lighthouse_kind("internal").expect("internal"),
            LighthouseKind::Internal
        );
        assert_eq!(
            decode_lighthouse_kind("internet").expect("internet"),
            LighthouseKind::Internet
        );
        assert!(
            decode_lighthouse_kind("weird").is_err(),
            "未知 kind 不能静默当成 internet"
        );
    }

    /// 代理队列的表与索引必须随二进制编译进 schema（启动时由 `apply_schema` 幂等建表）。
    #[test]
    fn schema_carries_gateway_proxy_requests_table() {
        let schema = include_str!("../../docker/initdb/01_schema.sql");
        assert!(
            schema.contains("CREATE TABLE IF NOT EXISTS gateway_proxy_requests"),
            "schema 缺 gateway_proxy_requests 表"
        );
        assert!(
            schema.contains("idx_gateway_proxy_requests_pending"),
            "schema 缺 pending 部分索引（长轮询租出会退化成全表扫）"
        );
        for column in [
            "request_id",
            "gateway_id",
            "payload",
            "bytes",
            "leased_at",
            "response",
            "created_at",
        ] {
            assert!(
                schema.contains(column),
                "gateway_proxy_requests 缺列 {column}"
            );
        }
    }

    /// 回归：0.34.0 的 upsert SQL 被一行 `--` 注释吞掉尾部，导致整句 `syntax error at
    /// end of input`。这里钉住 SQL 的**静态形状**（便宜、CI 里默认跑）。
    ///
    /// 诚实地记一笔：真正能拦住当初那个 bug 的只有「不得出现 `--`」这一条 ——
    /// 旧字符串的文本里也带着 `data_manifest = COALESCE(...)`、也以 `)` 结尾，
    /// 两条看着像检查的断言其实都拦不住。真正跑一句 SQL 的是下面那条 `#[ignore]`
    /// 的 PG 用例（`pg_store_agent_status_upsert_round_trip`）。
    #[test]
    fn agent_status_upsert_sql_is_whole() {
        let sql = AGENT_STATUS_UPSERT_SQL;
        assert!(
            !sql.contains("--"),
            "SQL 里不要写 `--` 注释：一旦有人换回 `\\` 续行符，它会把后面整段吃掉"
        );
        assert!(
            sql.trim_end().ends_with(')'),
            "SQL 没闭合 —— 末尾被注释吃掉了？完整语句：{sql}"
        );
        assert!(
            sql.contains(
                "data_manifest = COALESCE(EXCLUDED.data_manifest, agent_status.data_manifest)"
            ),
            "COALESCE 保留旧值的那一行丢了"
        );
        assert_eq!(
            sql.matches('$').count(),
            16,
            "占位符个数与 16 个 bind 必须一致"
        );
        assert!(
            sql.contains("investigations = COALESCE("),
            "investigations 的空表不擦旧值那一段丢了"
        );
        assert!(
            sql.contains("investigation_runtime = COALESCE("),
            "investigation_runtime 的 NULL 不擦旧值那一段丢了"
        );
    }

    #[test]
    fn parses_credential_status_with_unknown_fallback() {
        assert_eq!(
            parse_credential_status("active"),
            StoredGatewayCredentialStatus::Active
        );
        assert_eq!(
            parse_credential_status("expired"),
            StoredGatewayCredentialStatus::Expired
        );
        assert_eq!(
            parse_credential_status("revoked"),
            StoredGatewayCredentialStatus::Revoked
        );
        // 未知状态前向兼容：按 active 兜底。
        assert_eq!(
            parse_credential_status("suspended"),
            StoredGatewayCredentialStatus::Active
        );
    }

    #[test]
    fn parses_optional_timestamptz_from_rfc3339() {
        let value = Some("2026-08-08T12:00:00Z".to_string());
        let parsed = parse_optional_timestamptz(&value).expect("parse");
        assert_eq!(parsed.to_rfc3339(), "2026-08-08T12:00:00+00:00");
        assert_eq!(parse_optional_timestamptz(&None), None);
        assert_eq!(
            parse_optional_timestamptz(&Some("not-a-date".to_string())),
            None
        );
    }

    /// 集成测试：需本地 PostgreSQL（docker compose up -d postgres）。
    /// 用独立 gateway_id 避免污染，结束清理。默认连 compose 的 insight_demo 库，
    /// 可用 WARP_INSIGHT_CENTER_DATABASE_URL 覆盖。
    ///
    /// 运行：`cargo test -p wist-center -- --ignored pg_store_round_trip`
    #[tokio::test]
    #[ignore = "需要本地 PostgreSQL（docker compose up -d postgres）"]
    async fn pg_store_round_trip() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let database_url = std::env::var("WARP_INSIGHT_CENTER_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://demo:demo@127.0.0.1:55432/insight_demo".to_string());
        let store = PgStore::connect(&database_url).await.expect("connect pg");

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let gateway_id = format!("pg-it-{nanos}");

        // seed：缺失时新增，重复 seed 不再新增。
        let seeds = vec![GatewayCredentialSeed {
            gateway_id: gateway_id.clone(),
            token: "it-secret".to_string(),
            expires_at: None,
        }];
        assert!(store.seed(&seeds).await.expect("seed"));
        assert!(!store.seed(&seeds).await.expect("seed again"));

        let stored = store
            .get_gateway(&gateway_id)
            .await
            .expect("get")
            .expect("seeded gateway");
        assert_eq!(stored.credential_token_hash, sha256_hex("it-secret"));
        assert_eq!(
            stored.credential_status,
            StoredGatewayCredentialStatus::Active
        );

        // 上报状态落库后读回（TIMESTAMPTZ ↔ chrono ↔ 共享 DateTime）。
        let reported_at = DateTime::now();
        store
            .upsert_gateway_status(&GatewayStatusUpdate {
                gateway_id: gateway_id.clone(),
                instance_id: "it-instance".to_string(),
                version: "v9.9.9".to_string(),
                gops_version: None,
                gx_version: None,
                gwlinkd_version: Some("0.16.1".to_string()),
                deployment_mode: None,
                status: "online".to_string(),
                health: "healthy".to_string(),
                memory_bytes: Some(1_073_741_824),
                cpu_percent: Some(18.2),
                public_base_url: None,
                last_seen_at: reported_at.clone(),
                uptime_seconds: None,
                agent_count: None,
                online_agents: None,
                offline_agents: None,
                last_seen_lag_seconds: None,
                store_bytes: None,
                ingest_accepted_total: None,
                ingest_rejected_total: None,
                last_ingest_at: None,
                memory_total_bytes: None,
                load_1m: None,
                load_5m: None,
                load_15m: None,
                disk_usage_percent: None,
                disk_total_bytes: None,
                disk_available_bytes: None,
            })
            .await
            .expect("upsert status");

        let updated = store
            .get_gateway(&gateway_id)
            .await
            .expect("get updated")
            .expect("still present");
        assert_eq!(updated.instance_id, "it-instance");
        assert_eq!(updated.version.as_deref(), Some("v9.9.9"));
        assert_eq!(
            updated.gwlinkd_version.as_deref(),
            Some("0.16.1"),
            "gwlinkd 自身版本要能随上报落库并读回（PG 列 + 绑定占位符）"
        );
        assert_eq!(updated.status.as_deref(), Some("online"));
        assert_eq!(updated.health.as_deref(), Some("healthy"));
        assert_eq!(
            updated.last_seen_at.expect("last_seen_at").to_chrono(),
            reported_at.to_chrono()
        );

        // 列表包含该网关。
        let all = store.list_gateways().await.expect("list");
        assert!(all.iter().any(|gateway| gateway.gateway_id == gateway_id));

        // 清理测试数据。
        sqlx::query("DELETE FROM gateways WHERE gateway_id = $1")
            .bind(&gateway_id)
            .execute(&store.pool)
            .await
            .expect("cleanup");
    }

    /// 集成测试：`agent_status` 的 upsert 往返（含 `data_manifest` 的「旧报文不擦值」语义）。
    ///
    /// 为什么单独一条：0.34.0 的 upsert SQL 因为一行 `--` 注释被续行符吃掉而整句失效，
    /// 而 `pg_store_round_trip` 只覆盖 `gateways` —— **当时没有任何用例真正打到这张表**，
    /// 于是一个 500 一路发到现场。这条用例第一次把那句话真执行一遍。
    ///
    /// 运行：`cargo test -p wist-center -- --ignored pg_store_agent_status`
    #[tokio::test]
    #[ignore = "需要本地 PostgreSQL（docker compose up -d postgres）"]
    async fn pg_store_agent_status_upsert_round_trip() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let database_url = std::env::var("WARP_INSIGHT_CENTER_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://demo:demo@127.0.0.1:55432/insight_demo".to_string());
        let store = PgStore::connect(&database_url).await.expect("connect pg");

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let gateway_id = format!("pg-agent-it-{nanos}");
        let agent_id = format!("{gateway_id}-a1");

        // 清单走 JSON 反序列化构造：字段多，手写结构体在字段增减时会无谓地编译失败。
        let manifest: wist_control::AgentDataManifest = serde_json::from_value(serde_json::json!({
            "collected_at": "2026-01-01T00:00:00Z",
            "collection": [],
            "investigations": []
        }))
        .expect("build manifest");

        let agent = StoredAgent {
            investigation_runtime: None,
            investigations: Vec::new(),
            agent_id: agent_id.clone(),
            gateway_id: gateway_id.clone(),
            instance_id: "it-instance".to_string(),
            version: "0.23.3".to_string(),
            status: "online".to_string(),
            health: "healthy".to_string(),
            memory_bytes: Some(51 * 1024 * 1024),
            cpu_percent: Some(12.5),
            admin_latency_ms: Some(25),
            last_seen_at: DateTime::now(),
            node_id: Some("host-it".to_string()),
            hostname: Some("it-host".to_string()),
            ip_addresses: Some(vec!["en0 192.168.1.5/24".to_string()]),
            data_manifest: Some(manifest),
        };
        store
            .upsert_agent_status(&gateway_id, &[agent])
            .await
            .expect("upsert agent status（带清单）必须能落库");

        let rows = store
            .list_agents_by_gateway(&gateway_id)
            .await
            .expect("list agents");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].agent_id, agent_id);
        assert_eq!(rows[0].hostname.as_deref(), Some("it-host"));
        assert_eq!(rows[0].memory_bytes, Some(51 * 1024 * 1024));
        assert!(
            rows[0].data_manifest.is_some(),
            "清单必须能 jsonb 往返（列 + 绑定占位符）"
        );

        // 旧生产者 / 旧 gwlinkd 不带清单（`None`）：**不能擦掉**上一次可信值。
        let without_manifest = StoredAgent {
            investigations: Vec::new(),
            data_manifest: None,
            hostname: Some("it-host-renamed".to_string()),
            ..rows[0].clone()
        };
        store
            .upsert_agent_status(&gateway_id, &[without_manifest])
            .await
            .expect("upsert agent status（无清单）必须能落库");

        let rows = store
            .list_agents_by_gateway(&gateway_id)
            .await
            .expect("list agents again");
        assert_eq!(
            rows[0].hostname.as_deref(),
            Some("it-host-renamed"),
            "其它字段照常更新"
        );
        assert!(
            rows[0].data_manifest.is_some(),
            "旧报文（data_manifest = null）不得擦掉上一次可信清单"
        );

        sqlx::query("DELETE FROM agent_status WHERE gateway_id = $1")
            .bind(&gateway_id)
            .execute(&store.pool)
            .await
            .expect("cleanup");
    }

    /// 集成测试：create_gateway 的 PG 往返 + 重复创建冲突。需本地 PostgreSQL。
    #[tokio::test]
    #[ignore = "需要本地 PostgreSQL（docker compose up -d postgres）"]
    async fn pg_store_create_gateway_and_conflict() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let database_url = std::env::var("WARP_INSIGHT_CENTER_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://demo:demo@127.0.0.1:55432/insight_demo".to_string());
        let store = PgStore::connect(&database_url).await.expect("connect pg");

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let gateway_id = format!("pg-create-{nanos}");

        let stored = store
            .create_gateway(&gateway_id, "it-token")
            .await
            .expect("create");
        assert_eq!(stored.gateway_id, gateway_id);
        // 一次性链接令牌的摘要落在 `link_token_hash`；网关凭据摘要是**注册时**才签发的，
        // 这里不该有值（旧断言拿凭据摘要去比，已随「一次性链接令牌」改造失效）。
        assert_eq!(stored.link_token_hash, sha256_hex("it-token"));
        assert!(
            stored.credential_token_hash.is_empty(),
            "创建阶段不应签发凭据：{}",
            stored.credential_token_hash
        );
        assert_eq!(
            stored.credential_status,
            StoredGatewayCredentialStatus::Active
        );

        // 重复创建同一 gateway_id → Conflict。
        let err = store
            .create_gateway(&gateway_id, "other-token")
            .await
            .expect_err("conflict");
        assert_eq!(err.reason(), &StoreReason::Conflict);
        assert_eq!(err.detail().as_deref(), Some(gateway_id.as_str()));

        // 清理测试数据。
        sqlx::query("DELETE FROM gateways WHERE gateway_id = $1")
            .bind(&gateway_id)
            .execute(&store.pool)
            .await
            .expect("cleanup");
    }

    /// 集成测试：业务身份绑定状态机 + 审计（与 FileStore 同一口径）。需本地 PostgreSQL。
    ///
    /// 运行：`cargo test -p wist-center -- --ignored pg_store_binding_state_machine_and_audit`
    #[tokio::test]
    #[ignore = "需要本地 PostgreSQL（docker compose up -d postgres）"]
    async fn pg_store_binding_state_machine_and_audit() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let database_url = std::env::var("WARP_INSIGHT_CENTER_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://demo:demo@127.0.0.1:55432/insight_demo".to_string());
        let store = PgStore::connect(&database_url).await.expect("connect pg");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let gateway_id = format!("pg-bind-{nanos}");

        let first = store
            .bind_gateway_customer(&gateway_id, "tenant-a", 100, "alice")
            .await
            .expect("bind");
        assert_eq!(first.revision, 1);
        assert_eq!(first.status, "bound");

        // 全中心唯一：另一台网关抢同一实例号 → LaneTaken。
        let other_gateway = format!("{gateway_id}-other");
        let err = store
            .bind_gateway_customer(&other_gateway, "tenant-x", 100, "alice")
            .await
            .expect_err("lane conflict");
        match err {
            BindGatewayCustomerError::LaneTaken {
                gateway_id: occupant,
                wp_ins_id,
            } => {
                assert_eq!(occupant, gateway_id);
                assert_eq!(wp_ins_id, 100);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let applied = store
            .record_customer_binding_report(&gateway_id, "tenant-a", 1)
            .await
            .expect("report")
            .expect("binding");
        assert_eq!(applied.status, "applied");
        let applied_at = applied.applied_at.clone();
        assert!(applied_at.is_some());

        // 心跳不刷 `applied_at`（那是「最近一次**变为**已生效」）。
        let again = store
            .record_customer_binding_report(&gateway_id, "tenant-a", 1)
            .await
            .expect("report")
            .expect("binding");
        assert_eq!(again.applied_at, applied_at);

        // 同客户重绑：不递增 revision，但回到「待生效」。
        let same = store
            .bind_gateway_customer(&gateway_id, "tenant-a", 100, "bob")
            .await
            .expect("repeat");
        assert_eq!(same.revision, 1);
        assert_eq!(same.status, "bound");

        // 换绑：递增并清 applied。
        let changed = store
            .bind_gateway_customer(&gateway_id, "tenant-b", 100, "bob")
            .await
            .expect("rebind");
        assert_eq!(changed.revision, 2);
        assert_eq!(changed.applied_revision, None);

        // 旧 / 超前 revision：不冒充已生效。
        let older = store
            .record_customer_binding_report(&gateway_id, "tenant-b", 1)
            .await
            .expect("report")
            .expect("binding");
        assert_eq!(older.status, "bound");
        assert_eq!(older.applied_revision, None);
        assert_eq!(
            older.last_error.as_deref(),
            Some("gateway reported older revision")
        );
        let newer = store
            .record_customer_binding_report(&gateway_id, "tenant-b", 9)
            .await
            .expect("report")
            .expect("binding");
        assert_eq!(newer.status, "bound");
        assert_eq!(
            newer.last_error.as_deref(),
            Some("gateway reported newer revision")
        );

        // 版本相同 → applied；错误 tenant → drift。
        let applied = store
            .record_customer_binding_report(&gateway_id, "tenant-b", 2)
            .await
            .expect("report")
            .expect("binding");
        assert_eq!(applied.status, "applied");
        assert!(applied.last_error.is_none());
        let drift = store
            .record_customer_binding_report(&gateway_id, "tenant-x", 2)
            .await
            .expect("report")
            .expect("binding");
        assert_eq!(drift.status, "drift");
        assert_eq!(drift.reported_tenant_id.as_deref(), Some("tenant-x"));

        // 命令回执失败：只命中当前版本。
        assert!(
            !store
                .mark_binding_failed(&gateway_id, 1, "stale failure")
                .await
                .expect("stale")
        );
        assert!(
            store
                .mark_binding_failed(&gateway_id, 2, "restart failed")
                .await
                .expect("failed")
        );
        let failed = store
            .get_customer_binding(&gateway_id)
            .await
            .expect("get")
            .expect("binding");
        assert_eq!(failed.status, "failed");
        assert_eq!(failed.last_error.as_deref(), Some("restart failed"));

        // 审计：首绑 + 换绑两条（同客户重绑不记），升序。
        let events = store.list_binding_audit(&gateway_id).await.expect("audit");
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[0].customer_id, "tenant-a");
        assert!(events[0].previous_customer_id.is_none());
        assert_eq!(events[0].requested_by, "alice");
        assert_eq!(events[1].customer_id, "tenant-b");
        assert_eq!(events[1].previous_customer_id.as_deref(), Some("tenant-a"));
        assert_eq!(events[1].requested_by, "bob");

        // 清理测试数据。
        sqlx::query("DELETE FROM gateway_customer_bindings WHERE gateway_id = $1")
            .bind(&gateway_id)
            .execute(&store.pool)
            .await
            .expect("cleanup bindings");
        sqlx::query("DELETE FROM gateway_binding_audit WHERE gateway_id = $1")
            .bind(&gateway_id)
            .execute(&store.pool)
            .await
            .expect("cleanup audit");
    }

    /// 集成测试：通用任务队列在 PG 上的行为与 FileStore **同一口径**
    /// （认领顺序 / 主体过滤 / 取消 / 保留期清理 / 重排）。需本地 PostgreSQL。
    ///
    /// 这条测试是必要的：FileStore 的用例再全，也盖不住 `FOR UPDATE SKIP LOCKED`、
    /// `subject` 过滤条件和 `payload ->` 回填这些只存在于 SQL 里的逻辑。
    ///
    /// 运行：`cargo test -p wist-center -- --ignored pg_store_jobs_round_trip`
    #[tokio::test]
    #[ignore = "需要本地 PostgreSQL（docker compose up -d postgres）"]
    async fn pg_store_jobs_round_trip() {
        use std::time::{SystemTime, UNIX_EPOCH};

        use crate::infra::jobs::{JOB_CANCELED, JOB_QUEUED, JOB_RUNNING, JOB_SUCCEEDED};

        let database_url = std::env::var("WARP_INSIGHT_CENTER_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://demo:demo@127.0.0.1:55432/insight_demo".to_string());
        let store = PgStore::connect(&database_url).await.expect("connect pg");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        // 每条任务 / 队列都带本次运行的唯一后缀：重复跑、并行跑都不会互相干扰。
        let queue = format!("pg-jobs-{nanos}");
        let payload = serde_json::json!({ "component": "wist-agentd" });
        let mk = |tag: &str, subject: &str, priority: i32| {
            let mut job =
                JobRecord::queued(queue.clone(), "release-download", payload.clone(), priority)
                    .with_subject(subject);
            job.job_id = format!("{queue}-{tag}");
            job
        };

        // --- 认领顺序：优先级高者优先，同优先级按入队时间 ---
        store
            .create_job(&mk("low", "component-a", 0))
            .await
            .expect("create low");
        store
            .create_job(&mk("high", "component-a", 5))
            .await
            .expect("create high");
        let claimed = store
            .claim_next_job(&queue)
            .await
            .expect("claim")
            .expect("job");
        assert_eq!(claimed.job_id, format!("{queue}-high"), "优先级大的先跑");
        assert_eq!(claimed.state, JOB_RUNNING);
        assert!(claimed.started_at.is_some());
        assert_eq!(claimed.subject.as_deref(), Some("component-a"));

        // 认领是原子的：第二条不会拿到同一条。
        let second = store
            .claim_next_job(&queue)
            .await
            .expect("claim second")
            .expect("job");
        assert_eq!(second.job_id, format!("{queue}-low"));
        assert!(
            store
                .claim_next_job(&queue)
                .await
                .expect("claim empty")
                .is_none()
        );

        // --- 主体过滤必须在 limit 之前生效 ---
        store
            .create_job(&mk("other", "component-b", 0))
            .await
            .expect("create other");
        let filtered = store
            .list_jobs_filtered(Some(&queue), None, None, Some("component-a"), 1)
            .await
            .expect("filtered");
        assert_eq!(filtered.len(), 1, "{filtered:?}");
        assert_eq!(filtered[0].subject.as_deref(), Some("component-a"));

        // --- 重排 running：清掉旧进度 ---
        store
            .update_job_progress(
                &format!("{queue}-high"),
                &JobProgress {
                    completed: 1,
                    total: 3,
                    message: Some("取包中（2/3）".to_string()),
                },
            )
            .await
            .expect("progress");
        assert_eq!(
            store.requeue_running_jobs(&queue).await.expect("requeue"),
            2
        );
        let requeued = store
            .get_job(&format!("{queue}-high"))
            .await
            .expect("get")
            .expect("job");
        assert_eq!(requeued.state, JOB_QUEUED);
        assert!(requeued.started_at.is_none());
        assert_eq!(requeued.progress.completed, 0, "旧进度不能留在排队态");

        // --- 取消：只受理 queued ---
        store
            .claim_next_job(&queue)
            .await
            .expect("claim")
            .expect("job");
        match store
            .cancel_queued_job(&format!("{queue}-high"))
            .await
            .expect("cancel running")
        {
            CancelOutcome::NotCancelable(job) => assert_eq!(job.state, JOB_RUNNING),
            other => panic!("running job must not be cancelable: {other:?}"),
        }
        match store
            .cancel_queued_job(&format!("{queue}-low"))
            .await
            .expect("cancel queued")
        {
            CancelOutcome::Canceled(job) => {
                assert_eq!(job.state, JOB_CANCELED);
                assert!(job.finished_at.is_some());
            }
            other => panic!("queued job should cancel: {other:?}"),
        }
        assert!(matches!(
            store
                .cancel_queued_job(&format!("{queue}-absent"))
                .await
                .expect("cancel absent"),
            CancelOutcome::NotFound
        ));
        // 取消后不会再被认领。
        let next = store
            .claim_next_job(&queue)
            .await
            .expect("claim")
            .expect("job");
        assert_eq!(next.job_id, format!("{queue}-other"));

        // --- 保留期清理：只删超期终态 ---
        let mut old = store
            .get_job(&format!("{queue}-other"))
            .await
            .expect("get")
            .expect("job");
        old.state = JOB_SUCCEEDED.to_string();
        old.finished_at = Some(DateTime::in_days(-8));
        store.save_job(&old).await.expect("finish old");
        assert_eq!(
            store
                .delete_terminal_jobs_before(&queue, &DateTime::in_days(-7))
                .await
                .expect("cleanup"),
            1
        );
        assert!(
            store
                .get_job(&format!("{queue}-other"))
                .await
                .expect("get")
                .is_none()
        );
        assert!(
            store
                .get_job(&format!("{queue}-low"))
                .await
                .expect("get")
                .is_some(),
            "刚取消的任务未超期，不能删"
        );

        // 清理本次运行的全部任务。
        sqlx::query("DELETE FROM jobs WHERE queue = $1")
            .bind(&queue)
            .execute(&store.pool)
            .await
            .expect("cleanup jobs");
    }

    /// 集成测试：实例号释放 / 重新分配（车道唯一性只看未释放行）。需本地 PostgreSQL。
    ///
    /// 运行：`cargo test -p wist-center -- --ignored pg_store_release_and_reallocate_wp_ins_id`
    #[tokio::test]
    #[ignore = "需要本地 PostgreSQL（docker compose up -d postgres）"]
    async fn pg_store_release_and_reallocate_wp_ins_id() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let database_url = std::env::var("WARP_INSIGHT_CENTER_DATABASE_URL")
            .unwrap_or_else(|_| "postgres://demo:demo@127.0.0.1:55432/insight_demo".to_string());
        let store = PgStore::connect(&database_url).await.expect("connect pg");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let gateway_id = format!("pg-rel-{nanos}");
        let other_gateway = format!("pg-rel-{nanos}-2");

        store
            .create_gateway(&gateway_id, "tok")
            .await
            .expect("create gateway");
        store
            .create_gateway(&other_gateway, "tok2")
            .await
            .expect("create other gateway");
        store
            .bind_gateway_customer(&gateway_id, "tenant-a", 100, "alice")
            .await
            .expect("bind");

        // 未归档不能释放。
        let err = store
            .release_gateway_wp_ins_id(&gateway_id, "alice")
            .await
            .expect_err("not archived");
        match err {
            ReleaseWpInsIdError::GatewayNotArchived => {}
            other => panic!("unexpected: {other:?}"),
        }

        store
            .set_gateway_archived(&gateway_id, Some(DateTime::now()))
            .await
            .expect("archive");
        let released = store
            .release_gateway_wp_ins_id(&gateway_id, "alice")
            .await
            .expect("release");
        assert!(released.wp_ins_id_released_at.is_some());
        assert_eq!(released.wp_ins_id_released_by.as_deref(), Some("alice"));
        assert_eq!(released.status, "released");

        // 释放后 100 可被另一台网关使用。
        store
            .bind_gateway_customer(&other_gateway, "tenant-b", 100, "bob")
            .await
            .expect("take freed lane");

        // 原网关回来：自动分到 101，revision 递增。
        match store
            .allocate_wp_ins_id_if_released(&gateway_id)
            .await
            .expect("allocate")
        {
            AllocateWpInsIdOutcome::Allocated(binding) => {
                assert_eq!(binding.wp_ins_id, 101);
                assert_eq!(binding.revision, 2);
                assert!(binding.wp_ins_id_released_at.is_none());
            }
            other => panic!("unexpected: {other:?}"),
        }

        sqlx::query("DELETE FROM gateway_binding_audit WHERE gateway_id = $1 OR gateway_id = $2")
            .bind(&gateway_id)
            .bind(&other_gateway)
            .execute(&store.pool)
            .await
            .expect("cleanup audit");
        sqlx::query(
            "DELETE FROM gateway_customer_bindings WHERE gateway_id = $1 OR gateway_id = $2",
        )
        .bind(&gateway_id)
        .bind(&other_gateway)
        .execute(&store.pool)
        .await
        .expect("cleanup bindings");
        sqlx::query("DELETE FROM gateways WHERE gateway_id = $1 OR gateway_id = $2")
            .bind(&gateway_id)
            .bind(&other_gateway)
            .execute(&store.pool)
            .await
            .expect("cleanup gateways");
    }
}
