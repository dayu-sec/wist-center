//! 管理面客户列表（`GET /api/v1/admin/customers`）。
//!
//! 数据来源（按 tenant 去重合并）：
//! - 网关-客户绑定表里的 `customer_id`（含 `gateway_ids`）；
//! - `artifact_dir/atlas-snapshots/` 下收到过 Atlas 快照的客户目录；
//! - 每客户的外部地址快照（`external-addresses.snapshot`，解析后返回 IP 列表与时间/警告）。
//!
//! 只读、需 admin bearer；缺失/损坏的外部地址快照降级为空列表 + warnings/errors，不 500。

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use super::{ApiState, PeerConnectInfo, admin_auth, rate_limit};
use crate::infra::external_addresses::{
    ExternalAddressesView, external_snapshot_exists, list_snapshot_tenants,
    load_external_addresses_snapshot,
};

#[derive(Debug, Default)]
struct CustomerAccumulator {
    gateway_ids: Vec<String>,
}

/// `GET /api/v1/admin/customers`
///
/// 返回客户列表与每个客户的外部地址（含快照接收/观测时间、warnings/errors）。
pub async fn admin_list_customers(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }

    let mut customers: BTreeMap<String, CustomerAccumulator> = BTreeMap::new();
    let mut global_warnings: Vec<String> = Vec::new();

    match state.store.list_customer_bindings().await {
        Ok(bindings) => {
            for binding in bindings {
                let tenant = binding.customer_id.trim();
                if tenant.is_empty() {
                    continue;
                }
                let entry = customers.entry(tenant.to_string()).or_default();
                if !binding.gateway_id.is_empty()
                    && !entry.gateway_ids.contains(&binding.gateway_id)
                {
                    entry.gateway_ids.push(binding.gateway_id);
                }
            }
        }
        Err(err) => {
            log::warn!(
                "event=CustomersBindingsLoadFailed error={}",
                err.display_chain()
            );
            global_warnings.push(format!("读取网关客户绑定失败：{}", err.display_chain()));
        }
    }

    for tenant in list_snapshot_tenants(&state.config.artifact_dir) {
        customers.entry(tenant).or_default();
    }

    let views: Vec<Value> = customers
        .into_iter()
        .map(|(tenant, mut acc)| {
            acc.gateway_ids.sort();
            let view = if external_snapshot_exists(&state.config.artifact_dir, &tenant) {
                load_external_addresses_snapshot(&state.config.artifact_dir, &tenant)
            } else {
                ExternalAddressesView::default()
            };
            json!({
                "tenant_id": tenant,
                "gateway_ids": acc.gateway_ids,
                "external_addresses": view.addresses,
                "external_addresses_received_at": view.received_at,
                "external_addresses_observed_at": view.observed_at,
                "warnings": view.warnings,
                "errors": view.errors,
            })
        })
        .collect();

    (
        StatusCode::OK,
        Json(json!({
            "customers": views,
            "warnings": global_warnings,
        })),
    )
        .into_response()
}
