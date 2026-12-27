//! 中心灯塔实测运行态开关（管理面单例设置）。
//!
//! 运维在中心控制台「探测授权」页开启 / 关闭灯塔实测：
//! 关闭后，暴露面调查不再签发灯塔探测许可，灯塔拉取也拿不到新许可；重新开启即恢复。
//! 切换只改运行态、不重启任何服务。

use axum::{
    Json,
    extract::State,
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

use crate::infra::{DEFAULT_LIGHT_SETTINGS_ID, StoredLightSettings};

use super::{ApiState, PeerConnectInfo, admin_auth, codes, error::ApiError, rate_limit};

#[derive(Debug, Serialize)]
pub struct LightSettingsView {
    /// 当前是否启用中心灯塔实测（未设置时默认开启）。
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetLightSettingsRequest {
    pub enabled: bool,
    /// 操作人（审计）；与其它管理面写接口同口径。
    pub requested_by: String,
}

fn view_of(stored: Option<StoredLightSettings>) -> LightSettingsView {
    match stored {
        Some(settings) => LightSettingsView {
            enabled: settings.enabled,
            updated_by: Some(settings.updated_by),
            updated_at: Some(settings.updated_at),
        },
        None => LightSettingsView {
            enabled: true,
            updated_by: None,
            updated_at: None,
        },
    }
}

/// 生效的灯塔实测开关：读管理面设置；未设置或读失败按默认开启处理。
pub(crate) async fn effective_light_enabled(state: &ApiState) -> bool {
    match state.store.get_light_settings().await {
        Ok(Some(settings)) => settings.enabled,
        Ok(None) => true,
        Err(err) => {
            log::warn!(
                "event=LightSettingsReadFailed detail=\"failed to read light settings: {err}\""
            );
            true
        }
    }
}

/// `GET /api/v1/admin/light/settings`
pub async fn view_light_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    match state.store.get_light_settings().await {
        Ok(stored) => Json(view_of(stored)).into_response(),
        Err(err) => ApiError::internal(
            codes::LIGHT_SETTINGS_UNAVAILABLE,
            "failed to load light settings",
            err,
        )
        .into_response(),
    }
}

/// `PUT /api/v1/admin/light/settings`
pub async fn update_light_settings(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: PeerConnectInfo,
    Json(input): Json<SetLightSettingsRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    if let Err(response) = admin_auth::require_admin_bearer(&state, &headers, &client_key) {
        return response;
    }
    let requested_by = input.requested_by.trim();
    if requested_by.is_empty() {
        return ApiError::bad_request(
            codes::REQUESTED_BY_REQUIRED,
            "requested_by must not be empty",
        )
        .into_response();
    }
    let settings = StoredLightSettings {
        setting_id: DEFAULT_LIGHT_SETTINGS_ID.to_string(),
        enabled: input.enabled,
        updated_by: requested_by.to_string(),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Err(err) = state.store.save_light_settings(&settings).await {
        return ApiError::internal(
            codes::LIGHT_SETTINGS_UNAVAILABLE,
            "failed to save light settings",
            err,
        )
        .into_response();
    }
    log::info!(
        "event=LightSettingsUpdated enabled={} requested_by={}",
        settings.enabled,
        settings.updated_by
    );
    Json(view_of(Some(settings))).into_response()
}
