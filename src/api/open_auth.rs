//! 开放面鉴权：`Authorization: Bearer wcr_…` + 角色 `api`。
//!
//! 与 `admin_auth.rs` 的差别：
//!
//! | | 管理面 | 开放面 |
//! |---|---|---|
//! | 身份来源 | cred 凭据 **或** break-glass 口令 | **只有** cred 凭据 |
//! | 角色 | `credentials.admin_roles`（默认 `admin`） | `api`（旧名 `investigation:run` 兼容期仍收） |
//! | 授权粒度 | 无（管理员看全量） | **无（带 `api` 即全量）** |
//!
//! **本期不做对象级授权**（2026-12-10 决定，见 `wist-design/doc/design/center/open-investigation-api.md` §1）：
//! 凭据上的 `resources` 仍会随令牌传上来，但**不参与任何判定** —— 角色对就能看全机队。
//! 要收窄只能在签发端**不给 `api` 角色**。
//!
//! 历史口径是「`resources.agents` / `resources.gateways` 命中即放行，空集合 = 无权限」；
//! 现场按「角色 = 权限」发放令牌时会被静默锁死（角色对、所有寻址类接口 403），已按现场要求去掉。

use axum::{
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use wist_auth::credential::{CredentialError, VerifiedCredential};

use super::{ApiState, codes, error::ApiError, rate_limit};
use crate::config::OPEN_API_ROLES;

const OPEN_AUTH_SCOPE: &str = "open";

/// 认证 + 角色闸。过了这一关就是全量：本期没有对象级授权（见模块注释）。
// 与 `admin_auth` 同口径：`Err` 直接就是可返回的 axum 响应。
#[allow(clippy::result_large_err)]
pub(super) fn require_investigation_credential(
    state: &ApiState,
    headers: &HeaderMap,
    client_key: &str,
) -> Result<VerifiedCredential, Response> {
    if let Some(response) = rate_limit::check_rate_limit(state, client_key, OPEN_AUTH_SCOPE) {
        return Err(response);
    }

    let Some(verifier) = state.credentials.as_ref() else {
        // 配置层要求「配了 open_addr 就必须开 credentials」，这里是兜底：
        // 宁可明确报 503，也不要让所有请求都伪装成「token 不对」。
        return Err(ApiError::unavailable(
            codes::OPEN_API_DISABLED,
            "open API has no credential verifier configured",
        )
        .into_response());
    };

    let Some(token) = wist_auth::bearer_token(headers) else {
        // 缺 token 不算暴力尝试：否则无 token 的轮询会把客户端锁死。
        log::warn!("event=OpenAuthMissingBearer client={client_key}");
        return Err(ApiError::unauthorized(
            codes::MISSING_OPEN_BEARER_TOKEN,
            "missing bearer token",
        )
        .with_no_store()
        .into_response());
    };

    let credential = match verifier.peer().verify(token) {
        Ok(credential) => credential,
        Err(error) => {
            // 过期 / 已撤销是真实签发过的凭据：不计入暴力尝试（客户端会按 TTL 续期）。
            // 其它原因（不认识 / 受众不符 / 被改过）都计入 —— 开放面是公网入口。
            if !matches!(error, CredentialError::Expired | CredentialError::Revoked) {
                rate_limit::record_auth_failure(state, client_key, OPEN_AUTH_SCOPE);
            }
            log::warn!(
                "event=OpenAuthRejected reason={} client={client_key}",
                error.code()
            );
            return Err(ApiError::unauthorized(
                codes::INVALID_OPEN_BEARER_TOKEN,
                format!("invalid bearer token ({})", error.code()),
            )
            .with_no_store()
            .into_response());
        }
    };

    if !credential
        .roles
        .iter()
        .any(|role| OPEN_API_ROLES.contains(&role.as_str()))
    {
        log::warn!(
            "event=OpenAuthForbidden subject={} credential_id={} roles={:?} required=api",
            credential.subject,
            credential.credential_id,
            credential.roles,
        );
        return Err(ApiError::forbidden(
            codes::INVESTIGATION_ROLE_REQUIRED,
            "credential must carry the `api` role",
        )
        .with_no_store()
        .into_response());
    }

    rate_limit::clear_auth_failures(state, client_key, OPEN_AUTH_SCOPE);
    Ok(credential)
}
