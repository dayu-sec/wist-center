//! 网关 agent CA 中间证书签发（中心 CA-G 背书网关本地 agent CA）。
//!
//! 用途（暴露面灯塔 A 方案的 PKI 链）：
//! `中心 CA-G → 网关 agent CA（center-signed）→ agent 客户端证书`。
//! 网关本地继续用 agent CA 私钥签 agent 证书（离线可用）；中心只在网关接入后给它的
//! agent CA 公钥签一张中间 CA 证书。共享互联网灯塔只信中心 CA-G 一把信任锚，就能验
//! 任意客户网关签发的 agent 证书，并从中间证书的 URI SAN 读出 `gateway_id` 做身份核对。

use axum::{
    Json,
    extract::{Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;

use crate::infra::{VerifiedGatewayIdentity, gateway_ca::AGENT_CA_CERT_TTL_SECONDS};

use super::{
    ApiState, PeerConnectInfo, codes, error::ApiError, extract::ApiJson, gateway_ops, rate_limit,
};

/// CSR 请求体上限：一张 agent CA 的 CSR 通常 < 2 KiB，16 KiB 给足余量挡住放大。
const MAX_AGENT_CA_CSR_BYTES: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignGatewayAgentCaRequest {
    pub csr_pem: String,
}

/// `POST /api/v1/gateway/agent-ca`（网关 mTLS 身份）：为当前网关的 agent CA 公钥签中间证书。
///
/// 主体（gateway_id）取自 mTLS 证书身份，不信请求体里的自述；`gateway_id` 写进中间证书的
/// URI SAN，同时**保留 CSR 的 subject**（存量 agent leaf 的 issuer DN 要对得上）。
pub async fn sign_gateway_agent_ca(
    State(state): State<ApiState>,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client: PeerConnectInfo,
    ApiJson(input): ApiJson<SignGatewayAgentCaRequest>,
) -> Response {
    let client_key = rate_limit::client_key(client);
    let Some(Extension(identity)) = identity else {
        return ApiError::unauthorized(
            codes::CERTIFICATE_REQUIRED,
            "gateway identity rejected: certificate_required",
        )
        .with_no_store()
        .into_response();
    };
    if let Err(response) = gateway_ops::authorize_gateway_certificate(
        &state,
        Some(&identity),
        &identity.gateway_id,
        &client_key,
    )
    .await
    {
        return response;
    }
    if input.csr_pem.len() > MAX_AGENT_CA_CSR_BYTES {
        return ApiError::bad_request(
            codes::INVALID_CSR,
            format!("csr_pem is too large (max {MAX_AGENT_CA_CSR_BYTES} bytes)"),
        )
        .into_response();
    }
    let csr = input.csr_pem.trim();
    if csr.is_empty() {
        return ApiError::bad_request(codes::INVALID_CSR, "csr_pem is required").into_response();
    }
    match state.gateway_ca.issue_agent_ca_certificate(
        csr,
        &identity.gateway_id,
        AGENT_CA_CERT_TTL_SECONDS,
    ) {
        Ok(issued) => Json(json!({
            "gateway_id": identity.gateway_id,
            "certificate_pem": issued.certificate_pem,
            "not_before": issued.not_before,
            "not_after": issued.not_after,
            // 签发它的根（CA-G）公钥：灯塔/网关可据此建立信任锚（PEM 公开证书，非私钥）。
            "root_certificate_pem": state.gateway_ca.ca_certificate_pem(),
        }))
        .into_response(),
        Err(reason) => ApiError::bad_request(codes::INVALID_CSR, reason).into_response(),
    }
}

/// `GET /api/v1/gateway/agent-ca/root`（网关 mTLS 身份）：返回中心 CA-G 根证书 PEM。
///
/// 灯塔（共享/办公）作为中心纳管节点，用这条通道取到唯一信任锚；不需要现场手工拷 CA 文件。
pub async fn get_agent_ca_root(
    State(state): State<ApiState>,
    identity: Option<Extension<VerifiedGatewayIdentity>>,
    client: PeerConnectInfo,
) -> Response {
    let client_key = rate_limit::client_key(client);
    let Some(Extension(identity)) = identity else {
        return ApiError::unauthorized(
            codes::CERTIFICATE_REQUIRED,
            "gateway identity rejected: certificate_required",
        )
        .with_no_store()
        .into_response();
    };
    if let Err(response) = gateway_ops::authorize_gateway_certificate(
        &state,
        Some(&identity),
        &identity.gateway_id,
        &client_key,
    )
    .await
    {
        return response;
    }
    (
        StatusCode::OK,
        Json(json!({
            "certificate_pem": state.gateway_ca.ca_certificate_pem(),
        })),
    )
        .into_response()
}
