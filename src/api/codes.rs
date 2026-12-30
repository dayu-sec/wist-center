//! 错误码的**稳定词表**（`{ "error": { "code": … } }` 里的 `code` 的唯一来源）。
//!
//! `code` 是对外契约（网关 / gwlinkd / 管理前端按它分支），因此**重命名 / 删除属破坏性变更**，
//! 需同步消费方；新增则向后兼容。命名 `snake_case`，按域加前缀（`gateway_` / `rollout_` /
//! `release_` / `install_` …）。
//!
//! 相关：`wist_shared::protocol` 的 `ProtocolErrorEnvelope` 是承载它跨进程的 wire 类型。

// 用宏声明：常量与测试用的 `ALL` 出自同一份清单，不会漂移。
macro_rules! codes {
    ($($name:ident => $value:literal),* $(,)?) => {
        $(pub const $name: &str = $value;)*

        /// 词表全部取值（仅测试用；供唯一性 / 命名校验）。
        #[cfg(test)]
        pub(crate) const ALL: &[&str] = &[$($value),*];
    };
}

codes! {
    // 凭据不可用的三类原因分开报：续期 / 告警 / 排障都需要区分。
    ADMIN_CREDENTIAL_EXPIRED => "admin_credential_expired",
    ADMIN_CREDENTIAL_REVOKED => "admin_credential_revoked",
    ADMIN_CREDENTIAL_UNKNOWN => "admin_credential_unknown",
    ADMIN_ROLE_REQUIRED => "admin_role_required",
    AGENT_REPORT_UNSUPPORTED => "agent_report_unsupported",
    AGENT_INVESTIGATE_UNSUPPORTED => "agent_investigate_unsupported",
    AGENT_NOT_FOUND => "agent_not_found",
    AGENT_STATUS_LOAD_FAILED => "agent_status_load_failed",
    AGENT_STATUS_UPDATE_FAILED => "agent_status_update_failed",
    ARTIFACT_COMPONENT_MISMATCH => "artifact_component_mismatch",
    ARTIFACT_FETCH_FAILED => "artifact_fetch_failed",
    ARTIFACT_FIELDS_REQUIRED => "artifact_fields_required",
    ARTIFACT_INVALID => "artifact_invalid",
    ARTIFACT_NOT_FOUND => "artifact_not_found",
    ARTIFACT_STORE_FAILED => "artifact_store_failed",
    ARTIFACT_URL_AND_SHA256_REQUIRED => "artifact_url_and_sha256_required",
    ARTIFACTS_REQUIRED => "artifacts_required",
    ARTIFACTS_VERSION_MISMATCH => "artifacts_version_mismatch",
    ATLAS_DATA_ROLE_REQUIRED => "atlas_data_role_required",
    ATLAS_SNAPSHOT_KIND_INVALID => "atlas_snapshot_kind_invalid",
    ATLAS_SNAPSHOT_NOT_FOUND => "atlas_snapshot_not_found",
    ATLAS_SNAPSHOT_STORE_FAILED => "atlas_snapshot_store_failed",
    ATLAS_SNAPSHOT_TENANT_INVALID => "atlas_snapshot_tenant_invalid",
    ATLAS_SNAPSHOT_TOO_LARGE => "atlas_snapshot_too_large",
    CERTIFICATE_EXPIRED => "certificate_expired",
    CERTIFICATE_MISMATCH => "certificate_mismatch",
    CERTIFICATE_NOT_ACTIVE => "certificate_not_active",
    CERTIFICATE_NOT_REGISTERED => "certificate_not_registered",
    CERTIFICATE_REQUIRED => "certificate_required",
    CLIENT_CERTIFICATE_PERSIST_FAILED => "client_certificate_persist_failed",
    COMMAND_ENDPOINT_MOVED => "command_endpoint_moved",
    COMMAND_IDEMPOTENCY_CONFLICT => "command_idempotency_conflict",
    COMMAND_KIND_NOT_ALLOWED => "command_kind_not_allowed",
    COMMAND_KIND_UNKNOWN => "command_kind_unknown",
    COMMAND_NOT_FOUND => "command_not_found",
    COMMAND_PAYLOAD_INVALID => "command_payload_invalid",
    COMMAND_STATE_CONFLICT => "command_state_conflict",
    COMMAND_STORE_UNAVAILABLE => "command_store_unavailable",
    COMMAND_TARGET_LIMIT_EXCEEDED => "command_target_limit_exceeded",
    COMMAND_TARGET_NOT_FOUND => "command_target_not_found",
    COS_PATH_REQUIRED => "cos_path_required",
    COS_RESOLVE_FAILED => "cos_resolve_failed",
    CREDENTIAL_ID_GENERATION_FAILED => "credential_id_generation_failed",
    CUSTOMER_ID_NOT_TAG_SAFE => "customer_id_not_tag_safe",
    ENROLLMENT_TOKEN_CONSUME_FAILED => "enrollment_token_consume_failed",
    ENROLLMENT_TOKEN_REJECTED => "enrollment_token_rejected",
    ENROLLMENT_TOKEN_UNKNOWN_GATEWAY => "enrollment_token_unknown_gateway",
    EVIDENCE_UNAVAILABLE => "evidence_unavailable",
    EVIDENCE_UNAUTHORIZED => "evidence_unauthorized",
    GATEWAY_AGENTS_LOAD_FAILED => "gateway_agents_load_failed",
    GATEWAY_ALREADY_EXISTS => "gateway_already_exists",
    GATEWAY_ARCHIVE_FAILED => "gateway_archive_failed",
    GATEWAY_ARCHIVED => "gateway_archived",
    GATEWAY_BINDING_NOT_FOUND => "gateway_binding_not_found",
    GATEWAY_BINDING_RELEASE_FAILED => "gateway_binding_release_failed",
    GATEWAY_BIND_FAILED => "gateway_bind_failed",
    GATEWAY_BINDING_HISTORY_LOAD_FAILED => "gateway_binding_history_load_failed",
    GATEWAY_CREATE_FAILED => "gateway_create_failed",
    GATEWAY_CREDENTIAL_STORE_UNAVAILABLE => "gateway_credential_store_unavailable",
    GATEWAY_ID_AND_REQUESTED_BY_REQUIRED => "gateway_id_and_requested_by_required",
    GATEWAY_ID_CUSTOMER_ID_REQUESTED_BY_REQUIRED => "gateway_id_customer_id_requested_by_required",
    GATEWAY_ID_REQUIRED => "gateway_id_required",
    GATEWAY_INSTANCES_LOAD_FAILED => "gateway_instances_load_failed",
    GATEWAY_LIFECYCLE_LOAD_FAILED => "gateway_lifecycle_load_failed",
    GATEWAY_LIST_FAILED => "gateway_list_failed",
    GATEWAY_LOAD_FAILED => "gateway_load_failed",
    GATEWAY_NAME_AND_REQUESTED_BY_REQUIRED => "gateway_name_and_requested_by_required",
    GATEWAY_NOT_ARCHIVED => "gateway_not_archived",
    GATEWAY_NOT_FOUND => "gateway_not_found",
    GATEWAY_NOT_REPORTED => "gateway_not_reported",
    GATEWAY_ONLINE_CANNOT_ARCHIVE => "gateway_online_cannot_archive",
    GATEWAY_ONLINE_CANNOT_RELEASE => "gateway_online_cannot_release",
    GATEWAY_PROXY_BODY_TOO_LARGE => "gateway_proxy_body_too_large",
    GATEWAY_PROXY_MAINTENANCE_CODE_REQUIRED => "gateway_proxy_maintenance_code_required",
    GATEWAY_PROXY_PATH_NOT_ALLOWED => "gateway_proxy_path_not_allowed",
    GATEWAY_PROXY_REQUEST_NOT_FOUND => "gateway_proxy_request_not_found",
    GATEWAY_PROXY_TIMEOUT => "gateway_proxy_timeout",
    GATEWAY_PROXY_UNAVAILABLE => "gateway_proxy_unavailable",
    GATEWAY_PROXY_UPSTREAM_ERROR => "gateway_proxy_upstream_error",
    GATEWAY_QUARANTINED => "gateway_quarantined",
    GATEWAY_QUARANTINE_FAILED => "gateway_quarantine_failed",
    GATEWAY_STATUS_UPDATE_FAILED => "gateway_status_update_failed",
    GATEWAY_STORE_UNAVAILABLE => "gateway_store_unavailable",
    HUB_RESOLVE_FAILED => "hub_resolve_failed",
    INSTALL_ALL_UNAVAILABLE => "install_all_unavailable",
    INSTALL_TOKEN_EXPIRED => "install_token_expired",
    INVALID_ACTION => "invalid_action",
    INVALID_ADMIN_BEARER_TOKEN => "invalid_admin_bearer_token",
    INVALID_ATLAS_DATA_BEARER_TOKEN => "invalid_atlas_data_bearer_token",
    INVALID_OPEN_BEARER_TOKEN => "invalid_open_bearer_token",
    INVALID_COMPONENT => "invalid_component",
    INVALID_CSR => "invalid_csr",
    INVALID_DEADLINE => "invalid_deadline",
    INVALID_INSTALL_TOKEN => "invalid_install_token",
    INVESTIGATION_AGENT_AMBIGUOUS => "investigation_agent_ambiguous",
    INVESTIGATION_REPORT_NOT_FOUND => "investigation_report_not_found",
    // 线上错误码**不改**：开放面角色从 `investigation:run` 改名为 `api`，
    // 但这是消费方硬编码的字符串，改它就是断契约。语义仍为「没带开放面角色」。
    INVESTIGATION_ROLE_REQUIRED => "investigation_role_required",
    // **不再返回**：开放面本期不做对象级授权（0.42）。代码留在词表里，因为消费方可能
    // 已经按它写了分支；删掉只会让历史日志里的老错误码变成「不认识」。
    INVESTIGATION_SCOPE_DENIED => "investigation_scope_denied",
    INVALID_LINK_TOKEN => "invalid_link_token",
    INVALID_RELEASE_STATUS => "invalid_release_status",
    INVALID_ROLLOUT_PLAN => "invalid_rollout_plan",
    INVALID_PHASE_PLAN => "invalid_phase_plan",
    INVALID_QUERY => "invalid_query",
    INVALID_REQUEST_BODY => "invalid_request_body",
    IDEMPOTENCY_KEY_REQUIRED => "idempotency_key_required",
    INVALID_SPEC => "invalid_spec",
    INVALID_TIMEOUT => "invalid_timeout",
    INVALID_VERSION => "invalid_version",
    INVALID_WINDOW => "invalid_window",
    LIGHT_NOT_CONFIGURED => "light_not_configured",
    LIGHT_REGISTER_FAILED => "light_register_failed",
    LIGHT_SETTINGS_UNAVAILABLE => "light_settings_unavailable",
    LIGHTHOUSE_NODE_CONFLICT => "lighthouse_node_conflict",
    LIGHTHOUSE_NODE_FORBIDDEN => "lighthouse_node_forbidden",
    LIGHTHOUSE_NODE_NOT_FOUND => "lighthouse_node_not_found",
    LIGHTHOUSE_STORE_UNAVAILABLE => "lighthouse_store_unavailable",
    JOB_CANCELED => "job_canceled",
    JOB_CANCEL_FAILED => "job_cancel_failed",
    JOB_KIND_UNKNOWN => "job_kind_unknown",
    JOB_NOT_CANCELABLE => "job_not_cancelable",
    JOB_NOT_FOUND => "job_not_found",
    JOB_PANICKED => "job_panicked",
    JOBS_LOAD_FAILED => "jobs_load_failed",
    LINK_TOKEN_CONSUMED => "link_token_consumed",
    LINK_TOKEN_CONSUME_FAILED => "link_token_consume_failed",
    LINK_TOKEN_GENERATION_FAILED => "link_token_generation_failed",
    MISSING_ADMIN_BEARER_TOKEN => "missing_admin_bearer_token",
    MISSING_ATLAS_DATA_BEARER_TOKEN => "missing_atlas_data_bearer_token",
    MISSING_OPEN_BEARER_TOKEN => "missing_open_bearer_token",
    MISSING_BEARER_CREDENTIAL => "missing_bearer_credential",
    MISSING_GATEWAY_IDENTITY_TOKEN => "missing_gateway_identity_token",
    MISSING_INSTALL_TOKEN => "missing_install_token",
    METHOD_NOT_ALLOWED => "method_not_allowed",
    NO_FAILED_TARGETS => "no_failed_targets",
    OPEN_API_DISABLED => "open_api_disabled",
    PACKAGE_SOURCE_BASE_REQUIRED => "package_source_base_required",
    PACKAGE_SOURCE_CHECK_FAILED => "package_source_check_failed",
    PACKAGE_SOURCE_NOT_CONFIGURED => "package_source_not_configured",
    PACKAGE_SOURCE_NOT_FOUND => "package_source_not_found",
    PLAN_NO_PHASE => "plan_no_phase",
    PLAN_NOT_ADVANCABLE => "plan_not_advancable",
    PLAN_NOT_APPROVABLE => "plan_not_approvable",
    PLAN_NOT_ARCHIVABLE => "plan_not_archivable",
    PLAN_NOT_CANCELABLE => "plan_not_cancelable",
    PLAN_NOT_DELETABLE => "plan_not_deletable",
    PLAN_NOT_RETRYABLE => "plan_not_retryable",
    PLATFORM_UNDERIVABLE => "platform_underivable",
    RATE_LIMITED => "rate_limited",
    REGIST_TOKEN_ISSUE_FAILED => "regist_token_issue_failed",
    RELEASE_LIST_FAILED => "release_list_failed",
    RELEASE_JOB_CREATE_FAILED => "release_job_create_failed",
    RELEASE_JOB_NOT_FOUND => "release_job_not_found",
    RELEASE_JOBS_LOAD_FAILED => "release_jobs_load_failed",
    RELEASE_JOB_TIMEOUT => "release_job_timeout",
    RELEASE_NOT_FOUND => "release_not_found",
    RELEASE_NOT_FOUND_AFTER_WRITE => "release_not_found_after_write",
    RELEASE_INCOMPATIBLE => "release_incompatible",
    RELEASE_PUBLISH_FAILED => "release_publish_failed",
    RELEASE_RESOLVE_FAILED => "release_resolve_failed",
    RELEASE_STATUS_UPDATE_FAILED => "release_status_update_failed",
    RELEASE_URL_REQUIRED => "release_url_required",
    UPGRADE_SCRIPT_TOKEN_EXPIRED => "upgrade_script_token_expired",
    UPGRADE_SCRIPT_TOKEN_INVALID => "upgrade_script_token_invalid",
    REQUESTED_BY_REQUIRED => "requested_by_required",
    ROLLOUT_CREATE_FAILED => "rollout_create_failed",
    ROLLOUT_PLAN_ARCHIVE_FAILED => "rollout_plan_archive_failed",
    ROLLOUT_PLAN_DELETE_FAILED => "rollout_plan_delete_failed",
    ROLLOUT_PLAN_LOAD_FAILED => "rollout_plan_load_failed",
    ROLLOUT_PLAN_NOT_FOUND => "rollout_plan_not_found",
    ROLLOUT_PLAN_STORE_FAILED => "rollout_plan_store_failed",
    ROLLOUT_PLANS_LOAD_FAILED => "rollout_plans_load_failed",
    ROLLOUT_RETRY_CREATE_FAILED => "rollout_retry_create_failed",
    ROLLOUT_TARGET_INCOMPATIBLE => "rollout_target_incompatible",
    ROUTE_NOT_FOUND => "route_not_found",
    SETUP_TOKEN_ROTATE_FAILED => "setup_token_rotate_failed",
    TLS_TRUST_ROOT_MISSING => "tls_trust_root_missing",
    UNKNOWN_GATEWAY => "unknown_gateway",
    UNKNOWN_TARGETS => "unknown_targets",
    UPGRADE_PLAN_LOAD_FAILED => "upgrade_plan_load_failed",
    VERSION_MISMATCH => "version_mismatch",
    VERSION_UNDERIVABLE => "version_underivable",
    WPARSE_PLAN_DISPATCH_FAILED => "wparse_plan_dispatch_failed",
    WPARSE_PROXY_TOKEN_ISSUE_FAILED => "wparse_proxy_token_issue_failed",
    WPARSE_PROXY_TOKEN_NOT_FOUND => "wparse_proxy_token_not_found",
    WPARSE_PROXY_UNAVAILABLE => "wparse_proxy_unavailable",
    WPARSE_RELEASE_DISABLED => "wparse_release_disabled",
    WPARSE_RELEASE_MODE_MISMATCH => "wparse_release_mode_mismatch",
    WPARSE_RELEASE_TARGETS_INVALID => "wparse_release_targets_invalid",
    WPARSE_REPO_NOT_FOUND => "wparse_repo_not_found",
    WPARSE_TAG_INVALID => "wparse_tag_invalid",
    WPARSE_TAG_NOT_FOUND => "wparse_tag_not_found",
    WPARSE_TAG_SOURCE_RATE_LIMITED => "wparse_tag_source_rate_limited",
    WPARSE_TAG_SOURCE_UNAUTHORIZED => "wparse_tag_source_unauthorized",
    WPARSE_TAG_SOURCE_UNAVAILABLE => "wparse_tag_source_unavailable",
    WPARSE_TAG_VERIFICATION_REQUIRED => "wparse_tag_verification_required",
    WP_INS_ID_CONFLICT => "wp_ins_id_conflict",
    WP_INS_ID_INVALID => "wp_ins_id_invalid",
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 契约关键码：钉住取值（消费方按它分支）。
    #[test]
    fn contract_critical_codes_are_stable() {
        assert_eq!(GATEWAY_NOT_FOUND, "gateway_not_found");
        assert_eq!(GATEWAY_ALREADY_EXISTS, "gateway_already_exists");
        assert_eq!(RELEASE_NOT_FOUND, "release_not_found");
        assert_eq!(INVALID_LINK_TOKEN, "invalid_link_token");
        assert_eq!(GATEWAY_STORE_UNAVAILABLE, "gateway_store_unavailable");
        assert_eq!(INSTALL_ALL_UNAVAILABLE, "install_all_unavailable");
        // 业务身份绑定（前端/脚本按它分支）。
        assert_eq!(CUSTOMER_ID_NOT_TAG_SAFE, "customer_id_not_tag_safe");
        assert_eq!(GATEWAY_BIND_FAILED, "gateway_bind_failed");
        assert_eq!(WP_INS_ID_CONFLICT, "wp_ins_id_conflict");
        assert_eq!(WP_INS_ID_INVALID, "wp_ins_id_invalid");
        assert_eq!(GATEWAY_NOT_ARCHIVED, "gateway_not_archived");
        assert_eq!(GATEWAY_QUARANTINED, "gateway_quarantined");
        assert_eq!(GATEWAY_BINDING_NOT_FOUND, "gateway_binding_not_found");
        assert_eq!(
            GATEWAY_ONLINE_CANNOT_RELEASE,
            "gateway_online_cannot_release"
        );
        assert_eq!(
            GATEWAY_BINDING_HISTORY_LOAD_FAILED,
            "gateway_binding_history_load_failed"
        );
    }

    /// 词表自身：全是非空 `snake_case` 且取值互不重复。
    #[test]
    fn every_code_is_nonempty_snake_case_and_unique() {
        assert!(!ALL.is_empty());
        let mut seen = std::collections::BTreeSet::new();
        for code in ALL {
            assert!(!code.is_empty(), "empty code");
            assert!(
                code.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "not snake_case: {code}"
            );
            assert!(!code.starts_with('_') && !code.ends_with('_'), "{code}");
            assert!(seen.insert(*code), "duplicate code value: {code}");
        }
    }
}
