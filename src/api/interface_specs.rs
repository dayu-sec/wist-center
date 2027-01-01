//! 接口面清单：客户侧（`/api/v1/gateway/**`）与平台服务面（`/api/v1/open/atlas/**`）的
//! OpenAPI 3.1 规格、供 AI 读取的 `llms.txt`，以及控制台「接口可用性」页的分组数据。
//!
//! 入口各司其职：
//! - 人读：`GET /api/v1/admin/open-api` 的 `groups[]`（含探活 + OpenAPI）；
//! - AI 读（公开、无需令牌）：`GET /api/v1/interfaces/openapi.json`（全部接口面汇总的 OpenAPI 3.1 JSON）
//!   与 `GET /api/v1/interfaces/llms.txt`（紧凑 Markdown）；
//! - AI 读（管理面，需 admin token）：`GET /api/v1/admin/interfaces/{gateway,internal}/llms.txt`（单面紧凑 Markdown）；
//! - 工具读（管理面，需 admin token）：`GET /api/v1/admin/interfaces/{gateway,internal}/openapi.json`（OpenAPI 3.1）。
//!
//! 这些接口只挂在 admin listener 上（路径在 `/api/v1/admin/**` 或 `/api/v1/interfaces/**`
//! 白名单内），公网 / 平台服务面 / 开放面都拿不到。

use std::time::{Duration, Instant};

use axum::{
    Json,
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};

use super::{
    ApiState, PeerConnectInfo,
    admin_auth::require_admin_bearer,
    open_api_admin::{loopback_host_port, openapi_document},
    rate_limit,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

const GATEWAY_AUTH_LABEL: &str =
    "mTLS 客户端证书（CA-G 签发）；初始化类接口接受一次性接入券或无需鉴权";
const INTERNAL_AUTH_LABEL: &str =
    "Authorization: Bearer 令牌（第一阶段接受 admin 或 api 角色，后续切 CA-I 服务证书）";
const OPEN_AUTH_LABEL: &str = "Authorization: Bearer wcr_…（wist-cred 签发，需 api 角色）";

fn bearer_security() -> Value {
    json!([{ "bearer": [] }])
}

fn error_response(description: &str) -> Value {
    json!({
        "description": description,
        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorEnvelope" } } }
    })
}

fn json_response(description: &str, schema: Value) -> Value {
    json!({
        "description": description,
        "content": { "application/json": { "schema": schema } }
    })
}

fn object_response(description: &str) -> Value {
    json_response(description, json!({ "type": "object" }))
}

fn string_response(description: &str) -> Value {
    json!({
        "description": description,
        "content": { "text/plain": { "schema": { "type": "string" } } }
    })
}

fn path_param(name: &str, description: &str) -> Value {
    json!({
        "name": name,
        "in": "path",
        "required": true,
        "description": description,
        "schema": { "type": "string" }
    })
}

fn query_param(name: &str, required: bool, description: &str) -> Value {
    json!({
        "name": name,
        "in": "query",
        "required": required,
        "description": description,
        "schema": { "type": "string" }
    })
}

fn optional_query(name: &str, description: &str) -> Value {
    query_param(name, false, description)
}

fn header_param(name: &str, required: bool, description: &str) -> Value {
    json!({
        "name": name,
        "in": "header",
        "required": required,
        "description": description,
        "schema": { "type": "string" }
    })
}

/// 客户侧（`/api/v1/gateway/**` 等网关面路由）的 OpenAPI 文档。
pub(super) fn gateway_openapi_document(base_url: &str) -> Value {
    let server = base_url.trim().trim_end_matches('/');
    let server = if server.is_empty() {
        "https://<中心公网地址>"
    } else {
        server
    };
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "WistCenter 客户侧接口",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "面向 wist-gateway / wist-gwlinkd 的网关面接口。默认用 mTLS 客户端证书（CA-G 签发）认人；初始化与脚本下载接口使用一次性接入券或无需鉴权。"
        },
        "servers": [{ "url": server, "description": "中心网关面监听地址" }],
        "security": [{ "gatewayMtls": [] }],
        "paths": {
            "/api/v1/version": {
                "get": {
                    "summary": "中心版本",
                    "description": "公开接口，页面左下角常驻显示版本号，未登录也要答。",
                    "tags": ["meta"],
                    "security": [],
                    "responses": {
                        "200": object_response("中心版本信息")
                    }
                }
            },
            "/api/v1/gateway/register": {
                "post": {
                    "summary": "网关注册（一次性注册令牌换取客户端证书）",
                    "description": "校验请求体中的注册令牌（RegistToken），签发网关客户端证书（CA-G）。成功后网关后续请求改用 mTLS 客户端证书。",
                    "tags": ["gateway"],
                    "security": [],
                    "requestBody": {
                        "required": true,
                        "description": "注册请求：gateway_id + registration_token 等",
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" },
                                "example": {
                                    "gateway_id": "gw-001",
                                    "registration_token": "<regist-token>"
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": object_response("签发结果（含客户端证书与 CA 链）"),
                        "400": error_response("请求体不合法"),
                        "401": error_response("注册令牌缺失 / 无效 / 过期"),
                        "409": error_response("网关已注册或状态冲突"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/status": {
                "post": {
                    "summary": "上报网关运行状态",
                    "description": "网关注册后按周期上报主机指标、链路与版本信息；中心写入快照并推 VictoriaMetrics。",
                    "tags": ["gateway"],
                    "requestBody": {
                        "required": true,
                        "description": "网关状态报告",
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" }
                            }
                        }
                    },
                    "responses": {
                        "200": object_response("已受理"),
                        "400": error_response("请求体不合法"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/agents/status": {
                "post": {
                    "summary": "上报网关下属 Agent 状态",
                    "description": "网关上报其下 Agent 清单、健康状态与调查能力授权。",
                    "tags": ["gateway"],
                    "requestBody": {
                        "required": true,
                        "description": "Agent 状态报告",
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" }
                            }
                        }
                    },
                    "responses": {
                        "200": object_response("已受理"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/credentials:renew": {
                "post": {
                    "summary": "轮换网关客户端证书",
                    "description": "网关用当前 mTLS 客户端证书申请新证书；成功后旧证书进入宽限窗口后作废。",
                    "tags": ["gateway"],
                    "requestBody": {
                        "required": false,
                        "content": { "application/json": { "schema": { "type": "object" } } }
                    },
                    "responses": {
                        "200": object_response("新证书与 CA 链"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "409": error_response("凭据状态冲突"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/credentials/verify": {
                "post": {
                    "summary": "校验网关通讯凭据",
                    "description": "以 mTLS 客户端证书鉴权，通过即返回 valid 结果与证书序列号。",
                    "tags": ["gateway"],
                    "requestBody": {
                        "required": false,
                        "content": { "application/json": { "schema": { "type": "object" } } }
                    },
                    "responses": {
                        "200": object_response("凭据有效"),
                        "401": error_response("缺少或无效的网关客户端证书")
                    }
                }
            },
            "/api/v1/gateway/agent-ca": {
                "post": {
                    "summary": "给本网关的 agent CA 公钥签中间 CA 证书",
                    "description": "中心 CA-G 给网关本地 agent CA 签中间证书（保留 CSR subject，SAN=wist://gateway/<id>），形成 中心 CA → 网关 agent CA → agent 证书 链；共享灯塔按它验链与绑定 gateway_id。",
                    "tags": ["gateway"],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" },
                                "example": { "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\\n...\\n-----END CERTIFICATE REQUEST-----" }
                            }
                        }
                    },
                    "responses": {
                        "200": object_response("已签的 agent CA 中间证书与中心 CA-G 根证书 PEM"),
                        "400": error_response("请求体不合法或 CSR 无法解析"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/agent-ca/root": {
                "get": {
                    "summary": "取中心 CA-G 根证书（agent 证书链的信任锚）",
                    "description": "灯塔/网关用本节点 mTLS 身份取中心 CA-G 根证书 PEM，作为验 agent 证书链的唯一信任锚。",
                    "tags": ["gateway"],
                    "responses": {
                        "200": object_response("中心 CA-G 根证书 PEM"),
                        "401": error_response("缺少或无效的网关客户端证书")
                    }
                }
            },
            "/api/v1/gateway/commands": {
                "get": {
                    "summary": "轮询规则 / 配置发布命令",
                    "description": "网关（gwlinkd）短轮询命令队列。没有待执行命令时返回 204。",
                    "tags": ["gateway"],
                    "parameters": [
                        query_param("gateway_id", true, "网关 id（必须与客户端证书身份一致）"),
                        optional_query("limit", "本次最多租出的命令数")
                    ],
                    "responses": {
                        "200": object_response("命令列表"),
                        "204": { "description": "没有待执行命令" },
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "503": error_response("命令队列不可用")
                    }
                }
            },
            "/api/v1/gateway/commands/{command_id}/result": {
                "post": {
                    "summary": "回报命令执行结果",
                    "description": "gwlinkd 执行完命令后回传状态码、上游 body 与错误信息；中心按证书归属校验后回填命令状态。",
                    "tags": ["gateway"],
                    "parameters": [path_param("command_id", "命令 id")],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" },
                                "example": {
                                    "status_code": 200,
                                    "body": "{\"ok\":true}"
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": object_response("已记录"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "404": error_response("命令不存在"),
                        "503": error_response("命令队列不可用")
                    }
                }
            },
            "/api/v1/gateway/lighthouse/nodes": {
                "post": {
                    "summary": "注册或更新灯塔节点",
                    "description": "共享互联网灯塔（wist-light-stack）或 gateway-stack 办公灯塔在注册时上报自己的地址、vantage 与类型；复用 gateway 节点 mTLS 身份。",
                    "tags": ["gateway"],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" },
                                "example": {
                                    "kind": "internet",
                                    "endpoint": "https://light.example.com"
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": object_response("灯塔节点"),
                        "400": error_response("请求体不合法"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "409": error_response("灯塔 id 已被另一节点占用"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/lighthouse/tasks": {
                "get": {
                    "summary": "拉取灯塔测试许可",
                    "description": "灯塔节点出站拉取发给自己的、未过期的测试许可（含 agent、所属 gateway_id、端口、取件号、有效期）。",
                    "tags": ["gateway"],
                    "parameters": [query_param("lighthouse_id", true, "灯塔 id（必须由当前节点注册）")],
                    "responses": {
                        "200": object_response("待执行的测试许可"),
                        "400": error_response("参数不合法"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "404": error_response("灯塔不存在或不属于当前节点"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/lighthouse/external-addresses": {
                "get": {
                    "summary": "拉取客户外部地址清单（周期扫描用）",
                    "description": "共享互联网灯塔周期拉取 Center 外部地址快照中允许扫描的客户地址与策略（按 [light] 策略截断）；办公灯塔返回空清单。",
                    "tags": ["gateway"],
                    "parameters": [query_param("lighthouse_id", true, "灯塔 id（必须由当前节点注册）")],
                    "responses": {
                        "200": object_response("客户外部地址清单"),
                        "400": error_response("参数不合法"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "404": error_response("灯塔不存在或不属于当前节点"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/proxy-requests": {
                "get": {
                    "summary": "长轮询网关控制台代理请求",
                    "description": "gwlinkd 长轮询取一条管理面下发的 gateway-api 代理请求；无请求时挂起约 25s 后返回 204。",
                    "tags": ["gateway"],
                    "parameters": [
                        query_param("gateway_id", true, "网关 id（必须与客户端证书身份一致）")
                    ],
                    "responses": {
                        "200": object_response("一条代理请求"),
                        "204": { "description": "窗口内暂无代理请求" },
                        "401": error_response("缺少或无效的网关客户端证书")
                    }
                }
            },
            "/api/v1/gateway/proxy-requests/{request_id}/result": {
                "post": {
                    "summary": "回填网关控制台代理结果",
                    "description": "gwlinkd 回传 gateway-api 的响应（状态码、响应头与 base64 body）。",
                    "tags": ["gateway"],
                    "parameters": [path_param("request_id", "代理请求 id")],
                    "requestBody": {
                        "required": true,
                        "content": { "application/json": { "schema": { "type": "object" } } }
                    },
                    "responses": {
                        "204": { "description": "已回填" },
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "404": error_response("请求不存在或已过期")
                    }
                }
            },
            "/api/v1/gateway/link-upstream": {
                "get": {
                    "summary": "链接上级 / 拉取网关初始配置",
                    "description": "未初始化网关：Bearer 为一次性接入券并携带 X-Gateway-Identity-Token，消费接入券后下发 config.toml。已初始化网关：改用 mTLS 客户端证书鉴权。",
                    "tags": ["gateway"],
                    "security": [{ "gatewayMtls": [] }, { "gatewayLinkToken": [] }],
                    "parameters": [
                        query_param("gateway_id", true, "网关 id"),
                        optional_query("platform", "网关声明的目标平台（target-triple）"),
                        header_param("Authorization", false, "未初始化时：Bearer <一次性接入券>"),
                        header_param("X-Gateway-Identity-Token", false, "未初始化时携带的网关身份令牌")
                    ],
                    "responses": {
                        "200": object_response("网关初始配置"),
                        "400": error_response("参数不合法"),
                        "401": error_response("接入券或证书无效"),
                        "404": error_response("网关不存在"),
                        "409": error_response("接入券已被消费或状态冲突")
                    }
                }
            },
            "/api/v1/gateway/initialization-status": {
                "get": {
                    "summary": "查询网关初始化状态",
                    "description": "按 gateway_id 查询网关生命周期与是否已完成初始化。",
                    "tags": ["gateway"],
                    "security": [],
                    "parameters": [query_param("gateway_id", true, "网关 id")],
                    "responses": {
                        "200": object_response("初始化状态"),
                        "404": error_response("网关不存在"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/upgrade-plan": {
                "get": {
                    "summary": "取网关升级目标",
                    "description": "解析覆盖该网关的最新已批准升级计划；无计划或被隔离时返回 has_plan=false。",
                    "tags": ["gateway"],
                    "parameters": [
                        query_param("gateway_id", true, "网关 id"),
                        optional_query("platform", "网关声明的目标平台（target-triple）")
                    ],
                    "responses": {
                        "200": object_response("升级计划"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "500": error_response("内部错误")
                    }
                }
            },
            "/api/v1/gateway/upgrade-result": {
                "post": {
                    "summary": "上报升级结果回执",
                    "description": "网关上报升级阶段状态与明细，中心按 gateway_id 回填灰度发布计划条目。",
                    "tags": ["gateway"],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "type": "object" },
                                "example": {
                                    "gateway_id": "gw-001",
                                    "work_id": "work-1",
                                    "from_version": "0.15.0",
                                    "to_version": "0.16.0",
                                    "step": "activate",
                                    "status": "succeeded",
                                    "detail": "ok"
                                }
                            }
                        }
                    },
                    "responses": {
                        "200": object_response("回执已受理"),
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "400": error_response("请求体不合法")
                    }
                }
            },
            "/api/v1/gateway/prepare-script": {
                "get": {
                    "summary": "下载前置环境准备脚本",
                    "description": "公开接口：返回可用于 `curl ... | bash` 的环境准备脚本（补 tar / docker / compose 等）。",
                    "tags": ["provision"],
                    "security": [],
                    "responses": {
                        "200": string_response("shell 脚本")
                    }
                }
            },
            "/api/v1/gateway/install-all": {
                "get": {
                    "summary": "下载全量安装脚本",
                    "description": "一次性接入券鉴权；返回 `curl ... | bash` 执行的安装脚本。",
                    "tags": ["provision"],
                    "security": [],
                    "parameters": [
                        query_param("gateway_id", true, "网关 id"),
                        query_param("token", true, "一次性接入券"),
                        optional_query("domain", "网关对外域名（WEB_DOMAIN）"),
                        optional_query("mode", "网关部署模式（self | platform，缺省 self）")
                    ],
                    "responses": {
                        "200": string_response("安装脚本"),
                        "401": error_response("接入券无效或过期"),
                        "404": error_response("网关不存在")
                    }
                }
            },
            "/api/v1/gateway/install-linkd": {
                "get": {
                    "summary": "下载仅安装 gwlinkd 的脚本",
                    "description": "一次性接入券鉴权；网关已部署时只安装宿主侧 gwlinkd。",
                    "tags": ["provision"],
                    "security": [],
                    "parameters": [
                        query_param("gateway_id", true, "网关 id"),
                        query_param("token", true, "一次性接入券")
                    ],
                    "responses": {
                        "200": string_response("安装脚本"),
                        "401": error_response("接入券无效或过期"),
                        "404": error_response("网关不存在")
                    }
                }
            },
            "/api/v1/gateway/upgrade-script": {
                "get": {
                    "summary": "下载手动升级脚本",
                    "description": "短命签名鉴权；`curl ... | bash` 打开的就是它。",
                    "tags": ["provision"],
                    "security": [],
                    "parameters": [
                        query_param("gateway_id", true, "网关 id"),
                        query_param("component", true, "组件名"),
                        query_param("version", true, "目标版本"),
                        query_param("expires", true, "签名过期时间戳"),
                        query_param("signature", true, "短命签名")
                    ],
                    "responses": {
                        "200": string_response("升级脚本"),
                        "401": error_response("签名无效或已过期"),
                        "404": error_response("网关不存在")
                    }
                }
            },
            "/api/v1/gateway/agents/dispatch": {
                "post": {
                    "summary": "已下线入口（410 Gone）",
                    "description": "旧入口已迁移到 `POST /api/v1/admin/commands`；本路径固定返回 410 并带 Location 头。",
                    "tags": ["gateway"],
                    "deprecated": true,
                    "responses": {
                        "410": { "description": "已迁移", "headers": { "Location": { "schema": { "type": "string" }, "description": "新入口地址" } } }
                    }
                }
            },
            "/api/v1/gateway/atlas/snapshots/{kind}": {
                "get": {
                    "summary": "读取 Atlas 数据快照",
                    "description": "gwlinkd 代表网关拉取 Atlas 推送的数据快照；租户取自网关绑定表，支持 ETag / If-None-Match。",
                    "tags": ["atlas"],
                    "parameters": [
                        path_param("kind", "快照类型（由 Atlas 推送服务定义）"),
                        query_param("gateway_id", true, "网关 id（必须与客户端证书身份一致）")
                    ],
                    "responses": {
                        "200": { "description": "快照字节（原样返回，Content-Type 来自写入方）" },
                        "304": { "description": "ETag 未变化" },
                        "401": error_response("缺少或无效的网关客户端证书"),
                        "404": error_response("网关未绑定客户，或没有该快照")
                    }
                }
            },
            "/api/v1/releases/artifact/{component}/{version}/{filename}": {
                "get": {
                    "summary": "下载已发布制品",
                    "description": "gwlinkd 升级流程从中心取包。只按已发布的 component/version/filename 读文件。",
                    "tags": ["release"],
                    "parameters": [
                        path_param("component", "组件名"),
                        path_param("version", "版本号"),
                        path_param("filename", "文件名")
                    ],
                    "responses": {
                        "200": { "description": "制品文件字节" },
                        "404": error_response("制品不存在")
                    }
                }
            }
        },
        "components": {
            "securitySchemes": {
                "gatewayMtls": {
                    "type": "mutualTLS",
                    "description": "网关客户端证书（CA-G 签发）"
                },
                "gatewayLinkToken": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "Authorization",
                    "description": "Bearer 一次性接入券（未初始化网关）"
                }
            },
            "schemas": {
                "ErrorEnvelope": {
                    "type": "object",
                    "properties": {
                        "error": {
                            "type": "object",
                            "properties": {
                                "code": { "type": "string" },
                                "message": { "type": "string" },
                                "retryable": { "type": "boolean" },
                                "severity": { "type": "string" },
                                "fields": { "type": ["object", "null"] }
                            }
                        }
                    }
                }
            }
        }
    })
}

/// 平台服务面（`/api/v1/open/atlas/**`）的 OpenAPI 文档。
pub(super) fn internal_openapi_document(base_url: &str) -> Value {
    let server = base_url.trim().trim_end_matches('/');
    let server = if server.is_empty() {
        "https://<中心平台服务地址>"
    } else {
        server
    };
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "WistCenter 平台服务接口",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "面向 Atlas / ingest 等平台内部服务的接口（路径前缀 /api/v1/open/atlas/**）；随开放面 listener 暴露，配了 server.internal_addr 时走独立内网 listener。第一阶段鉴权复用 admin / api bearer 令牌。"
        },
        "servers": [{ "url": server, "description": "中心平台服务面监听地址" }],
        "security": bearer_security(),
        "paths": {
            "/api/v1/version": {
                "get": {
                    "summary": "中心版本",
                    "description": "公开接口，未登录也要答。",
                    "tags": ["meta"],
                    "security": [],
                    "responses": {
                        "200": object_response("中心版本信息")
                    }
                }
            },
            "/api/v1/open/atlas/snapshots/{kind}": {
                "put": {
                    "summary": "写入 Atlas 数据快照",
                    "description": "Atlas 推送服务按 tenant + kind 写入原始快照字节；中心不解析业务语义，按 sha256 幂等、原子落盘。单次请求体上限 16MiB。",
                    "tags": ["atlas"],
                    "parameters": [
                        path_param("kind", "快照类型（由 Atlas 推送服务定义）"),
                        query_param("tenant", true, "租户 / 客户 id（cust_id）"),
                        header_param("Content-Type", false, "快照内容类型（原样记录并回传）")
                    ],
                    "requestBody": {
                        "required": true,
                        "description": "不透明快照字节（上限 16MiB）",
                        "content": {
                            "application/octet-stream": { "schema": { "type": "string", "format": "binary" } }
                        }
                    },
                    "responses": {
                        "200": object_response("写入结果（tenant / kind / sha256 / bytes / changed）"),
                        "400": error_response("tenant / kind 非法或请求体为空"),
                        "401": error_response("缺少或无效的 Bearer 令牌"),
                        "403": error_response("令牌角色不足（需要 admin 或 api）"),
                        "413": error_response("请求体超过 16MiB 上限"),
                        "500": error_response("落盘失败")
                    }
                },
                "get": {
                    "summary": "读取 Atlas 数据快照",
                    "description": "按 tenant + kind 读回原始快照字节，返回 ETag；带 If-None-Match 且未变化时返回 304。",
                    "tags": ["atlas"],
                    "parameters": [
                        path_param("kind", "快照类型（由 Atlas 推送服务定义）"),
                        query_param("tenant", true, "租户 / 客户 id（cust_id）"),
                        header_param("If-None-Match", false, "上次读取的 ETag")
                    ],
                    "responses": {
                        "200": { "description": "快照字节（原样返回）", "headers": { "ETag": { "schema": { "type": "string" } } } },
                        "304": { "description": "ETag 未变化" },
                        "400": error_response("tenant / kind 非法"),
                        "401": error_response("缺少或无效的 Bearer 令牌"),
                        "403": error_response("令牌角色不足（需要 admin 或 api）"),
                        "404": error_response("没有该快照")
                    }
                }
            }
        },
        "components": {
            "securitySchemes": {
                "bearer": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "admin 或 api 角色令牌（第一阶段复用管理 / 开放凭据）"
                }
            },
            "schemas": {
                "ErrorEnvelope": {
                    "type": "object",
                    "properties": {
                        "error": {
                            "type": "object",
                            "properties": {
                                "code": { "type": "string" },
                                "message": { "type": "string" },
                                "retryable": { "type": "boolean" },
                                "severity": { "type": "string" },
                                "fields": { "type": ["object", "null"] }
                            }
                        }
                    }
                }
            }
        }
    })
}

/// 把 OpenAPI 文档压成给 AI 读的紧凑 Markdown（与 OpenAPI 同源，不维护第二份路径表）。
pub(super) fn render_llms_txt(
    title: &str,
    description: &str,
    base_url: Option<&str>,
    auth_label: &str,
    document: &Value,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("# {title}\n\n"));
    out.push_str(description.trim());
    out.push_str("\n\n");
    out.push_str(&format!(
        "- Base URL: {}\n",
        base_url
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("<未配置>")
    ));
    out.push_str(&format!("- 鉴权: {auth_label}\n"));
    out.push_str("- 规格: 同目录 `openapi.json`（OpenAPI 3.1）\n\n");
    out.push_str("## 接口\n\n");
    push_llms_operations(&mut out, document);
    out
}

/// 公开的 AI 阅读文档：汇总全部接口面（客户侧 / 平台服务面 / 第三方开放面），无需令牌。
pub(super) fn public_llms_txt(state: &ApiState) -> String {
    let gateway_base = gateway_base_url(state);
    let internal_base = internal_base_url(state);
    let open_base = state
        .config
        .open_public_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let gateway_doc = gateway_openapi_document(&gateway_base);
    let internal_doc = internal_openapi_document(internal_base.as_deref().unwrap_or(""));
    let open_doc = openapi_document(open_base);

    let mut out = String::new();
    out.push_str("# WistCenter 接口总览（AI 阅读）\n\n");
    out.push_str(
        "本文件汇总 WistCenter 全部接口面，供 AI / 工具直接阅读；公开访问，无需令牌。\n\n",
    );
    out.push_str("- 本文档: `GET /api/v1/interfaces/llms.txt`（公开，无需令牌）\n\n");
    push_face_llms(
        &mut out,
        "客户侧接口（gateway）",
        "面向 wist-gateway / wist-gwlinkd 的网关面接口。",
        Some(&gateway_base),
        GATEWAY_AUTH_LABEL,
        &gateway_doc,
    );
    push_face_llms(
        &mut out,
        "平台服务面（internal）",
        "面向 Atlas / ingest 等平台内部服务；路径前缀 /api/v1/open/atlas/**，随开放面 listener 暴露（或独立 server.internal_addr）。",
        internal_base.as_deref(),
        INTERNAL_AUTH_LABEL,
        &internal_doc,
    );
    push_face_llms(
        &mut out,
        "第三方开放面（open）",
        "面向第三方的调查 API；平台服务路由同在 `/api/v1/open/atlas/**`。",
        open_base,
        OPEN_AUTH_LABEL,
        &open_doc,
    );
    out
}

/// 公开的 OpenAPI 3.1 汇总文档：合并全部接口面，无需令牌。
///
/// 每个路径用 path-level `servers` 标注所属接口面的 Base URL；原文档的顶层 `security`
/// 会下推到每个操作（未显式写 `security` 的），避免合并后继承语义串面。
pub(super) fn public_openapi_document(state: &ApiState) -> Value {
    let gateway_base = gateway_base_url(state);
    let internal_base =
        internal_base_url(state).unwrap_or_else(|| "https://<中心平台服务地址>".to_string());
    let open_base = state
        .config
        .open_public_url
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("https://<开放面地址>")
        .to_string();

    let faces = [
        (
            "gateway",
            "客户侧接口（gateway）",
            gateway_base.clone(),
            gateway_openapi_document(&gateway_base),
        ),
        (
            "internal",
            "平台服务面（internal）",
            internal_base.clone(),
            internal_openapi_document(&internal_base),
        ),
        (
            "open",
            "第三方开放面（open）",
            open_base.clone(),
            openapi_document(Some(&open_base)),
        ),
    ];

    let mut paths = serde_json::Map::new();
    let mut security_schemes = serde_json::Map::new();
    let mut schemas = serde_json::Map::new();
    let mut servers = Vec::new();

    for (id, label, base, doc) in faces {
        servers.push(json!({ "url": base, "description": label }));
        let doc_security = doc.get("security").cloned();
        if let Some(face_paths) = doc.get("paths").and_then(Value::as_object) {
            for (path, raw_item) in face_paths {
                let Some(item_obj) = raw_item.as_object() else {
                    continue;
                };
                let entry = paths.entry(path.clone()).or_insert_with(|| {
                    let mut item = serde_json::Map::new();
                    item.insert(
                        "servers".into(),
                        json!([{ "url": base, "description": label }]),
                    );
                    item.insert("x-wist-face".into(), json!(id));
                    Value::Object(item)
                });
                let Some(target) = entry.as_object_mut() else {
                    continue;
                };
                for (method, operation) in item_obj {
                    if method == "servers" || method == "parameters" || method == "$ref" {
                        continue;
                    }
                    if target.contains_key(method) {
                        continue;
                    }
                    let mut op = operation.clone();
                    if let Some(op_obj) = op.as_object_mut()
                        && !op_obj.contains_key("security")
                        && let Some(security) = &doc_security
                    {
                        op_obj.insert("security".into(), security.clone());
                    }
                    target.insert(method.clone(), op);
                }
            }
        }
        if let Some(components) = doc.get("components").and_then(Value::as_object) {
            if let Some(schemes) = components.get("securitySchemes").and_then(Value::as_object) {
                for (name, scheme) in schemes {
                    security_schemes
                        .entry(name.clone())
                        .or_insert_with(|| scheme.clone());
                }
            }
            if let Some(face_schemas) = components.get("schemas").and_then(Value::as_object) {
                for (name, schema) in face_schemas {
                    schemas
                        .entry(name.clone())
                        .or_insert_with(|| schema.clone());
                }
            }
        }
    }
    if let Some(bearer) = security_schemes
        .get_mut("bearer")
        .and_then(Value::as_object_mut)
    {
        bearer.insert(
            "bearerFormat".into(),
            json!(
                "平台服务面：admin 或 api 角色令牌；开放面：wist-cred 签发的 wcr_…（需 api 角色）"
            ),
        );
    }

    let mut components = serde_json::Map::new();
    components.insert("securitySchemes".into(), Value::Object(security_schemes));
    components.insert("schemas".into(), Value::Object(schemas));

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "WistCenter 接口总览（AI 阅读）",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "汇总 WistCenter 全部接口面（客户侧 / 平台服务面 / 第三方开放面）的 OpenAPI 3.1 文档，公开访问，无需令牌。每个路径用 path-level servers 标明所属接口面的 Base URL；鉴权方式见 securitySchemes。"
        },
        "servers": servers,
        "paths": Value::Object(paths),
        "components": Value::Object(components),
    })
}

fn push_face_llms(
    out: &mut String,
    title: &str,
    description: &str,
    base_url: Option<&str>,
    auth_label: &str,
    document: &Value,
) {
    out.push_str(&format!("## {title}\n\n{description}\n\n"));
    out.push_str(&format!(
        "- Base URL: {}\n",
        base_url
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("<未配置>")
    ));
    out.push_str(&format!("- 鉴权: {auth_label}\n\n"));
    push_llms_operations(out, document);
}

fn push_llms_operations(out: &mut String, document: &Value) {
    let Some(paths) = document.get("paths").and_then(Value::as_object) else {
        return;
    };
    let mut path_keys: Vec<&String> = paths.keys().collect();
    path_keys.sort();
    for path in path_keys {
        let Some(item) = paths.get(path).and_then(Value::as_object) else {
            continue;
        };
        for method in ["get", "post", "put", "patch", "delete"] {
            let Some(operation) = item.get(method) else {
                continue;
            };
            let summary = operation
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("");
            out.push_str(&format!("### {} {}\n", method.to_uppercase(), path));
            if !summary.is_empty() {
                out.push_str(&format!("{summary}\n"));
            }
            if let Some(desc) = operation.get("description").and_then(Value::as_str)
                && !desc.trim().is_empty()
            {
                out.push_str(&format!("{}\n", desc.trim()));
            }
            let no_auth = operation
                .get("security")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty);
            if no_auth {
                out.push_str("- 鉴权: 无需鉴权\n");
            }
            if let Some(parameters) = operation.get("parameters").and_then(Value::as_array) {
                out.push_str("- 参数:\n");
                for parameter in parameters {
                    let name = parameter.get("name").and_then(Value::as_str).unwrap_or("?");
                    let location = parameter.get("in").and_then(Value::as_str).unwrap_or("?");
                    let required = parameter
                        .get("required")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let desc = parameter
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    out.push_str(&format!(
                        "  - `{name}` ({location}, {}){} \n",
                        if required { "必填" } else { "可选" },
                        if desc.is_empty() {
                            String::new()
                        } else {
                            format!(": {desc}")
                        }
                    ));
                }
            }
            if let Some(body) = operation.get("requestBody") {
                let required = body
                    .get("required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let media = body
                    .get("content")
                    .and_then(Value::as_object)
                    .and_then(|content| content.keys().next().cloned());
                let desc = body
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                out.push_str(&format!(
                    "- 请求体: {}{}{}\n",
                    media.unwrap_or_else(|| "application/json".to_string()),
                    if required {
                        "（必填）"
                    } else {
                        "（可选）"
                    },
                    if desc.is_empty() {
                        String::new()
                    } else {
                        format!(" — {desc}")
                    }
                ));
            }
            if let Some(responses) = operation.get("responses").and_then(Value::as_object) {
                out.push_str("- 响应:\n");
                for (status, response) in responses {
                    let desc = response
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    out.push_str(&format!("  - {status}: {desc}\n"));
                }
            }
            out.push('\n');
        }
    }
}

fn gateway_base_url(state: &ApiState) -> String {
    let value = state.config.public_url.trim().trim_end_matches('/');
    if value.is_empty() {
        "https://<中心公网地址>".to_string()
    } else {
        value.to_string()
    }
}

fn internal_base_url(state: &ApiState) -> Option<String> {
    if let Some(addr) = state
        .config
        .internal_addr
        .as_deref()
        .map(str::trim)
        .filter(|addr| !addr.is_empty())
    {
        let scheme =
            if state.config.server_cert_path.is_some() && state.config.server_key_path.is_some() {
                "https"
            } else {
                "http"
            };
        return Some(format!("{scheme}://{}", loopback_host_port(addr)));
    }
    // 未拆独立 internal listener 时，平台服务路由随开放面 listener 暴露。
    state
        .config
        .open_public_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
        .map(|url| url.trim_end_matches('/').to_string())
}

fn internal_listen_scheme(state: &ApiState) -> &'static str {
    if state.config.server_cert_path.is_some() && state.config.server_key_path.is_some() {
        "https"
    } else {
        "http"
    }
}

#[allow(clippy::result_large_err)]
fn require_admin(
    state: &ApiState,
    client: PeerConnectInfo,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let client_key = rate_limit::client_key(client);
    require_admin_bearer(state, headers, &client_key)
}

/// `GET /api/v1/admin/interfaces/gateway/openapi.json`
pub async fn admin_gateway_openapi(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require_admin(&state, client, &headers) {
        return response;
    }
    Json(gateway_openapi_document(&gateway_base_url(&state))).into_response()
}

/// `GET /api/v1/admin/interfaces/gateway/llms.txt`
pub async fn admin_gateway_llms(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require_admin(&state, client, &headers) {
        return response;
    }
    let base_url = gateway_base_url(&state);
    let document = gateway_openapi_document(&base_url);
    let text = render_llms_txt(
        "WistCenter 客户侧接口（gateway / gwlinkd）",
        "面向 wist-gateway / wist-gwlinkd 的网关面接口。默认 mTLS 客户端证书（CA-G）；初始化与脚本接口使用一次性接入券或无需鉴权。",
        Some(&base_url),
        GATEWAY_AUTH_LABEL,
        &document,
    );
    text_plain_response(text)
}

/// `GET /api/v1/admin/interfaces/internal/openapi.json`
pub async fn admin_internal_openapi(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require_admin(&state, client, &headers) {
        return response;
    }
    let base_url = internal_base_url(&state);
    Json(internal_openapi_document(base_url.as_deref().unwrap_or(""))).into_response()
}

/// `GET /api/v1/interfaces/openapi.json`（公开，无需令牌）。
pub async fn public_openapi(State(state): State<ApiState>) -> Response {
    Json(public_openapi_document(&state)).into_response()
}

/// `GET /api/v1/interfaces/llms.txt`（公开，无需令牌）。
pub async fn public_llms(State(state): State<ApiState>) -> Response {
    text_plain_response(public_llms_txt(&state))
}

/// `GET /api/v1/admin/interfaces/internal/llms.txt`
pub async fn admin_internal_llms(
    State(state): State<ApiState>,
    client: PeerConnectInfo,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = require_admin(&state, client, &headers) {
        return response;
    }
    let base_url = internal_base_url(&state);
    let document = internal_openapi_document(base_url.as_deref().unwrap_or(""));
    let text = render_llms_txt(
        "WistCenter 平台服务接口",
        "面向 Atlas / ingest 等平台内部服务的接口（/api/v1/open/atlas/**）；默认随开放面 listener 暴露，配了 server.internal_addr 时走独立内网 listener。第一阶段复用 admin / api bearer 令牌。",
        base_url.as_deref(),
        INTERNAL_AUTH_LABEL,
        &document,
    );
    text_plain_response(text)
}

fn text_plain_response(text: String) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(text))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// 控制台「接口可用性」页的接口面：客户侧接口 / 平台侧接口（internal + open）。
pub(super) async fn build_groups(
    state: &ApiState,
    checked_at_ms: i64,
    open_interfaces: Vec<Value>,
    open_enabled: bool,
) -> Vec<Value> {
    let gateway_addr = state.config.listen_addr.clone();
    let gateway_probes = probe_gateway_face(state, &gateway_addr, checked_at_ms).await;
    let gateway_base = gateway_base_url(state);
    let gateway_doc = gateway_openapi_document(&gateway_base);

    let internal_addr = state.config.internal_addr.clone();
    let internal_base = internal_base_url(state);
    // 未拆独立 internal listener 时，平台服务路由随开放面 listener 暴露：探活也跟着开放面地址走，
    // 不要让「平台服务面」在页面上被误读成未启用。
    let internal_probe_addr = internal_addr
        .clone()
        .or_else(|| state.config.open_addr.clone());
    let internal_probes = match internal_probe_addr.as_deref() {
        Some(addr) => probe_internal_face(state, addr, checked_at_ms).await,
        None => Vec::new(),
    };
    let internal_enabled = internal_addr.is_some() || open_enabled;
    let internal_doc = internal_openapi_document(internal_base.as_deref().unwrap_or(""));

    let open_base = state.config.open_public_url.clone();
    let open_doc = openapi_document(open_base.as_deref());

    vec![
        json!({
            "id": "gateway",
            "label": "客户侧接口",
            "description": "wist-gateway / wist-gwlinkd 调用的网关面（/api/v1/gateway/**），mTLS（CA-G）。",
            "prefix": "/api/v1/gateway",
            "enabled": true,
            "listen_addr": gateway_addr,
            "base_url": gateway_base,
            "auth": {
                "scheme": "mtls",
                "label": GATEWAY_AUTH_LABEL,
                "cert_var": "GATEWAY_CLIENT_CERT",
                "key_var": "GATEWAY_CLIENT_KEY"
            },
            "credentials_enabled": state.config.credentials.enabled,
            "checked_at_ms": checked_at_ms,
            "interfaces": gateway_probes,
            "openapi": gateway_doc,
            "openapi_url": "/api/v1/admin/interfaces/gateway/openapi.json",
            "llms_txt_url": "/api/v1/admin/interfaces/gateway/llms.txt",
        }),
        json!({
            "id": "internal",
            "label": "平台服务面",
            "description": "Atlas / ingest 等平台内部服务调用的接口（/api/v1/open/atlas/**）；默认随开放面 listener 暴露，配了 server.internal_addr 时独立内网 listener。",
            "prefix": "/api/v1/open/atlas",
            "enabled": internal_enabled,
            "listen_addr": internal_addr,
            "base_url": internal_base,
            "auth": {
                "scheme": "bearer",
                "label": INTERNAL_AUTH_LABEL,
                "token_var": "CENTER_TOKEN",
                "required_role": "admin / api"
            },
            "credentials_enabled": state.config.credentials.enabled,
            "checked_at_ms": checked_at_ms,
            "interfaces": internal_probes,
            "openapi": internal_doc,
            "openapi_url": "/api/v1/admin/interfaces/internal/openapi.json",
            "llms_txt_url": "/api/v1/admin/interfaces/internal/llms.txt",
        }),
        json!({
            "id": "open",
            "label": "第三方开放面",
            "description": "第三方调查 API（/api/v1/open/**，含平台服务路由 /api/v1/open/atlas/**），wist-cred Bearer 令牌（api 角色）。",
            "prefix": "/api/v1/open",
            "enabled": open_enabled,
            "listen_addr": state.config.open_addr,
            "base_url": open_base,
            "auth": {
                "scheme": "bearer",
                "label": OPEN_AUTH_LABEL,
                "token_var": "WCR_TOKEN",
                "required_role": "api"
            },
            "required_role": "api",
            "credentials_enabled": state.config.credentials.enabled,
            "checked_at_ms": checked_at_ms,
            "interfaces": open_interfaces,
            "openapi": open_doc,
            "openapi_url": "/api/v1/open/openapi.json",
            "llms_txt_url": null,
        }),
    ]
}

struct ProbeOutcome {
    status: &'static str,
    latency_ms: Option<u64>,
    detail: String,
}

async fn probe_http(client: &reqwest::Client, url: &str, accepted: &[u16]) -> ProbeOutcome {
    let started = Instant::now();
    let response = match client.get(url).send().await {
        Ok(response) => response,
        Err(err) => {
            return ProbeOutcome {
                status: "unavailable",
                latency_ms: None,
                detail: format!("request failed: {err}"),
            };
        }
    };
    let latency = started.elapsed().as_millis() as u64;
    let status = response.status().as_u16();
    let code = error_code(response).await;
    let detail = match code {
        Some(code) => format!("HTTP {status} · {code}"),
        None => format!("HTTP {status}"),
    };
    if accepted.contains(&status) {
        ProbeOutcome {
            status: "ok",
            latency_ms: Some(latency),
            detail,
        }
    } else {
        ProbeOutcome {
            status: "unavailable",
            latency_ms: Some(latency),
            detail,
        }
    }
}

async fn error_code(response: reqwest::Response) -> Option<String> {
    let body: Value = response.json().await.ok()?;
    body.get("error")?.get("code")?.as_str().map(str::to_string)
}

fn probe_entry(
    id: &str,
    label: &str,
    covers: &str,
    url: String,
    outcome: ProbeOutcome,
    checked_at_ms: i64,
) -> Value {
    json!({
        "id": id,
        "label": label,
        "covers": covers,
        "url": url,
        "status": outcome.status,
        "latency_ms": outcome.latency_ms,
        "detail": outcome.detail,
        "checked_at_ms": checked_at_ms,
    })
}

async fn probe_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .timeout(PROBE_TIMEOUT)
        .build()
        .map_err(|err| err.to_string())
}

async fn probe_gateway_face(state: &ApiState, addr: &str, checked_at_ms: i64) -> Vec<Value> {
    let scheme = internal_listen_scheme(state);
    let base = format!("{scheme}://{}", loopback_host_port(addr.trim()));
    let version_url = format!("{base}/api/v1/version");
    let route_url = format!("{base}/api/v1/gateway/commands?gateway_id=probe");
    let client = match probe_client().await {
        Ok(client) => client,
        Err(err) => {
            return vec![probe_entry(
                "gateway_listener",
                "客户侧 listener",
                "监听 / 路由前缀 / TLS 握手",
                version_url,
                ProbeOutcome {
                    status: "unavailable",
                    latency_ms: None,
                    detail: format!("probe client: {err}"),
                },
                checked_at_ms,
            )];
        }
    };
    let (version, route) = tokio::join!(
        probe_http(&client, &version_url, &[200]),
        probe_http(&client, &route_url, &[401, 403]),
    );
    vec![
        probe_entry(
            "gateway_listener",
            "客户侧 listener",
            "监听 / 路由前缀 / TLS 握手",
            version_url,
            version,
            checked_at_ms,
        ),
        probe_entry(
            "gateway_routes",
            "网关路由与 mTLS 闸门",
            "路由挂载 / 客户端证书必填",
            route_url,
            route,
            checked_at_ms,
        ),
    ]
}

async fn probe_internal_face(state: &ApiState, addr: &str, checked_at_ms: i64) -> Vec<Value> {
    let scheme = internal_listen_scheme(state);
    let base = format!("{scheme}://{}", loopback_host_port(addr.trim()));
    let version_url = format!("{base}/api/v1/version");
    let route_url = format!("{base}/api/v1/open/atlas/snapshots/probe?tenant=probe");
    let client = match probe_client().await {
        Ok(client) => client,
        Err(err) => {
            return vec![probe_entry(
                "internal_listener",
                "平台服务 listener",
                "监听 / 路由前缀 / TLS 握手",
                version_url,
                ProbeOutcome {
                    status: "unavailable",
                    latency_ms: None,
                    detail: format!("probe client: {err}"),
                },
                checked_at_ms,
            )];
        }
    };
    let (version, route) = tokio::join!(
        probe_http(&client, &version_url, &[200]),
        probe_http(&client, &route_url, &[401, 403, 404]),
    );
    vec![
        probe_entry(
            "internal_listener",
            "平台服务 listener",
            "监听 / 路由前缀 / TLS 握手",
            version_url,
            version,
            checked_at_ms,
        ),
        probe_entry(
            "internal_routes",
            "平台服务路由与鉴权闸门",
            "路由挂载 / Bearer 鉴权",
            route_url,
            route,
            checked_at_ms,
        ),
    ]
}
