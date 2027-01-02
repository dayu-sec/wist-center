# 更新日志

本文件记录 `wist-center` 的所有重要变更。格式遵循 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)，
版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

> 说明：0.4.0 之前未单独维护本文件；自 0.4.0 起记录。

## [0.73.0-beta] - 2027-01-02

与 `0.73.0-alpha` 内容相同，推进到 beta 通道（代码与制品内容无变化）。

## [0.73.0-alpha] - 2027-01-02

### 新增

- 暴露面调查经「指令」页下发时，**派发回执**带 `light_probe` 摘要（与 Agent 详情「调查」同口径：
  签给了哪些灯塔、端口来源、有效期；未签发时带跳因），不必再去「探测授权」页才知道有没有签到。

### 变更

- 通用 `/api/v1/admin/commands` 建带 `agent_id` 的指令时，先按目标网关核对 Agent 是否已上报：
  中心没见过的 Agent 直接 404 `agent_not_found`（与 Agent 详情专用入口同口径），不再等网关回执。
  幂等重放命中已有指令时不重复校验。

## [0.72.0-alpha] - 2027-01-02

### 变更

- 网关上报 Agent 状态（`POST /api/v1/gateway/agents/status`）改为按**全量注册表**同步：
  先 upsert 本次上报，再清理该网关下本次未出现的行（网关侧已删除 / 吊销的 Agent 不再
  残留在中心 Agent 清单里）。其它网关的 Agent 不受影响；全量上报为空时清空该网关残行。

## [0.71.0-alpha] - 2027-01-02

### 新增

- 指令资源新增种类 `gateway.agent-fact-refresh`（R0，无需显式下发）：让指定 Agent 立即重采
  事实并上送一帧发现快照（DSNAP）。payload 只接受 `agent_id`；wire kind `fact-refresh-agent`
  经 `wist-gwlinkd` ≥ 0.38.0 环回网关 `POST /api/v1/gateway/agents/{agent_id}/fact-refresh`
  （复用 agentd 既有的 `refresh_facts`），`command_id` 由中心铸并透传。
- 管理面新增单 Agent 下发入口
  `POST /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/fact-refresh`。
- 轮换/生成网关接入券（`POST /api/v1/admin/gateways/{gateway_id}/link-token`）新增可选
  `mode`（`self` / `platform`，缺省 `self`）：写入返回安装命令的 `&mode=` 参数，
  与 `install-all` 的部署模式同口径；非法值回 400 且不签发新券。
- `GET /api/v1/gateway/install-all` 的 OpenAPI 参数清单补 `mode`。

### 升级注意

- 「发现快照（立即重采）」需要 `wist-gwlinkd ≥ 0.38.0-alpha` 与
  `wist-gateway ≥ 0.105.0-alpha`；旧 gwlinkd 会被中心的版本闸直接拒收并给出原因。

## [0.70.0-alpha] - 2026-12-30

### 新增

- Gateway 部署模式（`self` / `platform`）与平台 infra 发布支持：`[wparse_release.repos]`
  新增可选 `mode`，同一 `group` 可按模式分别配置自建 / 平台仓库；`wparse_release.git_proxy_base`
  用于生成安装脚本中的 Gateway 可拉取仓库地址。
- 网关全量安装支持 `mode`：`GET /api/v1/gateway/install-all?...&mode=platform|self`
  （缺省 `self`）将 `GATEWAY_MODE` 与对应 `WPARSE_PROJECT_INFRA_REPO` 写入部署工程现场值。
- 网关状态上报与运行态视图新增 `deployment_mode`：`gateways` 表新增列并持久化，
  状态接口返回该字段。
- 发布 `wparse-release` 时按 repo `mode` 匹配目标网关；未上报模式的老网关按自建（`self`）
  处理，不匹配时拒绝并返回 `wparse_release_mode_mismatch`。

### 升级注意

- 依赖 `wist-control` 0.29.1（含 `deployment_mode` 可选字段），与新版 `wist-gateway` /
  `wist-gwlinkd` 配合使用。

## [0.69.0-alpha] - 2026-12-29

### 新增

- 管理面新增 `POST /api/v1/admin/rollout-plans/cancel`：取消尚未终结（`draft` / `rolling`）的灰度发布计划
  （状态置 `canceled`，不再下发当前 / 后续阶段）；尚未下发的 `pending` 条目记为失败并写明原因，
  已终结计划取消回 409（`plan_not_cancelable`）。

## [0.68.0-alpha] - 2026-12-28

### 新增

- 新增 `GET /api/v1/gateway/lighthouse/external-addresses?lighthouse_id=<id>`：灯塔节点周期同步客户外部地址
  清单与扫描策略。`kind=internet` 返回所有有外部地址快照的客户（按 `[light]` 策略去重/截断），
  `kind=internal` 返回空清单；复用灯塔节点 mTLS 认证与节点归属校验，并补全 OpenAPI 说明。

## [0.67.0-alpha] - 2026-12-28

### 新增

- 管理面新增 `GET /api/v1/admin/customers`：客户列表 + 每个客户的外部地址（来源合并网关-客户绑定与
  `atlas-snapshots/` 租户目录，返回解析后的地址、`received_at` / `observed_at`、warnings / errors）。
- 灯塔许可（`GET /api/v1/gateway/lighthouse/tasks`）对 `kind=internet` 灯塔携带客户外部地址
  `external_addresses` 与策略 `external_target_policy`（仅在有有效外部地址快照时下发；
  办公灯塔不写、无快照时两个字段都省略，旧 light 的 `deny_unknown_fields` 不受影响）。
  下发前按 `[light]` 策略去重合并并截断（地址数 / 每地址端口提示数）。
- 管理面灯塔任务视图新增 `external_addresses_count` / `external_addresses_truncated`（不含地址内容）。
- `lighthouse_tasks` 新增持久化列 `external_addresses` / `external_target_policy` /
  `external_addresses_truncated`（启动幂等 `ALTER TABLE`，旧任务默认空）。

## [0.66.0-alpha] - 2026-12-28

### 新增

- 管理面新增 `GET /api/v1/admin/external-addresses?tenant=<cust_id>`：读取并解析 Atlas 推来的客户外部
  地址快照（`wist.external_addresses/v1`），返回 `received_at` / `observed_at` / `addresses` /
  `warnings` / `errors`；快照缺失、坏 JSON、schema 不符降级为空列表 + 提示，不 500。
- `[light]` 新增外部扫描策略配置口：`external_scan_ttl_seconds`（3600）、`external_max_addresses`
  （16）、`external_max_ports_per_address`（64）、`external_max_targets`（256）、
  `external_port_scan_enabled`（true），带夹紧与默认值测试。

### 变更

- `wist-contracts` 依赖 0.23 → 0.26（新增客户外部地址快照 / 外部目标策略类型）；
  调查题面清单随之包含 `weak-passwords`。

## [0.65.0-alpha] - 2026-12-28

### 修复

- 互联网灯塔（`kind = "internet"`）忽略灯塔侧网段：注册时丢弃 `network` 并覆盖清掉历史脏值，
  管理面节点视图与调查命令 `lighthouses[]` 只对 `internal` 灯塔输出 `network`。
  避免云主机 VPC 私网被展示成 `internet（灯塔侧 10.168.0.0/24 → 本机 …）`。

## [0.64.0-alpha] - 2026-12-28

### 新增

- 灯塔节点支持可选网段 `network`（CIDR）：注册接口校验并存储到 `lighthouse_nodes`
  （启动时幂等加列，既有库无需手工迁移）；管理面节点视图展示；发起暴露面调查时
  随 `lighthouses[]` 下发给 agentd，报告可显示「灯塔侧网段 → 本机观测源 IP」。
- 命令参数规范化同步接受并校验 `lighthouses[].network`；未上报网段的旧灯塔仍兼容。

## [0.63.0-alpha] - 2026-12-27

### 变更

- `[light].max_targets`（随测试许可拉取响应下发给灯塔的单任务端口上限）默认值由 16 提升到
  **256**，配置夹紧范围由 `1..=64` 同步为 `1..=256`；未配置时也是 256，可一次许可灯塔探测
  最多 256 个监听端口（灯塔本地 `probe.max_targets_per_task` 仍作为安全上限，取小为准）。

## [0.62.0-alpha] - 2026-12-27

### 新增

- 管理面 `GET /api/v1/admin/lighthouse/nodes`：列出已注册灯塔节点
  （`lighthouse_id` / `node_gateway_id` / `kind` / `endpoint` 等，不含 `ca_pem`），
  供管理台按 `node_gateway_id` 关联网关区分「网关 / 探灯」。

### 变更

- 「证书下发」只支持中心 CA-G 根（`center-ca-g`）：不再接受 / 不再派发中心服务端 CA
  （`center-ca-s`）计划；中心 TLS 信任锚仍随接入流程建立（改它走重新接入），不通过发布计划下发。

## [0.61.0-alpha] - 2026-12-27

### 新增

- 「证书下发」灰度计划：新增动作 `push-certificate`（`center-ca-g` 中心 CA-G 根 /
  `center-ca-s` 中心服务端 CA）。建计划时不要求 `target_version`，派发时（`GET /api/v1/gateway/upgrade-plan`）
  按证书类型取中心当前公开证书 PEM 写入 `GatewayUpgradePlan.certificate_pem`，并把证书 DER 指纹填入
  `to_version`（供 gwlinkd 落盘前核对）；不反查 release、不带 `artifact_url` / `artifact_sha256`。

## [0.60.0-alpha] - 2026-12-27

### 新增

- 灯塔实测改为运行态开关：新增 `GET/PUT /api/v1/admin/light/settings`（默认开启、热生效），
  关闭时 `exposure` 调查不再入队许可（回执 `reason=light_disabled`），灯塔拉取返回空任务。
- 办公灯塔（`gateways.light_enabled`，取自 gwlinkd 上报的 `X-Wist-Light-Enabled`）按网关
  运行态决定是否入队/拒绝拉取；移除 `[light].internet_gateways` 白名单与转发授权。

## [0.59.0-alpha] - 2026-12-27

### 新增

- 网关面新增 agent CA 中间证书签发：`POST /api/v1/gateway/agent-ca`（网关 mTLS 身份提交 CSR，
  中心 CA 签发带 `CA:TRUE pathLen:0`、`keyCertSign/cRLSign` 与 `URI:wist://gateway/<gateway_id>`
  的中间 CA 证书）与 `GET /api/v1/gateway/agent-ca/root`（返回中心网关客户端 CA 根证书），
  供共享互联网灯塔以中心 CA 为唯一信任锚验证 agent 身份。
- 灯塔探测许可新增 `gateway_id` 字段：签发时绑定网关身份，随 `/api/v1/gateway/lighthouse/tasks`
  下发并在管理面任务列表返回；`lighthouse_tasks` 表新增 `gateway_id` 列（幂等迁移）。

### 测试

- 新增 agent CA 中间证书签发测试（CA 约束、URI SAN、保留 CSR DN）与灯塔任务携带 `gateway_id` 断言。

## [0.58.0-alpha] - 2026-12-26

### 新增

- 弱口令字典下发计划：新增 rollout 动作 `push-weak-password-dictionary`（组件
  `wist-weak-passwords`）：目标必须带 `target_version`，中心按已发布的 release 记录派生
  `artifact_url` 与 `artifact_sha256` 随计划下发给 gwlinkd。
- 暴露面外部可达性实测（灯塔探测授权）：`exposure` 调查向本客户办公灯塔与共享互联网灯塔
  签发短期探测许可（绑定 `tenant/env/agent/lighthouse/vantage/kind/mode/有效期/取件号/端口上限`），
  并把灯塔列表（`lighthouse_id` / `vantage_id` / `kind` / `endpoint` / `probe_id` / `ca_pem`）
  与共用取件号随调查命令下发给目标 agent；端口由本次暴露面调查在 agent 本机发现，中心不预置、
  不挑选端口（请求体带 `probe` 字段按未知字段 422 拒绝）。
- 网关面：`POST /api/v1/gateway/lighthouse/nodes`（注册/更新灯塔节点，复用 gateway 节点 mTLS
  身份；互联网灯塔需 `[light].internet_gateways` allowlist；internal 节点绑定当前客户；
  `kind` 不可变）、`GET /api/v1/gateway/lighthouse/tasks`（拉取发给自己的未过期许可；
  internal 复核客户绑定并按租户过滤；响应带下发 `max_targets`）。
- 管理面：`GET /api/v1/admin/lighthouse/tasks`（只读授权列表，支持 tenant/lighthouse/agent/limit
  过滤；不返回 `probe_token`；保留过期历史）。
- `[light]` 配置段：`environment_id` / `task_ttl_seconds`（夹 1..=900） / `max_targets`（夹 1..=64） /
  `internet_gateways` / `allow_insecure_http`（开发开关，默认关闭：灯塔 endpoint 只收 `https://`）。

### 修复

- 调查下发命令的 `probe_token` / `lighthouses[]` 纳入契约校验（仅 `exposure`，字段长度与
  `ca_pem` 上限受限，逐项规范化只保留契约内字段）；非 `exposure` 题面带灯塔字段直接拒绝。

### 测试

- 新增灯塔节点注册 / 拉取租户隔离与 allowlist / admin 列表不含取件号 / 许可入队与命令内嵌
  lighthouse / `probe` 字段拒绝 / `[light]` 配置解析与 endpoint https-only 等测试。

## [0.57.0-alpha] - 2026-12-24

### 新增

- 集合定义表生成与刷新：中心按未归档网关列表生成维护码集合定义（集合 key / 展示名 / `gateway_id` 条目），
  启动时写一次并每 30 秒刷新；内容不变不重写，非法网关 ID 自动跳过并记录；
  `[credentials]` 新增 `secret_schema_path`（默认 `state/secret-schema.json`）；
- 内嵌 `wist-cred-peer` 经 mTLS 暴露 `GET /api/v1/internal/secret-schema` 供 cred 拉取，
  依赖升级到 `wist-cred-peer 0.9`；
- 网关控制台代理队列安全加固：请求租出即脱敏（维护码 / 请求体不再滞留共享存储）、
  响应读取即删行、长轮询顺带清理过期行；缺维护码错误补充期望集合名与网关 ID 提示。

### 测试

- 新增定义表生成 / 刷新幂等 / 非法网关 ID 过滤 / 归档过滤测试；
- 新增托管控制台出货码替换、代理客户端指纹、缺失维护码文案、上游 401 透传、
  上游传输错误映射与响应头白名单测试。

## [0.56.0-alpha] - 2026-12-24

### 新增

- 内嵌 `wist-cred-peer 0.8` 的安全资源存储：接收 cred 推送的密文信封，内存解密、密文落盘，
  重启重新解密；默认路径在 `credentials.json` 同目录（`state/secrets.json` / `state/secret.key`）；
- 网关代理维护码支持平台托管：请求未带 `x-wist-gateway-token` 时，按 `maintenance_secret_collection`
  （默认 `gateway-maintenance`）与 key=`gateway_id` 从内嵌 peer 的内存明文读取；请求头仍然优先；
- `[credentials]` 新增 `secrets_store_path` / `secrets_key_path` / `maintenance_secret_collection` 可选项。

## [0.55.0-alpha] - 2026-12-24

### 新增

- **中心级 Agent 总览接口** `GET /api/v1/admin/agents`：一次返回全部网关下 Agent 的**轻量摘要**
  （`agent_id` / `gateway_id` / `version` / `status` / `health` / `last_seen_at` / 机器身份），
  用于 agentd 版本统计与按 agentd_id / IP / 主机名检索详情页，不再按网关 N+1 查询；
  默认排除已归档网关下的 Agent（`?include_archived=true` 可全量返回）。

## [0.54.1-alpha] - 2026-12-23

### 修复

- **`galaxy-ops` 批量发布只要求两个 Linux musl 平台**：`x86_64-unknown-linux-musl` /
  `aarch64-unknown-linux-musl`；`galaxy-ops` 已不再发布 macOS 制品，中心不再因缺少
  `aarch64-apple-darwin` 拒绝整批录入。其他多平台组件仍保持三平台要求。

## [0.54.0-alpha] - 2026-12-23

**网关控制台代理（经 gwlinkd 出站长轮询）与共享代理队列。**

### 新增

- 管理面代理 `ANY /api/v1/admin/gateways/{gateway_id}/proxy/{*path}`：要求中心 admin 凭据 +
  `x-wist-gateway-token` 维护授权码（原样作为网关 Bearer）；路径/方法白名单只开放
  `/api/v1/admin/**` 与安装码 / 版本精确路径，拒绝 `..`、`%2F`、控制字符、`CONNECT`/`TRACE`
  及 `/api/v1/admin/maintenance-grants*`；归档网关返回 `409 gateway_archived`。
- 网关面（mTLS）：`GET /api/v1/gateway/proxy-requests`（长轮询租出）与
  `POST /api/v1/gateway/proxy-requests/{request_id}/result`（回填结果）；网关侧接口文档同步补充。
- 代理队列落共享 Store（`PgStore` 表 `gateway_proxy_requests` / `FileStore` 快照 `proxy_requests`），
  支持多实例与滚动发布；单网关上限 64 条 / 64MiB、全局 256MiB、60s TTL 清理。
- 新增错误码 `gateway_proxy_*`（路径/方法拒绝、缺维护码、请求不存在、超时、上游错误等）。

### 变更

- 代理响应统一 `Cache-Control: no-store`（含 4xx/5xx）并带 `x-wist-proxy-upstream: gateway`，
  便于前端区分中心会话失效与网关维护码失效；代理写入可信客户端指纹 `x-wist-proxy-client` 供网关分桶限流。
- 代理入队/租出/回填均在共享存储中校验网关归属（错网关回填返回 404），断连/超时由 guard 清理排队项；
  依赖新增 `base64`。

### 测试

- 代理队列：roundtrip、配额限制、TTL 过期清理、网关隔离与配额释放、全局字节预算、重复 id 冲突；
- handler 级：共享 Store 成功往返与 guard 清理、`no-store` / 归档 409 / 路径拒绝、
  gwlinkd 轮询与结果回填、重复回填 404；路径 / 方法白名单（含 `%2F`、`%2e%2e`、编码路径）与 schema 静态守卫。

## [0.53.0-alpha] - 2026-12-21

### 新增

- 新增 `[[credentials.trust_anchors]]` 配置（`file` / `hosts` / 可选 `id`）：
  把控制中心 CA 等证书公钥配置给 `wist-cred-peer`，由 cred 主动通过
  `GET /api/v1/internal/trust-anchors` 拉取（不再依赖人工上传）。
- 依赖升级：`wist-cred-peer 0.7`（信任证书导出端点与 `TrustAnchorFile`）。

## [0.52.0-alpha] - 2026-12-20

### 新增

- 接入 wist-cred 信任锚包（trust bundle）与 issuer keyset：
  - 签发公钥支持 Ed25519 与 ECDSA P-384（`ecdsa-p384-sha384:<hex>`）双格式，轮换期可同时信任多把；
  - 可选加载凭据目录下的 `trust-bundle-signing.pub` / `issuer-root.pub`，开启 trust-bundle / keyset 接收路由，
    bundle 落到凭据状态表同目录的 `trust-bundle.json`。
- 自签网关 CA（CA-G）密钥生成升级为 ECDSA P-384。

### 变更

- 依赖升级：`wist-auth 0.4` / `wist-cred-peer 0.6`（P-384 签发与 trust bundle 接收运行时）。

## [0.51.0-alpha] - 2026-12-20

### 变更

- 数据清单透传/持久化覆盖逐目标采集结果 `collection_targets`（D10），
  并删除旧 `collection_status` / `collection_detail` 字段。
- 依赖升级：`wist-control 0.27` / `wist-contracts 0.23`（采集结果对齐多字段模型）。

## [0.50.0-alpha] - 2026-12-18

### 新增

- 管理面三条迁出通道下发入口（中心铸号 → gwlinkd → 网关）：
  自检 `…/self-check`、限时观测 `…/watch-flows`、事实抽取 `…/facts/extract`。
- 开放面移除 `flow-watch` 题面（保留 6 个无参数 `EvidenceTable` 子集，不做兼容映射）；
  题面枚举与 `on_busy` 闭集从 `wist-contracts` 注册表派生。

### 变更

- 调查收敛到 7 个 `EvidenceTable` 题面；中心管理面支持 `logins` 参数并拒绝跨题参数；
  旧迁移题面给出迁移提示。
- `wire_for` 按题面 `params` 透传并校验参数；迁出通道 payload 校验与 `wist-contracts` 共用。
- 升级依赖 `wist-contracts` 到 0.20。

## [0.49.0-alpha] - 2026-12-18

### 新增

- 开放面「接口说明」自检与探活增强：
  - 对外 TLS 探活把站点 CA（`server.ca_cert`）加入信任锚，私有 CA 部署不再误报 `UnknownIssuer`。
  - 未拆独立 `server.internal_addr` 时，“平台服务面”探活回落开放面 listener 并标记为启用。
  - `POST /api/v1/admin/open-api/exe` 新增“Atlas 快照读口”检查（期望 200/404），`expect` 支持多状态码集合。

### 修复

- 知识库包发布镜像 `<来源>.sig`：预签名制品 URL 取 `.sig` 返回 403 时，回退到去掉 query/fragment
  的匿名同路径；单条与批量发布共用同一镜像入口。

## [0.48.3-alpha] - 2026-12-18

### 修复

- 开放面调查（`POST /api/v1/open/investigations`）提前校验 `flow-watch` 参数，`dry_run`
  与真实下发同口径：`duration_seconds` 限 `1..=1800`；`cidrs` 必须是合法 IPv4/IPv6 CIDR
  （显式前缀、主机位为 0、不重复、最多 64 项）；`ports` 限 `1..=65535` 且不重复（最多 64 项）；
  `ifname` 限 1..=15 字符、不得为 `auto`；非 `flow-watch` 题面不接受这些参数。
- OpenAPI 同步补齐 `flow-watch` 参数的约束说明（`maxItems` / `maxLength` / `pattern`）。

## [0.48.2-alpha] - 2026-12-17

### 修复

- 开放面 OpenAPI 补齐 `flow-watch` 新参数（`duration_seconds` / `cidrs` / `ports` /
  `ifname`）与题面枚举；文档与真实请求 struct 对齐。

## [0.48.1-alpha] - 2026-12-17

**修正：平台服务路由随原 OPEN listener 暴露，不再要求新增端口。**

### 变更

- `ListenerScope::Open` 放行 `/api/v1/open/atlas/**`：Atlas 快照接口默认复用现有
  `server.open_addr`（开放面 listener / 原 OPEN 端口），无需配置新的平台服务端口。
- `server.internal_addr` 保留为可选的独立内网 listener；未配置时平台服务文档与
  公开 AI 文档的 base URL 自动回落到 `server.open_public_url`。

## [0.48.0-alpha] - 2026-12-17

**调查新增限时流量观测题目 `flow-watch`（#68）。**

### 新增

- 管理中心调查下发与第三方开放面调查请求支持 `flow-watch` 参数：
  `duration_seconds` / `cidrs` / `ports` / `ifname`，并原样透传到网关 wire body。
- `GET /api/v1/open/capabilities` 与调查题面词表新增 `flow-watch`
  （Linux，限时内网流量观测）。

## [0.47.0-alpha] - 2026-12-17

**接口面补齐：平台服务面 / Atlas 数据快照 / 公开 AI 接口文档。**

### 新增

- 平台服务面独立内网 listener：`server.internal_addr`（`WARP_INSIGHT_CENTER_INTERNAL_ADDR`），
  只暴露 `/api/v1/open/atlas/**` + `/api/v1/version`，与网关面 / 管理面 / 开放面互斥。
- Atlas 数据快照：`PUT|GET /api/v1/open/atlas/snapshots/{kind}?tenant=<cust_id>`
  （admin / api Bearer；每个 tenant + kind 只保留最新一份，sha256 幂等、原子落盘、ETag / 304）；
  网关面 `GET /api/v1/gateway/atlas/snapshots/{kind}?gateway_id=<id>`（mTLS，租户取自网关绑定表）。
- 公开 AI 阅读端点（无需令牌）：`GET /api/v1/interfaces/openapi.json`（汇总客户侧 / 平台服务面 /
  第三方开放面 OpenAPI 3.1，path-level servers 标明各面基地址）与 `GET /api/v1/interfaces/llms.txt`
  （同源紧凑 Markdown）。
- 管理面接口规格端点：`GET /api/v1/admin/interfaces/{gateway,internal}/{openapi.json,llms.txt}`；
  `GET /api/v1/admin/open-api` 返回 `groups[]` 接口面分组与单面文档。

### 变更

- 平台服务路由统一挂 `/api/v1/open/atlas/**`；开放面 listener 通过 `ListenerScope::Open`
  显式排除该前缀，内部 / 开放两面共用前缀但路由互斥。
- 配置示例 `wist-center.toml` 与 README 补充 `server.internal_addr`、快照与接口文档说明。

## [0.46.0-alpha] - 2026-12-16

**调查支持排队，调用方可看到配额与在飞状态。**

### 新增

- 管理面与开放面发起调查支持 `on_busy`（`reject` / `queue`），并透传到网关。
- 调查状态查询透出网关回执里的 `quota`、`retry_after_seconds`、`in_flight`。
- 调查状态、开放面 Agent 列表与授权查询返回 `investigation_runtime`（在飞调查、等待容量与
  排队数、剩余配额）。

### 变更

- 升级 `wist-control` 到 0.26。

## [0.45.0-alpha] - 2026-12-16

**安装包来源：Hub 优先。**

### 新增

- `[packages.hub]`（`base_url` + `token`）：配置后 `/api/v1/admin/package-sources/latest`
  **优先**调 Hub 开放面 `GET /open/v1/components/{component}/downloads`，一次拿到最新版本与制品
  （`file` / `sha256` / `platform` / 下载地址）；Hub 失败或无可用包时回退 GitHub / COS。
  显式 `?source=hub` 不回退，失败返回 502 并带 Hub 错误码 / message。
- `POST /api/v1/admin/hub/resolve`（`{component, version?, target?}`）：按 wist-hub 查询指定版本（缺省最新），
  返回与 GitHub / COS 解析同形的 `{version, assets}`，供录入页「wist-hub」来源页签一键填充。
- `package-sources/latest` 新增 `target` 参数（`txc-cn` / `txc-hk` / `ali-cn` / `ali-hk` / `aws-cn` / `aws-hk`）；
  `GET /api/v1/admin/package-sources` 的 `hub` 对象返回支持的 `targets` 列表。
- 显式 `source=hub` 下组件 / 版本 / target 没有可用包时返回 200 空结果（`version: ""`、`assets: []`），
  不再报 502；调用页保持表单为空。
- Hub 返回版本与基准相同时（`up_to_date: true`）仍保留 `assets`（下载地址 / sha256），
  供录入页填入表单核对。
- 组件未配置在 `[[packages.sources]]` 时，只要配了 `[packages.hub]` 仍可直接从 Hub 探测；
  只有 Hub 一个来源且无数据时按空结果处理（不再 404）。
- `source` 参数新增 `hub`；缺省从「固定 GitHub 先」改为「只尝试已配置来源，顺序 Hub → GitHub → COS」
  （同时修复只有 COS 的组件不传 `source` 时报 400 的问题）。
- `GET /api/v1/admin/package-sources` 响应新增 `hub: { base_url }`（**不返回 token**）。
- `artifact_url` 使用 Hub 接口返回的下载地址（`packages[].url`，预签名对象存储地址），
  而非接口地址 `/open/v1/download/...`；该字段缺失时回落稳定下载入口。
- 发布下载 worker 仍支持 Hub 稳定下载链接（`/open/v1/download/...` 或 `/api/downloads/...`）：
  带 `Authorization: Bearer` 取件，302 后自动**去掉令牌**跟到对象存储。
- 知识库 `.sig` 旁文件 URL 拼后缀时保留 query（`<url>.sig` → 路径加 `.sig` 再拼 query）。

### 变更

- CI：发布镜像不再双推腾讯云 TCR，`release.yml` / `compose-manifest.yml` 只推送 ghcr.io。

### 配置

- `packages.hub.base_url` 填 Hub 控制台「接口清单」页的只读「调用基地址」（Hub `[open].public_base_url`）；
  也接受控制台入口 `.../api`（按管理面解析，token 需 admin 角色）。`base_url` 与 `token` 必须成对配置。

### 修复

- `[packages.hub]` 的 `base_url` / `token` / `ca_file` 支持 `${SEC_...}` 占位符展开
  （此前未加入 `expand_raw_env`，令牌会被当作字面量导致 Hub 401）。

## [0.44.0-alpha] - 2026-12-13

**开放面增强：Agent 发现、TLS 证书自检、写路径 dry_run。**

### 新增

- `GET /api/v1/open/agents?customer_id=&gateway_id=&limit=`：发现当前可见的 Agent
  （已归档网关不返回；`limit` 默认 200 / 上限 1000，`truncated` 标出截断）。
- `POST /api/v1/open/investigations?dry_run=true`：只做鉴权 / 幂等键 / 题面 / 寻址 /
  gwlinkd 版本校验，返回 `202 { dry_run: true, state: "validated", … }`，
  **不写命令、不入队**。能过 dry_run 的报文就是能真正下发的报文。
  ⚠ 旧中心会忽略未知查询参数并真的下发；调用方应先从 `/api/v1/open/openapi.json`
  确认 spec 里有 `dry_run` 再用。
- 控制台「接口状态」新增第三条探活「对外 TLS 证书」：按 `server.open_public_url` 的主机名做
  SNI、用系统信任链校验证书，并报告 subject / issuer / 到期时间；30 天内到期标「将到期」。
  对外地址是 `http://` 或 listener 未启用 TLS（TLS 在 LB 终止）时明确报出来。
- 控制台「执行自检」新增写路径 `dry_run`（期望 `202`）。当前自检项为 6 条：题面清单 /
  Agent 清单 / 按客户 + IP 查授权 / dry_run / 不存在的命令 / 不带令牌基线。

### 变更

- 三条探活并行发起（listener / 调查路由 / TLS），页面最多等单条超时，不再串行累加。

## [0.43.0-alpha] - 2026-12-10

**开放面的「执行」搬到中心：新增 `POST /api/v1/admin/open-api/exe`。**

### 新增

- `POST /api/v1/admin/open-api/exe`（admin token）：请求体**只有** `{ "token": "wcr_…" }`，
  中心拿它**回环**调开放面，把状态码 + 返回体回给控制台。
  为什么放在中心：开放面绑内网 IP + 独立端口（3104），员工电脑连不到；中心自己一定连得到本机 listener。
- 固定四条（调用方给不了 URL / 方法，所以它不是通用代理）：
  1. `GET /api/v1/open/capabilities`（期望 200）；
  2. `GET /api/v1/open/investigation-grants?customer_id=&host_ip=`（样机取库里第一台，没有就明确跳过）；
  3. `GET /api/v1/open/investigations/{不存在的 id}`（期望 404 —— 证明鉴权已过）；
  4. 不带令牌的基线 `GET /api/v1/open/capabilities`（期望 401 —— 证明鉴权闸在工作）。
- 令牌只进请求头，**不进日志、不回显**；返回体超 4 KB 截断并标 `truncated`；单条调用超时 2.5 s。

### 未变

- 开放面的鉴权、路由、CORS 都没动；这是**新增的管理面只读自检**，不改变第三方调用方式。

## [0.42.0-alpha] - 2026-12-10

**开放面只看角色，不再看 `resources`；顺手把浏览器直连的 CORS 打开。**

### 变更（开放面授权收口为角色）

- 开放面（`/api/v1/open/**`）**不再做对象级授权**：凭据带 `api` 角色即可访问全部客户 / 主机，
  令牌上的 `resources.agents` / `resources.gateways` 仍会传上来，但**不参与任何判定**。
  起因：现场按「角色 = 权限」发放令牌，角色对但 `resources` 为空 → 所有寻址类接口 403，
  表现为「令牌是对的却什么都调不了」。
- 错误码 `investigation_scope_denied` **不再返回**（词表里保留：消费方可能已按它写分支，
  历史日志里的老码也不能变成「不认识」）。
- `GET /api/v1/open/investigation-grants` 的 `denied` 字段**恒为 0**（字段保留，契约不破）。
- `GET /api/v1/open/investigations/{command_id}` 不按 `subject` / `resources` 收口：
  带 `api` 角色且知道 `command_id` 即可读（现场明确选「先全开放」，要恢复隔离只改这一处）。
- ⚠ **安全影响**：任何 `api` 令牌都能查 / 下发到**全部客户**的机器，唯一收口手段是不发 `api` 角色。
  另：现场凭据的 `subject` 目前全是 `default` —— 幂等键按 `subject` 分命名空间，
  **同 subject 的不同调用方用同一个 `Idempotency-Key` 会串号**，建议签发时按调用方给 subject。

### 新增（开放面 CORS）

- 开放面响应统一带 `Access-Control-Allow-Origin: *`；预检 `OPTIONS` 直接 `204`
  （不鉴权、不落 `405` 兜底），放行 `authorization, content-type, idempotency-key`。
  目的是让控制台「接口可用性」页能在浏览器里直接调接口。
  管理面 / 网关面**不带**这组头（有单测守着，401 也必须带 ACAO）。

## [0.41.0-alpha] - 2026-12-10

**开放面角色收敛为 `api`，对外地址可先行声明。**

### 变更（开放面角色改名）

- 开放面（第三方调查 API）要求的角色从 `investigation:run` 改为 **`api`**：`server.open_addr`
  的启动校验、请求期角色闸、`GET /api/v1/admin/open-api` 的 `required_role`、OpenAPI 文档里
  的 403 说明都按新名走。
- **兼容期保留旧名**：`known_roles` / 凭据里带 `investigation:run` 仍然放行 —— 已接入现场的
  `cred.toml` 不改也能继续用，下个大版本再删。
- `credentials.known_roles` 默认值从 `["admin","read","investigation:run"]` 收敛为
  **`["admin","api"]`**：`read` 不再是默认角色（谁能进管理面由 `admin_roles` 决定）。
- 线上错误码 `investigation_role_required` **保持不变**（消费方硬编码），语义仍是
  「没带开放面角色」。

### 变更（开放面对外地址）

- `server.open_public_url` 不再要求 `server.open_addr` 同时存在：**地址可以先行声明**
  （接口清单的 `servers`、控制台 curl 示例、给第三方的文档都要它），listener 是否真起仍由
  `open_addr` 决定。原先两者同生同死，导致「面还没开」时控制台只能显示占位符。
  地址格式仍校验（必须 `http://` / `https://`）。

## [0.40.0-alpha] - 2026-12-06

### 新增（审批终端包下发）

- 发布通道新增计划动作 `push-approver-package`：中心把 `wist-approve` 的**三个平台**制品
  （全平台清单 + 摘要）随计划下发给网关，由 `wist-gwlinkd` 取包并环回交付网关的
  「审批终端安装包」管理；审批人之后从网关下载。
- 计划 spec 校验放行该动作；`GET /api/v1/gateway/upgrade-plan` 为该动作带 `artifacts`
  全平台清单（与 `push-agent-package` 同口径）。
- 升级 `wist-control` 到 0.25.1（共享动作常量）。

### 测试

- 新增 `push-approver-package` 计划解析用例（三平台、摘要、组件、版本）与目标版本必填校验；
  网关执行动作清单补入新动作。

## [0.39.0-alpha] - 2026-12-06

### 新增

- **制品发布支持 `wist-approve`**：与 `wist-agentd` 同口径，一次录入三平台
  （macOS-ARM / Linux x86_64 musl / Linux ARM64 musl）；录入后由中心镜像并提供下载
  `GET /api/v1/releases/artifact/wist-approve/<version>/<file>`，供各网关的
  「审批终端安装包」按平台取件。
- 批量录入对 `wist-approve` 强制三平台齐备；缺失时整体拒绝并点名缺的平台。

### 变更

- 发布（release）工作流新增 **测试闸门**：tag 推送先跑 `cargo fmt --check` /
  `cargo build --release --all` / `cargo test --release --all`，通过后才构建 tarball 与镜像。

### 测试

- 新增 `wist-approve` 端到端用例：三平台录入、包内 `compat.json` 读取（上游是网关，不阻断
  中心侧发布）、制品下载字节一致；补充多平台组件清单单测。

## [0.38.0-alpha] - 2026-12-02

### 新增

- **网关实例「隔离」**（`POST /api/v1/admin/gateways/{gateway_id}/quarantine`，body
  `{ "quarantined": true|false, "reason"?: string }`）：隔离 = 中心不再向它发起任何下发 ——
  发布计划目标（建计划 / 重派，`409 gateway_quarantined`）、命令派发与单机动作
  （重启 / 体检 / 刷新 / 调查 / wparse 发布）、绑定客户都拒；网关拉计划一律当"没有计划"、
  轮询命令返回 `204`。状态上报与只读查询照常。**对在线网关同样合法**，且**不会**因重连自动解除。
- 隔离时把进行中计划里它尚未下发的 `pending` 条目标成 `failed`（`detail` 写明"已隔离"）——
  不收尾的话当前阶段永远不 settled，计划会卡在 `rolling`。
- 实例视图新增 `reachability`（`online` / `offline` / `never_reported`）与 `last_seen_at`：
  「从未上报」与「掉线」在接口层面分开，派生在服务端（90s 窗口）。
- 新增设计文档 `docs/design/gateway-instance-states.md`：把实例状态拆成 1 个阶段、2 个开关、2 个读值。

### 变更（契约）

- **生命周期状态 `Running` 改名 `Linked`、移除 `Failed`**（`wist-control` 0.25）：
  `Linked` = 已接入并在上报（首次上报置位、永不回退），旧名容易被读成"正在运行"；
  `Failed` 自始至终没有写入方。读取兼容旧库值 `Running`，旧值 `Failed` 归一到 `Provisioned`，
  下一次状态上报即改写为新值；旧网关无需升级（不消费该字段）。

### 升级注意

- 依赖 `wist-control` 0.25+。
- `gateways` 新增列（`quarantined_at` / `quarantine_reason`）在启动时幂等补齐，无需手工迁移。

## [0.37.0-alpha] - 2026-11-15

### 新增

- **绑定客户增加 `wp_ins_id`（wparse 事件号实例段）**：`POST /api/v1/admin/gateways/bind`
  新增必填 `wp_ins_id`（`100..=1123`，越界 → `400 wp_ins_id_invalid`），与 `customer_id`
  一起落库（`gateway_customer_bindings` / `gateway_binding_audit` 加列）。
- **`wp_ins_id` 全中心唯一**：检查与 upsert 在同一事务里完成（PgStore 用
  `pg_advisory_xact_lock` 串行化，FileStore 用现有的整份快照锁）；被别的网关占用 →
  `409 wp_ins_id_conflict`（消息带占用者 `gateway_id`）。同网关重绑同一车道幂等。
  唯一性**包含已归档网关** —— 归档只是标记、可能重新上线，回收车道需要显式释放。
- **显式释放实例号**：`POST /api/v1/admin/gateways/{gateway_id}/wp-ins-id:release`
  （仅**已归档且离线**网关；`409 gateway_not_archived` / `409 gateway_online_cannot_release` /
  `404 gateway_binding_not_found`）。
  释放记 `wp_ins_id_released_at` / `wp_ins_id_released_by`，该车道不再参与唯一性校验，
  可被其他网关绑定；重复释放幂等（保留首次时刻 / 操作者）。
- **重新上线自动补车道**：已释放车道的网关再次上报状态 / 拉取初始配置时，中心自动分配
  最小空闲车道并 `revision++`，随 `desired_business_identity` 下发；1024 个车道全满时
  绑定标 `failed`（`no free wp_ins_id`）。
- 绑定下发（`bind-tenant`）、`link-upstream` 初始配置、状态回执的
  `desired_business_identity` 都带 `wp_ins_id`；网关离线 / 重启后由回执补偿落地。
- 管理面实例视图新增 `wp_ins_id`，页面「当前绑定」可直接看到车道。

### 变更

- 版本递增规则：同客户但 `wp_ins_id` 变化也递增 `revision` 并记一条审计 ——
  数据面必须按新实例号重落 `.env` 并重启 wparse。
- `POST /api/v1/admin/gateways/bind` 请求体改为 `deny_unknown_fields`：缺字段 / 多字段由
  提取器拒绝，返回 `422 invalid_request_body`（不是 400）。
- 依赖 `wist-control 0.24`。

### 兼容性

- `wp_ins_id` 变为**必填**：旧前端 / 脚本不带会被拒（`422 invalid_request_body`）。
  需与 center-web 0.31 同批升级。
- 旧绑定（没有该列）迁移为 `100`（wparse / 网关栈的默认实例号），换绑时再改。
  迁移前已存在的重复 `wp_ins_id` **不会被自动改写**：重新绑定时会被要求换到空闲车道，
  可用 `SELECT wp_ins_id, array_agg(gateway_id) … HAVING count(*) > 1` 排查。
- 释放接口是**加性**能力：旧前端不调用就不影响；`GatewayCustomerBinding` 新增
  `wp_ins_id_released_at` / `wp_ins_id_released_by`（`Option`）。

## [0.36.0-alpha] - 2026-11-12

### 新增

- **开放面（第三方调查 API）**：独立 listener（`server.open_addr`），只挂 `/api/v1/open/**`。
  四个业务接口：`GET /capabilities`（题面闭集）、`GET /investigation-grants?customer_id=&host_ip=`
  （按客户 + IP 转述网关的授权 / 能力）、`POST /investigations`（下发）、
  `GET /investigations/{command_id}`（任务状态）。身份是 `wist-cred` Bearer token
  （`roles = ["investigation:run"]`，`resources.agents` / `resources.gateways` 做对象级授权，
  空集合 = 无权限）。
- 下发请求体**只有一个形状**：`customer_id` / `host_ip` / `topic` 全部必填，
  `external_ref` 可选。没有 `target` 包装、没有 `agent_id` 二选一、没有题面参数 map；
  `additionalProperties: false` 与服务端 `deny_unknown_fields` 对齐。
- **公开的 OpenAPI**：`GET /api/v1/open/openapi.json`（无需令牌）。
- **管理面自述**：`GET /api/v1/admin/open-api` 回环探活开放面 listener / 调查路由，
  并返回同一份 spec；控制台「接口可用性」页据此渲染。
- `server.open_addr` / `server.open_public_url`（env `WARP_INSIGHT_CENTER_OPEN_ADDR` /
  `_OPEN_PUBLIC_URL`）：配了 `open_addr` 要求 `[credentials].enabled = true`，
  且不得与网关面 / 管理面同端口；单 listener（未拆面）模式**不会**暴露开放面。
- `credentials.known_roles` 默认值加 `investigation:run`。
- `wist-control` 的 `AgentDataManifest` 新增 `investigation_granted` /
  `investigation_capabilities`（加性字段，网关填充）。

### 兼容性

- 未配置 `open_addr` 时行为不变；开放面依赖 `[credentials]`（wist-cred 验证方）。

## [0.35.3-alpha] - 2026-11-10

### 变更（依赖）

- 跟随 `wist-control 0.22.0` / `wist-contracts 0.11.0`：采集结果的多字段
  （`collectionPrerequisites` / `collectionResult` / `collectionReasons`）随网关上报纸文
  原样透传给 `wist-center-web`，中心不做二次解释。
- 旧字段 `collectionStatus` / `collectionDetail` 依旧透传，供未升级的页面使用。

### 兼容性

- 纯透传 + 依赖升级，接口与存储结构不变。

## [0.35.2-alpha] - 2026-11-10

### 修复

- **调查任务状态把「没跑」与「跑完了」分开**：`GET …/agents/{id}/investigations` 的
  `tasks[].state` 新增 `expired` / `superseded` 两档（此前都归成 `acked`，页面于是把
  「命令过期未执行」显示成「已回执」）。判定顺序：先看 `outcome`，再看时间戳；
  失败类（`failed` / `unsupported` / `no_uplink` …）仍是 `acked`（确实跑了）。

### 兼容性

- `state` 是加性扩值：旧前端遇到未知值会原样显示（不会当终态），新前端才能分档显示。

## [0.35.1-alpha] - 2026-11-10

### 修复

- **证据读口改走 BFF**：证据服务的 `/internal/evidence/*` 按设计只在计算区 compose 网络内，
  对外面是 `wist-field-api`。中心改调 `GET {endpoint}/api/evidence/{cmd_id}` 与 `…/content`，
  用 `Authorization: Bearer wcr_…`（wist-cred 操作员令牌）鉴权；租户 / scope / 敏感度交给 BFF。
- `[evidence]` 配置改为 `endpoint`（计算区对外入口）/ `read_token` / `ca_file?` / `timeout_seconds`；
  去掉 `tenant` / `max_sensitivity`（BFF 侧口径，中心不再复制）。
- 401/403 单独归类为 `evidence_unauthorized`：页面会说「换凭据」，不混成「不可达」或「没有报告」。

## [0.35.0-alpha] - 2026-11-10

### 新增

- **中心下发调查**：`POST /api/v1/admin/gateways/{gateway_id}/agents/{agent_id}/investigations`
  （kind `gateway.agent-investigate`）。中心铸 `command_id` 并透传到网关，
  同一串 id 贯通到报告正文与证据库索引。请求体**不接受 `path`**（扫描根由题目自己挑）。
- **任务状态**：`GET …/investigations` —— 读随 `AgentRuntimeStatus` 上来的 `investigations`
  （最近 3 条 / 7 天），并逐条现场问证据库「报告到了没」。两个来源分开说：
  证据服务不可达 ≠ 没有报告；未配置 ≠ 没有报告（`evidence_not_configured`）。
- **下发回执**：状态接口带 `last_dispatch`（中心命令队列的 `result_status` / `result_error`）。
  网关拒绝（未授权 / 能力不支持 / 在飞）时**不会有任务上报**，只有它能说清「为什么没反应」。
- **报告正文**：`GET …/investigations/{command_id}/content` 代理证据库 `/content`
  （边读边转，不落盘）。只代理中心为这台 Agent 发过的命令。
- **`[evidence]` 配置**：`endpoint` + `read_token`（写 `${SEC_EVIDENCE_READ_TOKEN}`）+
  `tenant?` / `max_sensitivity` / `timeout_seconds`。未配置时页面只看任务状态。
- `agent_status` 新增 `investigations`（JSONB）：空表不擦旧值（同 `data_manifest`）。
- gwlinkd ≥ 0.22 预检（版本未知不拦）。

### 兼容性

- 依赖 `wist-control 0.21`。
- 证据库读口需 0.1.16+（`x-evidence-service-token`）；未配 token 的旧部署仍可用。

## [0.34.1-alpha] - 2026-11-09

### 修复

- **Agent 状态写库 500（`agent_status_update_failed`）——0.34.0 升上去后 agent 状态整条链路写不进去**。
  `upsert_agent_status` 的 SQL 里混了一行 `--` 注释，而该行以 Rust 续行符 `\` 结尾，
  续行符吃掉换行后 `data_manifest = COALESCE(...)` 被拼进注释，SQL 以尾逗号结束，
  数据库报 `syntax error at end of input`。

  影响：agent 的 `last_seen_at` / 内存 / CPU 等全部不再更新（不只是数据清单），
  页面停在最后一次成功写入的样子；gwlinkd 的 `report-agents` 也会回 502。

  修复：SQL 提到 `AGENT_STATUS_UPSERT_SQL` 常量，注释移到 Rust 侧，并加回归测试
  钉住「SQL 里不得出现 `--`、语句必须闭合、14 个占位符与 bind 一致」。

## [0.34.0-alpha] - 2026-11-09

### 新增

- **Agent 数据清单落库与读口**：`agent_status` 新增 `data_manifest`（JSONB），
  `GET /api/v1/admin/gateways/{id}/agents` 原样带出；中心「Agent 状态」页可展示
  采集授权与调查数据。
- **按需刷新 Agent 明细**：新增指令 kind `gateway.report-agents` 与
  `POST /api/v1/admin/gateways/{id}/agents/refresh`（202 + command_id，同 kind 在飞时复用）。
  上报的 gwlinkd < 0.21.0 时在**入队前**回 409 `agent_report_unsupported`。

### 兼容性

- `data_manifest` 可空：旧 gwlinkd 不报时保持 `NULL`，且后续旧报文**不会擦掉**上一次可信值。
- 旧 gwlinkd 不支持 `report-agents`（400 / 409）；周期上报与既有链路不受影响。
- 新中心可服务旧 gwlinkd / 旧 gateway，核心链路不变。

## [0.33.3-alpha] - 2026-11-05

### 修复

- **发布列表的兼容性检查看不到网关侧组件：`wist-gwlinkd` 永远显示「未知」**。
  `GET /api/v1/admin/releases/:component` 的「当前版本」原来只喂了本机 `wist-center`，
  而 `wist-gateway-stack` 的 `compat.json` 要求的是 `wist-gwlinkd >= 0.18.4` ——
  gwlinkd 跑在**网关宿主**上，中心本机根本没有它，于是每个 gateway-stack 包都挂一条
  「当前节点没有 `wist-gwlinkd` 的版本信息，无法判定兼容性」，而中心其实早就从 status
  上报里收到了这个版本（`StoredGateway::gwlinkd_version`）。

  现在按**整个纳管面**算：本机 `wist-center` + 全部未归档网关上报的
  `wist-gateway` / `wist-gwlinkd` **最低版本**。取最低是保守口径 ——
  「有一台不满足就不算可发」，与计划批准时 `rollout::target_compatibility_errors`
  的逐台校验同一语义（那里逐台报错，这里只给汇总）。

  从未上报过版本的网关（刚建、还没接入）和已归档的网关不参与比较，
  不会凭空给每个包挂一条假告警；`list_gateways` 读失败时退回「只知道本机」的旧口径，
  不让发布列表变 500。

## [0.30.1-alpha] - 2026-11-04

### 变更

- **网关安装脚本把宿主工具装到 `/usr/local/bin`**（`WIST_TOOL_DIR` 可覆盖）：`gops` / `gx` 原先落
  `$HOME/bin`，只有 gwlinkd 渲染服务定义时补的 PATH 能看见它 —— root 安装（无 `--run-as`）那条补偿
  不生效，升级执行器派生 `gx run localize` 时 ENOENT、整次升级回滚。系统作用域固定以 root 运行，
  所以直接落系统目录（`tool-copy` 的就地 rename 需要目录可写）；`$HOME/bin` 仍留在 PATH 上兼容
  老现场，解析到旧副本时打印提示；执行器值（`GWLINKD_UPGRADER_PROGRAM`）跟着 `$TOOL_DIR/gops` 走。
- **不再向 gwlinkd 传 `--run-as`**（gwlinkd 0.20 已删除该参数）：系统服务固定以 root 运行。
  ⚠ 顺序：先升 center + 重跑安装脚本，或保证现场 gwlinkd 仍是 0.19.x —— 旧脚本 + 0.20 会报
  「未知参数：--run-as」。

## [0.31.0-alpha] - 2026-11-04

### 新增

- **`GET /api/v1/version` 增加可省的 `stack_version`**（部署这套中心的 center-stack 版本）：
  取值优先环境变量 `WIST_CENTER_STACK_VERSION`，其次文件 `WIST_CENTER_STACK_VERSION_FILE`
  （默认 `/config/stack-version.txt`，由 center-stack 把 `version.txt` 只读挂进容器）；
  读不到就**不返回**该字段（页面显示 `—`），绝不编造。`version`（二进制版本）形状不变，
  与网关侧 `wist-gateway` 同口径。

## [0.33.2-alpha] - 2026-11-05

### 变更（取代 0.33.1 的绕法）

- **gateway-stack 包改回「gops 直接回源」**：0.32.1 当时为了绕 macOS 上 gops 不认 `SSL_CERT_FILE`，
  改成「curl 下到临时目录 → `prj import --path <本地包>`」；副作用是 gops 把临时路径记进
  `ops-prj.yml` 的 `addr`，后续 `prj upgrade -v X` 去死目录找包。现在 CA 已经由本脚本落进
  **系统信任库**（Linux `update-ca-certificates`）/ **系统钥匙串**（macOS `security add-trusted-cert`，
  以前只打印提示），gops 的 rustls 两端都能验 → 直接 `gops prj import --path <中心地址>`，
  `addr` 自然就是可跟版的热地址（`{version}` 模板由 gops 自己写）。
  - 0.32.1/0.33.1 的下载+导入+改 addr 三段代码全部撤掉；
  - macOS 的钥匙串安装可关：`WIST_TRUST_CENTER_CA=0`。

## [0.33.1-alpha] - 2026-11-05

### 修复

- **安装后的 `ops-prj.yml` 把升级地址记成了本地临时路径**（0.32.1 引入）：当时为了绕开 gops 在
  macOS 上不认 `SSL_CERT_FILE`，改成「curl 下包 → `gops prj import --path <本地包>`」；但 gops 会把
  **这个临时路径**写进 `ops-prj.yml` 的 `addr`（形如 `/tmp/tmp.XXXX/wist-gateway-stack-v{version}.tar.gz`），
  目录随即被删 → 后续 `gops prj upgrade -v X` 去死目录找包。
  现在导入后自动把 `addr` 改回「中心地址 + `{version}` 模板」：安装仍不依赖 gops 的 TLS，
  升级也能回源取新版。

## [0.33.0-alpha] - 2026-11-05

### 新增

- **中心 CA 落系统信任库**（`prepare-script` 与 `install-all` 都会做）：全新机器准备完环境后，
  宿主上的 `git` / `curl` / `docker` / `gops` 直接信任这套中心，不再需要 `SSL_CERT_FILE` /
  `GIT_SSL_CAINFO` 逐条摆弄（后者正是 0.32.2 修的那个坑）。
  - Debian/Ubuntu：`/usr/local/share/ca-certificates/` + `update-ca-certificates`；RHEL/CentOS：
    `/etc/pki/ca-trust/source/anchors/` + `update-ca-trust`；
  - 文件名带中心主机名（`wist-control-center-<host>.crt`）：一台机器连多套中心互不覆盖，重跑幂等；
  - macOS：`install-all` 只打印 `security add-trusted-cert` 命令（**不**自动改钥匙串）；
  - 关闭：`WIST_TRUST_CENTER_CA=0`（`prepare-script`）。

## [0.32.2-alpha] - 2026-11-04

### 修复

- **全新安装挂在 `git clone`**（`server certificate verification failed. CAfile: none`）：脚本导出了
  `SSL_CERT_FILE`，但 **git 不读它** —— Debian/Ubuntu 的 git 链接的是 libcurl-gnutls，GnuTLS 不认该变量；
  `curl` 命令行是 OpenSSL 所以前面的制品下载都是好的，一到克隆部署工程就垮。
  修法：CA bundle 同时导出 `GIT_SSL_CAINFO`（→ `CURLOPT_CAINFO`，对所有 TLS 后端生效）。

## [0.32.1-alpha] - 2026-11-04

### 修复

- **macOS 上跑网关安装脚本必挂在 `gops prj import`**（`failed to verify TLS certificate: UnknownIssuer`）：
  旧脚本把中心产物 URL 直接交给 gops，而 gops 的下载器是 rustls + rustls-platform-verifier ——
  macOS 上只认钥匙串、**不读 `SSL_CERT_FILE`**（Linux 走 rustls-native-certs 才读），脚本导出的
  「系统根 + 中心CA」bundle 对它无效，自签中心就验不过。
  改为**包由 curl（带 `--cacert`）下到本地，gops 只吃本地文件**：两端平台行为一致，也不再依赖运行环境的信任库状态。

## [0.32.0-alpha] - 2026-11-04

### 变更

- 新增 `agent_host_info{agent,gateway_id,hostname,host_ip}`（值恒为 1）：`hostname` 来自注册表；
  `host_ip` 取 `ip_addresses` 里**非回环 IPv4、按接口名排序的第一条**。两个都没有就不发这条序列。
  VM 侧不用先 join 网关就能回答「这台机器叫什么、是哪个地址」。
- **不改 `agent_info` 的 label 集合**：把 IP 塞进版本/metadata 序列会让 IP 变更多出一条
  `agent_info`，`count(agent_info)` 之类的存活/版本查询会被旧序列抬大。

### 修复

- **非 root 主机跑 `install-all` / `install-linkd` 第一步就挂**：脚本第 45 行的日志文案写成
  `$TOOL_DIR（`，UTF-8 locale 下 bash 把全角括号吃进变量名（变成查 `TOOL_DIR（`），`set -u`
  直接 `bash: TOOL_DIR?: unbound variable`（只有走「工具目录不可写 → 借 sudo」那一支才触发，
  所以 root 安装看不出来）。变量紧邻中文/全角标点一律写 `${VAR}`；
  另加渲染脚本门禁 `assert_braced_vars_before_non_ascii` —— `bash -n` 抓不到这类错，只有运行时炸。

## [0.30.0-alpha] - 2026-11-04

### 新增：`[credentials] file` —— 身份与验证策略从接入文件来

`wist-cred` 的接入脚本现在产出一份与程序无关的 `cred.toml`（`[identity]` + `[verify]`）。
center 直接读它，不必在模板里再重复一遍六个字段：

```toml
[credentials]
enabled = true
listen_addr = "0.0.0.0:3103"
store_path = "state/credentials.json"
file = "/wist-center/ca/cred/cred.toml"   # 相对路径按该文件所在目录解
admin_roles = ["admin"]
```

- `[identity]`：`cert` / `key` / `client_ca` → `server_cert_path` / `server_key_path` / `client_ca_path`；
- `[verify]`：`audience` / `allowed_issuers` / `require_signature` / `issuer_public_key_file` / `roles`（→ `known_roles`）；
- **文件里的值覆盖主配置同名字段**（文件是机器写的，才是真的）；`admin_roles` 不跟文件走；
- `enabled` 不是 `true` 时**完全不读这个文件** —— 关了的功能不该让栈起不来；
- 文件缺失 / 解析失败 → 启动即失败，并点名 `credentials.file` 与具体路径。

### 测试

`credentials_file_fills_identity_and_verify`（相对路径按文件目录解）、
`credentials_file_wins_over_inline_values`、`missing_credentials_file_is_a_parse_error`、
`credentials_file_is_ignored_when_the_listener_is_disabled`；总计 347 passed。

## [0.29.0-alpha] - 2026-11-03

### 变更（不兼容，只影响 VictoriaMetrics 序列）

- **agent 自身指标改用规范名与规范单位**：`agent_cpu_percent` → `agent_cpu_ratio`（0–1 单核比例）、
  `agent_admin_latency_ms` → `agent_admin_latency_seconds`；序列 label 由 `agent_id` 改为 `agent`。
  名字与单位取自 `wist-metrics::names`，与 `wist-agentd` / `wist-gateway` 同一套词。
- 管理面响应字段**不变**（仍是 `cpuPercent` / `adminLatencyMs`），换算在读取时做一次 —— 页面无感。

### 升级注意

- **旧序列从本版起停止更新**：按 `agent_cpu_percent` / `agent_admin_latency_ms` / `agent_id` 标签
  自建的看板或告警需要改成新名与新标签；历史曲线在切换点断档（不回填）。
- `agent_up` / `agent_info` / `agent_health` 名字不弯，但**标签跟随改成 `agent`** —— 直接查 VM 的
  看板需要同步。

## [0.28.0-alpha] - 2026-11-03

### 新增（程序访问凭据：接入 `wist-cred-peer`）

- 管理面鉴权换成两级：先按 `wist-cred` 推来的摘要表验 `Authorization: Bearer <token>`，
  再回落到原有的 `admin_token_hash`（break-glass，命中即 `warn`）。两条都没配时保持 dev 直通。
- 新配置段 `[credentials]`：`enabled` / `listen_addr` / `store_path` / `audience` /
  `allowed_issuers` / `known_roles` / `admin_roles` / `server_cert_path` /
  `server_key_path` / `client_ca_path` / `require_signature` /
  `issuer_public_key_path`。默认关闭，关闭时行为与旧版一致。
- **授权记录验签**：开启 `require_signature`（默认 `true`）后，cred 推送的每条记录必须带
  Ed25519 签名；中心**收到时**和**从磁盘加载时**各验一次。改角色 / 延长有效期 / 清撤销标记
  的记录会被丢弃，启动日志打印 `rejected on load` 条数。
- `issuer_public_key_path` 支持**一行一把**（轮换期同时信任新旧两把）；灰度窗口
  （`require_signature = false`）下公钥文件缺失或为空**不阻断启动**，只告警。
- 启用后多起一个**内网 mTLS listener**（默认 `0.0.0.0:3103`），只挂
  `POST /api/v1/internal/credentials`、`POST /api/v1/internal/credentials/{id}/revoke` 与 `/healthz`；
  客户端证书由 CA-I 验链，应用层只认握手后的身份。
- 角色口径：`known_roles = ["admin", "read"]`，`admin_roles = ["admin"]`。
  `read` 能通过认证但不能进管理面（`403 admin_role_required`）。
- 管理面 401 现在**区分原因**：`admin_credential_expired`（该续期了）/ `admin_credential_revoked` /
  `admin_credential_unknown`；其他无效 token 仍是 `invalid_admin_bearer_token`。
  过期 / 撤销不计入暴力尝试，客户端轮询不会把自己锁死。
- 摘要表落本地 `state/credentials.json`（只存 sha256），不进 PG；重启不需要 cred 重推。

### 新增（指令资源：create / dispatch / cancel / 查询）

- 新入口 `POST /api/v1/admin/commands`，把「一次下发」建成可对账的资源：
  `commands`（语义层）+ `target_commands`（逐目标投递层），两层 id 分开——
  `command_id` 给调用方，`target_command_id` 就是 `gateway_commands.command_id`。
- `Idempotency-Key` 必填：同 key 同 body 返回原指令（`200`），异 body 冲突（`409`）。
- `POST /commands/{id}/dispatch` 展开目标入队（复用现有 `gateway_commands` 队列与租约，不新建队列）；
  `POST /commands/{id}/cancel`（**只接受 `validated`**：队列没有撤回 API，不做假取消）；
  `GET /commands` / `{id}` / `{id}/targets/{target_command_id}`。
- 本期开放 `gateway.diagnose` 与 `gateway.restart-process`：后者必须先 `create`（`dispatch_now=false`）、
  再显式 `dispatch`；其余 kind 回 `command_kind_not_allowed`，未知 kind 回 `command_kind_unknown`。
  单指令目标上限 50，超出请走 `rollout-plans`。
- 网关回执（`POST /api/v1/gateway/commands/{id}/result`）现在会回填 `target_commands`，
  并重算聚合状态（`succeeded` / `partial` / `failed` / `queued` / `leased`）。

### 变更（旧入口退役）

- `POST /api/v1/gateway/agents/dispatch` 返回 `410 Gone` + `Location: /api/v1/admin/commands`。
  它原本是「前缀归网关面、凭据属管理面」的错位路由。

### 升级注意

- **凭据服务需要新的证书材料**：`[credentials]` 的服务器证书必须由 cred 的 **CA-S** 签
  （与网关面 `control-center-server.*` 不是同一张），客户端信任锚是 **CA-I** 的公钥证书，
  另需 **`issuer-signing.pub`**（cred 的 Ed25519 公钥）用于验授权记录。
  材料由 cred 的一次性接入命令落到 `identity/center/cred/`；未启用 `[credentials]` 时无需准备。
- 之前已接入过的现场要**重新生成接入命令再跑一次**，补下 `issuer-signing.pub`；
  旧的无签名记录会在开启 `require_signature` 后被丢弃，需在 cred 页面「重推」。
- `wist-auth` 升到 **0.2**（与 `wist-cred-peer` 同一版本线）；`wist-cred-peer` 新增依赖 0.1。
- 新库无需人工迁移：`docker/initdb/01_schema.sql` 新增 `commands` / `target_commands`
  （`IF NOT EXISTS`，`PgStore::connect` 每次启动执行）；FileStore 快照新增两个字段（`serde(default)`，
  旧文件可直接读）。
- **dispatch 需要 PostgreSQL**（命令队列只在 PG 上）；FileStore / 未配 `database_url` 时
  create 与查询可用，dispatch 返回 `503 command_store_unavailable`。
- 无 wire 变化：本期只用网关/ gwlinkd 已有的 `diagnose` / `restart-gateway` / `restart-gwlinkd`，
  网关侧无需配合发版。

## [0.27.1-alpha] - 2026-11-01

### 修复（灰度发布：多网关的结果回填串台，阶段卡死）

- 一份计划铺到多个网关时，后到的回执会写到**前一个网关**的条目上：前一个显示成后一个的结果、
  后一个永远停在「已下发」，阶段永不了结，人工推进被 `409 phase N is not settled yet` 挡住。
  现在按「网关 + 计划」精确落位（`work_id` = 计划 id，`task_id` 仅在同一个网关的多份计划间区分）。
- 同一网关同时落在两份执行中的计划里时（新计划刚批准、老计划还在飞），回执也不会再写到别人的计划上。

### 变更（已了结的目标不再重复下发）

- 某个网关在这份计划里的条目已经是成功 / 失败后，中心不再反复下发同一份计划：
  - 成功 —— 等人工推进；
  - 失败 —— 走「重试」新建补跑计划（新 `plan_id`）。
  此前老计划会在别的计划跑完后重新浮出来被反复执行（同一目标每小时重跑一遍）；
  升级器中途被杀（中心没收到终态、条目仍是「已下发」）不受影响，续跑照旧。

### 升级注意

- 纯控制面修正，无数据库迁移、无 wire 协议变化：换镜像重启中心即生效。
- 若现场还有「阶段 1 已了结但仍滚动的老计划」，升级后不会再被自动重跑；需要收尾请「推进」或归档。

## [0.27.0-alpha] - 2026-10-31

### 新增（Agent 状态携带机器身份）

- `agent_status` 表新增 `node_id` / `hostname` / `ip_addresses`（`TEXT[]`），
  `ReportAgentStatus` 的三个新字段落库并在 `GET /api/v1/admin/gateways/{id}/agents` 读出。
  中心页终于能回答“这是哪台机器”，而不只是一串 `agent_id`。
- **存量库自动补列**：`PgStore::connect` 每次启动都整份执行 `docker/initdb/01_schema.sql`，
  里面新增了 `ALTER TABLE agent_status ADD COLUMN IF NOT EXISTS …`，**不需要人工迁移**。
- 依赖 `wist-control 0.19`（加性字段，旧网关/旧 gwlinkd 不报时为 `null`）。

## [0.26.1-alpha] - 2026-10-30

### 变更（镜像通道改为**可勾选**：不再与 GitHub 硬绑定）

- `/api/v1/admin/package-sources/latest` 与 `/api/v1/admin/github-release/resolve` 新增可选
  `use_proxy`（query / body）：
  - `true` —— 本次走通道；组件 / 仓库没配 `github_proxy` → **400**（文案提示取消勾选）；
  - `false` —— 直连 `github.com`，即使配了通道；
  - 不传 —— 按 `[[packages.sources]].github_proxy`（与 0.26.0 行为完全一致）。
- 明确查 COS 时 `use_proxy` 不参与校验（不再误报「通道未配置」）；地址不像 GitHub Release 时
  也不在通道这里拦，交给解析器回它自己的错误。

> 兼容：老页面 / 老客户端不传 `use_proxy`，行为不变。修改后再录入 / 解析的发布才体现勾选结果。

## [0.26.0-alpha] - 2026-10-30

### 新增（来源级的 GitHub 镜像通道：`[packages.sources].github_proxy`）

- **与 COS 同一套逻辑**：通道是**来源**的一部分（每组件一份），在**解析 / 录入时就生效** ——
  解析 GitHub Release 时把每个 `artifact_url` 写成 `<通道>/<https://github.com/...>`
  （如 `https://githubproxy.cc/https://github.com/galaxio-labs/galaxy-ops/releases/download/...`）。
  录入进库、下发给网关的就是这个镜像地址，安装 / 升级脚本不需要知道「通道」这回事。
- **适用范围**：`/api/v1/admin/package-sources/latest`（自动探测最新）与
  `/api/v1/admin/github-release/resolve`（手工粘地址；按 `owner/repo` 对到已配置来源取通道）。
  `/api/v1/admin/package-sources` 响应新增 `github_proxy`，页面/运维能直接看到该组件走哪个通道。
- **可选、不隐式启用**：不配 = 直连 `github.com`；值必须是 http(s) 基地址（不能带 `?`/`#`），
  末尾斜杠自动归一化。只换地址、不动内容：`sha256` 仍取自 GitHub 资产元数据，校验依据不变。

> 升级注意：只影响**新解析 / 新录入**的发布；已录入的记录保持录入时写的地址。

## [0.25.0-alpha] - 2026-10-30

### 变更（网关全量安装：先 clone 部署工程，再装栈）

- **全新安装不再现生成工程**：`/api/v1/gateway/install-all` 生成的脚本改为 `git clone` 一个
  **部署工程模板仓库**（默认 `https://wgc-git.beta.jingang.cloud/gateway-tx.git`）。工程里自带
  `ops-prj.yml` 与 `values/wist-gateway-stack/sys_value.yml`（现场值模板），省掉「新工程 + 手工补值」。
  重跑时：已是 git 仓库则拉取更新（失败不阻断，沿用现有内容），目录存在但不是仓库则明确报错。
- **仓库地址可配**：新增 `[artifacts] gateway_project_repo`（env
  `WARP_INSIGHT_CENTER_GATEWAY_PROJECT_REPO`）。部署栈里该键由 `sys_value.yml` 的
  `GATEWAY_PRJ_TPL_REPO` 渲染，换仓库不必换二进制；留空回落内置默认。
- **网关对外域名**：仍写进 `values/<系统名>/sys_value.yml` 的 `WEB_DOMAIN`（站点证书 SAN +
  `public_base_url` 的 host），文件路径改为绝对路径。
- **安装前置新增 `git`**：缺失时明确提示先跑环境准备脚本；`prepare-script` 的补齐清单也加上 `git`。

### 修复

- **「安装材料不全」的 503 提示点不到点子上**：点名缺的是哪个组件，并区分「没录过」
  （`galaxy-flow (no release recorded)`）与「被标过期」
  （`wist-gateway-stack (newest v0.7.0-alpha is expired — restore it to `published` or publish a new version)`）；
  不再笼统地让人去 publish 三个组件（现场看不出到底差谁）。

> 升级注意：上述流程只影响「新装 / 重跑安装脚本」，已部署网关不受影响。

## [0.24.2-alpha] - 2026-10-29

### 修复

- 发布任务的执行顺序偶发乱序：同一时刻入队的任务可能被后入队的抢先执行。
  现在严格按入队顺序（先到先执行）认领。

## [0.24.1-alpha] - 2026-10-29

### 变更（发版带上升级兼容声明）

- 新增仓根 `compat.json`（`supports`: `wist-gwlinkd >=0.18.0`、`wist-gateway >=0.26.0`），
  随二进制制品一起分发（两个平台的 tarball 都带），发布中心自己的包时即可被解析。
- 验收口径同 `wist-release` 0.6.1 的 `compat` 模块；本仓无 `requires`（它是这台火车的第一位）。

## [0.24.0-alpha] - 2026-10-29

### 新增（升级兼容检查）

按包内可选的 `compat.json`（`requires` / `supports` / `coexists_with` / `compat_mode` /
`bridge` / `reversible`）在**中心侧所有托管入口**做检查，口径统一在 `wist-release::compat`：

- **发布入库**（单制品 / 多平台批量）：镜像前先检查，不满足 → `409 release_incompatible`
  （detail 里点名“请先升级”）；批量是**全部平台预检通过**后才落库，不会留半套记录。
  `release_records` 新增 `compat_json` 列（幂等 `ALTER TABLE`），把声明随发布记录一起存下。
- **建升级计划 / 批准升级计划**：按**目标网关**上报的 `version` / `gwlinkd_version` 与中心自身版本
  二次检查（建计划一次、批准时再检查一次），不满足 → `409 rollout_target_incompatible`，
  并点名是哪台网关、要先升哪个组件。
- **包列表** `GET /api/v1/admin/releases/{component}`：每包附 `compatibility` 报告（按当前 center
  版本算）；`release_jobs` 完成的任务视图同样带 `compatibility`。
- 新增错误码：`release_incompatible` / `rollout_target_incompatible`。

### 依赖

- `wist-release` 升到 **0.6.1**（新增 `compat` 模块；本仓已切回 registry 依赖，不再走 path）。

## [0.23.0-alpha] - 2026-10-28

### 新增

- **发布执行记录支持归档 / 取消归档**：`POST /api/v1/admin/rollout-plans/{plan_id}/archive`，
  body `{"archived": true|false}`。归档是**标记**（`archived_at`）：计划与逐目标条目全留，
  默认列表 `GET /api/v1/admin/rollout-plans` 不再展示，`?include_archived=true` 才带。
  只受理**终结态**（completed / failed / canceled）—— draft / rolling 还要批准 / 推进，
  藏起来会让人找不到入口。
- **发布执行记录支持删除**：`DELETE /api/v1/admin/rollout-plans/{plan_id}`。删除是**物理删除**
  （计划 + 逐目标条目，不可恢复），回执是被删前的计划视图；同样只受理**终结态**，
  draft / rolling 回 409（`plan_not_deletable`）—— 执行中的计划还有在飞的工作。
  想留证据的用归档，清理失败堆积用删除。
- **远程包下载全部改为队列异步**：`POST /api/v1/admin/releases/{component}`（以及 `/batch`）
  不再在一次请求里同步取包，而是落一条**持久化下载任务**并交给 worker 串行执行
  （取包 → 摘要校验 → 镜像 → 落库）。带 `Prefer: respond-async` 直接回 `202 + job`；
  不带该头的老调用方走兼容等待（同样由队列执行，成功 / 失败折回旧状态码与回执形状）。
  新增 `GET /api/v1/admin/release-jobs/{job_id}` 与 `GET /api/v1/admin/release-jobs`
  （`?limit=&component=`）查进度；任务存 PostgreSQL 通用 `jobs` 表（`kind/queue` 区分业务），
  多平台任务每完成一个制品就回写 `completed_artifacts` / `message`（前端可显示「取包 2/3」）。
  中心重启时残留的 `running` 任务会自动排回 `queued`（下载 / 落库幂等，重跑安全）。
- **通用后台任务队列**：新增 `infra::jobs`（`JobRecord` / `JobQueue` / `JobHandler` /
  `JobContext`），按 `kind` 注册执行器、按 `queue` 串行认领，支持进度 / 结果 / 失败码；
  `release-download` 是第一个 handler。存储从 `release_download_jobs` 泛化为 `jobs`，
  对外 `/releases/*` 与 `/release-jobs/*` 的路径、回执形状保持不变（前端零改动）。
- **任务取消（仅排队中）**：`POST /api/v1/admin/jobs/{job_id}/cancel`。原子条件更新，
  只受理 `queued`；运行中 / 已终结回 409 `job_not_cancelable`。取消后状态为 `canceled`，
  不会被执行，也不会产生发布记录。
- **任务保留期 / 自动清理**：终态任务（成功 / 失败 / 已取消）默认保留 **7 天**，后台每小时
  按 `finished_at` 清理一次；排队中 / 执行中的任务永不清理。保留期可用
  `WIST_CENTER_JOB_RETENTION_DAYS` 调整，`0`（或负数 / 非数字）表示不自动清理 ——
  显式配错时**不**回退默认值，避免运维手滑把历史删掉。
- **通用任务读面**：`GET /api/v1/admin/jobs?queue=&kind=&state=&subject=&limit=` 与
  `GET /api/v1/admin/jobs/{job_id}`，直接返回任务本体（`payload` / `result` / `progress` /
  `error_*`）；领域形状（`/release-jobs`）继续保留。任务新增 `subject` 字段（release 任务
  是 component），过滤在存储层、`limit` 之前生效，任务多时不会把目标任务挤出窗口。

## [0.22.2-alpha] - 2026-10-25

### 新增

- **绑定命令的「下发记录」**：`GET /api/v1/admin/gateways/{id}/bind-command` 返回最近一条
  `bind-tenant` 命令的队列状态 / 回执状态 / `wparse_applied` / `apply` / 原因 / 错误 / 时间。
  绑定是异步远程命令，以前只有 POST 的同步回执与派生的绑定状态，命令本身到哪一步看不到。

## [0.22.1-alpha] - 2026-10-25

### 修复

- **绑定「已下发」但数据面没生效时，页面不再什么也不说**：网关回执 `wparse_applied=false`
  （`.env` 已写、wparse 没重启）以前既不记失败也不记原因，页面停在「已下发」，人只能上机翻配置。
  现在把网关给的原因写进绑定记录（如 `gwlinkd 未配置 wparse_apply_command`），
  状态为失败，便于排查；网关随后上报生效版本时会自动回到「已生效」。

## [0.22.0-alpha] - 2026-10-25

### 新增

- **网关业务身份（租户）绑定**：管理面可以把网关绑定到一个客户，中心会经命令通道下发给网关，
  数据面输出的记录从此带上 `tenant_id`。
  - 绑定后能看到四个真实状态：已下发（待生效）/ 已生效 / 身份漂移 / 失败（带原因），
    不再只有“绑定成功”一个结果。
  - **不支持解绑**；换绑会递增绑定版本，旧命令不会盖掉新值。
- **下发失败可见**：写 `.env` 或重启数据面失败时，失败原因会回写到绑定记录，
  页面能看到“失败 + 原因”，重试只需再绑一次。
- **换绑审计**：新增 `GET /api/v1/admin/gateways/{id}/bindings`，记录谁在什么时候
  把网关绑到哪个客户（换绑保留旧值），详情页直接展示。
- **离线补偿**：状态回执会带回中心期望的身份；网关重连/重启后自行补齐，不依赖命令不丢。

### 变更

- **`wist-control` 升到 `0.18`**（业务身份绑定契约）。
- 实例列表接口多返回绑定相关字段（客户、状态、绑定/生效版本、生效时间、最近错误、网关自报值）。
- 状态上报里的 `tenant_id` 先校验再入库（非法值只记日志，不污染绑定）。

### 升级注意

- 已有库启动时会自动补表 / 补列（`gateway_customer_bindings`、`gateway_binding_audit`）；
  若生产库不给应用 DDL 权限，请手工执行 `docker/initdb/01_schema.sql`。
- 需要 `wist-gwlinkd ≥ 0.17.0-alpha` 才能真正下发到数据面；旧 gwlinkd 会明确拒绝命令，
  页面显示未生效。

## [0.21.0-alpha] - 2026-10-22

### 新增

- **规则 / 配置发布纳入统一审批**：`POST /api/v1/admin/wparse/repos/{name}/publish` 不再直接下发，
  改为在中心落一份 `action = wparse-release` 的单阶段 `draft` 发布计划（`201` 返回 `plan`）；
  操作员在「发布执行」页批准（`POST /api/v1/admin/rollout-plans/approve`）后，中心才逐台经
  wparse-proxy 入队，并把命令结果回填到计划条目。
- **发布计划「重试」支持该动作**：补跑计划建完即入队，单台失败不影响其它目标。
- 命令回执会同时回填所有命中该 `command_id` 的条目：`publish_reload` 按 body 去重、同一条命令
  可能被多份计划复用，避免后批准的计划永远停在 `dispatched`。

### 变更

- `publish` 响应改为 `{ plan, repo, group, tag, commit, tag_verified }`（原先的 `targets` / `errors`
  已移除）；错误从「部分入队失败」收敛为「建计划失败」或「批准时入队失败」。
- 批准 / 推进 / 重试的落库顺序固定为**校验 → 落库 `rolling` → 入队 → 回写条目**：
  仓库被删或 proxy 未启用时计划留在 `draft`，不会出现「已批准但一条命令都没发」。

### 兼容

- **gwlinkd / gateway 零改动**：命令仍是 `kind=proxy` + `POST /admin/v1/reloads/model`，
  由 gwlinkd 的 `wparse_relay` 原样执行。
- `wparse-release` 由**中心执行**，网关侧 `GET /api/v1/gateway/upgrade-plan` 会跳过该动作
  （否则 gwlinkd 会把 `wparse-rules` 当成要升级的组件）。
- 需要 `[store].database_url`（PostgreSQL）与启用的 `[wparse_proxy]`，与 ①②③ 一致；
  只读 tag 列表仍可在 proxy 关闭时使用。

## [0.20.1-alpha] - 2026-10-22

### 修复

- **发布规则/配置时不再因 tag 带 `v` 前缀失败**：wparse 的 `version` 字段期望版本号
  （`1.0.7`），会自行解析 `refs/tags/v1.0.7`；Center 现在统一去掉前导 `v`，
  与 WarpStation 的调用口径一致。

## [0.20.0-alpha] - 2026-10-22

### 新增

- **规则 / 配置发布入口**（`wparse-rules` / `wparse-infra`）：在发布页选 tag、选目标网关即可发布；
  tag 候选支持 CNB / GitHub / manual，发布复用 wparse-proxy 命令队列，网关侧无需升级。
  配置段 `[wparse_release]` 可分别配置两个 repo；token 复用 `${SEC_WP_GIT_PUB_TOKEN}`
  （CNB 访问令牌需要 `repo-release:r`）。
- **gwlinkd 安装/升级后自检**：安装完成自动跑一次 `wist-gwlinkd diagnose`，直接暴露信任锚、
  中心可达、环回面问题；只提示，不阻断安装。

### 兼容

- 未配置 `[wparse_release]` 时功能关闭；WarpStation 原有发布路径不受影响。
- **gwlinkd / gateway 零改动**：发布命令仍是 `kind=proxy` + `POST /admin/v1/reloads/model`。

## [0.19.7-alpha] - 2026-10-21

### 变更

- **升级计划一律带 `artifact_sha256`**（以前只有 ② 包下发与 `wist-gwlinkd` 自更新带）。原因：① 里有
  `install = "tool-copy"` 的**宿主工具**（`galaxy-ops` / `galaxy-flow`），gwlinkd 就地把宿主二进制覆盖掉，
  而制品名不是内容寻址（无 `pkg-<hex16>`）—— 不给摘要就没有任何内容校验，只剩 mTLS；
  而 gops 又是后续升级的执行者（自举信任）。交付记录里有摘要就带，没有则不带（不送空串）。
- 摘要与 `artifact_url` 取自**同一条** release 记录：多平台组件按网关平台挑制品时，摘要跟着同一条走。

### 升级注意

- 网关侧不升也能跑：摘要“有才核”。`wist-gwlinkd 0.16.3+` 会把摘要一并用于 gops 路径的取件校验。
- 发布记录**有**摘要但与制品字节不符时，升级会在取件阶段失败（fail-closed，不再继续用可疑字节）。

## [0.19.6-alpha] - 2026-10-21

### 新增

- **网关控制命令**（复用既有命令队列，不新开入站端口）：
  - `POST /api/v1/admin/gateways/{id}/diagnose`：让网关跑一次运行时体检（202 + `command_id`）；
  - `GET  /api/v1/admin/gateways/{id}/diagnose`：最近一次体检（`report` 即 `gops run diagnose --json` 原文）；
  - `POST /api/v1/admin/gateways/{id}/restart`（body `{"target":"gateway"\|"gwlinkd"}`）；
  - `GET  /api/v1/admin/gateways/{id}/commands/{command_id}`：控制命令状态。
- `gateway_commands.kind`：`proxy`（缺省）/ `diagnose` / `restart-gateway` / `restart-gwlinkd`；
  网关轮询响应带 `kind`（老 gwlinkd 忽略该字段，新 gwlinkd 缺省按 `proxy`）。
- 控制命令**幂等**：同网关同 kind 已有 pending/leased 时复用（事务 + advisory lock），
  连点两次不会跑两次。

### 兼容与注意

- 控制命令租约 **360s**（`proxy` 仍 30s）：体检/重启最长可跑 300s；租约短于执行时间会被判过期重派，
  同一台机器上跑两份。该关系由编译期断言锁住。
- `kind` 列在 `docker/initdb/01_schema.sql`（幂等 `ALTER`），启动时随 schema 自动补列。
- 回执 body 超过 1 MiB 会被替换成 `{"truncated":true}` 标记（不存异常大输入）。

## [0.19.5-alpha] - 2026-10-21

### 新增

- **网关状态带上 gwlinkd 自身版本**（契约：`wist-control 0.17.0`）：以前中心只能看到「网关版本 /
  gops / gx」，看不到**宿主侧常驻** gwlinkd 的版本。现在 `ReportGatewayStatus.gwlinkd_version`
  随状态上报落库（文件库 + PostgreSQL），并在网关详情与 `GatewayRuntimeStatus` 接口里与前者并列；
  同时暴露 Prometheus `gateway_gwlinkd_info{gwlinkd_version}` —— 自更新后能直接筛出还跑旧
  gwlinkd 的网关。

### 兼容

- 依赖 `wist-control 0.17`；字段可选：老 gwlinkd 不带该键 → 落库 NULL、页面显示「—」。
- 新列在 `docker/initdb/01_schema.sql`（幂等 `ALTER`）：`PgStore::connect` 每次启动执行整份
  schema，正常会在重启时自动补列；生产库若无 DDL 权限，需运维手动补跑该文件。

## [0.19.4-alpha] - 2026-10-20

### 新增

- **失败回执带 `task_id`**（契约：`wist-control 0.16.2`）：计划条目与命令记录都能说出
  「这是哪一次执行」—— 同一份计划重试会换 `tasks/<kind>-<task_id>-<ts>/`，只有目录路径
  会看串。
  - `POST /api/v1/gateway/upgrade-result` 接收 `task_id`，落进条目并出现在 `entries[]`；
  - `POST /api/v1/gateway/commands/{id}/result` 接收 `task_id`，落 `gateway_commands.task_id`，
    并在 `upstream_error` 里回给调用方；
  - 服务端仍对摘要做 16 KiB 上限与字符边界截断。

## [0.19.3-alpha] - 2026-10-20

### 新增

- **失败任务的日志内容随回执入库、并在管理面展示**（契约：`wist-control 0.16.1`）：
  - `POST /api/v1/gateway/upgrade-result` 接收 `log_dir` / `log_excerpt`（都可选）；
    `log_dir` 优先用结构化字段，老网关继续从 `detail` 里的 `日志: <dir>` 考底解析。
  - 计划条目的 `entries[]` 多一个 `log_excerpt`（空值不序列化，老数据不变形）。
  - `POST /api/v1/gateway/commands/{id}/result` 同样接收两个字段，落 `gateway_commands`
    的 `log_dir` / `log_excerpt` 列；上游没给 body 时，回给调用方（WarpStation）的
    `upstream_error` 里也会带这两个字段 —— 否则它只能看到一句错误。
- **服务端第二道闸**：上报的摘要超过 16 KiB 就按字符边界截断（不信任上报方的大小）。
- `gateway_commands` 加两列；老库由 `ALTER TABLE ... IF NOT EXISTS` 自动补。

### 测试

新增：失败响应带 `log_dir` / `log_excerpt`、成功响应**原样透传**（不往机器载荷里塞字段）、
条目视图暴露摘要且空值不出现、摘要有界且不切坏 UTF-8。全量 `223 passed`（2 ignored）。

## [0.19.2-alpha] - 2026-10-20

### 新增

- **升级任务日志目录进结构化字段**：网关回执的 `detail` 末尾（gwlinkd 以 `；日志: <dir>` 追加）
  在中心归一化成 `log_dir`，随 `GET /api/v1/admin/rollout-plans/{id}` 的 `entries[]` 返回
  （字段名 `log_dir`，`None` 时省略）。上报协议不变 —— 等 gwlinkd 的
  `ReportGatewayUpgradeResult.log_dir` 上线后，这个解析降为兜底。
- 条目记录 `UpgradePlanEntryRecord` 增加 `log_dir`（`#[serde(default)]`，旧数据兼容）。

## [0.19.1-alpha] - 2026-10-20

### 修复

- **网关面把制品下载也挡成了 404**：0.19.0 的面分离把公网 listener 收窄成
  `/api/v1/gateway/**` + `/api/v1/version`，漏掉了 `GET
  /api/v1/releases/artifact/{component}/{version}/{filename}`（gwlinkd 升级、网关侧任何制品下载
  都走它）。表现：文件确实在 `artifacts/` 里，但请求返回 `HTTP 404`，
  `gops`/gwlinkd 报「取制品失败 … returned HTTP 404 Not Found」。
  管理面同样不放行该前缀，于是两个 listener 都没人服务这条路由。
  现在把 `/api/v1/releases/artifact/` 纳入**网关面**白名单；管理面仍不暴露（浏览器不需要）。
  路径段校验仍在路由层（拒 `..`、分隔符、非法段）。

## [0.19.0-alpha] - 2026-10-20

### 新增

- **管理面与网关面拆成两个监听器**（`[server].admin_addr`）：
  - 网关面（`listen_addr`）只挂 `/api/v1/gateway/**` + `/api/v1/version`，保留 mTLS；
  - 管理面（`admin_addr`）只挂 `/api/v1/admin/**` + `/api/v1/version`，不校客户端证书；
  - 两侧路由**白名单互斥、默认拒绝**：未登记的路径在两个面都返回 404，新增路由不会自动泄露到公网；
  - 不配 `admin_addr` = 保持旧行为（单监听器），向后兼容。

### 安全

- 即使 `admin_token` 泄露，攻击面也不再包含公网 listener 上的管理 API。

## [0.18.1-alpha] - 2026-10-19

### 变更

- **发布镜像改为原生分架构构建**：amd64 / arm64 分别在对应架构的 runner 上构建，
  再用 manifest 合并，彻底去掉 QEMU 模拟。镜像阶段从约 11 分钟降到 1–2 分钟。
- **运行时镜像瘦身**：基础镜像从 `ubuntu:24.04` + `apt-get` 改为 `alpine` + `ca-certificates`，
  镜像体积约 184MB → 50MB；release 二进制开启 `strip`（约 29MB → 18MB）。
- **TCR 推送拆分**：先出 ghcr 多架构 manifest，再单独复制到腾讯云 TCR，
  单架构构建不再被跨 registry 上传拖慢。

## [0.18.0-alpha] - 2026-10-19

### 新增

- **规则发布兼容入口 `[wparse_proxy]`**：WarpStation 可以通过中心代理，把规则/配置发布到
  **不开放入站端口**的网关。中心提供独立 HTTPS listener（默认 `0.0.0.0:3101`）与命令队列，
  网关侧由 gwlinkd 短轮询取命令并调用本机 wparse 管理面。
- **proxy token 管理**：`POST/DELETE /api/v1/admin/gateways/{gateway_id}/wparse-proxy-token`；
  只存 SHA-256，签发/轮换后旧 token 立即失效，明文只在签发时返回一次。
- **网关命令通道（mTLS）**：`GET /api/v1/gateway/commands`（原子租约）、
  `POST /api/v1/gateway/commands/{command_id}/result`（结果回传），证书身份与命令归属强绑定。
- **发布请求校验与保护**：`group ∈ {models, infra}`、`update=true`、版本号白名单；
  同一 `(gateway, version, group)` 的 reload 幂等复用；每网关 60 次/分钟限流、
  最多 32 条在途命令（超限 429），pending 60s 过期、租约 30s、最多重试 1 次。

### 修复

- `packages.sources` 配置归一化改为 let-chain 写法，消除 `clippy::collapsible_if` /
  `clippy::let_and_return` 告警（行为不变）。

### 测试

- 新增 19 个测试（token 轮换/撤销、租约与唤醒、幂等、pending 过期、队列上限、限流窗口、
  HTTP handler 级 401/400/422/429/回传）。全量 212 passed / 2 ignored。

## [0.17.2-alpha] - 2026-10-18

### 新增

- **安装包来源配置 `[packages.sources]`**：每个组件可配 `github_repo` 与/或
  `cos_bucket` / `cos_prefix` / `cos_region`。录入页据此按**版本号**拼地址，不再每次填完整 URL。
  （只写位置，不写凭据；未配的组件仍可手工粘贴地址。）
- **`GET /api/v1/admin/package-sources`**：列出已配置来源（管理面）。
- **`GET /api/v1/admin/package-sources/latest?component=&base_version=&source=`**：自动探测最新版本。
  优先列 GitHub releases（前 20 条）；只有 COS 时从 `base_version` 按 patch/minor/major 生成候选探测。

### 修复

- **未配置/非法的来源不再落成 502**：先校验来源与配置（未知 `source`、未配 `github_repo` /
  COS 桶前缀直接 400 + `package_source_*` 错误码），再发起外部请求。
- **GitHub tag 兼容带/不带 `v`**：解析 release 两种写法都试（仅 404 时重试）。
- **COS 制品 key 覆盖真实命名**：`v` / 裸版本 × 平台制品 × 单制品全组合。
- **配置归一化拒绝改 URL 语义的字符**：`cos_bucket` / `cos_region` 拒 `/ @ :` 与空白，
  `cos_prefix` 去掉首尾斜杠并拒 `? #`。

### 测试

- 新增：来源列表、管理员鉴权、先校验后探测（189 → 193 passed）。

## [0.17.1-alpha] - 2026-10-18

### 修复

- **建升级计划时 `target_version` 必填**：已知动作（`upgrade` / `push-agent-package` /
  `push-knowledge-package`）的每个 target 必须带非空版本，否则返回 400（`invalid_spec`）。
  中心按 `(component, target_version)` 派生制品地址 —— 版本留空则永远发不出去：
  计划下发后网关无事可做，条目永远停在 `dispatched`（现场表现为「中心没有反馈」）。
  未知动作不校验（形状可能不同，gwlinkd 会跳过并留痕）。

### 测试

- `build_plan_requires_a_target_version_for_known_actions`：空版本 / 空 targets / 非 JSON 均拒；
  未知动作保持宽容。

## [0.17.0-alpha] - 2026-10-18

### 新增

- **网关宿主依赖工具版本可见**：`ReportGatewayStatus` 带上的 `gops_version` / `gx_version` 现在落库到
  `gateways`（幂等补列，老库自动加），并随 `GatewayRuntimeStatus` 回到管理面；
  同时出 Prometheus `gateway_gops_info` / `gateway_gx_info`（有值才推）。
  - 为什么由 gwlinkd 探：网关栈由 gops 部署/升级，但容器里看不见宿主 `$HOME/bin`；
    只有宿主侧常驻能探到。页面「网关详情」的 gops / gx 两个读数就来自这里。

### 升级顺序

- 先升 **control 0.16**（字段定义）与 **gateway 0.17**（心跳接收），再升本中心与 gwlinkd 0.14。
- 老 gwlinkd 不带这两个键 → 落 NULL，页面显示「—」，不冒充已安装。

## [0.16.0-alpha] - 2026-10-18

### 新增

- **知识库包管理与下发**：中心把 `wist-knowledge` 当**单制品发布**（复用现有 release 通道：
  `POST/GET /api/v1/admin/releases/wist-knowledge`），新增灰度计划动作
  `push-knowledge-package`。
  - 计划从**已发布的 release 记录**派生 `artifact_url` / `artifact_sha256`（不手输）；
  - `activate`（spec 里的可选字段，缺省 false）随计划下发 —— 知识库**录入 ≠ 生效**；
  - 知识库是单制品：不带多平台清单（`artifacts` 为空）。
- **知识库签名旁文件随包镜像**：发布 `wist-knowledge` 时把 `<来源>.sig` 一并存到中心制品存储，
  使 `<镜像地址>.sig` 可取 —— gwlinkd 交付时会把 `.sig` 落到网关投放目录，配了验签公钥的
  网关才能验签。取不到只告警，不阻断发布。

### 升级顺序

- **先升网关（≥ 0.16.0）与 gwlinkd（≥ 0.13.0），再升中心**：
  - 旧网关没有 `/api/v1/gateway/knowledge-package`（交付会 404，计划条目标 failed）；
  - **旧 gwlinkd 会把 `push-knowledge-package` 当 `upgrade` 执行**，把知识库包当网关包去跑 gops。
- 中心与前端升完后，在「发布计划」页创建知识库下发。

## [0.15.1-alpha] - 2026-10-17

### 修复

- **安装脚本里的升级执行器改为绝对路径**：`install-all` / `install-linkd` 生成 gwlinkd 配置时，
  `GWLINKD_UPGRADER_PROGRAM` 不再写相对名 `gops`，而是 `$INSTALL_DIR/gops` / `type -P gops` 的结果。
  修复 gwlinkd 作为 launchd / systemd 服务运行时 PATH 不含 `~/bin`，升级计划以
  `启动升级执行器 gops 失败: No such file or directory (os error 2)` 落失败。
- **「只装 gwlinkd」脚本头两行误用 `//` 注释**：`curl ... | bash` 时会执行成 `//: is a directory`。
  改成 `#`，并加契约测试禁止生成脚本里出现 `//` 注释。

### 升级注意

- 已部署的网关若要立即生效，重跑一次「只装 gwlinkd」或「全量安装」脚本即可；
  或把 `upgrader_program` 配成 `gops` 的绝对路径。

## [0.15.0-alpha] - 2026-10-17

### 新增

- **手动升级脚本端点**：`POST /api/v1/admin/gateways/{gateway_id}/upgrade-script` —— 按组件 +
  版本命名生成一条 **`curl ... | bash`** 命令（Admin Bearer；URL 带 30 分钟 HMAC 短命签名，
  不塞 admin token）。新增网关面 `GET /api/v1/gateway/upgrade-script` 验签后直接回脚本。
  支持 `gwlink` / `gateway-stack` 别名；`wist-gwlinkd` 复用首次安装逻辑并钉住请求版本，
  `wist-gateway-stack` 下载校验后执行 `gops prj upgrade`。只生成命令/脚本，不建计划、不下发任务。

## [0.14.0-alpha] - 2026-10-17

### 变更

- **gwlinkd 升级计划带摘要**：中心为 `wist-gwlinkd` 的 ① 计划带上 `artifact_sha256`（其余 ① 组件仍不带），
  供宿主侧自更新在覆盖前校验 —— 与地址同源（release 记录）。
- **`install-all` / `install-linkd` 的 gwlinkd 安装布局改为可自更新**：真实二进制落
  `/usr/local/lib/wist-gwlinkd/wist-gwlinkd`（**目录与文件都归运行用户**），
  `/usr/local/bin/wist-gwlinkd` 留符号链接。
  root 拥有的 `/usr/local/bin` 无法被非 root 常驻就地覆盖（原子 rename 需要目录可写）；
  重跑安装脚本即完成迁移。

### 升级注意

- **首次启用 gwlinkd 自更新要先重跑一次安装脚本**：旧 gwlinkd 不认识自更新组件，升级计划会失败；
  重跑后两者同时到位（新本体 + 可写布局）。

## [0.13.0-alpha] - 2026-10-15

### 新增

- **管理面「录入安装包」支持腾讯云 COS 路径一键填充**：`POST /api/v1/admin/cos/resolve` —— 输入
  `bucket/组件/版本`（或 `cos://…` / 带 region 的下载地址）即返回该版本的各平台制品地址 / sha256 / 平台。
  无凭据：按发布命名约定拼对象地址、匿名 `HEAD` 校验并读回 `x-cos-meta-artifact-sha256`（region 未指定逐个试）。
- **网关安装脚本拆出「只装宿主侧 gwlinkd」**：`GET /api/v1/gateway/install-linkd` —— 网关本体已部署时，
  只补装 / 重装宿主侧 `wist-gwlinkd`（一次性接入券鉴权）。

### 变更

- **安装脚本端点改名**：`/api/v1/gateway/install-script` → **`/api/v1/gateway/install-all`**（语义 = 全量安装）。
- **安装材料字段同步改名 / 新增**：`install_script_command` → `install_all_command`，并新增 `install_linkd_command`。
- **错误码改名**：`install_script_unavailable` → **`install_all_unavailable`**；另新增 `cos_path_required` / `cos_resolve_failed`。

### 升级注意

- **需与前端 `wist-center-web >= 0.5.0-alpha` 配套**：页面已改用新端点与新字段 —— 后端与页面不同版会出现
  「拿不到安装命令」。旧端点 / 旧错误码**不再提供**（调用方需同步改）。

## [0.12.2-alpha] - 2026-10-14

### 变更

- **制品推送到 COS 时自带 sha256**：上传的每个对象带自定义元数据 `x-cos-meta-artifact-sha256`
  （COS 只存 MD5 ETag，GitHub 资产摘要过不来）；可用 `coscli stat`（HEAD）读回。`x-cos-meta-`
  是 COS 对自定义元数据的强制前缀。

## [0.12.1-alpha] - 2026-10-13

### 变更

- **发布时可选把制品推送到腾讯云 COS**：打 tag 时新增 `upload-cos` job，把各平台 tarball 上传到
  `cos://<桶>/wist-center/<tag>/` 与 `.../latest/`（未配置 `COS_BUCKET` 时自动跳过，不影响发布）。

## [0.12.0-alpha] - 2026-10-13

### 变更

- **去掉 `~/.wist-center/` 这个隐藏默认落点**：中心配置与 CA 路径不再依赖 `$HOME/.wist-center/`。
  - 默认配置文件：`~/.wist-center/wist-center.toml` → **当前目录的 `wist-center.toml`**（与 gateway 同口径）；
  - 控制中心 CA（`security.ca_cert_path` 的默认）→ **`<配置目录>/ca/control-center.pem`**；
  - 网关客户端 CA（**CA-G** 的默认）→ **`<配置目录>/ca/gateway-client-ca.{pem,key.pem}`**。
  于是发布态只需把站点身份目录只读挂到 `<配置目录>/ca` 即可 —— CA-G **存在就只读加载、不写盘**。
  模板 / 示例的 `ca_cert_path` 改为相对写法 `ca/control-center.pem`。
- **网关安装脚本**：目标机侧存中心 CA 的 `$HOME/.wist-center/ca` → **`$HOME/.wist/ca`**。

### 修复

- **容器内 `$HOME` 不可写导致启动崩溃**：中心默认在 `$HOME/.wist-center/ca` 生成 CA-G，而镜像里
  `wist` 是系统用户、`/home/wist` 不存在且 `/home` 属 root → `failed to create /home/wist/.wist-center/ca:
  Permission denied`（容器反复重启、`/api` 拿不到）。改为「配置目录」基准后，只要把 CA-G 放进
  `<配置目录>/ca`（发布态 = 只读挂载的 `identity/center/`）就不再尝试写盘，崩溃从根上消失。

## [0.11.0-alpha] - 2026-10-13

### 新增

- **公开版本端点 `GET /api/v1/version`**（**无鉴权**）：返回编译期版本（`CARGO_PKG_VERSION`），
  供页面左下角常驻显示「前端 + 后端」两个版本号（未登录也要能看）。与网关侧同口径。

### 变更

- **网关安装脚本（`curl … | bash`）适配 gwlinkd 配置分层**（需 `wist-gwlinkd >= 0.9.0`）：
  现场选择写进 values 后由 `scripts/init-gwlinkd-pub.sh` 按缺写入 `identity/gwlinkd/pub.env`
  （**`.env` 形态**的现场态，升级 / 重渲**永不覆盖**）；新增 `GWLINKD_IDENTITY_DIR`，中心信任锚路径改为
  `identity/gwlinkd/control-center.pem`；网关环回面信任锚 `GATEWAY_SELF_CA` 随身份归位改指
  `identity/gateway/public/gateway-ca.crt.pem`（旧值指向已废弃的 `configs/gateway/state/gateway-ca.crt.pem`，
  会让 gwlinkd 启动即报「读取信任锚失败」）；`service install` 追加 `--pub-config`（否则进程拿不到现场态路径，
  会报“未接入上级”）。
- **配置分层（三文件 recipe，对齐 `foundation/layered-config-recipe.md`）**：站点事实
  `[server] public_url` 从主配置改成**现场态**，按「声明 / 值」分开：声明 `wist-center-pub.toml`
  只写 `${VAR}` 引用、不含值（可随版本重渲）；真值在同目录 `.env`（唯一写者，绝不重渲）。
  加载改用共享 crate **`wist-config`**（`LayerSpec` + `load_layered_toml`）：「进程环境 > 同目录 `.env`」
  插值 `${VAR}` → 与主配置**无重复叶子**合并；未定义且无默认 → 拒启。
  `init-config` 一并写出声明 + `.env` 骨架；`wist-center.toml` 模板与 `examples/local-dev.toml` 去掉
  `public_url`。注：旧现场若主配置仍带 `public_url`，与声明撞键会**拒启** —— 重渲一次主配置即可。
  env `WARP_INSIGHT_CENTER_PUBLIC_URL` 仍可覆盖。

## [0.10.0-alpha] - 2026-10-11

### 变更

- **运行日志改用共享 crate `wist-log`**：删掉本仓 `logging.rs`，`[log]` 段统一由 `wist_log::init`
  装配（级别 / 格式 / 落点 / 轮转），与 gateway / gwlinkd / agentd 同口径；键名规范为 `max_seconds`
  （旧名 `max_age_seconds` 以 alias 继续接受）。依赖同时收 `wist-release 0.6`（新增安装包**包名**
  解析，本仓发布校验的「组件 ↔ 包」一致性用它）。
- **配置支持从密钥文件解析 `${SEC_...}`**：引入 `orion-sec` / `orion-variate`，配置文件里的
  `${VAR}` / `${VAR:default}` 由 `secret_dict()`（进程环境变量优先，其次密钥文件）解析；密钥类值
  推荐写 `${SEC_...}`，从 `WIST_CENTER_SEC_FILE` 指向的密钥文件（YAML，键自动规范成 `SEC_<UPPER>`）
  取，默认 `./.galaxy/sec_value.yml` / `~/.galaxy/sec_value.yml`。**未解析的占位符 fail-closed**
  （拒绝启动，不把 `${SEC_...}` 当字面值用）；显式指定的密钥文件缺失 → 明确报错。
  如此 `admin_token` / `hmac_secret` 不再以明文写进配置文件。

### 移除

- **移除环境变量 `WARP_INSIGHT_CENTER_ADMIN_TOKEN`**：管理 token（`server.admin_token`）不再有
  env 覆盖，**唯一来源是配置文件**（生产/栈里写 `${SEC_CENTER_ADMIN_TOKEN}`，由密钥文件解析）。
  避免“文件与 env 两份值不一致、到底哪份生效”的踩坑。注：配置文件里的 `${VAR}` 仍可按名字
  从**进程环境变量**展开（orion-sec 机制），但不再有专门的 admin token env 覆盖。
  **破坏性**：依赖该 env 的部署/脚本需改为写配置文件。

## [0.9.0-alpha] - 2026-10-10

### 新增

- **网关归档 / 取消归档**：`POST /api/v1/admin/gateways/{gateway_id}/archive` —— 归档是**标记**
  （默认视图隐藏、历史保留、可一键恢复），仅允许归档**离线**网关；在线网关拒绝（要停先在网关上停）。
- **重派失败的升级目标**：`POST /api/v1/admin/rollout-plans/retry` —— 把一份失败计划里的失败目标
  重派成**一份新计划**（新 `plan_id`、单阶段、直接放行）。必须新建而非改回原计划：网关按 `plan_id`
  去重，改状态是「假重试」（网关永不重跑）；原计划原样留作历史。
- **前置环境准备脚本**：`GET /api/v1/gateway/prepare-script` —— 公开、无令牌的 `curl ... | bash`，
  补齐 `tar` / `docker` / `docker compose` 等依赖，可先于安装单独跑。

> 本版**实际随包**包含 0.8.0 变更记录中已宣告、但未随 0.8.0 制品一起发布的安装脚本能力
> （`GET /api/v1/gateway/install-script` + 宿主侧 `wist-gwlinkd` + 制品 sha256 校验）。

### 变更

- **运行日志配置化（`[log]` 段）+ 全量接入 `log` facade**：新增 `[log]`（`level` 过滤器指令、
  `format` `text`|`json`、`file` 写文件、`max_bytes`/`keep_files`/`max_age_seconds` 自轮转；相对路径
  按配置目录解析），优先级 **`RUST_LOG` > `[log] level` > 缺省 `info`**。启动 / 监听 / TLS 握手与
  连接失败 / 各面诊断从 `println!` / `eprintln!` 改走 `log`（缺省 stderr，交给容器 / journald；
  配了 `file` 就写文件并自轮转，**不要再挂 logrotate**）。日志在读到配置之后初始化；配置读不了
  时退 stderr，并打印**完整因果链**（不再只出 `Debug`）。
- **5xx 不再回内部细节**：500 / 502 的响应体只出通用话术，SQL / 路径 / 上游报错等移进 `log::error!`
  （完整因果链），避免把库内细节暴露给调用方；4xx 仍是明确的客户端错误文案。
- **错误响应统一为 `{ "error": { code, message, … } }` 信封 + 稳定错误码词表**：中心这一层
  此前是裸 `(StatusCode, String)`。现全部走 `api::error::ApiError`，`code` 来自唯一词表 `api::codes`
  （网关面 / 发布 / 灰度 / 安装脚本 / 鉴权 / 限流各域）；`severity` / `retryable` 按 status 默认填。
  **破坏性（wire）**：错误体不再是纯文本 —— 消费方（网关 / gwlinkd / 管理前端）改按 `error.message`
  / `error.code` 解析（网关侧按子串判 401 子原因仍兼容）。
- **非 handler 错误也走同一信封**：未命中路由（`404` `route_not_found`）、方法不允许（`405`
  `method_not_allowed`）、请求体 / 查询参数反序列化失败（`invalid_request_body` / `invalid_query`）
  此前绕过信封（axum 默认空体 / 纯文本且不落日志）—— 现统一折成 `ApiError`，并落 `log::warn!`。
- **灰度建计划的校验错误按具体原因给码**：`invalid_action` / `invalid_spec` / `invalid_deadline` /
  `invalid_timeout` / `invalid_phase_plan` / `no_failed_targets`（此前一律 `invalid_rollout_plan`，
  消费方无法按原因分支）。
- **一次性凭据 / 配置类响应加 `Cache-Control: no-store`**：`regist_token` / `link_token` / 客户端证书
  bundle / 初始化配置等只应交付一次的内容，以及相关 401（网关身份 / 接入券 / 管理 token）均不得被缓存。
- **瞬时上游故障的日志降噪**：`502` / `503` / `504`（依赖不可用 / 超时，接收方重试即可）改记
  `log::warn!`，不再与真 `500` 同级。

## [0.8.0-alpha] - 2026-10-09

### 新增

- **脚本安装命令内置宿主侧 `wist-gwlinkd`**：`GET /api/v1/gateway/install-script` 生成的脚本在拉起
  gops/gx 与 gateway-stack 之后，按宿主平台从中心**最新已发布**制品取 `wist-gwlinkd`：装到
  `/usr/local/bin`、配置/身份放**部署用户**家目录 `~/.wist-gwlinkd/`（`control_center_endpoint`=中心、
  `trust_bundle`=中心 CA、`gateway_self_endpoint`/`gateway_self_ca`=网关环回自述面、`upgrade_project_dir`=工程根），
  再用 `wist-gwlinkd service install --system --run-as <部署用户>` 装成**系统级、非 root 运行**的
  常驻服务（开机自启 / 崩溃拉起；身份回写与 gops 升级都落在部署用户属主下）—— 一条命令即让新网关
  既起得来、又能接入中心。`wist-gwlinkd` **未发布时不阻塞**：脚本照常生成，只跳过该步并明确提示。
- **制品下载改为带 sha256 校验**：安装脚本对 gops / gx / gwlinkd 的下载都按中心制品摘要校验
  （无 `sha256sum`/`shasum` 时跳过并提示），不再只靠 TLS 传输完整。
- **发布② 「Agent 包下发」回带多平台清单**：`GET /api/v1/gateway/upgrade-plan` 在 `action=push-agent-package`
  时回带 `artifacts`（该版本**全部平台**的 `{platform, artifact_url, artifact_sha256}`；按平台名归一化去重、
  同平台取最新、跳过缺摘要/无平台的记录），供 gwlinkd 把各平台包一并交付网关托管（机队平台可 ≠ 网关主机平台）；
  ① 升级仍用单值 `artifact_url`。契约 `wist-control 0.13.0`。见设计 `edge/agent-package-push-to-gateways.md`。

### 变更

- **对齐生态版本**：`wist-control` `0.13 → 0.14`（连带 `wist-shared` `0.1 → 0.2`）、
  `wist-error` `0.1 → 0.2`（连带 `orion-error` `0.8 → 0.9`）。纯版本 pin，无行为变更。

### 修复

- **下架（`expired`）的版本不再派发**：① 升级与 ② 包下发的制品解析都跳过 `status == "expired"` 的 release
  记录（只跳过**显式** `expired`，历史缺省状态视为可派发）—— 避免把已下架的制品派给网关。

## [0.7.1-alpha] - 2026-10-08

### 修复

- **升级计划按平台派生制品地址**：`GET /api/v1/gateway/upgrade-plan` 新增可选 query `platform`
  （网关自述 target-triple）。多平台组件（`galaxy-ops` / `galaxy-flow` 一次发 macOS-ARM +
  Linux x86_64/ARM64）此前按 `(component, version)` 反查只取**第一条**记录 —— 会把 Linux 制品
  派给 macOS 网关，网关侧架构护栏拒装（`架构校验失败，未覆盖 gops：制品操作系统 linux 与本机 macos 不符`）。
  现在按 完整三元组 ＞ 同平台家族（忽略 gnu/musl）＞ 无平台概念的包 挑，挑不到就不带地址
  （回落版本），绝不派错平台。老网关不声明 `platform` 时只在「唯一候选 / 无平台概念的包」时派生。

### 变更

- **Linux 制品改为静态 musl**：发布矩阵从 `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu`
  收敛为 `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl`（macOS 仍 `aarch64-apple-darwin`），
  构建时装 `musl-tools` 并把 C 依赖（`ring` / rustls 的 aws-lc-rs）的 `CC`/链接器指向 `musl-gcc`，产出**静态链接**二进制。
  docker 作业（多架构镜像）随之改取 musl 制品（`staged` / 解包文件名同步）。满足控制中心「三平台、不出现 glibc」的平台集。

## [0.7.0-alpha] - 2026-10-07

### 变更

- **发布包摘要（`expected_sha256`）改为必填**：`POST /api/v1/admin/releases/:component` 缺摘要即 400
  （请求体不合契约时为 422）——不再「不给就只记算出的摘要」，包没有可校验的摘要就不收。

## [0.6.0-alpha] - 2026-10-07

### 变更

- **灰度发布计划在中心落地（`Control.Rollout`）**：管理面入口统一为 `/api/v1/admin/rollout-plans`
  （创建/列出/批准/推进/查看；阶段仍由服务端按阶梯切）。计划只存「动作 + 参数（`spec`）+ 阶段 +
  逐目标条目」；网关拉取（`GET /api/v1/gateway/upgrade-plan`）时把本阶段条目标 `dispatched`，
  结果回执回填条目并按闸门推进；末阶段有失败落 `failed`、否则 `completed`。
- **回执状态归一化**：网关上报的 `done` / `rolled_back` / `unverified` 归一为 `succeeded` / `failed`。
  此前只认 `succeeded`/`failed`，导致升级**成功后**计划卡在 `rolling`（口径在共享 crate
  `wist-release::rollout::entry_status_for`）。
- 旧记录（`pending/approved` + `steps` + `targets`）读取时自动折算成新形状（幂等）。

## [0.5.7-alpha] - 2026-10-06

### 变更

- **升级计划的灰度阶段改为服务端算**：创建计划不再由客户端传 `steps`，只传 `phase_count`，中心按
  固定阶梯（1 个金丝雀 → 10% → 30% → 70% → 全量）切出**互不重叠、一把铺满**的阶段。
  口径来自共享 crate `wist-release::rollout`（中心与网关同一份）—— 这也是该模块第一个 Rust 消费方：
  以前阶梯只活在前端预览里，「阶段互不重叠」只在界面上成立。
  - 请求体**破坏性变更**：`steps` → `phase_count`（`1` = 不分批、一把到位）。
  - 阶段数不可用（`0` / 大于台数 / 目标为空）→ **400**，不再是安静地给一个空阶段。
  - `step_index` 改为从 **1** 起（与网关侧 `phase_index` 同口径）。

## [0.5.6-alpha] - 2026-10-06

### 安全

- **堵住制品路径穿越**。`component` / `version` / `filename` 会拼进
  `{artifact_dir}/{component}/{version}/{filename}` 与对象存储 key，此前**未做任何校验**：
  `component = ..` 能逃出制品目录。现在：
  - 管理面发布对 `component` / `version` 不是「安全路径段」直接 **400**；
  - **未鉴权**的制品下载路由对三段任一不安全一律 **404**（不再区分 400/404，不给探测者 oracle；
    `%2F` 解出来的分隔符同样被拒）—— 这条最重：它等价于任意文件读；
  - 存储层再兜一道（不依赖调用方记得校验）。

  判据统一取自共享 crate 的 `is_safe_path_segment`。

### 变更

- 安装包内核改由共享 crate **`wist-release` 0.2** 提供（此前内联在本仓，与网关各一份）：取包 /
  摘要 / 身份解析 / 命名 / 路径段校验都只有一份实现。两处**修正性**行为变化：本机路径来源现在
  也受大小上限（此前只有 http 分支拦）；版本比对认大写 `V` 前缀（此前包内自报 `V1.2.3` 与手输
  `v1.2.3` 会被误判成版本不符）。

## [0.5.5-alpha] - 2026-10-06

### 变更

- **制品下发 URL 改用来源原名**（取代 0.5.4 的 `pkg-<sha16>.扩展名`）：落盘 / 下发文件名取来源末段
  （`galaxy-flow-v0.16.1-alpha-x86_64-unknown-linux-musl.tar.gz`）—— URL 末段就是原名，人看着清楚、
  下载即得可用文件。**内容寻址退回 DB**：`release_records.package_sha256` + `(component, version, sha)`
  幂等去重（不再是文件名）。名字取不到 / 危险（`.`,`..`）→ 回落 `{component}-{version}.bin`（防路径穿越）。
  相应地删掉不再用的 `infra::package_id_for_sha256`。

## [0.5.4-alpha] - 2026-10-06

### 修复

- **制品下发 URL 丢文件名**：内容寻址后文件名是 `pkg-<sha256[:16]>`、**没有扩展名** —— 点开下载得到
  一个没法用的裸文件（系统/工具不知道是 `tar.gz`）。现在叶子带上**来源的归档扩展名**
  （`pkg-<sha16>.tar.gz`）；URL 仍内容寻址（`artifact_extension()`）。

## [0.5.3-alpha] - 2026-10-06

### Added
- **记下网关对外域名**：注册（`POST /api/v1/gateway/register`）与周期状态上报
  （`POST /api/v1/gateway/status`）带来的 `public_base_url` 落库；`GatewayRuntimeStatus` 视图回带，
  网关列表据此展示「域名」。状态上报不带（老网关 `None`）时**保留**已落值，不抹掉。
- **升级计划带中心派生的制品地址**：网关拉取升级目标（`GET /api/v1/gateway/upgrade-plan`）时，
  中心按 `(component, target_version)` **反查已发布的 release**，把镜像后的绝对地址放进
  `GatewayUpgradePlan.artifact_url`；执行器据此取件。无对应 release（未发布过）则不带 → 网关回落用版本。
- **升级包管理向 gateway 的 agent 包对齐**：发布（`POST /api/v1/admin/releases/:component`）的来源
  现在既接 **https URL** 也接**本机绝对路径**；读到的内容算 **sha256** 并落库
  （`release_records.package_sha256`），可带可选 `expected_sha256` **核对**（不符 502、不落记录）；
  同一 `(component, version)` 的同一份内容重复发布按**幂等**返回（不重复下副本）。
  内核在 `src/infra/package.rs`（**刻意与 gateway 重复**，见文件头 NOTE 与设计 §7）。
- **版本号不再手输，由包地址自动解析**：发布（`POST /api/v1/admin/releases/:component`）的 `version`
  改为**可选** —— 不传就从包内目录名 / 来源文件名解析（`read_package_identity`），传了才与解析值**核对**
  （归一化 `v` 后不符 → 400）；两边都解析不出 → 400（不静默落空版本）。身份解析**不写死组件名**，
  先看包内首条目目录名、读不出再回落来源文件名 —— 覆盖 **agentd 包**（目录名带 version+triple）、
  **gateway-stack 包**（顶层 `sys/…`，只能从文件名读）、**galaxy-ops / galaxy-flow 包**。
  镜像后落库的文件名取内容寻址的 **`pkg-<sha256[:16]>`**（与网关侧同式）。依赖新增 `flate2` / `tar`。

### Changed
- **依赖**：`wist-control` `0.8` → `0.9`。`gateways` 表加列 `public_base_url`
  （`docker/initdb/01_schema.sql` 幂等补列）。

## [0.5.2-alpha] - 2026-10-06

### Changed
- **网关面注册/凭据报文体改用模型生成类型**：`POST /api/v1/gateway/register`、
  `credentials:renew`、`credentials/verify` 的请求/响应改用 `wist-control 0.8` 的
  `RegisterGateway` / `RenewGatewayCredential` / `VerifyGatewayCredential` / `GatewayEnrollmentResult` /
  `GatewayCredentialBundle` / `GatewayCredentialVerificationResult`（原 `wist-contracts::gateway_control`）。
  **线上 JSON 不变**（时间戳仍为 RFC3339 串）。
- **依赖**：`wist-control` `0.7` → `0.8`；**移除 `wist-contracts` 依赖**（本仓只用过 `gateway_control`）。

## [0.5.1-alpha] - 2026-10-06

### Changed
- **网关上报的 agent 状态报文体改用模型生成的类型**：`POST /api/v1/gateway/agents/status`
  请求/响应改用 `wist-control 0.7` 的 `ReportAgentStatus` / `AgentStatusAcceptedReturned`
  （删除本仓本地定义的 `AgentStatusReportRequest` / `AgentStatusEntry`）。**wire 不变**（字段一一对应），
  升级本制品即可，网关侧无需同步改动。
- 依赖升级：`wist-control` `0.6` → `0.7`。

## [0.5.0-alpha] - 2026-10-05

### Changed（不兼容）
- **接入券改名（bootstrap → link）**：网关一次性「置备引导券」统一更名为**接入券**（link token）。
  它只在网关**首跑接入**（`link-upstream`）时用一次 —— 容器部署/启动本身不需要它，名字不应暗示「启动引导」。
  - 管理面路由 `POST /api/v1/admin/gateways/{id}/setup-token` → `.../link-token`；
    响应字段 `setup_token` → `link_token`、`bootstrap_expires_at` → `link_expires_at`。
  - 配置项 `security.bootstrap_ttl_seconds` → `security.link_ttl_seconds`；
    env `WARP_INSIGHT_CENTER_BOOTSTRAP_TTL_SECONDS` → `WARP_INSIGHT_CENTER_LINK_TTL_SECONDS`。
  - 库列 `bootstrap_token_hash` / `bootstrap_token_expires_at` → `link_token_hash` / `link_token_expires_at`
    （该列本周期新增、尚未发布，直接改名，无迁移）。
- **接入凭据不再随 create 交付**：`POST /api/v1/admin/gateways/instances` 只建实例，响应**只含实例视图**
  （删 `install`）；一次性接入券改由 `POST /api/v1/admin/gateways/{id}/link-token`（**生成/轮换**）产出、
  页面一次性展示（设计 `gateway-secure-registration.md` §6/§8）。请求体的 `token` 字段一并移除。
- **安装命令不再向网关容器注入初始化 URL / 接入券**：这些 env（`WIST_GATEWAY_INIT_URL` /
  `WIST_GATEWAY_BOOTSTRAP_TOKEN`）在本仓无任何读取方，且接入发起方已改为宿主侧 `wist-gwlinkd`
  （设计 §6「集成发起方」）—— 容器启动本身不需要接入券。

### Added
- **接入券短 TTL（可配）**：接入券带到期时刻，**默认 15 分钟**，过期即不可用
  （`consume_link_token` 拒绝）；「生成/轮换」响应新增 `link_expires_at`。
  - 配置项 `security.link_ttl_seconds` / env `WARP_INSIGHT_CENTER_LINK_TTL_SECONDS`（须为正整数）。
- **网关状态富化**：中心视图（`gateway_runtime_status` / `GatewayStatusView`）新增
  `uptime_seconds` / 机队（`agent_count` / `online_agents` / `offline_agents` / `last_seen_lag_seconds`）/ 存储（`store_bytes`）/
  数据面（`ingest_accepted_total` / `ingest_rejected_total` / `last_ingest_at`）/ 主机（`memory_total_bytes` / `load_1m|5m|15m` /
  `disk_usage_percent` / `disk_total_bytes` / `disk_available_bytes`）（对齐 `wist-control` 0.6.1；老网关缺键 → `null`）。
- **富化指标进 VictoriaMetrics 时序**：上报时同步推送 `gateway_uptime_seconds` / `gateway_agent_count` /
  `gateway_online_agents` / `gateway_offline_agents` / `gateway_last_seen_lag_seconds` / `gateway_store_bytes` /
  `gateway_ingest_accepted_total` / `gateway_ingest_rejected_total` / `gateway_last_ingest_timestamp_seconds` /
  `gateway_memory_total_bytes` / `gateway_load1|load5|load15` / `gateway_disk_usage_percent` / `gateway_disk_total_bytes` /
  `gateway_disk_available_bytes`（除 up/info/health 外**有值才推**）；历史查询与中心 Web 趋势图同步扩展。

### 数据库
- `gateways` 表新增 `link_token_expires_at`（含 `wist-center-stack` 同源 schema 副本需同步）。

## [0.4.0-alpha] - 2026-10-04

### Changed（不兼容）
- **网关凭据改为客户端证书（mTLS）**：
  - `register` 用 **CA-G** 按网关 CSR 签「每网关一张」客户端证书（长期身份），登记指纹；
    回执 `GatewayCredentialBundle` 只带 `certificate`（删 `bearer_token` / `auth_scheme` / `expires_at`）。
  - `renew` 改为**证书轮换**（当前证书证明身份 + 新 CSR → 新证书，旧证书作废）。
  - `status` / `agents/status` / `upgrade-plan` / `upgrade-result` / **已置备的** `link-upstream`
    鉴权改为**由客户端证书认人**（删运行期 bearer）。
- `link-upstream` **首次置备**仍用一次性 bootstrap bearer —— 那是引导券，不是长期身份。

### Added
- **服务端 TLS/mTLS 监听（甲）**：配了 `server.server_cert_path` / `server.server_key_path` → 起 HTTPS，
  以 `WebPkiClientVerifier` 校网关客户端证书（信任 CA-G），握手后把网关身份注入请求；
  未配 → 明文 HTTP（dev / 反代兜底）。
- 配置项：`server.server_cert_path` / `server.server_key_path`（+ env `WARP_INSIGHT_CENTER_SERVER_CERT_PATH` / `_KEY_PATH`，须成对配）。
- 依赖：`wist-contracts`（0.2）/ `rcgen` / `x509-parser` / `rustls` / `rustls-pki-types` / `tokio-rustls` / `hyper` / `hyper-util`。

### Fixed
- 注册前先校验 CSR 可解析：坏 CSR 不再白白消耗一次性注册 token。
- CA-G 文件半在场（只有证书或只有私钥）报错，不自动重生（避免换 CA 使已签证书全部失效）。
