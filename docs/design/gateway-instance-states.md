# 网关实例状态模型：一个阶段、两个开关、两个读值

**状态**：【已落地】 · 2026-12-02 · 影响 `wist-center` / `wist-center-web`

> **本稿要定的事**
> 1. 网关"状态"到底有几个维度 —— 哪些是状态、哪些是遥测、哪些是人工标记；
> 2. 每个读值由谁写、按什么规则算，"从未上报 / 离线"怎么分；
> 3. 隔离、归档两个开关为什么不能合并进生命周期；
> 4. 现状的已知缺口与已收口项（`Failed` 已从契约删除，`Running` 已改名 `Linked`）。
>
> 本文只描述**已实现**的口径；未定的方向集中写在 §6/§8。

---

## 1. 一句话

实例本身只有一个状态字段 —— `lifecycle_state`（接入进度）；运行期判断来自**遥测派生**；
隔离与归档是两个**正交的人工开关**；"有效"是"可达 × 健康"的**合成判断**，不落库。

```mermaid
graph TD
  L["lifecycle_state：接入阶段"] --> S["网关实例"]
  T["遥测：status / health / last_seen_at"] --> S
  A["archived_at：人工开关"] --> S
  Q["quarantined_at：人工开关"] --> S
  T --> R["reachability：派生三值"]
  R --> E["有效：可达 × 健康（不落库）"]
  T --> E
```

## 2. 五个读值

| # | 读值 | 取值 | 载体 | 谁写 | 影响什么 |
| --- | --- | --- | --- | --- | --- |
| 1 | 纳管阶段 | `Provisioned` / `Initializing` / `Linked` | `gateways.lifecycle_state` | 中心 | 「待接入 / 已接入」分组、详情页阶段徽标 |
| 2 | 可达性 | `never_reported` / `online` / `offline` | 派生（`status` + `last_seen_at`） | 中心 | 在线徽标、离线计数、归档入口是否给 |
| 3 | 健康 | `healthy` / `degraded` / `unhealthy` / `unknown` | `gateways.health` | 网关自报 | 健康徽标（只在在线时代表"当前"） |
| 4 | 下发闸门 | 正常 / **已隔离** | `gateways.quarantined_at`（+ `quarantine_reason`） | 人工 | 能否被选成下发目标、命令是否入队 |
| 5 | 视图归属 | 默认 / **已归档** | `gateways.archived_at` | 人工 | 是否出现在默认视图 |

**不在这张表里的**：`customer_id` / 绑定状态属于**数据面身份**，存在 `gateway_customer_bindings`，
与网关实例状态正交（一台机器可以既离线又已绑定，二者互不影响）。

## 3. 逐个读值

### 3.1 纳管阶段（`lifecycle_state`）

```mermaid
stateDiagram-v2
  [*] --> Provisioned: 创建实例
  Provisioned --> Initializing: register / link-upstream（发证）
  Provisioned --> Linked: 第一次状态上报
  Initializing --> Linked: 第一次状态上报
  Linked --> Linked: 每次上报（不推进）
```

| 转变 | 写入点 |
| --- | --- |
| → `Provisioned` | `create_gateway` |
| `Provisioned` → `Initializing` | `mark_gateway_initializing`（`register`、`link-upstream`；只从 `Provisioned` 起跳） |
| 任意 → `Linked` | `upsert_gateway_status`：**无条件**置 `Linked`，只要收到一拍状态上报 |

两条容易误读的语义，写在这里给页面文案用：

- `Linked` ≈ **"至少上报过一次"**，不是"正在运行"。掉线三个月的机器仍然是 `Linked`。
  （旧名 `Running` 就是因此改名；读旧值 `Running` 时按 `Linked` 处理，见 §6.1。）
- `Initializing` ≈ **"已发证，还没第一次上报"**，不是"正在初始化某个流程"。

### 3.2 可达性（派生，服务端算）

gwlinkd **只在自己活着时上报**（每 30s），**从不主动发 `offline`**。只看存的 `status`
字符串会让死掉的网关永远显示在线，所以在线必须叠加新鲜度：

```
reachability =
  last_seen_at 为空                       → never_reported
  status == "online" 且 now-last_seen ≤ 90s → online
  其余                                     → offline
```

- 90s = 3 × 上报周期，常量 `GATEWAY_ONLINE_WINDOW_SECONDS`（与网关侧 linkd-status 失联阈值同口径）。
- `last_seen_at` **只有状态上报会写**（`register` / `link-upstream` 都不写）→ `NULL` 精确等价于
  "从未上报"，不是猜的。
- 派生在服务端（`admin_ops::gateway_reachability`），前端不重复实现窗口常量。

**为什么必须显式给三值**：状态接口只返回**上报过**的网关，列表里"缺席"有歧义
（从未上报 / 被 `include_archived=false` 过滤掉），而单查接口对从未上报返回 `404 gateway_not_reported`。
把"从未上报"当成"离线"，处置方向正好相反：前者是继续部署，后者是排障。

### 3.3 健康（`health`）

- 网关自报，中心原样透传；没报 → 视图给 `unknown`。
- 只有 `reachability == online` 时它才代表"当前"；离线时是**最后一次上报的残留值**。
- 控制台四值：健康 / 降级 / 不健康 / 未知（`GatewayHealthBadge`）。

### 3.4 下发闸门（`quarantined_at`，本次新增）

**语义**：中心不再向它发起任何下发；状态上报与所有只读查询照常。

| 入口 | 隔离时的行为 |
| --- | --- |
| 建发布计划 / 重派失败目标 | `409 gateway_quarantined`，点名是哪几台 |
| 网关拉计划 `GET /gateway/upgrade-plan` | 一律当"没有计划"（拦"先建计划后隔离"的窗口） |
| 命令派发 `POST /admin/commands/{id}/dispatch` | `409` |
| 单机命令：重启 / 体检 / 立即刷新 / 调查 / wparse 发布 | `409`（`ensure_gateway_dispatchable`） |
| 绑定客户（本质是一次 `bind-tenant` 命令） | `409` |
| 网关轮询 `GET /gateway/commands` | `204`，不租命令（已入队的也不发） |
| 状态上报、列表、详情、历史、回执 | 照常 |

三条刻意的取舍：

1. **对在线网关同样合法** —— 常见场景就是"这台先别再升级 / 重启了"，而它正是在线。
2. **不自动解除** —— 隔离是人的决定，不能因为网关重连就被抹掉（与归档相反）。
3. **隔离时收尾进行中计划里它还没下发的条目**（`pending` → `failed`，`detail` 写明"已隔离"）：
   不收尾的话，阶段永远等不到它，计划会卡在 `rolling`（推进闸门只认 `succeeded` / `failed`）。

### 3.5 视图归属（`archived_at`）

- 只允许归档**离线**网关（在线回 `409 gateway_online_cannot_archive`）。
- 默认视图（态势 / 实例总览）不再展示；实例列表带 `include_archived=true` 可取回。
- 重新上报 `online` 或换证注册时**自动清空** —— "回来了就回到正常"。
- **不改变** `lifecycle_state`：归档是可见性，不是阶段回退。

**与隔离的区别（刻意不同，别合并）**：

| | 归档 | 隔离 |
| --- | --- | --- |
| 目的 | 从默认视图收起来 | 别碰它（仍在视图里） |
| 在线网关 | 拒绝 | **允许** |
| 自动解除 | 是（重新上线即清） | **否**（人工解除） |
| 影响 | 可见性 | 下发闸门 |

### 3.6 有效（合成判断，不落库）

| 可达性 | 有效 |
| --- | --- |
| `never_reported` | 未知（从未上报） |
| `offline` | 上次 `<健康 / 降级 / 不健康>` · `<多久前>`，不参与告警 |
| `online` | 当前 `health` |

理由：离线三天但最后一次自报 `healthy`，不能一直读成"健康"；`unknown` 也不能被二值化成
"健康"或"异常"——它恰恰是"还没数据"，处置方式不同。

## 4. 不变量

- **I1** `last_seen_at IS NOT NULL` ⇔ `lifecycle_state = 'Linked'`（两者由同一条 SQL 写入）。
  **这是实现巧合，不是契约**：消费方要判"是否上报过"，请用 `reachability` / `last_seen_at`。
- **I2** `archived_at IS NOT NULL` ⇒ 可达性不会是 `online`（归档要求离线 + 上报即清）。
- **I3** 隔离 / 归档都不改变 `lifecycle_state`。
- **I4** 隔离可与任意阶段、任意可达态叠加；归档可与隔离叠加。
- **I5** 状态接口 = "已上报"子集；实例接口 = 全量（按 `include_archived` 过滤）。

## 5. 接口映射

| 字段 | 实例视图 `/admin/gateways/instances` | 状态视图 `/admin/gateways/status` | 备注 |
| --- | --- | --- | --- |
| `lifecycle_state` | ✅ | ✗ | 只有实例视图带阶段 |
| `last_seen_at` | ✅ | ✅ | 原始证据 |
| `reachability` | ✅ | ✗ | 派生三值；状态视图只有 `status` 二值 |
| `health` | ✗ | ✅ | 健康只在状态视图 |
| `quarantined_at` / `quarantine_reason` | ✅ | ✗ | `GatewayRuntimeStatus` 是外部 crate 类型，加字段要发版 |
| `archived_at` | ✅ | ✗（靠 `include_archived` 过滤） | |
| `customer_id` / `binding_status` | ✅ | ✗ | 另一个域 |

生命周期历史 `/admin/gateways/{id}/lifecycle` 只记录 §3.1 的三种转变。

## 6. 缺口与收口情况

### 6.1 已收口

| # | 问题 | 做法 |
| --- | --- | --- |
| G1 | `Failed` 没有任何写入方 | **已从契约删除**：模型 `GatewayInstanceLifecycleState` 去掉该变体（`wist-control` 0.25）；旧库里残留的 `'Failed'` 在读取时归一到 `Provisioned` |
| G2 | 态势页看不到隔离 | 页面层 join 实例视图（状态视图是外部 crate 类型，带不了这个字段），卡片加琥珀描边 + `已隔离` 徽标，列表头显式计数；发布候选同理。契约未变，join 是过渡方案 |
| G3 | 隔离原因无法录入 | 详情页隔离前提供一行可选原因（≤200 字，后端已有校验）；解除时后端与页面一并清空 |
| G5 | `Running` 字面容易被读成"在跑" | **已改名 `Linked`**（`wist-control` 0.25）；读取兼容旧值 `Running`，下次上报即改写为新值；控制台文案改为「已接入」 |

### 6.2 仍开放

| # | 缺口 | 影响 | 建议 |
| --- | --- | --- | --- |
| G4 | 隔离不撤销**已入队**命令，只暂缓 | 解除隔离后旧命令会继续被拉走 | 已确认维持现状（D4）：要"冻结"得给命令队列加撤回语义，属独立改动 |

## 7. 控制台映射

- **实例页分组**：`lifecycle_state != Linked` 归入「待接入」，其余归入「已接入」。
- **卡片徽标优先级**：已归档 > 可达三值（在线/离线/无上报）> 阶段徽标；隔离 / 身份漂移作为附加徽标。
- **详情页页头**：阶段徽标 + `有效` 合成徽标（§3.6）+ `已隔离` 附加徽标 + 右上角「隔离 / 解除隔离」；隔离前可填原因。
- **态势页**：在线/离线仍来自状态视图；隔离由实例视图 join 标出（琥珀描边 + 徽标 + 列表头计数）。
- **发布计划候选**：排除已隔离（`useDispatchableFleet`），候选块下注明被排掉的台数。

## 8. 决策记录

| # | 决策 | 理由 |
| --- | --- | --- |
| D1 | 隔离**不**做成第 5 个 lifecycle state | 两者正交：在线的 `Linked` 网关最需要被隔离，解除时也不该回退生命周期 |
| D2 | 可达性由服务端派生三值 | 90s 窗口是中心常量；前端各写一份必然漂；"缺席"推断在归档过滤下有歧义 |
| D3 | 隔离时把计划里的 `pending` 条目收尾为 `failed` | 不造新状态（推进/重试口径在 `wist-release` 里只认 `succeeded`/`failed`），又避免阶段卡死 |
| D4 | 隔离不再新下发；已入队的只暂缓，不撤销 | 撤回要动命令队列语义，先给出可感知的闸门 |
| D5 | 归档自动解除、隔离不自动解除 | 归档是"死机器收起来"，回来即恢复；隔离是人为决定，不能被动失效 |
| D6 | 删除 `Failed` 而不是补写入方 | "接入超时"需要一个扫描器与阈值，而现有语义（从未上报 / 离线）已经能表达问题；留一个永远不出现的状态只会误导 |
| D7 | `Running` 改名 `Linked` | 它的真实语义是"已接入并在上报"；旧名把运维引向"在跑"。读取兼容旧值，避免滚动升级中断 |

## 9. 测试锚点

| 口径 | 用例 |
| --- | --- |
| 三值可达性（在线 / 离线 / 从未上报） | `api::admin_ops::tests::instance_view_distinguishes_never_reported_from_offline` |
| 隔离闸门 + 只读不受影响 | `api::admin_ops::tests::quarantine_blocks_dispatch_but_keeps_reads` |
| 隔离收尾滚动计划条目 | `api::admin_ops::tests::quarantining_settles_pending_entries_of_a_rolling_plan` |
| 隔离不被上报自动解除 | `infra::store::tests::quarantine_is_a_gate_and_is_not_cleared_by_status_reports` |
| 归档自动解除 | `infra::store::tests::archive_is_a_marker_and_clears_when_the_gateway_comes_back` |
| 前端三值不被塌缩 | `wist-center-web`: `npm run test:gateway-reachability` |
| 有效 = 可达 × 健康 | `wist-center-web`: `npm run test:gateway-validity` |
| 生命周期取值（`Provisioned` / `Initializing` / `Linked`） | `wist-control`: `cargo test`（`serde_roundtrip` / `model_contract`） |
