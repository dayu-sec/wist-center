//! 暴露面实测灯塔（`[light]`）：探测模式常量。
//!
//! 设计：`wist-design/doc/design/center/exposure-reachability-lighthouse.md` /
//! `exposure-reachability-lighthouse-plan.md`。
//!
//! 简单模型：中心把测试许可写入各灯塔队列，灯塔出站拉取；中心不再直接连灯塔。
//! 目标端口是**暴露面调查发现**的：中心不再预先挑选 / 要求填写端口；许可里的
//! `ports` 为空表示「由本次暴露面调查发现的 TCP IPv4 非 loopback 监听端口决定」，
//! 由 agentd 在调查中随灯塔认领提交给灯塔，灯塔只探测这些发现到的端口。

/// 灯塔任务模式：只能测本机已有监听（端口由本次暴露面调查发现）。
pub const MODE_EXISTING_LISTENER: &str = "existing_listener";
