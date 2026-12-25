# 内嵌副本：axum-h3

**来源**：crates.io 的 [`axum-h3`](https://crates.io/crates/axum-h3) **0.0.6**（截至内嵌时是**最新版**；2026-07-20 发布）
**上游仓库**：https://github.com/youyuanwu/tonic-h3
**许可证**：MIT（发布包 `axum-h3-0.0.6.crate` 里**没有附 LICENSE 文件**，许可证正文见上游仓库根目录 —— 内嵌时保持原样、未改动其授权声明）
**内嵌方式**：解包 `.crate` 后放入本目录，`Cargo.toml` 里以 path 依赖引用（`axum-h3 = { path = "axum-h3" }`）。

> 为什么内嵌：**它的上游至今没把"客户端对端地址"传给下游**，导致 DoH3 路径上
> "基于客户端 IP 的规则"完全不生效、审计日志里的来源地址失真（审计报告 P2 的中间件/传输层条目）。
> 上游源码里那行本可以做这件事的代码从 0.0.1 到 0.0.6 一直是**注释状态**：
>
> ```rust
> let svc = tower::ServiceBuilder::new()
>     //.add_extension(Arc::new(ConnInfo { addr, certificates }))   // ← 上游注释掉了
>     .service(svc);
> ```

---

## 一、本地改动（与上游 0.0.6 的**全部**差异）

功能改动都在 `src/lib.rs`：

1. **新增 `PeerAcceptor` trait**（替代上游 `h3_util::server::H3Acceptor` 这个边界）。
   差别是 `accept()` 会**一并返回对端地址** `Option<SocketAddr>`。
   为什么要换掉上游那个 trait：`h3_quinn::Connection` 把内部的 `quinn::Connection` 藏成了私有字段、
   没有任何公开访问器，所以**"接受连接"这一步是唯一能拿到客户端地址的时机**，
   必须在这个边界上把它顺手带出来。
2. **`serve_request()` 增加 `peer: Option<SocketAddr>` 参数**，并把它注入请求扩展：

   ```rust
   if let Some(addr) = peer {
       parts.extensions.insert(axum::extract::ConnectInfo(addr));
   }
   ```

   `axum::serve` 在 HTTP/1、HTTP/2 路径上注入的正是这个类型的扩展，
   所以下游 Handler 照常写 `ConnectInfo<SocketAddr>` 就能拿到**真实客户端地址**，两种协议行为一致。
3. 其余为文档注释（在文件头写清本改动）+ `Cargo.toml` 精简（去掉发布包自动生成的
   `autolib/autotests/...` 规范化开关，只保留构建需要的包信息与依赖）。
4. **accept 错误不再终止监听循环**（2026-10-28，批次二十一 73）：原实现任何一次
   `acceptor.accept()` 错误都 `return Err(e)`，单个 QUIC 连接握手失败或对端异常会让
   整个服务停止接受新连接。现在记录 `warn` 后 `continue`，只跳过该次接受失败。

5. **关停时等待活跃连接与在途请求（2026-12-24，编号 142）**：
   - `serve_inner` 收到 `signal` 后置 `AtomicBool` 关停标志并 `shutdown_notify.notify_waiters()`，然后等待活跃连接计数
     归零（`tokio::time::timeout` 上限 5 秒，与 `app.rs` 的 `shutdown_timeout` 对齐）；`active == 0` 时立即返回。
   - 每个连接任务在 `executor.execute` **之前**同步登记 `ActiveCountGuard`，任务正常结束、出错、被取消或
     panic 时由 `Drop` 归还计数并唤醒等待方；连接内 `conn.accept()` 循环与关停广播 `select`，收到后退出循环、
     不再接新流。`SharedExec` 与 `serve_with_shutdown` 签名均未改。
   - 在途请求收尾：`h3::server::Connection` 的 `Drop` 会立即 `close_connection`，所以本地关停退出 accept 循环后，
     连接任务先用同一 `ActiveCountGuard`/`wait_for_count_zero` 等待本连接已派发的 `serve_request` 归零（同样 5 秒
     兜底），再让 `conn` 离开作用域；期间 `conn` 保持存活，已派发请求可正常写完响应。对端正常结束（`None`）
     与 accept 出错路径不等待，保持原有即时退出行为。
   - 防丢通知与隔离：等待方先 `Notified::enable()` 登记等待器、再检查 `AtomicBool`/`AtomicUsize`，覆盖
     「查完计数到登记等待器之间计数恰好归零并 `notify_waiters()`」的竞态窗口；**关停广播 `Notify` 与计数归零
     `Notify` 分成两个实例**，连接正常结束只唤醒计数等待方，避免误唤醒其它连接的关停 `select`（已加回归测试）。
   - `Cargo.toml`：为 tokio 补 `rt`/`sync`/`time` features（保留原 `macros`），使 `axum-h3` 脱离根包独立编译时
     也能使用 `Notify`、`timeout` 和 `#[tokio::test]`；同时为 `axum` 补 `tokio` feature —— 本项目第 1 条本地改动
     注入 `axum::extract::ConnectInfo` 需要它，否则独立编译 `axum-h3` 会报 `ConnectInfo` 未找到。未新增 crate 依赖。
   - 新增单测（`src/lib.rs` 的 `mod tests`）：`shutdown_wait_returns_immediately_without_active_connections`、
     `shutdown_wait_wakes_when_last_connection_finishes`、`shutdown_wait_times_out_when_connection_never_ends`、
     `active_count_guard_drop_does_not_trigger_shutdown_broadcast`，覆盖抽取出的关停等待/计数核心逻辑（`active == 0`
     立即返回、最后计数归还时被唤醒、卡住时按超时返回、连接结束不触发关停广播）。未构造完整 `PeerAcceptor` mock，
     因其关联类型需实现整套 `h3::quic` trait，收益低。
   - 验证情况（2026-12-24，Windows 宿主）：`cargo test --offline --manifest-path axum-h3/Cargo.toml`
     **4 passed / 0 failed**（文档测试 0）；`cargo fmt --manifest-path axum-h3/Cargo.toml -- --check` 通过；
     `cargo clippy --offline --manifest-path axum-h3/Cargo.toml --lib --tests` 退出 0（仅上游 `PeerAcceptor::accept`
     既有 `type_complexity` 提示）；根包 `cargo check --offline`、`cargo clippy --offline`、
     `cargo fmt -p smartdns -- --check` 通过；根包全量 `cargo test --offline` 为
     **812 passed / 6 failed / 4 ignored**（6 条均为任务给定的已知基线偶发失败）。

- **编号 141**（`accept` 错误退避）：`serve_inner` 的 `Err(e)` 分支原来立即 `warn!` + `continue`，
  持续性错误会热循环刷日志。现维护 `accept_error_streak`：首次错误仍 `warn!`，连续错误降为 `debug!`；
  退避 `20ms << min(streak,4)` 上限 200ms（`ACCEPT_ERROR_BACKOFF_BASE` / `MAX`），
  且退避等待与关停信号 `&mut sig` 用 `tokio::select!` 竞争——关停不必等退避结束。
  成功接受连接后 streak 归零。无 `PeerAcceptor` mock 测试（现有测试只覆盖关停计数辅助函数），靠编译与逻辑核对。

**除此之外与上游逐字节相同** —— 想核对时，拿同版本 `.crate` 解包后与本目录 diff 即可
（`curl -sSL https://static.crates.io/crates/axum-h3/axum-h3-0.0.6.crate | tar -xzO axum-h3-0.0.6/src/lib.rs`）。

## 二、调用方需要配合的地方（本项目内）

- `src/server/h3.rs` 里实现 `axum_h3::PeerAcceptor`（`QuinnPeerAcceptor`）：
  用 `quinn::Endpoint::accept()` 拿到 `Incoming`，握手成功后取 `conn.remote_address()`，
  再包成 `h3_quinn::Connection` 交给上层。**不要再往 router 上塞 0.0.0.0 的假 `ConnectInfo`**。
- 依赖版本必须配套：`h3-util` 要 >= 0.0.6（本副本的 `Cargo.toml` 要求 `^0.0.6`），
  否则会出现两个 `h3-util`、`h3_util::Error` 变成不同类型而编译不过。
  另外 `h3-util 0.0.3` 曾声明 `tokio features = ["full"]`（顺手替我们养着 `tokio::fs`），
  0.0.6 把它收窄了 —— 所以本项目自己的 `tokio` 依赖里**必须显式写清要用的 feature**（见根 `Cargo.toml`）。

## 三、验证方式

`D:\Hermes\Documents\smartdns-edge-e2e\run_p2h3.py`：真 QUIC/HTTP3 客户端（aioquic）打真实二进制，
用"只对 `127.0.0.0/8` 生效的客户端规则"判别来源地址是否真的传下去了
（拿到 → 走规则组返回 9.9.9.9；拿不到 → 落回默认组 10.0.0.1）。
判定以服务端日志为决定性证据：`src:https://127.0.0.1#<port>`（改造前是 `0.0.0.0:0`）。

## 四、更新方式（应急用，默认不做）

内嵌即自有代码：**不追上游、不自动同步**。若确实需要升级：
1. 下载新版本 `.crate` 解包，与本目录 diff，确认上述三处改动仍然必要（上游若自己补了 ConnInfo，就把我们的改动去掉、直接用上游版本）；
2. 覆盖 `src/`，按"一、本地改动"重放那三处；
3. 同步升 `h3-util` 到配套版本；
4. 跑 `run_p2h3.py` 确认客户端地址仍然正确传递。
