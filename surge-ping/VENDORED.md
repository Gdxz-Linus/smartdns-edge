# 内嵌副本：surge-ping

**来源**：crates.io 的 [`surge-ping`](https://crates.io/crates/surge-ping) **0.9.1**（2026-09-16，异步 ICMP ping 库）
**上游仓库**：https://github.com/kolapapa/surge-ping
**许可证**：MIT
**内嵌方式**：源码放入本目录，`Cargo.toml` 里以 path 依赖引用（`surge-ping = { path = "./surge-ping" }`）。

> 为什么内嵌：**测速里的 ICMP 探测走的就是它**（`src/infra/ping.rs` 用 `surge_ping::{Client, Config, Pinger}`）。
> 与 hickory-dns / dhcproto / axum-h3 一样，内嵌的目的是"需要时可改"，不再跟踪上游、不接自动更新。

## 本目录的改动清单（逐条）

### 1. `LICENSE`（补上许可证正文）

- **改动**：新增 MIT 许可证正文（+21 行），此前本目录只有 `Cargo.toml` 里的 `license = "MIT"` 声明、
  没有任何许可证文本与版权声明。
- **依据**：2026-09-14 审计报告「许可证合规」条目 —— 声明 MIT 却未随附正文。相邻的内嵌副本
  （hickory-dns 的两个许可证）当时是保留完整的，因此这一处属遗漏。
- **核对方式**：`head -2 surge-ping/LICENSE` 应显示 `MIT License`。

### 2. `src/client.rs`（内嵌时即有的实质改动，2026-10-14 审计补记）

这些改动在审计基线 `41ebf9f` **之前**就存在（内嵌时对上游 0.8.2 做的），首次建账时
误写为"一字未动"，此处补记：

- **`set_ttl_v4` 支持**（`Client::new` 内，`config.ttl` 非空时调用）——上游 0.8.2
  没有 TTL 设置能力；主仓测速需要指定探测包 TTL。
- **`RecvTaskGuard` 守卫体系**（结构体 + Drop abort + `Client._recv` 字段）——上游
  原版把收包任务的 `JoinHandle` 直接丢弃，任务随 Client 克隆而失控（永不中止、
  泄漏）；守卫保证最后一个 Client 引用释放时收包任务被 abort。

### 3. `src/ping.rs`（内嵌时即有的实质改动，同上补记）

- **`last_sequence` 跟踪与清理**（`Pinger` 内）——记录最后一次发送的序号，收到应答
  或超时后清空，避免 Drop 时对已完成的请求再做多余的锁请求。

### 4. `Cargo.toml`（内嵌时即有的改动，同上补记）

- **新增依赖 `socket2`**（features = ["all"]）——`set_ttl_v4`/`bind_device` 等
  socket 细粒度控制经由它实现。
- **保留 `[[example]]` 段**（已随 0.9.1 升级清理）：上游的 examples/ 源文件未随副本带入，
  旧版遗留的段声明见修复台账 R-P3-14；0.9.1 升级时已连同 `[dev-dependencies]` 一并删除。

### 5. 源文件数量更正

本目录 `src/` 下实际为 **8 个 `.rs` 源文件**（含 `icmp/` 子目录 3 个），首次建账时
写"9 个"有误。

### 6. `src/icmp/icmpv4.rs` 和 `src/icmp/icmpv6.rs`（差错包解码加固，已随 0.9.1 升级吸收）

> 0.9.1 已吸收并进一步用 `parse_quoted_request` / `upper_layer_header` 取代旧加固（见第 8 节）。

- **ICMPv4**：差错包内嵌 IPv4 首部按 `IHL * 4` 计算动态偏移，并在提取 echo
  标识符与序号前校验 ICMP 载荷完整长度；支持带 IP Options 的原始 ICMP 差错包。
- **ICMPv6**：差错包先检查内嵌 IPv6 报文的 Next Header；存在扩展首部时不盲猜
  可变长度，直接返回畸形载荷错误，避免错位读取。

### 7. `src/client.rs`（重复 waiter 不再顶掉先登记者，2026-10-28，批次二十 69，已随 0.9.1 升级吸收）

> 0.9.1 保留判重检查，并改为带 `id` 的 `ReplyWaiter` 守卫（见第 8 节）。

- **改动**：`ReplyMap::new_waiter` 原实现先 `insert` 再检查返回值；重复登记时
  旧 sender 已被替换，先登记的 waiter 永远收不到应答。改为持锁后先 `contains_key`
  判重，确认不存在再插入。
- **测试**：新增 `duplicate_waiter_does_not_displace_the_first_one`，确认第二次登记
  返回错误且第一个 receiver 仍保持打开。

### 8. 升级到 0.9.1 + 补回 R-P2-11 + 主程序差错包判断（2026-12-22，编号 131/132/133）

**升级来源与打包**：整包替换为 crates.io 的 `surge-ping` **0.9.1**（2026-09-16）`src/`，保留本地
`LICENSE`；`Cargo.toml` 采用 0.9.1 元信息（edition 2024、rust-version 1.85.0），删除
`[dev-dependencies]` 与三个 `[[example]]` 段（未带入上游 `examples/`、`tests/`，避免引入
`structopt`/`pretty_env_logger`）。0.9.1 的 `src/` 自带 `#[tokio::test]`，因此在 `tokio` 的
正常依赖特性中补 `macros`（原 `time`/`sync`/`net`/`rt` 保持不变）。

**0.9.1 已吸收/修复**：

- **编号 131**：引入 `ReplyWaiter`（RAII 守卫）与 `id: u64`，取消 ping 时自动注销，不再泄漏
  waiter；`ReplyMap::new_waiter` 的判重检查继续保留。
- **编号 132**：抽出 `parse_quoted_request`，按 quoted IPv4 头的 `IHL * 4` 定位内嵌 echo 头，
  从 `echo + 4..+ 6` 读标识符、`+ 6..+ 8` 读序号，长度门槛 `4 + 20 + 8`，支持带 IP Options 的差错包。
- **编号 133**：引入 `upper_layer_header()` 遍历 IPv6 扩展头，再从 `echo + 4..+ 8` 读取
  id/seq，长度门槛 `4 + 40 + 8`，并补齐 `real_dest`，解决扩展头下的错位读取。
- **并发问题**：`Client` 克隆共享 `Arc<ClientInner>` 互不干扰；新增 `ClientDestroyed`；
  `shutdown` 立即唤醒所有等待者；`Pinger` Drop 不再误删其他请求。本地旧 `last_sequence`
  的清理逻辑由 `ReplyWaiter` 守卫取代。

**保留的本地旧改动**：

- `set_ttl_v4`（`Config.ttl`）——`AsyncSocket::new` 中按配置设置 TTL。
- `RecvTaskGuard` 的等价物——`0.9.1` 改为 `ClientInner::drop → recv.abort()`，最后一个 `Client`
  释放时中止收包任务。
- `ReplyMap::new_waiter` 判重——0.9.1 已在内，且升级为带 `id` 的守卫，不会误删后来同 token 的请求。

**本批额外改动**：

- **补回 R-P2-11（`src/client.rs` 的 `recv_task`）**：`socket.recv_from(...)` 连续失败时按
  100ms 步进、上限 5s 的递增退避，避免 socket 持续报错时热循环；`socket.local_addr()` 失败时
  `debug!` 并跳过本包，不再 `unwrap()` panic 掉整个收包任务。
- **新增 `IcmpPacket::is_echo_reply()`（`src/icmp/mod.rs`）**：ICMPv4 type 0 / ICMPv6 type 129
  返回 `true`，其余（目标不可达、超时等差错包）返回 `false`。
- **主程序差错包判断（`src/infra/ping.rs`）**：`ping_icmp` 经 `duration_or_timeout` 检查回包类型；
  非 Echo Reply 返回 `PingError::Timeout`（不新增错误枚举），避免 0.9.1 正确路由差错包后被误记为
  测速成功。

**测试与覆盖**：

- 0.9.1 自带单测覆盖 131 的 waiter 守卫、132/133 的 quoted 请求与 IPv6 扩展头解析，以及并发问题；
- 本批新增 `is_echo_reply` 的 ICMPv4/ICMPv6 Echo Reply 与差错包单测，以及主程序
  `duration_or_timeout` 对 Echo Reply（保留耗时）与 IPv4/IPv6 目标不可达（返回 `Timeout`）的单测。

**可达性**：131/132/133 落在主程序 `speed-check-mode ping` 的 ICMP 测速路径，用户可达；按项目
「不为行为问题加配置开关」的定调，未新增配置项。

## 与主仓的关系

| 问题 | 结论 |
|---|---|
| 用到多少 | 只在 `src/infra/ping.rs` 里用于 ICMP 测速；`app.rs` 里关于线程池的注释也提到它（那处注释已按实情更正） |
| 是否 workspace 成员 | **不是**，与其它三个内嵌副本一样，是独立的 path 依赖包 |
| 依赖更新提醒 | `dependabot.yml` 只覆盖仓库根（`directory: "/"`），不覆盖本目录 —— 这是**刻意**的：内嵌副本按项目定调不再跟踪上游 |

## 维护约定

改本目录任何一处，就在上面的「改动清单」里加一条 —— 与 `hickory-dns/VENDORED.md`、`dhcproto/VENDORED.md`、
`axum-h3/VENDORED.md` 同一规矩：内嵌副本不与上游比对，这份清单是唯一可信记录。
