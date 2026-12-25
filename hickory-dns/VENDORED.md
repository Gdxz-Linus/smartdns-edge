# 内嵌依赖（vendored）说明 —— hickory-dns

> 一句话：**这个目录是本项目自己的代码。** 本文件记录两件事：它是从哪来的、以及我们改过它什么。
> **第 4 节的改动清单是核心**，其余各节只解释背景与边界。

## 一、为什么内嵌，以及由此确定的原则

**这是本项目的既定原则，不是权宜之计。**

- 我们需要在 DNS 报文解析这一层做**必要的定制修改**（下面第 4 节列了已经做的），
  而 `crates.io` 上的正式发行版不提供这个能力：改不了上游的接线，就只能绕。
- 因此 **本仓库只使用这里的内嵌副本**，不以"改用公开发行版依赖"为出路。

**按此原则，下列事情本项目明确不做**（2026-09-15 确认）：

| 不做的事 | 理由 |
|---|---|
| 不追上游版本、不要求可追溯来源 | 它已经是我们的代码；"它当年对应上游哪个提交"不影响我们怎么维护它 |
| 不启用任何自动更新（dependabot / `cargo update` / RUSTSEC 自动告警） | 这些渠道对 `path` 依赖本来就无效，也不需要 |
| 不把"与上游同步"当作既定动作（没有季度/月度节奏、没有待办事项） | 只在针对性的安全通告出现时才临时处理，见第 5 节 |

**已知代价（记录事实，不作为待办）**：`0.26.0-alpha.1` 不在 RUSTSEC / crates.io 漏洞公告的覆盖范围内，
所以"这个库有没有已知漏洞"这件事，本项目**不通过自动渠道回答**。若外部出现明确指向 hickory-dns 的通告，
按第 5 节的应急流程处理即可 —— 那是应急手段，不是日程。

## 二、这份副本的来源

| 项目 | 内容 |
|---|---|
| 上游仓库 | `hickory-dns`（https://github.com/hickory-dns/hickory-dns ） |
| 上游版本号 | `0.26.0-alpha.1`（**已发布到 crates.io 的预发布版**；但我们这份副本的内容与该发布版不同，见下） |
| 拷入本仓库的时间 | 2026-06-28 |
| 拷入本仓库的提交 | `3b2c655fc49bf2a3d7e8a7c7eb20570c6d210f15`（"update"） |
| 拷入范围 | 仅 `crates/proto` 与 `crates/resolver` 两个 crate（共 **170** 个受 git 跟踪的文件） |
| **未**拷入的部分 | `crates/recursor`、上游的 `tests/` 集成测试目录 |
| 依赖方式 | 根 `Cargo.toml` 以 `path` 依赖引用（`hickory-proto`、`hickory-resolver`） |

### 内容来源的核实结论（2026-09-15 一次性调查，**终态**）

这里原本写着"待补"。已经花一次工查清了，结论是**不可追溯**；按第 1 节的原则，这件事到此为止，不再继续追：

- **内容确实源自上游 hickory-dns**：两个未改动文件的 blob 能在上游历史里精确命中 ——
  `crates/proto/src/lib.rs` → `70e40a1c66fae6ad0ee9afa5bb8d0e0bab5d318b`（2025-08-12）、
  `crates/proto/src/rr/lower_name.rs` → `1272852e285a274613ee3577783b67dbe15101a7`（2025-09-04）。
- **但它不是任何公开提交的干净快照**。已实测排除：
  ① 上游 hickory-dns 的**所有**分支/tag 尖端；
  ② `mokeyish/smartdns-rs`（本项目 README 点名的"基础项目"）—— 该仓库**根本没有 `hickory-dns` 目录**；
  ③ crates.io 发布的 `hickory-proto 0.26.0-alpha.1` —— 144 个文件同名同数，但 **28 个内容不同且是双向差异**
  （`dnssec/dnssec_dns_handle/mod.rs` +202/−168、`op/message.rs` +96/−90 …）。
- **决定性判据**：抽 **10 个我们从未改动过的文件**，在上游 main 的 2025-05-27 ～ 2025-08-29 六个候选提交上比对，
  **每个日期都有 6～10 个对不上**（10/10、9/10、6/10、8/10、8/10、8/10）；全量 170 文件的最小差异数是 49。
  差异数**逐日变化**、且部分文件能在某些提交上精确匹配 → 不可能是换行符/编码之类的假差异，
  而是**内容本身是混合状态**（像是从不同时间点/不同分支拼起来的，或某个 fork 带着自己的改动）。

⇒ **结论：不能靠"与上游 diff"来审计这个目录。** 第 4 节的清单是唯一可信的记录 —— 这就是为什么第 4 节必须维护。

（若哪天真的想复核上面这个判断，最小代价的办法：clone 上游，取任意 main 提交 `C`，抽 10 个未改动文件，
逐个比对 `git -C <本仓库> hash-object <文件>` 与 `git rev-parse "$C:<对应路径>"`。）

## 三、副本内容指纹（用于核对第 4 节有没有漏记）

以下两个文件**至今未被本地修改**，其 blob 指纹即等于拷入时的内容：

| 文件 | blob SHA-1 |
|---|---|
| `crates/proto/src/lib.rs` | `a9860b57b7a277ccad0d5c8c157f9814edf5fe2f` |
| `crates/resolver/src/lib.rs` | `bcd913c244723f97fa441b0105763d442a1ec6e3` |

## 四、我们对内嵌副本做过的修改（逐条）

> **这是本文件最重要的一节。** 因为不再与上游比对，这里是唯一能说明"我们改过什么"的记录。
> 规则：**每改一处，就在这里加一行**。带 `P0-x` / `P1-x` 编号的是 2026-09-14 审计报告的条目。

### 4.1 `Cargo.toml`（workspace 清单修复）

- **改动**：`members` 去掉 `crates/recursor`、补上 `crates/resolver`；
  删除 `hickory-recursor`（指向未拷入的目录）与 `test-support.path = "tests/test-support"`
  （既指向未拷入的目录，写法本身也不合法）。
- **原因**：原样拷贝的清单让**任何**读取它的工具都失败
  （`cargo metadata --no-deps --manifest-path hickory-dns/Cargo.toml` 退出码 101，
  `cargo fmt` 直接报错），该目录完全无法单独构建 / 测试。
- **验证**：修复后 `cargo metadata` 退出码 0。

### 4.2 `crates/proto/src/tcp/tcp_stream.rs`（P0-5）

- **改动**：新增 `const READ_CHUNK: usize = 4096`；`ReadTcpState::Bytes` 增加 `planned` 字段；
  读取时**按需分块增长**，不再按长度前缀声明的长度一次性 `vec![0; length]`。
- **原因**：DNS over TCP/DoT 的长度前缀只有 2 字节、最大可声明 65535 字节。
  攻击者只发 2 字节就能让服务端白占 64 KiB，可被远程用于耗尽内存。

### 4.3 `crates/proto/src/quic/quic_stream.rs`（P0-5）

- **改动**：与 `tcp_stream.rs` 同理，新增 `const READ_CHUNK: usize = 4096`，改为分块读取，
  `BytesMut::with_capacity(len.min(READ_CHUNK))`。
- **原因**：DoQ 同样不允许按客户端声明的长度预分配内存。

### 4.4 `crates/proto/src/udp/udp_stream.rs`（P1-9）

- **改动**：`connect_with_bind()` 中**恢复真正的 `socket.connect(addr)`**。
- **原因**：上游原版把这一行注释掉了（`// TODO: research connect more, it appears to break
  UDP receiving tests`），导致该函数的文档承诺（"will only receive packets from the associated
  address"）完全落空：套接字保持未连接状态，**任何能到达该临时端口、猜中 16 位事务 ID 的主机
  都能注入伪造应答**。本项目内嵌此库，正是为了能改这类"契约没兑现"的地方。
- **说明**：上游担心的是它自己的 UDP 接收测试（那些测试从另一个套接字发包），与生产语义无关；
  本项目未用到该代码路径的行为不变（未连接 = 与修复前一致）。

### 4.5 `crates/proto/src/xfer/dns_response.rs`（修一个编译期缺陷：no_std 构建直接失败）

- **改动**：把两个**被错误门控的导入**改为无门控 ——
  `#[cfg(feature = "std")] use alloc::boxed::Box;` → `use alloc::boxed::Box;`；
  `#[cfg(feature = "std")] use crate::{ProtoErrorKind, error::ProtoResult};` →
  `use crate::ProtoErrorKind;` + 单独的 `#[cfg(feature = "std")] use crate::error::ProtoResult;`
  （`ProtoResult` 只在 std 门控的 mpsc 代码里用到，保持门控）。
- **原因**：`DnsResponse::new_with_checked()` **不在任何 `#[cfg(feature = "std")]` 块里**，
  却无条件使用了 `Box::new(…)` 与 `ProtoErrorKind::FormError`；而这两个名字只在 std 门控的
  导入里出现。于是 `--no-default-features`（即 no_std）构建必然失败：

  ```
  error[E0433]: cannot find type `Box` in this scope
  error[E0433]: use of undeclared type `ProtoErrorKind`
  ```

  这是上游 alpha 阶段迁移 no_std 时留下的疏漏（本项目当初想单独构建内嵌 dhcproto 时才暴露出来）。
- **验证**：`cargo check -p hickory-proto --no-default-features` 通过
  （实测：修复前报上面两个错，修复后 `Finished`）。
  补充：no_std 下还会剩 **1 条 dead_code 警告**（`xfer/retry_dns_handle.rs:78` 的
  `struct RetrySendStream` 在该特性组合下从未被构造），无功能影响，也未改动。
- **另一个表现**：修好后 no_std 的**编译**通了，但**链接**宿主程序仍会失败
  （原因见下条），所以"用 no_std 跑测试"仍然不可行 —— 这不是本缺陷的残留。
- **已知边界**：no_std 下**链接**宿主测试程序仍会失败，原因是 hickory 在 no_std 里依赖
  `critical-section`，需要平台实现 `critical_section_1_0_acquire/release` 符号
  （嵌入式目标由对应的 impl crate 提供）。这是 no_std 的固有要求，不是本缺陷，**本项目不使用 no_std**。

### 4.7 `crates/proto/src/rr/record_type.rs`、`crates/proto/src/rr/dns_class.rs`（文本写法不区分大小写）

- **问题**（2026-09-14 审计报告的 P2 条目，编号见复核报告 B8/B10 一带）：
  两个 `FromStr` 开头都有 `debug_assert!(str.chars().all(|x| !char::is_ascii_lowercase(&x)))`，
  即"输入里不许有小写字母"。而 Dns-json 风格的管理查询（`?type=aaaa`）传小写是最自然的写法：
  **同一个请求在 debug 构建下直接 panic（连接被断、客户端拿不到应答），在 release 构建下
  则退化成 400** —— 两种构建行为不一致，且用户侧表现为"功能是坏的"。
- **改动**：去掉该断言，改为 `let normalized = str.to_ascii_uppercase(); match normalized.as_str() { .. }`。
  依据 RFC 1035 —— 记录类型/类别的**文本写法不区分大小写**（`aaaa` 与 `AAAA` 等价）。
  未命中的分支仍用**原始输入**构造错误信息（错误信息里保留用户原样输入）。
- **连带**：调用点 `src/api/serve_dns.rs` 里原先为绕开该断言而做的 `to_ascii_uppercase()` 已移除
  （根上修好了就不需要；`src/resolver.rs` 的那处转换保持原样，无害）。
- **验证**：`src/api/serve_dns.rs` 末尾 `mod tests` 覆盖 `aaaa/Aaaa/AAAA` 与 `in/In/IN`
  三种写法，并确认不认识的名字仍然报错（不会被静默当成 A）。
- 本节编号排在 4.6 之后只是**为了不动既有编号**（4.6 有两处交叉引用）；性质上它属于"我们改的"。

### 4.8 修复"内嵌测试目标无法编译"（2026-10-13，R-P1-2）

**背景**：本目录的测试目标自拷入起就无法编译（proto 33 个错误 / resolver 23 个错误），第 5 节承诺的
上游补丁回归手段实际不可用。根因是两层：① 拷入时删除了 `[dev-dependencies]` 与 `test-support`，
而内联测试仍在引用它们；② 拷入快照处于上游开发中途——同文件里既有"应答类型校验"又有用查询报文
伪造应答的测试，后者注定失败（上游 v0.26.0-alpha.1 发布版的 `dns_response.rs` 没有这些测试写法，
证明这不是上游稳定状态）。

**改动清单**：

1. **`Cargo.toml`（workspace）**：`[workspace.dependencies]` 恢复 `test-support = { path = "tests/test-support" }`；
   同步修正了旧注释——原文说该写法"不合法"，实际上游原样就是合法的 path 依赖，当初删它只因目录未拷入。
2. **`crates/proto/Cargo.toml`、`crates/resolver/Cargo.toml`**：补回 `[dev-dependencies]`，逐字对齐
   上游 0.26.0-alpha.1（resolver 含 `test-util`、`serde_json`、`toml`——`tokio::time::advance` 需要 `test-util`）。
3. **新增 `tests/test-support/`**（2 文件）与 `crates/proto/tests/test-data/`（11 文件）：
   从上游 v0.26.0-alpha.1 标签取得，是内联测试引用而拷入时缺失的部分。
4. **新增 `crates/resolver/tests/`** 4 个夹具（`hosts`、`resolv.conf-linux/-macos/-simple`），
   供 `hosts.rs` 的 `test_read_hosts_conf` 使用（`TDNS_WORKSPACE_ROOT` 未设时按 `../..` 相对定位）。
5. **测试修复（15 项失败全部归因为拷入快照自带的测试材料错误，非程序缺陷）**：
   - `crates/proto/src/xfer/dns_response.rs`：tests 内 12 处 `Message::query()` 改为
     `Message::response(0, OpCode::Query)`（伪造应答必须用应答类型，否则被本文件 163 行的类型校验拒绝）；
   - `crates/proto/src/xfer/dns_multiplexer.rs`：`a_query_answer()` 返回元组的（请求，应答）顺序颠倒
     （与 axfr 两个测试相反，上游 alpha.1 同样带病）——已换序；
   - `crates/proto/src/xfer/retry_dns_handle.rs`：测试桩成功路径同样改为应答类型；
   - `crates/proto/src/tests/udp.rs`：假服务器应答改为应答类型（影响 ipv4/ipv6 两项）。
6. **`crates/resolver/src/name_server/name_server_pool.rs`**：第 15 行的 `Instant` 补 `cfg(test)` 门控——
   本地优化（4.6 外的未登记改动引入）在该文件无条件用 `std::time::Instant`，而 `name_server.rs`
   测试构建下换成 `tokio::time::Instant`，两边类型对不上；生产构建不受影响，此为测试构建一致性修复。

- **验证**：`cargo test -p hickory-proto --lib`＝193 过 / 0 败；`cargo test -p hickory-resolver --lib`＝50 过 / 0 败；
  主仓库 `cargo test --offline` 602 过 / 0 败；`cargo build --offline` 通过；dhcproto 43+17 过。
- **注意**：本节改动同时触碰了 4.6 节列出的 8 个文件之一（`caching_client.rs` 的测试辅助函数与
  `name_server_pool.rs`），但只动测试构造与类型门控，生产路径逻辑未改。

### 4.9 修复 NSEC3 候选列表死循环（2026-10-13，R-P1-1）

**背景**：`crates/proto/src/dnssec/dnssec_dns_handle/nsec3_validation.rs` 的
`build_encloser_candidates_list` 从查询名逐级 `base_name()` 向上枚举到 SOA 名为止；
函数没有校验"查询名是 SOA 名子域"这一前提（原 TODO 也承认）。恶意应答可携带与
查询域无关的 SOA 名（攻击者控制合法签名域即可），此时 `base_name()` 在根名上
返回自身，循环永不终止——每轮 clone＋哈希塞入 Vec，内存无限增长并卡死
tokio 工作线程（release 下 debug_assert 无效）。NXDomain 与 NoError/通配符两条
路径都会到达此函数。

**改动**：

1. 函数入口校验 `soa_name.zone_of(query_name)`：查询名不在 SOA 区域内 → 返回空
   候选列表，下游两条路径（NXDomain 的 closest_encloser_proof、NoData 的
   wildcard_based_encloser_proof）都会落到 Bogus 分支（逐路径核实过）。
   与上游 hickory-dns PR #3597 的修复语义一致。
2. 循环内加第二道防线：`base_name()` 返回自身（已到根）即返回现有列表，
   保证循环必然终止，不依赖入口校验单点。
3. 顺带删除无效的 `debug_assert_ne!(name, Name::root())` 与上游遗留 TODO。

**新增 4 个单测**（r_p1_1_tests）：SOA 无关 → 空列表；SOA 为祖先 → 完整列表
（回归保护）；查询名等于 SOA 名 → 单元素；`verify_nsec3` 级端到端——SOA 无关的
NXDomain 应答快速返回 Bogus（修复前该测试会死循环超时）。

**验证**：`cargo test -p hickory-proto --lib --features dnssec-ring`＝261 过 / 0 败
（比默认构建多 68 个 dnssec 测试）；默认构建 193 过 / 0 败不变；根包 608 过 / 0 败。

**边界**：本仓库当前部署未启用 DNSSEC 验证（validate 默认 false），此缺陷现状
不可达；按"内嵌即自有代码、发现即修"处理，且该链路随时可能被接线。

**批次十六补充**：DoH(HTTP/2) 响应体累积增加 65535 字节硬上限，声明长度超限时提前拒绝。

### 4.10 内嵌模块异常收敛（2026-10-19，批次六）

各客户端流及复用器在流已关闭（`is_shutdown`）时，将原本的直接 `panic!` 改为返回
`ProtoError` 错误流，避免请求排队时击毁工作线程。IPv6 多播 mDNS 未指定网卡接口时，
由原本的直接 `panic!` 改为返回标准 `io::Error` 向上抛出。

### 4.11 源码审查 P1 三条修复（2026-12-18，编号 150/163/164）

三条都在内嵌库当前主程序「未接线」的路径上；按「内嵌即自有代码、发现即修」处理。

1. **编号 150 · DoH 服务端请求体上限改听协议上限**（`crates/proto/src/h2/h2_server.rs`）：
   `message_from_post` 原先把 `max_len` 直接取客户端请求头的 `Content-Length` 声明值，
   客户端写多大就收多大。改为：新增 `const MAX_DNS_MESSAGE: usize = 65535`；
   声明值超过 65535 时在循环前直接返回错误（不读请求体）；未声明按 65535 收；
   声明值在 1..=65535 时用声明值；`bytes.len() + frame.len()` 改用 `checked_add`。
   新增单测 `rejects_oversized_declared_body_before_reading`。`h3_server.rs` 核对后无请求体读取路径，未改。

2. **编号 163 · 上游池失败分类补 Timeout / SERVFAIL / REFUSED**
   （`crates/resolver/src/name_server/name_server_pool.rs`）：
   `process_res` 的 `match e.kind()` 新增 `Timeout => {}` 与
   `NoRecordsFound { response_code: ServFail | Refused, .. } => {}`，
   让这三种失败归入「换下一台继续试」，不再让第一台超时或回 SERVFAIL 就整批放弃。
   `_ => ReturnErr(e)` 与其他分支未动。新增测试
   `test_pool_continues_on_timeout_servfail_and_refused`（含 FORMERR 反例）。

3. **编号 164 · DoH/DoH3 传下 bind_addr 与 timeout，并给响应等待加超时**：
   - `connection_provider.rs`：TLS 分支（188 行）与 HTTPS 分支（217 行）的 `connect_tcp`
     由 `(remote_addr, None, None)` 改为 `(remote_addr, config.bind_addr, Some(timeout))`；
     H3 分支核对后本已把 `config.bind_addr` 传给 `binder.bind_quic`，未改。
   - `name_server.rs`：`NameServerState::send` 里把 `client.send(request).first_answer().await`
     包进 `RuntimeProvider::Timer::timeout(self.options.timeout, ...)`，超时映射为
     `ProtoError::from(ProtoErrorKind::Timeout)`；失败分支仍走 `set_status(Failed)` 与
     `record_connection_failure()`。新增测试 `test_pending_response_times_out_and_falls_back`。

**验证**：Windows 宿主与 WSL Linux 各跑一轮「先未修复（应失败）、后已修复（应通过）」：
`h2_server` 2 条（`test_from_post` + 新增）两平台均 2 过 0 败；
`hickory-resolver` 新测试两平台均通过；`cargo check --offline`（根）通过。

**批次十六补充**：DoH3 响应体累积增加 65535 字节硬上限，声明长度超限时提前拒绝。

### 4.12 源码审查 A 档 P2 第 5 批 · 系统 DNS 来源容错（2026-12-18，编号 170）

**文件**：`crates/resolver/src/system_conf/unix.rs`

- **改动**：`parse_resolv_conf` 在调用 `resolv_conf::Config::parse` 前新增
  `filter_unknown_resolv_conf_entries` 预过滤：
  - 顶层只保留 `resolv-conf 0.7.5` 认识的 7 个指令
    （`nameserver`、`domain`、`search`、`sortlist`、`options`、`lookup`、`family`），
    未知指令整行跳过；
  - `options` 行只保留 18 个已知子项（`debug`、`ndots`、`timeout`、`attempts`、`rotate`、
    `no-check-names`、`inet6`、`ip6-bytestring`、`ip6-dotint`、`no-ip6-dotint`、`edns0`、
    `single-request`、`single-request-reopen`、`no-reload`、`trust-ad`、`no-tld-query`、
    `use-vc`、`no-aaaa`），未知子项逐项剔除，同一行中已知子项保留；
  - 沿用原库口径先按 `;`/`#` 截注释再按空白拆词；空行与行首注释原样保留，
    非 UTF-8 行与指令值错误（如非法 nameserver IP）仍交给原库报错；
  - 每次跳过用 `tracing::warn!` 输出原始文件行号（1-based）与被忽略的指令/选项；
  - 过滤后仍无 nameserver 时保留原 `no nameservers found in config` 错误。
  新增 4 个单测：`test_skips_unknown_directive`、`test_skips_unknown_option`、
  `test_skips_unknown_option_in_mixed_line`、`test_unknown_directive_only_returns_no_nameservers`。
- **原因**：`resolv-conf 0.7.5` 的 `Config::parse` 遇到未知顶层指令返回 `InvalidDirective`，
  遇到未知 `options` 键返回 `InvalidOption`，二者都会令整份 `/etc/resolv.conf` 解析失败，
  主工程 `BootstrapResolver::from_system_conf` 随之退化为无系统 DNS，域名形式的 DoH/DoT
  上游全部失败。
- **验证**：Windows 宿主上该模块受 `#[cfg(unix)]` 门控，直接运行
  `cargo test --manifest-path hickory-dns/Cargo.toml -p hickory-resolver --offline system_conf`
  为 0 条（54 filtered）；在临时副本中仅解除该门控并用与主工程一致的 `resolv-conf 0.7.5`
  运行同一份 `unix.rs`：修复前 10 条中 6 过 / 4 败（4 条新增测试均失败），修复后
  10 过 / 0 败。根仓库 `cargo check --offline` 通过、`cargo clippy --offline` 零告警、
  `cargo fmt -p smartdns -- --check` 通过、`cargo test --offline dns_conf::` 140 过 / 0 败。

### 4.13 源码审查 A 档 P2 第 13 批 · 客户端超时与错误分类（2026-12-20，编号 151/152）

- **编号 151**：`crates/proto/src/h2/h2_client_stream.rs`、`h3/h3_client_stream.rs`、`quic/quic_client_stream.rs`
  的 `send_message` 原来无请求超时（UDP/TCP/DoT 都有）。给三个客户端各加 `timeout` 字段，
  `send_message` 用 `tokio::time::timeout` 包住 `inner_send`，超时映射为 `ProtoErrorKind::Timeout`；
  `HttpsClientConnect::new` 与两个 builder 接受超时参数（默认 5 秒）。两个 provider 传 `options.timeout`。
- **编号 152**：`crates/proto/src/xfer/mod.rs` 的 `BufDnsRequestStreamHandle::send` 把 `try_send`
  失败一律映射 `Busy`。改为区分：`TrySendError::is_disconnected()` → `NoConnections`，否则 `Busy`。

### 4.14 源码审查 A 档 P2 第 14 批 · 上游建连（2026-12-20，编号 167/168）

- **编号 167**：`crates/resolver/src/name_server/name_server.rs` 的 `connected_mut_client`：
  建连失败（`new_connection` 返回 Err 或 future 产出 Err）原来直接 `?` 返回，跳过 `set_status(Failed)` /
  `stats.record_connection_failure()`，也不清 `client`。改为两处失败都置 Failed + 记失败，且失败后 client 为 None。
- **编号 168**：`connected_mut_client` 原来 `client.lock().await` 一直持到函数结束（中间夹 `new_connection().await`，
  最长 5 秒），同上游并发查询被串行阻塞。改为：快路径（status != Failed）短暂锁 client 拿连接；
  否则拿新增的建连锁 `connecting`，双检查后「先清 client 再置 Init」，**不持 client 锁**建连，建好写回。

### 4.15 源码审查 A 档 P2 第 15 批 · 报文读写与回滚（2026-12-21，编号 115/116/117/178）

- **编号 115**（只动主工程）：`src/dns.rs` 的入站请求解析后检查 `decoder.is_empty()`；**不动**内嵌库
  `Message::read` / `from_vec`（缓存文件读取是嵌套读一条消息，上游响应共用 from_vec，收紧会坏它们）。
- **编号 116**：`crates/proto/src/op/message.rs` 的 `Message::read`：头读出后后续解析失败包成
  `FormError { header, error }`，让 `src/app.rs:1131` 的 FORMERR 分支能命中。
- **编号 117**：`crates/proto/src/serialize/binary/encoder.rs` 的 `Rollback::rollback` 追加截断缓冲区；
  `op/message.rs` 的 `to_vec` 返回前按 `encoder.offset()` 截断。
- **编号 178**：`crates/proto/src/rr/domain/name.rs` 的 `from_encoded_str`：标签中间形态改字节容器；
  含转义时走 `Label::from_raw_bytes`，支持 `\000`-`\255` 任意字节；无转义路径不变。

### 4.16 源码审查 A 档 P2 复审返修第 3 次（2026-12-21，编号 67、167）

- **编号 67**（主工程 `src/libdns/custom/connection_provider.rs`）：`QuicUdpSocket::max_receive_segments()`
  由 `quinn::udp::BATCH_SIZE` 改为 `self.inner.gro_segments()`（与 quinn 自己的 TokioRuntime 包装一致）；
  macOS/BSD 分支 `try_send` 补 ECN（socket2 写 TOS/TCLASS，并串行化设置与发送以避免并发覆盖）并把非 WouldBlock
  错误改为 log 后返 Ok（与 inner.send 一致）。
- **编号 167**（内嵌 `hickory-dns/crates/resolver/src/name_server/name_server.rs`）：`send` 收到应答即置
  `Established`（原来放在 `result?` 之后，rcode 错误时早退跳过）；新增单测。

### 4.17 源码审查 A 档 P2 第 8 批 · SVCB 参数校验（2026-12-22，编号 187/191/192/193）

**文件**：`crates/proto/src/rr/rdata/svcb.rs`

- **编号 187**：`Mandatory::read` 按 RFC 9460 §8 校验键号严格递增，并拒绝把 `Mandatory`（键 0）列入自身；重复、乱序与自列均返回 `ProtoError`。`Mandatory::emit` 同样校验严格递增与自列，**不自动排序**：自动排序会静默改写调用方数据（`PartialEq` 不一致），并与现有 `SVCB::emit` 对 `svc_params` 的顺序校验及 `test_encode_decode_svcb_bad_order` 冲突。
- **编号 191**：`Alpn::read` 对每个 alpn-id 校验 `1..=255` 字节（`!is_empty() && len <= 255`），拒绝零长度条目；后续 UTF-8 解码保持不变。
- **编号 192**：`IpHint::read` 在循环后拒绝空列表，`ipv4hint` / `ipv6hint` 必须至少包含一个地址。
- **编号 193**：`SvcParamValue::read` 按 key 解码完值后统一检查内部 decoder 是否为空；`port` 长度不为 2 等「值长度与内容不符」的多余字节情况均返回错误。
- **新增单测**（同文件 `mod tests`）：`Mandatory` 乱序/重复/自列拒绝与严格递增通过，`Mandatory::emit` 乱序/自列拒绝与递增通过，`Alpn` 零长度拒绝与正常 `h2` 通过，`IpHint<A>` 空列表拒绝与 4 字节地址通过，`SvcParamValue` Port 长度 3 拒绝与长度 2 通过。
- **测试数据同步**（`crates/proto/tests/test-data/fuzz-prior-to-pointer.rdata`）：该 fuzz 样本里有 4 条 SVCB/HTTPS 记录，其 `mandatory` 值为 `[256, 0, 257]`，同时违反 RFC 9460 §8「键号严格递增」与「不得自列」两条 MUST，收紧后 `prior_to_pointer` 测试会失败。已把这 4 处的 6 字节值改为合法的 3 键递增列表 `0x0001 0x0002 0x0003`（长度与所有指针偏移完全不变，20 个字节变化）；测试原意（指针解析回归）保留。用户拍板「A」。
- **结论：不升级上游**。已对照 `hickory-proto 0.26.4` 源码，四条均未修：`Mandatory::read` 仍只 push 不校验、`emit` 的 `// TODO: order by key value` 仍在，`Alpn::read` 仍用 `unverified`，`IpHint::read` 仍无空列表拒绝，且无 `SvcParamValue::read` 的统一尾部检查。另外 0.26.0 起传输层拆出 `hickory-net`，整包替换会打断主程序 `src/libdns` / `src/server` 的大量导入，且本地 16 项加固上游多数没有（详见方案文档）。

### 4.18 源码审查 A 档 P2 第 9 批 · 显示与相等性（2026-12-22，编号 188/189/190）

**文件**：`crates/proto/src/rr/rdata/svcb.rs`、`crates/proto/src/rr/rdata/opt.rs`、`crates/proto/src/rr/rdata/csync.rs`

- **编号 188**：`SvcParamKey::Unknown` 的 `Display` 从 `unknown{val}` 改为 `key{val}`，符合 RFC 9460 §2.1 的 unknown-key 文本格式；`FromStr` 经 `From<u16>` 映射，改后 `SvcParamKey::Unknown(100)` 显示为 `key100` 并可解析回原值。
- **编号 189**：`OPT::eq` 由计数式改为 `self.options == other.options`（用户拍板 A：按有序列表逐项比较）。修复重复项误判（`[A,A]` 与 `[A,B]` 不再相等），与上游 main 的 derive 有序比较语义一致；选项顺序不同（`[A,B]` 与 `[B,A]`）不再相等。
- **编号 190**：`CSYNC::read_data` 的 flags 保留位掩码从 `0b1111_1100` 改为 `0b1111_1111_1111_1100`，与同文件 `flags()` 一致；高 8 位未知标志（如 `0x0100`）被拒绝并返回 `UnrecognizedCsyncFlags`。
- **新增单测**：`svcb_key_unknown_display_roundtrip`（188 显示与往返）、`test_opt_equality_is_ordered`（189 重复项、相同顺序与逆序）、`test_csync_rejects_high_unknown_flag_and_accepts_known_flags`（190 高位未知标志拒绝、flags=3 正常）。
- **上游对照（hickory-proto 0.26.4，按方案文档第二节实测）**：188 的 `Unknown(val)` 仍显示为 `unknown{val}`，190 的掩码仍是 `0b1111_1100`，二者未修；189 上游 0.26.4 的 `opt.rs` 无自定义 `PartialEq for OPT`，为 derive 的有序比较（与本次方案 A 语义一致），本地计数式是既有本地差异。

### 4.6 拷进来时就带着的改动（**不是我们改的**，内容已无法追溯）

这份副本**不是干净的上游快照**（第 2 节已证明）。除了我们改的那几处之外，还有一批文件在**拷贝进来的时候就已经被人改过**了 —— 我们没有它们的原始版本可比对，也没法说清"改了哪些、为什么改"。所以这一节只做一件事：**把范围写清楚**，免得以后有人误以为"这个目录就等于上游原版"。

**这个清单是怎么来的（谁都能自己跑一遍）**：

```bash
cd D:/smartdns-edge

# ① 我们自己动手改过的文件：从拷贝提交 3b2c655 到现在的差异
git diff --stat 3b2c655 HEAD -- hickory-dns
#   结果只有这几个，全部在第 4 节有记录：
#     hickory-dns/Cargo.toml                        → 4.1
#     hickory-dns/VENDORED.md                       → 本文件
#     crates/proto/src/tcp/tcp_stream.rs            → 4.2
#     crates/proto/src/quic/quic_stream.rs          → 4.3
#     crates/proto/src/udp/udp_stream.rs            → 4.4
#     crates/proto/src/xfer/dns_response.rs         → 4.5

# ② 另一条线索：内嵌目录里出现中文注释的文件
#    （上游 hickory-dns 是英文项目，冒出中文只可能是本地人改过）
grep -rlP '[\x{4e00}-\x{9fff}]' hickory-dns/crates/
```

把 ② 里属于 ① 的挑出去，剩下的就是**拷入时就带着改动、我们从未动过**的文件 —— **8 个，全部在 resolver**：

| 文件 | 中文注释行数 | 抽样看到的内容 |
|---|---|---|
| `crates/resolver/src/cache.rs` | 3 | `use crate::lookup::Lookup; // 🌟 引入 Lookup` |
| `crates/resolver/src/caching_client.rs` | 3 | `// 🌟 核心优化：直接从缓存中获取 Lookup，0 拼装开销！` |
| `crates/resolver/src/hosts.rs` | 5 | `// 🌟 优化 1：一次性将整个文件内容读入单个大 String 中…` |
| `crates/resolver/src/lookup.rs` | 1 | `pub(crate) records: Arc<[Record]>, // 🌟 开放给同 crate 的缓存模块…` |
| `crates/resolver/src/lookup_ip.rs` | 4 | `// 🌟 优化：改用无堆分配的 Either 双路选择器` |
| `crates/resolver/src/resolver.rs` | 8 | `use futures_util::future::Either; // 🌟 新增导入` |
| `crates/resolver/src/name_server/name_server.rs` | 4 | `// 🌟 性能优化：接收外部统一传入的时间戳，消灭高频系统调用` |
| `crates/resolver/src/name_server/name_server_pool.rs` | 8 | `// 🌟 辅助枚举：用于控制处理后的流程走向，极简优雅` |

> 另外有两个文件（`crates/proto/src/dnssec/roots/20326.rsa`、`38696.rsa`）也会被上面那条 `grep` 命中，
> 它们是二进制内容被正则碰巧匹配上的**误报**，已核对排除，不计入这份清单。

**边界声明（这一段很重要）**：

- 这 8 个文件里的改动**不在第 4 节的账本内**，原始版本不可追溯（原因见第 2 节）。
- 所以：**不要把它们当成"上游原版"**，也不要拿它们跟任何上游提交做比对 —— 比出来的差异，既不能算在我们头上，也不能证明干净。
- 将来如果真要从上游挑补丁进来（第 5 节），**这 8 个文件必须一个一个人工核对，不能整目录覆盖粘贴**。

## 五、（应急用，默认不做）如果哪天要从上游取一个修复

默认**没有**同步日程、也没有待办。只有在"外部明确通告 hickory-dns 有安全问题、且影响我们用到的路径"时，
才临时做一次：

1. clone 上游，按提交信息找到那个修复（`git log --oneline -- crates/proto crates/resolver`）；
2. **只把那个补丁挑进来**，不要整目录覆盖粘贴 —— 那会把第 4 节的改动冲掉；
3. 回归：`cd hickory-dns && cargo test -p hickory-proto`（以及 `-p hickory-resolver`）。
   内嵌副本**自带上游单测**（`crates/proto/src/tests/`、`crates/resolver/src/tests.rs`），
   且自 2026-10-13（第 4.8 节）起测试目标已可编译、可运行（proto 193 / resolver 50 全过），
   "改了内嵌库没法验证"并不成立；跑完再在主仓库跑一次单元测试。
4. 把这次改动**补记进第 4 节**（哪怕只是"把上游某提交的补丁挑进来了"）。

## 六、与 dhcproto 的关系（"两个 DNS 报文解析器"问题已解决）

- **已解决**：上游 `dhcproto` 原先从 crates.io 拉了一份 `hickory-proto 0.25.2`，
  与本内嵌副本并存 —— 等于两个 DNS 报文解析器同时处理外部输入。
  现在 **`dhcproto` 也已内嵌**（见 `dhcproto/VENDORED.md`），其 `hickory-proto` 依赖指向
  **本目录**，全图只剩这一个 hickory-proto。验证：
  `cargo tree -i hickory-proto` 只输出一项；`cargo tree -i hickory-proto@0.25.2` 报
  "did not match any packages"。
- **为适配 0.26 而对上游代码做的唯一一处修改**在 dhcproto 侧
  （`src/v4/options.rs` 的 FQDN 编码，见 `dhcproto/VENDORED.md` 第 3.2 节）。
- 试过用根 `Cargo.toml` 的 `[patch.crates-io]` 直接替换 0.25.2，**实测无效**：
  补丁版本必须满足依赖方的版本要求，`0.26.0-alpha.1` 不满足 `^0.25.2`，cargo 会忽略补丁。

## 七、注意事项（事实记录）

- **预发布版本不在漏洞公告的覆盖范围内**：`0.26.0-alpha.1` 不被 RUSTSEC / crates.io 覆盖；
  按第 1 节的原则，本项目**不通过自动渠道**跟踪它（这是原则的既定代价，不是待办）。
- **第 4 节的清单是唯一的"账本"**：这个目录不再有"上游"可对照，所以一旦第 4 节与代码不一致，
  就等于失去了唯一能说明"里面有什么"的记录 —— **这是本目录维护上唯一真正的红线**。
- **补充（2026-09-17）：第 4.6 节是"边界声明"**：那 8 个 `resolver` 文件的改动是**拷贝进来时就带着**的、
  内容不可追溯，它们**不在账本内**。别把它们当上游原版，也别拿它们去跟上游比对（理由与复核命令都在 4.6 节）。

### 4.19 源码审查 A 档 P2 第 10 批 · Resolver 收尾（2026-12-22，编号 153/165/166/169）

**文件**：`crates/proto/src/xfer/retry_dns_handle.rs`、`crates/resolver/src/cache.rs`、`crates/resolver/src/caching_client.rs`、`crates/resolver/src/name_server/connection_provider.rs`

- **编号 153**：`RetrySendStream::poll_next` 在 `remaining_attempts == 0 || !e.should_retry()` 提前返回之后，不再按 `e.attempted()` 判断，而是无条件扣减 `remaining_attempts`，使 Busy 也计入尝试次数；原有 64~4096 轮 `busy_poll_cooldown` 冷却逻辑保留。`ProtoError::attempted()` 的公开语义不变；由于零次数的提前返回在前，扣减不会下溢。持续 Busy 有限次后返回 `Err(Busy)`，不再无限 Pending 空转。
- **编号 165**：`ResponseCache` 新增 `pub(crate) fn positive_response_ttl_bounds`（转发 `TtlConfig::positive_response_ttl_bounds`）；`CachingClient::cache` 在构造首次 `Lookup` 前按查询类型取 positive TTL 上下限并 clamp 每条记录的 TTL，再计算 `valid_until` 并入缓存，首次返回与缓存命中的记录 TTL 口径一致。
- **编号 166**：`CachingClient::cname` 使用调用方原始 `query` 和链尾结果的 `records`/`valid_until` 重建 `Lookup`，再返回并按原始 `query` 入缓存；`Lookup::query()` 保留调用方查询，不再指向 CNAME 链尾。
- **编号 169**：`name_server/connection_provider.rs` 抽出 `#[cfg(feature = "__tls")] fn tls_config_for_dot(opts)` 并用于 TLS 分支，删除强制 `enable_sni = false`，原样传递 `opts.tls_config`；`crates/resolver/src/tls.rs` 不在模块树（未参与编译），未改动。
- **新增/更新单测**：`xfer::retry_dns_handle::test::test_busy_retry_has_cooldown` 更新为验证前 64 次 poll 仍处于冷却 Pending、持续 Busy 在有限次 poll 内返回 `Err(Busy)`，并覆盖 `attempts=0` 边界；新增 `caching_client::tests::test_first_response_respects_positive_ttl_bounds`（positive max=60 / min=30 与 `valid_until`）、`caching_client::tests::test_cname_lookup_preserves_original_query`（返回与缓存均保留原始查询）、`name_server::connection_provider::tests::test_tls_config_for_dot_preserves_sni`（`enable_sni` true/false 原样传递，`#[cfg(feature = "__tls")]`）。
- **主程序不走到**：全仓业务代码无 hickory `Resolver`、`CachingClient`、`RetryDnsHandle`、`NameServerPool` 引用；主程序 DNS 客户端是 `src/dns_client.rs` 的 `NameServerGroup` 与 `src/libdns/custom/connection_provider.rs`，本批只影响 hickory 高层 API。
- **上游对照**（按方案文档对照 hickory 0.26.4）：编号 153 上游 Busy 仍不扣尝试次数；编号 166 上游仍返回链尾 `Lookup::query()`；编号 169 上游仍强制 `enable_sni = false`；编号 165 上游已使用 `clamp_positive_ttls` 语义，本批对本副本就地补齐。四条均就地修，不升级上游。

### 4.20 源码审查 A 档 P2 第 11 批 · 名称与记录类型（2026-12-24，编号 177/179/180/182/183/185）

**文件**：`crates/resolver/src/system_conf/windows.rs`、`crates/proto/src/rr/domain/name.rs`、`crates/proto/src/rr/record_type.rs`、`crates/proto/src/rr/resource.rs`、`crates/proto/src/rr/record_data.rs`、`src/api/serve_dns.rs`

- **编号 177**：Windows `read_system_conf` 的搜索后缀与主域改为逐项解析，坏项 `tracing::warn!` 后跳过（主域退回 `Name::root()`）；`get_search_list()` / `get_domain()` 的 IO 错误仍整体向上返回。抽出 `parse_search_list` / `parse_domain` 并补单测。
- **编号 179**：`Name::from_encoded_str` 在循环结束后要求状态回到 `ParseState::Label`，末尾未终结的转义（`foo\`、`foo\1`、`foo\12`）返回错误；空串与合法转义保持原行为。DoH JSON 视图抽 `validate_query_name`，缺失、空串或纯空白 `name` 回 400。
- **编号 180**：`RecordType::FromStr` 补齐 `IXFR`、`OPT`、`ZERO`（大小写不敏感），与 `From<u16>` / `Display` 对齐；补充小写解析测试并纳入既有往返测试表。
- **编号 182**：`Record::Ord` 删除 TTL 比较项，与 `PartialEq`（RFC 2136 口径，排除 TTL）契约一致；新增仅 TTL 不同的记录相等与 `cmp == Equal` 测试。
- **编号 183**：`RData::Display` 的 `OPT` 分支改为按 RFC 3597 §5 输出 `\# <长度> <十六进制>`（通过 `OPT::emit` 取 RDATA 字节），不再返回 `fmt::Error` 导致 `to_string()` panic；空 OPT 与带一项 option 的 OPT 均补单测。
- **编号 185**：`parse_arpa_name` 对没有地址标签的裸 `in-addr.arpa.` / `ip6.arpa.` 返回错误，不再产出 `0.0.0.0/0` 被 `local_ptr` 误判为私网；正常 v4/v6 反向名与前导零解析不变。
- **验证**：`cargo test --offline --manifest-path hickory-dns/Cargo.toml -p hickory-proto`＝218 过 / 0 败，另 47 条 doc test 全过；`... -p hickory-resolver system_conf::windows::tests`＝2 过 / 0 败；根仓库 `cargo test --offline --no-fail-fast`＝813 过 / 6 败 / 4 ignored，6 败全部为任务说明列出的已知偶发基线（ping 三条、`dns_client::tests::test_nameserver_https_resolve`、`dns_mw_ns::tests::test_edns_client_subnet`、`infra::mapped_file::tests::burst_writes_account_for_every_line`）；`api::serve_dns::` 定向 16 过 / 0 败；`cargo check --offline`、`cargo clippy --offline`、`cargo fmt -p smartdns -- --check` 均退出码 0。

### 4.21 剩余 P3 第 8 批 · 源码审查 A 档 P2 第 12 批 · 内嵌库 hickory rdata 编解码（2026-12-24，编号 195/196/197/198/200/202/204/205）

**文件**：`crates/proto/src/rr/rdata/svcb.rs`、`crates/proto/src/rr/rdata/caa.rs`、`crates/proto/src/rr/rdata/cert.rs`、`crates/proto/src/rr/rdata/opt.rs`

- **编号 195**：`SvcParamValue::read` 对非空 `no-default-alpn` 的错误文案由 `Alpn expects at least one value` 改为 `NoDefaultAlpn must not have a value`；`Alpn::read` 的空表文案保留不动。新增单测 `no_default_alpn_rejects_non_empty_value`（非空报错含正确文案，空值成功）。
- **编号 196**：`SVCB::read_data` 在 `while remainder_len >= 4` 循环结束后要求 `remainder_len == 0`，1–3 字节无法组成 SvcParam 的残渣返回错误。新增单测 `svcb_read_data_rejects_trailing_partial_svc_param`（合法数据通过，追加 1/2/3 字节均报错）。
- **编号 197**：`Mandatory::fmt`、`Alpn::fmt`、`IpHint::fmt`、`Unknown::fmt` 去掉尾逗号；新增 `write_char_string_escaped`，`Alpn` 转义 `\` → `\\`、`,` → `\,`，`Unknown` 在引号内转义 `\` → `\\`、`"` → `\"`（引号内逗号不转义），对 `String::from_utf8_lossy` 结果按 `.chars()` 处理。新增单测 `svcb_display_lists_have_no_trailing_commas` 与 `svcb_display_escapes_character_strings`。本批仅改呈现端，未改 `serialize/txt` 解析端。
- **编号 198**：`caa.rs` 的 `emit_tag` 写端校验由 `> u8::MAX` 收紧为 `1..=15`，越界返回 `CAA tag length out of bounds, 1-15: {len}`，与 `read_tag` 一致；`tag_buf` 容量保持 `[0u8; 255]`。新增单测 `test_emit_tag_length_bounds`（15 字节通过，0/16 字节报错）。
- **编号 200**：`CAA::Display` 先按字符转义 `\` → `\\`、`"` → `\"`，再包引号，多字节字符保持完整。新增单测 `test_display_escapes_value`（含 `"`、`\`、汉字；原有 `test_to_string` 的无特殊字符输出不变）。
- **编号 202**：CERT `Algorithm::from` 补 `123..=251 => Reserved(algorithm)` 与 `255 => Reserved(algorithm)`，并删除不再可达的 `_` 分支；18–22、24–122 仍为 `Unassigned`，252–254 不变，`From<Algorithm> for u8` 未改。新增单测 `test_algorithm_reserved_ranges`。
- **编号 204**：`ClientSubnet::try_from(&[u8])` 在 `Self::read` 后校验 `decoder.is_empty()`，尾部字节返回 `ClientSubnet has N trailing byte(s)`。新增单测 `test_client_subnet_try_from_rejects_trailing_bytes`（正常 7 字节通过，追加 1 字节报错）。
- **编号 205**：`EdnsOption::len()` 的 `Unknown` 改为 `u16::try_from(data.len()).unwrap_or(u16::MAX)` 饱和；`OPT::emit` 在写 code/length 前按真实载荷长度校验 `Unknown`、`NSID`、`Subnet` 及 `__dnssec` 的 `DAU` 全部分支，超 `u16::MAX` 返回 `ProtoError` 且不写截断长度。新增单测 `test_edns_option_len_saturates_and_emit_rejects_oversized_payload`（65535/65536 均饱和为 65535，65536 载荷 emit 报 `payload too large` 且不写字节）。
- **验证**：
  - `cargo test --offline --manifest-path hickory-dns/Cargo.toml -p hickory-proto`＝227 过 / 0 败；另 47 条 doc test 全过。
  - `cargo test --offline`（根包）＝813 过 / 6 败 / 4 ignored；6 败均为任务说明列出的已知基线（`infra::ping` 三条、`dns_client::tests::test_nameserver_https_resolve`、`dns_mw_ns::tests::test_edns_client_subnet`、`infra::mapped_file::tests::burst_writes_account_for_every_line`），无新增失败。
  - `cargo check --offline`、`cargo clippy --offline`、`cargo fmt -p smartdns -- --check` 均退出码 0。
  - `cargo check --offline --manifest-path hickory-dns/Cargo.toml -p hickory-proto --features dnssec-ring` 退出码 0（核对 `__dnssec` 的 `DAU` 分支编译）。
- **跨项/边界核实（本批未改）**：
  - 205×183：上一批 183 的 `RData::Display`（`record_data.rs`）对 `OPT` 调用 `opt.emit`，本批 205 让 >65535 字节的 `Unknown` 载荷在 `emit` 返回错误；实测程序化构造的超长 `RData::OPT` 调 `to_string()` 会因 `fmt::Error` panic（线上报文/配置解析得到的 OPT 长度受 16 位约束，不受影响）。`record_data.rs` 不在本批允许文件内，未改。
  - 197 文本解析端：非默认 `text-parsing` 特性下实测既有 `zone_lex::lex_test::escape` 失败（`a\Aa` 解析成 `aa`，原因是 `zone_lex.rs` 非引号 CharData `\` 分支与 `escape_seq` 重复消费字符）；该特性未在主工程启用，且 `zone_lex.rs` / `rdata_parsers/svcb.rs` 不在本批允许改动范围，故本次只修呈现输出，不对端到端文本往返作保证。

### 4.22 非用户场景 B 档第 3 批 · 内嵌库 hickory（2026-12-25，编号 156/162/171/172/174/176）

**文件**：`crates/proto/src/h3/h3_server.rs`、`crates/proto/src/error.rs`、`crates/proto/src/xfer/retry_dns_handle.rs`、`crates/resolver/src/name_server/name_server_pool.rs`、`crates/resolver/src/config.rs`、`crates/resolver/src/resolver.rs`、`crates/resolver/src/lookup.rs`

- **编号 156**：`H3Server::with_socket` 的 `with_protocol_versions(...).expect(...)` 与 `QuicServerConfig::try_from(config).unwrap()` 改为 `.map_err(ProtoError::from)?`；TLS/QUIC 配置异常返回 `ProtoError`，不再 panic。
- **编号 162**：`ProtoError::should_retry()` 由黑名单改为瞬时错误白名单（`Busy | Timeout | Timer | Io(_) | Poisoned`；`Io` 仅在 `std` 下加入，保留 no_std 编译）；`NoConnections`、`NoRecordsFound`、`Msg`/`Message`、格式/参数/取消/被拒/缓冲区超限/未知类型等确定性失败不再重试。同步把 `retry_dns_handle` 的 `test_retry` 桩错误由字符串改为 `Timeout`，并新增 `test_should_retry_whitelist` 覆盖白名单与确定性错误反例。
- **编号 171**：`name_server_pool.rs` 的 `try_send` 增加 `last_truncated: Option<DnsResponse>` 槽位，`process_res` 截断分支保存原应答而非仅写入字符串错误；只有最终走到无其它上游可试的 `return Err(err)` 前才交回最近一次截断应答（TCP 回落与 busy 退避路径不变）。新增 `test_truncated_only_udp_returns_response`（全 UDP 返回 TC=1 应答）与 `test_truncated_udp_falls_back_to_tcp`（有 TCP 时仍走 TCP 回落）。
- **编号 172**：按上游 0.26.4 删除 `ResolverOpts::check_names` 字段、`default_check_names` 默认函数、`ResolverOpts::default()` 赋值及 `default_opts` 断言；保留 `try_tcp_on_error` 并在文档注释标明当前副本/上游均无读取点。全仓核查无其它引用。
- **编号 174**：`ResolverBuilder::build` 在 `Hosts::from_system()` 失败时打 `tracing::warn!` 后降级为空 hosts（`Always`/`Auto` 同一路径，`Never` 不变）；同步修正 `ResolveHosts::Auto` 文档，说明本副本与上游 0.26.4 均无“是否转发器”上下文。
- **编号 176**：`Lookup::extend_records` 按追加记录的最小 TTL 计算候选截止时间，仅在更早时收紧 `valid_until`（不延长；空列表不变）。新增 `test_extend_records_tightens_valid_until`，覆盖短 TTL 收紧、长 TTL 不延长与空列表边界。
- **主程序不走到**：本批仍均在 hickory 高层/H3 API 路径，主程序 DNS 客户端不经过这些接口（与 4.21 同判据）。
- **验证**：
  - `cargo test --offline --manifest-path hickory-dns/Cargo.toml -p hickory-proto`＝228 过 / 0 败，另 47 条 doc test 全过（新增 `test_should_retry_whitelist`）。
  - `cargo check --offline --manifest-path hickory-dns/Cargo.toml -p hickory-proto --features h3-ring` 退出码 0（156）。
  - `cargo check --offline --manifest-path hickory-dns/Cargo.toml -p hickory-proto --no-default-features` 退出码 0（仅既有 `RetrySendStream` dead_code 警告，见 4.5）。
  - 宿主 Windows：`cargo test --offline --manifest-path hickory-dns/Cargo.toml -p hickory-resolver`＝**63 过 / 0 败 / 2 ignored**（另有 4 条 doc test 全过）。未修复版对照（回退实现、保留新测试）：`hickory-proto` 1 败（`test_should_retry_whitelist`）、`hickory-resolver` 2 败（`test_extend_records_tightens_valid_until`、`test_truncated_only_udp_returns_response`），修复版上述全部通过。
  - 宿主 WSL：根包 836 过 / 0 败 / 4 ignored；`hickory-proto` 228 过 / 47 doc test 过；`hickory-resolver` 71 过 / 0 败 / 3 ignored。
  - 宿主 Windows 根包：`cargo test --offline`＝**820 过 / 0 败 / 4 ignored**；`cargo check --offline`、`cargo clippy --offline`（无源码告警）、`cargo fmt -p smartdns -- --check` 均退出码 0。
  - 根包 `cargo check --offline`、`cargo clippy --offline`、`cargo fmt -p smartdns -- --check` 均退出码 0（仅有增量缓存 hard-link 环境警告）。hickory 改动文件 `h3_server.rs`、`config.rs` 通过 `rustfmt --edition 2021 --check`；其余改动文件仅剩与本批无关的既有导入顺序/历史换行差异。
