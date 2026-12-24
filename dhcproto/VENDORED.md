# 内嵌依赖（vendored）说明 —— dhcproto

> 与 `hickory-dns/VENDORED.md` 同一套规则：**这个目录是本项目自己的代码。**
> 本文件记录两件事：它是从哪来的、以及我们改过它什么（**第 3 节的改动清单是核心**）。
> 按项目原则（见 `hickory-dns/VENDORED.md` 第 1 节）：**不追上游版本、不启用自动更新、不把同步当既定动作。**

## 一、为什么内嵌

两条理由，第二条才是主因：

1. **项目原则**：需要在必要的第三方代码上直接改（`hickory-dns` 同此原则）。
2. **只保留一份 DNS 报文解析器**：上游 `dhcproto 0.13.0` 把
   `hickory-proto = { version = "0.25.2", default-features = false }` 写成了**非可选依赖**，
   于是同一个二进制里同时存在两份 hickory-proto：
   - 本仓库内嵌的 `0.26.0-alpha.1`（path）
   - crates.io 拉来的 `0.25.2`（registry）

   等于**两个独立的 DNS 报文解析器同时处理不可信输入**，安全更新路径还各自割裂。
   把 dhcproto 也内嵌、让它指向本仓库那一份，全图就只剩一个 hickory-proto 了。

> 试过但**不行**的办法：在根 `Cargo.toml` 写
> `[patch.crates-io] hickory-proto = { path = "./hickory-dns/crates/proto" }`。
> 实测无效 —— 补丁版本必须满足依赖方的版本要求，而 `0.26.0-alpha.1` 不满足 `^0.25.2`，
> cargo 会直接忽略该补丁（`cargo tree -i hickory-proto@0.25.2` 依然命中）。

## 二、来源

| 项目 | 内容 |
|---|---|
| 上游仓库 | `dhcproto`（https://github.com/bluecatengineering/dhcproto ） |
| 上游版本 | **正式发布版 `0.13.0`**（不是预发布版） |
| 拷入本仓库的时间 | 2026-09-15 |
| 来源 | crates.io 的发布包（本机 registry 缓存 `dhcproto-0.13.0`） |
| 拷入范围 | `src/`（18 个 `.rs`，共 6666 行）+ `LICENSE` / `README.md` / `CHANGELOG.md` |
| **未**拷入 | `benches/`、`rust-toolchain`（避免在本目录内钉死工具链）、上游的 `Cargo.lock` 与 `Cargo.toml.orig` |
| 依赖方式 | 根 `Cargo.toml`：`dhcproto = { path = "./dhcproto" }`；实际使用点只有 `src/infra/dhcp.rs`（DHCPv4 解析/编码） |

**因为拷入的是正式发布版，所以"上游基线"就是 crates.io 上的 `0.13.0` 这个版本本身**，
不需要像 `hickory-dns` 那样去反查 commit SHA —— 随时可以下载 `0.13.0` 的发布包与本目录 diff。

## 三、本地改动清单（逐条）

> 规则同 `hickory-dns/VENDORED.md`：**每改一处就在这里加一行**。

### 3.1 `Cargo.toml`（唯一实质改动）

```toml
# 上游：
hickory-proto = { version = "0.25.2", default-features = false }
# 本地：
hickory-proto = { path = "../hickory-dns/crates/proto", features = ["std"] }
```

两处调整及其理由：

- **改成 path**：这就是"只保留一份 hickory-proto"的关键动作。
- **`default-features = false` 改为 `features = ["std"]`**（两处说明）：
  1. 上游写 `default-features = false` 是为了 no_std 兼容，**而本仓库内嵌的 hickory-proto 原先在
     no_std 下根本编译不过**（`xfer/dns_response.rs` 的 `Box` / `ProtoErrorKind` 导入被错误门控）。
     该缺陷已在 **`hickory-dns/VENDORED.md` 第 4.5 节**修好，现在 no_std 的 **编译**（`cargo check`）
     是通的；但 no_std 下**链接**宿主程序还需要 `critical-section` 的平台实现（嵌入式才有），
     所以 dhcproto 单独跑测试会链接失败。
  2. 因此这里仍显式要 `std`：本项目只用 std，且主构建里 `std` 本来就是开着的
     （`hickory-resolver` 的默认特性带来了它，可用 `cargo tree -e features -i hickory-proto` 确认）
     —— **对 smartdns 的构建结果没有任何影响**；好处是本目录能单独编译、单独跑它自带的 43 个单测。

顺带去掉上游的 `[dev-dependencies]`（criterion / serde_json）与两个 `[[bench]]` 段
—— 因为 `benches/` 未拷入，留着会因找不到 bench 目标而报错。

### 3.2 `src/v4/options.rs`（适配 0.26 的 API 变化）

内嵌的 hickory-proto 0.26 移除了 `Name::emit_as_canonical(&mut enc, canonical)`，
改由**编码器**决定大小写与压缩。FQDN 选项（option 81）的"规范格式"编码因此改为：

```rust
// 上游（hickory-proto 0.25）：
domain.emit_as_canonical(&mut name_encoder, true)?;
// 本地（hickory-proto 0.26）：
name_encoder.set_name_encoding(NameEncoding::UncompressedLowercase);
domain.emit(&mut name_encoder)?;
```

语义等价：`canonical = true` 就是"标签转小写 + 不压缩"，正是 `UncompressedLowercase`。
（对应地，文件头的 `use` 里多引了 `NameEncoding`。）

**这是全仓库唯一一处为了适配 0.26 而改的上游代码。** 如果将来上游 dhcproto 支持了
hickory-proto 0.26，这一处补丁就可以直接丢掉。

### 3.2.1 坏选项降级（2026-10-19）

`DhcpOption` 单项解析失败时降级为 `Unknown`，保留原始 code 与载荷；遇到下一个
不同选项或 `End` 后仍会继续解析后续选项，避免一个畸形 DHCP 选项提前终止整个
`DhcpOptions` 解析。

### 3.3 解码健壮性加固（2026-10-13，R-P1-3 + R-P2-12 附属）

背景：审计发现三类畸形输入问题，全部按"构造的畸形报文单测断言不崩溃"验证：

1. **`src/v4/mod.rs` Message::decode 补 magic cookie 校验**：上游留有
   `// TODO: check magic bytes against expected?`，本仓库补上——magic 不等于
   `MAGIC` 即返回 `DecodeError`。任意非 DHCP 的 UDP 垃圾包在入口即被拒绝。
   同时把 decode 重写为先取值再构造 `Message` 的形式（原先的 struct 字面量里
   没法插入校验逻辑）。
2. **`src/v4/options.rs` ClasslessStaticRoute（option 121）**：原先
   `Ipv4Net::new(...).unwrap()`——host 位非零（如 /23 前缀的 dest 第 3 字节最低位为 1）
   时直接 panic。改为先按前缀掩零主机位（宽容解析）再构造，构造失败返回
   `DecodeError`。调用方（smartdns 主程序 `src/infra/dhcp.rs`）本就主动请求该选项，
   局域网内一个畸形 OFFER 即可打崩解析任务，属必改。
3. **六处 `len - N` 下溢防护**（v4：BulkLeaseQueryStatusCode、ClientFQDN；
   v6：Authentication、StatusCode、VendorClass、VendorOpts）：畸形长度字段
   （如 option 151 len=0）原先在 release 下因回绕触发 read_slice 失败使整个
   options 解码静默截断、debug 下溢出 panic；现统一先判 `len < N` 返回
   `DecodeError::NotEnoughBytes`。

新增 5 个单测（option 121 host 位掩零 / /24 对齐回归 / option 151 len=0 /
option 81 len=2 / 坏 magic），`cargo test`＝48 过 / 0 败（+17 文档测试全过）。
对 smartdns 的使用无接口变化。


### 3.4 chaddr 越界与 DHCPv6 短选项解码加固（2026-10-28，批次二十 68/70）

- **`src/v4/mod.rs` `Message::chaddr()`**：`hlen` 来自报文且未经校验，原实现直接
  `&self.chaddr[..hlen]`，当 `hlen > 16` 时切片越界 panic。改为按 `chaddr` 字段长度
  截断，畸形 `hlen` 不再能打崩解析。
- **`src/v6/options.rs` StatusCode / VendorClass**：补齐 `len < 2` / `len < 4` 的
  前置校验，避免 `len - N` 在 debug 构建下溢出 panic、release 构建下回绕成巨大长度。
- 新增 3 个单测：`chaddr` 超大 `hlen`、短 StatusCode、短 VendorClass。

### 3.5 内嵌模块编码/解码加固（2026-10-28，批次二十一 71/72）

- **`src/v4/options.rs` BulkLeaseQueryStatusCode（option 151）编码**：消息超过
  254 字节时，原实现 `msg.len() as u8 + 1` 会静默截断长度字段，但实际仍写入完整
  消息，导致解码方按错误长度读取、后续选项全部错位。现在按 254 字节截断消息本体
  （UTF-8 字符边界安全），保证长度字段与实际写入字节数一致，并输出截断告警。
- **`src/decoder.rs` `read_domains`**：原实现 `while let Ok(...)` 把任何解码错误都
  当作正常结束，畸形域名之后的列表项被静默丢弃。现在区分"无剩余字节"与"解码失败"，
  后者如实返回错误。
- 新增 2 个单测：option 151 超长消息长度字段一致性、`read_domains` 损坏输入报错。

### 3.6 选项编解码收紧（2026-12-22，编号 125-128）

背景：DHCP 选项列表解码原以 `while let Ok(...)` 吞掉所有错误，v6 定长选项未按报文声明的
`len` 消费载荷，且 `UserClass` / `VendorClass` 编码把 option-len 写成了条目数（实际应为各条目
`[2 字节长度 + 数据]` 的总字节数），导致畸形包被静默截断、后续选项错位或编码后无法往返解码。

方向：**不新增 DHCPv6 功能，只修内嵌库正确性**。主程序当前只 `use dhcproto::v4`
（`src/infra/dhcp.rs`），因此 **125/126/128 位于 v6 路径、主程序当前未调用**；**127 位于 v4 路径、
`server dhcp://` 可达**。

改动文件及内容：

- `src/v6/options.rs`
  - 编号 125：`Preference`、`ElapsedTime`、`ServerUnicast`、`RapidCommit`、`ReconfMsg`、
    `ReconfAccept` 六个定长分支统一先 `decoder.read_slice(len)?` 切出本选项载荷，再在子解码器读值；
    无值选项也消费并丢弃 `len` 字节。`len` 多出的字节忽略，过短由子解码器返回 `Err`，但无论是否
    规范都恰好消费 `len` 字节，后续选项不再错位。
  - 编号 126：`DhcpOptions::decode` 改为缓冲区非空时必须完整解出一个选项，否则返回错误；不再把
    截断/长度越界吞成正常结束。v6 无 End 标记，缓冲区读空才是正常结束。
  - 编号 128：`UserClass` / `VendorClass` 编码的 option-len 改为数据字节总数（每项 `2 + data.len()`，
    `VendorClass` 另加 enterprise-number 的 4 字节），与解码端 `decode_data`（每项 `2 字节长度 + 数据`）对齐。
- `src/v4/options.rs`
  - 编号 127：`DhcpOptions::decode` 同样改为缓冲区非空时必须完整解出选项，框架层的截断或长度越界
    返回 `Err`（主程序 `verify_reply` → `v4::Message::from_bytes` 会丢弃该坏包）；保留 `End` 结束语义
    （`End` 后的填充不再解析）以及 `as_option()` 对单项内容解码失败降级为 `Unknown` 并继续解析
    后续选项的既有机制。

新增单测（均通过 `cargo test --offline --lib`）：

- 125：`v6::options::tests::fixed_length_options_consume_declared_len`，覆盖六个定长分支在 `len`
  大于预期宽度时仍能读到后续 `ClientId`，并含 `Preference len=1` 对照。
- 126：`v6::options::tests::truncated_tail_option_is_rejected`、
  `option_len_exceeding_remaining_is_rejected`、`invalid_last_option_is_not_treated_as_clean_eof`、
  `valid_v6_options_still_decode`。
- 127：`v4::options::tests::test_frame_level_option_errors_are_rejected`、
  `test_normal_options_and_end_padding_still_decode`；既有
  `test_bad_option_fallback_to_unknown_keeps_following_options` 保持通过。
- 128：`v6::options::tests::user_class_and_vendor_class_encode_data_byte_length`，
  `UserClass(["abc","de"])` option-len 为 9、`VendorClass(num=7)` 为 13，且均可往返解码。

验证情况（2026-12-22，Windows 宿主）：

- `cd dhcproto && cargo test --offline --lib`：修改前基线 54 passed；修改后 **62 passed / 0 failed**
  （新增 8 个测试）。
- `cd dhcproto && cargo fmt -- --check`：通过；`cargo clippy --offline --lib --tests`：退出 0
  （仅有上游既有 lint 提示，本次改动行无新增告警）。
- 根包：`cargo check --offline` 退出 0；`cargo clippy --offline` 退出 0（无源码 lint 告警）；
  `cargo fmt -p smartdns -- --check` 通过；`cargo test --offline infra::dhcp` 为
  6 passed / 0 failed / 1 ignored（真实局域网 DHCP 用例按既有设计忽略）。

### 3.7 v4 定长选项按 len 消费与选项 37 变体修正（2026-12-22，编号 129/130）

背景：`v4/options.rs` 的 `decode_inner` 中，一批定长选项直接在主解码器上调用
`read_u8/read_u16/read_u32/read_i32/read_bool`，不按报文声明的 `len` 消费载荷；
其中 6 处还带 `debug_assert!(len == N)`，debug 构建收到畸形选项会 panic，release 构建则静默错位。
另外，`OptionCode::DefaultTcpTtl`（选项 37）误用了 `DefaultIpTtl` 变体，解出后重编码会变成
选项 23。两条均在 **v4 路径**，主程序 `server dhcp://`（`src/infra/dhcp.rs` 使用 `dhcproto::v4`）可达。

改动文件及内容：

- `src/v4/options.rs`
  - 编号 129：`OptionCode::DefaultTcpTtl` 分支由 `DefaultIpTtl(decoder.read_u8()?)` 改为
    `DefaultTcpTtl(dec.read_u8()?)`；选项 37 解码后保持自身变体，重编码仍写选项 37，选项 23
    (`DefaultIpTtl`) 不受影响。
  - 编号 130：`decode_inner` 中 36 个定长分支（TimeOffset、BootFileSize、IpForwarding、NonLocalSrcRouting、
    MaxDatagramSize、DefaultIpTtl、PathMtuAgingTimeout、InterfaceMtu、AllSubnetsLocal、PerformMaskDiscovery、
    MaskSupplier、PerformRouterDiscovery、TrailerEncapsulated、ArpCacheTimeout、EthernetEncapsulation、
    DefaultTcpTtl、TcpKeepaliveInterval、TcpKeepaliveGarbage、NetBiosNodeType、AddressLeaseTime、OptionOverload、
    MessageType、MaxMessageSize、Renewal、Rebinding、ClientLastTransactionTime、ClientSystemArchitecture、
    ClientNetworkInterface、Ipv6OnlyPreferred、DisableSLAAC、BulkLeaseQueryBaseTime、
    BulkLeasQueryStartTimeOfState、BulkLeaseQueryQueryStartTime、BulkLeaseQueryQueryEndTime、
    BulkLeaseQueryDhcpState、BulkLeaseQueryDataSource）统一改为先 `decoder.read_slice(len)?` 切出本选项载荷，
    再在子 `Decoder` 中读取定长值；`RapidCommit` 无值，同样 `read_slice(len)?` 消费并丢弃 `len` 字节。
    删除 6 处 `debug_assert!(len == N)`（`RapidCommit`、`ClientNetworkInterface` 及四个 BLQ 时间选项）。
    不新增「子解码器必须整段消费」校验：`len` 大于所需宽度时多余字节忽略，`len` 小于所需宽度时子解码器
    返回 `Err`（外部 v4 仍按既有 `Opt::as_option()` 机制降级为 `Unknown` 并继续），避免拒收不规范但可恢复的
    设备报文。已按 `len` 消费的 `read_slice` / `read_ipv4` / `read_ipv4s` / `read_string` / `read_domains` /
    `read_pair_ipv4s` 分支以及 `Pad`/`End` 语义均未改动。

新增单测（`src/v4/options.rs` 的 `mod tests`）：

- 129：`default_tcp_ttl_option_keeps_its_own_code`（`[37,1,64]` → `DefaultTcpTtl(64)` 且重编码为
  `[37,1,64]`；`[23,1,64]` → `DefaultIpTtl(64)`）。
- 130：`rapid_commit_with_nonzero_len_does_not_panic_and_does_not_shift`、
  `client_network_interface_wrong_len_is_not_fatal`、`fixed_length_options_consume_declared_len`
  （覆盖 `RapidCommit` len=1/2，`ClientNetworkInterface` len=4/2，`Renewal`/`MessageType`/`BootFileSize`
  与四个 BLQ 时间选项 len 多于所需宽度时后续 `ServerIdentifier` 不错位，以及 BLQ 时间选项 len=3 不 panic
  并按既有机制降级为 `Unknown`）。

验证情况（2026-12-22，Windows 宿主）：

- `cd dhcproto && cargo test --offline --lib`：修改前基线 **62 passed / 0 failed**；修改后
  **66 passed / 0 failed**（新增 4 个测试）。
- `cd dhcproto && cargo test --offline --release --lib`：**66 passed / 0 failed**。
- `cd dhcproto && cargo fmt -- --check`：通过；`cargo clippy --offline --lib --tests`：退出 0
  （仅有上游既有 lint 提示，本次改动行无新增告警）。
- 根包：`cargo check --offline` 退出 0；`cargo clippy --offline` 退出 0（无源码 lint 告警）；
  `cargo fmt -p smartdns -- --check` 通过；`cargo test --offline infra::dhcp` 为
  6 passed / 0 failed / 1 ignored（真实局域网 DHCP 用例按既有设计忽略）。

### 3.8 v4 子选项/选项 121/编码器跨边界修复（2026-12-24，编号 135、136、138）

背景：v4 解码路径存在两处「遇到损坏数据就静默截断、返回半截结果」的问题；编码器在写入跨过
`buffer` 已预留区边界时跳过中间空槽、把新字节直接追加到末尾。三处都位于内嵌库，主程序经
`dhcproto::v4` 使用相关代码，按项目规则直接在本目录修复并登记。

改动文件及内容：

- `src/v4/relay.rs`
  - 编号 135：`RelayAgentInformation::decode` 原来用 `while let Ok(opt) = RelayInfo::decode(d)`，
    某个子选项解码失败时会停在已解出的部分并返回 `Ok`，调用处的 `?` 永远不触发，上层也无法把整项
    降级为 `Unknown`。改为 `while !d.buffer().is_empty()` 后 `RelayInfo::decode(d)?`：解不动即上抛，
    由 `DhcpOption::as_option` 的既有 `Err(_) => Unknown` 机制保留原始 code 与载荷。
    全部子选项合法时循环正常结束，结果不变。
- `src/v4/options.rs`
  - 编号 136：option 121（ClasslessStaticRoute）遇到 `prefix_len > 32` 时原来直接 `break`，把已解出的
    残缺路由表当完整结果返回。改为返回 `DecodeError::IoError(std::io::ErrorKind::InvalidData)`，
    由外层 `as_option` 降级为 `Unknown`。合法前缀 0..=32、空 option 载荷与自然读空结束语义不变。
- `src/encoder.rs`
  - 编号 138：抽出私有 `write_impl`，由 `write_slice` 与 `write<const N>` 共用。跨边界时先填满
    `offset..buffer.len()` 的已预留槽，再把剩余字节追加到末尾（原实现直接 `extend`，跳过中间槽，
    但 `offset` 照样前进，导致数据错位）。删掉两处失效的 `expected_len` `debug_assert!`。
    不跨边界与纯追加（`offset == buffer.len()`、`reserved == 0`）路径行为不变。

新增单测（均通过）：

- 135：`v4::relay::tests::relay_agent_information_rejects_truncated_tail_instead_of_partial_decode`
  （1 个合法子选项 + 1 字节残渣 → `RelayAgentInformation::decode` 返回 `Err`）。
- 136：`v4::options::tests::classless_static_route_invalid_prefix_falls_back_to_unknown`
  （prefix=40 时 `decode_inner` 返回 `InvalidData`，`DhcpOption::decode` 降级为 `Unknown` 且保留原始载荷）。
- 138：`encoder::tests::write_across_reserved_boundary_fills_slots_before_appending`
  （预留 2 槽、写 4 字节 → `[0,0,0,0,5,6,7,8]`、`offset == 8`，同时覆盖 `write_slice` 与 `write`）。

验证情况（2026-12-24，Windows 宿主）：

- `cargo test --offline --manifest-path dhcproto/Cargo.toml`（`CARGO_TARGET_DIR` 指向仓库外）：
  **69 passed / 0 failed**（库单测，较修改前 66 增加 3 条）+ **17 passed / 0 failed**（文档测试）。
- `cargo fmt --manifest-path dhcproto/Cargo.toml -- --check`：通过。
- `cargo clippy --offline --manifest-path dhcproto/Cargo.toml --lib --tests`：退出 0，仅有 8 条上游既有
  lint 提示（`decoder.rs`、`v4/options.rs`、`v6/options.rs`、`v4/mod.rs` 测试），本次改动行无新增告警。
- 根包：`cargo check --offline` 退出 0；`cargo clippy --offline` 退出 0（仅环境性硬链接缓存告警）；
  `cargo fmt -p smartdns -- --check` 通过；`cargo test --offline` 为 **812 passed / 6 failed / 4 ignored**，
  6 条均为任务给定的已知基线偶发失败，无本次引入的新失败。

## 四、验证方式

统一到内嵌版本后，这几条必须成立（改完顺手跑一次）：

```bash
cargo tree -i hickory-proto          # 必须只有一个（0.26.0-alpha.1，路径在本仓库内）
cargo tree -i hickory-proto@0.25.2   # 必须报 "did not match any packages"
cargo test                           # 根包全绿

# 本目录自带的单测（43 处 #[test] + 17 个文档测试）也能单独跑：
cd dhcproto && CARGO_TARGET_DIR="$LOCALAPPDATA/Temp/dhcproto-verify" cargo test --offline
```

> 单独跑测试时请把 `CARGO_TARGET_DIR` 指到仓库外，否则会在本目录里生成一份
> `target/` 与 `Cargo.lock`（本目录不是 workspace 成员，见第 6 节）。

## 五、smartdns 实际用到它多少

只用了 7 种 DHCP 选项类型：`ClientIdentifier`、`DomainNameServer`、`End`、`Hostname`、
`MessageType`、`NameServer`、`ParameterRequestList`（见 `src/infra/dhcp.rs`），
即"发一个 DHCP DISCOVER 并解析回复"。

**第 3.2 节改动的 FQDN 选项（option 81）在本仓库里从未被构造过**（全仓检索
`ClientFqdn` / `ClientFQDN` / `FqdnFlags` 无任何构造点），所以那一处适配
只要求"能编译通过"，不在任何运行时路径上 —— 风险面为零。

## 六、它不是 workspace 成员（别惊讶）

根 `Cargo.toml` **没有 `[workspace]` 段**，所以根包自成一个 workspace，
作为 `path` 依赖的 dhcproto 不会成为成员。后果：

- 根目录 `cargo test` **不会**跑到本目录的 **43 个单测**（另有 17 个文档测试；要跑就按第 4 节那条命令单独跑）；
- 本目录的 `Cargo.lock` / `target/` 都是多余的，别提交。

## 七、（应急用，默认不做）如果哪天要从上游取一个修复

默认**没有**同步日程、也没有待办（见第 1 节的原则：内嵌即自有代码）。
只有在"外部明确通告 dhcproto 有安全问题、且影响我们用到的路径"时，才临时做一次。
比 hickory 那边省事，因为**基线是正式发布版 `0.13.0`**，随时可以拿来 diff：

1. 取一个新版 dhcproto 的发布包（从 registry 缓存或 GitHub tag）；
2. 与本目录 diff，重点看**安全 / 解码健壮性**相关的改动；
3. 把需要的改动并进来，然后**重新施加第 3 节那两处本地改动**（改动很少，重放成本极低）；
4. `cargo test` 全绿后，把新版本号更新到第 2 节表格，并在第 3 节记一笔"这次取了什么"。

> 提醒：它是 `path` 依赖，**dependabot / `cargo update` 都看不到它** ——
> 按第 1 节的原则这是**有意为之**，不是缺陷；需要时靠上面这条应急流程即可。
