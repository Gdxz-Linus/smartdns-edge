### 概述

本次更新修复 **124 个问题**，覆盖解析正确性、功能、性能、服务稳定性、安全加固与配置行为。多数问题只在特定条件下出现，但一旦出现会导致解析结果错误或服务异常。**升级前请先看「升级须知」：服务名已变更，需要先卸载旧服务再重装。**

### 解析正确性

- **上游连接与查询**：查询默认携带 EDNS（4096 字节载荷；此前仅配置客户端子网时携带）；IPv6 字面量上游可正常连接（此前握手名带方括号，Host 头还多一层括号）；bootstrap 缓存可命中（写入键与查询键写法不一致）；mDNS 不再添加无法连接的 IPv6 组播；`-whitelist-ip` 只放行名单内地址；`-no-rule-nameserver` 走正常的上游链路。
- **此前不生效的规则**：`domain-rules -cname` 的中间件此前未挂载；`-no-cache` 读到旧快照；双栈监听下 IP 型与 MAC 型客户端规则全部失配；通配符规则的父域继承链断裂、含大写字母的查询名匹配不上。
- **选项与本地应答**：`ech` 按 Base64 正确解码；`force-qtype-SOA` 支持多类型、区间与 `-` 清空；`dualstack-ip-selection -d no` 真能关闭双栈对决；`ipv4only.arpa` 不再绕过 `force-AAAA-SOA`；hosts、`srv-record`/`https-record`、`whoami.` 的本地应答 TTL 不再固定 86400。
- **域名与类型解析**：`a.com,b.com` 这类写法只取逗号前那段、后面被吞；`\DDD` 十进制转义无法表达 0–32 与 127–255 的字节；末尾孤立反斜杠被静默丢弃；DoH 的 `?name=` 空串被接受；记录类型缺 `IXFR`/`OPT`/`ZERO` 三个别名；裸 `in-addr.arpa.` 被当私网地址。
- **系统 DNS**：`resolv.conf` 里一行不认识的指令、Windows 搜索列表里一项坏项，都不再让整份失败。
- **报文解析**：要求完整消费输入（尾部冗余字节此前被静默接受）；畸形报文能正确回 FORMERR；问题条数不为 1 时不再退化成根域查询；回滚后不再残留被丢弃的字节；DoQ 服务端校验并置 `Message ID = 0`。
- **记录格式**：SVCB/HTTPS 尾部残渣判畸形、空 `alpn`/空 hint 列表被拒、`port` 校验长度、`mandatory` 校验键序、`no-default-alpn` 文案修正、未知键输出 `keyNNNNN` 且能再解析、文本输出去尾逗号并转义；CAA 标签长度写读一致并转义引号反斜杠；CERT 保留算法号、ECS 尾部字节、EDNS 超长长度、OPT 相等判断、CSYNC 标志位一并修正。
- **DHCP 与 ICMP**：v6 定长选项按长度消费、v4/v6 选项解码不再吞错返回半个、UserClass/VendorClass 长度字段修正、选项 37 不再被解成 23、畸形选项在 debug 构建下不再崩溃、中继子选项与 option 121 降级为未知选项；ICMPv4/v6 差错包内嵌 Echo 头偏移修正、重复地址去重、取消后不再残留等待项、网络错误时正确清理。
- **其余**：hosts 空文件保护判据、租约时间戳解析失败整行丢弃、dnsmasq 伪造 SOA 归属名、ipset/nftset 的过期 TTL 补上域名规则级、`ip-set` 不再依赖写在 `proxy-server` 之后。

### 功能改进

- **配置与文件**：配置了 `ca-file` 时不再覆盖已配的 `ca-path`；`bind-quic` 的相对证书路径按配置目录解析；`dnsmasq-lease-file` 启动时不存在也会挂载、文件出现后自动生效；`ip-set` 行内残字（如 `2.3.4.5/16qwerty`）跳过并告警；不再每次启动多打一条误导性「缺 group-end」告警；`hosts-file` 在 Windows 下不再吞掉行尾注释，`-c` 下相对路径不再变成根路径。
- **管理接口与 DoH**：删掉 `api-token` 立即撤销旧口令（重载时还会检查暴露面）；`/api/docs` 与 `/api/openapi.json` 可直接打开；`POST /dns-query` 不带 `Accept` 也返回 DNS 二进制报文；`/api/addresses` 识别大写 `ADDRESS`、列主配置不再半路停；路径脱敏（Windows 的 `\\?\` 前缀）、「加载时间」字段、`?dns=` 解码、DoH POST 超限返回 413 一并修正。
- **服务安装与启动**：Homebrew 不再先卸载自己；macOS 首次安装能真正加载服务；Debian 的 `update-rc.d` 用对脚本名；通用 sysvinit 脚本补上 enable/disable；`service uninstall` 不再删除程序二进制；`bind-cert-generate yes` 在降权前生成；兼容模式的 daemon 告警可见；全局选项写在 `resolve` 子命令前不再被拒；`resolve -s <非法值>` 报错而非退化为读系统 DNS。
- **配置解析**：重复 `cname` 改为后者覆盖；`server` 的 `system`/`dhcp` 不区分大小写；配置文件查找顺序确定（此前同名文件选到哪个不定）；代理凭据检查与解析器同口径；**同名规则组重复定义直接报错**（此前第二段被静默丢弃）。

### 性能改进

- **不再做无用功**：测速并发上限不再按两份计数（实际曾是配值的两倍）；上游建连不再阻塞同一上游的并发查询（此前握锁做 TCP+TLS 握手，最长 5 秒）；被拒绝的来源不再留下永久计数条目；DoQ 子流的 debug 日志不再包含查询域名。
- **超时与状态**：DoH2/DoH3/DoQ 客户端查询有了超时；通道已断开不再被当「繁忙」反复重试；建连失败会记下状态并清掉旧连接；「最快应答」不再接受截断包抢先返回。
- **落盘与限额**：缓存落盘的文件头条目数与实际写入数一致（单条写失败不再被静默跳过）；`max-connections` 一类限额热重载生效（此前只初始化一次，移除监听后旧限额还在）；HTTP/3 关停会等待已建立的连接与在途请求。
- **网络波动后不再长期占用 CPU**：通往 HTTP/3 上游的连接建立失败时，此前会留下一条用不了的通道并一直空转——每条约占 0.4 个 CPU 核心，越积越多，表现为服务跑上几天后 CPU 长期停在 20%–30%、重启才回落。现在这种失败直接判为建连失败，交给原有的换路重试处理，不再留下空转的通道。

### 服务稳定性

- **证书与降权**：服务器证书不再允许超过根 CA 的 10 年上限；`bind-cert-validity-days 0` 回落默认 390 天并告警；降权失败退出时不再跳过 PID 文件清理与日志排空。
- **关机**：关机信号在检查与等待之间的竞态修正（此前偶尔丢信号、关不掉）。
- **缓存与审计**：DNS64 抑制的 AAAA 标记随缓存持久化（此前重启后过期缓存里的 AAAA 又被合成）；审计通道关闭时缓冲中最多 9 条记录不再丢失。
- **macOS 的 DoQ/DoH3 套接字**连接方式修正（此前可能报 EISCONN 导致 QUIC 上游发不出）；**日志文件打不开时**「只打控制台」的提示现在成立。

### 安全加固

- **Linux 降权时清理附加组**：此前降为 nobody 后仍保留 root 的附加组。
- **PID 文件读取不跟随符号链接并限制长度**：此前指向 `/dev/zero` 的链接能撑爆内存。

### 配置行为

- **`log-level` 按你写的生效**（此前被启动默认级别顶掉，实际至少是 info）。
- **`resolv-hostname` 默认开启**（此前按有没有配 `hosts-file` 推导，实际是关），系统 hosts 文件会被读取。
- **`log-console` 默认关闭**（此前默认开，不再往控制台打日志）。
- **`cache-checkpoint-time 0` 真的禁用周期落盘**（此前每 1 秒写一次）。
- **`serve-expired-ttl 0` 真的停用超时**（此前过期记录被立刻清掉）。
- **不写 `cache-file` 时缓存文件放在程序所在目录**的 `smartdns.cache`（此前在系统临时目录），旧缓存文件不会被读取。
- **本地应答 TTL 遵循 `local-ttl`/`rr-ttl-reply-max`**（此前 hosts、`srv-record`、`whoami.` 固定 86400）。

### 升级须知

1. **先卸载旧服务，再用新版本重新安装。**
2. **升级前检查配置，以下两种写法现在会导致启动失败**（此前是静默忽略）：
   - 同一个规则组定义两次（`group-begin ... group-end` 重名）；
   - 同一条上游或规则上同时写了 `-whitelist-ip` 与 `-blacklist-ip`。

---

## English

### Overview

This release fixes **124 issues** users can actually hit, across resolution correctness, features, performance, service stability, security hardening and configuration behaviour. Most only surfaced under specific conditions, but each could produce a wrong result or a service failure. **Read "Upgrade notes" before upgrading: the service name changed, so you must remove the old service and reinstall.**

### Resolution correctness

- **Upstreams and queries**: queries carry EDNS by default (4096-byte payloads; previously only with a client subnet); IPv6 literal upstreams connect again (the handshake name carried brackets and the Host header doubled them); bootstrap cache hits again (the write and query keys disagreed); mDNS no longer adds an unreachable IPv6 multicast upstream; `-whitelist-ip` accepts only listed addresses; `-no-rule-nameserver` keeps the normal upstream chain.
- **Rules that never took effect**: `domain-rules -cname` never mounted its middleware; `-no-cache` read a stale snapshot; IP-type and MAC-type client rules missed every match on a dual-stack listener; wildcard parent-domain inheritance was broken and queries with uppercase letters did not match.
- **Options and local answers**: `ech` in HTTPS records is Base64-decoded; `force-qtype-SOA` accepts multiple types, ranges and `-`; `dualstack-ip-selection -d no` really disables the race; the `ipv4only.arpa` shortcut no longer bypasses `force-AAAA-SOA`; hosts, `srv-record`/`https-record` and `whoami.` answers no longer hard-code a TTL of 86400.
- **Names and types**: forms like `a.com,b.com` kept only the part before the comma; `\DDD` decimal escapes could not express bytes 0–32 or 127–255; a lone trailing backslash was dropped silently; an empty `?name=` on the DoH endpoint was accepted; the `IXFR`/`OPT`/`ZERO` type aliases were missing; a bare `in-addr.arpa.` was treated as a private address.
- **System DNS**: one unknown line in `resolv.conf` or one bad entry in the Windows search list no longer fails the whole file.
- **Message parsing**: the whole input must be consumed (trailing bytes were silently accepted); malformed messages produce a proper FORMERR; a question count other than one no longer degrades into a root query; rollback leaves no stale bytes; the DoQ server validates and sets `Message ID = 0`.
- **Record formats**: SVCB/HTTPS reject trailing bytes, empty `alpn` ids and empty hint lists, validate `port` length and `mandatory` key order, fix the `no-default-alpn` message, print unknown keys as `keyNNNNN` that parse back, and drop trailing commas with proper escaping; CAA tag bounds match on write and read with escaped quotes and backslashes; reserved CERT algorithms, ECS trailing bytes, oversized EDNS option lengths, OPT equality and CSYNC flag bits are fixed.
- **DHCP and ICMP**: v6 fixed-size options consume their length, v4/v6 decoding no longer swallows errors and returns half a list, UserClass/VendorClass lengths are total bytes, option 37 is no longer decoded as 23, malformed options no longer panic in debug builds, relay sub-options and option 121 degrade to unknown; ICMPv4/v6 error-reply Echo offsets are corrected, duplicate addresses are de-duplicated, cancelled probes leave no waiter and network errors clean up.
- **Also**: the hosts empty-file guard, lease timestamps that fail to parse (line dropped with a count warning), the dnsmasq synthetic SOA owner name, the ipset/nftset expiry fallback now includes the per-domain rule TTL, and `ip-set` no longer depends on being written after `proxy-server`.

### Features

- **Configuration and files**: `ca-file` no longer overwrites a configured `ca-path`; `bind-quic` relative certificate paths resolve against the configuration directory; `dnsmasq-lease-file` mounts even if the file is absent at startup and picks it up when it appears; an `ip-set` line with trailing garbage is skipped with a warning; the misleading "missing group-end" warning is gone; `hosts-file` no longer eats a Windows trailing comment or turns a relative path into a root path under `-c`.
- **Management API and DoH**: removing `api-token` revokes the old token immediately (and a reload checks exposure); `/api/docs` and `/api/openapi.json` open directly; `POST /dns-query` returns DNS binary even without `Accept`; `/api/addresses` recognises uppercase `ADDRESS` and no longer stops at the first unknown line; path redaction (the Windows `\\?\` prefix), the "loaded at" field, `?dns=` decoding and the 413 over-limit response are fixed.
- **Service install and startup**: Homebrew no longer uninstalls itself first; macOS first install loads the service; Debian's `update-rc.d` uses the right script name; the generic sysvinit script gains enable/disable; `service uninstall` no longer deletes the binary; `bind-cert-generate yes` runs before dropping privileges; the compatibility-mode daemon warning is visible; global options before the `resolve` subcommand are accepted; `resolve -s <invalid>` reports an error.
- **Config parsing**: duplicate `cname` rules let the last one win; `system`/`dhcp` keywords are case-insensitive; config file lookup order is deterministic (same-name files used to be picked arbitrarily); proxy credential checks match the parser; defining a rule group twice now fails with an error.

### Performance

- **Less wasted work**: the speed-test concurrency limit is no longer counted twice (it was double the configured value); connecting no longer blocks concurrent queries to the same upstream (the lock was held across the TCP+TLS handshake, up to 5 s); rejected sources leave no permanent counter entry; DoQ substream debug logs omit the query name.
- **Timeouts and state**: DoH2/DoH3/DoQ client queries have a timeout; a disconnected channel is not reported as "busy" and retried forever; a failed connection records its state and drops the stale client; "fastest response" no longer accepts a truncated reply.
- **Persistence and limits**: the cache file's entry count matches what was written; `max-connections` changes take effect on reload (the global was initialised once, so removed listeners kept their limit); HTTP/3 shutdown waits for connections and in-flight requests.
- **No more CPU burn after a network blip**: when connecting to an HTTP/3 upstream failed, a unusable channel was left behind and kept spinning — about 0.4 of a CPU core each, piling up, which is why the service sat at 20–30% CPU after a few days and dropped back only after a restart. Such a failure is now reported as a failed connection and handled by the existing retry/fallback path, leaving nothing spinning behind.

### Stability

- **Certificates and privileges**: the server certificate no longer exceeds the root CA's 10-year ceiling; `bind-cert-validity-days 0` falls back to 390 days with a warning; a failed privilege drop no longer skips PID-file cleanup and log flushing.
- **Shutdown**: a race between the shutdown check and the wait no longer drops the signal now and then.
- **Cache and audit**: the DNS64 AAAA-suppression flag is persisted with the cache; up to nine buffered audit records are no longer lost when the channel closes.
- **macOS DoQ/DoH3 sockets** are set up correctly (the old form could fail with EISCONN); "logging to the console only" is now true when the log file cannot be opened.

### Security

- Dropping privileges on Linux clears supplementary groups.
- Reading the PID file no longer follows symlinks and is length-bounded.

### Configuration behaviour

- `log-level` is honoured as written (the startup default used to override it, leaving at least info).
- `resolv-hostname` defaults to on (it used to be derived from whether `hosts-file` was set), so the system hosts file is read.
- `log-console` defaults to off (it used to be on, so logs no longer go to the console).
- `cache-checkpoint-time 0` disables periodic writes (it used to write every second).
- `serve-expired-ttl 0` disables the override (it used to clear expired records immediately).
- Without `cache-file`, the cache file is now `smartdns.cache` next to the program (previously the system temp directory); the old cache file is not read.
- Local answer TTLs follow `local-ttl`/`rr-ttl-reply-max` (hosts, `srv-record` and `whoami.` used to be fixed at 86400).

### Upgrade notes

1. **Remove the old service, then install again with the new build.** 
2. **Check your configuration first — these two forms now fail at startup** (they were silently tolerated before):
   - the same rule group defined twice (duplicate `group-begin ... group-end`);
   - `-whitelist-ip` and `-blacklist-ip` on the same upstream or rule.
