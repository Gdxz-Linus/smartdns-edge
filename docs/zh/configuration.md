# 配置选项说明

## 一、配置建议

**smartdns 默认已设置为最优模式，适合大部分场景的 DNS 查询体验改善。一般情况只需要增加上游服务器地址即可，无需做其他配置修改；如有其他配置修改，请务必了解其用途，避免修改后起到反作用。**

## 二、配置项总表

| 键名 | 功能说明 | 默认值 | 可用值/要求 | 举例 |
| :--- | :--- | :--- | :--- | :--- |
| max-connections | 所有 DNS 监听合计的同时连接数上限，不配置则按物理内存自动推算 | 自动 | 整数，0 = 自动 | max-connections 20000 |
| max-connections-per-ip | 单一来源同时连接数上限（IPv6 按 /64 前缀聚合） | 自动 | 整数，0 = 自动 | max-connections-per-ip 1000 |
| first-packet-timeout | 连接建立后等待第一个完整 DNS 报文的秒数，用于阻断慢速攻击 | 5 | 秒，0 = 不限制 | first-packet-timeout 5 |
| api-token | 管理后台的登录口令 | 无 | 任意字符串。<br />不配置时：后台只监听本机则随机生成并打印在日志里；绑了非本机地址则**拒绝启动** | api-token my-secret-2026 |
| server | 上游 UDP DNS | 无 | 可重复。<br />[ip][:port]\|URL：服务器 IP:端口（可选）或 URL <br />[-blacklist-ip]：配置 IP 过滤结果。<br />[-whitelist-ip]：指定仅接受参数中配置的 IP 范围；与 -blacklist-ip 不能同时写（同时写会启动报错）<br />[-g\|-group [group] ...]：DNS 服务器所属组，比如 office 和 foreign，和 nameserver 配套使用<br />[-e\|-exclude-default-group]：将 DNS 服务器从默认组中排除。<br />[-set-mark mark]：设置数据包标记so-mark。<br />[-p\|-proxy name]：设置代理服务器。 <br />[-b\|-bootstrap-dns]：标记此服务器为 **Bootstrap DNS** —— 专门用来解析**上游服务器的域名**（上游写域名时，必须先解析它才能连上）。<br />[-fallback]: 把这条服务器设为**后备**：平时不参与查询，只有同组正常那批给不出可用答案（超时、故障、只剩截断包）时它才上场。<br />[-subnet]：指定服务器使用的edns-client-subnet。<br /> [-subnet-all-query-types]: 配了 `-subnet`（ECS）时，让**所有**查询类型都带 ECS；不开则只有 A / AAAA 带（默认）。<br />[-interface]：绑定到对应的网口。| server 8.8.8.8:53 -blacklist-ip -group g1 -proxy proxy<br /> server tls://8.8.8.8|
| server-tcp | 上游 TCP DNS | 无 | 可重复。<br />[ip][:port]：服务器 IP:端口（可选）<br />[-blacklist-ip]：配置 IP 过滤结果<br />[-whitelist-ip]：指定仅接受参数中配置的 IP 范围；与 -blacklist-ip 不能同时写（同时写会启动报错）。<br />[-g\|-group [group] ...]：DNS 服务器所属组<br />[-e\|-exclude-default-group]：将 DNS 服务器从默认组中排除。<br />[-set-mark mark]：设置数据包标记so-mark。<br />[-p\|-proxy name]：设置代理服务器。 <br />[-b\|-bootstrap-dns]：标记此服务器为 **Bootstrap DNS** —— 专门用来解析**上游服务器的域名**（上游写域名时，必须先解析它才能连上）。<br />[-fallback]: 把这条服务器设为**后备**：平时不参与查询，只有同组正常那批给不出可用答案（超时、故障、只剩截断包）时它才上场。<br />[-subnet]：指定服务器使用的edns-client-subnet。<br /> [-tcp-keepalive]: 给上游带一个 EDNS 的 TCP keepalive 选项（RFC 7828），告诉它「这条连接给我留 N 个 **100 毫秒**」；写 0 = 问上游它愿意留多久。<br /> [-subnet-all-query-types]: 配了 `-subnet`（ECS）时，让**所有**查询类型都带 ECS；不开则只有 A / AAAA 带（默认）。<br />[-interface]：绑定到对应的网口。| server-tcp 8.8.8.8:53 |
| server-tls | 上游 TLS DNS | 无 | 可重复。<br />[ip][:port]：服务器 IP:端口（可选)<br />[-spki-pin [sha256-pin]]：再核对对端证书的公钥 —— pin = 证书公钥（SPKI）的 SHA-256，base64 写成一行（解码后 32 字节）。它是**额外的**确认，不替代证书链校验（要跳过链校验仍写 `-k`）；两个一起写 = 只认这把公钥（自签证书也行）。自己算 pin：`openssl x509 -in 证书 -pubkey -noout \| openssl pkey -pubin -outform der \| openssl dgst -sha256 -binary \| openssl enc -base64`<br />[-host-name]：TLS SNI 名称, 名称设置为-，表示停用SNI名称。<br />[-host-ip]: 地址写域名时，**连接**改用这个 IP（域名仍用于 TLS 校验与 SNI）；地址本身就是 IP 时忽略并告警。<br />[-tls-host-verify]：TLS 证书主机名校验（仅上游地址为 IP 时生效：连接用该 IP、证书校验用此域名；上游地址本身是域名时该参数会被忽略并告警，改 SNI 请用 `-host-name`）<br /> [-k\|-no-check-certificate]：跳过证书校验<br />[-blacklist-ip]：配置 IP 过滤结果<br />[-whitelist-ip]：仅接受参数中配置的 IP 范围；与 -blacklist-ip 不能同时写（同时写会启动报错）<br />[-g\|-group [group] ...]：DNS 服务器所属组<br />[-e\|-exclude-default-group]：将 DNS 服务器从默认组中排除。<br />[-set-mark mark]：设置数据包标记so-mark。<br />[-p\|-proxy name]：设置代理服务器。 <br />[-b\|-bootstrap-dns]：标记此服务器为 **Bootstrap DNS** —— 专门用来解析**上游服务器的域名**（上游写域名时，必须先解析它才能连上）。<br />[-fallback]: 把这条服务器设为**后备**：平时不参与查询，只有同组正常那批给不出可用答案（超时、故障、只剩截断包）时它才上场。<br />[-subnet]：指定服务器使用的edns-client-subnet。<br /> [-tcp-keepalive]: 给上游带一个 EDNS 的 TCP keepalive 选项（RFC 7828），告诉它「这条连接给我留 N 个 **100 毫秒**」；写 0 = 问上游它愿意留多久。<br /> [-subnet-all-query-types]: 配了 `-subnet`（ECS）时，让**所有**查询类型都带 ECS；不开则只有 A / AAAA 带（默认）。<br />[-interface]：绑定到对应的网口。| server-tls 8.8.8.8:853 |
| server-https | 上游 HTTPS DNS | 无 | 可重复。<br />https://[host>][:port]/path：服务器 IP:端口（可选）<br />[-spki-pin [sha256-pin]]：再核对对端证书的公钥 —— pin = 证书公钥（SPKI）的 SHA-256，base64 写成一行（解码后 32 字节）。它是**额外的**确认，不替代证书链校验（要跳过链校验仍写 `-k`）；两个一起写 = 只认这把公钥（自签证书也行）。自己算 pin：`openssl x509 -in 证书 -pubkey -noout \| openssl pkey -pubin -outform der \| openssl dgst -sha256 -binary \| openssl enc -base64`<br />[-host-name]：TLS SNI 名称, 名称设置为-，表示停用SNI名称。<br />[-host-ip]: 地址写域名时，**连接**改用这个 IP（域名仍用于 TLS 校验与 SNI）；地址本身就是 IP 时忽略并告警。<br />[-http-host]：DoH 请求头里的 Host（与 TLS 的 SNI 是两件事：SNI 仍用地址里的名字）。不写时按地址推：地址是域名就用域名（不带端口），地址是 IP 就写 `IP` 或 `IP:端口`（端口是 443 就省掉）<br />[-tls-host-verify]：TLS 证书主机名校验（仅上游地址为 IP 时生效：连接用该 IP、证书校验用此域名；上游地址本身是域名时该参数会被忽略并告警，改 SNI 请用 `-host-name`）<br /> [-k\|-no-check-certificate]：跳过证书校验<br />[-blacklist-ip]：配置 IP 过滤结果<br />[-whitelist-ip]：仅接受参数中配置的 IP 范围；与 -blacklist-ip 不能同时写（同时写会启动报错）。<br />[-g\|-group [group] ...]：DNS 服务器所属组<br />[-e\|-exclude-default-group]：将 DNS 服务器从默认组中排除。<br />[-set-mark]：设置数据包标记so-mark。<br />[-p\|-proxy name]：设置代理服务器。 <br />[-b\|-bootstrap-dns]：标记此服务器为 **Bootstrap DNS** —— 专门用来解析**上游服务器的域名**（上游写域名时，必须先解析它才能连上）。<br />[-fallback]: 把这条服务器设为**后备**：平时不参与查询，只有同组正常那批给不出可用答案（超时、故障、只剩截断包）时它才上场。<br />[-subnet]：指定服务器使用的edns-client-subnet。<br /> [-tcp-keepalive]: 给上游带一个 EDNS 的 TCP keepalive 选项（RFC 7828），告诉它「这条连接给我留 N 个 **100 毫秒**」；写 0 = 问上游它愿意留多久。<br /> [-subnet-all-query-types]: 配了 `-subnet`（ECS）时，让**所有**查询类型都带 ECS；不开则只有 A / AAAA 带（默认）。<br />[-interface]：绑定到对应的网口。| server-https https://cloudflare-dns.com/dns-query |
| server-quic | 上游 DOQ 服务器 | 无 | 可重复。<br />[ip][:port]：服务器 IP:端口（可选)<br />[-spki-pin [sha256-pin]]：再核对对端证书的公钥 —— pin = 证书公钥（SPKI）的 SHA-256，base64 写成一行（解码后 32 字节）。它是**额外的**确认，不替代证书链校验（要跳过链校验仍写 `-k`）；两个一起写 = 只认这把公钥（自签证书也行）。自己算 pin：`openssl x509 -in 证书 -pubkey -noout \| openssl pkey -pubin -outform der \| openssl dgst -sha256 -binary \| openssl enc -base64`<br />[-host-name]：TLS SNI 名称, 名称设置为-，表示停用SNI名称。<br />[-host-ip]: 地址写域名时，**连接**改用这个 IP（域名仍用于 TLS 校验与 SNI）；地址本身就是 IP 时忽略并告警。<br />[-tls-host-verify]：TLS 证书主机名校验（仅上游地址为 IP 时生效：连接用该 IP、证书校验用此域名；上游地址本身是域名时该参数会被忽略并告警，改 SNI 请用 `-host-name`）<br /> [-k\|-no-check-certificate]：跳过证书校验<br />[-blacklist-ip]：配置 IP 过滤结果<br />[-whitelist-ip]：仅接受参数中配置的 IP 范围；与 -blacklist-ip 不能同时写（同时写会启动报错）<br />[-g\|-group [group] ...]：DNS 服务器所属组<br />[-e\|-exclude-default-group]：将 DNS 服务器从默认组中排除。<br />[-set-mark mark]：设置数据包标记so-mark。<br />[-p\|-proxy name]：设置代理服务器。 <br />[-b\|-bootstrap-dns]：标记此服务器为 **Bootstrap DNS** —— 专门用来解析**上游服务器的域名**（上游写域名时，必须先解析它才能连上）。<br />[-fallback]: 把这条服务器设为**后备**：平时不参与查询，只有同组正常那批给不出可用答案（超时、故障、只剩截断包）时它才上场。<br />[-subnet]：指定服务器使用的edns-client-subnet。<br /> [-tcp-keepalive]: 给上游带一个 EDNS 的 TCP keepalive 选项（RFC 7828），告诉它「这条连接给我留 N 个 **100 毫秒**」；写 0 = 问上游它愿意留多久。<br /> [-subnet-all-query-types]: 配了 `-subnet`（ECS）时，让**所有**查询类型都带 ECS；不开则只有 A / AAAA 带（默认）。<br />[-interface]：绑定到对应的网口。| server-quic 8.8.8.8:853 |
| server-h3 | 上游 HTTP3 DNS | 无 | 可重复。<br />h3://[host>][:port]/path：服务器 IP:端口（可选）<br />[-spki-pin [sha256-pin]]：再核对对端证书的公钥 —— pin = 证书公钥（SPKI）的 SHA-256，base64 写成一行（解码后 32 字节）。它是**额外的**确认，不替代证书链校验（要跳过链校验仍写 `-k`）；两个一起写 = 只认这把公钥（自签证书也行）。自己算 pin：`openssl x509 -in 证书 -pubkey -noout \| openssl pkey -pubin -outform der \| openssl dgst -sha256 -binary \| openssl enc -base64`<br />[-host-name]：TLS SNI 名称, 名称设置为-，表示停用SNI名称。<br />[-host-ip]: 地址写域名时，**连接**改用这个 IP（域名仍用于 TLS 校验与 SNI）；地址本身就是 IP 时忽略并告警。<br />[-http-host]：DoH 请求头里的 Host（与 TLS 的 SNI 是两件事：SNI 仍用地址里的名字）。不写时按地址推：地址是域名就用域名（不带端口），地址是 IP 就写 `IP` 或 `IP:端口`（端口是 443 就省掉）<br />[-tls-host-verify]：TLS 证书主机名校验（仅上游地址为 IP 时生效：连接用该 IP、证书校验用此域名；上游地址本身是域名时该参数会被忽略并告警，改 SNI 请用 `-host-name`）<br /> [-k\|-no-check-certificate]：跳过证书校验<br />[-blacklist-ip]：配置 IP 过滤结果<br />[-whitelist-ip]：仅接受参数中配置的 IP 范围；与 -blacklist-ip 不能同时写（同时写会启动报错）。<br />[-g\|-group [group] ...]：DNS 服务器所属组<br />[-e\|-exclude-default-group]：将 DNS 服务器从默认组中排除。<br />[-set-mark]：设置数据包标记so-mark。<br />[-p\|-proxy name]：设置代理服务器。 <br />[-b\|-bootstrap-dns]：标记此服务器为 **Bootstrap DNS** —— 专门用来解析**上游服务器的域名**（上游写域名时，必须先解析它才能连上）。<br />[-fallback]: 把这条服务器设为**后备**：平时不参与查询，只有同组正常那批给不出可用答案（超时、故障、只剩截断包）时它才上场。<br />[-subnet]：指定服务器使用的edns-client-subnet。<br /> [-tcp-keepalive]: 给上游带一个 EDNS 的 TCP keepalive 选项（RFC 7828），告诉它「这条连接给我留 N 个 **100 毫秒**」；写 0 = 问上游它愿意留多久。<br /> [-subnet-all-query-types]: 配了 `-subnet`（ECS）时，让**所有**查询类型都带 ECS；不开则只有 A / AAAA 带（默认）。<br />[-interface]：绑定到对应的网口。| server-h3 h3://cloudflare-dns.com/dns-query |
| bind | DNS 监听端口号 | [::]:53 | 可绑定多个端口。<br />IP:PORT@DEVICE: 服务器 IP:端口号@设备名<br />[-group]: 请求时使用的 DNS 服务器组<br />[-no-rule-addr]：跳过 address 规则<br />[-no-rule-nameserver]：跳过 Nameserver 规则<br />[-no-rule-ipset]：跳过 ipset 和 nftset 规则<br />[-no-rule-soa]：跳过 SOA(#) 规则<br />[-no-dualstack-selection]：停用双栈测速<br />[-no-speed-check]：停用测速<br />[-no-cache]：停止缓存 <br />[-force-aaaa-soa]: 禁用IPV6查询 <br />[-force-no-cname]: 不向该监听的客户端返回 CNAME <br />[-force-https-soa]: 禁用HTTPS记录查询 <br />[-no-serve-expired]: 禁用过期缓存 <br />[-ipset [#4\|#6]:集合名]：**这个监听**收到的查询，解析出的地址都额外写进这些 ipset 集合（可与域名规则里配的集合并用，各写各的）<br />[-nftset [#4\|#6]:family#table#set]：同上，写进 nftables 的集合<br />[-no-api]: 该监听只提供 DoH，不挂管理后台 <br />[-max-connections N]: 该监听单独设置连接数上限 <br />[-max-connections-per-ip N]: 该监听单独设置单一来源连接数上限 <br />[-acl]: 该监听单独开启访问控制（没匹配到任何 client-rules 的客户端回 REFUSED） <br />[-ssl-certificate 文件] / [-ssl-certificate-key 文件]：这个监听单独指定证书与私钥（等同配置表的 `bind-cert-file` / `bind-cert-key-file`，但只对本监听生效；相对路径按配置文件所在目录） <br />[-server-name 域名]：这个监听的主机名，写进自动生成的自签证书的 SAN（多个监听各写自己的，都会进同一份证书；全局 `server-name` 仍照旧写入） | bind :53@eth0 |
| bind-tcp | DNS TCP 监听端口号 | [::]:53 | 可绑定多个端口，规则选项同 bind | bind-tcp :53 |
| bind-tls | DNS Over TLS 监听端口号 | [::]:853 | 可绑定多个端口，规则选项同 bind | bind-tls :853 |
| bind-https | DNS Over HTTPS 监听端口号 | [::]:443 | 可绑定多个端口，规则选项同 bind | bind-https :443 |
| bind-http | 明文 HTTP 监听，同时挂管理后台 | 无 | 可绑定多个端口，规则选项同 bind。不要直接暴露到公网，建议用 SSH 隧道或加 `-no-api` | bind-http 127.0.0.1:6080 |
| bind-h3 | DNS Over HTTP/3 监听端口号 | [::]:443 | 可绑定多个端口，规则选项同 bind（挂载管理后台的方式同 bind-https） | bind-h3 :443 |
| bind-quic | DNS Over QUIC（DoQ）**服务端**监听端口号；`bind-udp` 是 `bind` 的同义写法 | [::]:853 | 可绑定多个端口，规则选项同 bind | bind-quic :853 |
| bind-cert-file | SSL证书文件路径 | smartdns-cert.pem | 合法路径字符串 | bind-cert-file cert.pem |
| bind-cert-key-file | SSL证书KEY文件路径 | smartdns-key.pem | 合法路径字符串 | bind-cert-key-file key.pem |
| bind-cert-key-pass | SSL证书KEY文件密码（私钥为 PKCS#8 加密格式时用于解密；全局一个，作用于全部加密监听） | 无 | 字符串 | bind-cert-key-pass password |
| bind-cert-generate | 未配置证书时是否自动生成自签名证书链 | auto | auto（证书与私钥路径都未配置时生成）\|yes\|no | bind-cert-generate auto |
| bind-cert-validity-days | 自动生成的服务器证书有效期（天） | 390 | 整数 1~36500 天（上限 100 年）。写 0 或超出上限会在启动时告警：写 0 按默认值 390 天处理，超出上限夹到 36500 天；另因根 CA 有效期为 3650 天，超过 3650 天的值会再夹到 3650 天并告警（否则客户端无法验证证书链） | bind-cert-validity-days 390 |
| bind-cert-san | 自动生成证书时追加的名称条目（可重复；写 IP 则生成 IP 类型 SAN） | 无 | 域名或 IP，可重复 | bind-cert-san dns.test |
| bind-cert-root-key-file | 自动生成自签证书链时，根 CA 私钥的存放路径 | 私钥所在目录的 root-ca.key | 合法路径字符串（相对路径以配置文件所在目录为基准）。该文件已存在时直接复用（客户端信任库里的旧 CA 继续有效），不存在才新生成（Unix 上私钥以 0400 权限落盘） | bind-cert-root-key-file /etc/smartdns/root-ca.key |
| server-name | DNS 服务器名称 | 操作系统主机名 / smartdns | 符合主机名规格的字符串 | server-name smartdns |
| cache-size | 域名结果缓存个数 | 512 | 大于等于 0 的数字（0 表示关闭缓存）。<br />缓存内部分为 64 个分片，**实际容量会向上取整到 64 的倍数**，启动日志会打印实际值 | cache-size 512 |
| cache-persist | 是否持久化缓存 | no | [yes\|no]，默认不开启，需显式配置 yes | cache-persist yes |
| cache-file | 缓存持久化文件路径 | 程序所在目录/smartdns.cache | 合法路径字符串 | cache-file /tmp/smartdns.cache |
| cache-checkpoint-time | 缓存持久化时间 | 24小时 | 秒。0 表示禁用周期持久化，其它为正整数秒数（不做额外范围校验） | cache-checkpoint-time 0 |
| tcp-idle-time | TCP 链接空闲超时时间 | 120 |秒， 大于等于 0 的数字 | tcp-idle-time 120 |
| rr-ttl | 域名结果 TTL | 远程查询结果 | 大于 0 的数字。可写在 `group-begin` 规则组里（域名规则 > 组级 > 全局）。组里写了它，本组的 `rr-ttl-min`/`rr-ttl-max` 都跟它走 | rr-ttl 600 |
| rr-ttl-min | 允许的最小 TTL 值 | 未配置时取 `rr-ttl` | 大于 0 的数字。**未配置时回落到 `rr-ttl`**。可写在 `group-begin` 规则组里（组级 > 全局） | rr-ttl-min 60 |
| rr-ttl-max | 允许的最大 TTL 值 | 未配置时取 `rr-ttl` | 大于 0 的数字。**未配置时回落到 `rr-ttl`**。可写在 `group-begin` 规则组里（组级 > 全局） | rr-ttl-max 600 |
| rr-ttl-reply-max | 允许返回给客户端的最大 TTL 值 | 远程查询结果 | 大于 0 的数字。可写在 `group-begin` 规则组里（组级 > 全局） | rr-ttl-reply-max 60 |
| local-ttl | 本地HOST，address的TTL值 | rr-ttl-min | 大于 0 的数字。可写在 `group-begin` 规则组里（组级 > 全局） | local-ttl  60 |
| max-reply-ip-num | 允许返回给客户的最大IP数量 | 无（不截断） | 1~16 的整数。超出范围（含 0 或大于 16）会在启动时告警并夹到 1~16。可写在 `group-begin` 规则组里（组级 > 全局） | max-reply-ip-num 1 |
| max-query-limit | 整机同时处理的查询数上限，超过回 `REFUSED` | 65535 | 整数，0 = 不限。超过时每 120 秒最多告警一次 | max-query-limit 1000 |
| log-level | 设置日志级别 | error | off、fatal、error、warn、notice、info 或 debug | log-level error |
| log-file | 日志文件路径 | /var/log/smartdns/smartdns.log | 合法路径字符串 | log-file /var/log/smartdns/smartdns.log |
| log-size | 单个日志文件的大小上限，超过就归档 | 128K | 数字 + K、M 或 G | log-size 128K |
| log-num | 日志归档个数 | 2 | 大于等于 0 的数字，0表示禁用日志 | log-num 2 |
| log-file-mode | 日志归档文件权限 | 0640 | 文件权限 | log-file-mode 644 |
| log-console | 是否输出日志到控制台 | no | [yes\|no] | log-console yes |
| log-filter | 日志过滤表达式（按模块/关键字筛日志，语法同 `RUST_LOG`） | 无 | 过滤表达式字符串 | log-filter smartdns=debug |
| log-syslog | 运行日志同时送系统日志（仅 Linux） | no | [yes\|no]。标识 `smartdns`、facility `LOG_USER`；其它平台会提示不生效 | log-syslog yes |
| audit-enable | 是否启用审计 | no | [yes\|no] | audit-enable yes |
| audit-file | 审计文件路径 | 无（需显式指定路径） | 合法路径字符串 | audit-file /var/log/smartdns-audit.log |
| audit-size | 单个审计文件的大小上限，超过就归档 | 128K | 数字 + K、M 或 G | audit-size 128K |
| audit-num | 审计归档个数 | 2 | 大于等于 0 的数字 | audit-num 2 |
| audit-file-mode | 审计归档文件权限 | 0640 | 文件权限 | audit-file-mode 644 |
| audit-console | 是否输出审计日志到控制台 | no | [yes\|no] | audit-console yes |
| audit-syslog | 审计行送系统日志（仅 Linux） | no | [yes\|no]。需先开 `audit-enable`；开着就不再写审计文件 | audit-syslog yes |
| acl-enable | 启用访问控制（ACL） | no | [yes\|no] <br />和 client-rules 搭配使用，相当于一份白名单：**开启后，没有匹配到任何 client-rules 的客户端一律收到 REFUSED**（就地拒绝，不查上游、不进缓存），匹配到的照常服务。<br />只想对某一个监听开启时，用 `bind ... -acl`；两者任一为真即生效。<br />不开（默认）时一切照旧。| acl-enable yes | 
| trusted-proxy | 可信反向代理清单（可重复） | 无（不信任任何代理头） | `<IP>` 或 `<网段>`，可写多行**累加**成一份清单。<br />**只有来自清单内的请求**才会去解析 `X-Forwarded-For`，按真实客户端地址**归组**，解决"前面挂反向代理时所有客户端共用代理 IP、一台设备刷满额度就把全网拒连"的问题。<br />⚠️ **只对 HTTP 类监听生效**（DoH / `bind-http` / 管理后台）：UDP 查询的报文里**没有 HTTP 头**，代理只能做 SNAT，真实来源无从得知。<br />⚠️ **只用于归组**（限流计数、选择规则组），**绝不参与 ACL 放行判定** —— 否则伪造一个请求头就能绕过 ACL。<br />⚠️ **不配 = 完全保持现状**（不信任任何代理头）。 | trusted-proxy 10.0.0.1<br />trusted-proxy 192.168.1.0/24 |
| group-begin | 规则组开始 | 无 | [group-name]: 组名<br /> [-inherit 组名\|none\|parent\|default]：继承哪个组的规则 —— `none` = 不继承、`parent` = 继承外层组、`default` = 继承 default 组、写组名 = 继承该组；**被继承的组必须已经定义过**（不支持前向引用，写错会告警）。不写时：**嵌套组默认继承外层组**，顶层组不继承。<br />启用此参数后，其后的配置项将设置到对应的组中，直到 group-end。| group-begin group-name | 
| group-end | 规则组结束 | 无 | 和group-begin搭配使用 | group-end |
| group-match | 匹配组规则 | 无 | 当满足条件时使用对应的规则组<br />[-g\|group group-name]: 指定规则组，不指定时使用当前组。<br />[-client-ip ip-set\|ip/cidr\|mac address]: 匹配指定客户端 IP 或 MAC。 | group-match -client-ip 1.1.1.1 -g office |
| conf-file | 附加配置文件 | 无 | path [-g\|group group-name]<br />path: 配置文件路径，支持通配符（如 /etc/smartdns/conf.d/*.conf，命中多个时按文件名排序依次加载）；相对路径相对当前配置文件所在目录<br />[-g\|group]：把这一段被包含进来的配置整体挂到该规则组（写在前或写在后都认）<br />仅支持本地文件（不支持 HTTP/HTTPS 在线下载；远程规则集请用 domain-set 的 -url） | conf-file /etc/smartdns/more.conf <br /> conf-file /etc/smartdns/conf.d/*.conf <br /> conf-file /etc/smartdns/company.conf -g office <br />重复包含或循环包含会被自动去重，不会递归崩溃 |
| proxy-server | 代理服务器 | 无 | 可重复。<br />[URL]: [socks5\|http]://[username:password@]host:port<br />[-name]: 代理服务器名称。 | proxy-server socks5://user:pass@1.2.3.4:1080 -name proxy|
| speed-check-mode | 测速模式选择 | ping,tcp:443 | [ping\|tcp:[80]\|none]。可写在 `group-begin` 规则组里（域名规则 > 组级 > 全局） | speed-check-mode ping,tcp:443 |
| response-mode | 首次查询响应模式 | first-ping |模式：[first-ping\|fastest-ip\|fastest-response]<br /> [first-ping]: 最快ping响应地址模式，DNS等待与连接体验最佳;<br />[fastest-ip]: 最快IP地址模式，强制等待IP测速完毕; <br />[fastest-response]: 最快响应DNS结果，等待最短，但可能不是最快IP。<br />可写在 `group-begin` 规则组里（域名规则 > 组级 > 全局）| response-mode first-ping |
| address | 指定域名 IP 地址 | 无 | address [/[*\|-.]domain/][ip1[,ip2,...]\|-\|-4\|-6\|#\|#4\|#6] <br />- 表示忽略此规则 <br /># 表示返回 SOA <br />4 表示 IPv4 <br />6 表示 IPv6 <br /> * 开头表示通配，- 开头表示主域名| address /www.example.com/1.2.3.4<br />address /example.com/1.2.3.4,5.6.7.8 |
| cname | 指定域名别名 | 无 | cname /domain/target <br />- 表示忽略此规则 <br />指定对应域名的cname | cname /www.example.com/cdn.example.com |
| srv-record | 指定SRV记录 | 无 | srv-record /domain/[target][,port][,priority][,weight] | srv-record /_vlmcs._tcp/example.com,1688,1,1|
| https-record | 指定HTTPS记录 | 无 | https-record /domain/[target=][,port=]... <br /> # 表示返回SOA<br /> - 表示忽略规则| https-record /example.com/alpn="h2,http/1.1" |
| local-domain | 把该域名（含子域名）交给 **mDNS** 那一组解析 | 无 | 可多条；写 `-` 清空。**需要同时开 `mdns-lookup yes`**，否则启动时会告警 | local-domain lan |
| dns64 | DNS64 转换前缀（AAAA 无真实 IPv6 结果时将 A 记录合成为 AAAA，需网络内有 NAT64 网关） | 无 | ipv6前缀和掩码（不大于 /96）。<br />可写在 `group-begin` 规则组里（组级 > 全局）。<br />同组同时配置 `force-AAAA-SOA` 时，优先返回 SOA、不做 DNS64 合成。<br />内置 `ipv4only.arpa` 的识别处理（RFC 7050）：对该域名的查询直接按规范返回固定应答，不发往上游。 | dns64 64:ff9b::/96 |
| mdns-lookup | 是否启用 mDNS 查询 | no | [yes\|no]。`.local` 与 `local-domain` 声明的域名走组播解析 | mdns-lookup yes|
| hosts-file | 指定hosts文件 | 无 | hosts文件路径 | hosts-file /etc/hosts |
| dnsmasq-lease-file | 读取 dnsmasq 的 DHCP 租约，解析局域网设备主机名 | 无 | 租约文件路径 | dnsmasq-lease-file /var/lib/misc/dnsmasq.leases |
| domain | 给 DHCP 租约里的短主机名补上本地域名后缀 | 无 | 域名。只影响 `dnsmasq-lease-file` 的解析，与 `local-domain` 无关 | domain home.lan |
| resolv-file | 从指定的 resolv.conf 读取上游 DNS 服务器；暂未实现动态监听解析，建议使用 server 或 server dhcp:// 配置上游 | 无 | 文件路径 | resolv-file /etc/resolv.conf |
| resolv-hostname | 是否把本机主机名解析为本机 IP | yes | [yes\|no] | resolv-hostname yes |
| expand-ptr-from-address | 是否为 address 里的地址自动生成 PTR 记录 | no | [yes\|no] | expand-ptr-from-address yes |
| num-workers | 工作线程数（不写则按 CPU 自动推算；写 0 无意义，会被忽略并回落自动值） | 自动 | 大于 0 的整数 | num-workers 4 | 
| edns-client-subnet | 向上游查询时携带的客户端子网（ECS） | 无 | ip-prefix/mask。可写在 `group-begin` 规则组里（客户端自带 > 域名规则 > 组级 > 全局） | edns-client-subnet 1.2.3.4/23 |
| nameserver | 指定域名使用 server 组解析 | 无 | nameserver /domain/[group\|-], group 为组名，- 表示忽略此规则，配套 server 中的 -group 参数使用 | nameserver /www.example.com/office |
| ipset | 域名 ipset | 无 | ipset [/domain/][ipset\|-\|#[4\|6]:[ipset\|-][,#[4\|6]:[ipset\|-]]] <br />把该域名解析出的地址写进指定的 **ipset 集合**（Linux 的 netfilter 集合，常用来做域名分流：防火墙按集合决定这些流量走哪条线）。<br />`-` 表示这一族不写；集合名上限 31 个字符。<br />**只在 Linux 上有效**（其它平台启动时会明确提示"已忽略"）。<br />写不进去（集合不存在、权限不足、名字太长）会在日志里**明确报出原因，只提示一次** —— 不会静默失效。<br />默认不给条目设过期时间（要过期时间请在建集合时用 `timeout`）。 | ipset /www.example.com/#4:dns4,#6:- |
| ipset-timeout | 写进 ipset 的条目是否带过期时间 | no | [yes\|no]。过期时间 = 应答 TTL 的 3 倍，多地址时取最小 TTL。可写在 `group-begin` 规则组里（组级 > 全局） | ipset-timeout yes |
| nftset | 域名 nftset | 无 | nftset [/domain/][#4\|#6\|-]:[family#nftable#nftset\|-]<br />ipv4 的 family 只支持 inet 和 ip，ipv6 支持 inet 和 ip6。| nftset /www.example.com/#4:inet#tab#dns4,#6:- <br />同一域名可配置多条 nftset，会**全部合并生效**（不会互相覆盖） |
| nftset-timeout | 写进 nftset 的条目是否带过期时间 | no | [yes\|no]。过期时间 = 应答 TTL 的 3 倍，多地址时取最小 TTL。可写在 `group-begin` 规则组里（组级 > 全局） | nftset-timeout yes |
| nftset-debug | 往 nftset 写地址时打详细日志 | no | [yes\|no] | nftset-debug yes |
| domain-rules | 一次给某个域名设多项规则 | 无 | domain-rules /domain/ [-rules...]<br />可选参数参考 speed-check-mode, address, nameserver, ipset, nftset 等。<br />`-ipset [#4\|#6]:集合名` / `-nftset [#4\|#6]:family#table#set`：命中的域名解析出的地址写进这些集合（值里不用再写域名）。| domain-rules /www.example.com/ -speed-check-mode none |
| domain-set | 远程或本地域名集合文件 | 无 | domain-set [options...]<br />[-n\|-name]：域名集合名称 <br />[-t\|-type]：域名集合类型 (list)<br />[-f\|-file]：**本地**域名集合文件路径<br />[-u\|-url]：远程域名集合地址（HTTP/HTTPS，与 -file 二选一）<br />[-i\|-interval]：自动刷新周期（秒），到期后重新读取文件 / 重新下载远程名单，不配置则不自动刷新<br />[-p\|-proxy]：指定代理服务器下载远程规则集文件<br />文件格式：每行一个域名，行首 `#` 为注释；域名与注释之间可用**空格或 Tab** 分隔。无法解析的行会在启动时按条数告警，不再静默跳过 | domain-set -name set -url https://x.com/list -proxy clash |
| client-rules | 按来源把客户端归到规则组 | 无 | [ip-set\|ip/subnet\|mac address] [-g\|group group-name] [-rules...]<br />设置客户端规则和规则组。 | client-rules 192.168.1.1 -g oversea |
| bogus-nxdomain | 假冒 IP 地址过滤 | 无 | [ip/subnet]，可重复 | bogus-nxdomain 1.2.3.4/16 |
| ignore-ip | 忽略 IP 地址 | 无 | [ip/subnet]，可重复 | ignore-ip 1.2.3.4/16 |
| whitelist-ip | 白名单 IP 地址 | 无 | [ip/subnet]，可重复。与 blacklist-ip 互斥（同一条 server/ip-rules 上不能同时写 -whitelist-ip 与 -blacklist-ip，否则启动报错）；若上游写了 `-whitelist-ip` 但没配任何 whitelist-ip 网段，启动时告警且所有返回 IP 都被丢弃 | whitelist-ip 1.2.3.4/16 |
| blacklist-ip | 黑名单 IP 地址 | 无 | [ip/subnet]，可重复。与 whitelist-ip 互斥（同一条 server/ip-rules 上不能同时写 -whitelist-ip 与 -blacklist-ip，否则启动报错） | blacklist-ip 1.2.3.4/16 |
| ip-alias | IP 地址别名 | 无 | [ip/subnet] ip1[,[ip2]...]（目标也支持 `ip-set:集合名`，集合里只取单地址 /32、/128，宽网段跳过并告警），可重复 | ip-alias 1.2.3.4/16 4.5.6.7|
| ip-rules | 给某个 IP 段挂那几种过滤开关 | 无 | `[ip/subnet]` 或 `ip-set:集合名`，后面可跟多个：`-blacklist-ip`、`-whitelist-ip`、`-bogus-nxdomain`、`-ignore-ip`、`-ip-alias <IP 列表\|ip-set:集合名>`（`-blacklist-ip` 与 `-whitelist-ip` 不能同时写，同写会启动报错）。与全局的同名指令落到同一批表 | ip-rules 1.2.3.4/16 -whitelist-ip<br />ip-rules ip-set:cn -ignore-ip |
| ip-set | 远程或本地 IP 集合文件 | 无 | ip-set [options...]<br />[-n\|-name]：IP地址集合名称 <br />[-t\|-type]：仅支持list<br />[-f\|-file]：IP 地址集合文件路径（本地）<br />[-u\|-url]：远程 IP 地址集合 URL（http/https）<br />[-p\|-proxy]：下载远程集合时使用的代理名称（指向 `proxy-server` 定义好的代理）<br />[-i\|-interval]：自动刷新周期（秒），不写则不自动刷新<br />`-file` 与 `-url` 二选一、必须给其一 | ip-set -name set -file /path/to/list <br /> ip-set -name set -url https://example.com/ip.list -interval 86400 <br /> ip-rules ip-set:set -whitelist-ip|
| force-AAAA-SOA | 强制 AAAA 地址返回 SOA | no | [yes\|no]。可写在 `group-begin` 规则组里，也可用 bind 的 `-force-aaaa-soa` 针对单个监听开启（bind 级 > 组级 > 全局） | force-AAAA-SOA yes |
| force-HTTPS-SOA | 强制 HTTPS 记录查询返回 SOA | no | [yes\|no] | force-HTTPS-SOA yes |
| force-qtype-SOA | 强制指定记录类型返回 SOA（可写多个类型号；`-` 前缀表示清除） | 无 | `[qtype号 \| 起始号-结束号 \| ...]`，`-` 前缀清空 | force-qtype-SOA 65 28<br />force-qtype-SOA - |
| force-no-CNAME | 不向客户端返回 CNAME，A/AAAA 展平为最终地址 | no | [yes\|no]。可写在 `group-begin` 规则组里，也可用 bind 的 `-force-no-cname` 针对单个监听开启（bind 级 > 组级 > 全局）。<br />仅当应答里**确实拿到了目标记录**时才展平；若应答里只有 CNAME、还没走到终点，则原样返回，避免把有效结果删成空答案 | force-no-CNAME yes |
| prefetch-domain | 域名预先获取（后台提前刷新缓存） | no | [yes\|no]。可写在 `group-begin` 规则组里（组级 > 全局），只影响该组的查询要不要安排预取 | prefetch-domain yes |
| serve-expired | 缓存过期后是否仍用旧数据回答 | yes | [yes\|no]，回包 TTL 取 `serve-expired-reply-ttl`（默认 5 秒）。可写在 `group-begin` 规则组里（组级 > 全局），只影响该组 | serve-expired yes |
| serve-expired-ttl | 过期缓存服务最长超时时间 | 86400 | 秒。写 0 表示**不设上限**：`serve-expired yes`（默认）时按一年（31536000 秒）处理，`serve-expired no` 时保持 0 | serve-expired-ttl 604800 |
| serve-expired-reply-ttl | 用旧数据回答时，告诉客户端的 TTL | 5 | 秒。可写在 `group-begin` 规则组里（组级 > 全局） | serve-expired-reply-ttl 5 |
| serve-expired-prefetch-time | 缓存过期多久后，再次访问就触发后台更新 | 21600 | 秒 | serve-expired-prefetch-time 21600 |
| dualstack-ip-selection | 双栈 IP 优选 | yes | [yes\|no]。可写在 `group-begin` 规则组里（域名规则 > 组级 > 全局） | dualstack-ip-selection yes |
| dualstack-ip-selection-threshold | 双栈 IP 优选阈值 | 10ms | 单位为毫秒（ms）。可写在 `group-begin` 规则组里（组级 > 全局） | dualstack-ip-selection-threshold [0-1000] |
| dualstack-ip-allow-force-AAAA | 双栈优选时是否允许只返回 AAAA 记录 | no | [yes\|no]。可写在 `group-begin` 规则组里（组级 > 全局） | dualstack-ip-allow-force-AAAA yes |
| user | 进程运行用户 | root | user [username] | user nobody |
| ca-file | TLS 校验用的 CA 证书文件 | /etc/ssl/.../ca-certificates.crt | 合法路径字符串 | ca-file /etc/ssl/certs/ca-certificates.crt |
| ca-path | CA 证书所在目录 | /etc/ssl/certs | 合法路径字符串 | ca-path /etc/ssl/certs |

> 日志与调试输出中的代理密码会自动打码，不会以明文出现。
