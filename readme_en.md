> [中文](README.md) | English

SmartDNS-edge is the Rust rewrite of the C-language SmartDNS. It keeps the same feature set, implements every feature properly, and thoroughly re-optimises the algorithms behind cache prefetching, dual-stack IP selection and speed checking — surpassing the C version across the board and serving as a drop-in replacement for it.

This project is a secondary development based on mokeyish's 0.13 release, adding dual-stack IP selection and other features. No DNS leaks, no memory leaks.

This refactor keeps the original architecture in place while completely reshaping the business logic, network throughput, CPU performance, memory-leak resistance, anti-abuse defences and failure tolerance — targeting an industrial-grade, enterprise-grade edge DNS proxy gateway.

SmartDNS-edge accepts DNS queries from local or LAN clients, resolves them against multiple upstream DNS servers, and returns the fastest-responding result to the client, which speeds up web access.

SmartDNS-edge also supports pinning specific domain names to specific IP addresses with high-performance matching, which can block ads, along with multi-upstream split routing and other features.

Key features have been tested on Windows and on WSL2 (Linux).

## What has been improved

💡 Part One: core features and protocol completeness

Closes the old version's gaps in RFC compliance, cross-platform behaviour and rule parsing.

📦 1. Cache

1. **Empty-answer protection for dual-stack and multi-upstream**: when A and AAAA are queried in parallel and one side returns an empty answer, the system waits for the other; with several upstreams, an answer with no IP is skipped and waiting continues — an empty answer can no longer race ahead and cause a failed lookup.
2. **Three sections kept, isolated per rule group**: the Answer, Authority and Additional sections are stored in full (EDNS0- and RFC-compliant), and entries are separated by network environment plus rule group, so split routing no longer cross-contaminates.
3. **Lifetime across restarts and negative caching**: at load time the offline duration is deducted from entry lifetime, and expired records are dropped; empty (negative) results are cached too, preventing stampedes and upstream retry storms.
4. **CNAME flattening**: multi-level chains are expanded and the final IP is stored against the main domain, cutting repeat-query latency and reducing the risk of intermediate domains being poisoned.
5. **TTL normalisation and prefetch throttling**: changing a cache lifetime also updates authority-section records, and dual-stack prefetch forces A/AAAA expiry into alignment. `serve-expired-prefetch-time` (default 6 hours) requires that age plus at least two hits before a background prefetch; after a prefetch the popularity resets to 1 and a real query must arrive again.

🚦 2. Protocol and answers

1. **Empty answers and sections**: blocked domains and no-record queries get an empty answer with SOA (NoData + SOA), stopping Apple devices from retrying endlessly; address-rule IP records go to the Answer section and SOA to the Authority section.
2. **EDNS0 truncation**: when a UDP answer exceeds the client's receive limit it is truncated with TC=1 so the client retries over TCP — fixing the oversized-packet error on Windows (WSAEMSGSIZE 10040).
3. **Dual-stack accepts negative answers**: an NXDOMAIN carrying SOA is treated as a legitimate answer and included; after the fastest IP is chosen the CNAME chain's auxiliary records are kept.

🗺️ 3. Rules and split routing

1. **More tolerant parsing**: forms such as `-group=abc` and `-cert=--base64--` are accepted; stray equals signs and spaces no longer cause errors.
2. **Lists via proxy**: `domain-set` gains `-proxy` to fetch rule lists through a proxy.
3. **Routing by source**: MAC matching accepts dashes/colons and any case; ARP resolution runs on its own blocking pool with a global LRU cache. Behind a reverse proxy, declare it with `trusted-proxy <IP|CIDR>` (repeatable) so `X-Forwarded-For` is read and grouping uses the real client — HTTP-type listeners only, and grouping only, never ACL.
4. **LAN privacy and device lookup**: private reverse (PTR) queries are no longer sent upstream; built-in names such as `whoami.json` report a device's LAN IP and MAC; where dnsmasq hands out DHCP, `dnsmasq-lease-file` maps IPs to hostnames and `domain home.lan` appends the suffix.
5. **DNS64 and IP aliasing**: synthesis triggers whenever the upstream returns no IPv6 (error or not); a returned IP can be rewritten to one or more custom IPs.
6. **Rule merging and per-group scope**: multiple rules for one domain no longer overwrite each other; `rr-ttl`, `speed-check-mode`, `response-mode`, `serve-expired`, `dns64`, `edns-client-subnet`, `dualstack-ip-selection` and more can be set at top level, in a rule group or per domain rule, with precedence domain rule > rule group > global.

🌐 4. Upstream scheduling and fallback

1. **Protocol downgrade behind a proxy**: with SOCKS5 configured, QUIC drops to DoT and HTTP/3 to DoH.
2. **DHCP upstreams**: `server dhcp://eth0` picks up the DNS servers handed out by DHCP.
3. **Multi-IP and speed checks**: upstreams with several IPs are connected in parallel with a 250 ms stagger for later ones; HTTPS speed checks attach Host and SNI so CDN nodes do not block the probe.
4. **Fallback and timeout**: when every upstream fails, answers are ranked (legitimate with SOA > error with SOA > empty without SOA > bogus error); a single query has a global 5-second cap.
5. **DoH3 discovery**: when serving DoH, an Alt-Svc header is added to guide clients up to HTTP/3.

🚀 Part Two: computing and network performance

👑 1. CPU performance

1. **Sharded cache locks**: the cache moves from one global lock to 64 independent shards; contention drops to 1/64 and reads spread across cores. Background cleanup works shard by shard without blocking queries.
2. **Multi-queue load balancing (Linux)**: one UDP listener per CPU core; the kernel hashes requests across cores.
3. **Native Windows API for MAC lookups**: SendARP replaces a child process; milliseconds become microseconds.
4. **Batched nftset insertion**: hundreds or thousands of IPs are assembled into one array and injected into the kernel in a single call, removing most cross-layer overhead.

🌊 2. Network I/O and memory

1. **Circular UDP memory pool**: packets are processed in place, with no per-packet allocation or copying.
2. **4 MB UDP buffers**: absorbs bursts and prevents silent drops when LAN clients query heavily.
3. **Per-connection rate limiting for TCP/TLS**: up to 200 outstanding requests per connection; the TCP window then slows the sender, preventing pipelining attacks from exhausting memory.
4. **Folding of concurrent identical queries**: one upstream lookup per domain, the rest waiting for the broadcast result — over 90% less work and fewer upstream bans.
5. **LRU cache for ARP resolution**: hundreds of MAC rules still resolve from memory instantly.
6. **25 ms staggered speed probes**: probes to the same IP are spaced out in steps, avoiding false readings from micro-burst loss.
7. **Higher Linux concurrency limit**: startup raises the system default, so many-device LANs no longer fail on hidden limits.
8. **512-channel cap on nftset writes**: when the kernel channel congests, new write tasks are dropped instead of stalling the main process.

💾 3. Disk I/O

1. **Background work isolated from resolution**: configuration reads, rule reloads and similar slow work run in a dedicated blocking pool (up to 2048 threads) instead of freezing the main thread.
2. **Atomic cache and log replacement**: files are written to a temporary copy and swapped in instantly; when the log writer cannot keep up, new lines are dropped rather than queued forever.
3. **Lossless shutdown**: in-memory resolution records are flushed to disk before a restart or shutdown.
4. **Read/write lock for the management API**: status polling no longer blocks core configuration reads.
5. **Hot reload of the Hosts file**: watched by modification time and path; edits take effect without a restart, with parsing off the main thread.

🛡️ Part Three: security, defence and high availability

🛑 1. Vulnerability defence and anti-abuse

1. **Constant-time password comparison**: full-length bitwise comparison with compiler optimisation blocked; timing does not reveal the password, ruling out side channels.
2. **Source checks**: `0.0.0.0` and broadcast source addresses are dropped before handling, blocking reflection attacks.
3. **Forged responses are never answered**: such packets are logged but not replied to, avoiding loops.
4. **64 KB cap on DoH request bodies**: oversized payloads are rejected at the entrance and never enter memory.
5. **5-second absolute TLS/HTTPS handshake timeout**: slow handshakes are cut off, protecting the connection pool.
6. **Transparent routing tags**: sockets are tagged before a proxy control channel is opened, so control traffic follows the system's split-routing policy with no real-IP leak.
7. **Only matching answers accepted**: answers from an unexpected source are discarded.

🧱 2. Fault tolerance, self-healing and crash isolation

1. **Tolerant cache-file loading**: loading runs in a child thread; a corrupt or garbled file is archived under a new name and the service starts with an empty cache, ending crash-on-start loops.
2. **QUIC stream release**: on a read error the service sends an explicit no-error close so the OS reclaims resources.
3. **Fail fast**: if the interface DNS configuration cannot be read at startup, the service exits with an error rather than running broken.

📡 3. Resource limits and protocol robustness

1. **Connection caps**: total and per-source limits apply; over the limit only new connections are refused and existing ones are never dropped. Defaults derive from physical memory and can be set per listener.
2. **Bounded queueing and load shedding**: shed requests get no reply at all (anti-reflection), and malformed requests are logged without an answer.
3. **Unknown query types get NotImp**: answered per RFC 1035 instead of being dropped silently.
4. **Internal failures have a fallback**: logged and counted, and the request is answered with a server-failure response rather than left to time out.

💻 Part Four: built-in tools, API and operations

1. **Windows service management**: synchronous PowerShell commands replace the old flow; installation sets up firewall rules and prerequisites, fixing install, start, status and restart failures.
2. **The `resolve` command**: dig-style output with automatic terminal-width wrapping plus JSON/Short modes; JSON control characters are cleaned for scripting.
3. **No duplicate instances on Windows**: an OS-level exclusive file lock stops a second instance taking the same port.
4. **Anchored relative paths**: logs, cache and similar files resolve against the configuration file's directory, keeping everything in one place.
5. **Rewritten help and feedback**: CLI help and messages across every subcommand are rewritten.

## Supported operating systems

### 🪟 Windows family (enterprise servers and modern desktops)
*Underlying architectures: `x86_64` (mainstream Intel/AMD) and `aarch64` (modern ARM processors)*

- **Enterprise servers (Windows Server)**: full support for Windows Server 2016, 2019, 2022 and the latest Windows Server 2025.
- **Desktops (Windows Desktop)**: full support for Windows 10 and Windows 11.
- **ARM laptop ecosystem**: native, full-speed support for the new generation of Windows 11 ARM laptops with Snapdragon X chips.

### 🐧 Linux family
*Underlying architectures: `x86_64-generic-linux-gnu` and `aarch64-generic-linux-gnu`*

- **Mainstream enterprise servers (Linux Server)**:
  - Debian family: Ubuntu Server (18.04 and later), Debian (10 and later).
  - Red Hat family (RHEL): CentOS (7/8/9), Red Hat Enterprise Linux, Rocky Linux, AlmaLinux, Oracle Linux.
  - Other commercial servers: SUSE Linux Enterprise, openSUSE.
- **Desktop Linux**: Ubuntu Desktop, Fedora, Linux Mint, Deepin, UOS, Manjaro and more.
- **Cloud servers and edge nodes (VPS & Edge)**:
  - All mainstream cloud providers (Alibaba Cloud, Tencent Cloud, Huawei Cloud, AWS, Azure, Google Cloud and others) on ordinary x86_64 virtual machines.
  - **【Highlight】** Full support for high-performance ARM64 cloud servers such as AWS Graviton, Alibaba Cloud Yitian and Oracle.
  - Support for small edge hosts running 64-bit Linux (Raspberry Pi 4, Raspberry Pi 5, NanoPi and similar).

### 🍎 macOS family (the whole Apple ecosystem)
*Underlying architectures: `x86_64-apple-darwin` and `aarch64-apple-darwin`*

- **Older Macs**: full support for Intel-based MacBook, iMac and Mac mini.
- **Newer Macs**: native support for every Mac with M1, M2, M3 or M4 (Apple Silicon) — no Rosetta translation needed, getting the most extreme I/O performance out of Apple silicon.

### 🐳 Cloud-native and container environments (Docker / NAS)
*Distribution: fully automated `ghcr.io` multi-architecture images (amd64 / arm64)*

- **Network-attached storage (NAS)**: runs perfectly inside the Docker component of mainstream NAS systems such as Synology, QNAP and Zspace.
- **Advanced network environments**: support for running in virtual machines under PVE/ESXi, and for deployment in enterprise Kubernetes (K8s) clusters.
- **Windows container environments**: full support for running inside Docker Desktop on Windows with WSL2 (Windows Subsystem for Linux).

## 📦 Installation & Running

This program is **self-contained with no external system dependencies**. Download the latest archive for your system architecture from the [Releases page].

### 🪟 Windows (enterprise servers & desktops)

Extract the downloaded `.zip` file to a permanent directory (such as `D:\SmartDNS`).

**Method 1: foreground test run (best for testing and troubleshooting)**

PowerShell

.\smartdns.exe run -c .\smartdns.conf -v

(Note: `-v` turns on debug logging so you can watch the resolution process.)

**Method 2: background service run (recommended, starts automatically at boot)**
Run a terminal as administrator and execute the following. The system takes over the process and configures the firewall rules automatically:

PowerShell

- **1. Install the service**
.\smartdns.exe service install

- **2. Start the service**
.\smartdns.exe service start

- **3. Check the status at any time (with 🟢/🔴 indicators)**
.\smartdns.exe service status

(To uninstall the service, run `.\smartdns.exe service uninstall`; add `--purge` to delete the program and config as well)

### 🐧 Linux & 🍎 macOS (portable run)

Extract the downloaded archive into your target directory.

**Method 1: foreground test run (best for testing and troubleshooting)**

Bash

chmod +x ./smartdns

sudo ./smartdns run -c ./smartdns.conf

**Method 2: background service run (recommended, starts automatically at boot)**

Bash

chmod +x ./smartdns

sudo ./smartdns service install

sudo ./smartdns service start

sudo ./smartdns service status

(Note: binding privileged ports such as 53 on Linux requires sudo/root.)

### 🐳 Docker / NAS (one-command container deployment)

We provide a minimal container image with native amd64 and arm64 support, ideal for Docker-capable environments such as Synology. Start it quickly from the CLI:

Bash

docker run -d --name smartdns --restart always --network host -v /your/local/path/smartdns.conf:/etc/smartdns/smartdns.conf ghcr.io/gdxz-linus/smartdns-edge:latest

(Note: because DNS involves LAN broadcast and low-level network traffic, `--network host` mode is strongly recommended.)

(Note: the container image also includes the **web console**, which is **off by default**. To use it, publish the container's port 8000 — `-p 8000:8000` — and either put `api-token your-token` in the configuration or pass `-e SMARTDNS_API_TOKEN=your-token`. It is plain HTTP, so the token travels unencrypted: use it only on a trusted LAN, and for cross-network access switch to `bind-https` or a reverse proxy.)
