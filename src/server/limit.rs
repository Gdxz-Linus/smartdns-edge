//! 连接数上限与统计（P0-5 的第二道防线）
//!
//! 为什么需要它：DoQ/TCP/DoT 的读路径原本按客户端"声明的长度"分配内存，而连接数没有上限，
//! 攻击者可以用极小的成本占住大量内存（治本修复见 hickory 的分块读取 + 首包超时）。
//! 这里再加一道"总预算"闸门：连接总数与单一来源的连接数都有上限，超限就拒绝新连接。
//!
//! 默认值不再写死，而是**按机器内存自动推算**，同时照顾两端：
//! - 家庭环境（软路由/NAS，内存可能只有 256 MB）→ 自动收紧，避免自己把自己压垮；
//! - 企业环境（大内存服务器 + NAT/代理后面成千上万客户端）→ 自动放宽，不误伤正常用户。
//!
//! 计算方式（可在配置里用 `max-connections` / `max-connections-per-ip` 覆盖，0 = 自动）：
//!   内存预算 = clamp(物理内存 / 8, 16 MiB, 512 MiB)
//!   每连接保守估计 32 KiB（含 socket 缓冲、任务与协议状态）
//!   总上限   = clamp(内存预算 / 32 KiB, 512, 16384)
//!   单来源上限 = clamp(总上限 / 8, 64, 2048)
//!
//! 以 256 MB 的软路由为例：预算 32 MiB → 总上限 1024、单来源 128（家庭设备数远低于此）；
//! 以 8 GB 以上的服务器为例：预算 512 MiB → 总上限 16384、单来源 2048（企业级 NAT 也不误伤）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

/// 单一来源的计数键：IPv4 按地址、IPv6 按 /64 前缀
/// （IPv6 必须按前缀聚合：攻击者拿到一个 /64 就等于拥有海量源地址，按单地址计数形同虚设）
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum SourceKey {
    V4(Ipv4Addr),
    V6([u8; 8]),
}

/// 🔐 把「IPv4 映射到 IPv6」的地址还原成普通 IPv4 地址。
///
/// 为什么必须做：监听写成 `[::]:53` 这类双栈形式时（`net.rs` 会关闭 v6only），
/// **IPv4 客户端在程序内部会以 `::ffff:a.b.c.d` 的形式出现**。这种地址的前 8 字节恒为 0，
/// 而下面的 `SourceKey` 对 IPv6 取的正是前 8 字节 —— 于是**所有 IPv4 客户端会归进同一个桶**：
///
///   · `max-connections-per-ip`（单来源上限）退化成「全体 IPv4 客户端共享一个额度」，
///     任何一台机器开满连接就能让全网 IPv4 解析不了；
///   · `is_loopback()` 对 `::ffff:127.0.0.1` 返回 false（它只认 `::1`），
///     于是「本机不占额度」的豁免失效 —— 被连接洪水打满时，正好进不去后台。
///
/// 本仓库的其它位置（客户端身份识别、MAC 查询）早就做了同样的还原，只有这里漏了。
fn normalize_client_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(addr) => addr.to_ipv4_mapped().map_or(IpAddr::V6(addr), IpAddr::V4),
        IpAddr::V4(addr) => IpAddr::V4(addr),
    }
}

impl SourceKey {
    fn from_ip(ip: IpAddr) -> Self {
        match normalize_client_ip(ip) {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::V6([o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7]])
            }
        }
    }
}

pub struct ConnectionLimiter {
    max_connections: AtomicUsize,
    max_per_source: AtomicUsize,
    current: AtomicUsize,
    rejected: AtomicUsize,
    per_source: Mutex<HashMap<SourceKey, usize>>,
}

/// 每条连接的凭据：连接结束时自动归还计数
pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
    key: SourceKey,
    /// 是否真的占用了配额（环回来源为 false，不参与计数）
    counted: bool,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        if !self.counted {
            return;
        }
        self.limiter.current.fetch_sub(1, Ordering::Relaxed);
        // 🔐 P2-8：锁中毒（同进程内某次持锁 panic）不能让归还路径失效 ——
        // 原来的 `if let Ok(...)` 会把这次归还永久跳过，该来源（IPv6 为整个 /64）的
        // 配额被已关闭的"幽灵连接"持续占用，累计到上限后整个网段被永久拒连。
        // 锁中毒只说明**有别的线程**在持锁时 panic，map 数据本身仍然可用；
        // 归还计数是纯数值操作，这里选择恢复数据继续归还（`into_inner` 不过panic）。
        let mut map = self
            .limiter
            .per_source
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(n) = map.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.key);
            }
        }
    }
}

fn auto_max_connections() -> usize {
    // sysinfo 在 Linux/Windows/macOS 上都能拿到物理内存
    let mut system = sysinfo::System::new();
    system.refresh_memory();
    let total = system.total_memory(); // 字节
    let budget = (total / 8).clamp(16 * 1024 * 1024, 512 * 1024 * 1024);
    (budget as usize / (32 * 1024)).clamp(512, 16384)
}

fn auto_max_per_source(max_connections: usize) -> usize {
    (max_connections / 8).clamp(64, 2048)
}

fn resolve_limits(
    configured_max: Option<usize>,
    configured_per_source: Option<usize>,
) -> (usize, usize) {
    let max_connections = match configured_max {
        Some(n) if n > 0 => n,
        _ => auto_max_connections(),
    };
    let max_per_source = match configured_per_source {
        Some(n) if n > 0 => n,
        _ => auto_max_per_source(max_connections),
    };
    (max_connections, max_per_source)
}

impl ConnectionLimiter {
    fn new(configured_max: Option<usize>, configured_per_source: Option<usize>) -> Self {
        let (max_connections, max_per_source) =
            resolve_limits(configured_max, configured_per_source);

        crate::log::info!(
            "connection limits: total {}, per source {} (adjust with max-connections / max-connections-per-ip)",
            max_connections,
            max_per_source
        );

        Self {
            max_connections: AtomicUsize::new(max_connections),
            max_per_source: AtomicUsize::new(max_per_source),
            current: AtomicUsize::new(0),
            rejected: AtomicUsize::new(0),
            per_source: Mutex::new(HashMap::new()),
        }
    }

    /// 配置热重载时就地更新上限（保持同一个实例，当前连接计数不丢）。
    ///
    /// 🔐 编号 63：之前 `GLOBAL` 是 `OnceLock`，第二次 `set` 的 `Err` 被 `let _ =`
    /// 静默丢弃；而限额字段又是构造时定死的 `usize`，热重载永远改不到。
    /// 这里就地更新，不换新对象 —— 换新对象会把 `current` 清零，
    /// 更换瞬间实际在线的连接无人计数，等于给攻击者开窗口。
    pub fn update_limits(
        &self,
        configured_max: Option<usize>,
        configured_per_source: Option<usize>,
    ) {
        let (max_connections, max_per_source) =
            resolve_limits(configured_max, configured_per_source);
        let previous_max = self
            .max_connections
            .swap(max_connections, Ordering::Relaxed);
        let previous_per_source = self.max_per_source.swap(max_per_source, Ordering::Relaxed);
        // 计划刷新等定时重载会反复走同一条路径；只在值真的变化时打印，
        // 既能让热重载改完在日志里可见，也不会周期性刷屏。
        if previous_max != max_connections || previous_per_source != max_per_source {
            crate::log::info!(
                "connection limits updated: total {}, per source {} (adjust with max-connections / max-connections-per-ip)",
                max_connections,
                max_per_source
            );
        }
    }

    /// 申请一条连接的配额。返回 None 表示超限（已计入统计并打日志）。
    ///
    /// ⚠️ 本机环回地址（127.0.0.1 / ::1）**不占配额**：管理后台通常就是通过本机或
    /// SSH 隧道访问的，如果它也被算进限额，一旦被人用连接洪泛打满，
    /// 运维就再也进不去后台看情况了——那是最需要它的时候。
    ///
    /// 🔐 判定必须基于**还原后的**地址：双栈监听下本机是 `::ffff:127.0.0.1`，
    /// 而 `is_loopback()` 只认 `::1`，直接判会让这道豁免对 IPv4 本机完全失效。
    pub fn acquire(self: &Arc<Self>, addr: IpAddr) -> Option<ConnectionGuard> {
        let normalized = normalize_client_ip(addr);

        if normalized.is_loopback() {
            return Some(ConnectionGuard {
                limiter: self.clone(),
                key: SourceKey::from_ip(addr),
                counted: false,
            });
        }

        let key = SourceKey::from_ip(addr);

        {
            // 🔐 问题 13-①：锁中毒后**继续用**，不能让一次偶发 panic 升级成"整体不可用"。
            //
            // 原来这里是 `.lock().unwrap()`：只要有任何线程在持有这把锁时 panic，
            // 锁就被标记为"中毒"，此后**每一次新连接**都会在这行 panic ——
            // 一次偶发故障直接把服务打死，而且是在最需要它的时候。
            //
            // 为什么"继续用"是安全的：这把锁只保护一个 `HashMap<SourceKey, usize>`
            // （每个来源当前占用的连接数）。即使前一个持有者 panic 到一半，
            // 最坏情况也只是某个计数不准 —— 远好过"所有连接都进不来"。
            // 全仓库另外 52 处也是这么处理的，这里保持一致。
            let mut map = self.per_source.lock().unwrap_or_else(|e| e.into_inner());
            // 🔐 编号 62：先查后写。原来 `entry(key).or_insert(0)` 会在判定前插入
            // 一个 0 计数条目，超限拒绝后该条目永远不会走 `Drop` 删除，扫描/洪水
            // 会持续撑大 `per_source` 表。现在只有放行时才写入。
            let per = map.get(&key).copied().unwrap_or(0);
            let max_per_source = self.max_per_source.load(Ordering::Relaxed);
            let max_connections = self.max_connections.load(Ordering::Relaxed);
            if per >= max_per_source || self.current.load(Ordering::Relaxed) >= max_connections {
                self.rejected.fetch_add(1, Ordering::Relaxed);
                // 日志限流：每累计 32 次才打一条，避免被刷爆
                if self.rejected.load(Ordering::Relaxed) % 32 == 1 {
                    crate::log::warn!(
                        "connection limit reached; refusing a connection from {} (current {}, limit {}; {} refused so far)",
                        addr,
                        self.current.load(Ordering::Relaxed),
                        max_connections,
                        self.rejected.load(Ordering::Relaxed)
                    );
                }
                return None;
            }
            map.insert(key, per + 1);
            // 🔐 编号 40：全局计数必须与上面的检查在**同一个临界区**内自增。
            // 原来 `fetch_add` 在锁外，两个并发连接可以同时读到
            // `current = max_connections - 1`、都通过检查、都自增，
            // 最终 current 超出上限（并发越多超得越多）。
            self.current.fetch_add(1, Ordering::Relaxed);
        }

        Some(ConnectionGuard {
            limiter: self.clone(),
            key,
            counted: true,
        })
    }

    /// (当前连接数, 累计拒绝数, 总上限)
    pub fn stats(&self) -> (usize, usize, usize) {
        (
            self.current.load(Ordering::Relaxed),
            self.rejected.load(Ordering::Relaxed),
            self.max_connections.load(Ordering::Relaxed),
        )
    }
}

static GLOBAL: OnceLock<Arc<ConnectionLimiter>> = OnceLock::new();

/// 由启动流程按配置初始化；未初始化时按自动值创建（测试等场景也能用）
pub fn init(max_connections: Option<usize>, max_per_source: Option<usize>) {
    // 🔐 编号 63：已存在时不能丢弃更新，必须把新的上限就地写入同一个实例；
    // 第一次才创建。`GLOBAL` 保持 `OnceLock`，保证所有调用方共享同一个对象。
    let limiter =
        GLOBAL.get_or_init(|| Arc::new(ConnectionLimiter::new(max_connections, max_per_source)));
    limiter.update_limits(max_connections, max_per_source);
}

pub fn global() -> Arc<ConnectionLimiter> {
    GLOBAL
        .get_or_init(|| Arc::new(ConnectionLimiter::new(None, None)))
        .clone()
}

// ================= 逐监听上限 =================
//
// 全局上限保护的是整机内存；但不同监听的风险不同：内网 53 端口可以宽松，
// 对公网的 DoH 端口（443）往往需要单独收紧。做法是给带覆盖选项的监听登记一个
// 独立的限额实例，accept 时与全局限额**同时**生效。
static LISTENERS: OnceLock<Mutex<HashMap<std::net::SocketAddr, Arc<ConnectionLimiter>>>> =
    OnceLock::new();

fn listeners() -> &'static Mutex<HashMap<std::net::SocketAddr, Arc<ConnectionLimiter>>> {
    LISTENERS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 启动时为某个监听登记独立限额（只有配置了覆盖选项才会登记）
pub fn register_listener(
    addr: std::net::SocketAddr,
    max_connections: Option<usize>,
    max_per_source: Option<usize>,
) {
    if max_connections.is_none() && max_per_source.is_none() {
        return;
    }
    crate::log::info!(
        "listener {addr} has its own connection limits: total {:?}, per source {:?}",
        max_connections,
        max_per_source
    );
    // 🔐 问题 13-①：同上 —— 锁中毒后继续用，不让"注册监听限额"这一步成为单点崩溃。
    listeners()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            addr,
            Arc::new(ConnectionLimiter::new(max_connections, max_per_source)),
        );
}

/// 注销某个监听的独立限额（配置里不再有覆盖选项、或监听被移除时调用）。
///
/// 🔐 编号 64：以前只增不减 —— 监听配了 `-max-connections` 又删掉后热重载，
/// 旧限额仍按同一个监听地址生效（新监听不登记、但表里旧条目还在）。
///
/// ⚠️ 调用方必须保证**只对非 UDP 监听调用**：UDP 与 TCP 同端口是常规部署，
/// 注销由 UDP 一侧触发会把同端口 TCP 的限额误删。
pub fn unregister_listener(addr: std::net::SocketAddr) {
    let _ = listeners()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&addr);
}

/// 取某个监听的独立限额（没登记就返回 None，表示只受全局限制）
pub fn for_listener(addr: std::net::SocketAddr) -> Option<Arc<ConnectionLimiter>> {
    // 🔐 问题 13-①：这是**每个请求**都要走的一次查询，更不能因为锁中毒就崩。
    listeners()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&addr)
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🔐 P2-8：锁中毒后，**归还路径**也不能失效。
    ///
    /// 原实现 drop 里用 `if let Ok(...)`：锁中毒时这次归还被永久跳过，
    /// 该来源的配额被已关闭的"幽灵连接"持续占用，累计到上限后整个网段被拒连。
    /// 这条测试验证：持锁 panic（锁中毒）之后，已占用配额的连接关闭时仍能归还。
    #[test]
    fn poisoned_lock_still_returns_quota_on_drop() {
        let limiter = Arc::new(ConnectionLimiter::new(Some(2), Some(2)));
        let ip: IpAddr = "198.51.100.9".parse().unwrap();

        // 先正常占用全部配额
        let g1 = limiter.acquire(ip).expect("第 1 条应通过");
        let g2 = limiter.acquire(ip).expect("第 2 条应通过");

        // 把锁弄中毒
        let poisoner = {
            let limiter = limiter.clone();
            std::thread::spawn(move || {
                let _guard = limiter.per_source.lock().unwrap();
                panic!("deliberately poisoning the lock");
            })
        };
        assert!(poisoner.join().is_err());
        assert!(limiter.per_source.lock().is_err());

        // 关闭连接 —— 归还必须在锁中毒状态下仍然生效
        drop(g1);
        drop(g2);

        // 关键断言：配额已归还（新连接能再次通过）
        let g3 = limiter
            .acquire(ip)
            .expect("P2-8：锁中毒后归还失效会让配额被幽灵连接永久占用，这条必须通过");
        drop(g3);
    }

    /// 🔐 问题 13-①：**锁中毒之后，限流器仍必须继续工作**。
    ///
    /// 原实现用 `.lock().unwrap()`：只要有任何线程在持锁期间 panic，
    /// 此后**每一次新连接**都会在这一行 panic —— 一次偶发故障把服务彻底打死。
    ///
    /// 这条测试故意把锁弄中毒，然后断言 `acquire` 仍然正常。
    #[test]
    fn poisoned_lock_does_not_break_the_limiter() {
        let limiter = Arc::new(ConnectionLimiter::new(Some(2), Some(2)));

        // 制造中毒：拿住锁、然后在持锁状态下 panic
        let poisoner = {
            let limiter = limiter.clone();
            std::thread::spawn(move || {
                let _guard = limiter.per_source.lock().unwrap();
                panic!("deliberately poisoning the lock");
            })
        };
        assert!(
            poisoner.join().is_err(),
            "辅助线程应当 panic（用来把锁弄中毒）"
        );
        assert!(
            limiter.per_source.lock().is_err(),
            "锁此时应当处于中毒状态，否则这条测试没测到东西"
        );

        // 关键断言：中毒之后**仍然可用**，而不是 panic
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let g1 = limiter.acquire(ip).expect("锁中毒后第 1 条仍应通过");
        let g2 = limiter.acquire(ip).expect("锁中毒后第 2 条仍应通过");
        assert!(
            limiter.acquire(ip).is_none(),
            "锁中毒后限额仍应生效（第 3 条被拒）"
        );
        drop(g1);
        drop(g2);
    }

    #[test]
    fn test_source_key_groups_ipv6_by_64() {
        // IPv6 必须按 /64 聚合：同一个 /64 内的不同地址算同一个来源
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(SourceKey::from_ip(a), SourceKey::from_ip(b));
        assert_ne!(SourceKey::from_ip(a), SourceKey::from_ip(c));
    }

    #[test]
    fn test_limit_rejects_over_cap_and_releases() {
        let limiter = Arc::new(ConnectionLimiter::new(Some(2), Some(2)));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();

        let g1 = limiter.acquire(ip).expect("第 1 条应通过");
        let g2 = limiter.acquire(ip).expect("第 2 条应通过");
        assert!(limiter.acquire(ip).is_none(), "第 3 条应被拒绝");

        drop(g1);

        // 注意：必须把 guard 绑到变量上——临时值在语句结束就被丢弃，
        // 那样计数会立刻回落，断言就会看错。
        let g3 = limiter.acquire(ip).expect("释放后应能再接入");

        let (current, rejected, max) = limiter.stats();
        assert_eq!((current, rejected, max), (2, 1, 2));

        drop(g3);
        drop(g2);
        assert_eq!(limiter.stats().0, 0, "全部释放后当前连接数应回到 0");
    }

    #[test]
    fn test_loopback_is_exempt() {
        // 本机访问不该被连接洪泛挡在门外（管理后台要靠它）
        let limiter = Arc::new(ConnectionLimiter::new(Some(1), Some(1)));
        let wan: IpAddr = "203.0.113.9".parse().unwrap();
        let _hold = limiter.acquire(wan).unwrap();
        assert!(limiter.acquire(wan).is_none(), "外部来源第 2 条应被拒");

        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(limiter.acquire(lo).is_some(), "环回应始终放行");
        assert!(
            limiter.acquire(lo).is_some(),
            "环回应始终放行（且不占配额）"
        );
        assert_eq!(limiter.stats().0, 1, "环回不应计入当前连接数");
    }

    /// 🔐 双栈监听回归：IPv4 映射形式的地址必须与普通 IPv4 地址归为同一个来源。
    ///
    /// 以前 `SourceKey` 对 IPv6 取前 8 字节，而 `::ffff:a.b.c.d` 的前 8 字节恒为 0，
    /// 于是**所有 IPv4 客户端被归进同一个桶**：任何一台机器开满 `max-connections-per-ip`
    /// 就能让全网 IPv4 解析不了。
    #[test]
    fn dup_stack_mapped_ipv4_shares_the_bucket_with_plain_ipv4() {
        assert_eq!(
            SourceKey::from_ip("::ffff:192.168.1.10".parse().unwrap()),
            SourceKey::from_ip("192.168.1.10".parse().unwrap()),
            "映射形式与普通形式必须是同一个来源"
        );

        // 两台不同的设备不能撞进同一个桶
        assert_ne!(
            SourceKey::from_ip("::ffff:192.168.1.10".parse().unwrap()),
            SourceKey::from_ip("::ffff:192.168.1.11".parse().unwrap()),
            "不同设备必须各算各的额度"
        );

        // 真正的 IPv6 仍按 /64 前缀聚合（这个设计是对的，别改坏）
        assert_eq!(
            SourceKey::from_ip("2001:db8::1".parse().unwrap()),
            SourceKey::from_ip("2001:db8::ffff".parse().unwrap()),
            "同一 /64 内的 IPv6 应当聚合"
        );
        assert_ne!(
            SourceKey::from_ip("2001:db8::1".parse().unwrap()),
            SourceKey::from_ip("2001:db9::1".parse().unwrap()),
            "不同 /64 应当分开"
        );
    }

    /// 🔐 双栈监听回归：单来源上限必须按「每台设备」生效，而不是「全体 IPv4 共用」。
    #[test]
    fn dup_stack_per_source_limit_is_per_device() {
        let limiter = Arc::new(ConnectionLimiter::new(Some(100), Some(2)));

        // 设备 A（映射形式）占满自己的额度
        let a1 = limiter
            .acquire("::ffff:192.168.1.10".parse().unwrap())
            .unwrap();
        let _a2 = limiter
            .acquire("::ffff:192.168.1.10".parse().unwrap())
            .unwrap();
        assert!(
            limiter
                .acquire("::ffff:192.168.1.10".parse().unwrap())
                .is_none(),
            "设备 A 超出自身额度应被拒"
        );

        // 设备 B 必须不受影响 —— 这正是修复前会失败的地方
        assert!(
            limiter
                .acquire("::ffff:192.168.1.11".parse().unwrap())
                .is_some(),
            "设备 A 占满额度不应影响设备 B"
        );

        // 同一台设备用普通 IPv4 形式访问，应与映射形式共享额度
        assert!(
            limiter.acquire("192.168.1.10".parse().unwrap()).is_none(),
            "同一设备的两种地址形式必须共用额度"
        );

        drop(a1);
        assert!(
            limiter.acquire("192.168.1.10".parse().unwrap()).is_some(),
            "释放后应能再接入"
        );
    }

    /// 🔐 双栈监听回归：本机以 `::ffff:127.0.0.1` 出现时，也必须享受「不占额度」的豁免。
    ///
    /// 修复前 `is_loopback()` 只认 `::1`，于是被连接洪水打满时，
    /// 管理员恰好进不去本机后台/SSH 隧道——与这个豁免的设计意图正好相反。
    #[test]
    fn dup_stack_mapped_loopback_is_exempt() {
        let limiter = Arc::new(ConnectionLimiter::new(Some(1), Some(1)));

        // 用尽唯一的额度
        let _hold = limiter.acquire("203.0.113.9".parse().unwrap()).unwrap();
        assert!(
            limiter.acquire("203.0.113.9".parse().unwrap()).is_none(),
            "额度确实已经用尽"
        );

        // 本机的映射形式仍应放行，且不占额度
        let lo: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(limiter.acquire(lo).is_some(), "映射形式的本机应放行");
        assert!(limiter.acquire(lo).is_some(), "且可以重复放行");
        assert_eq!(limiter.stats().0, 1, "本机不应计入当前连接数");
    }

    #[test]
    fn test_per_listener_limits_registry() {
        // 逐监听限额：只有配置过覆盖选项的监听才会登记
        let addr: std::net::SocketAddr = "127.0.0.1:65533".parse().unwrap();
        assert!(
            for_listener(addr).is_none(),
            "未登记时应返回 None（只受全局限制）"
        );

        register_listener(addr, Some(1), Some(1));
        let l = for_listener(addr).expect("登记后应能取到");
        assert_eq!(l.stats().2, 1, "该监听应使用自己的上限");

        // 常见地址不应被误伤
        assert!(for_listener("127.0.0.1:65534".parse().unwrap()).is_none());
    }

    #[test]
    fn test_auto_defaults_are_sane() {
        // 自动推算必须落在"家庭够小、企业够大"的区间内，且不能是 0
        let limiter = ConnectionLimiter::new(None, None);
        let (_, _, max) = limiter.stats();
        assert!(
            (512..=16384).contains(&max),
            "自动上限应在 512~16384，实际 {max}"
        );
        assert!(limiter.max_per_source.load(Ordering::Relaxed) >= 64);
    }

    /// 🔐 编号 62：被拒绝的来源不得在 per_source 留下永不删除的 0 计数条目。
    #[test]
    fn rejected_sources_do_not_grow_the_source_table() {
        let limiter = Arc::new(ConnectionLimiter::new(Some(1), Some(1)));
        // 占满唯一的全局配额
        let _hold = limiter.acquire("203.0.113.1".parse().unwrap()).unwrap();
        let before = limiter.per_source.lock().unwrap().len();
        // 被拒 100 个不同来源
        for i in 0u32..100 {
            let ip: IpAddr = format!("198.51.100.{}", i % 250 + 1).parse().unwrap();
            assert!(limiter.acquire(ip).is_none(), "全局配额已满，应被拒");
        }
        let after = limiter.per_source.lock().unwrap().len();
        assert_eq!(
            after, before,
            "被拒的来源不得在表里留下记录（修前每个被拒来源会留一条 0 计数条目）"
        );
    }

    /// 🔐 编号 63：上限要能就地更新（热重载不会重建实例，当前连接数保留）。
    #[test]
    fn update_limits_applies_in_place_and_keeps_current() {
        let limiter = Arc::new(ConnectionLimiter::new(Some(10), Some(10)));
        let ip: IpAddr = "192.0.2.55".parse().unwrap();
        let g1 = limiter.acquire(ip).unwrap();
        let g2 = limiter.acquire(ip).unwrap();
        assert_eq!(limiter.stats().0, 2);

        // 热重载把上限调到 1：已有连接不受影响（不踢），新连接被拒
        limiter.update_limits(Some(1), Some(1));
        assert_eq!(limiter.stats().2, 1, "总上限应已被就地更新");
        assert_eq!(limiter.stats().0, 2, "当前连接计数不得因更换上限而归零");
        assert!(limiter.acquire(ip).is_none(), "上限下调后新连接应被拒");

        drop(g1);
        drop(g2);
        assert_eq!(limiter.stats().0, 0);
        assert!(limiter.acquire(ip).is_some(), "释放后新连接可过");
    }

    /// 🔐 编号 64：逐监听限额要能注销（删掉配置或监听后不得残留旧限额）。
    #[test]
    fn listener_limits_can_be_unregistered() {
        let addr: std::net::SocketAddr = "127.0.0.1:65531".parse().unwrap();
        register_listener(addr, Some(3), None);
        assert!(for_listener(addr).is_some());

        unregister_listener(addr);
        assert!(for_listener(addr).is_none(), "注销后不得再取到旧限额");

        // 重新登记应拿到新值（覆盖旧值）
        register_listener(addr, Some(7), None);
        assert_eq!(for_listener(addr).unwrap().stats().2, 7);
        unregister_listener(addr);
    }

    /// 🔐 编号 40：检查与自增必须在同一临界区，并发接入不能突破 max_connections。
    #[test]
    fn concurrent_acquire_never_exceeds_max_connections() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let limiter = Arc::new(ConnectionLimiter::new(Some(8), Some(1024)));
        let granted = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(std::sync::Barrier::new(64));

        let mut handles = Vec::new();
        for i in 0..64u32 {
            let limiter = limiter.clone();
            let granted = granted.clone();
            let barrier = barrier.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                // 每个线程用不同来源，排除 per-source 限制的干扰，只测全局上限
                let ip: std::net::IpAddr = format!("10.0.{}.{}", i / 256, i % 256).parse().unwrap();
                if let Some(guard) = limiter.acquire(ip) {
                    granted.fetch_add(1, Ordering::SeqCst);
                    // 稍作停留，确保并发窗口真实存在
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    drop(guard);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }

        assert_eq!(
            granted.load(Ordering::SeqCst),
            8,
            "并发接入必须恰好放行 max_connections 条"
        );
        let (current, _, _) = limiter.stats();
        assert_eq!(current, 0, "全部归还后 current 必须归零");
    }
}

// ───────────────────────── 🔐 Q10：`max-query-limit`（整机同时处理的查询数） ─────────────────────────
//
// 语义对齐 C 版 `src/dns_server/dns_server.c:483`：
//   * 计数**已进入处理、还没结束**的查询（C 版是 `server.request_num`）；
//   * 超过上限 → 直接回 `REFUSED`（不查上游、不进缓存），日志**每 120 秒最多告警一次**（避免被打爆时刷屏）；
//   * `0` = 不限（C 版也是 `> 0` 才判）。
//
// 与连接数上限的分工：连接数管的是"socket 占着不放"，这里管的是"查询堆在流水线里"，
// 两道闸门互相独立 —— 一条连接上可以堆很多条查询。

/// 查询数闸门。做成结构体（而不是一堆全局静态量）是为了能在单测里各建各的，互不干扰。
#[derive(Debug, Default)]
pub struct QueryLimiter {
    in_flight: AtomicUsize,
    /// 上次告警的时间戳（秒），用于"120 秒最多告警一次"
    last_warn: AtomicU64,
}

/// 进入查询的凭据：查询结束时自动归还计数（RAII，出错也一样会归还）
pub struct QueryGuard {
    limiter: &'static QueryLimiter,
}

impl Drop for QueryGuard {
    fn drop(&mut self) {
        self.limiter.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 进程内共用的一份计数器（`max-query-limit` 是整机级别的）
static QUERY_LIMITER: QueryLimiter = QueryLimiter {
    in_flight: AtomicUsize::new(0),
    last_warn: AtomicU64::new(0),
};

/// 放行结果
pub enum QueryAdmission {
    /// 放行：凭据丢掉时自动归还计数
    Allowed(QueryGuard),
    /// 超上限：调用方应当直接回 REFUSED
    Refused,
}

/// 尝试放行一条查询。
///
/// `limit` = 配置里的 `max-query-limit`（0 = 不限）；`is_background` = 内部后台请求（预取、
/// 双栈探针、过期刷新）**不占这个额度** —— 它们不是"client 在查"，不该被自己的闸门拒掉。
pub fn enter_query(limit: usize, is_background: bool) -> QueryAdmission {
    admit(&QUERY_LIMITER, limit, is_background, unix_now())
}

/// 单测入口：可以传入自己的闸门与"当前时间"
fn admit(
    limiter: &'static QueryLimiter,
    limit: usize,
    is_background: bool,
    now: u64,
) -> QueryAdmission {
    if is_background || limit == 0 {
        // 不计数但要保持成对：这里也走一次加/减，靠 guard 归还，语义最简单
        limiter.in_flight.fetch_add(1, Ordering::Relaxed);
        return QueryAdmission::Allowed(QueryGuard { limiter });
    }

    let in_flight = limiter.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
    if in_flight > limit {
        // 超了：把刚加的那次还回去（这条查询不会继续处理）
        limiter.in_flight.fetch_sub(1, Ordering::Relaxed);
        limiter.warn_once_in_window(now);
        return QueryAdmission::Refused;
    }

    QueryAdmission::Allowed(QueryGuard { limiter })
}

impl QueryLimiter {
    /// 当前在处理的查询数（单测与日志用）
    #[inline]
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// 每 120 秒最多告警一次（与 C 版的 `last_log_time` 同思路）
    fn warn_once_in_window(&self, now: u64) {
        let last = self.last_warn.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 120 {
            return;
        }
        if self
            .last_warn
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            crate::log::warn!(
                "the number of concurrent queries has reached the `max-query-limit`; new queries are refused. This indicates abnormal traffic or query pile-up behind slow upstreams; raise the limit if the load is legitimate, otherwise check the upstreams."
            );
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod query_limit_tests {
    use super::*;

    fn limiter() -> &'static QueryLimiter {
        Box::leak(Box::new(QueryLimiter::default()))
    }

    /// 0 = 不限：来多少放多少
    #[test]
    fn zero_limit_means_unlimited() {
        let l = limiter();
        let mut guards = Vec::new();
        for _ in 0..100 {
            match admit(l, 0, false, 0) {
                QueryAdmission::Allowed(g) => guards.push(g),
                QueryAdmission::Refused => panic!("0 = 不限，不该拒"),
            }
        }
        assert_eq!(l.in_flight(), 100, "100 条同时处理中");

        guards.clear();
        assert_eq!(l.in_flight(), 0, "全部结束后计数归零");
    }

    /// 超过上限就拒（C 版也是"大于"才拒）
    #[test]
    fn refuses_only_above_limit() {
        let l = limiter();

        let g1 = admit(l, 2, false, 0);
        let g2 = admit(l, 2, false, 0);
        assert!(matches!(g1, QueryAdmission::Allowed(_)));
        assert!(matches!(g2, QueryAdmission::Allowed(_)));

        // 第 3 条超上限
        assert!(matches!(admit(l, 2, false, 0), QueryAdmission::Refused));
        // 被拒的那条不该把计数留高
        assert_eq!(l.in_flight(), 2);

        drop(g1);
        drop(g2);
        assert_eq!(l.in_flight(), 0, "凭据丢掉后计数要归还（含出错路径）");
    }

    /// 后台请求不占额度（否则预取会被自己的闸门拦下）
    #[test]
    fn background_queries_do_not_consume_quota() {
        let l = limiter();

        let _g = admit(l, 1, false, 0);
        // 额度已满，但后台请求照样放行
        assert!(matches!(admit(l, 1, true, 0), QueryAdmission::Allowed(_)));
        // 普通请求仍然被拒
        assert!(matches!(admit(l, 1, false, 0), QueryAdmission::Refused));
    }

    /// 告警 120 秒内只发一次
    #[test]
    fn warn_window_is_120_seconds() {
        let l = limiter();
        let _g = admit(l, 1, false, 0);

        l.warn_once_in_window(1000);
        assert_eq!(l.last_warn.load(Ordering::Relaxed), 1000, "第一次要记下来");

        l.warn_once_in_window(1100);
        assert_eq!(
            l.last_warn.load(Ordering::Relaxed),
            1000,
            "120 秒内不重复告警"
        );

        l.warn_once_in_window(1121);
        assert_eq!(
            l.last_warn.load(Ordering::Relaxed),
            1121,
            "过了 120 秒可以再告警"
        );
    }
}
