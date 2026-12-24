use std::{
    collections::HashMap,
    ops::{Deref, DerefMut},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    sync::{RwLock, Semaphore},
    task::JoinSet,
};

use crate::{
    config::ServerOpts,
    dns::{DnsRequest, DnsResponse, SerialMessage},
    dns_client::DnsClient,
    dns_conf::RuntimeConfig,
    dns_mw::{DnsMiddlewareBuilder, DnsMiddlewareHandler},
    dns_mw_cache::DnsCache,
    log,
    server::{DnsHandle, IncomingDnsRequest, ServerHandle},
    third_ext::FutureJoinAllExt as _,
};

#[derive(Clone)]
pub struct App(Arc<AppState>);

impl App {
    fn new(cfg: Arc<RuntimeConfig>) -> (IncomingDnsRequest, Self) {
        let handler = DnsMiddlewareBuilder::new().build(cfg.clone());

        let (rx, dns_handle) = DnsHandle::new();

        (
            rx,
            Self(
                AppState {
                    dns_handle,
                    cfg: RwLock::new(cfg),
                    mw_handler: RwLock::new(Arc::new(handler)),
                    listeners: Default::default(),
                    cache: RwLock::const_new(None),
                    uptime: Instant::now(),
                    loaded_at: RwLock::const_new(Instant::now()),
                    loaded_at_wall: RwLock::new(chrono::Local::now()),
                    active_queries: Default::default(),
                    bind_retry: Default::default(),
                    guard: AppGuard,
                }
                .into(),
            ),
        )
    }

    pub async fn cache(&self) -> Option<Arc<DnsCache>> {
        self.cache.read().await.clone()
    }

    pub async fn cfg(&self) -> Arc<RuntimeConfig> {
        self.cfg.read().await.clone()
    }

    pub async fn reload(&self) -> anyhow::Result<()> {
        self.reload_inner(true).await
    }

    /// 🔐 `-interval` 触发的定时刷新（`domain-set` 与 `ip-set` 共用）。
    ///
    /// 与手动重载（`reload`）唯一的不同：**未到自己 `-interval` 的名单直接用内存缓存**，
    /// 不会被顺带重新下载（否则别的名单配的周期就白配了）。
    async fn reload_reusing_set_cache(&self) -> anyhow::Result<()> {
        self.reload_inner(false).await
    }

    async fn reload_inner(&self, force_set_refresh: bool) -> anyhow::Result<()> {
        log::info!("reloading configuration...");
        let cfg = self.cfg().await;

        // 🌟 核心修复：将极其耗时的同步 I/O（含 HTTP 规则下载、本地文件读取、百万规则编译）
        // 全部扔给 Tokio 的专用阻塞线程池！在下载规则的这几十秒内，
        // 现有的 DNS 解析业务绝不会受到任何卡顿影响，继续用老规则飞速奔跑！
        let new_cfg = tokio::task::spawn_blocking(move || {
            if force_set_refresh {
                cfg.reload_new()
            } else {
                cfg.reload_new_reusing_set_cache()
            }
        })
        .await
        .map_err(|e| anyhow::anyhow!("Background config reload task panicked: {}", e))??;

        // 编号 74：先按新配置复查管理后台暴露（后台绑到非本机 + 没有口令 → 拒绝本次重载）。
        if let Err(msg) = crate::api::check_exposure(new_cfg.binds(), new_cfg.api_token()) {
            crate::log::error!(
                "configuration reload rejected: {msg} (the running configuration is kept)"
            );
            anyhow::bail!("configuration reload rejected: {msg}");
        }

        *self.cfg.write().await = new_cfg;
        // 🔐 编号 63：热重载同样可能改了 max-connections / max-connections-per-ip ——
        // 不就地更新的话，改了配置就不生效（只能重启进程）。
        {
            let cfg = self.cfg.read().await;
            crate::server::limit::init(cfg.max_connections(), cfg.max_connections_per_ip());
        }
        // 🔐 13-⑥：热重载可能改了 `trusted-proxy`，管理后台的全局清单也要跟着更新 ——
        // 否则会出现"改了配置不生效"（而那正是本项目反复治理的一类问题）。
        crate::api::init_trusted_proxies(self.cfg.read().await.trusted_proxies());
        // 🔐 P2-9：热重载同样可能改了 `api-token` —— 口令轮换必须生效（原来 OnceLock
        // 只认第一次，旧口令继续有效、新口令不生效，必须重启进程）。
        // 编号 74：新配置没有（或为空白）api-token 时撤销当前口令，否则照旧轮换。
        let configured_token = self.cfg.read().await.api_token().map(ToString::to_string);
        match configured_token.as_deref().map(str::trim) {
            Some(t) if !t.is_empty() => crate::api::set_configured_token(Some(t.to_string())),
            _ => crate::api::revoke_configured_token(),
        }
        // 🔐 P2-5：配置矛盾（同组 dns64 + force-AAAA-SOA）在加载期说破，改完配置告警自然消失。
        self.cfg.read().await.log_dns64_conflicts();
        self.cfg.read().await.log_ip_filter_conflicts();
        self.update_middleware_handler().await;
        self.update_listeners().await;
        *self.loaded_at.write().await = Instant::now();
        *self.loaded_at_wall.write().await = chrono::Local::now();
        log::info!("configuration reloaded");
        Ok(())
    }

    /// 下一次 `-interval` 刷新要等多少秒 —— 取所有配了 `-interval` 的名单
    /// （域名集合 + IP 集合）里**最小**的那个。
    ///
    /// 为什么取最小：名单的缓存各自按自己的周期判断"到没到期"（见 `set_cache`），
    /// 所以只要按最小周期来敲，每个名单都能在自己到期后的一个周期内被刷新，谁也不会被超频重下。
    /// 返回 `None` = 没有任何名单配了 `-interval`（或都配成 0）。
    async fn next_set_refresh_delay(&self) -> Option<u64> {
        use crate::config::DomainSetProvider;

        let cfg = self.cfg().await;
        let domain_set_intervals =
            cfg.domain_set_providers
                .values()
                .flatten()
                .filter_map(|provider| match provider {
                    DomainSetProvider::File(p) => p.interval,
                    DomainSetProvider::Http(p) => p.interval,
                });
        let ip_set_intervals = cfg
            .ip_set_providers
            .values()
            .flatten()
            .filter_map(|provider| provider.interval());

        domain_set_intervals
            .chain(ip_set_intervals)
            .filter(|secs| *secs > 0)
            .map(|secs| secs as u64)
            .min()
    }

    /// 🔐 `-interval` 的定期刷新任务（`domain-set` 与 `ip-set` 共用）。
    ///
    /// 名单是在配置构建时被**展开进规则树**的，所以"刷新名单"必然连带重建配置 ——
    /// 到点后就重载一次配置（与手动 `/api/config/reload` 同一条路），新名单随之生效。
    /// 两处不同：① 未到自己周期的名单用内存缓存（不会被顺带重下）；
    /// ② 取用失败时保留上一次的名单，不会因为一次网络抖动把规则清空。
    fn spawn_set_refresh_task(&self) {
        let app = self.clone();
        tokio::spawn(async move {
            // 没有配 `-interval` 时不做任何事，但也不退出任务：配置重载后可能就配上了，
            // 隔一分钟醒来重新看一眼即可（代价可忽略）。
            const IDLE_CHECK: Duration = Duration::from_secs(60);

            loop {
                let wait = match app.next_set_refresh_delay().await {
                    Some(secs) => Duration::from_secs(secs),
                    None => IDLE_CHECK,
                };

                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = crate::signal::terminate() => break,
                }

                // 醒来后再确认一次：确实有配 `-interval` 的名单才值得重载配置。
                let Some(secs) = app.next_set_refresh_delay().await else {
                    continue;
                };

                log::info!(
                    "domain list scheduled refresh: reloading configuration per -interval (minimum {secs} s)"
                );
                if let Err(err) = app.reload_reusing_set_cache().await {
                    log::error!("domain list scheduled refresh failed: {err}");
                }
            }
        });
    }

    pub async fn loaded_at(&self) -> Duration {
        let now = Instant::now();
        now.duration_since(*self.loaded_at.read().await)
    }

    /// 编号 101：最近一次配置加载的墙上时间点（供管理接口展示）。
    pub async fn loaded_at_wall(&self) -> chrono::DateTime<chrono::Local> {
        *self.loaded_at_wall.read().await
    }

    pub fn uptime(&self) -> Duration {
        let now = Instant::now();
        now.duration_since(self.uptime)
    }

    pub fn active_queries(&self) -> usize {
        self.active_queries.load(Ordering::Relaxed)
    }

    async fn init(&self) {
        self.update_middleware_handler().await;
        self.update_listeners().await;
        // 🔐 P2：`domain-set -interval` 的定期刷新（没配 interval 的话它什么都不做）
        self.spawn_set_refresh_task();
        crate::banner();
        log::info!("awaiting connections...");
        log::info!("server starting up");
    }

    async fn update_listeners(&self) {
        use crate::config::IBindConfig as _; // 🔐 A9：要用 sock_addr() 打日志
        use crate::server;

        let cfg = self.cfg().await;

        let (new_bind_addrs, shutdowns) = {
            let listeners = self.listeners.read().await;
            let new_bind_addrs = cfg
                .binds()
                .iter()
                .filter(|l| !listeners.contains_key(l))
                .collect::<Vec<_>>();

            let shutdowns = listeners
                .keys()
                .filter(|l| !cfg.binds().contains(l))
                .cloned()
                .collect::<Vec<_>>();

            (new_bind_addrs, shutdowns)
        };

        if !shutdowns.is_empty() {
            // 🔐 编号 64：监听被移除时注销逐监听限额（在 shutdown 前完成）。
            // UDP 监听不碰限额表；同地址若还有带限额的其它协议监听
            // （如 TCP 与 QUIC 共用端口），也不能把对方正在用的条目删掉。
            for k in &shutdowns {
                if matches!(k, crate::config::BindAddrConfig::Udp(_)) {
                    continue;
                }
                let addr = k.sock_addr();
                let another_listener_has_limits = cfg.binds().iter().any(|b| {
                    b.sock_addr() == addr
                        && !matches!(b, crate::config::BindAddrConfig::Udp(_))
                        && {
                            let opts = b.server_opts();
                            opts.max_connections.is_some() || opts.max_connections_per_ip.is_some()
                        }
                });
                if !another_listener_has_limits {
                    crate::server::limit::unregister_listener(addr);
                }
            }
            let mut listeners = self.listeners.write().await;
            let shutdowns = shutdowns
                .iter()
                .flat_map(|k| listeners.remove(k))
                .collect::<Vec<_>>();
            tokio::spawn(async move {
                for shutdown in shutdowns {
                    shutdown.shutdown().await;
                }
            });
        }

        if !new_bind_addrs.is_empty() {
            let dns_handle = &self.dns_handle;

            let idle_time = cfg.tcp_idle_time();
            let certificate_file = cfg.bind_cert_file();
            let certificate_key_file = cfg.bind_cert_key_file();

            // 🔐 热重载新增监听之前，必须重跑启动时那套「管理后台暴露」检查。
            //
            // 为什么：启动时若「后台绑到非本机地址 + 没设 api-token」会直接拒绝启动；
            // 但那条检查只在启动与 `smartdns test` 时执行，热重载会**新增监听**
            // 却不复查 —— 于是运行期重载一条 `bind-http 0.0.0.0:8000`，
            // 后台就对外可用了，而口令只在本机控制台/日志里，恰好绕过这道防线。
            //
            // 处理方式：**只跳过不安全的那条监听**，其余监听照常启动。
            // 若整个重载都失败，会把用户其它正常改动一起废掉，那反而更糟。
            let layer: Vec<_> = cfg.binds().to_vec();
            crate::api::warn_plaintext_api(&layer);

            let mut safe_bind_addrs = Vec::with_capacity(new_bind_addrs.len());
            for bind_addr in new_bind_addrs {
                let single = [bind_addr.clone()];
                if let Err(msg) = crate::api::check_exposure(&single, cfg.api_token()) {
                    log::error!(
                        "refusing to start this listener after a configuration reload: {msg}"
                    );
                    continue;
                }
                safe_bind_addrs.push(bind_addr);
            }
            let new_bind_addrs = safe_bind_addrs;

            for bind_addr in new_bind_addrs {
                let serve_handle = server::serve(
                    self,
                    &cfg,
                    bind_addr,
                    dns_handle,
                    idle_time,
                    certificate_file.as_deref(),
                    certificate_key_file.as_deref(),
                );

                match serve_handle {
                    Ok(server) => {
                        // 🔐 A9（2026-09-17）：绑成功之后，必须把重试队列里那条旧账一并清掉。
                        // 之前只有"重试路径自己绑成功"时才 remove，正常这条成功路径不清 ——
                        // 于是：端口被占期间赶上一次配置重载、这次绑成了，队列里的旧账还留着，
                        // 心跳到点会**再绑一遍同一个地址**：
                        //   · Linux（UDP 开了 SO_REUSEPORT 允许重复绑定）：新句柄会把正在正常
                        //     工作的那个替换掉（旧句柄被 shutdown），还打一句"✅ 监听已恢复"的误导日志；
                        //   · Windows（本机实测：第二次绑定直接 10048）：每 2/4/8…秒刷一条
                        //     "could not bind" 错误，状态页永远显示"有监听在重试"，排障时把人带偏。
                        // 实测现场见 `probe_a9_reload.py`。
                        if self.bind_retry.write().await.remove(bind_addr).is_some() {
                            log::info!(
                                "listener {} bound successfully; retry queue cleared",
                                bind_addr.sock_addr()
                            );
                        }

                        if let Some(prev_server) = self
                            .listeners
                            .write()
                            .await
                            .insert(bind_addr.clone(), server)
                        {
                            tokio::spawn(async move {
                                prev_server.shutdown().await;
                            });
                        }
                    }
                    Err(err) => {
                        // 🔐 P1-10：绑定失败不再"记一条日志就永久放弃"。
                        // 原来该地址在**整个进程生命周期**内都不会再被尝试 —— 开机时 53 端口
                        // 被别的程序短暂占用，DNS 就永远不开门，只能手动重启。
                        // 现在记进重试队列，按指数退避自动再试。
                        self.schedule_bind_retry(bind_addr.clone(), format!("{err}"))
                            .await;
                    }
                }
            }
        }
    }

    /// 🔐 P1-10：把一个绑不上的监听记进重试队列。
    ///
    /// 首次失败写一条 error（含地址、原因、"多久后重试"），后续失败只在**次数为 2 的幂**时
    /// 写一条 warn —— 既不会被永久失败刷爆日志/磁盘，也不会静默到没人知道。
    async fn schedule_bind_retry(&self, bind_addr: crate::config::BindAddrConfig, err: String) {
        use crate::config::IBindConfig as _;
        use std::collections::hash_map::Entry;

        let now = Instant::now();
        let addr = bind_addr.sock_addr();
        let mut retry = self.bind_retry.write().await;

        match retry.entry(bind_addr) {
            Entry::Vacant(v) => {
                let state = BindRetry::new(now, format!("{addr}: {err}"));
                log::error!(
                    "listener {} failed to bind and was queued for automatic retry (first retry in {} s, then exponential backoff up to 60 s; a temporarily occupied port recovers on its own, no restart needed): {}",
                    addr,
                    retry_backoff(1).as_secs(),
                    state.last_error
                );
                v.insert(state);
            }
            Entry::Occupied(mut o) => {
                let state = o.get_mut();
                state.failed_again(now, format!("{addr}: {err}"));
                if state.attempts.is_power_of_two() {
                    log::warn!(
                        "listener {} still cannot bind (failure {}, retrying in {} s): {}",
                        addr,
                        state.attempts,
                        retry_backoff(state.attempts).as_secs(),
                        state.last_error
                    );
                }
            }
        }
    }

    /// 🔐 P1-10：把所有"到点了"的失败监听再试一遍。
    ///
    /// `now` 由调用方注入（心跳传 `Instant::now()`），单测可以直接"快进时间"，
    /// 不必真的 sleep 等退避。
    async fn retry_pending_binds_at(&self, now: Instant) {
        use crate::config::IBindConfig as _;
        use crate::server;

        let due: Vec<crate::config::BindAddrConfig> = {
            let retry = self.bind_retry.read().await;
            retry
                .iter()
                .filter(|(_, state)| state.is_due(now))
                .map(|(addr, _)| addr.clone())
                .collect()
        };

        if due.is_empty() {
            return;
        }

        let cfg = self.cfg().await;
        let idle_time = cfg.tcp_idle_time();
        let certificate_file = cfg.bind_cert_file();
        let certificate_key_file = cfg.bind_cert_key_file();

        for bind_addr in due {
            // 配置里已经不要这个监听了（例如用户改完配置并 reload 过）→ 放弃重试
            if !cfg.binds().contains(&bind_addr) {
                self.bind_retry.write().await.remove(&bind_addr);
                log::info!(
                    "listener {} is no longer in the current configuration; retry abandoned",
                    bind_addr.sock_addr()
                );
                continue;
            }

            match server::serve(
                self,
                &cfg,
                &bind_addr,
                &self.dns_handle,
                idle_time,
                certificate_file.as_deref(),
                certificate_key_file.as_deref(),
            ) {
                Ok(server) => {
                    let addr = bind_addr.sock_addr();
                    let state = self.bind_retry.write().await.remove(&bind_addr);
                    let (attempts, waited) = match state.as_ref() {
                        Some(state) => (
                            state.attempts,
                            now.saturating_duration_since(state.first_failed_at),
                        ),
                        None => (0, Duration::ZERO),
                    };

                    if let Some(prev) = self.listeners.write().await.insert(bind_addr, server) {
                        tokio::spawn(async move {
                            prev.shutdown().await;
                        });
                    }

                    log::info!(
                        "listener {} recovered: retry {} succeeded ({:?} since the first failure)",
                        addr,
                        attempts,
                        waited
                    );
                }
                Err(err) => {
                    let mut retry = self.bind_retry.write().await;
                    if let Some(state) = retry.get_mut(&bind_addr) {
                        state.failed_again(now, format!("{}: {err}", bind_addr.sock_addr()));
                        if state.attempts.is_power_of_two() {
                            log::warn!(
                                "listener {} still cannot bind (failure {}, retrying in {} s): {}",
                                bind_addr.sock_addr(),
                                state.attempts,
                                retry_backoff(state.attempts).as_secs(),
                                state.last_error
                            );
                        }
                    }
                }
            }
        }
    }

    /// 🔐 P1-10：给状态接口用 —— 当前有几个监听在重试、最近一条失败原因是什么。
    ///
    /// 加了这两个值以后，"端口被占导致 DNS 不开门"从**完全静默**变成一眼可见。
    pub async fn bind_retry_status(&self) -> (usize, Option<String>) {
        let retry = self.bind_retry.read().await;
        let count = retry.len();
        let last = retry
            .values()
            .max_by_key(|state| state.last_failed_at)
            .map(|state| state.last_error.clone());
        (count, last)
    }

    async fn update_middleware_handler(&self) {
        let cfg = self.cfg.read().await.clone();
        let mut cache = self.cache.write().await;
        let middleware_handler = build_middleware(
            &cfg,
            &self.dns_handle,
            cfg.create_dns_client().await,
            &mut cache,
        );

        *self.mw_handler.write().await = middleware_handler;
    }
}

impl std::ops::Deref for App {
    type Target = AppState;

    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

/// 🔐 P1-10：一个"绑定失败、正在重试"的监听的状态。
#[derive(Debug, Clone)]
struct BindRetry {
    /// 已经失败过多少次（1 = 首次失败）
    attempts: u32,
    /// 下一次允许重试的时刻
    next_at: Instant,
    /// 首次失败时刻（用来算"已经等了多久"）
    first_failed_at: Instant,
    /// 最近一次失败时刻（用来在状态接口里挑出"最新那条错误"）
    last_failed_at: Instant,
    /// 最近一次失败原因（含地址，直接给运维看）
    last_error: String,
}

impl BindRetry {
    fn new(now: Instant, err: String) -> Self {
        Self {
            attempts: 1,
            next_at: now + retry_backoff(1),
            first_failed_at: now,
            last_failed_at: now,
            last_error: err,
        }
    }

    /// 又失败一次：次数 +1，并推迟下一次重试的时间。
    fn failed_again(&mut self, now: Instant, err: String) {
        self.attempts += 1;
        self.next_at = now + retry_backoff(self.attempts);
        self.last_failed_at = now;
        self.last_error = err;
    }

    fn is_due(&self, now: Instant) -> bool {
        now >= self.next_at
    }
}

/// 指数退避：第 `attempts` 次重试前要等多久 —— 1s, 2s, 4s, 8s, 16s, 32s, 60s（封顶）。
///
/// 抽成纯函数是为了能直接单测：不用真的去占端口就能验证退避序列。
fn retry_backoff(attempts: u32) -> Duration {
    /// 退避上限：再惨也就是每分钟试一次，不会变成刷日志的机器。
    const CAP_SECS: u64 = 60;
    let shift = attempts.saturating_sub(1).min(6); // 0..=6 → 1,2,4,8,16,32,64
    Duration::from_secs((1u64 << shift).min(CAP_SECS))
}

pub struct AppState {
    cfg: RwLock<Arc<RuntimeConfig>>,
    mw_handler: RwLock<Arc<DnsMiddlewareHandler>>,
    dns_handle: DnsHandle,
    listeners: RwLock<HashMap<crate::config::BindAddrConfig, ServerHandle>>,
    cache: RwLock<Option<Arc<DnsCache>>>,
    uptime: Instant,
    loaded_at: RwLock<Instant>,
    loaded_at_wall: RwLock<chrono::DateTime<chrono::Local>>,
    active_queries: AtomicUsize,
    /// 🔐 P1-10：绑定失败、正在自动重试的监听（键 = 那个绑不上的绑定配置）。
    /// 这是"开机时端口被占了一下就永久不开门"的自愈机制的核心状态。
    bind_retry: RwLock<HashMap<crate::config::BindAddrConfig, BindRetry>>,
    guard: AppGuard,
}

/// 这个监听是不是"管理后台"（WebAPI / 网页控制台）用的？
/// 后台路由同时挂在 bind-http / bind-https / bind-h3 三种监听上（见 src/server/*.rs）。
fn is_api_bind(b: &crate::config::BindAddrConfig) -> bool {
    match b {
        crate::config::BindAddrConfig::Http(_) => true,
        #[cfg(feature = "dns-over-https")]
        crate::config::BindAddrConfig::Https(_) => true,
        #[cfg(feature = "dns-over-h3")]
        crate::config::BindAddrConfig::H3(_) => true,
        _ => false,
    }
}

/// 🔐 P0-2：进程级 panic 计数与日志钩子。
///
/// 原实现没有 panic 钩子 —— panic 只会写 stderr，而服务方式运行时 stderr 往往没人看，
/// 等于"出事了但没人知道"。钩子把 panic 记进应用日志（带限流）并计数，
/// 计数暴露在 /api/system/status，运维一眼能看到。
pub static PANIC_COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let count = PANIC_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        // 限流：前 5 次每次都记，之后每 100 次记一条，避免被刷爆日志/磁盘
        if count <= 5 || count.is_multiple_of(100) {
            crate::log::warn!("panic caught (occurrence {count}): {info}");
        }
    }));
}

/// 🔐 P0-2 顺手修：在途请求计数改用 RAII。
///
/// 原实现是"批量加、按任务返回值批量减"，一旦请求任务 panic（例如命中 todo!()），
/// 那个任务的计数就永远减不掉 —— 状态页上的"当前查询数"只增不减。
/// 用守卫则无论正常返回、报错还是 panic，退出作用域时都会归还。
struct ActiveQueryGuard(Arc<App>);

impl ActiveQueryGuard {
    fn new(app: Arc<App>) -> Self {
        app.active_queries
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(app)
    }
}

impl Drop for ActiveQueryGuard {
    fn drop(&mut self) {
        self.0
            .active_queries
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

pub fn serve(cfg: Arc<RuntimeConfig>) {
    // 🔐 P0-1：管理后台的启动前检查（必须在任何监听启动之前完成）
    //   1. 拦住危险组合：后台绑到非本机地址、却又没有配置口令 —— 直接拒绝启动；
    //   2. 检查通过后把口令定下来（没配置就随机生成并打印一次），
    //      让用户在启动日志里立刻看到，而不是等第一次访问失败才发现。
    {
        // 🔐 P2：明文 HTTP 上挂管理后台时把风险说清楚（不改功能，只告警）
        crate::api::warn_plaintext_api(cfg.binds());
        if let Err(msg) = crate::api::check_exposure(cfg.binds(), cfg.api_token()) {
            crate::log::error!("{msg}");
            eprintln!("[smartdns] {msg}");
            std::process::exit(crate::dns_conf::EXIT_CODE_CONFIG_ERROR);
        }

        crate::api::set_configured_token(cfg.api_token().map(ToString::to_string));

        // 🔐 P2-5：配置矛盾（同组 dns64 + force-AAAA-SOA）在启动期说破。
        cfg.log_dns64_conflicts();
        cfg.log_ip_filter_conflicts();

        // 🔐 P0-5：初始化连接数上限（未配置则按物理内存自动推算，家庭/企业自适应）
        crate::server::limit::init(cfg.max_connections(), cfg.max_connections_per_ip());

        // 🔐 P0-2：让任何 panic 都走应用日志 + 计数（默认只写 stderr，服务方式下没人看得见）
        install_panic_hook();

        let api_binds = cfg.binds().iter().filter(|b| is_api_bind(b)).count();
        if api_binds > 0 && !crate::api::api_token_configured() {
            let _ = crate::api::api_token();
        }
    }

    let (mut incoming_request, app) = App::new(cfg.clone());
    let app = Arc::new(app);

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cfg.num_workers())
        // 阻塞线程池上限（Tokio 默认 512）。
        //
        // 为什么放宽：本项目有一批**同步**活是交给阻塞池的 —— 缓存落盘、审计写文件、读本机 MAC
        // （要跑 `arp` 命令）、DNSMasq 文件轮询、配置重载等，都走 `spawn_blocking`。批量域名同时落盘、
        // 或审计写文件与落盘撞在一起时，512 会被占满，之后新任务只能排队，表现为"解析突然一起变慢"。
        //
        // 代价与边界：线程是**按需创建**的、不是常驻（空闲线程默认约 10 秒回收），平时不会多开；
        // 极端情况最多同时存在 2048 个 OS 线程（每个默认预留 2 MiB 栈，64 位下只是虚拟地址空间）。
        // 另：ICMP 探测走的是 `surge_ping` 的异步实现，**不占**这个池 —— 原先此处写"Windows 底层
        // ICMP (IcmpSendEcho) 阻塞导致线程池耗尽"，与本仓库代码不符，已更正。
        .max_blocking_threads(2048)
        .enable_all()
        .thread_name("smartdns-runtime")
        // 🚨 删除了原有的 on_thread_start 和 on_thread_stop
        .build()
        .expect("failed to initialize Tokio Runtime");

    let _guard = runtime.enter();

    runtime.block_on(app.init());

    {
        let app = app.clone();
        runtime.spawn(async move {
            use futures::FutureExt; // 引入此特性以使用 now_or_never() 快速清理

            let mut inner_join_set = JoinSet::new();

            const BATCH_SIZE: usize = 256;

            let background_concurrency = Arc::new(Semaphore::new(16));
            let foreground_concurrency = Arc::new(Semaphore::new(10240));
            let mut requests = Vec::with_capacity(BATCH_SIZE);

            // 🔐 P1-10：绑定失败重试的心跳。1 秒粒度足够（退避最小也是 1 秒），
            // 用 Delay 而不是 Burst，免得机器忙时积压的 tick 被一次性补跑。
            let mut bind_retry_tick = tokio::time::interval(Duration::from_secs(1));
            bind_retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // interval 的第一次 tick 会立刻到期，先消耗掉（启动时本来也没有待重试的监听）
            bind_retry_tick.tick().await;

            loop {
                tokio::select! {
                    // 分支 1：等待接收外部新请求
                    count = incoming_request.recv_many(&mut requests, BATCH_SIZE) => {
                        // 【修复】：如果通道关闭(count == 0)，说明服务正在关闭，应当 break 退出，而不是 continue 死循环空转 CPU
                        if count == 0 {
                            break;
                        }

                        let handler = app.mw_handler.read().await.clone();

                        for (message, server_opts, sender) in requests.drain(..) {
                            let handler = handler.clone();
                            if server_opts.is_background {
                                // 🌟 核心修复：后台请求尝试获取通行证，获取不到直接丢弃，绝不在内存中排队！
                                if let Ok(permit) = background_concurrency.clone().try_acquire_owned() {
                                    let app = app.clone();
                                    inner_join_set.spawn(async move {
                                        let _permit = permit;
                                        let _active = ActiveQueryGuard::new(app);
                                        if let Some(response) = process(handler, message, server_opts).await {
                                            let _ = sender.send(response);
                                        }
                                    });
                                } else {
                                    // 并发上限已满：直接丢弃该请求（不计数也不再补偿）
                                }
                            } else {
                                // 🌟 核心修复：前台请求尝试获取通行证，获取不到直接丢弃防 OOM！
                                if let Ok(permit) = foreground_concurrency.clone().try_acquire_owned() {
                                    let app = app.clone();
                                    inner_join_set.spawn(async move {
                                        let _permit = permit;
                                        let _active = ActiveQueryGuard::new(app);
                                        if let Some(response) = process(handler, message, server_opts).await {
                                            let _ = sender.send(response);
                                        }
                                    });
                                } else {
                                    // 仅在 Trace 级别打印，防止被恶意攻击时日志写盘把 IO 打满
                                    crate::log::trace!("Foreground concurrency limit reached, dropping request to prevent OOM.");
                                }
                            }
                        }

                    }

                    // 分支 2：等待 JoinSet 中的异步任务完成 (0 毫秒延迟唤醒)
                    // 只有当 inner_join_set 里面有任务时，这个分支才会被激活
                    res = inner_join_set.join_next(), if !inner_join_set.is_empty() => {
                        if let Some(Err(e)) = res {
                            // 请求任务异常退出（例如 panic）：记一条警告便于运维发现。
                            // 计数已由 ActiveQueryGuard 归还，这里不需要再补偿。
                            crate::log::warn!("request task failed: {e}");
                        }

                        // 顺手牵羊：把此刻已完成的任务一次性全部回收，减少 select 轮询开销
                        while inner_join_set
                            .join_next()
                            .now_or_never()
                            .flatten()
                            .is_some()
                        {}
                    }

                    // 分支 3：🔐 P1-10 —— 定期把"绑定失败"的监听再试一遍。
                    // 没有待重试项时这个分支只有一次 HashMap 读锁 + 一个空 Vec，代价可忽略。
                    _ = bind_retry_tick.tick() => {
                        app.retry_pending_binds_at(Instant::now()).await;
                    }
                }
            }
        });
    }

    let shutdown_timeout = Duration::from_secs(5);

    runtime.block_on(async move {
        use crate::signal;
        let _ = signal::terminate().await;

        // 🌟 最小修复点 4：老板接管强制落盘权
        // 收到关机命令后，必须等内存缓存安全写进硬盘，才允许拔掉服务器电源
        if let Some(cache_mw) = app.cache().await {
            let cfg = app.cfg().await;
            if cfg.cache_persist() {
                let cache_file = cfg.cache_file().clone();
                crate::log::info!(
                    "Saving DNS cache to file {} before shutdown...",
                    cache_file.display()
                );

                // 使用 spawn_blocking().await 进行阻断式存盘，绝对保证写完再关机
                let _ = tokio::task::spawn_blocking(move || {
                    cache_mw.persist_cache(cache_file.as_path());
                })
                .await;
            }
        }

        // close all servers. (保持原有代码不变)
        let mut shutdown_listeners = Default::default();
        std::mem::swap(
            app.listeners.write().await.deref_mut(),
            &mut shutdown_listeners,
        );
        shutdown_listeners
            .into_values()
            .map(|server| server.shutdown())
            .join_all()
            .await;
    });

    runtime.shutdown_timeout(shutdown_timeout);
}

struct AppGuard;

/// 🔐 P0-2 兜底：请求处理的外层包装。
///
/// 即使将来又出现"没预料到的 panic"，也不会表现为"客户端苦等超时"，
/// 而是**尽力给出一个 SERVFAIL**（可诊断），同时由 panic 钩子记进日志并计数。
/// 提醒：正常流量只是多包了一层（几乎零开销），行为完全不变。
async fn process(
    handler: Arc<DnsMiddlewareHandler>,
    message: SerialMessage,
    server_opts: ServerOpts,
) -> Option<SerialMessage> {
    use futures::FutureExt;

    // 🔐 P0-2 兜底：先抽出"万一 panic 也要回一个 SERVFAIL"所需的素材
    //（地址、协议、ID、问题段）—— 报文马上会被消费掉，事后再查就晚了。
    let fallback = servfail_stub(&message);

    match std::panic::AssertUnwindSafe(process_inner(handler, message, server_opts))
        .catch_unwind()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            crate::log::warn!(
                "unexpected panic while handling a request; replying SERVFAIL instead (see the panic entry above)"
            );
            fallback
        }
    }
}

/// 从请求报文里抽出"回一个能对上号的应答"所需的素材：原始报文头 + 问题段 + 地址 + 协议。
///
/// ⚠️ 必须在报文被消费**之前**调用：请求处理与 `DnsHandle::send` 都会把报文移动走，
/// 事后再想回带 ID / 问题段就晚了（A4：解析失败或请求被丢弃时，曾回过一条 ID 对不上号的 Refused）。
pub(crate) fn response_material(
    message: &SerialMessage,
) -> Option<(
    crate::libdns::proto::op::Header,
    Vec<crate::libdns::proto::op::Query>,
    std::net::SocketAddr,
    crate::libdns::Protocol,
)> {
    use crate::libdns::proto::op::Message;

    match message {
        SerialMessage::Raw(raw, addr, protocol, _) => {
            Some((*raw.header(), raw.queries().to_vec(), *addr, *protocol))
        }
        SerialMessage::Bytes(bytes, addr, protocol, _) => {
            // ① 能完整解析：连问题段一起带走（客户端对号最稳）
            if let Ok(parsed) = Message::from_vec(bytes.as_ref()) {
                return Some((
                    *parsed.header(),
                    parsed.queries().to_vec(),
                    *addr,
                    *protocol,
                ));
            }
            // ② 报文体解析不了（被截断/畸形 —— 正是最常见的"请求被丢弃"情形）时，只读前 12 字节
            //    的报文头：ID 就在里面，有了它客户端至少能把这个 Refused 认成"给我那条请求的答复"。
            if bytes.len() >= 12 {
                use crate::libdns::proto::op::Header;
                use crate::libdns::proto::serialize::binary::{BinDecodable, BinDecoder};
                let mut decoder = BinDecoder::new(bytes.as_ref());
                if let Ok(header) = Header::read(&mut decoder) {
                    return Some((header, Vec::new(), *addr, *protocol));
                }
            }
            None
        }
    }
}

/// 从原始报文里预抽构造 SERVFAIL 所需的素材；连报文都解析不了就返回 None（只能放弃应答）。
fn servfail_stub(message: &SerialMessage) -> Option<SerialMessage> {
    use crate::libdns::proto::op::{Header, Message, ResponseCode};

    let (header, queries, addr, protocol) = response_material(message)?;

    let mut response_header = Header::response_from_request(&header);
    response_header.set_response_code(ResponseCode::ServFail);
    let mut response_message = Message::query().to_response();
    response_message.set_header(response_header);
    for query in queries {
        response_message.add_query(query);
    }

    Some(SerialMessage::raw(response_message, addr, protocol))
}

/// 编号 115/116：畸形报文的 FormError 分支是否应当应答。
/// 与 Ok 分支的 P0-2 同一约定：QR=1 的「响应包」绝不回应（会形成回环），静默丢弃。
fn should_reply_form_error(header: &crate::libdns::proto::op::Header) -> bool {
    header.message_type() != crate::libdns::proto::op::MessageType::Response
}

async fn process_inner(
    handler: Arc<DnsMiddlewareHandler>,
    message: SerialMessage,
    server_opts: ServerOpts,
) -> Option<SerialMessage> {
    // 返回 None 表示"静默丢弃、不作应答"——只有收到 DNS 响应包（QR=1）时才这样：
    // 对响应再回响应会形成回环，RFC 的做法就是丢弃。
    use crate::libdns::proto::ProtoError;
    use crate::libdns::proto::op::{Header, Message, MessageType, OpCode, ResponseCode};

    let addr = message.addr();
    let protocol = message.protocol();

    match DnsRequest::try_from(message) {
        Ok(request) => {
            match request.message_type() {
                MessageType::Query => {
                    match request.op_code() {
                        OpCode::Query => {
                            // start process
                            let request_header = request.header();
                            let mut response_header = Header::response_from_request(request_header);

                            response_header.set_recursion_available(true);
                            response_header.set_authoritative(false);

                            let response = {
                                let start = Instant::now();
                                let res = handler.search(&request, &server_opts).await;

                                log::debug!(
                                    "{}Request: {:?}",
                                    if server_opts.is_background {
                                        "Background"
                                    } else {
                                        ""
                                    },
                                    request
                                );
                                match res {
                                    Ok(lookup) => {
                                        log::debug!(
                                            "Response: {}, Duration: {:?}",
                                            lookup.deref(),
                                            start.elapsed()
                                        );
                                        lookup
                                    }
                                    Err(e) => {
                                        if e.is_nx_domain() {
                                            log::debug!(
                                                "{}Response: upstream answered NXDomain, Duration: {:?}",
                                                if server_opts.is_background {
                                                    "Background"
                                                } else {
                                                    ""
                                                },
                                                start.elapsed()
                                            );
                                        }
                                        let original = request.query().original();
                                        let background = if server_opts.is_background {
                                            "Background"
                                        } else {
                                            ""
                                        };
                                        // 🌟 设计意图（README 第 33 条，用户定调）：**对客户端一律不输出
                                        // NXDOMAIN**。部分设备（尤其苹果设备）会把 NXDOMAIN 理解成"整个名字
                                        // 不存在"，从而反复重问；改用 NOERROR + SOA（"名字在，但没有该类型记录"）
                                        // 客户端会当作有效的否定答案缓存下来，于是安静。这里严格区分两件事：
                                        //   · 上游**明确说**不存在（NXDOMAIN，带不带 SOA 都算）→ NOERROR + SOA；
                                        //   · 我们**没问到**（超时/网络故障）→ 维持 SERVFAIL，让客户端重试。
                                        match (e.explicit_response_code(), e.as_soa(original)) {
                                            (_, Some(soa)) => soa,
                                            // 🔐 第三部分第 1 条（`acl-enable`）：明确的响应码原样回。
                                            // ACL 拒绝时我们主动产出 REFUSED —— 它不是"故障"，不能抹成 SERVFAIL。
                                            (Some(code), None) => {
                                                log::debug!(
                                                    "{}Response: replying to the client with an explicit status code: {code:?}, duration: {:?}",
                                                    background,
                                                    start.elapsed()
                                                );
                                                response_header.set_response_code(code);
                                                let mut res = DnsResponse::empty();
                                                res.add_query(original.to_owned());
                                                res
                                            }
                                            (None, None) if e.is_nx_domain() => {
                                                log::debug!(
                                                    "{}Response: NXDomain without SOA, reply as NOERROR+SOA, Duration: {:?}",
                                                    background,
                                                    start.elapsed()
                                                );
                                                // 自造一条否定 SOA：TTL 跟随 rr-ttl（管理员统一指定），
                                                // 未配置时用 60 秒——足够让客户端安静，又不会把一次上游异常长期固化。
                                                // 🔐 P2：还要受 rr-ttl-reply-max（对客户端展示的最大 TTL）约束 ——
                                                // 这条响应是在中间件链之外（app 层兜底）生成的，不经过地址中间件的裁剪，
                                                // 所以必须在这里自己收一次口，否则否定缓存的寿命会比配置的上限更长。
                                                //
                                                // 📌 甲类（2026-09-26）：`rr-ttl-reply-max` 现在**可按规则组区分**，
                                                // 所以这里必须先算出"本次查询落在哪个组"。
                                                // ⚠️ 组判据**走 `handler.rule_group_name()`**，与 `search` 内部
                                                // 共用同一份 —— 绝不在这里自己再判一次（那会变成"同一件事两处各算各的"，
                                                // 正是问题 24 那类分叉的成因）。
                                                let group =
                                                    handler.rule_group_name(&request, &server_opts);
                                                // 此处只有规则组上下文，读不到域名规则级；域名规则级 rr-ttl 由 dns_mw_addr.rs 等中间件在自己的路径上处理。
                                                let soa_ttl = handler
                                                    .cfg()
                                                    .rr_ttl_in_group(&group)
                                                    .map(|v| v as u32)
                                                    .unwrap_or(60)
                                                    .min(
                                                        handler
                                                            .cfg()
                                                            .rr_ttl_reply_max_in_group(&group)
                                                            .map(|v| v as u32)
                                                            .unwrap_or(u32::MAX),
                                                    );
                                                let mut res = DnsResponse::empty();
                                                res.add_query(original.to_owned());
                                                res.add_authority(crate::dns::forge_soa_record(
                                                    original.name().clone(),
                                                    soa_ttl,
                                                ));
                                                res
                                            }
                                            (None, None) => {
                                                log::debug!(
                                                    "{}Response: error resolving: {}, Duration: {:?}",
                                                    background,
                                                    e,
                                                    start.elapsed()
                                                );
                                                response_header
                                                    .set_response_code(ResponseCode::ServFail);
                                                let mut res = DnsResponse::empty();
                                                res.add_query(original.to_owned());
                                                res
                                            }
                                        }
                                    }
                                }
                            };

                            // ⚠️ 这里**有意**沿用 response_header 的状态码，而不搬运 response 对象上的 rcode：
                            // 对客户端一律不输出 NXDOMAIN（理由见上面 Err 分支的注释与 README 第 33 条），
                            // 统一用 NOERROR+SOA 表达"不存在"；真正的故障由错误分支给出 SERVFAIL。
                            let mut response_message: Message =
                                response.into_message(Some(response_header));

                            // 🌟 核心修复：遵循 RFC 1035 及 EDNS0 标准，动态决定 UDP 报文截断阈值
                            if protocol == crate::libdns::Protocol::Udp {
                                use crate::libdns::proto::op::message::{
                                    HeaderCounts, update_header_counts,
                                };

                                // 1. 动态查验客户端接收能力
                                let max_payload = request
                                    .extensions()
                                    .as_ref()
                                    .map(|edns| edns.max_payload().clamp(512, 4096))
                                    .unwrap_or(512)
                                    as usize;

                                if let Ok(bytes) = response_message.to_vec()
                                    && bytes.len() > max_payload
                                {
                                    // 2. 超过动态接收尺寸限制，贴上黄牌 (TC 截断标志)
                                    response_message.set_truncated(true);

                                    // 一次性清空 Additional 和 Authority 区域记录
                                    response_message.take_additionals();
                                    response_message.take_authorities();

                                    // 仅做最后一次防线校验：防止极端超大的 Answer 依然撑爆 Payload
                                    if let Ok(shrunk_bytes) = response_message.to_vec()
                                        && shrunk_bytes.len() > max_payload
                                    {
                                        response_message.take_answers();
                                    }

                                    // 🌟 核心修复（治理影响 A）：一旦触发物理截断，必须重新核对并覆写 Header 计数清单！
                                    let counts = HeaderCounts {
                                        query_count: response_message.queries().len(),
                                        answer_count: response_message.answers().len(),
                                        authority_count: response_message.authorities().len(),
                                        additional_count: response_message.additionals().len(),
                                    };
                                    let synced_header = update_header_counts(
                                        response_message.header(),
                                        response_message.truncated(),
                                        counts,
                                    );
                                    response_message.set_header(synced_header);
                                }
                            }

                            Some(SerialMessage::raw(response_message, addr, protocol))
                        }
                        // 🔐 P0-2：这些 OpCode 本项目不提供相应服务。
                        // RFC 1035 §4.1.1 要求：服务器不支持这类查询时回 NotImp。
                        // 原实现是 todo!()——每个这样的包都会让请求任务 panic：
                        // 请求永远没有应答、stderr 反复输出崩溃堆栈（可被刷爆日志/磁盘）。
                        OpCode::Status | OpCode::Notify | OpCode::Update | OpCode::Unknown(_) => {
                            crate::log::debug!(
                                "unsupported opcode {} from {}://{}: reply NotImp",
                                request.op_code(),
                                protocol,
                                addr
                            );
                            not_imp_response(request.header(), request.queries(), addr, protocol)
                        }
                    }
                }
                // 🔐 P0-2：收到的是一个"响应包"（QR=1）——正常情况下不该发到服务器。
                // 多半是伪造/反射流量或配置错误。绝不回应（会形成回环），静默丢弃。
                MessageType::Response => {
                    crate::log::debug!(
                        "dropping unsolicited DNS response from {}://{}",
                        protocol,
                        addr
                    );
                    None
                }
            }
        }
        Err(ProtoError { kind, .. }) if kind.as_form_error().is_some() => {
            // We failed to parse the request due to some issue in the message, but the header is available, so we can respond
            let (request_header, error) = kind
                .into_form_error()
                .expect("as form_error already confirmed this is a FormError");

            // debug for more info on why the message parsing failed
            log::debug!(
                "request:{id} src:{proto}://{addr}#{port} type:{message_type} {op}:FormError:{error}",
                id = request_header.id(),
                proto = protocol,
                addr = addr.ip(),
                port = addr.port(),
                message_type = request_header.message_type(),
                op = request_header.op_code(),
                error = error,
            );

            // 编号 115/116：带尾字节的 QR=1 响应包不要回 FORMERR（同 Ok 分支 P0-2 约定）。
            if !should_reply_form_error(&request_header) {
                None
            } else {
                let mut response_header = Header::response_from_request(&request_header);
                response_header.set_response_code(ResponseCode::FormErr);
                let mut response_message = Message::query().to_response();
                response_message.set_header(response_header);
                Some(SerialMessage::raw(response_message, addr, protocol))
            }
        }
        // 🔐 兜底：走到这里说明连"问题段"都解析不出来（例如被截断的残包、只有报文头的畸形包）。
        // 以前这里回的是一个 `Message::query()`——那不是应答，是一个**查询**（QR=0、全零计数、
        // ID 由 hickory 随机生成），客户端按 ID 对不上号（表现为超时），而且等于白送一个包出去
        // （反射放大最忌讳这个）。现在改为**不作答**：UDP 侧沉默丢弃，TCP 侧由上层给 Refused，
        // 并留下可查的日志。
        _ => {
            crate::log::debug!(
                "dropping unparsable DNS request from {proto}://{addr}#{port} (no reply can be constructed)",
                proto = protocol,
                addr = addr.ip(),
                port = addr.port(),
            );
            None
        }
    }
}

/// 构造一个 NotImp（"不支持这类查询"）应答，并回带原始 ID 与 Question 段，
/// 让客户端能把应答和请求对上号（RFC 1035 §4.1.1）。
fn not_imp_response(
    request_header: &crate::libdns::proto::op::Header,
    queries: &[crate::libdns::proto::op::Query],
    addr: std::net::SocketAddr,
    protocol: crate::libdns::Protocol,
) -> Option<SerialMessage> {
    use crate::libdns::proto::op::{Header, Message, ResponseCode};

    let mut response_header = Header::response_from_request(request_header);
    response_header.set_response_code(ResponseCode::NotImp);
    let mut response_message = Message::query().to_response();
    response_message.set_header(response_header);
    // 回带 Question 段：客户端要能把这个应答和它发的请求对上号
    for query in queries {
        response_message.add_query(query.clone());
    }

    Some(SerialMessage::raw(response_message, addr, protocol))
}

fn build_middleware(
    cfg: &Arc<RuntimeConfig>,
    dns_handle: &DnsHandle,
    dns_client: DnsClient,
    dns_cache: &mut Option<Arc<DnsCache>>,
) -> Arc<DnsMiddlewareHandler> {
    use crate::dns_mw_addr::AddressMiddleware;
    use crate::dns_mw_audit::DnsAuditMiddleware;
    use crate::dns_mw_bogus::DnsBogusMiddleware;
    use crate::dns_mw_cache::DnsCacheMiddleware;
    use crate::dns_mw_cname::DnsCNameMiddleware;
    use crate::dns_mw_dns64::Dns64Middleware;
    use crate::dns_mw_dnsmasq::DnsmasqMiddleware;
    use crate::dns_mw_dualstack::DnsDualStackIpSelectionMiddleware;
    use crate::dns_mw_force_no_cname::DnsForceNoCNameMiddleware;
    use crate::dns_mw_hosts::DnsHostsMiddleware;
    use crate::dns_mw_ns::NameServerMiddleware;
    use crate::dns_mw_zone::DnsZoneMiddleware;

    let arp_resolver = Arc::new(crate::infra::arp::ArpResolver::new());

    let middleware_handler = {
        let mut builder = DnsMiddlewareBuilder::new();
        builder = builder.with_arp_resolver(arp_resolver.clone());

        // 🌟 将客户端分流拦截器插在最前面
        builder = builder.with(ClientRuleMiddleware::with_resolver(arp_resolver.clone()));

        // check if audit enabled.
        // 🔐 P3-11：`audit-num 0`＝禁用审计文件输出（对齐 C 版 tlog_open 语义：
        // maxlogcount<=0 不写文件）。audit-syslog / audit-console 不受影响。
        let has_file = cfg.audit_file().is_some() && cfg.audit_num() > 0 && !cfg.audit_syslog();
        let has_output = cfg.audit_console() || cfg.audit_syslog();
        if cfg.audit_enable() && (has_file || has_output) {
            builder = builder.with(DnsAuditMiddleware::new(
                cfg.audit_file(),
                cfg.audit_size(),
                cfg.audit_num(),
                cfg.audit_file_mode().into(),
                cfg.audit_console(),
                // 🔐 Q8：审计改送系统日志（开着就不再写审计文件）
                cfg.audit_syslog(),
            ));
        }

        // 🔐 `force-no-CNAME`：必须挂在**最外层**（只比客户端分流与审计靠内）。
        //
        // 理由：中间件是洋葱模型，注册得越早 = 越外层 = `next.run()` 之后的收尾代码
        // 执行得越晚，看到的是最"终态"的应答；而且**无论内层是否继续深入都会执行**。
        // 这一条至关重要 —— 缓存命中时 `DnsCacheMiddleware` 是直接 `return`、**不调
        // `next.run()`** 的，如果本中间件挂在缓存内层，缓存命中路径就会整个绕过它
        // （非 A/AAAA 类型会在缓存命中时把 CNAME 漏给客户端）。
        // 挂在最外层也就覆盖了规则组 CNAME（`DnsCNameMiddleware`）产生的 CNAME。
        builder = builder.with(DnsForceNoCNameMiddleware);

        if cfg.has_cname_rules() {
            builder = builder.with(DnsCNameMiddleware);
        }

        // 📌 丙-2a：DNS64 中间件**无条件挂载**，前缀改为逐查询取值。
        //
        // 原先这里是 `if let Some(prefix) = cfg.dns64_prefix { ...with(Dns64Middleware::new(prefix)) }`
        // —— 那在"只有某个规则组配了 dns64"时会彻底失效：中间件压根没挂。
        // 现在无条件挂上，由中间件内部按 `ctx.dns64_prefix()` 判断本查询要不要合成
        // （没有配置时它直接放行，行为与旧版一致）。
        builder = builder.with(Dns64Middleware::new());

        // R-P1-1 修复：本机静态数据（hosts 文件、dnsmasq 租约）的中间件必须挂在
        // DnsZoneMiddleware **外层**。修复前 Zone 在外、Hosts 在内，
        // LocalPtrZoneProvider 对任何私网 PTR 直接回 NXDOMAIN——内层的
        // DnsHostsMiddleware / DnsmasqMiddleware 永远没机会应答，
        // 局域网设备反查主机名（hosts-file + expand-ptr-from-address、DHCP 租约）整体失效。
        // 语义：本地静态数据（hosts/租约）优先于生成的 zone 数据；
        // 私网 PTR 无本地数据时仍由 LocalPtr 回 NXDOMAIN（隐私定调不变，不外发）。
        if cfg.resolv_hostanme() {
            builder = builder.with(DnsHostsMiddleware::new());
        }

        if let Some(lease_file) = cfg.dnsmasq_lease_file() {
            if !lease_file.is_file()
                && crate::log::warn_once(&format!("dnsmasq-lease-missing:{}", lease_file.display()))
            {
                crate::log::warn!(
                    "dnsmasq-lease-file `{}` does not exist yet: the lease middleware is still mounted and will pick the file up automatically once it appears (no restart needed); until then it passes every query through",
                    lease_file.display()
                );
            }
            builder = builder.with(DnsmasqMiddleware::new(lease_file, cfg.domain().cloned()));
        }

        builder = builder.with(DnsZoneMiddleware::new(arp_resolver.clone()));

        builder = builder.with(AddressMiddleware);

        // 把解析结果写进内核集合（nftables 的 set / Linux 的 ipset）
        //
        // 🔐 只门控在"Linux"上，不门控 `nft` 特性：ipset 那半边是纯 Rust 实现，
        // 没有 nftables 支持的构建里同样该能用（以前这段挂在 `feature = "nft"`，会连带禁掉 ipset）。
        #[cfg(target_os = "linux")]
        {
            use crate::dns_mw_ipset_nftset::DnsIpsetNftsetMiddleware;
            builder = builder.with(DnsIpsetNftsetMiddleware);
        }

        // check if cache enabled.
        if cfg.cache_size() > 0 {
            let cache_middleware = if let Some(existing_cache) = dns_cache.take() {
                // 🌟 核心修复：热重载时无缝复用内存中的老冰柜，防止 Cache Nuke！
                DnsCacheMiddleware::with_cache(cfg, dns_handle.clone(), existing_cache)
            } else {
                DnsCacheMiddleware::new(cfg, dns_handle.clone())
            };
            *dns_cache = Some(cache_middleware.cache().clone());
            builder = builder.with(cache_middleware);
        } else {
            *dns_cache = None;
        }

        builder = builder.with(DnsDualStackIpSelectionMiddleware::new());

        if !cfg.bogus_nxdomain().is_empty() {
            builder = builder.with(DnsBogusMiddleware);
        }

        builder = builder.with(NameServerMiddleware::new(dns_client));

        builder.build(cfg.clone())
    };

    Arc::new(middleware_handler)
}

#[cfg(test)]
mod force_no_cname_mount_tests {
    use super::*;
    use crate::libdns::proto::op::{Message, Query};
    use crate::libdns::proto::rr::RecordType;
    use std::net::SocketAddr;

    #[tokio::test]
    async fn bind_level_force_no_cname_is_mounted_without_global_flag() {
        let cfg = Arc::new(
            RuntimeConfig::builder()
                .with("server 127.0.0.1:1")
                .with("dualstack-ip-selection no")
                .with("address /target.test/1.2.3.4")
                .with("cname /alias.test/target.test")
                .build()
                .unwrap(),
        );

        let (_incoming, dns_handle) = DnsHandle::new();
        let mut dns_cache = None;
        let dns_client = cfg.create_dns_client().await;
        let handler = build_middleware(&cfg, &dns_handle, dns_client, &mut dns_cache);

        let mut message = Message::query();
        message.add_query(Query::query("alias.test.".parse().unwrap(), RecordType::A));
        let req = DnsRequest::new(
            message,
            "127.0.0.1:5300".parse::<SocketAddr>().unwrap(),
            crate::libdns::Protocol::Udp,
        );
        let opts = ServerOpts {
            force_no_cname: Some(true),
            ..Default::default()
        };

        let response = handler.search(&req, &opts).await.unwrap();
        let types = response
            .answers()
            .iter()
            .map(|record| record.record_type())
            .collect::<Vec<_>>();

        assert_eq!(types, vec![RecordType::A]);
    }
}

// 🌟 终极形态：支持 IP 与 MAC 双重分流的客户端规则中间件（共享全局 ARP 解析器）
struct ClientRuleMiddleware {
    arp_resolver: Arc<crate::infra::arp::ArpResolver>,
}

impl ClientRuleMiddleware {
    pub fn with_resolver(resolver: Arc<crate::infra::arp::ArpResolver>) -> Self {
        Self {
            arp_resolver: resolver,
        }
    }
}

#[async_trait::async_trait]
impl
    crate::middleware::Middleware<
        crate::dns::DnsContext,
        crate::dns::DnsRequest,
        crate::dns::DnsResponse,
        crate::dns::DnsError,
    > for ClientRuleMiddleware
{
    async fn handle(
        &self,
        ctx: &mut crate::dns::DnsContext,
        req: &crate::dns::DnsRequest,
        next: crate::middleware::Next<
            '_,
            crate::dns::DnsContext,
            crate::dns::DnsRequest,
            crate::dns::DnsResponse,
            crate::dns::DnsError,
        >,
    ) -> Result<crate::dns::DnsResponse, crate::dns::DnsError> {
        // 🔐 13-⑥：这个中间件**只做归组**（给请求打上"用哪个规则组"的标记），
        // 所以它可以、也应该使用**归组地址** —— 即"可信反向代理报来的真实客户端"。
        //
        // 这是可信代理功能的**正当用途**：代理后面的访客设备按真实 IP 分到 guest 组。
        // （ACL 的放行判定在 `dns_mw.rs`，那里仍用真实对端，两者刻意分开。）
        // 编号 75：v4-mapped 客户端（双栈监听下的 IPv4 客户端为 ::ffff:a.b.c.d）要先归一成 IPv4，
        // 否则 Client::IpAddr 的 V4 网段 matches 也会对 false，IP 型 client-rules 失配。
        let client_ip =
            crate::dns_mw::normalize_ip(req.forwarded_client().unwrap_or(req.src().ip()));

        // ⚠️ 但 **MAC 规则必须用真实对端地址**：MAC 是从本机 ARP/邻居表查出来的，
        // 而 ARP 表里只有**真实局域网地址**。拿一个"代理报来的公网地址"去查 ARP
        // 必然查不到，那会让所有 MAC 规则在挂代理的部署里静默失效 ——
        // 属于"配了不生效"，正是本项目反复治理的一类问题。
        let arp_ip = crate::dns_mw::normalize_ip(req.src().ip());

        let mut matched_group = None;

        // 🌟 局部懒加载：确保即使配置文件里有几百条 MAC 规则，当前请求也只向系统或缓存查一次！
        let mut client_mac: Option<Option<String>> = None;

        for rule in ctx.cfg().client_rules() {
            let matches = match &rule.client {
                crate::config::Client::IpAddr(net) => net.contains(&client_ip),
                crate::config::Client::Mac(mac_rule) => {
                    let mac_opt = match &client_mac {
                        Some(m) => m.clone(),
                        None => {
                            // 共享解析器统一负责 60 秒缓存、同 IP 并发折叠与 spawn_blocking；
                            // 这里仍用真实对端地址，绝不能改用可伪造的转发地址。
                            let m = self.arp_resolver.lookup(arp_ip).await;
                            client_mac = Some(m.clone());
                            m
                        }
                    };

                    if let Some(m) = mac_opt {
                        // 🔐 A10（2026-09-17）：交给 `crate::config::mac_matches` 统一比较 ——
                        // 它会把冒号/横杠/无分隔符几种写法都归一后再比（以前这里只忽略大小写，
                        // 于是照 Windows `arp -a` 写成横杠的规则永远不生效）。这一处以前与
                        // `ClientRule::match_mac` 各写一遍，现在只留一个出处，避免以后再漂移。
                        crate::config::mac_matches(mac_rule, &m)
                    } else {
                        false
                    }
                }
            };

            if matches {
                matched_group = Some(rule.group.clone());
                break;
            }
        }

        if let Some(group) = matched_group
            // 🔐 P2（用户定策）：后台请求（预取、双栈探针）不是"某个人"，不参与按来源 IP 判组；
            // 否则它们的组会被按"程序自己的来源地址"重算，等于把调用方指定的组抹掉。
            && !ctx.server_opts.is_background
            && ctx.server_opts.rule_group.as_deref() != Some(group.as_str())
        {
            crate::log::debug!(
                "Client {} matched client-rule, routing to group: {}",
                client_ip,
                group
            );
            ctx.server_opts.rule_group = Some(group.clone());
            ctx.domain_rule = ctx
                .cfg()
                .find_domain_rule(req.query().original().name(), &group);
        }

        next.run(ctx, req).await
    }
}

#[cfg(test)]
mod p0_2_tests {
    use super::*;
    use crate::libdns::proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use crate::libdns::proto::rr::RecordType;
    use std::net::SocketAddr;

    fn query_message(op_code: OpCode, message_type: MessageType) -> Message {
        // 直接用 new(id, message_type, op_code)，避免依赖各版本 setter 的差异
        let mut message = Message::new(0x1234, message_type, op_code);
        message.set_recursion_desired(true);
        message.add_query(Query::query("example.com".parse().unwrap(), RecordType::A));
        message
    }

    /// 从应答里取出 Message（SerialMessage 是本项目自己的枚举，直接匹配即可）
    fn unwrap_message(response: SerialMessage) -> Box<Message> {
        match response {
            SerialMessage::Raw(message, ..) => message,
            SerialMessage::Bytes(..) => panic!("本测试期望 Raw 应答"),
        }
    }

    #[test]
    fn test_not_imp_response_uses_right_code_and_id() {
        // 不支持的 OpCode 必须回 NotImp，并带回原始 ID 与 Question（RFC 1035 §4.1.1）
        let addr: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        for op in [
            OpCode::Unknown(1), // IQUERY（已废弃，本 fork 归入 Unknown）
            OpCode::Status,
            OpCode::Notify,
            OpCode::Update,
            OpCode::Unknown(15),
        ] {
            let request = query_message(op, MessageType::Query);
            let response = not_imp_response(
                request.header(),
                request.queries(),
                addr,
                crate::libdns::Protocol::Udp,
            )
            .expect("必须产生应答");
            let message = unwrap_message(response);

            assert_eq!(message.id(), 0x1234, "ID 必须与请求一致");
            assert_eq!(message.message_type(), MessageType::Response);
            assert_eq!(message.response_code(), ResponseCode::NotImp);
            assert_eq!(message.queries().len(), 1, "应回带 Question 段");
        }
    }

    #[test]
    fn test_servfail_stub_builds_servfail_from_raw_and_bytes() {
        let request = query_message(OpCode::Query, MessageType::Query);
        let addr: SocketAddr = "127.0.0.1:5353".parse().unwrap();

        // Raw 变体
        let raw = SerialMessage::raw(request.clone(), addr, crate::libdns::Protocol::Udp);
        let message = unwrap_message(servfail_stub(&raw).expect("应能构造 SERVFAIL"));
        assert_eq!(message.response_code(), ResponseCode::ServFail);
        assert_eq!(message.id(), 0x1234);

        // Bytes 变体（真实 UDP/TCP 走的就是这条）
        let bytes_message = SerialMessage::binary(
            request.to_vec().unwrap(),
            addr,
            crate::libdns::Protocol::Tcp,
        );
        let message = unwrap_message(servfail_stub(&bytes_message).expect("应能构造 SERVFAIL"));
        assert_eq!(message.response_code(), ResponseCode::ServFail);
        assert_eq!(message.id(), 0x1234);

        // 连报文都解析不了时只能放弃（返回 None，不 panic）
        let garbage = SerialMessage::binary(vec![0u8, 1, 2], addr, crate::libdns::Protocol::Udp);
        assert!(servfail_stub(&garbage).is_none());
    }

    #[test]
    fn form_error_does_not_reply_to_response_packets() {
        let r = Message::new(0x1234, MessageType::Response, OpCode::Query);
        assert!(
            !should_reply_form_error(r.header()),
            "QR=1 的响应包不得回 FORMERR"
        );
        let q = Message::new(0x1234, MessageType::Query, OpCode::Query);
        assert!(
            should_reply_form_error(q.header()),
            "QR=0 的查询要回 FORMERR"
        );
    }
}

/// 🔐 P1-10 的回归测试：绑定失败的退避序列与重试状态机。
///
/// 这些都是纯逻辑，不占端口、不用等时间；真实的"端口被占 → 自动恢复"行为由端到端实测覆盖
/// （先占住端口启动 → 观察错误日志 → 释放端口 → 观察恢复日志 + 端口能正常查询）。
#[cfg(test)]
mod p1_10_tests {
    use super::*;

    #[test]
    fn retry_backoff_doubles_then_caps_at_60s() {
        let got: Vec<u64> = (1..=8).map(|n| retry_backoff(n).as_secs()).collect();
        assert_eq!(
            got,
            vec![1, 2, 4, 8, 16, 32, 60, 60],
            "退避必须是 1,2,4,8… 并在 60 秒封顶"
        );
        // 极端输入也不能溢出、不能失控
        assert_eq!(retry_backoff(u32::MAX).as_secs(), 60);
        assert_eq!(retry_backoff(0).as_secs(), 1);
    }

    #[test]
    fn retry_backoff_is_monotonic_and_capped() {
        let mut prev = 0;
        for attempts in 1..=100 {
            let secs = retry_backoff(attempts).as_secs();
            assert!(secs >= prev, "退避不能越试越短（attempts={attempts}）");
            assert!(secs <= 60, "退避不能超过封顶 60 秒（attempts={attempts}）");
            prev = secs;
        }
    }

    #[test]
    fn bind_retry_state_machine() {
        let t0 = Instant::now();

        // 首次失败：attempts=1，要等 1 秒才允许重试（不是立刻重试、也不是放弃）
        let mut state = BindRetry::new(t0, "127.0.0.1:53: address in use".to_string());
        assert_eq!(state.attempts, 1);
        assert!(!state.is_due(t0), "刚失败时不该立刻重试");
        assert!(!state.is_due(t0 + Duration::from_millis(999)));
        assert!(
            state.is_due(t0 + Duration::from_secs(1)),
            "到点必须允许重试"
        );

        // 又失败一次：次数 +1、下次时间按 2 秒推后、错误信息更新
        let t1 = t0 + Duration::from_secs(1);
        state.failed_again(t1, "127.0.0.1:53: address in use (again)".to_string());
        assert_eq!(state.attempts, 2);
        assert!(!state.is_due(t1 + Duration::from_millis(1500)));
        assert!(state.is_due(t1 + Duration::from_secs(2)));
        assert!(
            state.last_error.contains("again"),
            "错误信息必须更新为最新那条"
        );

        // 首次失败时刻不能被后续失败覆盖 —— 状态页上"累计等了多久"要算对
        assert_eq!(state.first_failed_at, t0);
        assert_eq!(state.last_failed_at, t1);
    }
}
