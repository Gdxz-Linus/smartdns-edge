#[cfg(feature = "dns-over-h3")]
mod h3;
pub(crate) mod limit;

mod http;
#[cfg(feature = "dns-over-https")]
mod https;
mod net;
#[cfg(feature = "dns-over-quic")]
mod quic;
mod tcp;
#[cfg(feature = "dns-over-tls")]
mod tls;
mod udp;

use crate::{
    config::SslConfig,
    dns_conf::RuntimeConfig,
    libdns::proto::op::{Header, Message, ResponseCode},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
};
use tokio_util::sync::CancellationToken;

use futures_util::FutureExt;
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};

use crate::{
    app::App,
    config::{BindAddrConfig, IBindConfig as _, ServerOpts},
    dns::{DnsRequest, SerialMessage},
};

/// 🔐 P2：收包 / accept 出错后的退避间隔。
///
/// 原实现出错只 `continue`：一旦是持续性错误（网卡消失、fd 耗尽、防火墙一直丢），
/// 循环会以 100% CPU 空转，并且每一轮都写一条日志把日志文件刷爆。
/// 这里按连续错误次数做指数退避（5ms → 1s 封顶），成功一次就归零。
pub(crate) fn error_backoff_delay(streak: u32) -> std::time::Duration {
    const BASE_MS: u64 = 5;
    const MAX_MS: u64 = 1000;
    let shift = streak.saturating_sub(1).min(8);
    std::time::Duration::from_millis((BASE_MS << shift).min(MAX_MS))
}

/// 出错日志降频：前 3 次逐条打，之后每 100 次打一条（避免日志被刷爆）。
pub(crate) fn should_log_stream_error(streak: u32) -> bool {
    streak <= 3 || streak.is_multiple_of(100)
}

/// 🔐 编号 28：DoH / 明文 HTTP 的 HTTP/2 连接总时长上限。
///
/// HTTP/2 是帧协议，没有"读请求头"阶段，hyper 的 `header_read_timeout` 对它无效，
/// 因此用连接总时长兜底：到期断开这一条连接，配额随之归还。
/// 取 `tcp-idle-time` 的 5 倍（默认 120 秒 → 600 秒）；`0` 表示不限制。
fn connection_ttl_for(idle_time: u64) -> Option<std::time::Duration> {
    if idle_time == 0 {
        return None;
    }
    Some(std::time::Duration::from_secs(idle_time.saturating_mul(5)))
}

/// 🔐 编号 66：按地址族挑选 Alt-Svc 要通告的 H3 端口。
/// 优先同族；没有同族的再退回任意一个（不因缺配置而不发 Alt-Svc）。
#[cfg(feature = "dns-over-https")]
fn pick_h3_port(candidates: &[(bool, u16)], want_v6: bool) -> Option<u16> {
    candidates
        .iter()
        .find(|(is_v6, _)| *is_v6 == want_v6)
        .or_else(|| candidates.first())
        .map(|(_, port)| *port)
}

pub fn serve(
    app: &App,
    cfg: &RuntimeConfig,
    bind_addr_config: &BindAddrConfig,
    handle: &DnsHandle,
    idle_time: u64,
    certificate_file: Option<&Path>,
    certificate_key_file: Option<&Path>,
) -> Result<ServerHandle, crate::Error> {
    // 🔐 P0-5：连接建立后等待"第一个完整 DNS 报文"的超时（默认 5 秒，0 = 不限制）
    let first_packet_timeout = cfg.first_packet_timeout();

    // 🔐 编号 28：HTTP/2 连接总时长上限（HTTP/1.1 由 header_read_timeout 兜底）
    let connection_ttl = connection_ttl_for(idle_time);

    // 🔐 逐监听连接上限：内网端口可以宽松、对公网端口单独收紧
    //
    // 🔐 P3-5：逐连接限额只对 TCP 类监听有意义（UDP 无连接）。UDP 监听配置了
    // max-connections / max-connections-per-ip 时必须明确告知"不生效"，
    // 而不是注册进表里静默无效——更不能覆盖同地址 TCP 监听注册的限额
    // （UDP+TCP 同端口是常规部署，注册表按 SocketAddr 索引，UDP 行后注册
    //  会把 TCP 行的限额对象顶掉，TCP 连接按错误的值受限）。
    // TCP 类监听之间同地址会被 bind 失败拦截（无 REUSEPORT），不存在覆盖问题。
    let opts = bind_addr_config.server_opts();
    let has_listener_limits =
        opts.max_connections.is_some() || opts.max_connections_per_ip.is_some();
    let is_udp_listener = matches!(bind_addr_config, BindAddrConfig::Udp(_));
    if is_udp_listener {
        if has_listener_limits {
            crate::log::warn!(
                "listener {} is a UDP listener; per-listener connection limits (max-connections / max-connections-per-ip) do not apply to UDP (connectionless) and are ignored",
                bind_addr_config.sock_addr()
            );
        }
        // 🔐 编号 64：UDP 不得碰限额表（不登记也不注销）—— 同端口可能有一个 TCP 监听，
        // 把它的条目删掉会让 TCP 限额失效。
    } else if has_listener_limits {
        crate::server::limit::register_listener(
            bind_addr_config.sock_addr(),
            opts.max_connections,
            opts.max_connections_per_ip,
        );
    } else {
        // 🔐 编号 64：配置里不再有逐监听覆盖选项 -> 注销该地址可能残留的旧条目。
        // 同地址可能同时有另一协议族的监听（如 DoT/TCP 与 DoQ/UDP 共用 853）：
        // 若对方仍带逐监听限额，不能误删它正在使用的条目。
        let addr = bind_addr_config.sock_addr();
        let another_listener_has_limits = cfg.binds().iter().any(|b| {
            b != bind_addr_config
                && b.sock_addr() == addr
                && !matches!(b, BindAddrConfig::Udp(_))
                && {
                    let o = b.server_opts();
                    o.max_connections.is_some() || o.max_connections_per_ip.is_some()
                }
        });
        if !another_listener_has_limits {
            crate::server::limit::unregister_listener(addr);
        }
    }

    use crate::rustls::TlsServerCertResolver;
    use net::{bind_to, setup_tcp_socket, setup_udp_socket};
    use std::time::Duration;

    let dns_handle = handle.with_new_opt(bind_addr_config.server_opts().clone());

    // 参数个数由配置项决定（证书各开关逐一传入），逐项聚合反而更绕，允许超出默认上限
    #[allow(clippy::too_many_arguments)]
    fn create_cert_resolver(
        ssl_config: &SslConfig,
        certificate_file: Option<&Path>,
        certificate_key_file: Option<&Path>,
        key_passphrase: Option<&str>,
        generate: Option<bool>,
        server_name: Option<&str>,
        cert_dir: &Path,
        root_key_path: Option<&Path>,
        append_san: Option<&str>,
        validity_days: Option<i64>,
        typ: &'static str,
    ) -> Result<Arc<TlsServerCertResolver>, crate::Error> {
        let mut certificate_file = ssl_config.certificate.as_deref().or(certificate_file);
        let mut certificate_key_file = ssl_config
            .certificate_key
            .as_deref()
            .or(certificate_key_file);

        // 🔐 P2-1 配套：自签名证书自动生成（对齐 C 版 bind-cert-generate 三态语义）。
        // auto（未配置）= 证书与私钥路径**都**未配置时生成到默认位置；yes = 强制生成；
        // no = 不生成。
        // 🔐 编号 4：与降权前 `ensure_cert_for_binds` 共用 `cert_gen::should_generate`，
        // 避免两处三态判定分叉（监听自身路径优先，缺省时回退全局路径）。
        //
        // 🔐 编号 41：判据原来用 `||`（任意一个缺失就生成），并在后面把两个路径双双覆盖为
        // 生成路径 —— 用户写了 `bind-cert-file` 却忘了写 `bind-cert-key-file` 时，配置的
        // 证书被无声丢弃、对外换成自签证书，客户端校验必然失败，而日志只有一条 debug。
        // 这与本段注释「用户显式配置了任一路径时绝不生成、绝不覆盖」直接矛盾。
        //
        // 现在只有「两者都缺失」才自动生成；只配了一半时不再补救，直接让下面的
        // `ok_or(CertificatePathNotDefined / CertificateKeyPathNotDefined)` 报出明确错误，
        // 用户会看到「配了证书但缺私钥」。唯一例外是显式 `bind-cert-generate yes`：
        // 用户明确要求生成，就照办。
        let mut generated_paths: Option<(std::path::PathBuf, std::path::PathBuf)> = None;
        if crate::cert_gen::should_generate(
            certificate_file.is_some(),
            certificate_key_file.is_some(),
            generate,
        ) {
            let cert_path = cert_dir.join("smartdns-cert.pem");
            let key_path = cert_dir.join("smartdns-key.pem");
            match crate::cert_gen::generate_self_signed_chain(
                &cert_path,
                &key_path,
                root_key_path,
                server_name,
                append_san,
                validity_days,
            ) {
                Ok(()) => {
                    generated_paths = Some((cert_path, key_path));
                }
                Err(err) => {
                    crate::log::error!(
                        "failed to generate a self-signed certificate for {typ}: {err}"
                    );
                    // 生成失败继续走原有报错路径（缺证书路径）
                }
            }
        }
        if let Some((cert_path, key_path)) = &generated_paths {
            certificate_file = Some(cert_path.as_path());
            certificate_key_file = Some(key_path.as_path());
        }

        let certificate_file =
            certificate_file.ok_or(crate::Error::CertificatePathNotDefined(typ))?;
        let certificate_key_file =
            certificate_key_file.ok_or(crate::Error::CertificateKeyPathNotDefined(typ))?;
        // 🔐 P2-1：私钥口令取自全局配置（对齐 C 版语义：口令全局一个，随证书三件套作用于全部监听）
        let resolver =
            TlsServerCertResolver::new(certificate_file, certificate_key_file, key_passphrase)?;
        Ok(Arc::new(resolver))
    }

    // 🔐 P2-1：私钥口令（全局配置 bind-cert-key-pass；对齐 C 版：全局一个，作用于全部监听）
    let key_passphrase = cfg.bind_cert_key_pass();

    // 🔐 P2-1：server_name 用于证书 SAN（去掉尾部根点）
    let server_name_san = {
        let n = cfg.server_name();
        let s = n.to_string();
        let s = s.trim_end_matches('.').to_string();
        if s.is_empty() { None } else { Some(s) }
    };

    // 🔐 P2-1：自动生成证书的默认落盘目录（配置文件所在目录；无则当前目录）
    let cert_dir = cfg
        .conf_dir()
        .map(|d| d.to_path_buf())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let cert_root_key_path = cfg.bind_cert_root_key_file.as_deref();
    let cert_append_san = cfg.bind_cert_san.join(",");
    let cert_validity_days = cfg
        .bind_cert_validity_days
        .map(crate::cert_gen::validity_days_to_i64);

    let token = match bind_addr_config {
        BindAddrConfig::Udp(bind_addr_config) => {
            let token = CancellationToken::new();

            // 🌟 核心优化：仅在 Linux 下开启极限多路复用，其他系统保持单路以防兼容性问题
            #[cfg(target_os = "linux")]
            let workers = cfg.num_workers();
            #[cfg(not(target_os = "linux"))]
            let workers = 1;

            // 根据配置的 Worker 线程数，利用 SO_REUSEPORT 让内核帮我们分发 UDP 包。
            //
            // 🔐 A9（2026-09-17）：分两步走 —— 先把所有 worker 的 socket 都绑好，再统一开始收包。
            // 原来是一边绑一边 spawn，第 2 个 worker 绑失败时会 `?` 直接返回：前面已经绑好、
            // 已经在收包的那些 socket 谁都不管了 —— 它们继续占着端口（调用方拿不到句柄，
            // 重试永远绑不上），也不在 `listeners` 里（配置变更/关机都关不掉它们），变成幽灵监听。
            // 先绑后服务的话，中途失败时前面那些 socket 随 Vec 一起释放，端口立刻还回去，重试才有意义。
            let mut sockets = Vec::with_capacity(workers);
            for i in 0..workers {
                let bind_type = if i == 0 { "UDP" } else { "UDP (REUSEPORT)" };
                sockets.push(bind_to(
                    setup_udp_socket,
                    bind_addr_config.sock_addr(),
                    bind_addr_config.device(),
                    bind_type,
                )?);
            }
            for socket in sockets {
                // 将克隆好的统一 Token 传进去，确保关机时所有线程都能正确结束
                udp::serve(socket, dns_handle.clone(), token.clone());
            }

            token
        }
        BindAddrConfig::Tcp(bind_addr_config) => {
            let listener = bind_to(
                setup_tcp_socket,
                bind_addr_config.sock_addr(),
                bind_addr_config.device(),
                "TCP",
            )?;
            tcp::serve(
                listener,
                dns_handle,
                Duration::from_secs(idle_time),
                first_packet_timeout,
            )
        }
        #[cfg(feature = "dns-over-tls")]
        BindAddrConfig::Tls(bind_addr_config) => {
            const LISTENER_TYPE: &str = "DNS over TLS";
            let ssl_config = &bind_addr_config.ssl_config;

            let server_cert_resolver = create_cert_resolver(
                ssl_config,
                certificate_file,
                certificate_key_file,
                key_passphrase,
                cfg.bind_cert_generate,
                server_name_san.as_deref(),
                &cert_dir,
                cert_root_key_path,
                Some(cert_append_san.as_str()),
                cert_validity_days,
                LISTENER_TYPE,
            )?;

            let listener = bind_to(
                setup_tcp_socket,
                bind_addr_config.sock_addr(),
                bind_addr_config.device(),
                LISTENER_TYPE,
            )?;

            tls::serve(
                listener,
                dns_handle,
                Duration::from_secs(idle_time),
                server_cert_resolver,
                first_packet_timeout,
            )?
        }
        BindAddrConfig::Http(bind_addr_config) => {
            const LISTENER_TYPE: &str = "DNS over HTTP";

            let listener = bind_to(
                setup_tcp_socket,
                bind_addr_config.sock_addr(),
                bind_addr_config.device(),
                LISTENER_TYPE,
            )?;

            let app = app.clone();

            http::serve(
                app,
                listener,
                dns_handle,
                !bind_addr_config.opts.no_api(),
                first_packet_timeout,
                connection_ttl,
            )?
        }
        #[cfg(feature = "dns-over-https")]
        BindAddrConfig::Https(bind_addr_config) => {
            const LISTENER_TYPE: &str = "DNS over HTTPS";
            let ssl_config = &bind_addr_config.ssl_config;

            let server_cert_resolver = create_cert_resolver(
                ssl_config,
                certificate_file,
                certificate_key_file,
                key_passphrase,
                cfg.bind_cert_generate,
                server_name_san.as_deref(),
                &cert_dir,
                cert_root_key_path,
                Some(cert_append_san.as_str()),
                cert_validity_days,
                LISTENER_TYPE,
            )?;

            let listener = bind_to(
                setup_tcp_socket,
                bind_addr_config.sock_addr(),
                bind_addr_config.device(),
                LISTENER_TYPE,
            )?;

            let app = app.clone();

            // 🔐 编号 66：原来取第一个 H3 监听的端口，与地址族无关。
            // 同时配 IPv4 与 IPv6 的 H3 监听时，IPv6 客户端会拿到 IPv4 的端口，HTTP/3 升级失败。
            // 改为优先匹配同地址族的 H3 监听；没有同族的再退回任意一个（保持原行为，不因缺配置而不发 Alt-Svc）。
            let want_v6 = bind_addr_config.sock_addr().is_ipv6();
            let h3_candidates: Vec<(bool, u16)> = cfg
                .binds()
                .iter()
                .filter_map(|c| match c {
                    BindAddrConfig::H3(h3) => Some((h3.sock_addr().is_ipv6(), h3.port())),
                    _ => None,
                })
                .collect();
            let h3_port = pick_h3_port(&h3_candidates, want_v6);
            https::serve(
                app,
                listener,
                dns_handle,
                !bind_addr_config.opts.no_api(),
                server_cert_resolver,
                h3_port,
                first_packet_timeout,
                connection_ttl,
            )?
        }
        #[cfg(feature = "dns-over-h3")]
        BindAddrConfig::H3(bind_addr_config) => {
            const LISTENER_TYPE: &str = "DNS over H3";
            let ssl_config = &bind_addr_config.ssl_config;

            let server_cert_resolver = create_cert_resolver(
                ssl_config,
                certificate_file,
                certificate_key_file,
                key_passphrase,
                cfg.bind_cert_generate,
                server_name_san.as_deref(),
                &cert_dir,
                cert_root_key_path,
                Some(cert_append_san.as_str()),
                cert_validity_days,
                LISTENER_TYPE,
            )?;

            let listener = bind_to(
                setup_udp_socket,
                bind_addr_config.sock_addr(),
                bind_addr_config.device(),
                LISTENER_TYPE,
            )?;

            let app = app.clone();
            h3::serve(
                app,
                listener,
                dns_handle,
                !bind_addr_config.opts.no_api(),
                server_cert_resolver,
            )?
        }
        #[cfg(feature = "dns-over-quic")]
        BindAddrConfig::Quic(bind_addr_config) => {
            const LISTENER_TYPE: &str = "DNS over QUIC";
            let ssl_config = &bind_addr_config.ssl_config;

            let server_cert_resolver = create_cert_resolver(
                ssl_config,
                certificate_file,
                certificate_key_file,
                key_passphrase,
                cfg.bind_cert_generate,
                server_name_san.as_deref(),
                &cert_dir,
                cert_root_key_path,
                Some(cert_append_san.as_str()),
                cert_validity_days,
                LISTENER_TYPE,
            )?;

            let listener = bind_to(
                setup_udp_socket,
                bind_addr_config.sock_addr(),
                bind_addr_config.device(),
                LISTENER_TYPE,
            )?;

            quic::serve(
                listener,
                dns_handle,
                Duration::from_secs(idle_time),
                server_cert_resolver,
                ssl_config.server_name.clone(),
                first_packet_timeout,
            )?
        }
        #[cfg(not(feature = "dns-over-tls"))]
        BindAddrConfig::Tls(_) => {
            warn!("Bind DoT not enabled")
        }
        #[cfg(not(feature = "dns-over-https"))]
        BindAddrConfig::Https(_) => {
            warn!("Bind DoH not enabled")
        }
        #[cfg(not(feature = "dns-over-h3"))]
        BindAddrConfig::H3(_) => {
            warn!("Bind DoH3 not enabled")
        }
        #[cfg(not(feature = "dns-over-quic"))]
        BindAddrConfig::Quic(_) => {
            warn!("Bind DoQ not enabled")
        }
    };

    Ok(ServerHandle(token))
}

pub struct ServerHandle(CancellationToken);

impl ServerHandle {
    pub async fn shutdown(self) {
        self.0.cancel()
    }
}

impl From<CancellationToken> for ServerHandle {
    fn from(value: CancellationToken) -> Self {
        Self(value)
    }
}

#[derive(Debug, Clone)]
pub struct DnsHandle {
    // 🌟 修复 1：使用有界发送器，拒绝无底洞
    sender: mpsc::Sender<IncomingDnsMessage>,
    opts: ServerOpts,
}

pub type IncomingDnsMessage = (SerialMessage, ServerOpts, oneshot::Sender<SerialMessage>);

// 🌟 修复 2：使用有界接收器
pub type IncomingDnsRequest = mpsc::Receiver<IncomingDnsMessage>;

impl DnsHandle {
    pub fn new() -> (IncomingDnsRequest, Self) {
        // 🌟 修复 3：最高缓冲 20000 个待处理请求（约占用 10MB 内存），超出直接丢包，抗死 DDoS！
        let (tx, rx) = mpsc::channel(20000);
        (
            rx,
            Self {
                sender: tx,
                opts: Default::default(),
            },
        )
    }

    pub async fn send<T: Into<SerialMessage>>(&self, message: T) -> SerialMessage {
        let message = message.into();
        let addr = message.addr();
        let protocol = message.protocol();
        let (tx, rx) = oneshot::channel();

        // 🔐 A4：报文马上会被移动进队列，所以**先**把"万一请求被丢弃，也要回一个能对上号的应答"
        // 所需的素材（原始 ID + 问题段）抽出来。UDP 不需要（外层是沉默丢弃，不做应答），
        // 也正好让最常见的 UDP 路径不为此多付一次解析。
        let refusal_material = if protocol == crate::libdns::Protocol::Udp {
            None
        } else {
            crate::app::response_material(&message)
        };

        // 🌟 修复 4：使用 try_send。如果队列满了，触发 Load Shedding (系统降载)
        if let Err(err) = self.sender.try_send((message, self.opts.clone(), tx)) {
            let message = match err {
                tokio::sync::mpsc::error::TrySendError::Full((msg, _, _)) => msg,
                tokio::sync::mpsc::error::TrySendError::Closed((msg, _, _)) => msg,
            };
            crate::log::trace!(
                "System overloaded or closed, dropped DNS request from {}",
                addr
            );

            if protocol == crate::libdns::Protocol::Udp {
                // 🌟 核心修复 1：在 UDP 协议下，遇到超载直接生成空字节包！
                // 这将通知外层 Socket 触发沉默丢包（Silent Drop），彻底防止沦为 DDoS 反射放大器！
                return SerialMessage::binary(vec![], addr, protocol);
            } else {
                // TCP / TLS / QUIC 等面向连接的协议，依然老老实实返回 Refused 以优雅关闭流
                let mut response_message = DnsRequest::try_from(message)
                    .map(|req| req.to_response())
                    .unwrap_or_else(|_| Message::query().to_response());
                response_message.set_response_code(ResponseCode::Refused);
                return SerialMessage::raw(response_message, addr, protocol);
            }
        }

        match rx.await {
            Ok(msg) => msg,
            Err(_) => {
                // 内部超时或因为某种原因被抛弃
                if protocol == crate::libdns::Protocol::Udp {
                    SerialMessage::binary(vec![], addr, protocol)
                } else {
                    match refusal_material {
                        // 🔐 A4：回带**原始 ID 与问题段** —— 客户端（dig / 内嵌 hickory 等按 ID 配对的实现）
                        // 才认得出这是给它的应答；以前那条 ID 随机的 Refused 会被直接丢掉，用户看到的仍是超时。
                        Some((header, queries, _, _)) => {
                            let mut response_header = Header::response_from_request(&header);
                            response_header.set_response_code(ResponseCode::Refused);
                            let mut response_message = Message::query().to_response();
                            response_message.set_header(response_header);
                            for query in queries {
                                response_message.add_query(query);
                            }
                            SerialMessage::raw(response_message, addr, protocol)
                        }
                        // 连报文头都解析不出来：只能回一条不带 ID 的（客户端会忽略它，但至少不悬挂）
                        None => {
                            let mut response_message = Message::query().to_response();
                            response_message.set_response_code(ResponseCode::Refused);
                            SerialMessage::raw(response_message, addr, protocol)
                        }
                    }
                }
            }
        }
    }

    pub fn with_new_opt(&self, opts: ServerOpts) -> Self {
        Self {
            sender: self.sender.clone(),
            opts,
        }
    }
}

/// Reap finished tasks from a `JoinSet`, without awaiting or blocking.
pub fn reap_tasks(join_set: &mut JoinSet<()>) {
    while FutureExt::now_or_never(join_set.join_next())
        .flatten()
        .is_some()
    {}
}

/// Checks if the IP address is safe for returning messages
///
/// Examples of unsafe addresses are any with a port of `0`
///
/// # Returns
///
/// Error if the address should not be used for returned requests
fn sanitize_src_address(src: SocketAddr) -> Result<(), String> {
    // currently checks that the src address aren't either the undefined IPv4 or IPv6 address, and not port 0.
    if src.port() == 0 {
        return Err(format!("cannot respond to src on port 0: {src}"));
    }

    fn verify_v4(src: Ipv4Addr) -> Result<(), String> {
        if src.is_unspecified() {
            return Err(format!("cannot respond to unspecified v4 addr: {src}"));
        }

        if src.is_broadcast() {
            return Err(format!("cannot respond to broadcast v4 addr: {src}"));
        }

        // 🔐 问题 13-⑤：排除**组播**来源。
        //
        // 这里校验的是"这个来源地址能不能作为**应答目标**"（函数名与文档都写的是
        // `safe for returning messages`）。而组播地址（224.0.0.0/4）**不是单播应答目标** ——
        // 把 DNS 应答发给一个组播组，在协议上是无意义的，只可能来自伪造源地址的包
        // （正常网络栈不会把目标为组播的 UDP 包投递给本机的单播 socket）。
        //
        // ⚠️ **刻意不加 `is_link_local()`**：链路本地地址（169.254.0.0/16）在现实中
        // **确有合法用途**（直连设备、部分容器/虚拟网络用它做客户端），拦掉会让那些环境
        // 直接不可用。而组播没有任何合法用途 —— 所以只加这一项，**误伤为零**。
        if src.is_multicast() {
            return Err(format!("cannot respond to multicast v4 addr: {src}"));
        }

        // TODO: add check for is_reserved when that stabilizes

        Ok(())
    }

    fn verify_v6(src: Ipv6Addr) -> Result<(), String> {
        if src.is_unspecified() {
            return Err(format!("cannot respond to unspecified v6 addr: {src}"));
        }

        // 🔐 问题 13-⑤：同上 —— 排除 IPv6 组播（ff00::/8）。
        // 与 v4 一致，**不**排除链路本地（fe80::/10）：IPv6 链路本地组网是常见且合法的场景。
        if src.is_multicast() {
            return Err(format!("cannot respond to multicast v6 addr: {src}"));
        }

        Ok(())
    }

    // currently checks that the src address aren't either the undefined IPv4 or IPv6 address, and not port 0.
    match src.ip() {
        IpAddr::V4(v4) => verify_v4(v4),
        IpAddr::V6(v6) => verify_v6(v6),
    }
}

#[cfg(test)]
mod stream_error_backoff_tests {
    use super::*;

    /// 🔐 问题 13-⑤：来源校验必须**只多拦组播**，绝不能误伤合法客户端。
    ///
    /// 这条测试是"成对"的：既验证组播被拦，也验证**常见的合法来源全部放行** ——
    /// 后者同样重要，因为拦得过宽会让真实用户连不上（而那种故障很难归因）。
    #[test]
    fn source_check_rejects_multicast_but_keeps_legitimate_clients() {
        let port = 53u16;
        // ⚠️ IPv6 必须带方括号 —— 直接 `format!("{ip}:{port}")` 会得到
        // `ff02::1:53` 这种非法写法（`::` 与端口冲突），解析直接失败。
        // 第一版就是这么写的，测试当场报 AddrParseError。
        let sock = |s: &str| -> SocketAddr {
            let host = if s.contains(':') {
                format!("[{s}]")
            } else {
                s.to_string()
            };
            format!("{host}:{port}").parse().unwrap()
        };

        // ① 应当被拦：组播（v4 224.0.0.0/4、v6 ff00::/8）
        for bad in ["224.0.0.1", "239.1.2.3", "ff02::1", "ff05::fb"] {
            assert!(
                sanitize_src_address(sock(bad)).is_err(),
                "{bad} 是组播地址，不该被当作应答目标"
            );
        }

        // ② 原本就拦的：未指定地址、广播、端口 0
        assert!(sanitize_src_address(sock("0.0.0.0")).is_err());
        assert!(sanitize_src_address(sock("::")).is_err());
        assert!(sanitize_src_address(sock("255.255.255.255")).is_err());
        assert!(sanitize_src_address("192.0.2.1:0".parse().unwrap()).is_err());

        // ③ **绝不能误伤**：这些都必须放行
        for good in [
            "192.0.2.1",     // 普通公网/内网地址
            "10.0.0.5",      // 私网
            "127.0.0.1",     // 回环（本机客户端）
            "169.254.10.20", // ⚠️ 链路本地 v4 —— **刻意放行**：直连设备/容器会用
            "2001:db8::1",   // 普通 v6
            "::1",           // 回环 v6
            "fe80::1",       // ⚠️ 链路本地 v6 —— **刻意放行**：链路本地组网是合法场景
        ] {
            assert!(
                sanitize_src_address(sock(good)).is_ok(),
                "{good} 是合法客户端来源，不该被拦（拦了会让真实环境不可用）"
            );
        }
    }

    /// 🔐 P2：持续性错误（网卡消失、fd 耗尽）不能让循环 100% CPU 空转。
    #[test]
    fn backoff_grows_then_caps() {
        assert_eq!(error_backoff_delay(0).as_millis(), 5, "0 次也不能 panic");
        assert_eq!(error_backoff_delay(1).as_millis(), 5);
        assert_eq!(error_backoff_delay(2).as_millis(), 10);
        assert_eq!(error_backoff_delay(3).as_millis(), 20);
        assert_eq!(error_backoff_delay(8).as_millis(), 640);
        assert_eq!(error_backoff_delay(9).as_millis(), 1000);
        // 封顶 1 秒，且再涨也不超过（保证错误消失后能很快恢复正常）
        assert_eq!(error_backoff_delay(10).as_millis(), 1000);
        assert_eq!(error_backoff_delay(u32::MAX).as_millis(), 1000);
    }

    /// 日志降频：前 3 次逐条打，之后每 100 次一条。
    #[test]
    fn error_log_is_throttled() {
        assert!(should_log_stream_error(1));
        assert!(should_log_stream_error(2));
        assert!(should_log_stream_error(3));
        assert!(!should_log_stream_error(4));
        assert!(!should_log_stream_error(99));
        assert!(should_log_stream_error(100));
        assert!(!should_log_stream_error(101));
    }
}

/// 收包错误是不是"这条报文本身超过了我们的接收缓冲"（单包可恢复，不代表 socket 出了故障）。
///
/// 为什么要单独识别：这类错误每次**消费掉一条报文**，收包循环不会空转 —— 拿它走"持续性故障"
/// 的指数退避，等于让一条 16 KB 的攻击包换来最多 1 秒的处理停顿（A5）。
pub(crate) fn is_oversized_datagram(e: &std::io::Error) -> bool {
    // Windows: WSAEMSGSIZE(10040)；Linux: EMSGSIZE(90)；macOS/BSD: EMSGSIZE(40)
    const WSAEMSGSIZE: i32 = 10040;

    match e.raw_os_error() {
        Some(code) if code == WSAEMSGSIZE => true,
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some(code) if code == 90 => true,
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        Some(code) if code == 40 => true,
        _ => false,
    }
}

#[cfg(test)]
mod oversized_datagram_tests {
    use super::is_oversized_datagram;

    /// 🔐 A5：只有"报文过大"这一类错误走"不退避"的通道，其它错误仍按持续性故障处理。
    #[test]
    fn only_message_too_long_is_classified() {
        assert!(
            is_oversized_datagram(&std::io::Error::from_raw_os_error(10040)),
            "WSAEMSGSIZE(10040) 必须被识别为报文过大"
        );
        assert!(!is_oversized_datagram(&std::io::Error::from_raw_os_error(
            0
        )));
        assert!(!is_oversized_datagram(&std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "test"
        )));
    }
}

#[cfg(test)]
mod connection_ttl_tests {
    use super::connection_ttl_for;
    use std::time::Duration;

    #[test]
    fn connection_ttl_scales_with_tcp_idle_time() {
        assert_eq!(connection_ttl_for(120), Some(Duration::from_secs(600)));
        assert_eq!(connection_ttl_for(2), Some(Duration::from_secs(10)));
    }

    #[test]
    fn zero_idle_time_means_no_cap() {
        assert_eq!(connection_ttl_for(0), None);
    }

    #[test]
    fn huge_idle_time_saturates_instead_of_panicking() {
        // saturating_mul 保证不会在 debug 构建下 panic
        assert!(connection_ttl_for(u64::MAX).is_some());
    }
}

#[cfg(all(test, feature = "dns-over-https"))]
mod alt_svc_h3_port_tests {
    use super::pick_h3_port;

    #[test]
    fn h3_port_prefers_the_matching_address_family() {
        let both = [(false, 8443u16), (true, 9443u16)];
        assert_eq!(pick_h3_port(&both, false), Some(8443));
        assert_eq!(pick_h3_port(&both, true), Some(9443));

        let only_v4 = [(false, 8443u16)];
        assert_eq!(
            pick_h3_port(&only_v4, true),
            Some(8443),
            "没有同族时退回任意一个"
        );

        assert_eq!(pick_h3_port(&[], true), None);
    }
}

#[cfg(test)]
mod cert_config_tests {
    use crate::cert_gen::should_generate;

    /// 🔐 编号 41：只配了证书、没配私钥时，必须报错而不是悄悄换成自签证书。
    /// 🔐 编号 4：直接验证两处共用的 `should_generate`（auto = None）。
    #[test]
    fn half_configured_certificate_is_not_treated_as_both_missing() {
        // 只配证书
        assert!(
            !should_generate(true, false, None),
            "只配了一半不能自动生成"
        );

        // 只配私钥
        assert!(
            !should_generate(false, true, None),
            "只配了一半不能自动生成"
        );

        // 都没配
        assert!(
            should_generate(false, false, None),
            "两者都缺失时才应自动生成"
        );

        // 都配了
        assert!(
            !should_generate(true, true, None),
            "两者都齐备时不应自动生成"
        );
    }
}
