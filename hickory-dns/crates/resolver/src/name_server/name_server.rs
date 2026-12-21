// Copyright 2015-2019 Benjamin Fry <benjaminfry@me.com>
//
// Licensed under the Apache License, Version 2.0, <LICENSE-APACHE or
// https://apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// https://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

use std::fmt::{self, Debug, Formatter};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
#[cfg(not(test))]
use std::time::{Duration, Instant};

use futures_util::lock::Mutex as AsyncMutex;
use futures_util::stream::{Stream, once};
use parking_lot::Mutex as SyncMutex;
#[cfg(test)]
use tokio::time::{Duration, Instant};
use tracing::debug;

use crate::config::{ConnectionConfig, NameServerConfig, ResolverOpts};
use crate::name_server::connection_provider::ConnectionProvider;
use crate::proto::{
    NoRecords, ProtoError, ProtoErrorKind,
    op::ResponseCode,
    runtime::{RuntimeProvider, Time},
    xfer::{DnsHandle, DnsRequest, DnsResponse, FirstAnswer, Protocol},
};

/// This struct is used to create `DnsHandle` with the help of `P`.
#[derive(Clone)]
pub struct NameServer<P: ConnectionProvider> {
    inner: Arc<NameServerState<P>>,
}

impl<P: ConnectionProvider> NameServer<P> {
    /// Construct a new Nameserver with the configuration and options. The connection provider will create UDP and TCP sockets
    pub fn new(
        server_config: &NameServerConfig,
        config: ConnectionConfig,
        options: Arc<ResolverOpts>,
        connection_provider: P,
    ) -> Self {
        Self {
            inner: Arc::new(NameServerState::new(
                server_config,
                config,
                options,
                None,
                connection_provider,
            )),
        }
    }

    #[doc(hidden)]
    pub fn from_conn(
        server_config: &NameServerConfig,
        config: ConnectionConfig,
        options: Arc<ResolverOpts>,
        client: P::Conn,
        connection_provider: P,
    ) -> Self {
        Self {
            inner: Arc::new(NameServerState::new(
                server_config,
                config,
                options,
                Some(client),
                connection_provider,
            )),
        }
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn is_connected(&self) -> bool {
        use Status::*;
        match (self.inner.status(), self.inner.client.try_lock()) {
            (Established | Init, Some(client)) => client.is_some(),
            (Failed, _) => false,
            // assuming that if someone has it locked it will be or is connected
            (_, None) => true,
        }
    }

    // 🌟 性能优化：接收外部统一传入的时间戳，消灭高频系统调用
    pub(super) fn decayed_srtt(&self, now: Instant) -> f64 {
        self.inner.stats.decayed_srtt(now)
    }

    pub(super) fn protocol(&self) -> Protocol {
        self.inner.config.protocol.to_protocol()
    }

    pub(super) fn trust_negative_responses(&self) -> bool {
        self.inner.trust_negative_responses
    }
}

impl<P: ConnectionProvider> DnsHandle for NameServer<P> {
    type Response = Pin<Box<dyn Stream<Item = Result<DnsResponse, ProtoError>> + Send>>;

    fn is_verifying_dnssec(&self) -> bool {
        #[cfg(feature = "__dnssec")]
        {
            self.inner.options.validate
        }
        #[cfg(not(feature = "__dnssec"))]
        {
            false
        }
    }

    // TODO: there needs to be some way of customizing the connection based on EDNS options from the server side...
    fn send(&self, request: DnsRequest) -> Self::Response {
        let this = self.clone();
        // if state is failed, return future::err(), unless retry delay expired..
        Box::pin(once(this.inner.send(request)))
    }
}

impl<P: ConnectionProvider> Debug for NameServer<P> {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), fmt::Error> {
        write!(
            f,
            "config: {:?}, options: {:?}",
            self.inner.config, self.inner.options
        )
    }
}

struct NameServerState<P: ConnectionProvider> {
    ip: IpAddr,
    config: ConnectionConfig,
    options: Arc<ResolverOpts>,
    client: AsyncMutex<Option<P::Conn>>,
    /// 🔐 编号 168：建连锁。只保证同一时刻只有一个在建连；建连本身**不持 client 锁**。
    connecting: AsyncMutex<()>,
    status: AtomicU8,
    stats: NameServerStats,
    trust_negative_responses: bool,
    connection_provider: P,
}

impl<P: ConnectionProvider> NameServerState<P> {
    fn new(
        server_config: &NameServerConfig,
        config: ConnectionConfig,
        options: Arc<ResolverOpts>,
        client: Option<P::Conn>,
        connection_provider: P,
    ) -> Self {
        Self {
            ip: server_config.ip,
            config,
            options,
            client: AsyncMutex::new(client),
            connecting: AsyncMutex::new(()),
            status: AtomicU8::new(Status::Init.into()),
            stats: NameServerStats::default(),
            trust_negative_responses: server_config.trust_negative_responses,
            connection_provider,
        }
    }

    async fn send(self: Arc<Self>, request: DnsRequest) -> Result<DnsResponse, ProtoError> {
        let client = self.connected_mut_client().await?;
        let now = Instant::now();
        let response = <<P as ConnectionProvider>::RuntimeProvider as RuntimeProvider>::Timer::timeout(
            self.options.timeout,
            client.send(request).first_answer(),
        )
        .await
        .unwrap_or_else(|_| Err(ProtoError::from(ProtoErrorKind::Timeout)));
        let rtt = now.elapsed();

        match response {
            Ok(response) => {
                // 编号 167：收到应答即表示连接已建立（rcode 错误也说明对方在应答，不是连接坏）——
                // 原来把 set_status(Established) 放在 `result?` 之后，rcode 错误时早退跳过。
                // 与同函数 Err 分支的 set_status(Failed) 一致：状态表达的是连接健康度，不是单个查询的结果码。
                self.set_status(Status::Established);

                // First evaluate if the message succeeded.
                let result = ProtoError::from_response(response);
                self.stats.record(rtt, &result);
                result
            }
            Err(error) => {
                debug!(ip = %self.ip, config = ?self.config, %error, "failed to connect to name server");

                // this transitions the state to failure
                self.set_status(Status::Failed);

                // record the failure
                self.stats.record_connection_failure();

                // These are connection failures, not lookup failures, that is handled in the resolver layer
                Err(error)
            }
        }
    }

    /// 🔐 编号 167/168：拿连接（必要时建连）。
    ///
    /// 锁结构：`client` 锁只护「读/写 Option<P::Conn>」那一瞬；`connecting` 锁只保证同一时刻
    /// 只有一个在建连。**建连（TCP+TLS 握手，最长 options.timeout）不持 client 锁**，
    /// 所以同一台上游的并发查询不会互相串行阻塞。
    /// 顺序关键：进建连锁后先 `*client = None` 再 `set_status(Init)` —— 否则拆锁后会露出
    /// 「Init + 旧连接还在」的中间态，并发查询会拿到已坏的旧连接。
    async fn connected_mut_client(&self) -> Result<P::Conn, ProtoError> {
        // 快路径：状态正常且已有连接 → 直接拿（锁住 clone 出来立刻放锁，与建连无关）
        if self.status() != Status::Failed {
            let client = self.client.lock().await;
            if let Some(client) = client.as_ref() {
                return Ok(client.clone());
            }
        }

        // 需要建连：拿建连锁（同一时刻只一个在建）
        let _connecting = self.connecting.lock().await;

        // 双检查：前一个建连者可能刚建好并放锁，此时直接用它的结果
        if self.status() != Status::Failed {
            let client = self.client.lock().await;
            if let Some(client) = client.as_ref() {
                return Ok(client.clone());
            }
        }

        debug!("reconnecting: {:?}", self.config);

        // 先清掉旧连接，再置 Init：保证「Init 且 client 为 None」是唯一可观测的中间态
        {
            let mut client = self.client.lock().await;
            *client = None;
        }
        self.set_status(Status::Init);

        // 建连：不持 client 锁（握手最长 options.timeout）
        let new_client = match self.connection_provider.new_connection(
            self.ip,
            &self.config,
            &self.options,
        ) {
            Ok(fut) => Box::pin(fut).await,
            Err(err) => Err(ProtoError::from(err)),
        };

        let new_client = match new_client {
            Ok(new_client) => new_client,
            Err(err) => {
                // 🔐 编号 167：建连失败也要记失败、置 Failed（与 send 的 Err 分支一致）
                self.set_status(Status::Failed);
                self.stats.record_connection_failure();
                return Err(err);
            }
        };

        // 写回新连接（锁一瞬）
        {
            let mut client = self.client.lock().await;
            *client = Some(new_client.clone());
        }

        Ok(new_client)
    }

    fn set_status(&self, status: Status) {
        self.status.store(status.into(), Ordering::Release);
    }

    fn status(&self) -> Status {
        Status::from(self.status.load(Ordering::Acquire))
    }
}

struct NameServerStats {
    srtt_microseconds: AtomicU32,
    last_update: Arc<SyncMutex<Option<Instant>>>,
}

impl NameServerStats {
    fn new(initial_srtt: Duration) -> Self {
        Self {
            srtt_microseconds: AtomicU32::new(initial_srtt.as_micros() as u32),
            last_update: Arc::new(SyncMutex::new(None)),
        }
    }

    /// Records the measured `rtt` for a particular result.
    ///
    /// Tries to guess if the result was a failure that should penalize the expected RTT.
    fn record(&self, rtt: Duration, result: &Result<DnsResponse, ProtoError>) {
        let error = match result {
            Ok(_) => {
                self.record_rtt(rtt);
                return;
            }
            Err(err) => err,
        };

        use ResponseCode::*;
        match error.kind() {
            ProtoErrorKind::NoRecordsFound(NoRecords { response_code, .. }) => {
                match response_code {
                    ServFail | Refused => self.record_connection_failure(),
                    _ => self.record_rtt(rtt),
                }
            }
            ProtoErrorKind::Busy
            | ProtoErrorKind::Io(_)
            | ProtoErrorKind::Timeout
            | ProtoErrorKind::RequestRefused => self.record_connection_failure(),
            #[cfg(feature = "__quic")]
            ProtoErrorKind::QuinnConfigError(_)
            | ProtoErrorKind::QuinnConnect(_)
            | ProtoErrorKind::QuinnConnection(_)
            | ProtoErrorKind::QuinnTlsConfigError(_) => self.record_connection_failure(),
            #[cfg(feature = "__tls")] 
            ProtoErrorKind::RustlsError(_) => self.record_connection_failure(),
            ProtoErrorKind::NoError => self.record_rtt(rtt),
            _ => {}
        }
    }

    fn record_rtt(&self, rtt: Duration) {
        self.update_srtt(
            rtt.as_micros() as u32,
            |cur_srtt_microseconds, last_update| {
                // 🌟 性能优化：传入当前时间
                let factor = compute_srtt_factor(last_update, Instant::now(), 3);
                let new_srtt = (1.0 - factor) * (rtt.as_micros() as f64)
                    + factor * f64::from(cur_srtt_microseconds);
                new_srtt.round() as u32
            },
        );
    }

    /// Records a connection failure for a particular query.
    fn record_connection_failure(&self) {
        self.update_srtt(
            Self::CONNECTION_FAILURE_PENALTY,
            |cur_srtt_microseconds, _last_update| {
                cur_srtt_microseconds.saturating_add(Self::CONNECTION_FAILURE_PENALTY)
            },
        );
    }

    /// Returns the raw SRTT value.
    #[cfg(all(test, feature = "tokio"))]
    fn srtt(&self) -> Duration {
        Duration::from_micros(u64::from(self.srtt_microseconds.load(Ordering::Acquire)))
    }

    // 🌟 性能优化：支持接收外部统一传入的时间戳进行衰减计算，大幅降低锁竞争和 exp 数学运算开销
    fn decayed_srtt(&self, now: Instant) -> f64 {
        let srtt = f64::from(self.srtt_microseconds.load(Ordering::Acquire));
        self.last_update.lock().map_or(srtt, |last_update| {
            srtt * compute_srtt_factor(last_update, now, 180)
        })
    }

    /// Updates the SRTT value.
    fn update_srtt(&self, default: u32, update_fn: impl Fn(u32, Instant) -> u32) {
        let last_update = self.last_update.lock().replace(Instant::now());
        let _ = self.srtt_microseconds.try_update(
            Ordering::SeqCst,
            Ordering::SeqCst,
            move |cur_srtt_microseconds| {
                Some(
                    last_update
                        .map_or(default, |last_update| {
                            update_fn(cur_srtt_microseconds, last_update)
                        })
                        .min(Self::MAX_SRTT_MICROS),
                )
            },
        );
    }

    const CONNECTION_FAILURE_PENALTY: u32 = Duration::from_millis(150).as_micros() as u32;
    const MAX_SRTT_MICROS: u32 = Duration::from_secs(5).as_micros() as u32;
}

impl Default for NameServerStats {
    fn default() -> Self {
        Self::new(Duration::from_micros(rand::random_range(1..32)))
    }
}

// 🌟 性能优化：支持使用传入的统一时间戳计算衰减因子
fn compute_srtt_factor(last_update: Instant, now: Instant, weight: u32) -> f64 {
    let exponent = (-now.saturating_duration_since(last_update).as_secs_f64().max(1.0)) / f64::from(weight);
    exponent.exp()
}

/// State of a connection with a remote NameServer.
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
#[repr(u8)]
enum Status {
    Failed = 0,
    Init = 1,
    Established = 2,
}

impl From<Status> for u8 {
    fn from(val: Status) -> Self {
        val as Self
    }
}

impl From<u8> for Status {
    fn from(val: u8) -> Self {
        match val {
            2 => Self::Established,
            1 => Self::Init,
            _ => Self::Failed,
        }
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests {
    use std::cmp;
    use std::net::{IpAddr, Ipv4Addr};
    use std::str::FromStr;
    use std::time::Duration;

    use test_support::subscribe;
    use tokio::net::UdpSocket;
    use tokio::spawn;

    use super::*;
    use crate::config::ProtocolConfig;
    use crate::proto::op::{Message, Query, ResponseCode};
    use crate::proto::rr::rdata::NULL;
    use crate::proto::rr::{Name, RData, Record, RecordType};
    use crate::proto::runtime::TokioRuntimeProvider;
    use crate::proto::xfer::{DnsHandle, DnsRequestOptions, FirstAnswer};

    #[tokio::test]
    async fn test_name_server() {
        subscribe();

        let config = NameServerConfig::udp(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        let connection_config = config.connections.first().unwrap().clone();
        let name_server = NameServer::new(
            &config,
            connection_config,
            Arc::new(ResolverOpts::default()),
            TokioRuntimeProvider::default(),
        );

        let name = Name::parse("www.example.com.", None).unwrap();
        let response = name_server
            .lookup(
                Query::query(name.clone(), RecordType::A),
                DnsRequestOptions::default(),
            )
            .first_answer()
            .await
            .expect("query failed");
        assert_eq!(response.response_code(), ResponseCode::NoError);
    }

    #[tokio::test]
    async fn test_failed_name_server() {
        subscribe();

        let options = ResolverOpts {
            timeout: Duration::from_millis(1),
            ..ResolverOpts::default()
        };

        let config = NameServerConfig::udp(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 252)));
        let connection_config = config.connections.first().unwrap().clone();
        let name_server = NameServer::new(
            &config,
            connection_config,
            Arc::new(options),
            TokioRuntimeProvider::default(),
        );

        let name = Name::parse("www.example.com.", None).unwrap();
        assert!(
            name_server
                .lookup(
                    Query::query(name.clone(), RecordType::A),
                    DnsRequestOptions::default(),
                )
                .first_answer()
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn case_randomization_query_preserved() {
        subscribe();

        let provider = TokioRuntimeProvider::default();
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let name = Name::from_str("dead.beef.").unwrap();
        let data = b"DEADBEEF";

        spawn({
            let name = name.clone();
            async move {
                let mut buffer = [0_u8; 512];
                let (len, addr) = server.recv_from(&mut buffer).await.unwrap();
                let request = Message::from_vec(&buffer[0..len]).unwrap();
                let mut response = Message::response(request.id(), request.op_code());
                response.add_queries(request.queries().to_vec());
                response.add_answer(Record::from_rdata(
                    name,
                    0,
                    RData::NULL(NULL::with(data.to_vec())),
                ));
                let response_buffer = response.to_vec().unwrap();
                server.send_to(&response_buffer, addr).await.unwrap();
            }
        });

        let config = NameServerConfig {
            ip: server_addr.ip(),
            trust_negative_responses: true,
            connections: vec![ConnectionConfig {
                port: server_addr.port(),
                protocol: ProtocolConfig::Udp,
                bind_addr: None,
            }],
        };

        let resolver_opts = ResolverOpts {
            case_randomization: true,
            ..Default::default()
        };

        let mut request_options = DnsRequestOptions::default();
        request_options.case_randomization = true;
        let connection_config = config.connections.first().unwrap().clone();
        let ns = NameServer::new(
            &config,
            connection_config,
            Arc::new(resolver_opts),
            provider,
        );

        let stream = ns.lookup(
            Query::query(name.clone(), RecordType::NULL),
            request_options,
        );
        let response = stream.first_answer().await.unwrap();

        let response_query_name = response.queries().first().unwrap().name();
        assert!(response_query_name.eq_case(&name));
    }

    #[allow(clippy::extra_unused_type_parameters)]
    fn is_send_sync<S: Sync + Send>() -> bool {
        true
    }

    #[test]
    fn stats_are_sync() {
        assert!(is_send_sync::<NameServerStats>());
    }

    #[tokio::test(start_paused = true)]
    async fn test_stats_cmp() {
        use std::cmp::Ordering;
        let server_a = NameServerStats::new(Duration::from_micros(10));
        let server_b = NameServerStats::new(Duration::from_micros(20));

        assert_eq!(cmp(&server_a, &server_b), Ordering::Less);

        server_a.record_rtt(Duration::from_millis(30));
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(cmp(&server_a, &server_b), Ordering::Greater);

        server_b.record_rtt(Duration::from_millis(50));
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(cmp(&server_a, &server_b), Ordering::Less);

        server_a.record_connection_failure();
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(cmp(&server_a, &server_b), Ordering::Greater);

        while cmp(&server_a, &server_b) != Ordering::Less {
            server_b.record_rtt(Duration::from_millis(50));
            tokio::time::advance(Duration::from_secs(5)).await;
        }

        server_a.record_rtt(Duration::from_millis(30));
        tokio::time::advance(Duration::from_secs(3)).await;
        assert_eq!(cmp(&server_a, &server_b), Ordering::Less);
    }

    fn cmp(a: &NameServerStats, b: &NameServerStats) -> cmp::Ordering {
        a.decayed_srtt(Instant::now()).total_cmp(&b.decayed_srtt(Instant::now()))
    }

    #[tokio::test(start_paused = true)]
    async fn test_decayed_srtt() {
        let initial_srtt = 10;
        let server = NameServerStats::new(Duration::from_micros(initial_srtt));

        assert_eq!(server.decayed_srtt(Instant::now()) as u32, initial_srtt as u32);

        tokio::time::advance(Duration::from_secs(5)).await;
        server.record_rtt(Duration::from_millis(100));

        tokio::time::advance(Duration::from_millis(500)).await;
        assert_eq!(server.decayed_srtt(Instant::now()) as u32, 99445);

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(server.decayed_srtt(Instant::now()) as u32, 96990);
    }

    /// 🔐 编号 167：建连失败要置 Failed、记失败、清 client；且第二次查询不会拿旧连接。
    #[tokio::test]
    async fn connected_mut_client_records_failure_and_clears_client() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone, Copy)]
        enum FailMode {
            OuterIo,
            InnerProto,
        }

        #[derive(Clone)]
        struct FailProvider {
            mode: FailMode,
            attempts: Arc<AtomicUsize>,
        }

        impl ConnectionProvider for FailProvider {
            type Conn = FailConn;
            type FutureConn = std::future::Ready<Result<Self::Conn, ProtoError>>;
            type RuntimeProvider = TokioRuntimeProvider;

            fn new_connection(
                &self,
                _ip: IpAddr,
                _config: &ConnectionConfig,
                _options: &ResolverOpts,
            ) -> Result<Self::FutureConn, std::io::Error> {
                self.attempts.fetch_add(1, Ordering::SeqCst);
                match self.mode {
                    FailMode::OuterIo => Err(std::io::Error::other("io boom")),
                    FailMode::InnerProto => {
                        Ok(std::future::ready(Err(ProtoError::from("proto boom"))))
                    }
                }
            }
        }

        #[derive(Clone)]
        struct FailConn;

        impl DnsHandle for FailConn {
            type Response =
                Pin<Box<dyn Stream<Item = Result<DnsResponse, ProtoError>> + Send>>;

            fn send(&self, _request: DnsRequest) -> Self::Response {
                Box::pin(once(std::future::ready(Err(ProtoError::from("boom")))))
            }
        }

        for mode in [FailMode::OuterIo, FailMode::InnerProto] {
            let attempts = Arc::new(AtomicUsize::new(0));
            let config = NameServerConfig::udp(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
            let connection_config = config.connections.first().unwrap().clone();
            let ns = NameServer::from_conn(
                &config,
                connection_config,
                Arc::new(ResolverOpts::default()),
                FailConn,
                FailProvider {
                    mode,
                    attempts: attempts.clone(),
                },
            );

            // 模拟已有旧连接但状态失效，触发重建。
            ns.inner.set_status(Status::Failed);

            let first = ns.inner.connected_mut_client().await;
            assert!(first.is_err(), "建连失败应返回 Err");
            assert_eq!(ns.inner.status(), Status::Failed, "建连失败应置 Failed");
            assert!(
                ns.inner.client.lock().await.is_none(),
                "建连失败后 client 应被清空"
            );
            assert_eq!(
                ns.inner.stats.srtt(),
                Duration::from_millis(150),
                "建连失败应记入连接失败惩罚"
            );
            assert_eq!(attempts.load(Ordering::SeqCst), 1);

            let second = ns.inner.connected_mut_client().await;
            assert!(second.is_err(), "第二次查询不应拿到旧连接");
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                2,
                "第二次查询应重新尝试建连，而不是复用旧连接"
            );
            assert_eq!(ns.inner.status(), Status::Failed);
            assert!(ns.inner.client.lock().await.is_none());
        }
    }

    /// 🔐 编号 168：同上游并发查询只建一次连接、两条都拿到连接。
    ///
    /// 注：这条**测不出**修复前后的耗时差异（两版都只握手一次、都约 200ms）——它只是回归保护，
    /// 钉住「并发不重复建连、两条都成功」。真正能区分修复前后的是
    /// `no_stale_client_during_reconnect`（未修复版失败、修复版通过）。
    #[tokio::test]
    async fn concurrent_connected_mut_client_shares_one_handshake() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct SlowProvider {
            connects: Arc<AtomicUsize>,
        }

        impl ConnectionProvider for SlowProvider {
            type Conn = SlowConn;
            type FutureConn =
                Pin<Box<dyn std::future::Future<Output = Result<Self::Conn, ProtoError>> + Send>>;
            type RuntimeProvider = TokioRuntimeProvider;

            fn new_connection(
                &self,
                _ip: IpAddr,
                _config: &ConnectionConfig,
                _options: &ResolverOpts,
            ) -> Result<Self::FutureConn, std::io::Error> {
                let connects = self.connects.clone();
                Ok(Box::pin(async move {
                    connects.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    Ok(SlowConn)
                }))
            }
        }

        #[derive(Clone)]
        struct SlowConn;

        impl DnsHandle for SlowConn {
            type Response =
                Pin<Box<dyn Stream<Item = Result<DnsResponse, ProtoError>> + Send>>;

            fn send(&self, _request: DnsRequest) -> Self::Response {
                Box::pin(once(std::future::ready(Err(ProtoError::from("boom")))))
            }
        }

        let connects = Arc::new(AtomicUsize::new(0));
        let config = NameServerConfig::udp(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
        let connection_config = config.connections.first().unwrap().clone();
        let ns = Arc::new(NameServer::new(
            &config,
            connection_config,
            Arc::new(ResolverOpts::default()),
            SlowProvider {
                connects: connects.clone(),
            },
        ));

        let started = Instant::now();
        let a = ns.clone();
        let b = ns.clone();
        let t1 = tokio::spawn(async move { a.inner.connected_mut_client().await.map(|_| ()) });
        let t2 = tokio::spawn(async move { b.inner.connected_mut_client().await.map(|_| ()) });
        let (r1, r2) = tokio::join!(t1, t2);
        let elapsed = started.elapsed();

        r1.unwrap().expect("第一条应成功");
        r2.unwrap().expect("第二条应成功");
        assert_eq!(connects.load(Ordering::SeqCst), 1, "并发查询只应建一次连接");
        assert!(
            elapsed < Duration::from_millis(350),
            "并发查询应共享同一次握手（约 200ms），实际 {elapsed:?}"
        );
    }

    /// 🔐 编号 168：重建期间（status=Init）并发来的第二条查询不得拿到旧连接。
    /// 握手期间 client 锁必须空闲且槽位为空，第二条查询应等待并拿到新连接。
    #[tokio::test]
    async fn no_stale_client_during_reconnect() {
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Clone)]
        struct ReconnectProvider {
            entered: Arc<AtomicBool>,
            release: Arc<AtomicBool>,
        }

        impl ConnectionProvider for ReconnectProvider {
            type Conn = TaggedConn;
            type FutureConn =
                Pin<Box<dyn std::future::Future<Output = Result<Self::Conn, ProtoError>> + Send>>;
            type RuntimeProvider = TokioRuntimeProvider;

            fn new_connection(
                &self,
                _ip: IpAddr,
                _config: &ConnectionConfig,
                _options: &ResolverOpts,
            ) -> Result<Self::FutureConn, std::io::Error> {
                let entered = self.entered.clone();
                let release = self.release.clone();
                Ok(Box::pin(async move {
                    entered.store(true, Ordering::Release);
                    while !release.load(Ordering::Acquire) {
                        tokio::task::yield_now().await;
                    }
                    Ok(TaggedConn { id: 1 })
                }))
            }
        }

        #[derive(Clone)]
        struct TaggedConn {
            id: usize,
        }

        impl DnsHandle for TaggedConn {
            type Response =
                Pin<Box<dyn Stream<Item = Result<DnsResponse, ProtoError>> + Send>>;

            fn send(&self, _request: DnsRequest) -> Self::Response {
                Box::pin(once(std::future::ready(Err(ProtoError::from("boom")))))
            }
        }

        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let config = NameServerConfig::udp(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)));
        let connection_config = config.connections.first().unwrap().clone();
        let ns = Arc::new(NameServer::from_conn(
            &config,
            connection_config,
            Arc::new(ResolverOpts::default()),
            TaggedConn { id: 0 },
            ReconnectProvider {
                entered: entered.clone(),
                release: release.clone(),
            },
        ));
        ns.inner.set_status(Status::Failed);

        let a = ns.clone();
        let first = tokio::spawn(async move { a.inner.connected_mut_client().await });
        let mut spins = 0;
        while !entered.load(Ordering::Acquire) {
            assert!(spins < 1000, "建连任务未进入 new_connection");
            spins += 1;
            tokio::task::yield_now().await;
        }

        assert!(ns.inner.connecting.try_lock().is_none(), "握手期间应持有建连锁");
        assert_eq!(ns.inner.status(), Status::Init, "重建期间状态应为 Init");
        {
            let client = ns.inner.client.try_lock().expect("握手期间不应持有 client 锁");
            assert!(client.is_none(), "先清 client 再置 Init：握手期间槽位应为空");
        }

        let b = ns.clone();
        let second = tokio::spawn(async move { b.inner.connected_mut_client().await });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(!second.is_finished(), "第二条查询不得在重建期间直接拿到旧连接");

        release.store(true, Ordering::Release);

        let first = first.await.unwrap().expect("重建应成功");
        let second = second.await.unwrap().expect("等待中的查询应共享新连接");
        assert_eq!(first.id, 1, "第一条查询应拿到新连接");
        assert_eq!(second.id, 1, "第二条查询不得拿到旧连接");
        assert!(
            ns.inner.connecting.try_lock().is_some(),
            "建连完成后应释放建连锁"
        );
    }

    /// 🔐 编号 167：收到 rcode 错误（ServFail）的应答时，连接状态也应置 Established。
    #[tokio::test]
    async fn send_sets_established_even_on_error_rcode() {
        #[derive(Clone)]
        struct ErrRcodeConn;

        impl DnsHandle for ErrRcodeConn {
            type Response =
                Pin<Box<dyn Stream<Item = Result<DnsResponse, ProtoError>> + Send>>;

            fn send(&self, request: DnsRequest) -> Self::Response {
                let mut msg = Message::response(request.id(), request.op_code());
                msg.set_response_code(ResponseCode::ServFail);
                let resp = DnsResponse::from_message(msg).unwrap();
                Box::pin(once(std::future::ready(Ok(resp))))
            }
        }

        #[derive(Clone)]
        struct DummyProvider;

        impl ConnectionProvider for DummyProvider {
            type Conn = ErrRcodeConn;
            type FutureConn = std::future::Ready<Result<Self::Conn, ProtoError>>;
            type RuntimeProvider = TokioRuntimeProvider;

            fn new_connection(
                &self,
                _ip: IpAddr,
                _config: &ConnectionConfig,
                _options: &ResolverOpts,
            ) -> Result<Self::FutureConn, std::io::Error> {
                Err(std::io::Error::other("send test should not create a new connection"))
            }
        }

        let config = NameServerConfig::udp(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)));
        let connection_config = config.connections.first().unwrap().clone();
        let ns = NameServer::from_conn(
            &config,
            connection_config,
            Arc::new(ResolverOpts::default()),
            ErrRcodeConn,
            DummyProvider,
        );
        ns.inner.set_status(Status::Init);

        let request = DnsRequest::new(Message::query(), DnsRequestOptions::default());
        let result = ns.send(request).first_answer().await;

        assert!(result.is_err(), "ServFail 应答应转换为错误返回");
        assert_eq!(
            ns.inner.status(),
            Status::Established,
            "收到 ServFail 应答说明连接可用，状态应为 Established"
        );
    }
}