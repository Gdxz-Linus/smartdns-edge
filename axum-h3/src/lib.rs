//! HTTP/3 server adapter for [axum], built on the [h3] crate.
//!
//! Developed as part of [`tonic-h3`]. This crate serves an [`axum::Router`]
//! over HTTP/3 by accepting QUIC connections and dispatching each request
//! to the router.
//!
//! # ⚠️ 本项目（smartdns-edge）的本地改动
//!
//! 见仓库根的 `axum-h3/VENDORED.md`。这里是与上游 0.0.6 的**唯一差别**：
//!
//! **把客户端对端地址注入每个请求**，让下游能像 HTTP/1、HTTP/2 路径那样用
//! `axum::extract::ConnectInfo<SocketAddr>` 拿到真实来源 IP。
//!
//! 上游至今没做这件事（本文件下面原本有一行
//! `.add_extension(Arc::new(ConnInfo { .. }))`，从 0.0.1 到 0.0.6 一直是注释状态），
//! 后果是 DoH3 路径上"基于客户端 IP 的规则"完全不生效、审计日志里的来源地址失真。
//!
//! 另外把 acceptor 的抽象从上游 `h3_util::server::H3Acceptor` 换成了本文件里的
//! [`PeerAcceptor`]：因为 `h3_quinn::Connection` 把内部的 `quinn::Connection` 藏了起来，
//! 从外面拿不到对端地址，只能在"接受连接"的那一步顺手记下来。
//!
//! [axum]: https://github.com/tokio-rs/axum
//! [h3]: https://github.com/hyperium/h3
//! [`tonic-h3`]: https://github.com/youyuanwu/tonic-h3

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use axum::body::Bytes;
use h3_util::{executor::SharedExec, server_body::H3IncomingServer};
use hyper::{Request, Response, body::Body, rt::Executor};
use tokio::sync::Notify;

/// 🔐 本地改动：接受 QUIC 连接的抽象。
///
/// 与上游 [`h3_util::server::H3Acceptor`] 的唯一区别是 `accept` 会**一并返回对端地址**
/// （拿不到时为 `None`），供上层注入 `ConnectInfo<SocketAddr>`。
pub trait PeerAcceptor {
    type CONN: h3::quic::Connection<
            Bytes,
            OpenStreams = Self::OS,
            SendStream = Self::SS,
            RecvStream = Self::RS,
            BidiStream = Self::BS,
        > + Send
        + 'static;
    type OS: h3::quic::OpenStreams<Bytes, BidiStream = Self::BS> + Clone + Send;
    type SS: h3::quic::SendStream<Bytes> + Send;
    type RS: h3::quic::RecvStream + Send + 'static;
    type BS: h3::quic::BidiStream<Bytes, RecvStream = Self::RS, SendStream = Self::SS>
        + Send
        + 'static;

    fn accept(
        &mut self,
    ) -> impl Future<Output = Result<Option<(Self::CONN, Option<SocketAddr>)>, h3_util::Error>> + Send;
}

/// 关停时等待在途连接/请求结束的上限，与 `app.rs` 的 `shutdown_timeout` 对齐。
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

/// accept 连续出错时的退避基准与上限。
const ACCEPT_ERROR_BACKOFF_BASE: Duration = Duration::from_millis(20);
const ACCEPT_ERROR_BACKOFF_MAX: Duration = Duration::from_millis(200);

/// 计数守卫：用于活跃连接数和单连接在途请求数。
///
/// 任务正常结束、出错、被取消或 panic 时由 `Drop` 归还计数并唤醒计数等待方。
struct ActiveCountGuard {
    count: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl ActiveCountGuard {
    fn new(count: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self { count, notify }
    }
}

impl Drop for ActiveCountGuard {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
}

/// 等待计数归零（带超时）。返回 `true` 表示已归零，`false` 表示超时。
///
/// 先 `enable()` 登记 `Notify` 等待器、再检查 `count`，避免「查完计数、登记等待器」
/// 之间计数刚好归零并调用 `notify_waiters()` 导致通知丢失。
async fn wait_for_count_zero(count: &AtomicUsize, notify: &Notify, timeout: Duration) -> bool {
    // 关停时没有待收尾项：立即返回，绝不能等满超时。
    if count.load(Ordering::SeqCst) == 0 {
        return true;
    }

    let wait = async {
        loop {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if count.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    };

    tokio::time::timeout(timeout, wait).await.is_ok()
}

/// Accept each connection from acceptor, then for each connection
/// accept each request. Spawn a task to handle each request.
async fn serve_inner<AC, F>(
    svc: axum::Router,
    executor: &SharedExec,
    mut acceptor: AC,
    signal: F,
) -> Result<(), h3_util::Error>
where
    AC: PeerAcceptor,
    F: Future<Output = ()>,
{
    let svc = tower::ServiceBuilder::new().service(svc);

    let h_svc = hyper_util::service::TowerToHyperService::new(svc);

    // 编号 142：关停时不仅要退出 accept 循环，还要让已建立的连接停止接新流并等它们结束
    // （其它五条监听都是这个行为，app.rs 另有 5 秒 shutdown_timeout 兜底）。
    // 关停广播与计数归零通知分开：连接正常结束只唤醒计数等待方，不能误唤醒其它连接的关停 select。
    let active = Arc::new(AtomicUsize::new(0));
    let active_notify = Arc::new(Notify::new());
    let shutdown_requested = Arc::new(AtomicBool::new(false));
    let shutdown_notify = Arc::new(Notify::new());

    let mut accept_error_streak: u32 = 0;

    let mut sig = std::pin::pin!(signal);
    tracing::trace!("loop start");
    loop {
        tracing::trace!("loop");
        let conn = tokio::select! {
            res = acceptor.accept() => res,
            _ = &mut sig => {
                tracing::trace!("cancellation triggered");
                shutdown_requested.store(true, Ordering::SeqCst);
                shutdown_notify.notify_waiters();
                if !wait_for_count_zero(&active, &active_notify, SHUTDOWN_WAIT_TIMEOUT).await {
                    tracing::warn!(
                        "HTTP/3 shutdown timed out waiting for {} active connection(s)",
                        active.load(Ordering::SeqCst)
                    );
                }
                return Ok(());
            }
        };
        let conn = match conn {
            Ok(x) => x,
            Err(e) => {
                // 🔐 编号 73：原来任何一次 accept 错误都 `return Err(e)`，
                // **整个 accept 循环退出**，服务不再接受新连接。
                // QUIC 的 accept 错误通常是单个连接的问题（握手失败、对端异常），
                // 不该终止整个监听。这里记日志后继续接受下一个连接。
                // 编号 141：连续错误退避，避免持续性错误热循环刷日志。
                accept_error_streak += 1;
                if accept_error_streak <= 1 {
                    tracing::warn!("accept error (continuing to accept): {e}");
                } else {
                    tracing::debug!(
                        accept_error_streak,
                        "accept error (continuing to accept): {e}"
                    );
                }
                let backoff = ACCEPT_ERROR_BACKOFF_BASE
                    .saturating_mul(1u32 << accept_error_streak.min(4))
                    .min(ACCEPT_ERROR_BACKOFF_MAX);
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = &mut sig => {
                        tracing::trace!("cancellation triggered");
                        shutdown_requested.store(true, Ordering::SeqCst);
                        shutdown_notify.notify_waiters();
                        if !wait_for_count_zero(&active, &active_notify, SHUTDOWN_WAIT_TIMEOUT).await {
                            tracing::warn!(
                                "HTTP/3 shutdown timed out waiting for {} active connection(s)",
                                active.load(Ordering::SeqCst)
                            );
                        }
                        return Ok(());
                    }
                }
                continue;
            }
        };

        let Some((conn, peer)) = conn else {
            tracing::trace!("acceptor end of conn");
            return Ok(());
        };

        accept_error_streak = 0;

        // server each connection in the background
        let h_svc_cp = h_svc.clone();
        let executor_clone = executor.clone();
        // 编号 142：计数在 `execute` 之前同步 +1，避免连接已接受但任务尚未开始运行、
        // 关停方看到 active==0 提前返回的窗口。guard 随任务正常结束/panic 自动归还。
        let active_guard = ActiveCountGuard::new(active.clone(), active_notify.clone());
        let shutdown_requested_task = shutdown_requested.clone();
        let shutdown_notify_task = shutdown_notify.clone();
        executor.execute(async move {
            let _active_guard = active_guard;
            let mut conn = match h3::server::Connection::new(conn).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("server connection failed: {}", e);
                    return;
                }
            };
            let in_flight = Arc::new(AtomicUsize::new(0));
            let in_flight_notify = Arc::new(Notify::new());
            let mut shutting_down = false;
            loop {
                let notified = shutdown_notify_task.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if shutdown_requested_task.load(Ordering::SeqCst) {
                    shutting_down = true;
                    tracing::trace!("server connection shutting down");
                    break;
                }
                let accepted = tokio::select! {
                    biased;
                    _ = notified.as_mut() => {
                        shutting_down = true;
                        tracing::trace!("server connection shutting down");
                        break;
                    }
                    res = conn.accept() => res,
                };
                let resolver = match accepted {
                    Ok(req) => match req {
                        Some(r) => r,
                        None => {
                            tracing::trace!("server connection ended:");
                            break;
                        }
                    },
                    Err(e) => {
                        if e.is_h3_no_error() {
                            tracing::trace!("server connection ended with h3 no error:");
                        } else {
                            tracing::warn!("server connection accept failed: {}", e);
                        }
                        break;
                    }
                };
                let request_guard =
                    ActiveCountGuard::new(in_flight.clone(), in_flight_notify.clone());
                let h_svc_cp = h_svc_cp.clone();
                executor_clone.execute(async move {
                    let _request_guard = request_guard;
                    let (req, stream) = match resolver.resolve_request().await {
                        Ok(req) => req,
                        Err(e) => {
                            tracing::warn!("fail resolve request {e:#?}");
                            return;
                        }
                    };
                    if let Err(e) =
                        serve_request::<AC, _, _>(req, stream, h_svc_cp.clone(), peer).await
                    {
                        tracing::warn!("server request failed: {}", e);
                    }
                });
            }
            if shutting_down {
                // 编号 142：h3 的 `server::Connection::drop` 会立即 close_connection；
                // 若直接返回会中断已派发的 serve_request。先等本连接在途请求跑完（同样受 5 秒兜底），
                // 期间 conn 保持存活且 accept 循环已停止、不再接新流。
                if !wait_for_count_zero(&in_flight, &in_flight_notify, SHUTDOWN_WAIT_TIMEOUT).await
                {
                    tracing::warn!(
                        "HTTP/3 connection shutdown timed out with {} in-flight request(s)",
                        in_flight.load(Ordering::SeqCst)
                    );
                }
            }
        });
    }
}

async fn serve_request<AC, SVC, BD>(
    request: Request<()>,
    stream: h3::server::RequestStream<
        <<AC as PeerAcceptor>::CONN as h3::quic::OpenStreams<Bytes>>::BidiStream,
        Bytes,
    >,
    service: SVC,
    peer: Option<SocketAddr>,
) -> Result<(), h3_util::Error>
where
    AC: PeerAcceptor,
    SVC: hyper::service::Service<
            Request<H3IncomingServer<AC::RS, Bytes>>,
            Response = Response<BD>,
            Error = std::convert::Infallible,
        >,
    SVC::Future: 'static,
    BD: Body + 'static,
    BD::Error: Into<h3_util::Error>,
    <BD as Body>::Error: Into<h3_util::Error> + std::error::Error + Send + Sync,
    <BD as Body>::Data: Send + Sync,
{
    tracing::trace!("serving request");
    let (mut parts, _) = request.into_parts();

    // 🔐 本地改动：把对端地址放进请求扩展 —— axum 的 `ConnectInfo<SocketAddr>` 提取器
    // 读的正是这个扩展（`axum::serve` 在 HTTP/1、HTTP/2 路径上也是这么注入的）。
    if let Some(addr) = peer {
        parts.extensions.insert(axum::extract::ConnectInfo(addr));
    }

    let (mut w, r) = stream.split();

    let req = Request::from_parts(parts, H3IncomingServer::new(r));
    tracing::trace!("serving request call service");
    let res = service.call(req).await?;

    let (res_h, res_b) = res.into_parts();

    // write header
    tracing::trace!("serving request write header");
    w.send_response(Response::from_parts(res_h, ())).await?;

    // write body or trailer.
    h3_util::server_body::send_h3_server_body::<BD, AC::BS>(&mut w, res_b).await?;

    tracing::trace!("serving request end");
    Ok(())
}

pub struct H3Router {
    inner: axum::Router,
    executor: SharedExec, // expose this for the user.
}

impl H3Router {
    pub fn new(inner: axum::Router) -> Self {
        Self {
            inner,
            executor: SharedExec::tokio(),
        }
    }
}

impl From<axum::Router> for H3Router {
    fn from(value: axum::Router) -> Self {
        Self::new(value)
    }
}

impl H3Router {
    /// Runs the service on acceptor until shutdown.
    pub async fn serve_with_shutdown<AC, F>(
        self,
        acceptor: AC,
        signal: F,
    ) -> Result<(), h3_util::Error>
    where
        AC: PeerAcceptor,
        F: Future<Output = ()>,
    {
        serve_inner(self.inner, &self.executor, acceptor, signal).await
    }

    /// Runs all services on acceptor
    pub async fn serve<AC>(self, acceptor: AC) -> Result<(), h3_util::Error>
    where
        AC: PeerAcceptor,
    {
        self.serve_with_shutdown(acceptor, async {
            // never returns
            futures::future::pending().await
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shutdown_wait_returns_immediately_without_active_connections() {
        let active = AtomicUsize::new(0);
        let notify = Notify::new();
        let result = tokio::time::timeout(
            Duration::from_millis(100),
            wait_for_count_zero(&active, &notify, SHUTDOWN_WAIT_TIMEOUT),
        )
        .await
        .expect("active==0 时必须立即返回，不能等满 5 秒超时");
        assert!(result);
    }

    #[tokio::test]
    async fn shutdown_wait_wakes_when_last_connection_finishes() {
        let active = Arc::new(AtomicUsize::new(0));
        let active_notify = Arc::new(Notify::new());
        let guard = ActiveCountGuard::new(active.clone(), active_notify.clone());
        assert_eq!(active.load(Ordering::SeqCst), 1);

        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(guard);
        });

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_count_zero(&active, &active_notify, SHUTDOWN_WAIT_TIMEOUT),
        )
        .await
        .expect("连接归还计数后应唤醒等待方");
        releaser.await.expect("releaser task 不应 panic");
        assert!(result);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn shutdown_wait_times_out_when_connection_never_ends() {
        let active = Arc::new(AtomicUsize::new(0));
        let active_notify = Arc::new(Notify::new());
        let _guard = ActiveCountGuard::new(active.clone(), active_notify.clone());

        let result = wait_for_count_zero(&active, &active_notify, Duration::from_millis(30)).await;
        assert!(!result, "活跃连接未结束时必须按超时返回 false");
        assert_eq!(active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn active_count_guard_drop_does_not_trigger_shutdown_broadcast() {
        let active = Arc::new(AtomicUsize::new(0));
        let active_notify = Arc::new(Notify::new());
        let shutdown_notify = Notify::new();
        let guard = ActiveCountGuard::new(active.clone(), active_notify.clone());

        let shutdown = shutdown_notify.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        drop(guard);

        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), shutdown.as_mut())
                .await
                .is_err(),
            "活跃计数归还只能唤醒计数等待方，不能触发关停广播误杀其它连接"
        );
    }
}
