//! Keeps network connections from using up the process's open files.
//!
//! sled stores large values in files of their own, and can hang for good if it fails to
//! open one. So connections get a fixed share of the open-file limit, and the rest stays
//! free for the database.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::serve::Listener;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};
use tracing::warn;

/// Open-file limit to ask for at startup. The system may allow less.
const TARGET_OPEN_FILES: u64 = 65_536;
/// Close HTTP connections that transfer nothing for this long, so that idle clients can't
/// hold every slot.
pub const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// How many connections each listener may hold.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ConnectionLimits {
    pub http: usize,
    pub p2p: usize,
}

impl ConnectionLimits {
    /// HTTP gets a quarter of the files, because each request can open another one in the
    /// database. P2P gets an eighth. Both are capped, as more wouldn't be useful.
    fn for_open_files(limit: u64) -> Self {
        let share = |divisor: u64, max: u64| (limit / divisor).clamp(1, max) as usize;
        ConnectionLimits {
            http: share(4, 8192),
            p2p: share(8, 512),
        }
    }
}

/// Raise the open-file limit as far as allowed, and divide it up.
pub fn raise_open_file_limit() -> (u64, ConnectionLimits) {
    let limit = rlimit::increase_nofile_limit(TARGET_OPEN_FILES).unwrap_or_else(|e| {
        warn!(error = %e, "Could not raise the open-file limit");
        rlimit::getrlimit(rlimit::Resource::NOFILE).map_or(1024, |(soft, _)| soft)
    });
    (limit, ConnectionLimits::for_open_files(limit))
}

/// A TCP listener that holds at most a fixed number of connections. Further ones wait in
/// the system's queue, where they don't use a file, until another closes.
pub struct LimitedListener {
    inner: TcpListener,
    slots: Arc<Semaphore>,
    idle_timeout: Duration,
}

impl LimitedListener {
    pub fn new(inner: TcpListener, max_connections: usize, idle_timeout: Duration) -> Self {
        LimitedListener {
            inner,
            slots: Arc::new(Semaphore::new(max_connections)),
            idle_timeout,
        }
    }
}

impl Listener for LimitedListener {
    type Io = LimitedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let slot = self.slots.clone().acquire_owned().await;
        let (stream, addr) = Listener::accept(&mut self.inner).await;
        let stream = LimitedStream {
            stream,
            idle: Box::pin(tokio::time::sleep(self.idle_timeout)),
            idle_timeout: self.idle_timeout,
            _slot: slot.expect("semaphore is never closed"),
        };
        (stream, addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// A connection that gives its slot back when dropped, and fails once idle for too long.
pub struct LimitedStream {
    stream: TcpStream,
    idle: Pin<Box<Sleep>>,
    idle_timeout: Duration,
    _slot: OwnedSemaphorePermit,
}

impl LimitedStream {
    /// Restart the idle timer if the operation made progress; fail it if time has run out.
    fn check_idle<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            let deadline = Instant::now() + self.idle_timeout;
            self.idle.as_mut().reset(deadline);
            return result;
        }
        self.idle
            .as_mut()
            .poll(cx)
            .map(|()| Err(io::ErrorKind::TimedOut.into()))
    }
}

impl AsyncRead for LimitedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.check_idle(cx, result)
    }
}

impl AsyncWrite for LimitedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.check_idle(cx, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.check_idle(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    // Flushing or closing a TCP stream never waits for the peer, so neither counts as
    // activity.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    async fn listener(max: usize, idle: Duration) -> (LimitedListener, SocketAddr) {
        let inner = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = inner.local_addr().unwrap();
        (LimitedListener::new(inner, max, idle), addr)
    }

    #[test]
    fn limits_leave_files_for_the_database() {
        for files in [256, 1024, 4096, 65_536, u64::MAX] {
            let l = ConnectionLimits::for_open_files(files);
            // A socket and a database file per HTTP request, and a socket per P2P peer
            assert!(
                (2 * l.http + l.p2p) as u64 <= files / 4 * 3,
                "{files}: {l:?}"
            );
            assert!(l.http > 0 && l.p2p > 0);
        }
    }

    #[tokio::test]
    async fn connections_over_the_limit_wait_for_a_slot() {
        let (mut l, addr) = listener(2, Duration::from_secs(60)).await;
        let _clients = [
            TcpStream::connect(addr).await.unwrap(),
            TcpStream::connect(addr).await.unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        ];
        let first = l.accept().await;
        let _second = l.accept().await;
        let short = Duration::from_millis(200);
        assert!(timeout(short, l.accept()).await.is_err());
        drop(first);
        timeout(Duration::from_secs(5), l.accept()).await.unwrap();
    }

    #[tokio::test]
    async fn idle_connections_time_out_but_active_ones_do_not() {
        let idle = Duration::from_millis(400);
        let (mut l, addr) = listener(1, idle).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = l.accept().await;

        // Twice the timeout in total, but never idle for that long
        for _ in 0..8 {
            tokio::time::sleep(idle / 4).await;
            client.write_all(b"x").await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), b'x');
        }
        let err = timeout(Duration::from_secs(5), server.read_u8()).await;
        assert_eq!(err.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
