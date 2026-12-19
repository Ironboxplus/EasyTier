use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use bytes::BytesMut;
use easytier_core::tunnel::{
    TunnelError,
    datagram_carrier::{DatagramCarrier as MpDatagramPath, tcp_ip_header_overhead},
};
use tokio::net::TcpStream;
#[cfg(not(windows))]
use tokio::io::AsyncReadExt;
#[cfg(not(windows))]
use tokio_util::task::AbortOnDropHandle;

use super::{IpToIfNameCache, netfilter, stack};

pub(crate) struct FakeTcpMpPathError {
    pub(crate) error: TunnelError,
}

pub(super) struct KernelTcpReservation {
    pub(super) stream: Option<TcpStream>,
    _tun: Arc<dyn stack::Tun>,
}

impl KernelTcpReservation {
    pub(super) fn new(stream: TcpStream, tun: Arc<dyn stack::Tun>) -> std::io::Result<Self> {
        #[cfg(windows)]
        socket2::SockRef::from(&stream).set_linger(Some(std::time::Duration::ZERO))?;
        Ok(Self {
            stream: Some(stream),
            _tun: tun,
        })
    }
}

impl Drop for KernelTcpReservation {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            drop(stream);
        }
    }
}

#[cfg(not(windows))]
const COMMIT_WAIT_TICKS: u32 = 300;

fn is_synthetic_sack_fill(payload: &[u8]) -> bool {
    !payload.is_empty() && payload[0] == 0 && payload.iter().all(|byte| *byte == 0)
}

fn fits_one_segment(len: usize, remote: SocketAddr, mtu: usize) -> bool {
    len as u64 + tcp_ip_header_overhead(remote) <= mtu as u64
}

pub(crate) struct FakeTcpMpDatagramPath {
    socket: Arc<stack::Socket>,
    _stack: Arc<stack::Stack>,
    interface_name: String,
    os_stream: std::sync::Mutex<Option<KernelTcpReservation>>,
    #[cfg(not(windows))]
    os_reader: std::sync::Mutex<Option<AbortOnDropHandle<()>>>,
    dropped_sack_fills: AtomicU64,
    mtu: usize,
    dropped_oversize: AtomicU64,
    dropped_unlearned: AtomicU64,
}

impl FakeTcpMpDatagramPath {
    pub(crate) fn close(&self) {
        self.socket.close();
        #[cfg(not(windows))]
        let _ = self.os_reader.lock().unwrap().take();
        let _ = self.os_stream.lock().unwrap().take();
    }

    pub(crate) fn remote_addr(&self) -> SocketAddr {
        self.socket.remote_addr()
    }

    pub(crate) fn egress_device(&self) -> &str {
        &self.interface_name
    }

    pub(crate) fn commit(self: &Arc<Self>) {
        #[cfg(windows)]
        let _ = self;
        #[cfg(not(windows))]
        {
            if self.socket.has_heard_peer() {
                self.hand_over_os_stream();
                return;
            }
            let path = Arc::downgrade(self);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_millis(100));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                for _ in 0..COMMIT_WAIT_TICKS {
                    ticker.tick().await;
                    let Some(path) = path.upgrade() else {
                        return;
                    };
                    if path.socket.has_heard_peer() {
                        path.hand_over_os_stream();
                        return;
                    }
                }
                if let Some(path) = path.upgrade() {
                    path.hand_over_os_stream();
                }
            });
        }
    }

    #[cfg(not(windows))]
    fn hand_over_os_stream(&self) {
        let Some(mut reservation) = self.os_stream.lock().unwrap().take() else {
            return;
        };
        if let Err(error) = set_mac_learning_keepalive(reservation.stream.as_ref().unwrap(), false)
        {
            tracing::warn!(?error, "failed to disable FakeTCP learning keepalive");
        }
        *self.os_reader.lock().unwrap() = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let stream = reservation.stream.as_mut().unwrap();
            while let Ok(size) = stream.read(&mut buf).await {
                if size == 0 {
                    break;
                }
            }
        })));
    }
}

fn set_mac_learning_keepalive(stream: &TcpStream, enabled: bool) -> std::io::Result<()> {
    let socket = socket2::SockRef::from(stream);
    if enabled {
        socket.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(std::time::Duration::from_secs(1))
                .with_interval(std::time::Duration::from_secs(1)),
        )
    } else {
        socket.set_keepalive(false)
    }
}

#[async_trait::async_trait]
impl MpDatagramPath for FakeTcpMpDatagramPath {
    fn local_addr(&self) -> SocketAddr {
        self.socket.local_addr()
    }

    fn try_send_to(&self, payload: &[u8], remote: SocketAddr) -> std::io::Result<usize> {
        if remote != self.socket.remote_addr() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "FakeTCP path is connected to {}, not {remote}",
                    self.socket.remote_addr()
                ),
            ));
        }
        if !self.socket.has_heard_peer() {
            let dropped = self.dropped_unlearned.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped <= 8 || dropped.is_power_of_two() {
                tracing::debug!(
                    target: "mpq",
                    len = payload.len(),
                    dropped,
                    "held back a FakeTCP segment: the peer has not been heard yet"
                );
            }
            return Ok(payload.len());
        }
        if !fits_one_segment(payload.len(), remote, self.mtu) {
            let dropped = self.dropped_oversize.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped <= 8 || dropped.is_power_of_two() {
                tracing::debug!(
                    target: "mpq",
                    len = payload.len(),
                    mtu = self.mtu,
                    dropped,
                    "dropped a datagram too large for the FakeTCP path"
                );
            }
            return Ok(payload.len());
        }
        self.socket.try_send(payload).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "FakeTCP path is closed")
        })?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        loop {
            let mut payload = BytesMut::new();
            let n = self.socket.recv(&mut payload).await.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "FakeTCP path is closed")
            })?;
            if is_synthetic_sack_fill(&payload[..n]) {
                let dropped = self.dropped_sack_fills.fetch_add(1, Ordering::Relaxed) + 1;
                if dropped <= 8 || dropped.is_power_of_two() {
                    tracing::debug!(
                        target: "mpq",
                        n,
                        dropped,
                        "dropped synthetic FakeTCP SACK fill before TQUIC"
                    );
                }
                continue;
            }
            if n > buf.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "FakeTCP datagram size {n} exceeds receive buffer {}",
                        buf.len()
                    ),
                ));
            }
            buf[..n].copy_from_slice(&payload[..n]);
            return Ok((n, self.socket.remote_addr()));
        }
    }

    fn mtu(&self) -> usize {
        self.mtu
    }

    fn per_packet_overhead(&self, remote: SocketAddr) -> u64 {
        tcp_ip_header_overhead(remote)
    }
}

pub(crate) async fn mp_datagram_path_from_tcp_stream(
    stream: TcpStream,
) -> Result<Arc<FakeTcpMpDatagramPath>, FakeTcpMpPathError> {
    let local_addr = stream
        .local_addr()
        .map_err(|error| FakeTcpMpPathError { error: error.into() })?;
    let remote_addr = stream
        .peer_addr()
        .map_err(|error| FakeTcpMpPathError { error: error.into() })?;
    let cache = IpToIfNameCache::new();
    let (interface_name, mac) = cache.get_ifname(&local_addr.ip()).ok_or_else(|| {
        FakeTcpMpPathError {
            error: TunnelError::InternalError(format!(
                "no interface found for punched TCP local address {local_addr}"
            )),
        }
    })?;
    let (local_ip, local_ip6) = match local_addr.ip() {
        IpAddr::V4(ip) => (ip, None),
        IpAddr::V6(ip) => (Ipv4Addr::UNSPECIFIED, Some(ip)),
    };
    let tun_interface = interface_name.clone();
    let tun = tokio::task::spawn_blocking(move || {
        netfilter::create_mp_tun(&tun_interface, remote_addr, local_addr)
    })
    .await
    .map_err(|error| FakeTcpMpPathError {
        error: TunnelError::InternalError(format!("FakeTCP MP capture task failed: {error}")),
    })?
    .map_err(|error| FakeTcpMpPathError { error: error.into() })?;
    let reservation =
        KernelTcpReservation::new(stream, tun.clone()).map_err(|error| FakeTcpMpPathError {
            error: error.into(),
        })?;
    let stream = reservation.stream.as_ref().unwrap();
    let stack = Arc::new(stack::Stack::new(tun.clone(), mac));
    let Some(socket) =
        stack.try_alloc_established_socket(local_addr, remote_addr, stack::State::Established)
    else {
        return Err(FakeTcpMpPathError {
            error: TunnelError::InternalError(
                "FakeTCP stack closed while upgrading punched TCP stream".into(),
            ),
        });
    };
    set_mac_learning_keepalive(stream, true).map_err(|error| FakeTcpMpPathError {
        error: error.into(),
    })?;
    #[cfg(windows)]
    {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            socket.learn_for_takeover(),
        )
        .await
        .map_err(|_| FakeTcpMpPathError {
            error: TunnelError::InternalError("FakeTCP sequence learning timed out".into()),
        })?
        .map_err(|error| FakeTcpMpPathError {
            error: error.into(),
        })?;
        tokio::task::spawn_blocking(move || tun.isolate_kernel_tcp())
            .await
            .map_err(|error| FakeTcpMpPathError {
                error: TunnelError::InternalError(format!("FakeTCP takeover task failed: {error}")),
            })?
            .map_err(|error| FakeTcpMpPathError {
                error: error.into(),
            })?;
        set_mac_learning_keepalive(stream, false).map_err(|error| FakeTcpMpPathError {
            error: error.into(),
        })?;
    }
    let mtu = crate::common::ifcfg::interface_mtu(&interface_name).unwrap_or(1500) as usize;

    Ok(Arc::new(FakeTcpMpDatagramPath {
        socket: Arc::new(socket),
        _stack: stack,
        interface_name,
        os_stream: std::sync::Mutex::new(Some(reservation)),
        #[cfg(not(windows))]
        os_reader: std::sync::Mutex::new(None),
        dropped_sack_fills: AtomicU64::new(0),
        mtu,
        dropped_oversize: AtomicU64::new(0),
        dropped_unlearned: AtomicU64::new(0),
    }))
}
