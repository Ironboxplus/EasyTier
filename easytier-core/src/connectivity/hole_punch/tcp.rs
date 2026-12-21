#![cfg_attr(not(feature = "tcp-hole-punch"), allow(dead_code))]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::Context as _;
use async_trait::async_trait;
use dashmap::DashMap;
use quanta::Instant;
use rand::Rng as _;
use tokio::task::JoinSet;
use tokio_util::task::AbortOnDropHandle;

use crate::{
    config::{P2pPolicyFlags, PeerId},
    connectivity::{
        hole_punch::{
            HolePunchRpcRegistry, HolePunchTunnelSink,
            policy::{BackOff, should_background_p2p_with_peer, should_try_p2p_with_peer},
        },
        protocol::{ClientProtocolUpgrader, ServerProtocolUpgrade, ServerProtocolUpgrader},
        stun::StunInfoProvider,
        transport::ConnectedTransport,
    },
    foundation::task::{
        ExternalTaskSignal, PeerTaskLauncher, PeerTaskManager, reap_joinset_background,
    },
    peers::PeerConnectionOrigin,
    proto::{
        common::{NatType, PeerFeatureFlag},
        peer_rpc::{
            TcpHolePunchRequest, TcpHolePunchResponse, TcpHolePunchRpc, TcpHolePunchRpcServer,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::{
        IpVersion, SocketContext,
        tcp::{
            TcpBindOptions, TcpConnectOptions, TcpListenOptions, VirtualTcpListener,
            VirtualTcpListenerFactory, VirtualTcpSocketFactory,
        },
    },
};

#[cfg(feature = "mpquic")]
use crate::{
    config::mp::TcpHolePunchMode,
    connectivity::{
        hole_punch::policy::peer_runs_mp,
        mp::{
            mp_path::CarrierKind,
            mp_session::{
                MpInFlightPunchAction, MpPunchInFlight, MpPunchProgress,
                in_flight_mp_punch_action_at, next_mp_punch_slot,
            },
            tcp_hole_punch_transport::{
                FinishOutcome as MpTcpFinishOutcome, TcpPunchRole, attach_new_tunnel,
                configured_mode_for_flags, finish as finish_mp_transport, negotiate_mode,
                parse_wire_mode,
            },
        },
    },
    peers::peer_manager::PeerManagerCore,
    socket::tcp::VirtualTcpSocket as _,
};

#[cfg(feature = "mpquic")]
fn tquic_role(my_peer_id: PeerId, remote_peer_id: PeerId) -> TcpPunchRole {
    if my_peer_id < remote_peer_id {
        TcpPunchRole::Client
    } else {
        TcpPunchRole::Server
    }
}

#[cfg(feature = "mpquic")]
fn handoff_mode_for_flags(flags: &crate::proto::common::Flags) -> TcpHolePunchMode {
    configured_mode_for_flags(flags).unwrap_or_else(|error| {
        tracing::warn!(
            ?error,
            "TCP punch keeps legacy transport because the MP carrier upgrade is unavailable"
        );
        TcpHolePunchMode::Tcp
    })
}

#[cfg(feature = "mpquic")]
fn local_mode_for_peer(peer_mgr: &PeerManagerCore, peer_id: PeerId) -> TcpHolePunchMode {
    let mode = handoff_mode_for_flags(&peer_mgr.get_global_ctx().flags());
    if mode == TcpHolePunchMode::Auto
        && peer_mgr
            .get_mp_session_manager()
            .faketcp_plain_tcp_fallback(peer_id)
    {
        return TcpHolePunchMode::Tcp;
    }
    mode
}

#[cfg(feature = "mpquic")]
fn wire_mode(mode: TcpHolePunchMode) -> String {
    match mode {
        TcpHolePunchMode::Tcp => String::new(),
        mode => mode.to_string(),
    }
}

#[cfg(feature = "mpquic")]
fn record_negotiation_failure(peer_mgr: &PeerManagerCore, peer_id: PeerId, error: &anyhow::Error) {
    tracing::warn!(peer_id, ?error, "tcp hole punch skipped, transports do not match");
    peer_mgr
        .get_mp_session_manager()
        .record_faketcp_upgrade(peer_id, Err(error.to_string()));
}

#[cfg(feature = "mpquic")]
fn leave_initiating_to_peer(
    mode: TcpHolePunchMode,
    my_peer_id: PeerId,
    peer_id: PeerId,
    peer_tcp_nat_type: NatType,
) -> bool {
    mode != TcpHolePunchMode::Tcp
        && my_peer_id > peer_id
        && !is_symmetric_tcp_nat(peer_tcp_nat_type)
        && peer_tcp_nat_type != NatType::Unknown
}

#[cfg(feature = "mpquic")]
#[derive(Clone)]
struct MpTcpHandoff {
    peer_mgr: Arc<PeerManagerCore>,
    remote_peer_id: PeerId,
    mode: TcpHolePunchMode,
}

pub trait TcpHolePunchHost: VirtualTcpListenerFactory + VirtualTcpSocketFactory {}

impl<T> TcpHolePunchHost for T where T: VirtualTcpListenerFactory + VirtualTcpSocketFactory {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpHolePunchAdmission {
    Client,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPunchCandidate {
    pub peer_id: PeerId,
    pub tcp_nat_type: NatType,
    pub feature_flag: Option<PeerFeatureFlag>,
    pub has_direct_connection: bool,
    pub has_recent_traffic: bool,
}

/// Narrow peer-graph view required by the TCP hole-punch engine.
///
/// Implemented only by the sealed peer adapter in `super::peer_adapters`.
#[async_trait]
pub trait TcpHolePunchPeerSource: Send + Sync + 'static {
    fn local_peer_id(&self) -> PeerId;

    fn p2p_policy_flags(&self) -> P2pPolicyFlags;

    fn tcp_hole_punching_disabled(&self) -> bool;

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal>;

    async fn candidates(&self) -> Vec<TcpPunchCandidate>;

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static>;

    #[cfg(feature = "mpquic")]
    fn as_mp_peer_manager(
        self: Arc<Self>,
    ) -> Option<Arc<crate::peers::peer_manager::PeerManagerCore>> {
        None
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TcpHolePunchTransportError {
    #[error("TCP hole-punch protocol upgrade failed")]
    Upgrade(#[source] anyhow::Error),
    #[error("TCP hole-punch tunnel admission failed")]
    Admission(#[source] anyhow::Error),
}

#[async_trait]
pub trait TcpHolePunchTransportSink: Send + Sync + 'static {
    type ConnectedSocket;
    type AcceptedSocket;

    async fn add_connected_transport(
        &self,
        socket: Self::ConnectedSocket,
        requested_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError>;

    async fn add_accepted_transport(
        &self,
        socket: Self::AcceptedSocket,
        local_url: url::Url,
    ) -> Result<(), TcpHolePunchTransportError>;
}

pub struct ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T> {
    client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedSocket>>,
    server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedSocket>>,
    tunnel_sink: Arc<T>,
}

impl<ConnectedSocket, AcceptedSocket, T>
    ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T>
{
    pub fn new(
        client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedSocket>>,
        server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedSocket>>,
        tunnel_sink: Arc<T>,
    ) -> Self {
        Self {
            client_protocol,
            server_protocol,
            tunnel_sink,
        }
    }
}

#[async_trait]
impl<ConnectedSocket, AcceptedSocket, T> TcpHolePunchTransportSink
    for ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T>
where
    ConnectedSocket: Send + 'static,
    AcceptedSocket: Send + 'static,
    T: HolePunchTunnelSink,
{
    type ConnectedSocket = ConnectedSocket;
    type AcceptedSocket = AcceptedSocket;

    async fn add_connected_transport(
        &self,
        socket: ConnectedSocket,
        requested_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError> {
        let tunnel = self
            .client_protocol
            .upgrade_client(ConnectedTransport::Tcp(socket), requested_url)
            .await
            .map_err(TcpHolePunchTransportError::Upgrade)?;
        match admission {
            TcpHolePunchAdmission::Client => {
                self.tunnel_sink
                    .add_client_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
            TcpHolePunchAdmission::Server => {
                self.tunnel_sink
                    .add_server_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
        }
        .map_err(TcpHolePunchTransportError::Admission)
    }

    async fn add_accepted_transport(
        &self,
        socket: AcceptedSocket,
        local_url: url::Url,
    ) -> Result<(), TcpHolePunchTransportError> {
        let upgrade = self
            .server_protocol
            .upgrade_tcp(socket, local_url)
            .await
            .map_err(TcpHolePunchTransportError::Upgrade)?;
        let ServerProtocolUpgrade::Tunnel(tunnel) = upgrade else {
            return Err(TcpHolePunchTransportError::Upgrade(anyhow::anyhow!(
                "TCP hole-punch protocol returned a tunnel acceptor"
            )));
        };
        self.tunnel_sink
            .add_server_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
            .await
            .map_err(TcpHolePunchTransportError::Admission)
    }
}

type ConnectedTcpSocket<H> = <H as VirtualTcpSocketFactory>::Socket;
type AcceptedTcpSocket<H> =
    <<H as VirtualTcpListenerFactory>::Listener as VirtualTcpListener>::Socket;

pub(super) type TcpHolePunchTransportSinkFor<H> = dyn TcpHolePunchTransportSink<
        ConnectedSocket = ConnectedTcpSocket<H>,
        AcceptedSocket = AcceptedTcpSocket<H>,
    >;

fn bind_addr_for_port(port: u16, is_v6: bool) -> SocketAddr {
    if is_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    }
}

pub async fn select_local_port<H>(
    host: &H,
    context: SocketContext,
    is_v6: bool,
) -> anyhow::Result<u16>
where
    H: VirtualTcpListenerFactory,
{
    let bind_addr = bind_addr_for_port(0, is_v6);
    tracing::trace!(?bind_addr, is_v6, "tcp hole punch select local port");
    let context = context.with_ip_version(if is_v6 { IpVersion::V6 } else { IpVersion::V4 });
    let listener = host
        .bind_tcp(
            TcpListenOptions::hole_punch(bind_addr).with_bind(
                TcpBindOptions::default()
                    .with_context(context)
                    .with_local_addr(Some(bind_addr)),
            ),
        )
        .await?;
    let port = listener.local_addr()?.port();
    tracing::debug!(?bind_addr, port, "tcp hole punch selected local port");
    Ok(port)
}

// TCP supports simultaneous connect, so both peers may dial from the mapped port.
pub async fn try_connect_to_remote<H, AcceptedSocket>(
    host: Arc<H>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<
                ConnectedSocket = <H as VirtualTcpSocketFactory>::Socket,
                AcceptedSocket = AcceptedSocket,
            >,
    >,
    remote_mapped_addr: SocketAddr,
    local_port: u16,
    context: SocketContext,
    admission: TcpHolePunchAdmission,
    max_attempts: u32,
) -> anyhow::Result<()>
where
    H: VirtualTcpSocketFactory,
    AcceptedSocket: 'static,
{
    try_connect_to_remote_inner(
        host,
        transport_sink,
        remote_mapped_addr,
        local_port,
        context,
        admission,
        max_attempts,
        #[cfg(feature = "mpquic")]
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn try_connect_to_remote_inner<H, AcceptedSocket>(
    host: Arc<H>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<
                ConnectedSocket = <H as VirtualTcpSocketFactory>::Socket,
                AcceptedSocket = AcceptedSocket,
            >,
    >,
    remote_mapped_addr: SocketAddr,
    local_port: u16,
    context: SocketContext,
    admission: TcpHolePunchAdmission,
    max_attempts: u32,
    #[cfg(feature = "mpquic")] mp_handoff: Option<MpTcpHandoff>,
) -> anyhow::Result<()>
where
    H: VirtualTcpSocketFactory,
    AcceptedSocket: 'static,
{
    tracing::info!(
        ?remote_mapped_addr,
        local_port,
        "tcp hole punch server start connect loop"
    );

    let bind_addr = bind_addr_for_port(local_port, remote_mapped_addr.is_ipv6());
    let context = context.with_ip_version(if remote_mapped_addr.is_ipv6() {
        IpVersion::V6
    } else {
        IpVersion::V4
    });
    let requested_url: url::Url = format!("tcp://{remote_mapped_addr}").parse().unwrap();

    let start = crate::foundation::time::Instant::now();
    let mut attempts = 0_u32;
    while start.elapsed() < Duration::from_secs(10) && attempts < max_attempts {
        attempts = attempts.wrapping_add(1);
        let bind = TcpBindOptions::default()
            .with_context(context.clone())
            .with_local_addr(Some(bind_addr))
            .with_only_v6(true);
        let options =
            TcpConnectOptions::hole_punch(remote_mapped_addr, Some(bind_addr)).with_bind(bind);
        if let Ok(Ok(socket)) =
            crate::foundation::time::timeout(Duration::from_secs(3), host.connect_tcp(options))
                .await
        {
            #[cfg(feature = "mpquic")]
            if let Some(mp) = mp_handoff.as_ref().filter(|m| m.mode != TcpHolePunchMode::Tcp) {
                let stream = socket.into_tokio_tcp_stream().map_err(|_| {
                    anyhow::anyhow!("TCP hole-punch socket does not support FakeTCP upgrade")
                })?;
                let outcome = finish_mp_transport(
                    &mp.peer_mgr,
                    mp.remote_peer_id,
                    stream,
                    requested_url.clone(),
                    mp.mode,
                    tquic_role(mp.peer_mgr.my_peer_id(), mp.remote_peer_id),
                )
                .await?;
                let MpTcpFinishOutcome::NewTunnel { tunnel, mp_role } = outcome else {
                    tracing::info!(
                        remote_peer_id = mp.remote_peer_id,
                        "punched TCP carrier added to existing MPQUIC session"
                    );
                    return Ok(());
                };
                let legacy_role = match admission {
                    TcpHolePunchAdmission::Client => TcpPunchRole::Client,
                    TcpHolePunchAdmission::Server => TcpPunchRole::Server,
                };
                if let Err(error) = attach_new_tunnel(
                    &mp.peer_mgr,
                    mp.remote_peer_id,
                    tunnel,
                    mp_role,
                    legacy_role,
                    false,
                )
                .await
                {
                    tracing::error!(
                        ?remote_mapped_addr,
                        local_port,
                        attempts,
                        ?error,
                        "tcp hole punch established a carrier but the EasyTier attach failed"
                    );
                    continue;
                }
                tracing::info!(
                    ?remote_mapped_addr,
                    local_port,
                    attempts,
                    ?admission,
                    "tcp hole punch connected and added tunnel"
                );
                return Ok(());
            }

            let admission_result = transport_sink
                .add_connected_transport(socket, requested_url.clone(), admission)
                .await;
            match admission_result {
                Ok(()) => {}
                Err(TcpHolePunchTransportError::Upgrade(error)) => return Err(error),
                Err(TcpHolePunchTransportError::Admission(error)) => {
                    tracing::error!(
                        ?remote_mapped_addr,
                        local_port,
                        attempts,
                        ?error,
                        "tcp hole punch server connected and added client tunnel failed"
                    );
                    continue;
                }
            }

            tracing::info!(
                ?remote_mapped_addr,
                local_port,
                attempts,
                ?admission,
                "tcp hole punch server connected and added tunnel"
            );
            return Ok(());
        }
        tracing::trace!(
            ?remote_mapped_addr,
            local_port,
            attempts,
            "tcp hole punch server connect attempt failed"
        );
        let sleep_ms = rand::thread_rng().gen_range(10..100);
        crate::foundation::time::sleep(Duration::from_millis(sleep_ms)).await;
    }

    tracing::warn!(
        ?remote_mapped_addr,
        local_port,
        attempts,
        "tcp hole punch server connect loop timeout"
    );

    Err(anyhow::anyhow!(
        "tcp hole punch server connect loop timeout"
    ))
}

pub async fn accept_connections<L, ConnectedSocket>(
    listener: Arc<L>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<ConnectedSocket = ConnectedSocket, AcceptedSocket = L::Socket>,
    >,
    dst_peer_id: PeerId,
) -> anyhow::Result<()>
where
    L: VirtualTcpListener,
    ConnectedSocket: 'static,
{
    accept_connections_inner(
        listener,
        transport_sink,
        dst_peer_id,
        #[cfg(feature = "mpquic")]
        None,
    )
    .await
}

async fn accept_connections_inner<L, ConnectedSocket>(
    listener: Arc<L>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<ConnectedSocket = ConnectedSocket, AcceptedSocket = L::Socket>,
    >,
    dst_peer_id: PeerId,
    #[cfg(feature = "mpquic")] mp_handoff: Option<MpTcpHandoff>,
) -> anyhow::Result<()>
where
    L: VirtualTcpListener,
    ConnectedSocket: 'static,
{
    loop {
        match listener.accept().await {
            Ok((socket, _)) => {
                #[cfg(feature = "mpquic")]
                if let Some(mp) = mp_handoff.as_ref().filter(|m| m.mode != TcpHolePunchMode::Tcp) {
                    let stream = socket.into_tokio_tcp_stream().map_err(|_| {
                        anyhow::anyhow!("accepted TCP hole-punch socket does not support FakeTCP upgrade")
                    })?;
                    let remote_url = crate::egress::platform::build_url_from_socket_addr(
                        &stream.peer_addr()?.to_string(),
                        "tcp",
                    );
                    let outcome = finish_mp_transport(
                        &mp.peer_mgr,
                        dst_peer_id,
                        stream,
                        remote_url,
                        mp.mode,
                        tquic_role(mp.peer_mgr.my_peer_id(), dst_peer_id),
                    )
                    .await?;
                    let MpTcpFinishOutcome::NewTunnel { tunnel, mp_role } = outcome else {
                        tracing::info!(
                            dst_peer_id,
                            "accepted TCP carrier added to existing MPQUIC session"
                        );
                        return Ok(());
                    };
                    if let Err(error) = attach_new_tunnel(
                        &mp.peer_mgr,
                        dst_peer_id,
                        tunnel,
                        mp_role,
                        TcpPunchRole::Server,
                        false,
                    )
                    .await
                    {
                        tracing::error!(?error, "tcp hole punch add tunnel error");
                        continue;
                    }
                    tracing::info!(
                        dst_peer_id,
                        "tcp hole punch initiator accepted and added server tunnel"
                    );
                    continue;
                }

                let local_url = format!("tcp://0.0.0.0:{}", listener.local_addr()?.port())
                    .parse()
                    .unwrap();
                if let Err(error) = transport_sink
                    .add_accepted_transport(socket, local_url)
                    .await
                {
                    tracing::error!(?error, "tcp hole punch transport admission error");
                    continue;
                }

                tracing::info!(
                    dst_peer_id,
                    "tcp hole punch initiator accepted and added server tunnel"
                );
            }
            Err(error) => {
                tracing::error!(?error, "tcp hole punch accept error");
            }
        }
    }
}

const BLACKLIST_TIMEOUT: Duration = Duration::from_secs(3600);

fn fallback_listener_options(
    socket_context: SocketContext,
    bind_addr: std::net::SocketAddr,
) -> TcpListenOptions {
    let bind = TcpBindOptions::default()
        .with_context(socket_context.with_ip_version(IpVersion::V4))
        .with_local_addr(Some(bind_addr))
        .with_only_v6(true);
    TcpListenOptions::hole_punch(bind_addr).with_bind(bind)
}

struct TcpHolePunchBlacklist {
    entries: DashMap<PeerId, Instant>,
}

impl TcpHolePunchBlacklist {
    fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    fn insert(&self, peer_id: PeerId) {
        self.entries.insert(peer_id, Instant::now());
    }

    fn contains(&self, peer_id: PeerId) -> bool {
        let active = self
            .entries
            .get(&peer_id)
            .is_some_and(|inserted_at| inserted_at.elapsed() < BLACKLIST_TIMEOUT);
        if !active {
            self.entries.remove(&peer_id);
        }
        active
    }

    fn cleanup(&self) {
        self.entries
            .retain(|_, inserted_at| inserted_at.elapsed() < BLACKLIST_TIMEOUT);
    }
}

fn handle_rpc_result<T>(
    result: Result<T, rpc_types::error::Error>,
    dst_peer_id: PeerId,
    blacklist: &TcpHolePunchBlacklist,
) -> Result<T, rpc_types::error::Error> {
    match result {
        Ok(result) => Ok(result),
        Err(error) => {
            if matches!(error, rpc_types::error::Error::InvalidServiceKey(_, _)) {
                blacklist.insert(dst_peer_id);
            }
            Err(error)
        }
    }
}

fn is_symmetric_tcp_nat(nat_type: NatType) -> bool {
    matches!(
        nat_type,
        NatType::Symmetric | NatType::SymmetricEasyInc | NatType::SymmetricEasyDec
    )
}

struct TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    socket_context: SocketContext,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    #[cfg(feature = "mpquic")]
    peer_mgr: Option<Arc<PeerManagerCore>>,
    tasks: Arc<Mutex<JoinSet<()>>>,
    reaper: Mutex<Option<AbortOnDropHandle<()>>>,
    stopping: AtomicBool,
}

impl<H> TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    fn new(
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        socket_context: SocketContext,
        transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
        #[cfg(feature = "mpquic")] peer_mgr: Option<Arc<PeerManagerCore>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            stun,
            socket_context,
            transport_sink,
            #[cfg(feature = "mpquic")]
            peer_mgr,
            tasks: Arc::new(Mutex::new(JoinSet::new())),
            reaper: Mutex::new(None),
            stopping: AtomicBool::new(true),
        })
    }

    fn start(&self) {
        let mut reaper = self.reaper.lock().unwrap();
        if reaper.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        {
            let _tasks = self.tasks.lock().unwrap();
            self.stopping.store(false, Ordering::Release);
        }
        reaper.replace(AbortOnDropHandle::new(tokio::spawn(
            reap_joinset_background(Arc::downgrade(&self.tasks), "tcp hole punch"),
        )));
    }

    fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    async fn stop(&self) {
        let reaper = self.reaper.lock().unwrap().take();
        if let Some(reaper) = reaper {
            reaper.abort();
            let _ = reaper.await;
        }
        let mut tasks = {
            let mut task_slot = self.tasks.lock().unwrap();
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[async_trait]
impl<H> TcpHolePunchRpc for TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    type Controller = BaseController;

    #[tracing::instrument(skip(self), fields(a_mapped_addr = ?input.connector_mapped_addr), err)]
    async fn exchange_mapped_addr(
        &self,
        _controller: Self::Controller,
        input: TcpHolePunchRequest,
    ) -> rpc_types::error::Result<TcpHolePunchResponse> {
        let local_nat_type =
            NatType::try_from(self.stun.get_stun_info().tcp_nat_type).unwrap_or(NatType::Unknown);
        tracing::debug!(?local_nat_type, "tcp hole punch rpc received");
        if local_nat_type == NatType::Unknown {
            tracing::warn!(?local_nat_type, "tcp hole punch rpc rejected (unknown)");
            return Err(anyhow::anyhow!("tcp nat type unknown not supported").into());
        }

        #[cfg(feature = "mpquic")]
        let (mp_handoff, resp_transport_mode) = if let Some(peer_mgr) = self.peer_mgr.as_ref() {
            let requester_peer_id = input.requester_peer_id;
            let local_mode = local_mode_for_peer(peer_mgr, requester_peer_id);
            let mode = if local_mode == TcpHolePunchMode::Tcp {
                TcpHolePunchMode::Tcp
            } else {
                negotiate_mode(
                    local_mode,
                    parse_wire_mode(&input.transport_mode).map_err(anyhow::Error::from)?,
                )
                .inspect_err(|error| record_negotiation_failure(peer_mgr, requester_peer_id, error))?
            };
            if mode != TcpHolePunchMode::Tcp && requester_peer_id == 0 {
                return Err(anyhow::anyhow!(
                    "requester_peer_id is required for upgraded TCP hole punch transport"
                )
                .into());
            }
            let handoff = (mode != TcpHolePunchMode::Tcp).then(|| MpTcpHandoff {
                peer_mgr: peer_mgr.clone(),
                remote_peer_id: requester_peer_id,
                mode,
            });
            (handoff, wire_mode(mode))
        } else {
            (None, String::new())
        };
        #[cfg(not(feature = "mpquic"))]
        let resp_transport_mode = String::new();

        let remote_mapped_addr = input
            .connector_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("connector_mapped_addr is required"))?;
        let remote_mapped_addr: std::net::SocketAddr = remote_mapped_addr.into();
        let remote_ip = remote_mapped_addr.ip();
        if remote_ip.is_unspecified() || remote_ip.is_multicast() {
            tracing::warn!(
                ?remote_mapped_addr,
                "tcp hole punch rpc invalid connector addr"
            );
            return Err(anyhow::anyhow!("connector_mapped_addr is malformed").into());
        }

        let local_port = select_local_port(
            self.host.as_ref(),
            self.socket_context.clone(),
            remote_mapped_addr.is_ipv6(),
        )
        .await?;
        let local_mapped_addr = self
            .stun
            .get_tcp_port_mapping(local_port)
            .await
            .context("failed to get tcp port mapping")?;

        tracing::info!(
            ?remote_mapped_addr,
            local_port,
            ?local_mapped_addr,
            "tcp hole punch rpc responding with listener mapped addr and start connecting"
        );

        let host = self.host.clone();
        let socket_context = self.socket_context.clone();
        let transport_sink = self.transport_sink.clone();
        let mut tasks = self.tasks.lock().unwrap();
        if self.stopping.load(Ordering::Acquire) {
            return Err(rpc_types::error::Error::Shutdown);
        }
        tasks.spawn(async move {
            let _ = try_connect_to_remote_inner(
                host,
                transport_sink,
                remote_mapped_addr,
                local_port,
                socket_context,
                TcpHolePunchAdmission::Client,
                5,
                #[cfg(feature = "mpquic")]
                mp_handoff,
            )
            .await;
        });

        Ok(TcpHolePunchResponse {
            listener_mapped_addr: Some(local_mapped_addr.into()),
            transport_mode: resp_transport_mode,
        })
    }
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
struct TcpPunchTaskInfo {
    dst_peer_id: PeerId,
    slot: u32,
    #[cfg(feature = "mpquic")]
    mp: bool,
}

struct TcpHolePunchConnectorData<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    blacklist: TcpHolePunchBlacklist,
    #[cfg(feature = "mpquic")]
    peer_mgr: Option<Arc<PeerManagerCore>>,
    #[cfg(feature = "mpquic")]
    mp_punch_progress: DashMap<PeerId, MpPunchProgress>,
}

impl<H, P> TcpHolePunchConnectorData<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    #[cfg(feature = "mpquic")]
    async fn mp_punch_slot(
        &self,
        peer_mgr: &PeerManagerCore,
        peer_id: PeerId,
        mp: &crate::proto::common::MpConfig,
    ) -> Option<u32> {
        let summary = peer_mgr
            .get_mp_session_manager()
            .punch_wan_summary(peer_id, CarrierKind::FakeTcpPunch)
            .await;
        let mut progress = self.mp_punch_progress.entry(peer_id).or_default();
        next_mp_punch_slot(
            &summary,
            &mut progress,
            crate::config::mp::effective_mp_punch_attempts(mp),
        )
    }

    #[cfg(feature = "mpquic")]
    async fn mp_in_flight_action(
        &self,
        peer_mgr: &PeerManagerCore,
        peer_id: PeerId,
    ) -> MpInFlightPunchAction {
        let flags = peer_mgr.get_global_ctx().flags();
        let mp = flags
            .mp
            .clone()
            .unwrap_or_else(crate::config::mp::gen_default_mp_config);
        let provider_enabled = mp.enabled
            && mp
                .providers
                .iter()
                .any(|provider| provider == "faketcp-punch");
        let summary = peer_mgr
            .get_mp_session_manager()
            .punch_wan_summary(peer_id, CarrierKind::FakeTcpPunch)
            .await;
        in_flight_mp_punch_action_at(
            provider_enabled,
            &summary,
            crate::config::mp::effective_mp_punch_attempts(&mp),
            std::time::Instant::now(),
        )
    }

    async fn punch_as_initiator(
        self: Arc<Self>,
        dst_peer_id: PeerId,
        #[cfg(feature = "mpquic")] mp: bool,
    ) -> anyhow::Result<()> {
        let mut backoff = BackOff::new(vec![1000, 1000, 4000, 8000]);

        loop {
            backoff.sleep_for_next_backoff().await;
            #[cfg(feature = "mpquic")]
            if mp
                && let Some(peer_mgr) = self.peer_mgr.as_ref()
            {
                match self.mp_in_flight_action(peer_mgr, dst_peer_id).await {
                    MpInFlightPunchAction::Stop => break,
                    MpInFlightPunchAction::Wait => continue,
                    MpInFlightPunchAction::Punch => {}
                }
            }
            if self.do_punch_as_initiator(dst_peer_id).await.is_ok() {
                break;
            }

            if self.blacklist.contains(dst_peer_id) {
                tracing::warn!(
                    dst_peer_id,
                    "tcp hole punch initiator skipped (blacklisted)"
                );
                break;
            }
        }

        Ok(())
    }

    #[tracing::instrument(skip(self), fields(dst_peer_id), err)]
    async fn do_punch_as_initiator(&self, dst_peer_id: PeerId) -> anyhow::Result<()> {
        let local_nat_type =
            NatType::try_from(self.stun.get_stun_info().tcp_nat_type).unwrap_or(NatType::Unknown);
        tracing::debug!(?local_nat_type, "tcp hole punch initiator start");
        if is_symmetric_tcp_nat(local_nat_type) || local_nat_type == NatType::Unknown {
            tracing::debug!("tcp hole punch initiator skipped (symmetric)");
            return Ok(());
        }

        let local_port =
            select_local_port(self.host.as_ref(), self.socket_context.clone(), false).await?;
        let local_mapped_addr = self
            .stun
            .get_tcp_port_mapping(local_port)
            .await
            .context("failed to get tcp port mapping")?;

        tracing::info!(
            dst_peer_id,
            local_port,
            ?local_mapped_addr,
            "tcp hole punch initiator got mapped addr, start rpc exchange"
        );

        #[cfg(feature = "mpquic")]
        let local_mode = self
            .peer_mgr
            .as_ref()
            .map(|peer_mgr| local_mode_for_peer(peer_mgr, dst_peer_id))
            .unwrap_or(TcpHolePunchMode::Tcp);
        #[cfg(feature = "mpquic")]
        let req_transport_mode = wire_mode(local_mode);
        #[cfg(not(feature = "mpquic"))]
        let req_transport_mode = String::new();

        let rpc_stub = self.peer_source.rpc_stub(dst_peer_id);
        let response = rpc_stub
            .exchange_mapped_addr(
                BaseController {
                    timeout_ms: 6000,
                    ..Default::default()
                },
                TcpHolePunchRequest {
                    connector_mapped_addr: Some(local_mapped_addr.into()),
                    requester_peer_id: self.peer_source.local_peer_id(),
                    transport_mode: req_transport_mode,
                },
            )
            .await;
        let response = handle_rpc_result(response, dst_peer_id, &self.blacklist)?;
        #[cfg(feature = "mpquic")]
        let mp_handoff = if let Some(peer_mgr) = self.peer_mgr.as_ref() {
            let mode = if local_mode == TcpHolePunchMode::Tcp {
                TcpHolePunchMode::Tcp
            } else {
                negotiate_mode(local_mode, parse_wire_mode(&response.transport_mode)?)
                    .inspect_err(|error| record_negotiation_failure(peer_mgr, dst_peer_id, error))?
            };
            (mode != TcpHolePunchMode::Tcp).then(|| MpTcpHandoff {
                peer_mgr: peer_mgr.clone(),
                remote_peer_id: dst_peer_id,
                mode,
            })
        } else {
            None
        };
        let remote_mapped_addr = response
            .listener_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("listener_mapped_addr is required"))?;
        let remote_mapped_addr = remote_mapped_addr.into();
        tracing::info!(
            dst_peer_id,
            ?remote_mapped_addr,
            "tcp hole punch initiator rpc returned"
        );

        if try_connect_to_remote_inner(
            self.host.clone(),
            self.transport_sink.clone(),
            remote_mapped_addr,
            local_port,
            self.socket_context.clone(),
            TcpHolePunchAdmission::Server,
            1,
            #[cfg(feature = "mpquic")]
            mp_handoff.clone(),
        )
        .await
        .is_ok()
        {
            tracing::info!(
                dst_peer_id,
                local_port,
                ?remote_mapped_addr,
                "tcp hole punch initiator connected to remote mapped addr with simultaneous connection"
            );
            return Ok(());
        }

        tracing::debug!(
            dst_peer_id,
            local_port,
            ?remote_mapped_addr,
            "tcp hole punch initiator sent syn to remote mapped addr"
        );

        let bind_addr =
            std::net::SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), local_port);
        let listener = self
            .host
            .bind_tcp(fallback_listener_options(
                self.socket_context.clone(),
                bind_addr,
            ))
            .await?;
        tracing::info!(
            dst_peer_id,
            local_port,
            local_addr = ?listener.local_addr()?,
            "tcp hole punch initiator listening"
        );

        crate::foundation::time::timeout(
            Duration::from_secs(10),
            accept_connections_inner(
                listener,
                self.transport_sink.clone(),
                dst_peer_id,
                #[cfg(feature = "mpquic")]
                mp_handoff,
            ),
        )
        .await??;

        tracing::info!(
            dst_peer_id,
            "tcp hole punch initiator accepted and added server tunnel"
        );
        Ok(())
    }

    async fn collect_peers_need_task(&self) -> Vec<TcpPunchTaskInfo> {
        let local_nat_type =
            NatType::try_from(self.stun.get_stun_info().tcp_nat_type).unwrap_or(NatType::Unknown);
        if is_symmetric_tcp_nat(local_nat_type) || local_nat_type == NatType::Unknown {
            tracing::trace!(
                ?local_nat_type,
                "tcp hole punch task collect skipped (symmetric)"
            );
            return Vec::new();
        }

        self.blacklist.cleanup();
        let policy = self.peer_source.p2p_policy_flags();
        let local_peer_id = self.peer_source.local_peer_id();
        #[cfg(feature = "mpquic")]
        let mut routed_peers = std::collections::HashSet::new();
        let mut peers_to_connect = Vec::new();
        for candidate in self.peer_source.candidates().await {
            let static_allowed = should_background_p2p_with_peer(
                candidate.feature_flag.as_ref(),
                false,
                policy.lazy_p2p,
                policy.disable_p2p,
                policy.need_p2p,
            );
            let dynamic_allowed = should_try_p2p_with_peer(
                candidate.feature_flag.as_ref(),
                false,
                policy.disable_p2p,
                policy.need_p2p,
            ) && candidate.has_recent_traffic;
            if !static_allowed && !dynamic_allowed {
                continue;
            }

            let peer_id = candidate.peer_id;
            if peer_id == local_peer_id {
                tracing::trace!(peer_id, "tcp hole punch task collect skip self");
                continue;
            }
            if self.blacklist.contains(peer_id) {
                tracing::debug!(peer_id, "tcp hole punch task collect skip blacklisted");
                continue;
            }

            #[cfg(feature = "mpquic")]
            routed_peers.insert(peer_id);

            #[cfg(feature = "mpquic")]
            let (slot, mp) = if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                let flags = peer_mgr.get_global_ctx().flags();
                let mp_cfg = flags
                    .mp
                    .clone()
                    .unwrap_or_else(crate::config::mp::gen_default_mp_config);
                let faketcp_punch_provider_enabled = mp_cfg
                    .providers
                    .iter()
                    .any(|provider| provider == "faketcp-punch");
                if mp_cfg.enabled
                    && faketcp_punch_provider_enabled
                    && peer_runs_mp(candidate.feature_flag.as_ref())
                {
                    (self.mp_punch_slot(peer_mgr, peer_id, &mp_cfg).await, true)
                } else {
                    ((!candidate.has_direct_connection).then_some(0), false)
                }
            } else {
                ((!candidate.has_direct_connection).then_some(0), false)
            };
            #[cfg(not(feature = "mpquic"))]
            let slot = (!candidate.has_direct_connection).then_some(0);

            let Some(slot) = slot else {
                tracing::trace!(peer_id, "tcp hole punch task collect skip already has peer");
                continue;
            };

            let peer_nat_type = candidate.tcp_nat_type;
            if peer_nat_type == NatType::Unknown {
                tracing::debug!(
                    peer_id,
                    ?peer_nat_type,
                    "tcp hole punch task collect skip peer unknown"
                );
                continue;
            }

            #[cfg(feature = "mpquic")]
            if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                if leave_initiating_to_peer(
                    local_mode_for_peer(peer_mgr, peer_id),
                    local_peer_id,
                    peer_id,
                    peer_nat_type,
                ) {
                    tracing::debug!(
                        peer_id,
                        ?peer_nat_type,
                        "tcp hole punch task collect skip, the peer initiates FakeTCP punches"
                    );
                    continue;
                }
            }

            tracing::info!(
                peer_id,
                local_peer_id,
                ?local_nat_type,
                ?peer_nat_type,
                slot,
                "tcp hole punch task collect add peer"
            );
            peers_to_connect.push(TcpPunchTaskInfo {
                dst_peer_id: peer_id,
                slot,
                #[cfg(feature = "mpquic")]
                mp,
            });
        }
        #[cfg(feature = "mpquic")]
        self.mp_punch_progress
            .retain(|peer_id, _| routed_peers.contains(peer_id));
        peers_to_connect
    }
}

struct TcpHolePunchPeerTaskLauncher<H, P>(Arc<TcpHolePunchConnectorData<H, P>>)
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource;

impl<H, P> Clone for TcpHolePunchPeerTaskLauncher<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait]
impl<H, P> PeerTaskLauncher for TcpHolePunchPeerTaskLauncher<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    type CollectPeerItem = TcpPunchTaskInfo;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<TcpPunchTaskInfo> {
        self.0.collect_peers_need_task().await
    }

    async fn launch_task(
        &self,
        item: TcpPunchTaskInfo,
    ) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let data = self.0.clone();
        #[cfg(feature = "mpquic")]
        let in_flight = MpPunchInFlight::new(
            data.clone(),
            |data| &data.mp_punch_progress,
            item.dst_peer_id,
            item.slot,
        );
        tokio::spawn(async move {
            #[cfg(feature = "mpquic")]
            let _in_flight = in_flight;
            data.punch_as_initiator(
                item.dst_peer_id,
                #[cfg(feature = "mpquic")]
                item.mp,
            )
            .await
        })
    }

    fn loop_interval_ms(&self) -> u64 {
        5000
    }
}

pub struct TcpHolePunchConnector<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource + HolePunchTunnelSink + HolePunchRpcRegistry,
{
    server: Arc<TcpHolePunchServer<H>>,
    client: PeerTaskManager<TcpHolePunchPeerTaskLauncher<H, P>>,
    peer_source: Arc<P>,
}

impl<H, P> TcpHolePunchConnector<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource + HolePunchTunnelSink + HolePunchRpcRegistry,
{
    pub fn new(
        peer_source: Arc<P>,
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        socket_context: SocketContext,
        client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedTcpSocket<H>>>,
        server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedTcpSocket<H>>>,
    ) -> Self {
        let transport_sink: Arc<TcpHolePunchTransportSinkFor<H>> =
            Arc::new(ProtocolTcpHolePunchTransportSink::new(
                client_protocol,
                server_protocol,
                peer_source.clone(),
            ));
        #[cfg(feature = "mpquic")]
        let peer_mgr = peer_source.clone().as_mp_peer_manager();
        let data = Arc::new(TcpHolePunchConnectorData {
            host: host.clone(),
            stun: stun.clone(),
            socket_context: socket_context.clone(),
            peer_source: peer_source.clone(),
            transport_sink: transport_sink.clone(),
            blacklist: TcpHolePunchBlacklist::new(),
            #[cfg(feature = "mpquic")]
            peer_mgr: peer_mgr.clone(),
            #[cfg(feature = "mpquic")]
            mp_punch_progress: DashMap::new(),
        });
        Self {
            server: TcpHolePunchServer::new(
                host,
                stun,
                socket_context,
                transport_sink,
                #[cfg(feature = "mpquic")]
                peer_mgr,
            ),
            client: PeerTaskManager::new_with_external_signal(
                TcpHolePunchPeerTaskLauncher(data),
                Some(peer_source.p2p_demand_notify()),
            ),
            peer_source,
        }
    }

    pub fn run(&self) {
        if self.peer_source.tcp_hole_punching_disabled() {
            tracing::debug!("tcp hole punch disabled by runtime configuration");
            return;
        }
        self.server.start();
        self.peer_source
            .register_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
        self.server.begin_stop();
        self.peer_source
            .unregister_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        self.server.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::tunnel::Tunnel;

    #[derive(Default)]
    struct MockProtocols {
        client_upgrades: AtomicUsize,
        server_upgrades: AtomicUsize,
        fail_client_upgrade: AtomicBool,
    }

    #[async_trait]
    impl ClientProtocolUpgrader<()> for MockProtocols {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "tcp"
        }

        async fn upgrade_client(
            &self,
            connected: ConnectedTransport<()>,
            _requested_url: url::Url,
        ) -> anyhow::Result<Box<dyn Tunnel>> {
            let ConnectedTransport::Tcp(()) = connected else {
                anyhow::bail!("expected TCP transport");
            };
            if self.fail_client_upgrade.load(Ordering::Relaxed) {
                anyhow::bail!("mock client upgrade failure");
            }
            self.client_upgrades.fetch_add(1, Ordering::Relaxed);
            Ok(crate::tunnel::ring::create_ring_tunnel_pair().0)
        }
    }

    #[async_trait]
    impl ServerProtocolUpgrader<()> for MockProtocols {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "tcp"
        }

        async fn upgrade_tcp(
            &self,
            _socket: (),
            _local_url: url::Url,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            self.server_upgrades.fetch_add(1, Ordering::Relaxed);
            Ok(ServerProtocolUpgrade::Tunnel(
                crate::tunnel::ring::create_ring_tunnel_pair().0,
            ))
        }

        async fn upgrade_udp(
            &self,
            _session: crate::socket::udp::UdpSession,
            _local_url: url::Url,
            _admission: Option<crate::connectivity::protocol::ServerProtocolAdmission>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("unexpected UDP transport")
        }

        async fn upgrade_byte_stream(
            &self,
            _socket: (),
            _local_url: url::Url,
            _remote_url: Option<url::Url>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("unexpected byte stream")
        }
    }

    #[derive(Default)]
    struct MockTunnelSink {
        clients: AtomicUsize,
        servers: AtomicUsize,
        fail_client_admission: AtomicBool,
    }

    #[async_trait]
    impl HolePunchTunnelSink for MockTunnelSink {
        async fn add_client_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::TcpHolePunch);
            if self.fail_client_admission.load(Ordering::Relaxed) {
                anyhow::bail!("mock client admission failure");
            }
            self.clients.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn add_server_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::TcpHolePunch);
            self.servers.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[tokio::test]
    async fn protocol_sink_upgrades_before_tcp_hole_punch_admission() {
        let protocols = Arc::new(MockProtocols::default());
        let tunnel_sink = Arc::new(MockTunnelSink::default());
        let sink = ProtocolTcpHolePunchTransportSink::new(
            protocols.clone(),
            protocols.clone(),
            tunnel_sink.clone(),
        );
        let url = url::Url::parse("tcp://198.51.100.1:11010").unwrap();

        sink.add_connected_transport((), url.clone(), TcpHolePunchAdmission::Client)
            .await
            .unwrap();
        sink.add_connected_transport((), url.clone(), TcpHolePunchAdmission::Server)
            .await
            .unwrap();
        sink.add_accepted_transport((), url).await.unwrap();

        assert_eq!(protocols.client_upgrades.load(Ordering::Relaxed), 2);
        assert_eq!(protocols.server_upgrades.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel_sink.clients.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel_sink.servers.load(Ordering::Relaxed), 2);

        protocols.fail_client_upgrade.store(true, Ordering::Relaxed);
        assert!(matches!(
            sink.add_connected_transport(
                (),
                url::Url::parse("tcp://198.51.100.1:11010").unwrap(),
                TcpHolePunchAdmission::Client,
            )
            .await,
            Err(TcpHolePunchTransportError::Upgrade(_))
        ));
        protocols
            .fail_client_upgrade
            .store(false, Ordering::Relaxed);
        tunnel_sink
            .fail_client_admission
            .store(true, Ordering::Relaxed);
        assert!(matches!(
            sink.add_connected_transport(
                (),
                url::Url::parse("tcp://198.51.100.1:11010").unwrap(),
                TcpHolePunchAdmission::Client,
            )
            .await,
            Err(TcpHolePunchTransportError::Admission(_))
        ));
    }

    #[test]
    fn bind_address_tracks_requested_family_and_port() {
        assert_eq!(
            bind_addr_for_port(1234, false),
            "0.0.0.0:1234".parse().unwrap()
        );
        assert_eq!(bind_addr_for_port(4321, true), "[::]:4321".parse().unwrap());
    }

    #[test]
    fn symmetric_tcp_nat_variants_are_ineligible_initiators() {
        assert!(is_symmetric_tcp_nat(NatType::Symmetric));
        assert!(is_symmetric_tcp_nat(NatType::SymmetricEasyInc));
        assert!(is_symmetric_tcp_nat(NatType::SymmetricEasyDec));
        assert!(!is_symmetric_tcp_nat(NatType::PortRestricted));
        assert!(!is_symmetric_tcp_nat(NatType::Unknown));
    }

    #[test]
    fn blacklist_tracks_and_cleans_entries() {
        let blacklist = TcpHolePunchBlacklist::new();
        assert!(!blacklist.contains(7));
        blacklist.insert(7);
        assert!(blacklist.contains(7));
        blacklist.cleanup();
        assert!(blacklist.contains(7));
    }

    #[test]
    fn fallback_listener_normalizes_context_to_ipv4() {
        let bind_addr = "0.0.0.0:23333".parse().unwrap();
        let context = SocketContext::default()
            .with_socket_mark(Some(0))
            .with_netns(Some(crate::socket::NetNamespace::new("test-netns")));

        let options = fallback_listener_options(context, bind_addr);

        assert_eq!(
            options.purpose,
            crate::socket::tcp::TcpListenPurpose::HolePunch
        );
        assert_eq!(options.bind.local_addr, Some(bind_addr));
        assert_eq!(options.bind.context.ip_version, IpVersion::V4);
        assert_eq!(options.bind.context.socket_mark, Some(0));
        assert_eq!(
            options
                .bind
                .context
                .netns
                .as_ref()
                .map(|netns| netns.token()),
            Some("test-netns")
        );
        assert!(options.bind.only_v6);
        assert_eq!(options.bind.reuse_addr, None);
        assert!(!options.bind.reuse_port);
    }
}
