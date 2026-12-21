use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Error};
use crossbeam::atomic::AtomicCell;
use quanta::Instant;
use rand::seq::SliceRandom as _;
use tokio::{net::UdpSocket, sync::Mutex, task::JoinSet};
use tokio_util::task::AbortOnDropHandle;
use zerocopy::FromBytes as _;

use crate::{
    config::PeerId,
    connectivity::{
        hole_punch::udp::{
            UdpHolePunchRuntime, UdpNatType, UdpSymPunchLock,
            client::apply_peer_easy_sym_port_offset,
            socket_array::UdpSocketArray,
        },
        mp::udp_hole_punch_transport::{
            FinishOutcome, UdpPunchRole, attach_new_tunnel, finish_with_provider_and_role,
            finish_with_role, mp_udp_provider_enabled, mp_udp_punch_enabled,
            normalize_mp_udp_provider,
        },
        stun::StunInfoProvider,
    },
    foundation::task::reap_joinset_background,
    packet::{
        HOLE_PUNCH_PACKET_BODY_LEN, UDP_TUNNEL_HEADER_SIZE, UDPTunnelHeader, UdpPacketType,
        new_hole_punch_packet,
    },
    peers::peer_manager::PeerManagerCore,
    proto::{
        peer_rpc::{
            SelectPunchListenerRequest, SelectPunchListenerResponse,
            SendPunchPacketBothEasySymRequest, SendPunchPacketBothEasySymResponse,
            SendPunchPacketConeRequest, SendPunchPacketEasySymRequest,
            SendPunchPacketHardSymRequest, SendPunchPacketHardSymResponse,
            UdpHolePunchRpcClientFactory,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::{
        IpVersion,
        udp::{UdpBindOptions, VirtualUdpSocket as _},
    },
};

const MAX_K1_FOR_RANDOM_HARD_SYM: u32 = 180;
const UDP_ARRAY_SIZE_FOR_HARD_SYM: usize = 84;
const UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM: usize = 25;
const REMOTE_WAIT_TIME_MS: u64 = 5000;
const MAX_MP_UDP_HOLE_PUNCH_LISTENERS: usize = 32;

fn mp_alt_dest_addrs(
    dest_addr: SocketAddr,
    alt_ips: Vec<crate::proto::common::Ipv4Addr>,
) -> Vec<SocketAddr> {
    let mut addrs = Vec::new();
    for ip in alt_ips.into_iter().map(Ipv4Addr::from) {
        let addr = SocketAddr::from((ip, dest_addr.port()));
        if !ip.is_unspecified() && !ip.is_multicast() && addr != dest_addr && !addrs.contains(&addr)
        {
            addrs.push(addr);
        }
    }
    addrs
}

fn mp_alt_public_ips(
    public_ips: &[String],
    mapped: SocketAddr,
) -> Vec<crate::proto::common::Ipv4Addr> {
    public_ips
        .iter()
        .filter_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .filter(|ip| IpAddr::V4(*ip) != mapped.ip())
        .map(Into::into)
        .collect()
}

fn easy_sym_ports(
    base_port_num: u32,
    max_port_num: u32,
    is_incremental: bool,
) -> Result<Vec<u16>, rpc_types::error::Error> {
    if !(1..=u16::MAX as u32).contains(&base_port_num) {
        return Err(anyhow::anyhow!("send_punch_packet_easy_sym invalid base port").into());
    }
    let max_port_num = max_port_num.max(1);
    let port_start = if is_incremental {
        base_port_num.saturating_add(1)
    } else {
        base_port_num.saturating_sub(max_port_num).max(1)
    };
    let port_end = if is_incremental {
        base_port_num
            .saturating_add(max_port_num)
            .min(u16::MAX as u32)
    } else {
        base_port_num.saturating_sub(1)
    };
    if port_end < port_start {
        return Ok(Vec::new());
    }
    Ok((port_start..=port_end).map(|port| port as u16).collect())
}

fn generate_shuffled_port_vec() -> Vec<u16> {
    let mut rng = rand::thread_rng();
    let mut port_vec: Vec<u16> = (1..=65535).collect();
    port_vec.shuffle(&mut rng);
    port_vec
}

pub(crate) async fn wait_for_hole_punch_packet(
    socket: &Arc<UdpSocket>,
    transaction_id: u32,
    timeout: Duration,
) -> Result<SocketAddr, Error> {
    let receive = async {
        let mut buf = [0u8; UDP_TUNNEL_HEADER_SIZE + HOLE_PUNCH_PACKET_BODY_LEN as usize];
        loop {
            let (len, remote_addr) = socket.recv_from(&mut buf).await?;
            if len != buf.len() {
                continue;
            }
            let Some(header) = UDPTunnelHeader::ref_from_prefix(&buf) else {
                continue;
            };
            if header.msg_type == UdpPacketType::HolePunch as u8
                && header.conn_id.get() == transaction_id
                && header.len.get() == HOLE_PUNCH_PACKET_BODY_LEN
            {
                return Ok(remote_addr);
            }
        }
    };
    tokio::time::timeout(timeout, receive)
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for UDP hole punch packet"))?
}

async fn wait_for_raw_mp_confirmation(
    socket: &Arc<UdpSocket>,
    transaction_id: u32,
    expected_quic_source: Option<SocketAddr>,
    timeout: Duration,
) -> Result<SocketAddr, Error> {
    let receive = async {
        let mut buf = [0u8; 2048];
        loop {
            let (len, remote_addr) = socket.peek_from(&mut buf).await?;
            let is_punch = len == UDP_TUNNEL_HEADER_SIZE + HOLE_PUNCH_PACKET_BODY_LEN as usize
                && UDPTunnelHeader::ref_from_prefix(&buf).is_some_and(|header| {
                    header.msg_type == UdpPacketType::HolePunch as u8
                        && header.conn_id.get() == transaction_id
                        && header.len.get() == HOLE_PUNCH_PACKET_BODY_LEN
                });
            // RFC 9000 section 17: fixed bit set on long and short headers.
            let is_quic = len > 0 && buf[0] & 0x40 == 0x40;
            if !is_punch && is_quic && expected_quic_source == Some(remote_addr) {
                return Ok(remote_addr);
            }
            socket.recv_from(&mut buf).await?;
            if is_punch {
                return Ok(remote_addr);
            }
        }
    };
    tokio::time::timeout(timeout, receive)
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for UDP hole punch packet"))?
}

fn spawn_confirmed_raw_mp_server_handoff(
    peer_mgr: Arc<PeerManagerCore>,
    peer_id: PeerId,
    socket: Arc<UdpSocket>,
    transaction_id: u32,
    expected_quic_source: Option<SocketAddr>,
    provider: String,
    lifetime_guard: Option<Arc<dyn Send + Sync>>,
) {
    tokio::spawn(async move {
        let remote_addr = match wait_for_raw_mp_confirmation(
            &socket,
            transaction_id,
            expected_quic_source,
            Duration::from_secs(5),
        )
        .await
        {
            Ok(remote_addr) => remote_addr,
            Err(error) => {
                tracing::info!(
                    ?error,
                    peer_id,
                    transaction_id,
                    provider,
                    "raw UDP punch did not confirm a server MP handoff"
                );
                return;
            }
        };
        let packet = new_hole_punch_packet(transaction_id, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
        for _ in 0..3 {
            if let Err(error) = socket.send_to(&packet, remote_addr).await {
                tracing::debug!(?error, ?remote_addr, "failed to answer confirmed raw UDP punch");
            }
        }
        let outcome = finish_with_provider_and_role(
            &peer_mgr,
            peer_id,
            socket,
            remote_addr,
            true,
            &provider,
            Some(UdpPunchRole::Server),
            lifetime_guard,
        )
        .await;
        match outcome {
            Ok(FinishOutcome::NewTunnel { tunnel, mp_role }) => {
                if let Err(error) = attach_new_tunnel(
                    &peer_mgr,
                    peer_id,
                    tunnel,
                    mp_role,
                    UdpPunchRole::Server,
                    false,
                )
                .await
                {
                    tracing::warn!(
                        ?error,
                        peer_id,
                        provider,
                        "failed to attach server MP UDP punch tunnel"
                    );
                }
            }
            Ok(FinishOutcome::PathAdded) => {
                tracing::info!(
                    peer_id,
                    provider,
                    ?remote_addr,
                    "raw UDP punch added server path to existing MPQUIC session"
                );
            }
            Err(error) => {
                tracing::warn!(
                    ?error,
                    peer_id,
                    provider,
                    ?remote_addr,
                    "failed to hand confirmed raw UDP punch to server MPQUIC"
                );
            }
        }
    });
}

async fn allow_punch_packet(
    peer_mgr: &PeerManagerCore,
    local_addr: Option<SocketAddr>,
    dest_ip: IpAddr,
) -> bool {
    let global_ctx = peer_mgr.get_global_ctx();
    let flags = global_ctx.flags();
    let Some(mp) = flags.mp.as_ref().filter(|m| m.enabled) else {
        return true;
    };
    let Some(pacer) = global_ctx.punch_pacer() else {
        return true;
    };
    let inventory = global_ctx.egress_inventory();
    pacer
        .allow(mp, inventory.as_deref(), local_addr, dest_ip)
        .await
}

async fn send_symmetric_hole_punch_packet(
    peer_mgr: &PeerManagerCore,
    ports: &[u16],
    public_ips: &[Ipv4Addr],
    socket: &Arc<UdpSocket>,
    transaction_id: u32,
) {
    let local_addr = socket.local_addr().ok();
    for port in ports {
        for ip in public_ips {
            let dest_addr = SocketAddr::V4(SocketAddrV4::new(*ip, *port));
            if !allow_punch_packet(peer_mgr, local_addr, dest_addr.ip()).await {
                continue;
            }
            let packet =
                new_hole_punch_packet(transaction_id, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
            if let Err(error) = socket.send_to(&packet, dest_addr).await {
                tracing::trace!(?error, ?dest_addr, "failed to send MP sym punch packet");
            }
        }
    }
}

struct MpRawUdpListener {
    socket: Arc<UdpSocket>,
    mapped_addr: SocketAddr,
    lifetime_guard: Option<Arc<dyn Send + Sync>>,
    last_select_time: AtomicCell<Instant>,
    last_active_time: AtomicCell<Instant>,
}

impl MpRawUdpListener {
    fn touch_and_clone(&self) -> (Arc<UdpSocket>, Option<Arc<dyn Send + Sync>>) {
        let now = Instant::now();
        self.last_select_time.store(now);
        self.last_active_time.store(now);
        (self.socket.clone(), self.lifetime_guard.clone())
    }
}

pub(super) struct MpUdpHolePunchServer<R>
where
    R: UdpHolePunchRuntime,
{
    peer_mgr: Arc<PeerManagerCore>,
    runtime: Arc<R>,
    stun: Arc<dyn StunInfoProvider>,
    sym_punch_lock: UdpSymPunchLock,
    listeners: Arc<Mutex<Vec<MpRawUdpListener>>>,
    shuffled_ports: Vec<u16>,
    both_easy_sym_task: Mutex<Option<AbortOnDropHandle<()>>>,
    tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
}

impl<R> MpUdpHolePunchServer<R>
where
    R: UdpHolePunchRuntime,
{
    pub(super) fn new(
        peer_mgr: Arc<PeerManagerCore>,
        runtime: Arc<R>,
        stun: Arc<dyn StunInfoProvider>,
        sym_punch_lock: UdpSymPunchLock,
    ) -> Arc<Self> {
        let tasks = Arc::new(std::sync::Mutex::new(JoinSet::new()));
        tokio::spawn(reap_joinset_background(
            Arc::downgrade(&tasks),
            "MpUdpHolePunchServer",
        ));
        let listeners = Arc::new(Mutex::new(Vec::<MpRawUdpListener>::new()));
        let listeners_bg = listeners.clone();
        tasks.lock().unwrap().spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                listeners_bg.lock().await.retain(|listener| {
                    listener.last_active_time.load().elapsed().as_secs() < 40
                        || listener.last_select_time.load().elapsed().as_secs() < 30
                        || Arc::strong_count(&listener.socket) > 1
                });
            }
        });
        Arc::new(Self {
            peer_mgr,
            runtime,
            stun,
            sym_punch_lock,
            listeners,
            shuffled_ports: generate_shuffled_port_vec(),
            both_easy_sym_task: Mutex::new(None),
            tasks,
        })
    }

    pub(super) fn stop(&self) {
        self.tasks.lock().unwrap().abort_all();
    }

    async fn find_mp_listener(
        &self,
        addr: &SocketAddr,
    ) -> Option<(Arc<UdpSocket>, Option<Arc<dyn Send + Sync>>)> {
        let locked = self.listeners.lock().await;
        locked
            .iter()
            .rev()
            .find(|listener| listener.mapped_addr == *addr)
            .map(MpRawUdpListener::touch_and_clone)
    }

    pub(super) async fn select_punch_listener(
        &self,
        input: &SelectPunchListenerRequest,
    ) -> rpc_types::error::Result<Option<SelectPunchListenerResponse>> {
        if !input.use_mp {
            return Ok(None);
        }
        let provider = normalize_mp_udp_provider(&input.mp_provider);
        let flags = self.peer_mgr.get_global_ctx().flags();
        if !mp_udp_provider_enabled(&flags, provider) {
            return Ok(None);
        }

        let virtual_socket = self
            .runtime
            .bind_udp(
                UdpBindOptions::hole_punch_control().with_context(
                    self.runtime
                        .socket_context()
                        .with_ip_version(IpVersion::V4),
                ),
            )
            .await
            .map_err(anyhow::Error::from)?;
        let raw_socket = virtual_socket.as_tokio_udp_socket().ok_or_else(|| {
            anyhow::anyhow!("UDP hole-punch socket does not expose raw tokio UdpSocket for MP")
        })?;
        let local_addr = raw_socket.local_addr().map_err(anyhow::Error::new)?;
        let resolve_public_mapping = provider != "udp-direct";
        let (mapped_addr, lifetime_guard) = if resolve_public_mapping {
            let resolved = self
                .runtime
                .resolve_udp_public_addr(virtual_socket.clone())
                .await
                .map_err(anyhow::Error::from)?;
            (
                resolved.mapped_addr,
                resolved
                    .port_mapping_lease
                    .map(|lease| Arc::new(lease) as Arc<dyn Send + Sync>),
            )
        } else {
            (
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, local_addr.port())),
                None,
            )
        };

        let now = Instant::now();
        {
            let mut locked = self.listeners.lock().await;
            locked.retain(|listener| {
                listener.last_active_time.load().elapsed().as_secs() < 40
                    || listener.last_select_time.load().elapsed().as_secs() < 30
                    || Arc::strong_count(&listener.socket) > 1
            });
            while locked.len() >= MAX_MP_UDP_HOLE_PUNCH_LISTENERS {
                if let Some((pos, _)) = locked
                    .iter()
                    .enumerate()
                    .filter(|(_, listener)| Arc::strong_count(&listener.socket) == 1)
                    .min_by_key(|(_, listener)| listener.last_select_time.load())
                {
                    locked.remove(pos);
                } else {
                    break;
                }
            }
            locked.push(MpRawUdpListener {
                socket: raw_socket,
                mapped_addr,
                lifetime_guard,
                last_select_time: AtomicCell::new(now),
                last_active_time: AtomicCell::new(now),
            });
        }

        let mp_alt_listener_ips = mp_alt_public_ips(&self.stun.get_stun_info().public_ip, mapped_addr);

        tracing::info!(
            ?mapped_addr,
            ?local_addr,
            provider,
            "raw MP UDP punch listener selected"
        );

        Ok(Some(SelectPunchListenerResponse {
            listener_mapped_addr: Some(mapped_addr.into()),
            transaction_id: None,
            mp_accepted: true,
            listener_local_addr: Some(local_addr.into()),
            mp_alt_listener_ips,
        }))
    }

    pub(super) async fn send_punch_packet_cone(
        &self,
        request: SendPunchPacketConeRequest,
    ) -> rpc_types::error::Result<()> {
        let listener_addr = request
            .listener_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_cone missing listener_mapped_addr"))?;
        let listener_addr = SocketAddr::from(listener_addr);
        let (listener, lifetime_guard) = self
            .find_mp_listener(&listener_addr)
            .await
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_cone failed to find MP listener"))?;

        let dest_addr = request
            .dest_addr
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_cone missing dest_addr"))?;
        let dest_addr = SocketAddr::from(dest_addr);
        let dest_ip = dest_addr.ip();
        if dest_ip.is_unspecified() || dest_ip.is_multicast() {
            return Err(anyhow::anyhow!("send_punch_packet_cone dest_ip is malformed").into());
        }
        let peer_id = request.requester_peer_id;
        if peer_id == 0 {
            return Err(anyhow::anyhow!("MP UDP punch request is missing requester_peer_id").into());
        }

        tracing::info!(
            peer_id,
            provider = %request.mp_provider,
            ?dest_addr,
            transaction_id = request.transaction_id,
            "waiting to hand confirmed raw UDP punch to MP"
        );
        spawn_confirmed_raw_mp_server_handoff(
            self.peer_mgr.clone(),
            peer_id,
            listener.clone(),
            request.transaction_id,
            Some(dest_addr),
            request.mp_provider.clone(),
            lifetime_guard,
        );

        let mut dest_addrs = vec![dest_addr];
        dest_addrs.extend(mp_alt_dest_addrs(dest_addr, request.mp_alt_dest_ips));

        let local_addr = listener.local_addr().ok();
        for _ in 0..request.packet_batch_count {
            for _ in 0..request.packet_count_per_batch {
                for addr in &dest_addrs {
                    if !allow_punch_packet(&self.peer_mgr, local_addr, addr.ip()).await {
                        continue;
                    }
                    let packet =
                        new_hole_punch_packet(request.transaction_id, HOLE_PUNCH_PACKET_BODY_LEN)
                            .into_bytes();
                    if let Err(error) = listener.send_to(&packet, addr).await {
                        tracing::error!(?error, "failed to send MP cone hole punch packet");
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(request.packet_interval_ms as u64)).await;
        }
        Ok(())
    }

    pub(super) async fn send_punch_packet_easy_sym(
        &self,
        request: SendPunchPacketEasySymRequest,
    ) -> rpc_types::error::Result<()> {
        let _locked = self
            .sym_punch_lock
            .try_lock()
            .map_err(|_| anyhow::anyhow!("sym punch lock is busy"))?;
        let listener_addr = request
            .listener_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_easy_sym missing listener_addr"))?;
        let listener_addr = SocketAddr::from(listener_addr);
        let (listener, lifetime_guard) = self
            .find_mp_listener(&listener_addr)
            .await
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_easy_sym failed to find MP listener"))?;
        let public_ips: Vec<Ipv4Addr> = request.public_ips.into_iter().map(Into::into).collect();
        if public_ips.is_empty() {
            return Err(anyhow::anyhow!("send_punch_packet_easy_sym got zero len public ip").into());
        }
        if request.requester_peer_id == 0 {
            return Err(anyhow::anyhow!("MP UDP punch request is missing requester_peer_id").into());
        }
        let ports = easy_sym_ports(
            request.base_port_num,
            request.max_port_num,
            request.is_incremental,
        )?;
        spawn_confirmed_raw_mp_server_handoff(
            self.peer_mgr.clone(),
            request.requester_peer_id,
            listener.clone(),
            request.transaction_id,
            None,
            "udp-punch".into(),
            lifetime_guard,
        );
        for _ in 0..2 {
            send_symmetric_hole_punch_packet(
                &self.peer_mgr,
                &ports,
                &public_ips,
                &listener,
                request.transaction_id,
            )
            .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }

    pub(super) async fn send_punch_packet_hard_sym(
        &self,
        request: SendPunchPacketHardSymRequest,
    ) -> rpc_types::error::Result<SendPunchPacketHardSymResponse> {
        let _locked = self
            .sym_punch_lock
            .try_lock()
            .map_err(|_| anyhow::anyhow!("sym punch lock is busy"))?;
        let listener_addr = request
            .listener_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_hard_sym missing listener_addr"))?;
        let listener_addr = SocketAddr::from(listener_addr);
        let (listener, lifetime_guard) = self
            .find_mp_listener(&listener_addr)
            .await
            .ok_or_else(|| anyhow::anyhow!("send_punch_packet_hard_sym failed to find MP listener"))?;
        let public_ips: Vec<Ipv4Addr> = request.public_ips.into_iter().map(Into::into).collect();
        if public_ips.is_empty() {
            return Err(anyhow::anyhow!("send_punch_packet_hard_sym got zero len public ip").into());
        }
        if request.requester_peer_id == 0 {
            return Err(anyhow::anyhow!("MP UDP punch request is missing requester_peer_id").into());
        }
        spawn_confirmed_raw_mp_server_handoff(
            self.peer_mgr.clone(),
            request.requester_peer_id,
            listener.clone(),
            request.transaction_id,
            None,
            "udp-punch".into(),
            lifetime_guard,
        );
        let len = self.shuffled_ports.len();
        let start = (request.port_index as usize) % len;
        let count = (MAX_K1_FOR_RANDOM_HARD_SYM as usize).min(len);
        let mut ports = Vec::with_capacity(count);
        for offset in 0..count {
            ports.push(self.shuffled_ports[(start + offset) % len]);
        }
        send_symmetric_hole_punch_packet(
            &self.peer_mgr,
            &ports,
            &public_ips,
            &listener,
            request.transaction_id,
        )
        .await;
        Ok(SendPunchPacketHardSymResponse {
            next_port_index: ((start + count) % len) as u32,
        })
    }

    pub(super) async fn send_punch_packet_both_easy_sym(
        &self,
        request: &SendPunchPacketBothEasySymRequest,
    ) -> rpc_types::error::Result<Option<SendPunchPacketBothEasySymResponse>> {
        if !request.use_mp || !mp_udp_punch_enabled(&self.peer_mgr.get_global_ctx().flags()) {
            return Ok(None);
        }
        if request.requester_peer_id == 0 {
            return Err(anyhow::anyhow!("MP UDP punch request is missing requester_peer_id").into());
        }
        let mut task_guard = self.both_easy_sym_task.lock().await;
        if let Some(existing) = task_guard.as_ref() {
            if !existing.is_finished() {
                return Ok(Some(SendPunchPacketBothEasySymResponse {
                    is_busy: true,
                    base_mapped_addr: None,
                    mp_accepted: true,
                }));
            }
        }
        let public_ip: Ipv4Addr = request
            .public_ip
            .ok_or_else(|| anyhow::anyhow!("public_ip is required"))?
            .into();
        let base_socket = self
            .runtime
            .bind_udp(
                UdpBindOptions::hole_punch_control().with_context(
                    self.runtime
                        .socket_context()
                        .with_ip_version(IpVersion::V4),
                ),
            )
            .await
            .map_err(anyhow::Error::from)?;
        let resolved = self
            .runtime
            .resolve_udp_public_addr(base_socket)
            .await
            .map_err(anyhow::Error::from)?;
        let base_mapped_addr = resolved.mapped_addr;

        let socket_count = (request.udp_socket_count as usize).clamp(1, 64);
        let udp_array = UdpSocketArray::new_with_context(
            socket_count,
            self.runtime.clone(),
            self.runtime
                .socket_context()
                .with_ip_version(IpVersion::V4),
        );
        udp_array.start().await.map_err(anyhow::Error::from)?;
        let tid = request.transaction_id;
        udp_array.add_intreast_tid(tid);

        let peer_mgr = self.peer_mgr.clone();
        let requester_peer_id = request.requester_peer_id;
        let dst_port_num = request.dst_port_num as u16;
        let wait_time_ms = request.wait_time_ms.min(8000);
        let punch_packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();

        *task_guard = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            let start = Instant::now();
            let dst = SocketAddr::V4(SocketAddrV4::new(public_ip, dst_port_num));
            while start.elapsed() < Duration::from_millis(wait_time_ms as u64) {
                if let Err(error) = udp_array.send_with_all(&punch_packet, dst).await {
                    tracing::error!(?error, "MP both_easy_sym server send failed");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                if let Some(punched) = udp_array.try_fetch_punched_socket(tid) {
                    let Some(raw_socket) = punched.socket.as_tokio_udp_socket() else {
                        break;
                    };
                    let remote_addr = punched.remote_addr;
                    for _ in 0..3 {
                        let _ = raw_socket.send_to(&punch_packet, remote_addr).await;
                    }
                    match finish_with_role(
                        &peer_mgr,
                        requester_peer_id,
                        raw_socket,
                        remote_addr,
                        true,
                        UdpPunchRole::Server,
                        None,
                    )
                    .await
                    {
                        Ok(FinishOutcome::NewTunnel { tunnel, mp_role }) => {
                            let _ = attach_new_tunnel(
                                &peer_mgr,
                                requester_peer_id,
                                tunnel,
                                mp_role,
                                UdpPunchRole::Server,
                                false,
                            )
                            .await;
                        }
                        Ok(FinishOutcome::PathAdded) => {}
                        Err(error) => {
                            tracing::warn!(?error, "MP both_easy_sym server finish failed");
                        }
                    }
                    break;
                }
            }
        })));

        Ok(Some(SendPunchPacketBothEasySymResponse {
            is_busy: false,
            base_mapped_addr: Some(base_mapped_addr.into()),
            mp_accepted: true,
        }))
    }
}

pub(super) enum MpUdpPunchOutcome {
    Done,
    NoMatch,
    FallbackLegacy,
    InvalidServiceKey,
}

async fn finish_client_mp_outcome(
    peer_mgr: &Arc<PeerManagerCore>,
    dst_peer_id: PeerId,
    outcome: FinishOutcome,
) -> Result<bool, Error> {
    match outcome {
        FinishOutcome::NewTunnel { tunnel, mp_role } => {
            attach_new_tunnel(
                peer_mgr,
                dst_peer_id,
                tunnel,
                mp_role,
                UdpPunchRole::Client,
                false,
            )
            .await?;
            Ok(true)
        }
        FinishOutcome::PathAdded => Ok(true),
    }
}

pub(super) async fn punch_mp_cone_to_cone<R>(
    peer_mgr: &Arc<PeerManagerCore>,
    runtime: &Arc<R>,
    stun: &Arc<dyn StunInfoProvider>,
    dst_peer_id: PeerId,
) -> Result<MpUdpPunchOutcome, Error>
where
    R: UdpHolePunchRuntime,
{
    let tid: u32 = rand::random();
    let requester_peer_id = peer_mgr.my_peer_id();
    let rpc_stub = peer_mgr
        .get_peer_rpc_mgr()
        .rpc_client()
        .scoped_client::<UdpHolePunchRpcClientFactory<BaseController>>(
            requester_peer_id,
            dst_peer_id,
            peer_mgr.network_name().to_owned(),
        );

    let resp = match rpc_stub
        .select_punch_listener(
            BaseController {
                timeout_ms: 4000,
                ..Default::default()
            },
            SelectPunchListenerRequest {
                force_new: false,
                prefer_port_mapping: true,
                use_mp: true,
                requester_peer_id,
                mp_provider: "udp-punch".into(),
                transaction_id: Some(tid),
            },
        )
        .await
    {
        Ok(resp) => resp,
        Err(rpc_types::error::Error::InvalidServiceKey(_, _)) => {
            return Ok(MpUdpPunchOutcome::InvalidServiceKey);
        }
        Err(error) => return Err(anyhow::Error::from(error)),
    };

    if !resp.mp_accepted {
        return Ok(MpUdpPunchOutcome::FallbackLegacy);
    }

    let remote_mapped_addr: SocketAddr = resp
        .listener_mapped_addr
        .ok_or_else(|| anyhow::anyhow!("select_punch_listener response missing mapped addr"))?
        .into();
    let remote_alt_addrs = mp_alt_dest_addrs(remote_mapped_addr, resp.mp_alt_listener_ips);

    let local_socket = runtime
        .bind_udp(
            UdpBindOptions::hole_punch_control()
                .with_context(runtime.socket_context().with_ip_version(IpVersion::V4)),
        )
        .await?;
    let resolved = runtime.resolve_udp_public_addr(local_socket.clone()).await?;
    let local_mapped_addr = resolved.mapped_addr;
    let lifetime_guard = resolved
        .port_mapping_lease
        .map(|lease| Arc::new(lease) as Arc<dyn Send + Sync>);

    let udp_array = UdpSocketArray::new_with_context(
        1,
        runtime.clone(),
        runtime.socket_context().with_ip_version(IpVersion::V4),
    );
    udp_array.add_new_socket(local_socket).await?;
    udp_array.add_intreast_tid(tid);

    let send_from_local = || async {
        for addr in std::iter::once(remote_mapped_addr).chain(remote_alt_addrs.iter().copied()) {
            let packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
            udp_array
                .send_with_all(&packet, addr)
                .await
                .with_context(|| "failed to send MP cone hole punch packet from local")?;
        }
        Ok::<(), Error>(())
    };
    send_from_local().await?;

    let mp_alt_dest_ips = mp_alt_public_ips(&stun.get_stun_info().public_ip, local_mapped_addr);
    let punch_task = AbortOnDropHandle::new(tokio::spawn(async move {
        if let Err(error) = rpc_stub
            .send_punch_packet_cone(
                BaseController {
                    timeout_ms: 4000,
                    ..Default::default()
                },
                SendPunchPacketConeRequest {
                    listener_mapped_addr: Some(remote_mapped_addr.into()),
                    dest_addr: Some(local_mapped_addr.into()),
                    transaction_id: tid,
                    packet_count_per_batch: 2,
                    packet_batch_count: 5,
                    packet_interval_ms: 400,
                    use_mp: true,
                    requester_peer_id,
                    mp_provider: "udp-punch".into(),
                    mp_alt_dest_ips,
                },
            )
            .await
        {
            tracing::error!(?error, "failed to call remote send MP cone punch packet");
        }
    }));

    let mut finish_time: Option<Instant> = None;
    while finish_time.is_none() || finish_time.as_ref().unwrap().elapsed().as_millis() < 1000 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if finish_time.is_none() && punch_task.is_finished() {
            finish_time = Some(Instant::now());
        }
        let Some(punched) = udp_array.try_fetch_punched_socket(tid) else {
            let _ = send_from_local().await;
            continue;
        };
        let Some(raw_socket) = punched.socket.as_tokio_udp_socket() else {
            anyhow::bail!("punched UDP socket does not expose raw tokio UdpSocket");
        };
        let remote_addr = punched.remote_addr;
        let packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
        for _ in 0..3 {
            raw_socket.send_to(&packet, remote_addr).await?;
        }
        for _ in 0..2 {
            match finish_with_role(
                peer_mgr,
                dst_peer_id,
                raw_socket.clone(),
                remote_addr,
                true,
                UdpPunchRole::Client,
                lifetime_guard.clone(),
            )
            .await
            {
                Ok(outcome) => {
                    if finish_client_mp_outcome(peer_mgr, dst_peer_id, outcome).await? {
                        return Ok(MpUdpPunchOutcome::Done);
                    }
                }
                Err(error) => {
                    tracing::error!(?error, "failed to connect MP cone punch socket");
                }
            }
        }
    }

    Ok(MpUdpPunchOutcome::NoMatch)
}

pub(super) async fn punch_mp_sym_to_cone<R>(
    peer_mgr: &Arc<PeerManagerCore>,
    runtime: &Arc<R>,
    stun: &Arc<dyn StunInfoProvider>,
    dst_peer_id: PeerId,
    my_nat_type: UdpNatType,
    round: u32,
    port_idx: &mut u32,
) -> Result<MpUdpPunchOutcome, Error>
where
    R: UdpHolePunchRuntime,
{
    let tid: u32 = rand::random();
    let requester_peer_id = peer_mgr.my_peer_id();
    let rpc_stub = peer_mgr
        .get_peer_rpc_mgr()
        .rpc_client()
        .scoped_client::<UdpHolePunchRpcClientFactory<BaseController>>(
            requester_peer_id,
            dst_peer_id,
            peer_mgr.network_name().to_owned(),
        );

    let resp = match rpc_stub
        .select_punch_listener(
            BaseController {
                timeout_ms: 4000,
                ..Default::default()
            },
            SelectPunchListenerRequest {
                force_new: false,
                prefer_port_mapping: true,
                use_mp: true,
                requester_peer_id,
                mp_provider: "udp-punch".into(),
                transaction_id: None,
            },
        )
        .await
    {
        Ok(resp) => resp,
        Err(rpc_types::error::Error::InvalidServiceKey(_, _)) => {
            return Ok(MpUdpPunchOutcome::InvalidServiceKey);
        }
        Err(error) => return Err(anyhow::Error::from(error)),
    };

    if !resp.mp_accepted {
        return Ok(MpUdpPunchOutcome::FallbackLegacy);
    }

    let remote_mapped_addr: SocketAddr = resp
        .listener_mapped_addr
        .ok_or_else(|| anyhow::anyhow!("select_punch_listener response missing mapped addr"))?
        .into();

    let public_ips: Vec<crate::proto::common::Ipv4Addr> = stun
        .get_stun_info()
        .public_ip
        .iter()
        .filter_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .map(Into::into)
        .collect();
    if public_ips.is_empty() {
        return Ok(MpUdpPunchOutcome::NoMatch);
    }

    let is_easy_sym = my_nat_type.get_inc_of_easy_sym();
    let base_port = if is_easy_sym.is_some() {
        let base_socket = runtime
            .bind_udp(
                UdpBindOptions::hole_punch_control()
                    .with_context(runtime.socket_context().with_ip_version(IpVersion::V4)),
            )
            .await?;
        let resolved = runtime.resolve_udp_public_addr(base_socket).await?;
        Some(resolved.mapped_addr.port())
    } else {
        None
    };

    let socket_count = if is_easy_sym.is_some() {
        UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM
    } else {
        UDP_ARRAY_SIZE_FOR_HARD_SYM
    };
    let udp_array = UdpSocketArray::new_with_context(
        socket_count,
        runtime.clone(),
        runtime.socket_context().with_ip_version(IpVersion::V4),
    );
    udp_array.start().await?;
    udp_array.add_intreast_tid(tid);

    let punch_packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
    udp_array
        .send_with_all(&punch_packet, remote_mapped_addr)
        .await?;

    if let (Some(is_incremental), Some(base_port)) = (is_easy_sym, base_port) {
        let _ = rpc_stub
            .send_punch_packet_easy_sym(
                BaseController {
                    timeout_ms: 4000,
                    ..Default::default()
                },
                SendPunchPacketEasySymRequest {
                    listener_mapped_addr: Some(remote_mapped_addr.into()),
                    public_ips,
                    transaction_id: tid,
                    base_port_num: base_port as u32,
                    max_port_num: 120,
                    is_incremental,
                    use_mp: true,
                    requester_peer_id,
                },
            )
            .await?;
    } else {
        let resp = rpc_stub
            .send_punch_packet_hard_sym(
                BaseController {
                    timeout_ms: 4000,
                    ..Default::default()
                },
                SendPunchPacketHardSymRequest {
                    listener_mapped_addr: Some(remote_mapped_addr.into()),
                    public_ips,
                    transaction_id: tid,
                    port_index: *port_idx,
                    round,
                    use_mp: true,
                    requester_peer_id,
                },
            )
            .await?;
        *port_idx = resp.next_port_index;
    }

    let deadline = Instant::now() + Duration::from_millis(2000);
    while Instant::now() < deadline {
        if let Some(punched) = udp_array.try_fetch_punched_socket(tid) {
            let Some(raw_socket) = punched.socket.as_tokio_udp_socket() else {
                anyhow::bail!("punched UDP socket does not expose raw tokio UdpSocket");
            };
            let remote_addr = punched.remote_addr;
            for _ in 0..3 {
                let _ = raw_socket.send_to(&punch_packet, remote_addr).await;
            }
            let outcome = finish_with_role(
                peer_mgr,
                dst_peer_id,
                raw_socket,
                remote_addr,
                true,
                UdpPunchRole::Client,
                None,
            )
            .await?;
            if finish_client_mp_outcome(peer_mgr, dst_peer_id, outcome).await? {
                return Ok(MpUdpPunchOutcome::Done);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    Ok(MpUdpPunchOutcome::NoMatch)
}

pub(super) async fn punch_mp_both_easy_sym<R>(
    peer_mgr: &Arc<PeerManagerCore>,
    runtime: &Arc<R>,
    stun: &Arc<dyn StunInfoProvider>,
    dst_peer_id: PeerId,
    my_nat_type: UdpNatType,
    peer_nat_type: UdpNatType,
) -> Result<MpUdpPunchOutcome, Error>
where
    R: UdpHolePunchRuntime,
{
    let Some(my_inc) = my_nat_type.get_inc_of_easy_sym() else {
        return Ok(MpUdpPunchOutcome::NoMatch);
    };
    let Some(peer_inc) = peer_nat_type.get_inc_of_easy_sym() else {
        return Ok(MpUdpPunchOutcome::NoMatch);
    };

    let base_socket = runtime
        .bind_udp(
            UdpBindOptions::hole_punch_control()
                .with_context(runtime.socket_context().with_ip_version(IpVersion::V4)),
        )
        .await?;
    let base_mapped_addr = runtime
        .resolve_udp_public_addr(base_socket)
        .await?
        .mapped_addr;
    let IpAddr::V4(my_public_ip) = base_mapped_addr.ip() else {
        return Ok(MpUdpPunchOutcome::NoMatch);
    };

    let tid: u32 = rand::random();
    let requester_peer_id = peer_mgr.my_peer_id();
    let rpc_stub = peer_mgr
        .get_peer_rpc_mgr()
        .rpc_client()
        .scoped_client::<UdpHolePunchRpcClientFactory<BaseController>>(
            requester_peer_id,
            dst_peer_id,
            peer_mgr.network_name().to_owned(),
        );
    let my_predicted_port = apply_peer_easy_sym_port_offset(base_mapped_addr.port(), my_inc);
    let resp = match rpc_stub
        .send_punch_packet_both_easy_sym(
            BaseController {
                timeout_ms: 2000,
                ..Default::default()
            },
            SendPunchPacketBothEasySymRequest {
                transaction_id: tid,
                public_ip: Some(my_public_ip.into()),
                dst_port_num: my_predicted_port as u32,
                udp_socket_count: UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM as u32,
                wait_time_ms: REMOTE_WAIT_TIME_MS as u32,
                use_mp: true,
                requester_peer_id,
            },
        )
        .await
    {
        Ok(resp) => resp,
        Err(rpc_types::error::Error::InvalidServiceKey(_, _)) => {
            return Ok(MpUdpPunchOutcome::InvalidServiceKey);
        }
        Err(error) => return Err(anyhow::Error::from(error)),
    };
    if !resp.mp_accepted {
        return Ok(MpUdpPunchOutcome::FallbackLegacy);
    }
    if resp.is_busy {
        return Ok(MpUdpPunchOutcome::NoMatch);
    }
    let Some(remote_base_addr) = resp.base_mapped_addr.map(SocketAddr::from) else {
        return Ok(MpUdpPunchOutcome::NoMatch);
    };
    let predicted_remote_port = apply_peer_easy_sym_port_offset(remote_base_addr.port(), peer_inc);
    let predicted_remote_addr = SocketAddr::new(remote_base_addr.ip(), predicted_remote_port);

    let udp_array = UdpSocketArray::new_with_context(
        UDP_ARRAY_SIZE_FOR_BOTH_EASY_SYM,
        runtime.clone(),
        runtime.socket_context().with_ip_version(IpVersion::V4),
    );
    udp_array.start().await?;
    udp_array.add_intreast_tid(tid);

    let _ = stun;
    let punch_packet = new_hole_punch_packet(tid, HOLE_PUNCH_PACKET_BODY_LEN).into_bytes();
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(REMOTE_WAIT_TIME_MS) {
        udp_array
            .send_with_all(&punch_packet, predicted_remote_addr)
            .await?;
        tokio::time::sleep(Duration::from_millis(100)).await;
        if let Some(punched) = udp_array.try_fetch_punched_socket(tid) {
            let Some(raw_socket) = punched.socket.as_tokio_udp_socket() else {
                anyhow::bail!("punched UDP socket does not expose raw tokio UdpSocket");
            };
            let remote_addr = punched.remote_addr;
            for _ in 0..3 {
                let _ = raw_socket.send_to(&punch_packet, remote_addr).await;
            }
            let outcome = finish_with_role(
                peer_mgr,
                dst_peer_id,
                raw_socket,
                remote_addr,
                true,
                UdpPunchRole::Client,
                None,
            )
            .await?;
            if finish_client_mp_outcome(peer_mgr, dst_peer_id, outcome).await? {
                return Ok(MpUdpPunchOutcome::Done);
            }
        }
    }

    Ok(MpUdpPunchOutcome::NoMatch)
}
