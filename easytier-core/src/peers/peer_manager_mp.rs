//! Multipath QUIC runtime orchestration, relay-next-hop transport, egress
//! inventory lifecycle, and dataplane classification for [`PeerManagerCore`].

use std::{
    collections::{BTreeSet, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use dashmap::DashMap;
use tokio::sync::{Mutex, mpsc};

use crate::{
    config::{PeerId, mp::gen_default_mp_config},
    connectivity::mp::{
        mp_path::{FirstHopHealth, FirstHopQuality, MpPathSpec},
        mp_relay::{RelayDatagram, RelayNextHopTransport, RelayPathIdentity, relay_path_spec},
        mp_session::{MpSessionManager, OfferPathResult},
    },
    egress::{
        egress_inventory::{EgressInventory, EgressInventoryEvent, EgressInventorySnapshot, EgressStableId},
        platform::build_url_from_socket_addr,
        transport_quality::{budget::EgressDirection, rate::WireBitrate},
    },
    packet::{PacketType, ZCPacket},
    peers::{
        PeerConnectionOrigin, PeerPacketFilter, PeerPacketFilterResult,
        conn::{peer::Peer, peer_map::PeerMap},
        context::{ArcPeerContext, CorePeerContext, PeerContext as _, PeerContextEvent},
        error::Error,
        foreign_network::client::ForeignNetworkClient,
        peer_manager::PeerManagerCore,
    },
    tunnel::Tunnel,
};

const MP_RELAY_PATH_BUDGET: usize = 2;

pub(super) struct MpPeerManagerState {
    pub(super) mp_session_manager: Arc<MpSessionManager>,
    pub(super) mp_relay_transport: Arc<RelayNextHopTransport>,
    pub(super) mp_relay_outbound_rx: Mutex<Option<mpsc::Receiver<RelayDatagram>>>,
    pub(super) mp_relay_tunnel_tx: mpsc::Sender<Box<dyn Tunnel>>,
    pub(super) mp_relay_tunnel_rx: Mutex<Option<mpsc::Receiver<Box<dyn Tunnel>>>>,
    pub(super) mp_relay_route_generation: Arc<AtomicU64>,
    pub(super) mp_relay_reconciling: Arc<AtomicBool>,
    pub(super) mp_relay_offer_backoff: DashMap<(PeerId, PeerId), (u32, Instant)>,
    pub(super) mp_started: AtomicBool,
}

impl MpPeerManagerState {
    pub(super) fn new(my_peer_id: PeerId, context: &Arc<CorePeerContext>) -> Self {
        let flags = context.flags();
        let mp_config = flags
            .mp
            .clone()
            .unwrap_or_else(gen_default_mp_config);
        let mp_session_manager = Arc::new(
            MpSessionManager::new_with_config(mp_config, context.egress_quality_manager().clone())
                .with_local_peer_id(my_peer_id)
                .with_reflector_socket_mark(flags.socket_mark),
        );
        let (mp_relay_transport, mp_relay_outbound_rx) = RelayNextHopTransport::new();
        let (mp_relay_tunnel_tx, mp_relay_tunnel_rx) = mpsc::channel(32);
        Self {
            mp_session_manager,
            mp_relay_transport,
            mp_relay_outbound_rx: Mutex::new(Some(mp_relay_outbound_rx)),
            mp_relay_tunnel_tx,
            mp_relay_tunnel_rx: Mutex::new(Some(mp_relay_tunnel_rx)),
            mp_relay_route_generation: Arc::new(AtomicU64::new(1)),
            mp_relay_reconciling: Arc::new(AtomicBool::new(false)),
            mp_relay_offer_backoff: DashMap::new(),
            mp_started: AtomicBool::new(false),
        }
    }
}

pub(super) fn direct_send_requires_non_mpquic_carrier(packet_type: u8) -> bool {
    packet_type == PacketType::MpRelayDatagram as u8
}

pub(super) fn relay_datagram_is_local_terminal(
    my_peer_id: PeerId,
    header_from_peer_id: PeerId,
    header_to_peer_id: PeerId,
    datagram: &RelayDatagram,
) -> Result<bool, &'static str> {
    if header_from_peer_id != datagram.source_peer_id
        || header_to_peer_id != datagram.destination_peer_id
    {
        return Err("relay datagram envelope does not match EasyTier peer header");
    }
    Ok(header_to_peer_id == my_peer_id)
}

pub(super) fn classify_mp_dataplane_tag(
    mp_session_manager: &MpSessionManager,
    msg: &mut ZCPacket,
) {
    let Some(hdr) = msg.peer_manager_header() else {
        return;
    };
    let packet_type = hdr.packet_type;
    if let Some(policy) = mp_session_manager.data_plane_hint() {
        let (tag, inner_flow) = match packet_type {
            t if t == PacketType::Data as u8 => {
                let (class, flow) = policy.classify_ip(msg.payload());
                (class.tag(), flow)
            }
            t if t == PacketType::KcpSrc as u8
                || t == PacketType::KcpDst as u8
                || t == PacketType::QuicSrc as u8
                || t == PacketType::QuicDst as u8 =>
            {
                // Wrapped KCP/QUIC proxy payloads are opaque transport frames,
                // never inner IP packets; keep them on stream bucket 0 so a
                // random 0x6x first byte is never misparsed as IPv6 and sprayed
                // across 64 reliable streams.
                (crate::tunnel::mp_dataplane::TrafficClass::Proxy.tag(), 0)
            }
            _ => (crate::tunnel::mp_dataplane::TrafficClass::EtControl.tag(), 0),
        };
        msg.set_mp_dataplane_tag(Some((tag, inner_flow)));
    } else if packet_type == PacketType::Data as u8 && mp_session_manager.sqm_enabled_hint() {
        let inner_flow = crate::tunnel::mp_dataplane::inner_flow_hash(msg.payload());
        msg.set_mp_dataplane_tag(Some((0, inner_flow)));
    }
}

fn resolve_per_device_ceilings(
    limits: &[crate::proto::common::MpEgressLimit],
    snapshot: &EgressInventorySnapshot,
) -> std::collections::HashMap<EgressStableId, WireBitrate> {
    let mut per_device = std::collections::HashMap::new();
    for limit in limits {
        if let Some(interface) = snapshot
            .interfaces
            .values()
            .find(|interface| interface.platform_name == limit.egress_device)
        {
            per_device.insert(interface.id.clone(), WireBitrate(limit.limit_bps));
        }
    }
    per_device
}

fn reapply_egress_ceiling(
    context: &CorePeerContext,
    flags: &crate::proto::common::Flags,
    snapshot: Option<&EgressInventorySnapshot>,
) {
    let global_ceiling = flags.egress_wire_limit_bps.map(WireBitrate);
    let per_device = match (flags.mp.as_ref(), snapshot) {
        (Some(mp), Some(snapshot)) if !mp.egress_limits.is_empty() => {
            resolve_per_device_ceilings(&mp.egress_limits, snapshot)
        }
        _ => std::collections::HashMap::new(),
    };
    context
        .egress_quality_manager()
        .set_static_ceiling(global_ceiling, per_device);
}

impl PeerManagerCore {
    pub fn get_mp_session_manager(&self) -> Arc<MpSessionManager> {
        self.mp.mp_session_manager.clone()
    }

    pub fn get_mp_relay_transport(&self) -> Arc<RelayNextHopTransport> {
        self.mp.mp_relay_transport.clone()
    }

    pub async fn start_mp_routines(self: &Arc<Self>) {
        if self.mp.mp_started.swap(true, Ordering::AcqRel) {
            return;
        }
        self.register_mp_relay_packet_processor().await;
        self.run_mp_peer_lifecycle_routine().await;
        self.run_mp_relay_data_plane().await;
        self.run_mp_relay_tunnel_attach().await;
        self.run_mp_relay_lifecycle().await;
        if let Some(inventory) = self.context.get_egress_inventory() {
            self.run_mp_egress_inventory_lifecycle((*inventory).clone())
                .await;
        }
        self.run_mp_control_routine().await;
    }

    async fn register_mp_relay_packet_processor(&self) {
        struct RelayMpPacketProcessor {
            my_peer_id: PeerId,
            peers: Arc<PeerMap>,
            foreign_network_client: Arc<ForeignNetworkClient>,
            context: Arc<CorePeerContext>,
            transport: Arc<RelayNextHopTransport>,
            session_manager: Arc<MpSessionManager>,
            tunnel_tx: mpsc::Sender<Box<dyn Tunnel>>,
        }

        #[async_trait::async_trait]
        impl PeerPacketFilter for RelayMpPacketProcessor {
            async fn try_process_packet_from_peer(&self, packet: ZCPacket) -> PeerPacketFilterResult {
                let Some(hdr) = packet.peer_manager_header() else {
                    return PeerPacketFilterResult::Pass(packet);
                };
                if hdr.packet_type != PacketType::MpRelayDatagram as u8 {
                    return PeerPacketFilterResult::Pass(packet);
                }
                let mp_config = self
                    .context
                    .flags()
                    .mp
                    .clone()
                    .unwrap_or_else(gen_default_mp_config);
                if !mp_config.enabled
                    || !mp_config
                        .providers
                        .iter()
                        .any(|provider| provider == "relay-next-hop")
                {
                    return PeerPacketFilterResult::Consumed;
                }
                let header_from_peer_id = hdr.from_peer_id.get();
                let header_to_peer_id = hdr.to_peer_id.get();
                let datagram = match RelayDatagram::decode(packet.payload()) {
                    Ok(datagram) => datagram,
                    Err(error) => {
                        tracing::warn!(?error, "dropping malformed relay MP datagram");
                        return PeerPacketFilterResult::Consumed;
                    }
                };
                let is_local_terminal = match relay_datagram_is_local_terminal(
                    self.my_peer_id,
                    header_from_peer_id,
                    header_to_peer_id,
                    &datagram,
                ) {
                    Ok(is_local_terminal) => is_local_terminal,
                    Err(error) => {
                        tracing::warn!(
                            header_from_peer_id,
                            header_to_peer_id,
                            envelope_source_peer_id = datagram.source_peer_id,
                            envelope_destination_peer_id = datagram.destination_peer_id,
                            error,
                            "dropping relay MP datagram with mismatched EasyTier header"
                        );
                        return PeerPacketFilterResult::Consumed;
                    }
                };
                if !is_local_terminal {
                    return PeerPacketFilterResult::Pass(packet);
                }
                let direct_peers = PeerManagerCore::relay_next_hop_candidates_from_maps(
                    &self.peers,
                    &self.foreign_network_client,
                    self.my_peer_id,
                )
                .await;
                let Some(reply_first_hop_peer_id) = direct_peers
                    .iter()
                    .copied()
                    .find(|peer_id| *peer_id == datagram.first_hop_peer_id)
                    .or_else(|| {
                        direct_peers
                            .into_iter()
                            .find(|peer_id| *peer_id != self.my_peer_id)
                    })
                else {
                    tracing::debug!(
                        source_peer_id = datagram.source_peer_id,
                        "relay MP destination has no direct peer for the reverse path"
                    );
                    return PeerPacketFilterResult::Consumed;
                };
                let admission = match self
                    .transport
                    .prepare_inbound(&datagram, reply_first_hop_peer_id)
                    .await
                {
                    Ok(admission) => admission,
                    Err(error) => {
                        tracing::warn!(?error, "dropping invalid relay MP datagram admission");
                        return PeerPacketFilterResult::Consumed;
                    }
                };
                if admission.created {
                    let admission_for_attach = admission;
                    let session_manager = self.session_manager.clone();
                    let transport = self.transport.clone();
                    let tunnel_tx = self.tunnel_tx.clone();
                    let peers = self.peers.clone();
                    let foreign_network_client = self.foreign_network_client.clone();
                    tokio::spawn(async move {
                        let egress_device = PeerManagerCore::relay_first_hop_egress_device(
                            &peers,
                            &foreign_network_client,
                            admission_for_attach.egress_first_hop_peer_id,
                        )
                        .await;
                        let spec = relay_path_spec(
                            admission_for_attach.identity,
                            admission_for_attach.carrier.clone(),
                            admission_for_attach.egress_first_hop_peer_id,
                            egress_device.as_deref(),
                        );
                        let remote_url = build_url_from_socket_addr(
                            &admission_for_attach.identity.remote_addr.to_string(),
                            "mpquic",
                        );
                        match session_manager
                            .offer_path_spec(
                                admission_for_attach.source_peer_id,
                                true,
                                spec,
                                remote_url,
                                "mpquic_relay_next_hop",
                            )
                            .await
                        {
                            Ok(OfferPathResult::NewTunnel(tunnel)) => {
                                if tunnel_tx.send(tunnel).await.is_err() {
                                    transport.retire_path_generation(
                                        &admission_for_attach.identity,
                                        admission_for_attach.generation,
                                    );
                                }
                            }
                            Ok(OfferPathResult::PathAdded) => {}
                            Err(error) => {
                                tracing::warn!(
                                    ?error,
                                    peer_id = admission_for_attach.source_peer_id,
                                    first_hop_peer_id =
                                        admission_for_attach.identity.first_hop_peer_id,
                                    "failed to attach relay MP carrier to TQUIC session"
                                );
                                transport.retire_path_generation(
                                    &admission_for_attach.identity,
                                    admission_for_attach.generation,
                                );
                            }
                        }
                    });
                }
                if let Err(error) = self.transport.deliver_inbound(datagram).await {
                    tracing::warn!(?error, "failed to deliver relay MP datagram to TQUIC");
                }
                PeerPacketFilterResult::Consumed
            }
        }

        self.add_packet_process_pipeline(Box::new(RelayMpPacketProcessor {
            my_peer_id: self.my_peer_id,
            peers: self.peers.clone(),
            foreign_network_client: self.foreign_network_client.clone(),
            context: self.context.clone(),
            transport: self.mp.mp_relay_transport.clone(),
            session_manager: self.mp.mp_session_manager.clone(),
            tunnel_tx: self.mp.mp_relay_tunnel_tx.clone(),
        }))
        .await;
    }

    async fn run_mp_peer_lifecycle_routine(&self) {
        let Some(mut event_receiver) = self.context.subscribe_peer_events() else {
            return;
        };
        let manager = self.mp.mp_session_manager.clone();
        self.tasks.lock().await.spawn(async move {
            loop {
                match event_receiver.recv().await {
                    Ok(PeerContextEvent::PeerRemoved(peer_id)) => {
                        manager.forget_peer(peer_id).await;
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        let forgotten = manager.forget_all_peers().await;
                        tracing::warn!(
                            skipped,
                            forgotten,
                            "MP peer lifecycle receiver lagged; discarded MP state"
                        );
                        event_receiver = event_receiver.resubscribe();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    fn invalidate_stale_egress_quality_scopes(
        context: &CorePeerContext,
        snapshot: &EgressInventorySnapshot,
        changed_or_removed: impl Iterator<Item = EgressStableId>,
    ) {
        let egress_quality = context.egress_quality_manager();
        for stable_id in changed_or_removed {
            let current_generation = snapshot
                .interfaces
                .get(&stable_id)
                .map(|interface| interface.generation)
                .unwrap_or(u64::MAX);
            for direction in [EgressDirection::Egress, EgressDirection::Ingress] {
                egress_quality.invalidate_stale_generations(
                    &stable_id,
                    direction,
                    current_generation,
                );
            }
        }
    }

    pub(crate) fn get_global_ctx(&self) -> ArcPeerContext {
        self.context.clone()
    }

    async fn run_mp_egress_inventory_lifecycle(&self, inventory: EgressInventory) {
        let mut event_receiver = inventory.subscribe();
        let manager = self.mp.mp_session_manager.clone();
        let p2p_demand_notify = self.p2p_demand_notify();
        let context = self.context.clone();
        self.tasks.lock().await.spawn(async move {
            let initial = inventory.snapshot();
            reapply_egress_ceiling(&context, &context.flags(), Some(&initial));
            let _ = manager.reconcile_egress_bindings(&initial).await;
            loop {
                match event_receiver.recv().await {
                    Ok(EgressInventoryEvent::Reconciled { snapshot, diff, .. }) => {
                        Self::invalidate_stale_egress_quality_scopes(
                            &context,
                            &snapshot,
                            diff.changed.iter().chain(diff.removed.iter()).cloned(),
                        );
                        let flags = context.flags();
                        reapply_egress_ceiling(&context, &flags, Some(&snapshot));
                        let retired = manager
                            .reconcile_egress_bindings(&snapshot)
                            .await
                            .unwrap_or(0);
                        let mp_enabled = flags.mp.as_ref().is_some_and(|m| m.enabled);
                        if mp_enabled
                            && (retired > 0 || !diff.changed.is_empty() || !diff.removed.is_empty())
                        {
                            p2p_demand_notify.notify();
                        }
                    }
                    Ok(
                        EgressInventoryEvent::RefreshFailed { .. }
                        | EgressInventoryEvent::WatchFailed { .. },
                    ) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        let snapshot = inventory.snapshot();
                        reapply_egress_ceiling(&context, &context.flags(), Some(&snapshot));
                        let _ = manager.reconcile_egress_bindings(&snapshot).await;
                        event_receiver = event_receiver.resubscribe();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    async fn run_mp_control_routine(self: &Arc<Self>) {
        let manager = self.mp.mp_session_manager.clone();
        let context = self.context.clone();
        let remote_rx_bps_cache: Arc<DashMap<PeerId, u64>> = Arc::new(DashMap::new());
        {
            let cache = remote_rx_bps_cache.clone();
            manager
                .set_remote_rx_bps_lookup(Some(Arc::new(move |peer_id: PeerId| {
                    cache.get(&peer_id).map(|entry| *entry)
                })))
                .await;
        }
        let remote_caps_cache: Arc<DashMap<PeerId, u32>> = Arc::new(DashMap::new());
        {
            let cache = remote_caps_cache.clone();
            manager
                .set_remote_dataplane_caps_lookup(Some(Arc::new(move |peer_id: PeerId| {
                    cache.get(&peer_id).map(|entry| *entry)
                })))
                .await;
        }
        let peer_manager_weak = Arc::downgrade(self);
        self.tasks.lock().await.spawn(async move {
            let mut applied = None;
            let mut applied_static_limit: Option<(
                Option<u64>,
                Vec<crate::proto::common::MpEgressLimit>,
            )> = None;
            loop {
                let Some(peer_manager) = peer_manager_weak.upgrade() else {
                    break;
                };
                {
                    let peer_map = peer_manager.get_peer_map();
                    let mut known_peers: HashSet<PeerId> =
                        peer_map.list_peers().into_iter().collect();
                    known_peers.extend(
                        manager
                            .active_sessions()
                            .await
                            .into_iter()
                            .map(|(peer_id, _)| peer_id),
                    );
                    for peer_id in &known_peers {
                        let info = peer_map.get_route_peer_info(*peer_id).await;
                        match info.as_ref().and_then(|info| info.mp_max_rx_bps) {
                            Some(rx_bps) => {
                                remote_rx_bps_cache.insert(*peer_id, rx_bps);
                            }
                            None => {
                                remote_rx_bps_cache.remove(peer_id);
                            }
                        }
                        match info.as_ref().and_then(|info| info.mp_dataplane_caps) {
                            Some(caps) => {
                                remote_caps_cache.insert(*peer_id, caps);
                            }
                            None => {
                                remote_caps_cache.remove(peer_id);
                            }
                        }
                    }
                    remote_rx_bps_cache.retain(|peer_id, _| known_peers.contains(peer_id));
                    remote_caps_cache.retain(|peer_id, _| known_peers.contains(peer_id));
                }
                let flags = context.flags();
                let config = flags.mp.clone().unwrap_or_else(gen_default_mp_config);
                let desired_ceiling = (flags.egress_wire_limit_bps, config.egress_limits.clone());
                if applied_static_limit.as_ref() != Some(&desired_ceiling) {
                    let snapshot = context.get_egress_inventory().map(|inv| inv.snapshot());
                    reapply_egress_ceiling(&context, &flags, snapshot.as_deref());
                    applied_static_limit = Some(desired_ceiling);
                }
                if applied.as_ref() != Some(&config) {
                    match manager.set_config(config.clone()).await {
                        Ok(()) => {
                            if !config.enabled
                                || !config
                                    .providers
                                    .iter()
                                    .any(|provider| provider == "relay-next-hop")
                            {
                                let bridge_entries = peer_manager
                                    .mp
                                    .mp_relay_transport
                                    .retire_all_paths()
                                    .len();
                                if bridge_entries > 0 {
                                    tracing::info!(
                                        bridge_entries,
                                        "cleared relay MP carriers after config disabled relay-next-hop"
                                    );
                                }
                            }
                            applied = Some(config.clone());
                        }
                        Err(error) => {
                            tracing::warn!(?error, "failed to apply MP config");
                        }
                    }
                }
                if config.enabled {
                    let peer_ctx: ArcPeerContext = context.clone();
                    match manager
                        .reconcile_manual_paths(&peer_ctx, peer_manager.my_peer_id)
                        .await
                    {
                        Ok(offers) => {
                            for offer in offers {
                                if let OfferPathResult::NewTunnel(tunnel) = offer.outcome {
                                    let res = if offer.is_server {
                                        peer_manager.add_tunnel_as_server(tunnel).await
                                    } else {
                                        peer_manager
                                            .add_client_tunnel_with_peer_id_hint(
                                                tunnel,
                                                PeerConnectionOrigin::Manual,
                                                Some(offer.peer_id),
                                            )
                                            .await
                                            .map(|_| ())
                                    };
                                    if let Err(error) = res {
                                        tracing::warn!(?error, "manual MP tunnel handshake failed");
                                    }
                                }
                            }
                        }
                        Err(error) => tracing::warn!(?error, "manual MP path reconcile failed"),
                    }
                    if peer_manager
                        .mp
                        .mp_relay_reconciling
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        let reconciling = peer_manager.clone();
                        tokio::spawn(async move {
                            struct ClearOnDrop(Arc<AtomicBool>);
                            impl Drop for ClearOnDrop {
                                fn drop(&mut self) {
                                    self.0.store(false, Ordering::Release);
                                }
                            }
                            let _clear = ClearOnDrop(reconciling.mp.mp_relay_reconciling.clone());
                            reconciling.reconcile_mp_relay_next_hops().await;
                        });
                    }
                    match manager.run_control_tick().await {
                        Ok(tick) => {
                            if tick.reaped_sessions > 0 {
                                peer_manager.p2p_demand_notify().notify();
                            }
                        }
                        Err(error) => tracing::warn!(?error, "MP control tick failed"),
                    }
                }
                let sleep_duration = Duration::from_millis(config.control_interval_ms.max(1));
                drop(peer_manager);
                tokio::time::sleep(sleep_duration).await;
            }
        });
    }

    async fn send_relay_datagram_to_first_hop(
        peers: &PeerMap,
        foreign_network_client: &ForeignNetworkClient,
        packet: ZCPacket,
        first_hop_peer_id: PeerId,
    ) -> Result<(), Error> {
        if peers
            .get_peer_by_id(first_hop_peer_id)
            .is_some_and(|peer| peer.has_live_non_mpquic_conns())
        {
            return peers
                .send_msg_directly_excluding_mpquic(packet, first_hop_peer_id)
                .await;
        }
        foreign_network_client
            .get_peer_map()
            .send_msg_directly_excluding_mpquic(packet, first_hop_peer_id)
            .await
    }

    async fn run_mp_relay_data_plane(self: &Arc<Self>) {
        let Some(mut outbound_rx) = self.mp.mp_relay_outbound_rx.lock().await.take() else {
            return;
        };
        let my_peer_id = self.my_peer_id;
        let peers = self.peers.clone();
        let foreign_network_client = self.foreign_network_client.clone();
        self.tasks.lock().await.spawn(async move {
            while let Some(datagram) = outbound_rx.recv().await {
                if datagram.egress_first_hop_peer_id == my_peer_id {
                    tracing::warn!(
                        ?datagram.destination_peer_id,
                        "dropping relay MP datagram whose selected first hop is self"
                    );
                    continue;
                }
                let first_hop_peer_id = datagram.egress_first_hop_peer_id;
                let destination_peer_id = datagram.destination_peer_id;
                let route_generation = datagram.route_generation;
                let mut packet = ZCPacket::new_with_payload(&datagram.encode());
                packet.fill_peer_manager_hdr(
                    my_peer_id,
                    destination_peer_id,
                    PacketType::MpRelayDatagram as u8,
                );
                packet
                    .mut_peer_manager_header()
                    .expect("fresh relay MP packet has a peer manager header")
                    .set_not_send_to_tun(true);
                if let Err(error) = Self::send_relay_datagram_to_first_hop(
                    &peers,
                    &foreign_network_client,
                    packet,
                    first_hop_peer_id,
                )
                .await
                {
                    tracing::warn!(
                        ?error,
                        first_hop_peer_id,
                        destination_peer_id,
                        route_generation,
                        "relay MP first-hop delivery failed"
                    );
                }
            }
        });
    }

    async fn run_mp_relay_tunnel_attach(self: &Arc<Self>) {
        let Some(mut tunnel_rx) = self.mp.mp_relay_tunnel_rx.lock().await.take() else {
            return;
        };
        let peer_manager_weak = Arc::downgrade(self);
        self.tasks.lock().await.spawn(async move {
            while let Some(tunnel) = tunnel_rx.recv().await {
                let Some(peer_manager) = peer_manager_weak.upgrade() else {
                    break;
                };
                if let Err(error) = peer_manager.add_tunnel_as_server(tunnel).await {
                    tracing::warn!(?error, "relay MP server tunnel handshake failed");
                }
            }
        });
    }

    async fn relay_next_hop_candidates(&self) -> Vec<PeerId> {
        Self::relay_next_hop_candidates_from_maps(
            &self.peers,
            &self.foreign_network_client,
            self.my_peer_id,
        )
        .await
    }

    async fn relay_first_hop_qualities(&self) -> Vec<(PeerId, Option<FirstHopQuality>)> {
        self.relay_next_hop_candidates()
            .await
            .into_iter()
            .map(|peer_id| {
                let quality =
                    Self::relay_first_hop_peer(&self.peers, &self.foreign_network_client, peer_id)
                        .and_then(|peer| FirstHopQuality::best_of(&peer.non_mpquic_link_quality()));
                (peer_id, quality)
            })
            .collect()
    }

    fn rank_relay_first_hops(hops: &[(PeerId, Option<FirstHopQuality>)]) -> Vec<PeerId> {
        let mut ranked = hops
            .iter()
            .map(|&(peer_id, quality)| match quality {
                Some(quality) => (quality.health(), quality.latency_micros, peer_id),
                None => (FirstHopHealth::Unreachable, u64::MAX, peer_id),
            })
            .collect::<Vec<_>>();
        ranked.sort_unstable();
        ranked.into_iter().map(|(_, _, peer_id)| peer_id).collect()
    }

    async fn relay_next_hop_candidates_from_maps(
        peers: &PeerMap,
        foreign_network_client: &ForeignNetworkClient,
        my_peer_id: PeerId,
    ) -> Vec<PeerId> {
        let primary = peers.list_peers_with_non_mpquic_conn().await;
        let foreign = foreign_network_client
            .get_peer_map()
            .list_peers_with_non_mpquic_conn()
            .await;
        let mut candidates: BTreeSet<_> = primary.into_iter().collect();
        candidates.extend(foreign);
        candidates.remove(&my_peer_id);
        candidates.into_iter().collect()
    }

    fn relay_first_hop_peer(
        peers: &PeerMap,
        foreign_network_client: &ForeignNetworkClient,
        peer_id: PeerId,
    ) -> Option<Arc<Peer>> {
        peers
            .get_peer_by_id(peer_id)
            .or_else(|| foreign_network_client.get_peer_map().get_peer_by_id(peer_id))
    }

    async fn relay_first_hop_egress_device(
        peers: &PeerMap,
        foreign_network_client: &ForeignNetworkClient,
        first_hop_peer_id: PeerId,
    ) -> Option<String> {
        let conns = if let Some(conns) = peers.list_peer_conns(first_hop_peer_id).await {
            conns
        } else {
            foreign_network_client
                .get_peer_map()
                .list_peer_conns(first_hop_peer_id)
                .await?
        };
        let tunnel = conns
            .into_iter()
            .filter_map(|conn| conn.tunnel)
            .find(|tunnel| !tunnel.tunnel_type.starts_with("mpquic"))?;
        let socket_addr = |url: &crate::proto::common::Url| -> Option<std::net::SocketAddr> {
            let url = url::Url::parse(&url.url).ok()?;
            let port = url.port()?;
            match url.host()? {
                url::Host::Ipv4(ip) => Some((ip, port).into()),
                url::Host::Ipv6(ip) => Some((ip, port).into()),
                url::Host::Domain(host) => Some((host.parse::<std::net::IpAddr>().ok()?, port).into()),
            }
        };
        let remote = tunnel
            .resolved_remote_addr
            .as_ref()
            .and_then(socket_addr)
            .or_else(|| tunnel.remote_addr.as_ref().and_then(socket_addr))?;
        let local = tunnel.local_addr.as_ref().and_then(socket_addr);
        tokio::task::spawn_blocking(move || {
            crate::connectivity::mp::mp_relay::first_hop_egress_device(local, remote)
        })
        .await
        .ok()
        .flatten()
    }

    fn relay_seed_destinations(
        my_peer_id: PeerId,
        active_sessions: Vec<(PeerId, bool)>,
        routes: Vec<(PeerId, PeerId, bool)>,
        first_hops: &[PeerId],
    ) -> Vec<PeerId> {
        let first_hops = first_hops.iter().copied().collect::<BTreeSet<_>>();
        let served = active_sessions
            .iter()
            .filter(|(_, is_server)| *is_server)
            .map(|(peer_id, _)| *peer_id)
            .collect::<BTreeSet<_>>();
        let mut destinations = active_sessions
            .into_iter()
            .filter(|(_, is_server)| !is_server)
            .map(|(peer_id, _)| peer_id)
            .collect::<BTreeSet<_>>();
        for (peer_id, next_hop_peer_id, mp_enabled) in routes {
            if mp_enabled
                && peer_id > my_peer_id
                && !served.contains(&peer_id)
                && peer_id != next_hop_peer_id
                && first_hops.contains(&next_hop_peer_id)
            {
                destinations.insert(peer_id);
            }
        }
        destinations.into_iter().collect()
    }

    fn relay_offer_backoff(offers: u32) -> Duration {
        Duration::from_secs(10u64 << offers.saturating_sub(1).min(5)).min(Duration::from_secs(60))
    }

    fn relay_next_hop_is_live(
        peers: &PeerMap,
        foreign_network_client: &ForeignNetworkClient,
        peer_id: PeerId,
    ) -> bool {
        peers
            .get_peer_by_id(peer_id)
            .is_some_and(|peer| peer.has_live_non_mpquic_conns())
            || foreign_network_client
                .get_peer_map()
                .get_peer_by_id(peer_id)
                .is_some_and(|peer| peer.has_live_non_mpquic_conns())
    }

    async fn reconcile_mp_relay_next_hops(self: &Arc<Self>) {
        let config = self
            .context
            .flags()
            .mp
            .clone()
            .unwrap_or_else(gen_default_mp_config);
        if !config.enabled
            || !config
                .providers
                .iter()
                .any(|provider| provider == "relay-next-hop")
        {
            return;
        }
        let first_hops = Self::rank_relay_first_hops(&self.relay_first_hop_qualities().await);
        let destinations = Self::relay_seed_destinations(
            self.my_peer_id,
            self.mp.mp_session_manager.active_sessions().await,
            self.get_route()
                .list_routes()
                .await
                .into_iter()
                .map(|route| {
                    let mp_enabled = route.feature_flag.is_some_and(|flag| flag.mp_enabled);
                    (route.peer_id, route.next_hop_peer_id, mp_enabled)
                })
                .collect(),
            &first_hops,
        );
        self.mp
            .mp_relay_offer_backoff
            .retain(|(destination, _), _| destinations.contains(destination));
        let route_generation = self.mp.mp_relay_route_generation.load(Ordering::Relaxed);
        for destination_peer_id in destinations {
            let mut relay_paths = self
                .mp
                .mp_session_manager
                .live_relay_path_count(destination_peer_id)
                .await;
            for &first_hop_peer_id in &first_hops {
                if first_hop_peer_id == self.my_peer_id || first_hop_peer_id == destination_peer_id
                {
                    continue;
                }
                let backoff_key = (destination_peer_id, first_hop_peer_id);
                if self
                    .mp
                    .mp_session_manager
                    .has_live_relay_egress(destination_peer_id, first_hop_peer_id)
                    .await
                {
                    self.mp.mp_relay_offer_backoff.remove(&backoff_key);
                    continue;
                }
                if relay_paths >= MP_RELAY_PATH_BUDGET {
                    continue;
                }
                let now = Instant::now();
                let offers = match self.mp.mp_relay_offer_backoff.get(&backoff_key) {
                    Some(entry) if now.duration_since(entry.1) < Self::relay_offer_backoff(entry.0) => {
                        continue;
                    }
                    Some(entry) => entry.0.saturating_add(1),
                    None => 1,
                };
                self.mp.mp_relay_offer_backoff.insert(backoff_key, (offers, now));

                let identity = RelayPathIdentity::from_origin(
                    self.my_peer_id,
                    destination_peer_id,
                    first_hop_peer_id,
                    route_generation,
                );
                let remote_addr = identity.remote_addr;
                let carrier = self.mp.mp_relay_transport.open_source_path(identity);
                let egress_device = Self::relay_first_hop_egress_device(
                    &self.peers,
                    &self.foreign_network_client,
                    first_hop_peer_id,
                )
                .await;
                let spec = relay_path_spec(
                    identity,
                    carrier,
                    first_hop_peer_id,
                    egress_device.as_deref(),
                );
                let key = spec.key;
                let remote_url = build_url_from_socket_addr(&remote_addr.to_string(), "mpquic");
                relay_paths += 1;
                match self
                    .mp
                    .mp_session_manager
                    .offer_path_spec(
                        destination_peer_id,
                        false,
                        spec,
                        remote_url,
                        "mpquic_relay_next_hop",
                    )
                    .await
                {
                    Ok(OfferPathResult::PathAdded) => {}
                    Ok(OfferPathResult::NewTunnel(tunnel)) => {
                        if let Err(error) = self
                            .add_client_tunnel_with_peer_id_hint(
                                tunnel,
                                PeerConnectionOrigin::Manual,
                                Some(destination_peer_id),
                            )
                            .await
                        {
                            tracing::warn!(
                                ?error,
                                destination_peer_id,
                                first_hop_peer_id,
                                "relay MP client tunnel handshake failed; retiring carrier"
                            );
                            let _ = self
                                .mp
                                .mp_session_manager
                                .retire_path(destination_peer_id, &key)
                                .await;
                            self.mp.mp_relay_transport.retire_path(&identity);
                        }
                    }
                    Err(error) => {
                        tracing::debug!(
                            ?error,
                            destination_peer_id,
                            first_hop_peer_id,
                            "relay MP candidate is not usable yet"
                        );
                        self.mp.mp_relay_transport.retire_path(&identity);
                    }
                }
            }
        }
    }

    async fn run_mp_relay_lifecycle(self: &Arc<Self>) {
        let Some(mut event_receiver) = self.context.subscribe_peer_events() else {
            return;
        };
        let peers = self.peers.clone();
        let foreign_network_client = self.foreign_network_client.clone();
        let manager = self.mp.mp_session_manager.clone();
        let transport = self.mp.mp_relay_transport.clone();
        let route_generation = self.mp.mp_relay_route_generation.clone();
        self.tasks.lock().await.spawn(async move {
            loop {
                let removed_peer_id = match event_receiver.recv().await {
                    Ok(PeerContextEvent::PeerConnAdded) => {
                        route_generation.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    Ok(PeerContextEvent::PeerConnRemoved) => {
                        route_generation.fetch_add(1, Ordering::Relaxed);
                        transport.prune_dead_paths();
                        continue;
                    }
                    Ok(PeerContextEvent::PeerRemoved(peer_id)) => {
                        route_generation.fetch_add(1, Ordering::Relaxed);
                        transport.prune_dead_paths();
                        peer_id
                    }
                    Ok(_) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, "relay MP lifecycle event receiver lagged");
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
                if Self::relay_next_hop_is_live(&peers, &foreign_network_client, removed_peer_id) {
                    continue;
                }
                for identity in transport.paths_for_egress_first_hop(removed_peer_id) {
                    if let Ok(true) = manager
                        .retire_path_by_addresses(
                            identity.destination_peer_id,
                            identity.local_addr,
                            identity.remote_addr,
                        )
                        .await
                    {
                        transport.retire_path(&identity);
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress::{
        egress_inventory::{EgressInterfaceSnapshot, EgressKind, OperState, WatchMode},
        egress_quality::{EgressQualityConfig, EgressQualityManager},
    };
    use crate::proto::common::{MpDataPlaneConfig, MpEgressLimit};

    #[test]
    fn resolve_per_device_ceilings_matches_by_platform_name_and_skips_unknown_names() {
        let iface = |ifindex: u32, name: &str| EgressInterfaceSnapshot {
            id: EgressStableId::Linux {
                netns_inode: 1,
                ifindex,
            },
            revision: 1,
            generation: 1,
            platform_name: name.to_string(),
            display_name: name.to_string(),
            aliases: vec![name.to_string()],
            hardware_address: None,
            runtime_ifindex: ifindex,
            kind: EgressKind::Physical,
            oper_state: OperState::Up,
            addresses: Vec::new(),
            mtu: Some(1500),
            transmit_speed_bps: None,
            receive_speed_bps: None,
            is_eligible: true,
            exclusion_reasons: Vec::new(),
            watch_mode: WatchMode::OneShot,
        };
        let a1 = iface(1, "a1");
        let a2 = iface(2, "a2");
        let mut interfaces = std::collections::BTreeMap::new();
        interfaces.insert(a1.id.clone(), a1.clone());
        interfaces.insert(a2.id.clone(), a2.clone());
        let snapshot = EgressInventorySnapshot {
            revision: 1,
            observed_at_unix_ms: 0,
            interfaces,
        };
        let limits = vec![
            MpEgressLimit {
                egress_device: "a1".to_string(),
                limit_bps: 10_000_000,
            },
            MpEgressLimit {
                egress_device: "missing0".to_string(),
                limit_bps: 5_000_000,
            },
        ];
        let resolved = resolve_per_device_ceilings(&limits, &snapshot);
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved.get(&a1.id), Some(&WireBitrate(10_000_000)));
        assert_eq!(resolved.get(&a2.id), None);
    }

    #[test]
    fn classify_mp_dataplane_tag_keeps_wrapped_proxy_packets_on_stream_bucket_zero() {
        let mut mp = gen_default_mp_config();
        mp.enabled = true;
        mp.data_plane = Some(MpDataPlaneConfig {
            enabled: true,
            ..Default::default()
        });
        let manager = MpSessionManager::new_with_config(
            mp,
            EgressQualityManager::new(EgressQualityConfig::default()),
        );

        // First byte 0x60 + 64 bytes would be misparsed as IPv6 if fed to `inner_flow_hash`,
        // spraying wrapped QUIC proxy frames across 64 reliable streams.
        let mut payload = vec![0x60u8; 64];
        payload[8] = 0x12;
        payload[24] = 0x34;
        let mut packet = ZCPacket::new_with_payload(&payload);
        packet.fill_peer_manager_hdr(1, 2, PacketType::QuicSrc as u8);
        classify_mp_dataplane_tag(&manager, &mut packet);
        assert_eq!(
            packet.mp_dataplane_tag(),
            Some((crate::tunnel::mp_dataplane::TrafficClass::Proxy.tag(), 0))
        );
    }
}
