use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[cfg(feature = "mpquic")]
use std::sync::atomic::AtomicUsize;

use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::{Mutex, RwLock};

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    peer_conn::{PeerConn, PeerConnId},
    peer_flow::FlowBindings,
};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::{FlowHash, ZCPacket},
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

fn conn_selection_key(conn: &PeerConn) -> (u8, u64) {
    let latency = conn.get_stats().latency_us;
    #[cfg(feature = "mpquic")]
    let live_mpquic = !conn.is_closed() && conn.is_mpquic();
    #[cfg(not(feature = "mpquic"))]
    let live_mpquic = false;
    (
        if conn.is_unresponsive() {
            // After 3 unanswered pings in a row, yield to any conn that still answers.
            4
        } else if live_mpquic {
            // Prefer a live answering MPQUIC conn over native tunnels so MP paths,
            // SQM/CAKE, rate limits, and datagram plane are never bypassed by a
            // lower-latency native tunnel to the same peer.
            0
        } else if latency > 0 {
            1
        } else if conn.is_hole_punched() {
            // Prefer regular connections until hole punching has a measured RTT.
            3
        } else {
            2
        },
        latency,
    )
}

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    default_conn_update_lock: Arc<Mutex<()>>,
    #[cfg(feature = "mpquic")]
    mpquic_conn_count: Arc<AtomicUsize>,
    flow_bindings: Mutex<FlowBindings>,
    data_active: Arc<AtomicBool>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    connection_binding: Arc<RwLock<Option<Vec<u8>>>>,
    #[allow(dead_code)]
    default_conn_clear_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(small_map_shard_amount()));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let connection_binding = Arc::new(RwLock::new(None));
        let connection_binding_copy = connection_binding.clone();
        let default_conn = Arc::new(ArcSwapOption::empty());
        let default_conn_update_lock = Arc::new(Mutex::new(()));
        #[cfg(feature = "mpquic")]
        let mpquic_conn_count = Arc::new(AtomicUsize::new(0));
        let data_active = Arc::new(AtomicBool::new(false));
        let flow_bindings = Mutex::new(FlowBindings::default());

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        #[cfg(feature = "mpquic")]
        let mpquic_conn_count_copy = mpquic_conn_count.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            if ret.is_none() {
                                break;
                            }
                            let ret = ret.unwrap();
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            let removed_conn = {
                                let _update_guard = default_conn_update_lock_copy.lock();
                                let removed_conn = conns_copy.remove(&ret);
                                if let Some((_, conn)) = removed_conn.as_ref() {
                                    #[cfg(feature = "mpquic")]
                                    if conn.is_mpquic() {
                                        mpquic_conn_count_copy.fetch_sub(1, Ordering::Release);
                                    }
                                    let cached_conn = default_conn_copy.load();
                                    if cached_conn
                                        .as_ref()
                                        .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                                    {
                                        default_conn_copy.store(None);
                                    }
                                }
                                removed_conn
                            };

                            if let Some((_, conn)) = removed_conn {
                                context_copy.issue_event(PeerEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *connection_binding_copy.write() = None;
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let conns_copy = conns.clone();
        let default_conn_copy = default_conn.clone();
        let data_active_copy = data_active.clone();
        let default_conn_clear_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                if conns_copy.len() > 1 {
                    default_conn_copy.store(None);
                }
                let active = data_active_copy.swap(false, Ordering::Relaxed);
                let fast_ping = conns_copy.len() > 1 && active;
                for conn in conns_copy.iter() {
                    conn.fast_ping.store(fast_ping, Ordering::Relaxed);
                }
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            default_conn_update_lock,
            #[cfg(feature = "mpquic")]
            mpquic_conn_count,
            flow_bindings,
            data_active,
            peer_identity_type,
            connection_binding,
            default_conn_clear_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut binding = self.connection_binding.write();
            if let Some(peer_identity_type) = self.peer_identity_type.load()
                && peer_identity_type != conn_identity_type
                && !(peer_identity_type == PeerIdentityType::SharedNode
                    && conn_identity_type == PeerIdentityType::Admin
                    && conn_info.network_name == self.context.network_name()
                    && !conn_pubkey.is_empty())
            {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
            if let Some(existing) = binding.as_ref()
                && *existing != conn_pubkey
            {
                return Err(Error::SecretKeyError(format!(
                    "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                    self.peer_node_id,
                    existing.len(),
                    conn_pubkey.len()
                )));
            }
            conn.commit_session(&self.context)?;
            self.peer_identity_type.store(Some(conn_identity_type));
            *binding = Some(conn_pubkey);
        }

        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        conn.start_pingpong();
        #[cfg(feature = "mpquic")]
        let is_mpquic = conn.is_mpquic();
        {
            let _update_guard = self.default_conn_update_lock.lock();
            let prev = self.conns.insert(conn.get_conn_id(), Arc::new(conn));
            // `select_conn` prefers a live MPQUIC conn, but only when picking
            // afresh: clear any cached native default right away instead of
            // letting it carry data until the 5 s periodic reset.
            #[cfg(feature = "mpquic")]
            {
                if is_mpquic {
                    self.mpquic_conn_count.fetch_add(1, Ordering::Release);
                    self.default_conn.store(None);
                }
                if prev.is_some_and(|old| old.is_mpquic()) {
                    self.mpquic_conn_count.fetch_sub(1, Ordering::Release);
                }
            }
            #[cfg(not(feature = "mpquic"))]
            let _ = prev;
        }

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.context
            .issue_event(PeerEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    fn has_answering_conn_besides(&self, conn_id: &PeerConnId) -> bool {
        self.conns.iter().any(|entry| {
            entry.key() != conn_id
                && !entry.value().is_closed()
                && !entry.value().is_unresponsive()
        })
    }

    fn conn_is_usable_cached(&self, conn: &PeerConn) -> bool {
        if conn.is_closed() {
            return false;
        }
        if conn.is_unresponsive() && self.has_answering_conn_besides(&conn.get_conn_id()) {
            return false;
        }
        #[cfg(feature = "mpquic")]
        if !conn.is_mpquic() && self.has_answering_mpquic_conn() {
            return false;
        }
        true
    }

    #[cfg(feature = "mpquic")]
    pub(crate) fn has_answering_mpquic_conn(&self) -> bool {
        if self.mpquic_conn_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && conn.is_mpquic() && !conn.is_unresponsive()
        })
    }

    #[cfg(feature = "mpquic")]
    pub(crate) fn has_endpoint_mp_conn(&self) -> bool {
        self.has_answering_mpquic_conn()
    }

    fn select_conn(&self) -> Option<ArcPeerConn> {
        let _update_guard = self.default_conn_update_lock.lock();
        if let Some(conn) = self.default_conn.load_full()
            && self.conn_is_usable_cached(&conn)
        {
            return Some(conn);
        }

        // Unmeasured paths are usable for startup/recovery, but cannot outrank a
        // measured path merely because their RTT is still zero.
        let selected = self
            .conns
            .iter()
            .filter(|conn| !conn.is_closed())
            .min_by_key(|conn| conn_selection_key(conn.value()))
            .map(|conn| conn.value().clone());

        if let Some(conn) = selected.as_ref() {
            self.default_conn.store(Some(conn.clone()));
        }
        selected
    }

    fn select_flow_conn(&self, flow_hash: FlowHash) -> Option<ArcPeerConn> {
        // A live answering MPQUIC conn carries everything: native conns that
        // held flows before MPQUIC came up hand them over at once so MP's
        // paths, SQM/CAKE, rate limits, and datagrams govern all flows.
        #[cfg(feature = "mpquic")]
        if self.has_answering_mpquic_conn() {
            return self.select_conn();
        }
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(flow_hash);
        if let Some(binding) = flows.buckets.get_mut(&bucket)
            && binding.last_active.elapsed() < FlowBindings::IDLE_TIMEOUT
        {
            let bound = self
                .conns
                .get(&binding.conn_id)
                .map(|conn| conn.value().clone());
            if let Some(conn) = bound.filter(|conn| self.conn_is_usable_cached(conn)) {
                binding.last_active = Instant::now();
                drop(flows);
                tracing::trace!(target: "easytier_core::flow", ?flow_hash, peer_id = self.peer_node_id,
                    bucket, conn_id = ?conn.get_conn_id(), "reused flow binding");
                return Some(conn);
            }
        }
        let Some(conn) = self.select_conn() else {
            drop(flows);
            tracing::trace!(target: "easytier_core::flow", ?flow_hash, peer_id = self.peer_node_id,
                bucket, "no usable flow connection");
            return None;
        };
        // A collision joins the bucket's active binding rather than evicting an
        // existing flow. This bounds memory without migrating flows under load.
        flows.bind(bucket, conn.get_conn_id(), Instant::now());
        drop(flows);
        tracing::trace!(target: "easytier_core::flow", ?flow_hash, peer_id = self.peer_node_id,
            bucket, conn_id = ?conn.get_conn_id(), "created flow binding");
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        match self.try_send_msg(msg).await? {
            None => Ok(()),
            Some(_) => Err(Error::PeerNoConnectionError(self.peer_node_id)),
        }
    }

    /// Returns the unsent packet only when no usable connection can be selected.
    pub(crate) async fn try_send_msg(&self, msg: ZCPacket) -> Result<Option<ZCPacket>, Error> {
        if crate::peers::traffic_metrics::data_packet_payload_len(&msg).is_some() {
            self.data_active.store(true, Ordering::Relaxed);
        }
        #[cfg(feature = "mpquic")]
        if msg.peer_manager_header().is_some_and(|hdr| {
            crate::peers::peer_manager_mp::direct_send_requires_non_mpquic_carrier(hdr.packet_type)
        }) {
            let Some(conn) = self
                .conns
                .iter()
                .filter(|entry| !entry.value().is_closed() && !entry.value().is_mpquic())
                .min_by_key(|entry| conn_selection_key(entry.value()))
                .map(|entry| entry.value().clone())
            else {
                return Ok(Some(msg));
            };
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        if let Some(key) = msg.flow_hash {
            let Some(conn) = self.select_flow_conn(key) else {
                return Ok(Some(msg));
            };
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && self.conn_is_usable_cached(conn)
        {
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        drop(default_conn);

        let Some(conn) = self.select_conn() else {
            return Ok(Some(msg));
        };
        conn.send_msg(msg).await?;

        Ok(None)
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        self.close_event_sender.send(*conn_id).await.unwrap();
        Ok(())
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // do not lock here, otherwise it will cause dashmap deadlock
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    pub fn has_live_conns(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed())
        {
            return true;
        }
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }

    pub(crate) fn has_live_non_mpquic_conns(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_mpquic())
    }

    /// True if this peer has any live connection that represents a real
    /// physical/direct link (not solely an `mpquic_relay_next_hop` carrier,
    /// which must never be advertised in OSPF or it creates a route loop).
    pub(crate) fn has_link_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            if conn.is_closed() {
                return false;
            }
            let info = conn.get_conn_info();
            info.tunnel
                .as_ref()
                .map(|t| t.tunnel_type.as_str() != "mpquic_relay_next_hop")
                .unwrap_or(true)
        })
    }

    /// `(latency_us, loss_rate)` for each live non-mpquic connection to this peer.
    pub(crate) fn non_mpquic_link_quality(&self) -> Vec<(u64, f64)> {
        self.conns
            .iter()
            .filter_map(|entry| {
                let conn = entry.value();
                if conn.is_closed() || conn.is_mpquic() {
                    return None;
                }
                let info = conn.get_conn_info();
                let latency_us = info.stats.map(|s| s.latency_us).unwrap_or(0);
                Some((latency_us, info.loss_rate as f64))
            })
            .collect()
    }

    pub(crate) async fn send_msg_excluding_mpquic(&self, msg: ZCPacket) -> Result<(), Error> {
        let conn = self
            .conns
            .iter()
            .filter(|entry| !entry.value().is_closed() && !entry.value().is_mpquic())
            .min_by_key(|entry| conn_selection_key(entry.value()))
            .map(|entry| entry.value().clone())
            .ok_or(Error::NotFound)?;
        conn.send_msg(msg).await
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.connection_binding.read().clone()
    }
}

// pritn on drop
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::PacketType,
        peers::{
            PeerConnectionOrigin, conn::peer_session::PeerSessionStore, create_packet_recv_chan,
            recv_packet_envelope_from_chan, test_support::NoopPeerContext,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };

    fn flow(port: u16) -> FlowHash {
        crate::packet::FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
        .into()
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).await.unwrap();
        (id, server)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(2, sender, Arc::new(NoopPeerContext::default()))
    }

    #[tokio::test]
    async fn retired_root_cannot_keep_a_cached_or_flow_bound_tunnel_live() {
        use crate::peers::{conn::peer_session::SessionKey, tests::admin_context};
        let peer = new_peer();
        peer.close_event_listener.abort();
        let mut servers = Vec::new();
        let mut ids = Vec::new();
        let sessions = Arc::new(PeerSessionStore::new());
        let key = SessionKey::new("net".into(), 2);
        for _ in 0..2 {
            let (left, right) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, admin_context(1), left, sessions.clone());
            let mut server = PeerConn::new(
                2,
                admin_context(2),
                right,
                Arc::new(PeerSessionStore::new()),
            );
            let (sent, received) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(()))
            );
            sent.unwrap();
            received.unwrap();
            ids.push(client.get_conn_id());
            peer.add_peer_conn(client).await.unwrap();
            servers.push(server);
            assert_eq!(
                peer.select_flow_conn(flow(101)).unwrap().get_conn_id(),
                *ids.last().unwrap()
            );
            assert!(sessions.get(&key).unwrap().is_valid());
        }
        assert!(peer.conns.get(&ids[0]).unwrap().is_closed());
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), ids[1]);
    }

    #[tokio::test]
    async fn cached_live_connection_does_not_scan_connection_map() {
        let peer = Arc::new(new_peer());
        assert!(!peer.has_live_conns());
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;
        assert!(peer.has_live_conns());
        peer.select_conn().unwrap();

        // Cached availability must not wait for the connection map's shard lock.
        let conn_guard = peer.conns.get_mut(&conn_id).unwrap();
        let check_peer = peer.clone();
        let check = tokio::task::spawn_blocking(move || check_peer.has_live_conns());
        let result = crate::foundation::time::timeout(Duration::from_secs(1), check).await;
        drop(conn_guard);
        assert!(result.unwrap().unwrap());
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            left,
            Arc::new(PeerSessionStore::new()),
        );
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowHash>) {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        // Keep the stale cache entry so the result cannot depend on task ordering.
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert!(peer.has_live_conns());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_hash = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );
            assert!(conn_selection_key(&regular) < conn_selection_key(&hole_punched));
            hole_punched.record_latency_for_test(1_000);
            assert!(conn_selection_key(&hole_punched) < conn_selection_key(&regular));
        }
    }

    fn distinct_flow(peer: &Peer, existing: FlowHash) -> FlowHash {
        let flows = peer.flow_bindings.lock();
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // A slow but open connection must keep its existing flow.
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_hash = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        // Activity renews the idle timeout even across repeated intervals.
        for _ in 0..2 {
            {
                let mut flows = peer.flow_bindings.lock();
                let bucket = flows.bucket(key);
                flows.buckets.get_mut(&bucket).unwrap().last_active -=
                    FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
            }
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
        assert!(peer.flow_bindings.lock().buckets.len() <= FlowBindings::BUCKETS);
        let (_new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
    }

    #[cfg(feature = "mpquic")]
    struct TypedRingTunnel {
        inner: Box<dyn crate::tunnel::Tunnel>,
        tunnel_type: String,
    }

    #[cfg(feature = "mpquic")]
    impl crate::tunnel::Tunnel for TypedRingTunnel {
        fn split(&self) -> crate::tunnel::SplitTunnel {
            self.inner.split()
        }

        fn info(&self) -> Option<crate::proto::common::TunnelInfo> {
            let mut info = self.inner.info().unwrap_or_default();
            info.tunnel_type = self.tunnel_type.clone();
            Some(info)
        }
    }

    #[cfg(feature = "mpquic")]
    async fn add_typed_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        tunnel_type: &str,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let left: Box<dyn crate::tunnel::Tunnel> = Box::new(TypedRingTunnel {
            inner: left,
            tunnel_type: tunnel_type.to_owned(),
        });
        let right: Box<dyn crate::tunnel::Tunnel> = Box::new(TypedRingTunnel {
            inner: right,
            tunnel_type: tunnel_type.to_owned(),
        });
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).await.unwrap();
        (id, server)
    }

    #[cfg(feature = "mpquic")]
    #[tokio::test]
    async fn data_prefers_mpquic_conn_and_moves_bound_flows_and_yields_when_unresponsive() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (tcp_id, _tcp_server) =
            add_typed_connection(&peer, sender.clone(), "tcp", Some(1_000)).await;
        let key = flow(3389);
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), tcp_id);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), tcp_id);

        // Even with higher measured RTT, a live answering MPQUIC conn must
        // take over immediately from both default_conn and flow_bindings.
        let (mp_id, _mp_server) =
            add_typed_connection(&peer, sender, "mpquic_udp_punch", Some(50_000)).await;
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), mp_id);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), mp_id);

        // If MPQUIC stops answering pings, traffic immediately yields back to
        // the answering native TCP connection.
        peer.conns
            .get(&mp_id)
            .unwrap()
            .set_unanswered_pings_for_test(3);
        assert!(!peer.has_endpoint_mp_conn());
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), tcp_id);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), tcp_id);
    }

    #[cfg(feature = "mpquic")]
    #[tokio::test]
    async fn relay_datagram_never_rides_mpquic_conn_even_when_mpquic_is_preferred() {
        let peer = new_peer();
        let (tcp_tx, mut tcp_rx) = create_packet_recv_chan();
        let (mp_tx, mut mp_rx) = create_packet_recv_chan();
        let (_tcp_id, _tcp_server) =
            add_typed_connection(&peer, tcp_tx, "tcp", Some(50_000)).await;
        let (_mp_id, _mp_server) =
            add_typed_connection(&peer, mp_tx, "mpquic_udp_punch", Some(1_000)).await;

        let mut relay = ZCPacket::new_with_payload(b"mp-relay");
        relay.fill_peer_manager_hdr(1, 2, PacketType::MpRelayDatagram as u8);
        assert!(peer.try_send_msg(relay).await.unwrap().is_none());

        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut tcp_rx),
        )
        .await
        .expect("relay datagram must arrive on native TCP carrier")
        .unwrap();
        let (packet, _) = envelope.into_parts();
        assert_eq!(packet.payload(), b"mp-relay");
        assert!(
            crate::foundation::time::timeout(
                Duration::from_millis(50),
                recv_packet_envelope_from_chan(&mut mp_rx),
            )
            .await
            .is_err(),
            "relay datagram must never enter MPQUIC"
        );

        // When only an MPQUIC conn exists, try_send_msg returns the packet unsent
        // so callers can fall back to a non-MPQUIC gateway or reject on p2p_only.
        let mp_only_peer = new_peer();
        let (only_mp_tx, _only_mp_rx) = create_packet_recv_chan();
        let (_id, _srv) =
            add_typed_connection(&mp_only_peer, only_mp_tx, "mpquic_udp_punch", Some(1_000)).await;
        let mut relay2 = ZCPacket::new_with_payload(b"mp-relay-2");
        relay2.fill_peer_manager_hdr(1, 2, PacketType::MpRelayDatagram as u8);
        assert!(mp_only_peer.try_send_msg(relay2).await.unwrap().is_some());
    }
}
