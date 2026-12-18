use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use anyhow::Error;
use dashmap::DashMap;
use quanta::Instant;
use tokio::{
    sync::{Mutex, OwnedMutexGuard, TryLockError},
    task::JoinHandle,
};

use crate::{
    config::PeerId,
    connectivity::stun::StunInfoProvider,
    foundation::task::{ExternalTaskSignal, PeerTaskLauncher, PeerTaskManager},
    proto::common::NatType,
};

use crate::connectivity::hole_punch::policy::BackOff;

use super::{
    BLACKLIST_TIMEOUT_SEC, UdpBothEasySymPunchClient, UdpHolePunchClientError,
    UdpHolePunchPeerSource, UdpHolePunchRuntime, UdpHolePunchSignaling, UdpHolePunchTransportSink,
    UdpNatType, UdpPunchClientMethod, UdpPunchSocket, UdpPunchTaskInfo, UdpSymToConePunchClient,
    collect_udp_punch_tasks, punch_cone_to_cone, should_blacklist_signal_error,
};

#[derive(Clone, Default)]
pub struct UdpSymPunchLock {
    inner: Arc<Mutex<()>>,
}

impl UdpSymPunchLock {
    pub(crate) async fn lock(&self) -> OwnedMutexGuard<()> {
        self.inner.clone().lock_owned().await
    }

    pub(crate) fn try_lock(&self) -> Result<OwnedMutexGuard<()>, TryLockError> {
        self.inner.clone().try_lock_owned()
    }
}

struct UdpHolePunchBlacklist {
    items: DashMap<PeerId, Instant>,
}

impl UdpHolePunchBlacklist {
    fn new() -> Self {
        Self {
            items: DashMap::new(),
        }
    }

    fn contains(&self, peer_id: PeerId) -> bool {
        let Some(insert_time) = self.items.get(&peer_id) else {
            return false;
        };
        let expired = insert_time.elapsed().as_secs() >= BLACKLIST_TIMEOUT_SEC;
        drop(insert_time);

        if expired {
            self.items.remove(&peer_id);
            false
        } else {
            true
        }
    }

    fn insert(&self, peer_id: PeerId) {
        self.items.insert(peer_id, Instant::now());
    }

    fn cleanup(&self) {
        self.items
            .retain(|_, insert_time| insert_time.elapsed().as_secs() < BLACKLIST_TIMEOUT_SEC);
    }
}

struct UdpHolePunchConnectorParts<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    peer_source: Arc<P>,
    signaling: Arc<S>,
    transport_sink: Arc<T>,
    runtime: Arc<R>,
    stun: Arc<dyn StunInfoProvider>,
    sym_punch_lock: UdpSymPunchLock,
    try_cone_before_sym: AtomicBool,
}

pub struct UdpHolePunchConnectorData<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    peer_source: Arc<P>,
    signaling: Arc<S>,
    transport_sink: Arc<T>,
    runtime: Arc<R>,
    stun: Arc<dyn StunInfoProvider>,
    sym_punch_lock: UdpSymPunchLock,
    blacklist: UdpHolePunchBlacklist,
    try_cone_before_sym: Arc<AtomicBool>,
    pub sym_to_cone_client: UdpSymToConePunchClient<R, S>,
    pub both_easy_sym_client: UdpBothEasySymPunchClient<R, S>,
    #[cfg(feature = "mpquic")]
    peer_mgr: Option<Arc<crate::peers::peer_manager::PeerManagerCore>>,
    #[cfg(feature = "mpquic")]
    mp_punch_progress: DashMap<PeerId, crate::connectivity::mp::mp_session::MpPunchProgress>,
}

impl<P, S, T, R> UdpHolePunchConnectorData<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    fn new(parts: Arc<UdpHolePunchConnectorParts<P, S, T, R>>) -> Arc<Self> {
        #[cfg(feature = "mpquic")]
        let peer_mgr = parts.peer_source.clone().as_mp_peer_manager();
        Arc::new(Self {
            peer_source: parts.peer_source.clone(),
            signaling: parts.signaling.clone(),
            transport_sink: parts.transport_sink.clone(),
            runtime: parts.runtime.clone(),
            stun: parts.stun.clone(),
            sym_punch_lock: parts.sym_punch_lock.clone(),
            blacklist: UdpHolePunchBlacklist::new(),
            try_cone_before_sym: Arc::new(AtomicBool::new(
                parts.try_cone_before_sym.load(Ordering::Relaxed),
            )),
            sym_to_cone_client: UdpSymToConePunchClient::new(
                parts.runtime.clone(),
                parts.signaling.clone(),
                parts.stun.clone(),
            ),
            both_easy_sym_client: UdpBothEasySymPunchClient::new(
                parts.runtime.clone(),
                parts.signaling.clone(),
                parts.stun.clone(),
            ),
            #[cfg(feature = "mpquic")]
            peer_mgr,
            #[cfg(feature = "mpquic")]
            mp_punch_progress: DashMap::new(),
        })
    }

    #[cfg(feature = "mpquic")]
    async fn mp_punch_slot(
        &self,
        peer_mgr: &crate::peers::peer_manager::PeerManagerCore,
        peer_id: PeerId,
        mp: &crate::proto::common::MpConfig,
    ) -> Option<u32> {
        let summary = peer_mgr
            .get_mp_session_manager()
            .punch_wan_summary(peer_id, crate::connectivity::mp::mp_path::CarrierKind::UdpPunch)
            .await;
        let mut progress = self.mp_punch_progress.entry(peer_id).or_default();
        crate::connectivity::mp::mp_session::next_mp_punch_slot(
            &summary,
            &mut progress,
            crate::config::mp::effective_mp_punch_attempts(mp),
        )
    }

    fn should_skip_blacklisted(&self, peer_id: PeerId) -> bool {
        if self.blacklist.contains(peer_id) {
            tracing::debug!(
                dst_peer_id = peer_id,
                "peer is blacklisted, skipping hole punching"
            );
            true
        } else {
            false
        }
    }

    fn map_client_result(
        &self,
        dst_peer_id: PeerId,
        ret: Result<Option<UdpPunchSocket>, UdpHolePunchClientError>,
    ) -> Result<Option<UdpPunchSocket>, Error> {
        match ret {
            Ok(ret) => Ok(ret),
            Err(UdpHolePunchClientError::Signaling(err)) => {
                if should_blacklist_signal_error(&err) {
                    self.blacklist.insert(dst_peer_id);
                }
                Err(err.into())
            }
            Err(err) => Err(err.into()),
        }
    }

    #[tracing::instrument(skip(self))]
    async fn handle_punch_result(
        &self,
        ret: Result<Option<UdpPunchSocket>, Error>,
        backoff: Option<&mut BackOff>,
        round: Option<&mut u32>,
    ) -> bool {
        let op = |rollback: bool| {
            if rollback {
                if let Some(backoff) = backoff {
                    backoff.rollback();
                }
                if let Some(round) = round {
                    *round = round.saturating_sub(1);
                }
            } else if let Some(round) = round {
                *round += 1;
            }
        };

        match ret {
            Ok(Some(socket)) => {
                let (connected, requested_url) = socket.into_connected();
                if let Err(err) = self
                    .transport_sink
                    .add_client_transport(connected, requested_url)
                    .await
                {
                    tracing::warn!(?err, "upgrade or add UDP hole-punch transport failed");
                    op(true);
                    false
                } else {
                    tracing::info!(
                        "hole punching transport admitted; awaiting liveness measurement"
                    );
                    true
                }
            }
            Ok(None) => {
                tracing::info!("hole punching failed, no punched socket");
                op(false);
                false
            }
            Err(err) => {
                tracing::info!(?err, "hole punching failed");
                op(true);
                false
            }
        }
    }

    #[tracing::instrument(skip(self))]
    async fn cone_to_cone(self: Arc<Self>, task_info: UdpPunchTaskInfo) -> Result<(), Error> {
        let mut backoff = BackOff::new(vec![1000, 1000, 2000, 4000, 4000, 8000, 8000, 16000]);

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            #[cfg(feature = "mpquic")]
            if task_info.mp {
                if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                    match super::mp::punch_mp_cone_to_cone(
                        peer_mgr,
                        &self.runtime,
                        &self.stun,
                        task_info.dst_peer_id,
                    )
                    .await
                    {
                        Ok(super::mp::MpUdpPunchOutcome::Done) => break,
                        Ok(super::mp::MpUdpPunchOutcome::InvalidServiceKey) => {
                            self.blacklist.insert(task_info.dst_peer_id);
                            break;
                        }
                        Ok(super::mp::MpUdpPunchOutcome::NoMatch) => continue,
                        Ok(super::mp::MpUdpPunchOutcome::FallbackLegacy) => {}
                        Err(err) => {
                            tracing::info!(?err, "MP cone hole punching failed");
                            backoff.rollback();
                            continue;
                        }
                    }
                }
            }

            let ret = punch_cone_to_cone(
                self.runtime.clone(),
                self.signaling.clone(),
                task_info.dst_peer_id,
            )
            .await;
            let ret = self.map_client_result(task_info.dst_peer_id, ret);

            if self
                .handle_punch_result(ret, Some(&mut backoff), None)
                .await
            {
                break;
            }
        }

        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn sym_to_cone(self: Arc<Self>, task_info: UdpPunchTaskInfo) -> Result<(), Error> {
        let mut backoff =
            BackOff::new(vec![1000, 1000, 2000, 4000, 4000, 8000, 8000, 16000, 64000]);
        let mut round = 0;
        let mut port_idx: usize = rand::random();

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            if self.try_cone_before_sym.load(Ordering::Relaxed) {
                let ret = punch_cone_to_cone(
                    self.runtime.clone(),
                    self.signaling.clone(),
                    task_info.dst_peer_id,
                )
                .await;
                let ret = self.map_client_result(task_info.dst_peer_id, ret);
                if self.handle_punch_result(ret, None, None).await {
                    break;
                }
                if self.should_skip_blacklisted(task_info.dst_peer_id) {
                    break;
                }
            }

            let ret = {
                let _lock = self.sym_punch_lock.lock().await;
                #[cfg(feature = "mpquic")]
                if task_info.mp {
                    if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                        let mut port_idx_u32 = port_idx as u32;
                        let mp_ret = super::mp::punch_mp_sym_to_cone(
                            peer_mgr,
                            &self.runtime,
                            &self.stun,
                            task_info.dst_peer_id,
                            task_info.my_nat_type,
                            round,
                            &mut port_idx_u32,
                        )
                        .await;
                        port_idx = port_idx_u32 as usize;
                        match mp_ret {
                            Ok(super::mp::MpUdpPunchOutcome::Done) => break,
                            Ok(super::mp::MpUdpPunchOutcome::InvalidServiceKey) => {
                                self.blacklist.insert(task_info.dst_peer_id);
                                break;
                            }
                            Ok(super::mp::MpUdpPunchOutcome::NoMatch) => {
                                round += 1;
                                continue;
                            }
                            Ok(super::mp::MpUdpPunchOutcome::FallbackLegacy) => {}
                            Err(err) => {
                                tracing::info!(?err, "MP sym_to_cone hole punching failed");
                                backoff.rollback();
                                round = round.saturating_sub(1);
                                continue;
                            }
                        }
                    }
                }
                self.sym_to_cone_client
                    .do_hole_punching(
                        task_info.dst_peer_id,
                        round,
                        &mut port_idx,
                        task_info.my_nat_type,
                    )
                    .await
            };
            let ret = self.map_client_result(task_info.dst_peer_id, ret);

            if self
                .handle_punch_result(ret, Some(&mut backoff), Some(&mut round))
                .await
            {
                break;
            }
        }

        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn both_easy_sym(self: Arc<Self>, task_info: UdpPunchTaskInfo) -> Result<(), Error> {
        let mut backoff =
            BackOff::new(vec![1000, 1000, 2000, 4000, 4000, 8000, 8000, 16000, 64000]);

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            if self.try_cone_before_sym.load(Ordering::Relaxed) {
                let ret = punch_cone_to_cone(
                    self.runtime.clone(),
                    self.signaling.clone(),
                    task_info.dst_peer_id,
                )
                .await;
                let ret = self.map_client_result(task_info.dst_peer_id, ret);
                if self.handle_punch_result(ret, None, None).await {
                    break;
                }
                if self.should_skip_blacklisted(task_info.dst_peer_id) {
                    break;
                }
            }

            let mut is_busy = false;
            let ret = {
                let _lock = self.sym_punch_lock.lock().await;
                #[cfg(feature = "mpquic")]
                if task_info.mp {
                    if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                        match super::mp::punch_mp_both_easy_sym(
                            peer_mgr,
                            &self.runtime,
                            &self.stun,
                            task_info.dst_peer_id,
                            task_info.my_nat_type,
                            task_info.dst_nat_type,
                        )
                        .await
                        {
                            Ok(super::mp::MpUdpPunchOutcome::Done) => break,
                            Ok(super::mp::MpUdpPunchOutcome::InvalidServiceKey) => {
                                self.blacklist.insert(task_info.dst_peer_id);
                                break;
                            }
                            Ok(super::mp::MpUdpPunchOutcome::NoMatch) => continue,
                            Ok(super::mp::MpUdpPunchOutcome::FallbackLegacy) => {}
                            Err(err) => {
                                tracing::info!(?err, "MP both_easy_sym hole punching failed");
                                backoff.rollback();
                                continue;
                            }
                        }
                    }
                }
                self.both_easy_sym_client
                    .do_hole_punching(
                        task_info.dst_peer_id,
                        task_info.my_nat_type,
                        task_info.dst_nat_type,
                        &mut is_busy,
                    )
                    .await
            };
            let ret = self.map_client_result(task_info.dst_peer_id, ret);

            if is_busy {
                backoff.rollback();
            } else if self
                .handle_punch_result(ret, Some(&mut backoff), None)
                .await
            {
                break;
            }
        }

        Ok(())
    }
}

struct UdpHolePunchPeerTaskLauncher<P, S, T, R>(Arc<UdpHolePunchConnectorData<P, S, T, R>>)
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime;

impl<P, S, T, R> Clone for UdpHolePunchPeerTaskLauncher<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait::async_trait]
impl<P, S, T, R> PeerTaskLauncher for UdpHolePunchPeerTaskLauncher<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    type CollectPeerItem = UdpPunchTaskInfo;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<Self::CollectPeerItem> {
        let data = &self.0;
        let my_nat_type = data.stun.get_stun_info().udp_nat_type;
        let my_nat_type: UdpNatType = NatType::try_from(my_nat_type)
            .unwrap_or(NatType::Unknown)
            .into();
        if !my_nat_type.is_sym() {
            data.sym_to_cone_client.clear_udp_array().await;
        }

        if my_nat_type.is_open() {
            return Vec::new();
        }

        data.blacklist.cleanup();

        let my_peer_id = data.peer_source.local_peer_id();
        let policy = data.peer_source.p2p_policy_flags();
        let candidates = data.peer_source.candidates().await;
        #[cfg(feature = "mpquic")]
        let peers_to_connect = if let Some(peer_mgr) = data.peer_mgr.as_ref() {
            let flags = peer_mgr.get_global_ctx().get_flags();
            let mp = flags
                .mp
                .clone()
                .unwrap_or_else(crate::config::mp::gen_default_mp_config);
            let udp_punch_provider_enabled =
                mp.enabled && mp.providers.iter().any(|p| p == "udp-punch");
            let mut routed_peers = std::collections::HashSet::new();
            let mut tasks = Vec::new();
            for candidate in candidates {
                let static_allowed = crate::connectivity::hole_punch::policy::should_background_p2p_with_peer(
                    candidate.feature_flag.as_ref(),
                    false,
                    policy.lazy_p2p,
                    policy.disable_p2p,
                    policy.need_p2p,
                );
                let dynamic_allowed = crate::connectivity::hole_punch::policy::should_try_p2p_with_peer(
                    candidate.feature_flag.as_ref(),
                    false,
                    policy.disable_p2p,
                    policy.need_p2p,
                ) && candidate.has_recent_traffic;
                let mp_udp_punch_allowed = udp_punch_provider_enabled
                    && candidate
                        .feature_flag
                        .as_ref()
                        .is_some_and(|flag| !flag.is_public_server && flag.mp_enabled);
                if !static_allowed && !dynamic_allowed && !mp_udp_punch_allowed {
                    continue;
                }
                let peer_id = candidate.peer_id;
                routed_peers.insert(peer_id);
                if data.blacklist.contains(peer_id) {
                    continue;
                }
                let peer_nat_type: UdpNatType = candidate.udp_nat_type.into();
                if !my_nat_type.can_punch_hole_as_client_for(
                    peer_nat_type,
                    my_peer_id,
                    peer_id,
                    policy.disable_sym_hole_punching,
                    mp_udp_punch_allowed,
                ) {
                    continue;
                }
                let slot = if mp_udp_punch_allowed {
                    data.mp_punch_slot(peer_mgr, peer_id, &mp).await
                } else {
                    (!candidate.has_direct_connection).then_some(0)
                };
                let Some(slot) = slot else {
                    continue;
                };
                tasks.push(UdpPunchTaskInfo {
                    dst_peer_id: peer_id,
                    dst_nat_type: peer_nat_type,
                    my_nat_type,
                    slot,
                    mp: mp_udp_punch_allowed,
                });
            }
            data.mp_punch_progress
                .retain(|peer_id, _| routed_peers.contains(peer_id));
            tasks
        } else {
            collect_udp_punch_tasks(my_peer_id, my_nat_type, policy, candidates, |peer_id| {
                data.blacklist.contains(peer_id)
            })
        };
        #[cfg(not(feature = "mpquic"))]
        let peers_to_connect =
            collect_udp_punch_tasks(my_peer_id, my_nat_type, policy, candidates, |peer_id| {
                data.blacklist.contains(peer_id)
            });
        for task in &peers_to_connect {
            tracing::info!(
                peer_id = task.dst_peer_id,
                peer_nat_type = ?task.dst_nat_type,
                ?my_nat_type,
                slot = task.slot,
                mp = task.mp,
                "found peer to do hole punching"
            );
        }

        peers_to_connect
    }

    async fn launch_task(
        &self,
        item: Self::CollectPeerItem,
    ) -> JoinHandle<Result<Self::TaskRet, Error>> {
        let data = self.0.clone();
        let disable_sym_hole_punching = data
            .peer_source
            .p2p_policy_flags()
            .disable_sym_hole_punching;
        let punch_method = item.my_nat_type.get_punch_hole_method_for(
            item.dst_nat_type,
            disable_sym_hole_punching,
            item.mp,
        );
        #[cfg(feature = "mpquic")]
        let in_flight = crate::connectivity::mp::mp_session::MpPunchInFlight::new(
            data.clone(),
            |data| &data.mp_punch_progress,
            item.dst_peer_id,
            item.slot,
        );
        tokio::spawn(async move {
            #[cfg(feature = "mpquic")]
            let _in_flight = in_flight;
            match punch_method {
                UdpPunchClientMethod::ConeToCone => data.cone_to_cone(item).await,
                UdpPunchClientMethod::SymToCone => data.sym_to_cone(item).await,
                UdpPunchClientMethod::EasySymToEasySym => data.both_easy_sym(item).await,
                _ => unreachable!(),
            }
        })
    }

    async fn all_task_done(&self) {
        self.0.sym_to_cone_client.clear_udp_array().await;
    }

    fn loop_interval_ms(&self) -> u64 {
        5000
    }
}

pub struct UdpHolePunchConnector<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    client: PeerTaskManager<UdpHolePunchPeerTaskLauncher<P, S, T, R>>,
}

impl<P, S, T, R> UdpHolePunchConnector<P, S, T, R>
where
    P: UdpHolePunchPeerSource + 'static,
    S: UdpHolePunchSignaling + 'static,
    T: UdpHolePunchTransportSink + 'static,
    R: UdpHolePunchRuntime,
{
    pub fn new(
        peer_source: Arc<P>,
        signaling: Arc<S>,
        transport_sink: Arc<T>,
        runtime: Arc<R>,
        stun: Arc<dyn StunInfoProvider>,
        sym_punch_lock: UdpSymPunchLock,
        external_signal: Option<Arc<ExternalTaskSignal>>,
    ) -> Self {
        let parts = Arc::new(UdpHolePunchConnectorParts {
            peer_source,
            signaling,
            transport_sink,
            runtime,
            stun,
            sym_punch_lock,
            try_cone_before_sym: AtomicBool::new(true),
        });
        let data = UdpHolePunchConnectorData::new(parts);
        Self {
            client: PeerTaskManager::new_with_external_signal(
                UdpHolePunchPeerTaskLauncher(data),
                external_signal,
            ),
        }
    }

    pub fn run_as_client(&self) {
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use super::UdpSymPunchLock;

    #[test]
    fn symmetric_punch_locks_are_scoped_per_instance() {
        let first = UdpSymPunchLock::default();
        let first_clone = first.clone();
        let second = UdpSymPunchLock::default();

        let _first_guard = first.try_lock().unwrap();
        assert!(first_clone.try_lock().is_err());
        assert!(second.try_lock().is_ok());
    }
}
