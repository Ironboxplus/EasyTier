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

#[cfg(feature = "mpquic")]
const MP_SYMMETRIC_PEER_STAGGER_MS: u64 = 3500;

/// When two Symmetric MP peers both initiate `sym_to_cone`, both share one
/// `UdpSymPunchLock` between client and server. Staggering the higher peer ID
/// breaks phase-lock so the lower peer ID finishes first (or lets `udp-direct`
/// cover the WAN so the higher peer ID exits without ever opening 84 sockets).
#[cfg(feature = "mpquic")]
fn mp_sym_initial_stagger_ms(
    my_peer_id: PeerId,
    dst_peer_id: PeerId,
    my_nat_type: UdpNatType,
    dst_nat_type: UdpNatType,
) -> u64 {
    if my_nat_type.is_sym() && dst_nat_type.is_sym() && my_peer_id > dst_peer_id {
        MP_SYMMETRIC_PEER_STAGGER_MS
    } else {
        0
    }
}

#[cfg(feature = "mpquic")]
async fn sleep_mp_retry_jitter() {
    let jitter_ms = rand::random::<u64>() % 500;
    if jitter_ms > 0 {
        crate::foundation::time::sleep(crate::foundation::time::Duration::from_millis(jitter_ms))
            .await;
    }
}

#[cfg(feature = "mpquic")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MpConePreflightAction {
    Done,
    BlacklistAndStop,
    StopDeclined,
    ProceedToSym,
    FallbackLegacy,
}

#[cfg(feature = "mpquic")]
fn resolve_mp_cone_preflight(
    outcome: Result<super::mp::MpUdpPunchOutcome, Error>,
    has_link_conn: bool,
) -> MpConePreflightAction {
    match outcome {
        Ok(super::mp::MpUdpPunchOutcome::Done) => MpConePreflightAction::Done,
        Ok(super::mp::MpUdpPunchOutcome::InvalidServiceKey) => {
            MpConePreflightAction::BlacklistAndStop
        }
        Ok(super::mp::MpUdpPunchOutcome::NoMatch) => MpConePreflightAction::ProceedToSym,
        Ok(super::mp::MpUdpPunchOutcome::FallbackLegacy) => {
            if has_link_conn {
                MpConePreflightAction::StopDeclined
            } else {
                MpConePreflightAction::FallbackLegacy
            }
        }
        Err(err) => {
            tracing::info!(?err, "MP cone preflight hole punching failed");
            MpConePreflightAction::ProceedToSym
        }
    }
}

#[cfg(feature = "mpquic")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MpPunchStepAction {
    Done,
    BlacklistAndStop,
    StopDeclined,
    AdvanceRoundAndRetry,
    RetryAfterBackoff,
    FallbackLegacy,
}

#[cfg(feature = "mpquic")]
fn resolve_mp_punch_outcome(
    outcome: Result<super::mp::MpUdpPunchOutcome, Error>,
    has_link_conn: bool,
    context: &str,
) -> MpPunchStepAction {
    match outcome {
        Ok(super::mp::MpUdpPunchOutcome::Done) => MpPunchStepAction::Done,
        Ok(super::mp::MpUdpPunchOutcome::InvalidServiceKey) => MpPunchStepAction::BlacklistAndStop,
        Ok(super::mp::MpUdpPunchOutcome::NoMatch) => MpPunchStepAction::AdvanceRoundAndRetry,
        Ok(super::mp::MpUdpPunchOutcome::FallbackLegacy) => {
            if has_link_conn {
                MpPunchStepAction::StopDeclined
            } else {
                MpPunchStepAction::FallbackLegacy
            }
        }
        Err(err) => {
            tracing::info!(?err, "{context} hole punching failed");
            MpPunchStepAction::RetryAfterBackoff
        }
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

    #[cfg(feature = "mpquic")]
    fn peer_has_link_conn(
        peer_mgr: &crate::peers::peer_manager::PeerManagerCore,
        peer_id: PeerId,
    ) -> bool {
        peer_mgr
            .get_peer_map()
            .get_peer_by_id(peer_id)
            .is_some_and(|peer| peer.has_link_conn())
    }

    #[cfg(feature = "mpquic")]
    async fn mp_udp_punch_provider_active_and_unheld(
        &self,
        peer_mgr: &crate::peers::peer_manager::PeerManagerCore,
        peer_id: PeerId,
    ) -> bool {
        let flags = peer_mgr.get_global_ctx().flags();
        let mp = flags
            .mp
            .clone()
            .unwrap_or_else(crate::config::mp::gen_default_mp_config);
        if !mp.enabled || !mp.providers.iter().any(|provider| provider == "udp-punch") {
            return false;
        }
        let summary = peer_mgr
            .get_mp_session_manager()
            .punch_wan_summary(peer_id, crate::connectivity::mp::mp_path::CarrierKind::UdpPunch)
            .await;
        !summary
            .held_until
            .is_some_and(|until| std::time::Instant::now() < until)
    }

    #[cfg(feature = "mpquic")]
    async fn should_continue_mp_punch(
        &self,
        peer_mgr: &crate::peers::peer_manager::PeerManagerCore,
        peer_id: PeerId,
    ) -> bool {
        let flags = peer_mgr.get_global_ctx().flags();
        let mp = flags
            .mp
            .clone()
            .unwrap_or_else(crate::config::mp::gen_default_mp_config);
        let provider_enabled =
            mp.enabled && mp.providers.iter().any(|provider| provider == "udp-punch");
        let summary = peer_mgr
            .get_mp_session_manager()
            .punch_wan_summary(peer_id, crate::connectivity::mp::mp_path::CarrierKind::UdpPunch)
            .await;
        crate::connectivity::mp::mp_session::should_continue_in_flight_mp_punch_at(
            provider_enabled,
            &summary,
            crate::config::mp::effective_mp_punch_attempts(&mp),
            std::time::Instant::now(),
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
        #[cfg(feature = "mpquic")]
        let mut mp_declined = false;
        #[cfg(feature = "mpquic")]
        let mut attempt: u32 = 0;

        loop {
            backoff.sleep_for_next_backoff().await;

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            #[cfg(feature = "mpquic")]
            if task_info.mp && !mp_declined {
                if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                    let keep_going = if attempt == 0 {
                        self.mp_udp_punch_provider_active_and_unheld(peer_mgr, task_info.dst_peer_id)
                            .await
                    } else {
                        self.should_continue_mp_punch(peer_mgr, task_info.dst_peer_id)
                            .await
                    };
                    if !keep_going {
                        break;
                    }
                    attempt = attempt.saturating_add(1);
                    let outcome = super::mp::punch_mp_cone_to_cone(
                        peer_mgr,
                        &self.runtime,
                        &self.stun,
                        task_info.dst_peer_id,
                    )
                    .await;
                    let has_link_conn = Self::peer_has_link_conn(peer_mgr, task_info.dst_peer_id);
                    match resolve_mp_punch_outcome(outcome, has_link_conn, "MP cone") {
                        MpPunchStepAction::Done => break,
                        MpPunchStepAction::BlacklistAndStop => {
                            self.blacklist.insert(task_info.dst_peer_id);
                            break;
                        }
                        MpPunchStepAction::StopDeclined => {
                            peer_mgr.get_mp_session_manager().note_mp_punch_declined(
                                task_info.dst_peer_id,
                                crate::connectivity::mp::mp_path::CarrierKind::UdpPunch,
                            );
                            break;
                        }
                        MpPunchStepAction::AdvanceRoundAndRetry
                        | MpPunchStepAction::RetryAfterBackoff => continue,
                        MpPunchStepAction::FallbackLegacy => {
                            mp_declined = true;
                        }
                    }
                }
            }
            #[cfg(feature = "mpquic")]
            if task_info.mp
                && mp_declined
                && self
                    .peer_mgr
                    .as_ref()
                    .is_some_and(|peer_mgr| Self::peer_has_link_conn(peer_mgr, task_info.dst_peer_id))
            {
                break;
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
        #[cfg(feature = "mpquic")]
        let mut first_mp_attempt = true;
        #[cfg(feature = "mpquic")]
        let mut mp_declined = false;

        loop {
            backoff.sleep_for_next_backoff().await;
            #[cfg(feature = "mpquic")]
            if task_info.mp && !first_mp_attempt {
                sleep_mp_retry_jitter().await;
            }

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            #[cfg(feature = "mpquic")]
            if task_info.mp && !mp_declined {
                if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                    if !self
                        .should_continue_mp_punch(peer_mgr, task_info.dst_peer_id)
                        .await
                    {
                        break;
                    }
                    if first_mp_attempt {
                        first_mp_attempt = false;
                        let stagger_ms = mp_sym_initial_stagger_ms(
                            peer_mgr.my_peer_id(),
                            task_info.dst_peer_id,
                            task_info.my_nat_type,
                            task_info.dst_nat_type,
                        );
                        if stagger_ms > 0 {
                            crate::foundation::time::sleep(
                                crate::foundation::time::Duration::from_millis(stagger_ms),
                            )
                            .await;
                            if !self
                                .should_continue_mp_punch(peer_mgr, task_info.dst_peer_id)
                                .await
                            {
                                break;
                            }
                        }
                    }
                }
            }
            #[cfg(feature = "mpquic")]
            if task_info.mp
                && mp_declined
                && self
                    .peer_mgr
                    .as_ref()
                    .is_some_and(|peer_mgr| Self::peer_has_link_conn(peer_mgr, task_info.dst_peer_id))
            {
                break;
            }

            if self.try_cone_before_sym.load(Ordering::Relaxed) {
                #[cfg(feature = "mpquic")]
                let run_legacy_cone = if task_info.mp && !mp_declined {
                    if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                        let outcome = super::mp::punch_mp_cone_to_cone(
                            peer_mgr,
                            &self.runtime,
                            &self.stun,
                            task_info.dst_peer_id,
                        )
                        .await;
                        let has_link_conn =
                            Self::peer_has_link_conn(peer_mgr, task_info.dst_peer_id);
                        match resolve_mp_cone_preflight(outcome, has_link_conn) {
                            MpConePreflightAction::Done => break,
                            MpConePreflightAction::BlacklistAndStop => {
                                self.blacklist.insert(task_info.dst_peer_id);
                                break;
                            }
                            MpConePreflightAction::StopDeclined => {
                                peer_mgr.get_mp_session_manager().note_mp_punch_declined(
                                    task_info.dst_peer_id,
                                    crate::connectivity::mp::mp_path::CarrierKind::UdpPunch,
                                );
                                break;
                            }
                            MpConePreflightAction::ProceedToSym => false,
                            MpConePreflightAction::FallbackLegacy => {
                                mp_declined = true;
                                true
                            }
                        }
                    } else {
                        true
                    }
                } else {
                    true
                };
                #[cfg(not(feature = "mpquic"))]
                let run_legacy_cone = true;

                if run_legacy_cone {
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
            }

            #[cfg(feature = "mpquic")]
            if task_info.mp
                && !mp_declined
                && let Some(peer_mgr) = self.peer_mgr.as_ref()
                && !self
                    .should_continue_mp_punch(peer_mgr, task_info.dst_peer_id)
                    .await
            {
                break;
            }

            let ret = {
                let _lock = self.sym_punch_lock.lock().await;
                #[cfg(feature = "mpquic")]
                if task_info.mp && !mp_declined {
                    if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                        if !self
                            .should_continue_mp_punch(peer_mgr, task_info.dst_peer_id)
                            .await
                        {
                            break;
                        }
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
                        let has_link_conn =
                            Self::peer_has_link_conn(peer_mgr, task_info.dst_peer_id);
                        match resolve_mp_punch_outcome(mp_ret, has_link_conn, "MP sym_to_cone") {
                            MpPunchStepAction::Done => break,
                            MpPunchStepAction::BlacklistAndStop => {
                                self.blacklist.insert(task_info.dst_peer_id);
                                break;
                            }
                            MpPunchStepAction::StopDeclined => {
                                peer_mgr.get_mp_session_manager().note_mp_punch_declined(
                                    task_info.dst_peer_id,
                                    crate::connectivity::mp::mp_path::CarrierKind::UdpPunch,
                                );
                                break;
                            }
                            MpPunchStepAction::AdvanceRoundAndRetry => {
                                round += 1;
                                continue;
                            }
                            MpPunchStepAction::RetryAfterBackoff => continue,
                            MpPunchStepAction::FallbackLegacy => {
                                mp_declined = true;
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
        #[cfg(feature = "mpquic")]
        let mut first_mp_attempt = true;
        #[cfg(feature = "mpquic")]
        let mut mp_declined = false;

        loop {
            backoff.sleep_for_next_backoff().await;
            #[cfg(feature = "mpquic")]
            if task_info.mp && !first_mp_attempt {
                sleep_mp_retry_jitter().await;
            }
            #[cfg(feature = "mpquic")]
            {
                first_mp_attempt = false;
            }

            if self.should_skip_blacklisted(task_info.dst_peer_id) {
                break;
            }

            #[cfg(feature = "mpquic")]
            if task_info.mp
                && !mp_declined
                && let Some(peer_mgr) = self.peer_mgr.as_ref()
                && !self
                    .should_continue_mp_punch(peer_mgr, task_info.dst_peer_id)
                    .await
            {
                break;
            }
            #[cfg(feature = "mpquic")]
            if task_info.mp
                && mp_declined
                && self
                    .peer_mgr
                    .as_ref()
                    .is_some_and(|peer_mgr| Self::peer_has_link_conn(peer_mgr, task_info.dst_peer_id))
            {
                break;
            }

            if self.try_cone_before_sym.load(Ordering::Relaxed) {
                #[cfg(feature = "mpquic")]
                let run_legacy_cone = if task_info.mp && !mp_declined {
                    if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                        let outcome = super::mp::punch_mp_cone_to_cone(
                            peer_mgr,
                            &self.runtime,
                            &self.stun,
                            task_info.dst_peer_id,
                        )
                        .await;
                        let has_link_conn =
                            Self::peer_has_link_conn(peer_mgr, task_info.dst_peer_id);
                        match resolve_mp_cone_preflight(outcome, has_link_conn) {
                            MpConePreflightAction::Done => break,
                            MpConePreflightAction::BlacklistAndStop => {
                                self.blacklist.insert(task_info.dst_peer_id);
                                break;
                            }
                            MpConePreflightAction::StopDeclined => {
                                peer_mgr.get_mp_session_manager().note_mp_punch_declined(
                                    task_info.dst_peer_id,
                                    crate::connectivity::mp::mp_path::CarrierKind::UdpPunch,
                                );
                                break;
                            }
                            MpConePreflightAction::ProceedToSym => false,
                            MpConePreflightAction::FallbackLegacy => {
                                mp_declined = true;
                                true
                            }
                        }
                    } else {
                        true
                    }
                } else {
                    true
                };
                #[cfg(not(feature = "mpquic"))]
                let run_legacy_cone = true;

                if run_legacy_cone {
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
            }

            #[cfg(feature = "mpquic")]
            if task_info.mp
                && !mp_declined
                && let Some(peer_mgr) = self.peer_mgr.as_ref()
                && !self
                    .should_continue_mp_punch(peer_mgr, task_info.dst_peer_id)
                    .await
            {
                break;
            }

            let mut is_busy = false;
            #[cfg(feature = "mpquic")]
            let mut wait_after_mp_decline = false;
            let ret = {
                let _lock = self.sym_punch_lock.lock().await;
                #[cfg(feature = "mpquic")]
                if task_info.mp && !mp_declined {
                    if let Some(peer_mgr) = self.peer_mgr.as_ref() {
                        if !self
                            .should_continue_mp_punch(peer_mgr, task_info.dst_peer_id)
                            .await
                        {
                            break;
                        }
                        let mp_ret = super::mp::punch_mp_both_easy_sym(
                            peer_mgr,
                            &self.runtime,
                            &self.stun,
                            task_info.dst_peer_id,
                            task_info.my_nat_type,
                            task_info.dst_nat_type,
                        )
                        .await;
                        let has_link_conn =
                            Self::peer_has_link_conn(peer_mgr, task_info.dst_peer_id);
                        match resolve_mp_punch_outcome(mp_ret, has_link_conn, "MP both_easy_sym") {
                            MpPunchStepAction::Done => break,
                            MpPunchStepAction::BlacklistAndStop => {
                                self.blacklist.insert(task_info.dst_peer_id);
                                break;
                            }
                            MpPunchStepAction::StopDeclined => {
                                peer_mgr.get_mp_session_manager().note_mp_punch_declined(
                                    task_info.dst_peer_id,
                                    crate::connectivity::mp::mp_path::CarrierKind::UdpPunch,
                                );
                                break;
                            }
                            MpPunchStepAction::AdvanceRoundAndRetry
                            | MpPunchStepAction::RetryAfterBackoff => continue,
                            MpPunchStepAction::FallbackLegacy => {
                                // Peer declined MP on SendPunchPacketBothEasySym, which already
                                // started its native 5 s spray on the server. Mark MP declined
                                // and exit the lock scope so `sym_punch_lock` is released before
                                // sleeping 5 s to clear the remote spray window (`is_busy`).
                                mp_declined = true;
                                wait_after_mp_decline = true;
                            }
                        }
                    }
                }
                #[cfg(feature = "mpquic")]
                let should_run_legacy = !wait_after_mp_decline;
                #[cfg(not(feature = "mpquic"))]
                let should_run_legacy = true;
                if should_run_legacy {
                    Some(
                        self.both_easy_sym_client
                            .do_hole_punching(
                                task_info.dst_peer_id,
                                task_info.my_nat_type,
                                task_info.dst_nat_type,
                                &mut is_busy,
                            )
                            .await,
                    )
                } else {
                    None
                }
            };
            #[cfg(feature = "mpquic")]
            if wait_after_mp_decline {
                crate::foundation::time::sleep(crate::foundation::time::Duration::from_millis(5000))
                    .await;
                continue;
            }
            let Some(ret) = ret else {
                continue;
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
            let flags = peer_mgr.get_global_ctx().flags();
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

    #[cfg(feature = "mpquic")]
    mod mp_regression_tests {
        use std::{
            io,
            net::{IpAddr, Ipv6Addr, SocketAddr},
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            },
            time::Duration,
        };

        use async_trait::async_trait;

        use super::super::{
            UdpHolePunchConnectorData, UdpHolePunchConnectorParts, UdpSymPunchLock,
        };
        use crate::{
            config::{
                CoreConfig, NetworkIdentity, NodeConfig, P2pPolicyFlags, PeerId,
                peers::{HostRoutingPolicy, PeerRuntimeConfig},
            },
            connectivity::{
                hole_punch::udp::{
                    SelectPunchListener, SelectPunchListenerResponse, SendPunchPacketBothEasySym,
                    SendPunchPacketBothEasySymResponse, SendPunchPacketCone,
                    SendPunchPacketEasySym, SendPunchPacketHardSym, SendPunchPacketHardSymResponse,
                    UdpHolePunchPeerSource, UdpHolePunchRuntime, UdpHolePunchSignalError,
                    UdpHolePunchSignaling, UdpHolePunchTransportSink, UdpNatType, UdpPunchCandidate,
                    UdpPunchListener, UdpPunchSocket, UdpPunchTaskInfo, UdpResolvedPublicAddr,
                },
                mp::mp_path::{
                    CarrierKind, MpCandidateTable, MpPathProvider as _, PathLifecycleState,
                    UdpMpPathProvider,
                },
                stun::StunInfoProvider,
                transport::ConnectedUdpSession,
            },
            foundation::task::ExternalTaskSignal,
            host::packet::host_packet_channel,
            peers::peer_manager::{PeerManagerCore, PortablePeerManagerConfig},
            proto::common::{NatType, PeerFeatureFlag, StunInfo},
            socket::udp::{UdpBindOptions, VirtualUdpSocket},
        };

        struct DummySocket(SocketAddr);

        #[async_trait]
        impl VirtualUdpSocket for DummySocket {
            fn local_addr(&self) -> io::Result<SocketAddr> {
                Ok(self.0)
            }

            async fn send_to(&self, data: &[u8], _addr: SocketAddr) -> io::Result<usize> {
                Ok(data.len())
            }

            async fn recv_from(&self, _buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
                std::future::pending().await
            }
        }

        struct DummyRuntime;

        #[async_trait]
        impl UdpHolePunchRuntime for DummyRuntime {
            type Socket = DummySocket;

            async fn bind_udp(&self, _options: UdpBindOptions) -> anyhow::Result<Arc<Self::Socket>> {
                Ok(Arc::new(DummySocket("127.0.0.1:40000".parse().unwrap())))
            }

            async fn resolve_udp_public_addr(
                &self,
                _socket: Arc<Self::Socket>,
            ) -> anyhow::Result<UdpResolvedPublicAddr> {
                Ok(UdpResolvedPublicAddr {
                    mapped_addr: "203.0.113.10:40000".parse().unwrap(),
                    port_mapping_lease: None,
                })
            }

            async fn create_listener(
                &self,
                _prefer_port_mapping: bool,
            ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
                anyhow::bail!("unused in connector MP regression test")
            }

            async fn create_port_bound_listener(
                &self,
                _port: u16,
            ) -> anyhow::Result<UdpPunchListener<Self::Socket>> {
                anyhow::bail!("unused in connector MP regression test")
            }

            async fn connect_with_socket(
                &self,
                _socket: Arc<Self::Socket>,
                _remote: SocketAddr,
            ) -> anyhow::Result<UdpPunchSocket> {
                anyhow::bail!("unused in connector MP regression test")
            }
        }

        struct DummyStun;

        #[async_trait]
        impl StunInfoProvider for DummyStun {
            fn get_stun_info(&self) -> StunInfo {
                StunInfo {
                    public_ip: vec!["203.0.113.10".into()],
                    udp_nat_type: NatType::Symmetric as i32,
                    ..Default::default()
                }
            }

            async fn get_udp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
                Ok("203.0.113.10:40000".parse().unwrap())
            }

            async fn get_tcp_port_mapping(&self, _port: u16) -> anyhow::Result<SocketAddr> {
                anyhow::bail!("unused")
            }

            fn update_stun_info(&self) {}
        }

        #[derive(Default)]
        struct RecordingLegacySignaling {
            select_calls: AtomicUsize,
        }

        #[async_trait]
        impl UdpHolePunchSignaling for RecordingLegacySignaling {
            async fn select_punch_listener(
                &self,
                _dst_peer_id: PeerId,
                _request: SelectPunchListener,
            ) -> Result<SelectPunchListenerResponse, UdpHolePunchSignalError> {
                self.select_calls.fetch_add(1, Ordering::Relaxed);
                Err(UdpHolePunchSignalError::InvalidServiceKey)
            }

            async fn send_punch_packet_cone(
                &self,
                _dst_peer_id: PeerId,
                _request: SendPunchPacketCone,
            ) -> Result<(), UdpHolePunchSignalError> {
                Ok(())
            }

            async fn send_punch_packet_hard_sym(
                &self,
                _dst_peer_id: PeerId,
                _request: SendPunchPacketHardSym,
            ) -> Result<SendPunchPacketHardSymResponse, UdpHolePunchSignalError> {
                Err(UdpHolePunchSignalError::InvalidServiceKey)
            }

            async fn send_punch_packet_easy_sym(
                &self,
                _dst_peer_id: PeerId,
                _request: SendPunchPacketEasySym,
            ) -> Result<(), UdpHolePunchSignalError> {
                Err(UdpHolePunchSignalError::InvalidServiceKey)
            }

            async fn send_punch_packet_both_easy_sym(
                &self,
                _dst_peer_id: PeerId,
                _request: SendPunchPacketBothEasySym,
            ) -> Result<SendPunchPacketBothEasySymResponse, UdpHolePunchSignalError> {
                Err(UdpHolePunchSignalError::InvalidServiceKey)
            }
        }

        struct DummyTransportSink;

        #[async_trait]
        impl UdpHolePunchTransportSink for DummyTransportSink {
            async fn add_client_transport(
                &self,
                _connected: ConnectedUdpSession,
                _requested_url: url::Url,
            ) -> anyhow::Result<()> {
                Ok(())
            }

            async fn add_server_transport(
                &self,
                _connected: ConnectedUdpSession,
                _requested_url: url::Url,
            ) -> anyhow::Result<()> {
                Ok(())
            }
        }

        struct TestMpPeerSource {
            peer_mgr: Arc<PeerManagerCore>,
            notify: Arc<ExternalTaskSignal>,
        }

        #[async_trait]
        impl UdpHolePunchPeerSource for TestMpPeerSource {
            fn local_peer_id(&self) -> PeerId {
                self.peer_mgr.my_peer_id()
            }

            fn p2p_policy_flags(&self) -> P2pPolicyFlags {
                self.peer_mgr.p2p_policy_flags()
            }

            async fn candidates(&self) -> Vec<UdpPunchCandidate> {
                Vec::new()
            }

            fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
                self.notify.clone()
            }

            fn is_local_virtual_ip(&self, _ip: &IpAddr) -> bool {
                false
            }

            async fn is_easytier_managed_ipv6(&self, _ip: &Ipv6Addr) -> bool {
                false
            }

            fn as_mp_peer_manager(self: Arc<Self>) -> Option<Arc<PeerManagerCore>> {
                Some(self.peer_mgr.clone())
            }
        }

        fn test_mp_peer_manager() -> Arc<PeerManagerCore> {
            let runtime = PeerRuntimeConfig {
                core: CoreConfig {
                    node: NodeConfig {
                        peer_id: Some(1),
                        network_name: "mp-punch-test".to_owned(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                network_identity: NetworkIdentity {
                    network_name: "mp-punch-test".to_owned(),
                    network_secret: Some("secret".to_owned()),
                    network_secret_digest: None,
                },
                stun_info: StunInfo::default(),
                feature_flags: PeerFeatureFlag::default(),
                secure_mode: None,
                host_routing: HostRoutingPolicy::default(),
            };
            let mut config = PortablePeerManagerConfig::new(runtime);
            let mut mp = crate::config::mp::gen_default_mp_config();
            mp.enabled = true;
            mp.punch_attempts = 1;
            config.snapshot.flags.mp = Some(mp);
            let (tx, _rx) = host_packet_channel();
            Arc::new(PeerManagerCore::new_portable_for_test(config, tx).unwrap())
        }

        fn build_connector(
            peer_mgr: Arc<PeerManagerCore>,
        ) -> (
            Arc<
                UdpHolePunchConnectorData<
                    TestMpPeerSource,
                    RecordingLegacySignaling,
                    DummyTransportSink,
                    DummyRuntime,
                >,
            >,
            Arc<RecordingLegacySignaling>,
        ) {
            let signaling = Arc::new(RecordingLegacySignaling::default());
            let peer_source = Arc::new(TestMpPeerSource {
                peer_mgr,
                notify: Arc::new(ExternalTaskSignal::new()),
            });
            let data = UdpHolePunchConnectorData::new(Arc::new(UdpHolePunchConnectorParts {
                peer_source,
                signaling: signaling.clone(),
                transport_sink: Arc::new(DummyTransportSink),
                runtime: Arc::new(DummyRuntime),
                stun: Arc::new(DummyStun),
                sym_punch_lock: UdpSymPunchLock::default(),
                try_cone_before_sym: AtomicBool::new(true),
            }));
            (data, signaling)
        }

        #[tokio::test(start_paused = true)]
        async fn mp_sym_to_cone_preflight_never_calls_legacy_cone_punch() {
            let peer_mgr = test_mp_peer_manager();
            let (data, signaling) = build_connector(peer_mgr.clone());
            let task = UdpPunchTaskInfo {
                dst_peer_id: 2,
                dst_nat_type: UdpNatType::HardSymmetric(NatType::Symmetric),
                my_nat_type: UdpNatType::HardSymmetric(NatType::Symmetric),
                slot: 0,
                mp: true,
            };

            let _ = tokio::time::timeout(Duration::from_secs(3), data.sym_to_cone(task)).await;
            assert_eq!(
                signaling.select_calls.load(Ordering::Relaxed),
                0,
                "MP sym_to_cone preflight must use MP cone punch, never legacy punch_cone_to_cone"
            );
            peer_mgr.clear_resources().await;
        }

        #[tokio::test(start_paused = true)]
        async fn mp_both_easy_sym_preflight_never_calls_legacy_cone_punch() {
            let peer_mgr = test_mp_peer_manager();
            let (data, signaling) = build_connector(peer_mgr.clone());
            let task = UdpPunchTaskInfo {
                dst_peer_id: 2,
                dst_nat_type: UdpNatType::EasySymmetric(NatType::SymmetricEasyInc, true),
                my_nat_type: UdpNatType::EasySymmetric(NatType::SymmetricEasyInc, true),
                slot: 0,
                mp: true,
            };

            let _ = tokio::time::timeout(Duration::from_secs(3), data.both_easy_sym(task)).await;
            assert_eq!(
                signaling.select_calls.load(Ordering::Relaxed),
                0,
                "MP both_easy_sym preflight must use MP cone punch, never legacy punch_cone_to_cone"
            );
            peer_mgr.clear_resources().await;
        }

        #[tokio::test(start_paused = true)]
        async fn mp_sym_to_cone_exits_when_direct_path_already_covers_target_wans() {
            let peer_mgr = test_mp_peer_manager();
            let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let provider = UdpMpPathProvider::new(
                CarrierKind::UdpDirect,
                socket,
                remote.local_addr().unwrap(),
                None,
            )
            .unwrap();
            let spec = provider.discover().await.unwrap().pop().unwrap();
            let key = spec.key;
            let mut candidates = MpCandidateTable::default();
            candidates.upsert(spec, std::time::Instant::now());
            candidates.set_state(&key, PathLifecycleState::AVAILABLE);
            candidates
                .get_mut(&key)
                .unwrap()
                .measurements
                .observed_local_addr = Some("192.168.6.123:50000".parse().unwrap());
            peer_mgr
                .get_mp_session_manager()
                .insert_test_candidates(2, candidates);

            let (data, signaling) = build_connector(peer_mgr.clone());
            let task = UdpPunchTaskInfo {
                dst_peer_id: 2,
                dst_nat_type: UdpNatType::HardSymmetric(NatType::Symmetric),
                my_nat_type: UdpNatType::HardSymmetric(NatType::Symmetric),
                slot: 0,
                mp: true,
            };

            let res = tokio::time::timeout(Duration::from_secs(5), data.sym_to_cone(task)).await;
            assert!(
                res.is_ok(),
                "in-flight MP sym_to_cone must stop once udp-direct already covers target WANs"
            );
            assert_eq!(
                signaling.select_calls.load(Ordering::Relaxed),
                0,
                "covered MP sym_to_cone must not invoke legacy cone punch before stopping"
            );
            peer_mgr.clear_resources().await;
        }

        #[test]
        fn mp_preflight_and_step_outcomes_block_duplicate_legacy_fallback_and_busy_storm() {
            use super::super::{
                MpConePreflightAction, MpPunchStepAction, resolve_mp_cone_preflight,
                resolve_mp_punch_outcome,
            };
            use crate::connectivity::hole_punch::udp::mp::MpUdpPunchOutcome;

            assert_eq!(
                resolve_mp_cone_preflight(Ok(MpUdpPunchOutcome::Done), true),
                MpConePreflightAction::Done
            );
            assert_eq!(
                resolve_mp_cone_preflight(Ok(MpUdpPunchOutcome::InvalidServiceKey), true),
                MpConePreflightAction::BlacklistAndStop
            );
            assert_eq!(
                resolve_mp_cone_preflight(Ok(MpUdpPunchOutcome::NoMatch), true),
                MpConePreflightAction::ProceedToSym
            );
            assert_eq!(
                resolve_mp_cone_preflight(Ok(MpUdpPunchOutcome::FallbackLegacy), true),
                MpConePreflightAction::StopDeclined
            );
            assert_eq!(
                resolve_mp_cone_preflight(Ok(MpUdpPunchOutcome::FallbackLegacy), false),
                MpConePreflightAction::FallbackLegacy
            );
            assert_eq!(
                resolve_mp_cone_preflight(Err(anyhow::anyhow!("local stun timeout")), true),
                MpConePreflightAction::ProceedToSym
            );

            assert_eq!(
                resolve_mp_punch_outcome(Ok(MpUdpPunchOutcome::Done), true, "test"),
                MpPunchStepAction::Done
            );
            assert_eq!(
                resolve_mp_punch_outcome(Ok(MpUdpPunchOutcome::InvalidServiceKey), true, "test"),
                MpPunchStepAction::BlacklistAndStop
            );
            assert_eq!(
                resolve_mp_punch_outcome(Ok(MpUdpPunchOutcome::NoMatch), true, "test"),
                MpPunchStepAction::AdvanceRoundAndRetry
            );
            assert_eq!(
                resolve_mp_punch_outcome(Ok(MpUdpPunchOutcome::FallbackLegacy), true, "test"),
                MpPunchStepAction::StopDeclined
            );
            assert_eq!(
                resolve_mp_punch_outcome(Ok(MpUdpPunchOutcome::FallbackLegacy), false, "test"),
                MpPunchStepAction::FallbackLegacy
            );
            assert_eq!(
                resolve_mp_punch_outcome(Err(anyhow::anyhow!("sym punch lock is busy")), true, "test"),
                MpPunchStepAction::RetryAfterBackoff
            );

            assert_eq!(
                super::super::mp_sym_initial_stagger_ms(
                    10,
                    20,
                    UdpNatType::HardSymmetric(NatType::Symmetric),
                    UdpNatType::HardSymmetric(NatType::Symmetric),
                ),
                0
            );
            assert!(
                super::super::mp_sym_initial_stagger_ms(
                    20,
                    10,
                    UdpNatType::HardSymmetric(NatType::Symmetric),
                    UdpNatType::HardSymmetric(NatType::Symmetric),
                ) > 0,
                "higher peer ID must stagger symmetric-to-symmetric MP punch to avoid mutual lock contention"
            );
            assert_eq!(
                super::super::mp_sym_initial_stagger_ms(
                    20,
                    10,
                    UdpNatType::HardSymmetric(NatType::Symmetric),
                    UdpNatType::Cone(NatType::PortRestricted),
                ),
                0
            );
        }
    }
}
