//! MP/SQM runtime telemetry projection for `StatsRpc::get_stats` and
//! `NetworkInstanceRunningInfo.mp_runtime`.

#[cfg(feature = "mpquic")]
use easytier_proto::api::instance::{
    MpEgressResourceStatus, MpFakeTcpUpgradeStatus, MpPathIdentity, MpPathStatus, MpPeerStatus,
    MpRuntimeInfo,
};

#[cfg(feature = "mpquic")]
use crate::{
    connectivity::mp::{
        mp_path::CarrierKind,
        mp_session::{EgressResourceEstimate, MpPathRuntimeSnapshot, MpPeerRuntimeSnapshot},
    },
    egress::transport_quality::SchedulerState,
    instance::{CoreInstance, CoreInstanceHost},
    tunnel::mpquic::PathKey,
};

#[cfg(feature = "mpquic")]
fn debug_name_to_kebab(value: impl std::fmt::Debug) -> String {
    let raw = format!("{value:?}");
    let mut out = String::with_capacity(raw.len() + 4);
    for (idx, ch) in raw.chars().enumerate() {
        if ch.is_uppercase() {
            if idx > 0 {
                out.push('-');
            }
            out.extend(ch.to_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(feature = "mpquic")]
fn mp_path_identity(key: PathKey) -> MpPathIdentity {
    MpPathIdentity {
        carrier_id: key.carrier_id.0 as u64,
        local_addr: key.local_addr.to_string(),
        remote_addr: key.remote_addr.to_string(),
    }
}

#[cfg(feature = "mpquic")]
fn mp_path_status_from_snapshot(snapshot: MpPathRuntimeSnapshot) -> MpPathStatus {
    let telemetry = snapshot.telemetry.as_ref();
    let relay_metadata = snapshot.relay_metadata;
    MpPathStatus {
        path: Some(mp_path_identity(snapshot.key)),
        carrier_kind: debug_name_to_kebab(snapshot.carrier_kind),
        lifecycle_state: snapshot.state.as_str().to_string(),
        local_resource: snapshot.local_resource.as_str().to_string(),
        local_resource_kind: debug_name_to_kebab(snapshot.local_resource.kind()),
        remote_resource: snapshot.remote_resource.as_str().to_string(),
        remote_resource_kind: debug_name_to_kebab(snapshot.remote_resource.kind()),
        btlbw_bps: telemetry
            .map(|path| path.btlbw)
            .unwrap_or(snapshot.measurements.btlbw),
        delivery_rate_bps: telemetry
            .map(|path| path.delivery_rate)
            .unwrap_or(snapshot.measurements.delivery_rate),
        srtt_micros: telemetry
            .map(|path| path.srtt_micros)
            .unwrap_or(snapshot.measurements.propagation_rtt_micros),
        loss_rate: snapshot.measurements.loss_rate,
        app_limited: telemetry
            .map(|path| path.app_limited)
            .unwrap_or(snapshot.measurements.app_limited),
        sample_age_micros: telemetry
            .and_then(|path| path.sample_age_micros)
            .or(snapshot.measurements.sample_age_micros),
        congestion_control_state: telemetry
            .map(|path| debug_name_to_kebab(path.congestion_control_state))
            .unwrap_or_else(|| debug_name_to_kebab(snapshot.measurements.congestion_control_state)),
        target_rate_bps: snapshot.target_rate_bps,
        validation_state: {
            let raw = telemetry
                .map(|path| debug_name_to_kebab(path.validation_state))
                .unwrap_or_default();
            let is_relay = matches!(snapshot.carrier_kind, CarrierKind::RelayNextHop);
            let lifecycle_accepted = snapshot.state.is_established();
            if is_relay
                && lifecycle_accepted
                && (raw == "validating-m-t-u" || raw == "validatingmtu" || raw.is_empty())
            {
                "validated".to_string()
            } else {
                raw
            }
        },
        bandwidth_model_valid: telemetry.is_some_and(|path| path.bandwidth_model_valid),
        min_rtt_micros: telemetry
            .map(|path| path.min_rtt_micros)
            .unwrap_or_default(),
        sent_bytes: telemetry.map(|path| path.sent_bytes).unwrap_or_default(),
        recv_bytes: telemetry.map(|path| path.recv_bytes).unwrap_or_default(),
        lost_bytes: telemetry.map(|path| path.lost_bytes).unwrap_or_default(),
        first_hop_peer_id: relay_metadata.map(|metadata| metadata.first_hop_peer_id as u64),
        egress_first_hop_peer_id: relay_metadata
            .map(|metadata| metadata.egress_first_hop_peer_id as u64),
        route_generation: relay_metadata.map(|metadata| metadata.route_generation),
        cwnd_bytes: telemetry.map(|path| path.cwnd_bytes).unwrap_or_default(),
        pacing_rate_bps: telemetry
            .map(|path| path.pacing_rate_bps)
            .unwrap_or_default(),
        bytes_in_flight: telemetry
            .map(|path| path.max_inflight_bytes)
            .unwrap_or_default(),
        brutal_ack_rate: None,
        user_policy: snapshot.user_policy,
        egress_device: snapshot.egress_device,
        observed_public_addr: telemetry
            .and_then(|path| path.observed_local_addr)
            .or(snapshot.measurements.observed_local_addr)
            .map(|addr| addr.to_string())
            .unwrap_or_default(),
        windowed_min_rtt_micros: telemetry
            .map(|path| path.windowed_min_rtt_micros)
            .unwrap_or_default(),
        recent_loss: snapshot.selection.recent_loss,
        first_hop_loss: snapshot.selection.first_hop_loss,
        backed_off: telemetry.is_some_and(|path| path.backed_off),
        not_selected_reason: snapshot.selection.not_selected_reason,
        tier: snapshot.selection.tier,
        rtt_bias_micros: snapshot.selection.rtt_bias_micros,
        ranked_rtt_micros: snapshot.selection.ranked_rtt_micros,
        selected: snapshot.selection.selected,
    }
}

#[cfg(feature = "mpquic")]
pub(crate) fn mp_peer_status_from_snapshot(snapshot: MpPeerRuntimeSnapshot) -> MpPeerStatus {
    let path_count = snapshot.paths.len();
    let scheduler_state = SchedulerState::for_path_count(path_count.min(u32::MAX as usize) as u32);
    let (candidate_count, eligible_count, active_paths) =
        if let Some(optimization) = snapshot.optimization {
            (
                optimization.candidate_count.min(u32::MAX as usize) as u32,
                optimization.eligible_count.min(u32::MAX as usize) as u32,
                optimization
                    .active_paths
                    .into_iter()
                    .map(mp_path_identity)
                    .collect(),
            )
        } else {
            (
                snapshot.paths.len().min(u32::MAX as usize) as u32,
                0,
                Vec::new(),
            )
        };
    MpPeerStatus {
        peer_id: u64::from(snapshot.peer_id),
        candidate_count,
        eligible_count,
        paths: snapshot
            .paths
            .into_iter()
            .map(mp_path_status_from_snapshot)
            .collect(),
        active_paths,
        effective_engine: "tquic".to_string(),
        effective_congestion_control: if snapshot.effective_congestion_control.is_empty() {
            "engine-default".to_string()
        } else {
            snapshot.effective_congestion_control
        },
        path_mode: if path_count > 1 { "n>1" } else { "n=1" }.to_string(),
        scheduler_state: match scheduler_state {
            SchedulerState::NoChoiceSinglePath => "no-choice-single-path",
            SchedulerState::ActiveMultipath => "active-multipath",
        }
        .to_string(),
        unsupported_reason: None,
        desired_congestion_control: snapshot.desired_congestion_control,
        reconnect_required: snapshot.reconnect_required,
        standalone: snapshot.standalone,
        effective_recovery: "tquic-rfc9002".to_string(),
        brutal_tx_bps: snapshot.brutal_tx_bps,
        peer_advertised_rx_bps: snapshot.peer_advertised_rx_bps,
        data_plane: snapshot.data_plane,
        faketcp_upgrade: snapshot.faketcp_upgrade.map(|record| MpFakeTcpUpgradeStatus {
            plain_tcp_fallback: record.plain_tcp_fallback(std::time::Instant::now()),
            failures: record.failures,
            consecutive_failures: record.consecutive_failures,
            last_error: record.last_error,
        }),
        switch_threshold_micros: snapshot.switch_threshold_micros,
        active_tier: snapshot.active_tier,
    }
}

#[cfg(feature = "mpquic")]
pub(crate) fn mp_egress_status_from_snapshot(
    snapshot: EgressResourceEstimate,
) -> MpEgressResourceStatus {
    MpEgressResourceStatus {
        resource: snapshot.resource.as_str().to_string(),
        resource_kind: debug_name_to_kebab(snapshot.resource.kind()),
        capacity_bps: snapshot.capacity_bps,
        achieved_bps: snapshot.achieved_bps,
        achieved_source: snapshot.achieved_source.as_str().to_string(),
        queue_delay_micros: snapshot.queue_delay_micros,
        queue_delay_source: snapshot.queue_delay_source.as_str().to_string(),
        reflector_count: snapshot.reflector_count,
        path_count: snapshot.path_count.min(u32::MAX as usize) as u32,
        egress_device: snapshot.egress_device,
        ceiling_bps: snapshot.ceiling_bps.map(|bps| bps.0),
        ceiling_source: snapshot.ceiling_source.as_str().to_string(),
        autorate_estimate_bps: snapshot.autorate_estimate_bps,
        autorate_measured: snapshot.autorate_measured,
        cake: snapshot.cake,
        fallback_scope: snapshot.fallback_scope,
    }
}

#[cfg(feature = "mpquic")]
fn monotonic_now_ms() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64
}

#[cfg(feature = "mpquic")]
pub(crate) async fn collect_mp_stats<H: CoreInstanceHost>(
    instance: &CoreInstance<H>,
) -> anyhow::Result<(Vec<MpPeerStatus>, Vec<MpEgressResourceStatus>)> {
    let manager = instance.peer_manager().get_mp_session_manager();
    let peers = manager
        .runtime_snapshots()
        .await?
        .into_iter()
        .map(mp_peer_status_from_snapshot)
        .collect();
    let egress = manager
        .egress_resource_snapshots()
        .into_iter()
        .map(mp_egress_status_from_snapshot)
        .collect();
    Ok((peers, egress))
}

#[cfg(feature = "mpquic")]
pub(crate) async fn collect_mp_runtime_info<H: CoreInstanceHost>(
    instance: &CoreInstance<H>,
) -> Option<MpRuntimeInfo> {
    let (peers, egress) = collect_mp_stats(instance).await.ok()?;
    Some(MpRuntimeInfo {
        peers,
        egress,
        sample_time_ms: monotonic_now_ms(),
    })
}
