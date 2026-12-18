//! G1: the fork-only fields in upstream-owned messages live at 1001+. These tests pin the
//! numbers on the wire: the new number is written, and bytes that still use the old number
//! (an unrenumbered peer) decode to the default because the field is ignored.

use std::fmt::Debug;

use prost::Message;

use crate::proto::{
    api::{
        config::{GetConfigResponse, InstanceConfigPatch},
        instance::{GetStatsResponse, MpPeerStatus},
        manage::{NetworkConfig, NetworkInstanceRunningInfo},
    },
    common::{Flags, MpConfig, PeerFeatureFlag},
    peer_rpc::{
        DirectConnectedPeerInfo, RoutePeerInfo, SelectPunchListenerRequest,
        SelectPunchListenerResponse, SendPunchPacketBothEasySymRequest,
        SendPunchPacketBothEasySymResponse, SendPunchPacketConeRequest,
        SendPunchPacketEasySymRequest, SendPunchPacketHardSymRequest, TcpHolePunchRequest,
        TcpHolePunchResponse,
    },
};

const VARINT: u32 = 0;
const LEN: u32 = 2;

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

fn field(tag: u32, wire_type: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = varint(((tag as u64) << 3) | wire_type as u64);
    out.extend_from_slice(payload);
    out
}

/// `msg` has exactly one fork-only field set. It must encode as `new_tag` + `payload`, and the
/// same payload under `old_tag` must be ignored.
fn assert_renumbered<M: Message + Default + PartialEq + Debug>(
    msg: M,
    new_tag: u32,
    old_tag: u32,
    wire_type: u32,
    payload: &[u8],
) {
    let name = std::any::type_name::<M>();
    assert_eq!(
        msg.encode_to_vec(),
        field(new_tag, wire_type, payload),
        "{name} must be written as field {new_tag}"
    );
    assert_eq!(
        M::decode(&field(new_tag, wire_type, payload)[..]).unwrap(),
        msg,
        "{name} must read field {new_tag}"
    );
    assert_eq!(
        M::decode(&field(old_tag, wire_type, payload)[..]).unwrap(),
        M::default(),
        "{name} must ignore the retired field {old_tag}"
    );
}

/// Like [`assert_renumbered`] for a one-byte varint field whose old number now belongs to an
/// upstream field: the same byte under `old_tag` must read as `upstream`, never as the fork field.
fn assert_renumbered_to_upstream<M: Message + Default + PartialEq + Debug>(
    msg: M,
    new_tag: u32,
    old_tag: u32,
    upstream: M,
) {
    let name = std::any::type_name::<M>();
    assert_eq!(
        msg.encode_to_vec(),
        field(new_tag, VARINT, ONE),
        "{name} must be written as field {new_tag}"
    );
    assert_eq!(
        M::decode(&field(new_tag, VARINT, ONE)[..]).unwrap(),
        msg,
        "{name} must read field {new_tag}"
    );
    assert_eq!(
        M::decode(&field(old_tag, VARINT, ONE)[..]).unwrap(),
        upstream,
        "{name} must read the retired field {old_tag} as upstream's field"
    );
    assert_ne!(upstream, msg);
}

const X: &[u8] = &[1, b'x'];
const ONE: &[u8] = &[1];
const EMPTY_MSG: &[u8] = &[0];

/// `msg` has exactly one fork-only field set. It must encode as `new_tag` + `payload`
/// and round-trip cleanly under `new_tag`. Used when `old_tag` has since been claimed by
/// an upstream field of a different wire type.
fn assert_at_tag<M: Message + Default + PartialEq + Debug>(
    msg: M,
    new_tag: u32,
    wire_type: u32,
    payload: &[u8],
) {
    let name = std::any::type_name::<M>();
    assert_eq!(
        msg.encode_to_vec(),
        field(new_tag, wire_type, payload),
        "{name} must be written as field {new_tag}"
    );
    assert_eq!(
        M::decode(&field(new_tag, wire_type, payload)[..]).unwrap(),
        msg,
        "{name} must read field {new_tag}"
    );
}

#[test]
fn flags_in_config_fork_fields() {
    // 44/45/46 are now upstream bool flags (prefer_peer_relay, enable_udp_fec, enable_udp_fec_kcp).
    assert_at_tag(
        Flags {
            tcp_hole_punch_mode: "x".into(),
            ..Default::default()
        },
        1001,
        LEN,
        X,
    );
    assert_at_tag(
        Flags {
            mp: Some(MpConfig::default()),
            ..Default::default()
        },
        1002,
        LEN,
        EMPTY_MSG,
    );
    assert_renumbered_to_upstream(
        Flags {
            egress_wire_limit_bps: Some(1),
            ..Default::default()
        },
        1003,
        46,
        Flags {
            enable_udp_fec_kcp: true,
            ..Default::default()
        },
    );
}

#[test]
fn peer_feature_flag_mp_enabled() {
    assert_renumbered(
        PeerFeatureFlag {
            mp_enabled: true,
            ..Default::default()
        },
        1001,
        12,
        VARINT,
        ONE,
    );
}

#[test]
fn network_config_fork_fields() {
    // 68/69 are now upstream fields (peers, vpn_portal_config).
    assert_at_tag(
        NetworkConfig {
            tcp_hole_punch_mode: Some("x".into()),
            ..Default::default()
        },
        1016,
        LEN,
        X,
    );
    assert_at_tag(
        NetworkConfig {
            mp: Some(MpConfig::default()),
            ..Default::default()
        },
        1017,
        LEN,
        EMPTY_MSG,
    );
    assert_renumbered(
        NetworkConfig {
            egress_wire_limit_bps: Some(1),
            ..Default::default()
        },
        1018,
        70,
        VARINT,
        ONE,
    );
}

#[test]
fn network_instance_running_info_mp_runtime() {
    assert_renumbered(
        NetworkInstanceRunningInfo {
            mp_runtime: Some(Default::default()),
            ..Default::default()
        },
        1001,
        10,
        LEN,
        EMPTY_MSG,
    );
}

#[test]
fn instance_config_patch_fork_fields() {
    // 15/16/17 are now upstream fields (vpn_portal_clients, managed_credentials, prefer_peer_relay).
    assert_at_tag(
        InstanceConfigPatch {
            mp: Some(MpConfig::default()),
            ..Default::default()
        },
        1001,
        LEN,
        EMPTY_MSG,
    );
    assert_at_tag(
        InstanceConfigPatch {
            tcp_hole_punch_mode: Some("x".into()),
            ..Default::default()
        },
        1002,
        LEN,
        X,
    );
    assert_renumbered_to_upstream(
        InstanceConfigPatch {
            egress_wire_limit_bps: Some(1),
            ..Default::default()
        },
        1003,
        17,
        InstanceConfigPatch {
            prefer_peer_relay: Some(true),
            ..Default::default()
        },
    );
}

#[test]
fn get_config_response_fork_fields() {
    assert_renumbered(
        GetConfigResponse {
            mp_providers: vec!["x".into()],
            ..Default::default()
        },
        1002,
        4,
        LEN,
        X,
    );
    assert_renumbered(
        GetConfigResponse {
            tcp_hole_punch_modes: vec!["x".into()],
            ..Default::default()
        },
        1003,
        5,
        LEN,
        X,
    );
}

#[test]
fn get_stats_response_fork_fields() {
    assert_renumbered(
        GetStatsResponse {
            mp_peers: vec![MpPeerStatus::default()],
            ..Default::default()
        },
        1001,
        2,
        LEN,
        EMPTY_MSG,
    );
}

#[test]
fn route_peer_info_fork_fields() {
    assert_renumbered(
        RoutePeerInfo {
            mp_max_rx_bps: Some(1),
            ..Default::default()
        },
        1001,
        25,
        VARINT,
        ONE,
    );
    assert_renumbered(
        RoutePeerInfo {
            mp_dataplane_caps: Some(1),
            ..Default::default()
        },
        1002,
        26,
        VARINT,
        ONE,
    );
}

#[test]
fn direct_connected_peer_info_est_bw() {
    assert_renumbered(
        DirectConnectedPeerInfo {
            est_bw_bps: Some(1),
            ..Default::default()
        },
        1001,
        2,
        VARINT,
        ONE,
    );
}

#[test]
fn punch_listener_transaction_id_is_optional_and_legacy_compatible() {
    // transaction id 0 is a value, not absence
    let request = SelectPunchListenerRequest {
        transaction_id: Some(0),
        ..Default::default()
    };
    assert_eq!(request.encode_to_vec(), field(3, VARINT, &[0]));
    assert_eq!(
        SelectPunchListenerRequest::decode(&request.encode_to_vec()[..]).unwrap(),
        request
    );
    let response = SelectPunchListenerResponse {
        transaction_id: Some(0),
        ..Default::default()
    };
    assert_eq!(response.encode_to_vec(), field(2, VARINT, &[0]));
    assert_eq!(
        SelectPunchListenerResponse::decode(&response.encode_to_vec()[..]).unwrap(),
        response
    );
    // a peer without the field neither sends nor echoes it
    let legacy = SelectPunchListenerRequest::decode(&field(1, VARINT, ONE)[..]).unwrap();
    assert!(legacy.force_new);
    assert_eq!(legacy.transaction_id, None);
    assert_eq!(SelectPunchListenerResponse::decode(&[][..]).unwrap().transaction_id, None);
}

#[test]
fn punch_rpc_fork_fields() {
    // The old numbers 3 (request) and 2 (response) are upstream's `transaction_id` since #2680: the
    // fork's field is written at 1001, and an unrenumbered peer's bytes read as upstream's field.
    assert_renumbered_to_upstream(
        SelectPunchListenerRequest {
            use_mp: true,
            ..Default::default()
        },
        1001,
        3,
        SelectPunchListenerRequest {
            transaction_id: Some(1),
            ..Default::default()
        },
    );
    assert_renumbered(
        SelectPunchListenerRequest {
            requester_peer_id: 1,
            ..Default::default()
        },
        1002,
        4,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SelectPunchListenerRequest {
            mp_provider: "x".into(),
            ..Default::default()
        },
        1003,
        5,
        LEN,
        X,
    );
    assert_renumbered_to_upstream(
        SelectPunchListenerResponse {
            mp_accepted: true,
            ..Default::default()
        },
        1001,
        2,
        SelectPunchListenerResponse {
            transaction_id: Some(1),
            ..Default::default()
        },
    );
    assert_renumbered(
        SendPunchPacketConeRequest {
            use_mp: true,
            ..Default::default()
        },
        1001,
        7,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SendPunchPacketConeRequest {
            requester_peer_id: 1,
            ..Default::default()
        },
        1002,
        8,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SendPunchPacketConeRequest {
            mp_provider: "x".into(),
            ..Default::default()
        },
        1003,
        9,
        LEN,
        X,
    );
    assert_renumbered(
        SendPunchPacketHardSymRequest {
            use_mp: true,
            ..Default::default()
        },
        1001,
        6,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SendPunchPacketHardSymRequest {
            requester_peer_id: 1,
            ..Default::default()
        },
        1002,
        7,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SendPunchPacketEasySymRequest {
            use_mp: true,
            ..Default::default()
        },
        1001,
        7,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SendPunchPacketEasySymRequest {
            requester_peer_id: 1,
            ..Default::default()
        },
        1002,
        8,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SendPunchPacketBothEasySymRequest {
            use_mp: true,
            ..Default::default()
        },
        1001,
        6,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SendPunchPacketBothEasySymRequest {
            requester_peer_id: 1,
            ..Default::default()
        },
        1002,
        7,
        VARINT,
        ONE,
    );
    assert_renumbered(
        SendPunchPacketBothEasySymResponse {
            mp_accepted: true,
            ..Default::default()
        },
        1001,
        3,
        VARINT,
        ONE,
    );
}

#[test]
fn tcp_punch_rpc_fork_fields() {
    assert_renumbered(
        TcpHolePunchRequest {
            requester_peer_id: 1,
            ..Default::default()
        },
        1001,
        3,
        VARINT,
        ONE,
    );
    assert_renumbered(
        TcpHolePunchRequest {
            transport_mode: "x".into(),
            ..Default::default()
        },
        1002,
        4,
        LEN,
        X,
    );
    assert_renumbered(
        TcpHolePunchResponse {
            transport_mode: "x".into(),
            ..Default::default()
        },
        1001,
        3,
        LEN,
        X,
    );
}
