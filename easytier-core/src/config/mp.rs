//! Multipath QUIC, SQM, and TCP hole-punch configuration helpers, validation,
//! and field-effect classification.

use std::net::SocketAddr;

use anyhow::Context;
use easytier_proto::common::{MpConfig, MpSelectionConfig, MpSqmConfig};

pub const DEFAULT_TCP_HOLE_PUNCH_MODE: &str = "auto";
pub const MIN_EGRESS_WIRE_LIMIT_BPS: u64 = 8_000;
pub const DEFAULT_MP_PUNCH_ATTEMPTS: u32 = 1;
pub const MAX_MP_PUNCH_ATTEMPTS: u32 = 8;

pub const MP_CARRIER_KINDS: [&str; 5] = [
    "udp-direct",
    "udp-punch",
    "faketcp-punch",
    "relay-next-hop",
    "manual",
];

pub fn validate_egress_wire_limit_bps(limit: u64) -> Result<(), anyhow::Error> {
    if limit < MIN_EGRESS_WIRE_LIMIT_BPS {
        anyhow::bail!(
            "egress_wire_limit_bps must be at least {MIN_EGRESS_WIRE_LIMIT_BPS} bits/s \
             ({} wire bytes/s) -- a lower value, including 0, would leave every physical \
             egress scope unable to send data indefinitely. Omit the flag entirely (or \
             leave it unset in the config file) for no ceiling.",
            MIN_EGRESS_WIRE_LIMIT_BPS / 8
        );
    }
    Ok(())
}

pub fn remove_retired_mp_fields(mp: &mut serde_json::Map<String, serde_json::Value>) {
    for field in [
        "optimizer",
        "lambda",
        "churn_penalty",
        "path_penalty",
        "switch_margin",
        "confirm_rounds",
        "max_sample_age_ms",
    ] {
        mp.remove(field);
    }
    for (section, field) in [
        ("sqm", "autorate_enforce"),
        ("data_plane", "datagram_bypass_cwnd"),
    ] {
        if let Some(serde_json::Value::Object(section)) = mp.get_mut(section) {
            section.remove(field);
        }
    }
}

pub fn gen_default_flags() -> crate::proto::common::Flags {
    crate::proto::common::Flags {
        tcp_hole_punch_mode: "auto".to_owned(),
        mp: Some(gen_default_mp_config()),
        ..Default::default()
    }
}

pub fn gen_default_mp_config() -> MpConfig {
    MpConfig {
        enabled: false,
        packet_scheduler: "sqm-weighted".to_string(),
        scheduler_params_json: "{}".to_string(),
        kmax: 1,
        control_interval_ms: 500,
        establishment_timeout_ms: 10_000,
        congestion_control: "engine-default".to_string(),
        providers: vec![
            "udp-direct".to_string(),
            "udp-punch".to_string(),
            "faketcp-punch".to_string(),
            "relay-next-hop".to_string(),
        ],
        egress_devices: Vec::new(),
        resource_groups: Vec::new(),
        manual_paths: Vec::new(),
        disable_overlay_weighted_routing: true,
        path_policies: Vec::new(),
        congestion_control_params_json: "{}".to_string(),
        egress_limits: Vec::new(),
        sqm: Some(MpSqmConfig {
            enabled: false,
            target_ms: 5,
            interval_ms: 100,
            autorate_min_bps: 0,
            autorate_max_bps: 0,
            reflectors: Vec::new(),
            reflectors_disabled: false,
        }),
        session_generation: 0,
        punch_attempts: DEFAULT_MP_PUNCH_ATTEMPTS,
        data_plane: None,
        punch_pps: 0,
        punch_rate_limits: Vec::new(),
        selection: None,
    }
}

pub fn effective_mp_punch_attempts(config: &MpConfig) -> u32 {
    config.punch_attempts.clamp(1, MAX_MP_PUNCH_ATTEMPTS)
}

pub fn is_tunnel_or_loopback_device(device: &str) -> bool {
    let lower = device.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower == "lo"
        || lower.starts_with("lo")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("utun")
        || lower.starts_with("et_")
        || lower.contains("wintun")
        || lower.contains("easytier")
}

pub fn validate_mp_selection(selection: &MpSelectionConfig) -> Result<(), anyhow::Error> {
    for rule in &selection.kind_rules {
        if !MP_CARRIER_KINDS.contains(&rule.carrier_kind.as_str()) {
            anyhow::bail!(
                "mp.selection.kind_rules has unknown carrier_kind {:?}",
                rule.carrier_kind
            );
        }
        if !["", "v4", "v6"].contains(&rule.ip_family.as_str()) {
            anyhow::bail!(
                "mp.selection.kind_rules ip_family {:?} must be empty, v4 or v6",
                rule.ip_family
            );
        }
        if !["primary", "backup"].contains(&rule.tier.as_str()) {
            anyhow::bail!(
                "mp.selection.kind_rules tier {:?} must be primary or backup",
                rule.tier
            );
        }
        if !(-1000..=1000).contains(&rule.rtt_bias_ms) {
            anyhow::bail!(
                "mp.selection.kind_rules rtt_bias_ms ({}) must be within [-1000, 1000]",
                rule.rtt_bias_ms
            );
        }
    }
    if selection.switch_percent > 100 {
        anyhow::bail!(
            "mp.selection.switch_percent ({}) must be at most 100",
            selection.switch_percent
        );
    }
    if selection.lossy_percent > 100 {
        anyhow::bail!(
            "mp.selection.lossy_percent ({}) must be at most 100",
            selection.lossy_percent
        );
    }
    if selection.unmeasured_rtt_ms > 5_000 {
        anyhow::bail!(
            "mp.selection.unmeasured_rtt_ms ({}) must be within [1, 5000]",
            selection.unmeasured_rtt_ms
        );
    }
    Ok(())
}

pub fn validate_mp_config(config: &MpConfig) -> Result<(), anyhow::Error> {
    let congestion_control = crate::egress::transport_quality::CongestionControlProfile::parse(
        &config.congestion_control,
    )
    .map_err(anyhow::Error::from)?;
    if congestion_control
        == crate::egress::transport_quality::CongestionControlProfile::DummyExperimental
    {
        anyhow::bail!(
            "mp.congestion_control=dummy is test/experimental only and is not a supported runtime profile"
        );
    }
    let congestion_control_params: serde_json::Value =
        serde_json::from_str(&config.congestion_control_params_json)
            .context("mp.congestion_control_params_json must be valid JSON")?;
    if let Some(Err(message)) = crate::tunnel::mp_plugin::MpCcRegistry::with_builtins()
        .resolve(congestion_control.as_str(), &congestion_control_params)
    {
        anyhow::bail!(message);
    }
    let scheduler_params: serde_json::Value =
        serde_json::from_str(&config.scheduler_params_json)
            .context("mp.scheduler_params_json must be valid JSON")?;
    let registry = crate::tunnel::mp_plugin::MpSchedulerRegistry::with_builtins();
    if registry
        .resolve(&config.packet_scheduler, &scheduler_params)
        .is_none()
    {
        anyhow::bail!("unknown mp.packet_scheduler {:?}", config.packet_scheduler);
    }
    if config.kmax == 0 {
        anyhow::bail!("mp.kmax must be at least 1");
    }
    if config.control_interval_ms == 0 {
        anyhow::bail!("mp.control_interval_ms must be at least 1");
    }
    if !(1_000..=120_000).contains(&config.establishment_timeout_ms) {
        anyhow::bail!(
            "mp.establishment_timeout_ms must be within [1000, 120000] so a stalled MP session cannot wait forever"
        );
    }
    let allowed_providers = [
        "udp-direct",
        "udp-punch",
        "faketcp-punch",
        "relay-next-hop",
        "manual",
    ];
    for provider in &config.providers {
        if !allowed_providers.contains(&provider.as_str()) {
            anyhow::bail!("unknown mp provider {provider:?}");
        }
    }
    for device in &config.egress_devices {
        if is_tunnel_or_loopback_device(device) {
            anyhow::bail!(
                "refusing to use tunnel/loopback interface {device:?} as an MP SQM egress device"
            );
        }
    }
    for group in &config.resource_groups {
        if group.name.trim().is_empty() {
            anyhow::bail!("mp.resource_groups contains an empty name");
        }
        for device in &group.egress_devices {
            if is_tunnel_or_loopback_device(device) {
                anyhow::bail!(
                    "resource group {:?} contains tunnel/loopback device {device:?}",
                    group.name
                );
            }
        }
        for endpoint in &group.remote_endpoints {
            let endpoint = endpoint.trim();
            if endpoint.is_empty()
                || (endpoint.parse::<std::net::IpAddr>().is_err()
                    && endpoint.parse::<SocketAddr>().is_err())
            {
                anyhow::bail!(
                    "resource group {:?} contains invalid remote endpoint {endpoint:?}; expected an IP or socket address",
                    group.name
                );
            }
        }
    }
    let allowed_policy_actions = ["pin", "exclude", "pause", "prefer"];
    for policy in &config.path_policies {
        if !allowed_policy_actions.contains(&policy.action.as_str()) {
            anyhow::bail!(
                "mp.path_policies entry has invalid action {:?}; expected pin, exclude, pause, or prefer",
                policy.action
            );
        }
        if policy.action == "prefer"
            && !(policy.prefer_weight.is_finite() && policy.prefer_weight > 0.0)
        {
            anyhow::bail!(
                "mp.path_policies prefer action requires a finite prefer_weight > 0, got {}",
                policy.prefer_weight
            );
        }
        let remote_endpoint = policy.match_remote_endpoint.trim();
        if !remote_endpoint.is_empty() && remote_endpoint.parse::<SocketAddr>().is_err() {
            anyhow::bail!(
                "mp.path_policies match_remote_endpoint {:?} must be empty (wildcard) or a valid socket address",
                policy.match_remote_endpoint
            );
        }
    }
    if !config.manual_paths.is_empty()
        && !config.providers.iter().any(|provider| provider == "manual")
    {
        anyhow::bail!("mp.manual_paths requires the manual provider");
    }
    #[cfg(feature = "mpquic")]
    for path in &config.manual_paths {
        crate::connectivity::mp::mp_manual::ManualUdpPathConfig::parse(path)
            .with_context(|| format!("invalid mp.manual_paths entry {path:?}"))?;
    }
    #[cfg(not(feature = "mpquic"))]
    if !config.manual_paths.is_empty() {
        anyhow::bail!("mp.manual_paths requires a binary built with mpquic support");
    }
    if let Some(sqm) = &config.sqm {
        if sqm.target_ms == 0 {
            anyhow::bail!("mp.sqm.target_ms must be at least 1");
        }
        if sqm.interval_ms == 0 {
            anyhow::bail!("mp.sqm.interval_ms must be at least 1");
        }
        if sqm.target_ms as u64 >= sqm.interval_ms as u64 {
            anyhow::bail!(
                "mp.sqm.target_ms ({}) must be smaller than mp.sqm.interval_ms ({}); CAKE's \
                 target is the acceptable queue delay *within* each interval window",
                sqm.target_ms,
                sqm.interval_ms
            );
        }
        for reflector in &sqm.reflectors {
            reflector.parse::<std::net::Ipv4Addr>().with_context(|| {
                format!("mp.sqm.reflectors entry {reflector:?} is not an IPv4 address")
            })?;
        }
        if sqm.autorate_min_bps > 0
            && sqm.autorate_max_bps > 0
            && sqm.autorate_min_bps > sqm.autorate_max_bps
        {
            anyhow::bail!(
                "mp.sqm.autorate_min_bps ({}) must not exceed mp.sqm.autorate_max_bps ({})",
                sqm.autorate_min_bps,
                sqm.autorate_max_bps
            );
        }
    }
    if config.punch_attempts > MAX_MP_PUNCH_ATTEMPTS {
        anyhow::bail!(
            "mp.punch_attempts ({}) must not exceed {MAX_MP_PUNCH_ATTEMPTS}",
            config.punch_attempts
        );
    }
    for limit in &config.punch_rate_limits {
        if limit.egress_device.trim().is_empty() {
            anyhow::bail!("mp.punch_rate_limits contains an entry without a NIC name");
        }
    }
    if let Some(selection) = &config.selection {
        validate_mp_selection(selection)?;
    }
    if let Some(data_plane) = &config.data_plane {
        #[cfg(feature = "mpquic")]
        crate::tunnel::mp_dataplane::DataPlanePolicy::from_config(data_plane)
            .context("invalid mp.data_plane")?;
        #[cfg(not(feature = "mpquic"))]
        if data_plane.enabled {
            anyhow::bail!("mp.data_plane requires a binary built with mpquic support");
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TcpHolePunchMode {
    #[default]
    Auto,
    FakeTcp,
    Tcp,
}

impl TcpHolePunchMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::FakeTcp => "faketcp",
            Self::Tcp => "tcp",
        }
    }
}

impl std::fmt::Display for TcpHolePunchMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for TcpHolePunchMode {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "faketcp" => Ok(Self::FakeTcp),
            "tcp" => Ok(Self::Tcp),
            other => Err(anyhow::anyhow!(
                "invalid tcp_hole_punch_mode {other:?}; expected auto, faketcp, or tcp"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldEffect {
    Hot,
    NewPath,
    Reconnect,
    Restart,
}

impl FieldEffect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::NewPath => "new_path",
            Self::Reconnect => "reconnect",
            Self::Restart => "restart",
        }
    }
}

pub const FIELD_EFFECTS: &[(&str, FieldEffect)] = &[
    ("egress_wire_limit_bps", FieldEffect::Hot),
    ("tcp_hole_punch_mode", FieldEffect::NewPath),
    ("mp.enabled", FieldEffect::Hot),
    ("mp.packet_scheduler", FieldEffect::Hot),
    ("mp.scheduler_params_json", FieldEffect::Hot),
    ("mp.kmax", FieldEffect::Hot),
    ("mp.control_interval_ms", FieldEffect::Hot),
    ("mp.providers", FieldEffect::NewPath),
    ("mp.egress_devices", FieldEffect::NewPath),
    ("mp.resource_groups", FieldEffect::Hot),
    ("mp.manual_paths", FieldEffect::NewPath),
    ("mp.disable_overlay_weighted_routing", FieldEffect::Hot),
    ("mp.establishment_timeout_ms", FieldEffect::NewPath),
    ("mp.congestion_control", FieldEffect::Reconnect),
    ("mp.path_policies", FieldEffect::Hot),
    ("mp.congestion_control_params_json", FieldEffect::Reconnect),
    ("mp.egress_limits", FieldEffect::Hot),
    ("mp.sqm.enabled", FieldEffect::Reconnect),
    ("mp.sqm.target_ms", FieldEffect::Hot),
    ("mp.sqm.interval_ms", FieldEffect::Hot),
    ("mp.sqm.autorate_min_bps", FieldEffect::Hot),
    ("mp.sqm.autorate_max_bps", FieldEffect::Hot),
    ("mp.sqm.reflectors", FieldEffect::Hot),
    ("mp.sqm.reflectors_disabled", FieldEffect::Hot),
    ("mp.session_generation", FieldEffect::Hot),
    ("mp.punch_attempts", FieldEffect::NewPath),
    ("mp.data_plane.enabled", FieldEffect::Reconnect),
    ("mp.data_plane.oversize", FieldEffect::Hot),
    ("mp.data_plane.class_policies", FieldEffect::Hot),
    ("mp.data_plane.class_rules", FieldEffect::Hot),
    ("mp.data_plane.reliable_stream_max", FieldEffect::Hot),
    ("mp.data_plane.reliable_stream_idle_ms", FieldEffect::Hot),
    ("mp.punch_pps", FieldEffect::Hot),
    ("mp.punch_rate_limits", FieldEffect::Hot),
    ("mp.selection.kind_rules", FieldEffect::Hot),
    ("mp.selection.switch_min_ms", FieldEffect::Hot),
    ("mp.selection.switch_percent", FieldEffect::Hot),
    ("mp.selection.lossy_percent", FieldEffect::Hot),
    ("mp.selection.unmeasured_rtt_ms", FieldEffect::Hot),
    ("enable_quic_proxy", FieldEffect::Restart),
    ("enable_kcp_proxy", FieldEffect::Restart),
    ("disable_quic_input", FieldEffect::Restart),
    ("disable_kcp_input", FieldEffect::Restart),
    ("mtu", FieldEffect::Restart),
    ("dhcp", FieldEffect::Restart),
    ("network_name", FieldEffect::Restart),
    ("network_secret", FieldEffect::Restart),
    ("enable_vpn_portal", FieldEffect::Restart),
    ("vpn_portal_listen_port", FieldEffect::Restart),
    ("vpn_portal_client_network_addr", FieldEffect::Restart),
    ("vpn_portal_client_network_len", FieldEffect::Restart),
    ("listener_urls", FieldEffect::Restart),
    ("latency_first", FieldEffect::Restart),
    ("dev_name", FieldEffect::Restart),
    ("use_smoltcp", FieldEffect::Restart),
    ("disable_ipv6", FieldEffect::Restart),
    ("disable_p2p", FieldEffect::Restart),
    ("bind_device", FieldEffect::Restart),
    ("no_tun", FieldEffect::Restart),
    ("enable_exit_node", FieldEffect::Restart),
    ("relay_all_peer_rpc", FieldEffect::Restart),
    ("multi_thread", FieldEffect::Restart),
    ("enable_relay_network_whitelist", FieldEffect::Restart),
    ("relay_network_whitelist", FieldEffect::Restart),
    ("proxy_forward_by_system", FieldEffect::Restart),
    ("disable_encryption", FieldEffect::Restart),
    ("enable_socks5", FieldEffect::Restart),
    ("socks5_port", FieldEffect::Restart),
    ("disable_udp_hole_punching", FieldEffect::Restart),
    ("enable_magic_dns", FieldEffect::Restart),
    ("enable_private_mode", FieldEffect::Restart),
    ("disable_sym_hole_punching", FieldEffect::Restart),
    ("p2p_only", FieldEffect::Restart),
    ("data_compress_algo", FieldEffect::Restart),
    ("encryption_algorithm", FieldEffect::Restart),
    ("disable_tcp_hole_punching", FieldEffect::Restart),
    ("secure_mode", FieldEffect::Restart),
    ("credential_file", FieldEffect::Restart),
    ("lazy_p2p", FieldEffect::Restart),
    ("need_p2p", FieldEffect::Restart),
    ("instance_recv_bps_limit", FieldEffect::Restart),
    ("disable_upnp", FieldEffect::Restart),
    ("enable_udp_broadcast_relay", FieldEffect::Restart),
    ("socket_mark", FieldEffect::Restart),
    ("tld_dns_zone", FieldEffect::Restart),
    ("default_protocol", FieldEffect::Restart),
    ("disable_relay_kcp", FieldEffect::Restart),
    ("disable_relay_quic", FieldEffect::Restart),
    ("foreign_relay_bps_limit", FieldEffect::Restart),
    ("multi_thread_count", FieldEffect::Restart),
    ("enable_relay_foreign_network_kcp", FieldEffect::Restart),
    ("enable_relay_foreign_network_quic", FieldEffect::Restart),
    ("netns", FieldEffect::Restart),
    ("stun_servers", FieldEffect::Restart),
    ("tcp_stun_servers", FieldEffect::Restart),
    ("stun_servers_v6", FieldEffect::Restart),
    ("hostname", FieldEffect::Hot),
    ("virtual_ipv4", FieldEffect::Hot),
    ("network_length", FieldEffect::Hot),
    ("networking_method", FieldEffect::Hot),
    ("public_server_url", FieldEffect::Hot),
    ("peer_urls", FieldEffect::Hot),
    ("peers", FieldEffect::Hot),
    ("proxy_cidrs", FieldEffect::Hot),
    ("enable_manual_routes", FieldEffect::Hot),
    ("routes", FieldEffect::Hot),
    ("exit_nodes", FieldEffect::Hot),
    ("mapped_listeners", FieldEffect::Hot),
    ("port_forwards", FieldEffect::Hot),
    ("acl", FieldEffect::Hot),
    ("ipv6", FieldEffect::Hot),
    ("tcp_whitelist", FieldEffect::Hot),
    ("udp_whitelist", FieldEffect::Hot),
    ("ipv6_public_addr_provider", FieldEffect::Hot),
    ("ipv6_public_addr_auto", FieldEffect::Hot),
    ("ipv6_public_addr_prefix", FieldEffect::Hot),
    ("disable_relay_data", FieldEffect::Hot),
];

pub fn field_effect(path: &str) -> Option<FieldEffect> {
    FIELD_EFFECTS
        .iter()
        .find(|(field, _)| *field == path)
        .map(|(_, effect)| *effect)
}

pub fn mp_reconnect_fingerprint(config: &MpConfig) -> String {
    let sqm_enabled = config.sqm.as_ref().is_some_and(|s| s.enabled);
    let dp_enabled = config.data_plane.as_ref().is_some_and(|d| d.enabled);
    format!(
        "congestion_control={};congestion_control_params_json={};sqm.enabled={};data_plane.enabled={}",
        serde_json::Value::String(config.congestion_control.clone()),
        serde_json::Value::String(config.congestion_control_params_json.clone()),
        sqm_enabled,
        dp_enabled,
    )
}
