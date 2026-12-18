pub mod config;
pub mod constants;
#[cfg(feature = "management")]
pub mod credential_manager;
pub mod dns;
#[cfg(feature = "mpquic")]
pub use easytier_core::egress::egress_inventory;
pub use easytier_core::egress::egress_quality;
#[cfg(feature = "management")]
pub mod env_parser;
pub mod error;
pub mod global_ctx;
pub mod ifcfg;
#[cfg(feature = "logging")]
pub mod log;
pub mod machine_id;
pub mod netns;
pub mod network;
#[cfg(feature = "management")]
pub mod os_info;
#[cfg(feature = "mpquic")]
pub use easytier_core::egress::punch_pacer;
pub mod stun;
#[cfg(feature = "management")]
pub mod tracing_rolling_appender;
pub use easytier_core::egress::transport_quality;
#[cfg(feature = "upnp")]
pub mod upnp;

// MPQUIC is normally built with a minimal feature set. Do not permit that
// build to silently select the unauthenticated XOR fallback: stock EasyTier
// v2.6.4 default builds encrypt peer-RPC payloads with an AEAD.
#[cfg(all(
    feature = "mpquic",
    not(any(feature = "aes-gcm", feature = "wireguard", feature = "openssl-crypto"))
))]
compile_error!(
    "mpquic requires an AEAD backend to remain compatible with stock EasyTier encrypted peers"
);

pub use machine_id::{MachineIdOptions, resolve_machine_id};

pub fn shrink_dashmap<K: Eq + std::hash::Hash, V>(
    map: &dashmap::DashMap<K, V>,
    threshold: Option<usize>,
) {
    let threshold = threshold.unwrap_or(16);
    if map.capacity() - map.len() > threshold {
        map.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "mpquic")]
    #[test]
    fn mpquic_default_encryption_is_aead() {
        assert_eq!(
            crate::common::config::EncryptionAlgorithm::default(),
            crate::common::config::EncryptionAlgorithm::AesGcm
        );
    }
}
