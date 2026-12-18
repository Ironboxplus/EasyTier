//! Multipath QUIC session, path selection, relay, and hole-punch carrier
//! orchestration (behind the optional `mpquic` feature).

#[cfg(feature = "mpquic")]
pub mod mp_manual;
#[cfg(feature = "mpquic")]
pub mod mp_optimizer;
#[cfg(feature = "mpquic")]
pub mod mp_path;
#[cfg(feature = "mpquic")]
pub mod mp_relay;
#[cfg(feature = "mpquic")]
pub mod mp_session;
#[cfg(feature = "mpquic")]
pub mod tcp_hole_punch_transport;
#[cfg(feature = "mpquic")]
pub mod udp_hole_punch_transport;
