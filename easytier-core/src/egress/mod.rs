//! Physical-egress inventory, quality estimation, pacing, and platform hooks.
//!
//! Pure domain modules (`transport_quality`, `punch_pacer`, and
//! `egress_quality::autorate`) compile unconditionally without OS dependencies
//! so `link_sqm` and config validation work on every target including WASI.
//! OS-dependent inventory/probing modules compile strictly behind `mpquic`.

#[cfg(feature = "mpquic")]
pub mod egress_inventory;
pub mod egress_quality;
#[cfg(feature = "mpquic")]
pub mod platform;
#[cfg(feature = "mpquic")]
pub mod punch_pacer;
pub mod transport_quality;
