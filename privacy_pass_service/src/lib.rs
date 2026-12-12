//! This experimental service issues and redeems RFC 9578 tokens of type 2.
//! Use it for testing the protocol.

// Use this lock to keep a child from inheriting a store's file lock while another test reopens the store.
// A child can hold the descriptor until `exec` even with `CLOEXEC` set. Take a read guard
// from initialization through reopening, and a write guard around process spawning.
// Tokio's lock supports guards in async tests.
#[cfg(test)]
pub(crate) static SPAWN_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

mod fsutil;

pub mod admission;
pub mod app_admission;
pub mod browser;
pub mod config;
pub mod control;
pub mod credit_spend;
pub mod doctor;
pub mod exchange;
pub mod follow;
pub mod issuer;
pub mod key_history;
pub mod key_status;
pub mod key_store;
pub mod metrics;
pub mod origin;
pub mod pow;
pub mod reverse;
pub mod rotation;
pub mod standing;
pub mod tls;
