//! Windows SCM entry point, protected local firewall control channel, and service storage.
//!
//! The protected pipe, service lifecycle and descriptor design derive from ZTNET at
//! d3b6858888ca, used under the MIT grant in `apps/firewall/NOTICE`.

#![cfg(windows)]

mod directory;
mod pipe;
mod programs;
mod security;
mod service;

pub use crate::directory::data_directory;
pub use crate::pipe::{CallerIdentity, Peer, Pipe, ask};
pub use crate::programs::{is_local_volume_drive, validate_rule_options};
pub use crate::security::require_elevated;
pub use crate::service::{
    SERVICE_NAME, Service, is_service_installed, require_service_stopped, run_service,
};
