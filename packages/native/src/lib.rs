//! AppArmor on this machine: profile files, the parser, the kernel and the root helper.

mod abstraction;
pub mod activity;
pub mod applications;
pub mod blocked;
pub mod change;
pub mod commit;
pub mod desktop;
pub mod mode;
pub mod sets;
pub mod setup;

mod authorization;
mod error;
mod features;
mod files;
pub mod fragment;
pub mod impact;
mod packages;
mod parser;
mod plan;
mod system;

pub use error::Error;
pub use system::System;

/// Change this when the host messages, helper requests or policy generation become incompatible.
pub const FORMAT_VERSION: &str = "palladium-10";

/// Guidance shared by desktop, Setup and Flatpak.
pub const MATCH_HELPER: &str = "The installed Palladium helper is incompatible. Install the helper that matches this application.";
