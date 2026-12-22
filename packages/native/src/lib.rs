//! AppArmor on this machine: profile files, the parser, the kernel and the root helper.

pub mod activity;
pub mod applications;
pub mod blocked;
pub mod change;
pub mod commit;
pub mod desktop;
pub mod mode;
pub mod sets;
pub mod setup;

mod error;
mod features;
mod files;
pub mod impact;
mod packages;
mod parser;
mod plan;
mod system;

pub use error::Error;
pub use system::System;
