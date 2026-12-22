//! AppArmor on this machine: profile files, the parser, the kernel and the root helper.

pub mod applications;
pub mod change;
pub mod commit;
pub mod desktop;
pub mod sets;

mod error;
mod features;
mod files;
mod impact;
mod packages;
mod parser;
mod plan;
mod system;

pub use error::Error;
pub use system::System;
