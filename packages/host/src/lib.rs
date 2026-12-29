//! What the window can ask of the machine. Outside a sandbox the window answers itself. Inside the
//! Flatpak the same questions go to a service of the normal user on the session bus, and nothing
//! else of the machine is within reach.

mod call;
mod client;
mod firewall;
mod picker;
mod service;

pub use call::{Call, Failure, PathKind};
pub use client::{ask, is_sandboxed};
pub use firewall::Operation as FirewallOperation;
pub use palladium_firewall::contract::ActivityFilter;
pub use service::serve;

const NAME: &str = "io.github.atb00ker.PalladiumHost";
const PATH: &str = "/io/github/atb00ker/PalladiumHost";

#[cfg(test)]
mod tests;
