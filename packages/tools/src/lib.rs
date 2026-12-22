//! What an AI can do with Palladium, for the built-in assistant and for MCP clients. It reads the
//! apps and rules and proposes changes. Only a person can apply a proposal, in the window.

pub mod proposals;
pub mod rpc;

mod call;
mod specs;

pub use call::{Output, call};
pub use specs::{INSTRUCTIONS, Tool, tools};
