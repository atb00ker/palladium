//! AppArmor rules, policy text and explanations. No IO: callers pass file contents in.

pub mod explain;
pub mod features;
pub mod policy;
pub mod rule;

mod refusal;

pub use refusal::Refusal;
