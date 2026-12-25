//! AppArmor rules, policy text and explanations. No IO: callers pass file contents in.

pub mod app;
pub mod attachment;
pub mod denial;
pub mod display;
pub mod explain;
pub mod features;
pub mod fragment;
pub mod policy;
pub mod rule;
pub mod set;

mod refusal;

pub use refusal::Refusal;
