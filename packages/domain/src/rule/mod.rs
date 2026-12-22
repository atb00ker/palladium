//! The rules Palladium can write. Every value is a literal: no field accepts policy syntax.

mod conflict;
mod kinds;
mod literal;
mod render;
mod review;

pub use kinds::{
    Abstraction, Access, Bind, Bus, Capability, Dbus, DbusAction, Execute, Family, IoUring,
    IoUringAction, Limit, Mount, Network, PathAccess, PathRule, Privilege, Ptrace, PtraceAction,
    Resource, Rule, Signal, SignalAction, SignalName, Transition, Transport, Unix, UnixAction,
    Unmount, Userns,
};
pub use render::{Preview, UNIX_SETUP, preview, render};
pub use review::{Impact, Review};
