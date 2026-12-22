//! The rules Palladium can write. Every value is a literal: no field accepts policy syntax.

mod conflict;
mod kinds;
mod literal;
mod render;
mod review;

pub use conflict::check_pair;
pub use kinds::{
    Abstraction, Access, Bind, Bus, Capability, Dbus, DbusAction, Execute, Family, IoUring,
    IoUringAction, Limit, Mount, Network, PathAccess, PathRule, Privilege, Ptrace, PtraceAction,
    Resource, Rule, Set, Signal, SignalAction, SignalName, Transition, Transport, Unix, UnixAction,
    Unmount, Userns,
};
pub use literal::{check_path, is_hidden};
pub use render::{Preview, UNIX_SETUP, preview, render, set_file, set_include};
pub use review::{Impact, Review};
