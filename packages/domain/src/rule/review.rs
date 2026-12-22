use serde::Serialize;

use crate::rule::{
    Access, DbusAction, Family, IoUringAction, PathAccess, PathRule, Privilege, PtraceAction,
    Resource, Rule, SignalAction, Transition, Transport, UnixAction,
};

/// A plain-language account of one rule, shown before it is applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Review {
    pub title: String,
    pub effect: &'static str,
    pub impact: Impact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Impact {
    Standard,
    /// Can undo much of the confinement. Applying it needs a separate confirmation.
    High,
}

impl Rule {
    pub fn review(&self) -> Review {
        Review {
            title: self.title(),
            effect: self.effect(),
            impact: self.impact(),
        }
    }

    pub fn impact(&self) -> Impact {
        let is_high = match self {
            Self::Execute(rule) => rule.transition == Transition::Unconfined,
            Self::Ptrace(rule) => {
                rule.access == Access::Allow && rule.action == PtraceAction::Trace
            }
            Self::Capability(rule) => rule.access == Access::Allow && rule.name.is_broad(),
            Self::Mount(rule) => rule.access == Access::Allow,
            Self::Bind(rule) => rule.access == Access::Allow,
            Self::Unmount(rule) => rule.access == Access::Allow,
            Self::Userns(rule) => rule.access == Access::Allow,
            Self::IoUring(rule) => rule.access == Access::Allow,
            Self::Abstraction(_) => true,
            Self::File(_)
            | Self::Directory(_)
            | Self::Children(_)
            | Self::Folder(_)
            | Self::Network(_)
            | Self::Unix(_)
            | Self::Dbus(_)
            | Self::Signal(_)
            | Self::Limit(_) => false,
        };
        if is_high {
            Impact::High
        } else {
            Impact::Standard
        }
    }

    fn title(&self) -> String {
        match self {
            Self::File(rule) => rule.title("file"),
            Self::Directory(rule) => rule.title("folder only"),
            Self::Children(rule) => rule.title("folder and direct files"),
            Self::Folder(rule) => rule.title("folder and all subfolders"),
            Self::Execute(rule) => {
                let path = &rule.path;
                match (rule.transition, &rule.profile) {
                    (Transition::Inherit, _) => format!("Run {path} under this profile"),
                    (Transition::Profile, Some(profile)) => {
                        format!("Run {path} under the profile {profile}")
                    }
                    (Transition::Profile, None) => format!("Run {path} under its own profile"),
                    (Transition::Unconfined, _) => format!("Run {path} without confinement"),
                    (Transition::Block, _) => format!("Block running {path}"),
                }
            }
            Self::Network(rule) => {
                let family = match rule.family {
                    Some(Family::Ipv4) => "IPv4",
                    Some(Family::Ipv6) => "IPv6",
                    None => "IPv4 and IPv6",
                };
                let transport = match rule.transport {
                    Some(Transport::Stream) => " stream",
                    Some(Transport::Datagram) => " datagram",
                    Some(Transport::Raw) => " raw",
                    None => "",
                };
                format!("{} {family}{transport} sockets", rule.access.verb())
            }
            Self::Unix(rule) => {
                let action = match rule.action {
                    UnixAction::Connect => "connecting to",
                    UnixAction::Listen => "listening on",
                };
                format!("Allow {action} the Unix socket @{}", rule.name)
            }
            Self::Dbus(rule) => {
                let action = match rule.action {
                    DbusAction::Call => "calls to",
                    DbusAction::Receive => "messages from",
                    DbusAction::Own => "owning",
                };
                let targets = [&rule.name, &rule.path, &rule.interface, &rule.member];
                let target = targets
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                format!(
                    "{} {action} {target} on the {} bus",
                    rule.access.verb(),
                    rule.bus.word()
                )
            }
            Self::Signal(rule) => {
                let signal = rule.signal.map_or("any", |signal| signal.word());
                let side = match rule.action {
                    SignalAction::Send => "to",
                    SignalAction::Receive => "from",
                };
                format!(
                    "{} {} {signal} signal {side} {}",
                    rule.access.verb(),
                    match rule.action {
                        SignalAction::Send => "sending",
                        SignalAction::Receive => "receiving",
                    },
                    rule.peer
                )
            }
            Self::Ptrace(rule) => {
                let action = match rule.action {
                    PtraceAction::Read => "inspecting",
                    PtraceAction::Trace => "controlling",
                    PtraceAction::ReadBy => "inspection by",
                    PtraceAction::TracedBy => "control by",
                };
                format!("{} {action} processes of {}", rule.access.verb(), rule.peer)
            }
            Self::Capability(rule) => {
                format!("{} the capability {}", rule.access.verb(), rule.name.word())
            }
            Self::Mount(rule) => format!(
                "{} mounting {} ({}) on {}",
                rule.access.verb(),
                rule.source,
                rule.filesystem,
                rule.target
            ),
            Self::Bind(rule) => {
                format!(
                    "{} showing {} at {}",
                    rule.access.verb(),
                    rule.source,
                    rule.target
                )
            }
            Self::Unmount(rule) => format!("{} unmounting {}", rule.access.verb(), rule.target),
            Self::Userns(rule) => format!("{} creating user namespaces", rule.access.verb()),
            Self::IoUring(rule) => {
                let action = match rule.action {
                    IoUringAction::Polling => "kernel polling threads",
                    IoUringAction::Credentials => "switching credentials",
                };
                format!("{} io_uring {action}", rule.access.verb())
            }
            Self::Limit(rule) => {
                let unit = match rule.resource {
                    Resource::Cpu => " seconds",
                    Resource::AddressSpace
                    | Resource::Core
                    | Resource::Data
                    | Resource::FileSize
                    | Resource::LockedMemory
                    | Resource::MessageQueue
                    | Resource::ResidentSet
                    | Resource::Stack => " bytes",
                    Resource::Locks
                    | Resource::OpenFiles
                    | Resource::Processes
                    | Resource::RealtimePriority
                    | Resource::PendingSignals => "",
                };
                format!("Limit {} to {}{unit}", rule.resource.word(), rule.value)
            }
            Self::Abstraction(rule) => format!("Include the shared rules {}", rule.name),
        }
    }

    fn effect(&self) -> &'static str {
        match self {
            Self::File(rule)
            | Self::Directory(rule)
            | Self::Children(rule)
            | Self::Folder(rule) => match rule.access {
                PathAccess::Read => {
                    "Adds read permission. Existing write permission still applies."
                }
                PathAccess::Readonly => {
                    "Grants reading and denies writes, appends, links and locks. Existing execution permission still applies."
                }
                PathAccess::Write => {
                    "Grants reading and writing, which can include creating, truncating and deleting."
                }
                PathAccess::Block => {
                    "Denies reads, writes, execution, executable memory mapping, links and locks."
                }
            },
            Self::Execute(rule) => match rule.transition {
                Transition::Inherit => {
                    "The program gets the same permissions as this app, and can also be read and mapped."
                }
                Transition::Profile => {
                    "The program runs with the permissions of the other profile. Starting it fails if that profile is not loaded."
                }
                Transition::Unconfined => {
                    "The program runs with no AppArmor limits, so this app can use it to reach anything your account can."
                }
                Transition::Block => "Starting the program fails, even if another rule allows it.",
            },
            Self::Network(_) => {
                "Covers loopback, local network and internet traffic. Other programs, proxies and Unix sockets can still reach the network."
            }
            Self::Unix(rule) => match rule.action {
                UnixAction::Connect => {
                    "Covers one abstract socket. Sockets with a file path follow file rules instead."
                }
                UnixAction::Listen => {
                    "Covers offering one abstract socket. Any local program may then try to connect."
                }
            },
            Self::Dbus(rule) => match rule.action {
                DbusAction::Call => {
                    "Covers messages to one service. The profile also needs access to the bus itself. The service decides what a call may do."
                }
                DbusAction::Receive => "Covers messages from one interface, such as notifications.",
                DbusAction::Own => {
                    "Covers offering a service under this name. Other programs may then send it messages."
                }
            },
            Self::Signal(_) => {
                "Signals can stop or end a program. Both profiles must agree when both are confined."
            }
            Self::Ptrace(rule) => match rule.action {
                PtraceAction::Read | PtraceAction::ReadBy => {
                    "Inspection reveals memory layout, open files and environment. Both profiles must agree when both are confined."
                }
                PtraceAction::Trace | PtraceAction::TracedBy => {
                    "Control means reading and changing everything the other process does, including its secrets."
                }
            },
            Self::Capability(rule) => {
                if rule.name.is_broad() {
                    "This privilege can be used to get around other limits. It only matters for processes that already hold it, such as root."
                } else {
                    "It only matters for processes that already hold this privilege, such as root."
                }
            }
            Self::Mount(_) | Self::Bind(_) => {
                "Mounts change which files a path leads to, so path rules can end up covering other files. The sys_admin capability is also needed."
            }
            Self::Unmount(_) => {
                "Unmounting can reveal files hidden under the mount. The sys_admin capability is also needed."
            }
            Self::Userns(_) => {
                "Browsers use user namespaces for their own sandbox. They also expose more of the kernel to attack."
            }
            Self::IoUring(rule) => match rule.action {
                IoUringAction::Polling => {
                    "Covers only the polling thread option. Other io_uring use follows the ordinary file and socket rules."
                }
                IoUringAction::Credentials => {
                    "Covers running requests under stored credentials of another task."
                }
            },
            Self::Limit(_) => {
                "Lowers the ceiling for each process that enters this profile. Running processes keep their limits until they restart."
            }
            Self::Abstraction(_) => {
                "Adds every rule in the shared file, including what later system updates put there. Read the file first."
            }
        }
    }
}

impl Access {
    fn verb(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::Block => "Block",
        }
    }
}

impl PathRule {
    fn title(&self, scope: &str) -> String {
        let access = match self.access {
            PathAccess::Read => "Allow reading",
            PathAccess::Readonly => "Read only",
            PathAccess::Write => "Allow reading and writing",
            PathAccess::Block => "Block",
        };
        let owner = if self.owner { ", owned files only" } else { "" };
        format!("{access} {} ({scope}{owner})", self.path)
    }
}

impl Privilege {
    /// Whether holding it can defeat other access checks.
    fn is_broad(self) -> bool {
        matches!(
            self,
            Self::Bpf
                | Self::Chown
                | Self::DacOverride
                | Self::DacReadSearch
                | Self::Fowner
                | Self::LinuxImmutable
                | Self::MacAdmin
                | Self::MacOverride
                | Self::Mknod
                | Self::NetAdmin
                | Self::Perfmon
                | Self::Setfcap
                | Self::Setgid
                | Self::Setpcap
                | Self::Setuid
                | Self::SysAdmin
                | Self::SysBoot
                | Self::SysChroot
                | Self::SysModule
                | Self::SysPtrace
                | Self::SysRawio
        )
    }
}
