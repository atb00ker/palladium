use serde::Serialize;

use crate::display::visible_path_text;
use crate::rule::{
    Access, Bus, Dbus, DbusAction, Family, IoUringAction, PathAccess, PathRule, Privilege,
    PtraceAction, Resource, Rule, SignalAction, Transition, Transport, UnixAction,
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
            title: visible_path_text(&self.title()),
            effect: self.effect(),
            impact: self.impact(),
        }
    }

    pub fn impact(&self) -> Impact {
        let is_high = match self {
            Self::Execute(rule) => rule.transition == Transition::Unconfined,
            Self::Dbus(rule) => rule.starts_programs(),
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
            | Self::Signal(_)
            | Self::Limit(_)
            // Depends on the rules in the set, which only the machine knows.
            | Self::Set(_) => false,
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
                    (Transition::Inherit, _) => {
                        format!("Run {path} with the same rules as this application")
                    }
                    (Transition::Profile, Some(profile)) => {
                        format!("Run {path} with the rules of {profile}")
                    }
                    (Transition::Profile, None) => format!("Run {path} with its own rules"),
                    (Transition::Unconfined, _) => format!("Run {path} without any limits"),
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
                if rule.family.is_none() && rule.transport.is_none() {
                    return format!("{} internet and network access", rule.access.verb());
                }
                format!("{} {family}{transport} connections", rule.access.verb())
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
                format!("{} the privilege {}", rule.access.verb(), rule.name.word())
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
            Self::Userns(rule) => format!(
                "{} creating sandboxes (user namespaces)",
                rule.access.verb()
            ),
            Self::IoUring(rule) => {
                let action = match rule.action {
                    IoUringAction::Polling => "kernel polling threads",
                    IoUringAction::Credentials => "switching credentials",
                };
                format!("{} I/O ring {action}", rule.access.verb())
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
            Self::Set(rule) => format!("Use the rule set {}", rule.name),
        }
    }

    fn effect(&self) -> &'static str {
        match self {
            Self::File(rule)
            | Self::Directory(rule)
            | Self::Children(rule)
            | Self::Folder(rule) => match rule.access {
                PathAccess::Readonly | PathAccess::Block if rule.protect_location => {
                    "Also restricts changes to the parent folder entries and mounts from these paths. Other paths to the same data may have different permissions."
                }
                PathAccess::Read => {
                    "The application can open and copy it. If the application could already change it, it still can."
                }
                PathAccess::Readonly => {
                    "Grants reading and denies writes, links and locks at this path. Other paths to the same data may have different permissions."
                }
                PathAccess::Write => "The application can open it, change it and delete it.",
                PathAccess::Block => {
                    "Denies reading, changing and running at this path. Other paths to the same data may have different permissions."
                }
            },
            Self::Execute(rule) => match rule.transition {
                Transition::Inherit => {
                    "The program gets the same permissions as this application, and the application can also read its file."
                }
                Transition::Profile => {
                    "The program follows the other rules instead of the ones of this application. It cannot start if they are not loaded."
                }
                Transition::Unconfined => {
                    "The program runs with no AppArmor limits, so this application can use it to reach anything your account can."
                }
                Transition::Block => {
                    "Denies direct execution at this path. A separate copy or an interpreter is governed by its own rules."
                }
            },
            Self::Network(_) => {
                "Covers the internet, your home network and this machine itself. Another program that is already running can still go online for the application."
            }
            Self::Unix(rule) => match rule.action {
                UnixAction::Connect => {
                    "Covers one abstract socket. Sockets with a file path follow file rules instead."
                }
                UnixAction::Listen => {
                    "Covers offering one abstract socket. Any local program may then try to connect."
                }
            },
            Self::Dbus(rule) if rule.starts_programs() => {
                "This service can start programs that have their own AppArmor rules. Review whether the application needs to start them."
            }
            Self::Dbus(rule) if rule.unknown_destination() => {
                "Palladium does not recognize this D-Bus service. It may start programs outside this application's rules."
            }
            Self::Dbus(rule) => match rule.action {
                DbusAction::Call if rule.by_object => {
                    "Blocks this object and interface on the chosen bus, regardless of the destination name. Every service using the same selectors is affected."
                }
                DbusAction::Call => {
                    "Covers calls addressed to the specified service name. Calls to the same service through a different destination name can have different permissions."
                }
                DbusAction::Receive => "Covers messages from one interface, such as notifications.",
                DbusAction::Own => {
                    "Covers offering a service under this name. Other programs may then send it messages."
                }
            },
            Self::Signal(_) => {
                "Signals can stop or end a program. If the other program has rules too, both sides must allow it."
            }
            Self::Ptrace(rule) => match rule.action {
                PtraceAction::Read | PtraceAction::ReadBy => {
                    "Inspection reveals memory layout, open files and environment. If the other program has rules too, both sides must allow it."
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
                "Mounts change which files a path leads to, so path rules can end up covering other files. The sys_admin privilege is also needed."
            }
            Self::Unmount(_) => {
                "Unmounting can reveal files hidden under the mount. The sys_admin privilege is also needed."
            }
            Self::Userns(_) => {
                "Browsers use user namespaces for their own sandbox. They also expose more of the kernel to attack."
            }
            Self::IoUring(rule) => match rule.action {
                IoUringAction::Polling => {
                    "Covers only the polling thread option. Other I/O ring use follows the ordinary file and socket rules."
                }
                IoUringAction::Credentials => {
                    "Covers running requests under stored credentials of another task."
                }
            },
            Self::Limit(_) => {
                "Lowers the ceiling for each process of this application. Running processes keep their limits until they restart."
            }
            Self::Abstraction(_) => {
                "Adds every rule in the shared file, including what later system updates put there. Read the file first."
            }
            Self::Set(_) => "Follows every rule in the set, including later changes to it.",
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

impl Dbus {
    /// Marks permission to call known launchers and to request activation from the session bus.
    fn starts_programs(&self) -> bool {
        if self.access != Access::Allow || self.action != DbusAction::Call {
            return false;
        }
        match self.name.as_deref() {
            Some(
                "org.freedesktop.systemd1"
                | "org.freedesktop.Flatpak"
                | "org.gnome.Terminal"
                | "org.kde.konsole",
            ) => true,
            Some("org.freedesktop.DBus") if self.bus == Bus::Session => {
                self.interface
                    .as_deref()
                    .is_none_or(|name| name == "org.freedesktop.DBus")
                    && self
                        .member
                        .as_deref()
                        .is_none_or(|member| member == "StartServiceByName")
            }
            _ => false,
        }
    }

    fn unknown_destination(&self) -> bool {
        self.access == Access::Allow
            && self.action == DbusAction::Call
            && self.name.as_deref().is_some_and(|name| {
                !matches!(
                    name,
                    "org.freedesktop.DBus" | "org.freedesktop.Notifications"
                )
            })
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
        let location = if self.protect_location {
            ", location protected"
        } else {
            ""
        };
        format!("{access} {} ({scope}{owner}{location})", self.path)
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
