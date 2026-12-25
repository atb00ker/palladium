use serde::{Deserialize, Serialize};

/// Declares an enum whose serialized names are the words AppArmor itself uses.
macro_rules! words {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $word:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum $name {
            $(#[serde(rename = $word)] $variant),+
        }

        impl $name {
            pub fn word(self) -> &'static str {
                match self {
                    $(Self::$variant => $word),+
                }
            }
        }
    };
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Rule {
    /// One file.
    File(PathRule),
    /// The folder entry itself, such as listing names.
    Directory(PathRule),
    /// The folder and the files immediately inside it.
    Children(PathRule),
    /// The folder and its contents at every level.
    Folder(PathRule),
    Execute(Execute),
    Network(Network),
    Unix(Unix),
    Dbus(Dbus),
    Signal(Signal),
    Ptrace(Ptrace),
    Capability(Capability),
    Mount(Mount),
    Bind(Bind),
    Unmount(Unmount),
    Userns(Userns),
    IoUring(IoUring),
    Limit(Limit),
    Abstraction(Abstraction),
    Set(Set),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathRule {
    pub path: String,
    pub access: PathAccess,
    /// Limits the rule to files owned by the user running the program.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub owner: bool,
    /// Also restricts changes to parent directory entries and mounts from protected paths.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protect_location: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAccess {
    Read,
    /// Read, with writes, links and locks denied.
    Readonly,
    Write,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Allow,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Execute {
    pub path: String,
    pub transition: Transition,
    /// The profile to enter. Without it the kernel picks the one attached to the program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transition {
    /// Run under the same profile.
    Inherit,
    /// Run under the program's own profile with a cleaned environment.
    Profile,
    /// Run without AppArmor confinement with a cleaned environment.
    Unconfined,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// Both IPv4 and IPv6 when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<Family>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
    pub access: Access,
}

words!(Family {
    Ipv4 = "inet",
    Ipv6 = "inet6",
});

words!(Transport {
    Stream = "stream",
    Datagram = "dgram",
    Raw = "raw",
});

/// An allowed abstract socket. The parser reports every block of one as not enforced, even where
/// the kernel supports it, so there is nothing reliable to offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unix {
    pub action: UnixAction,
    /// An abstract socket name without the leading `@`.
    pub name: String,
}

words!(UnixAction {
    Connect = "connect",
    Listen = "listen",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dbus {
    pub bus: Bus,
    pub action: DbusAction,
    /// The service to call or own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    pub access: Access,
    /// Blocks a specific object and interface independently of the destination service name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_object: bool,
}

words!(Bus {
    System = "system",
    Session = "session",
});

words!(DbusAction {
    Call = "call",
    Receive = "receive",
    Own = "own",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signal {
    pub action: SignalAction,
    /// Every signal when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<SignalName>,
    /// The profile on the other side, or `unconfined`.
    pub peer: String,
    pub access: Access,
}

words!(SignalAction {
    Send = "send",
    Receive = "receive",
});

words!(SignalName {
    Hangup = "hup",
    Interrupt = "int",
    Quit = "quit",
    Abort = "abrt",
    Kill = "kill",
    User1 = "usr1",
    User2 = "usr2",
    Alarm = "alrm",
    Terminate = "term",
    Child = "chld",
    Continue = "cont",
    Stop = "stop",
    Pause = "stp",
    Resize = "winch",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ptrace {
    pub action: PtraceAction,
    /// The profile on the other side, or `unconfined`.
    pub peer: String,
    pub access: Access,
}

words!(PtraceAction {
    Read = "read",
    Trace = "trace",
    ReadBy = "readby",
    TracedBy = "tracedby",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub name: Privilege,
    pub access: Access,
}

words!(Privilege {
    AuditControl = "audit_control",
    AuditRead = "audit_read",
    AuditWrite = "audit_write",
    BlockSuspend = "block_suspend",
    Bpf = "bpf",
    CheckpointRestore = "checkpoint_restore",
    Chown = "chown",
    DacOverride = "dac_override",
    DacReadSearch = "dac_read_search",
    Fowner = "fowner",
    Fsetid = "fsetid",
    IpcLock = "ipc_lock",
    IpcOwner = "ipc_owner",
    Kill = "kill",
    Lease = "lease",
    LinuxImmutable = "linux_immutable",
    MacAdmin = "mac_admin",
    MacOverride = "mac_override",
    Mknod = "mknod",
    NetAdmin = "net_admin",
    NetBindService = "net_bind_service",
    NetBroadcast = "net_broadcast",
    NetRaw = "net_raw",
    Perfmon = "perfmon",
    Setfcap = "setfcap",
    Setgid = "setgid",
    Setpcap = "setpcap",
    Setuid = "setuid",
    SysAdmin = "sys_admin",
    SysBoot = "sys_boot",
    SysChroot = "sys_chroot",
    SysModule = "sys_module",
    SysNice = "sys_nice",
    SysPacct = "sys_pacct",
    SysPtrace = "sys_ptrace",
    SysRawio = "sys_rawio",
    SysResource = "sys_resource",
    SysTime = "sys_time",
    SysTtyConfig = "sys_tty_config",
    Syslog = "syslog",
    WakeAlarm = "wake_alarm",
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub filesystem: String,
    /// A device path, or the name a virtual filesystem is mounted with.
    pub source: String,
    pub target: String,
    pub access: Access,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bind {
    pub source: String,
    pub target: String,
    pub access: Access,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unmount {
    pub target: String,
    pub access: Access,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Userns {
    pub access: Access,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoUring {
    pub action: IoUringAction,
    pub access: Access,
}

words!(IoUringAction {
    Polling = "sqpoll",
    Credentials = "override_creds",
});

/// A ceiling set when a program enters the profile. AppArmor has no allow or deny here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    pub resource: Resource,
    /// Seconds for `cpu`, bytes for sizes, a count for the rest.
    pub value: u64,
}

words!(Resource {
    AddressSpace = "as",
    Core = "core",
    Cpu = "cpu",
    Data = "data",
    FileSize = "fsize",
    Locks = "locks",
    LockedMemory = "memlock",
    MessageQueue = "msgqueue",
    OpenFiles = "nofile",
    Processes = "nproc",
    ResidentSet = "rss",
    RealtimePriority = "rtprio",
    PendingSignals = "sigpending",
    Stack = "stack",
});

/// A shared rule file under `/etc/apparmor.d/abstractions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Abstraction {
    pub name: String,
}

/// One of Palladium's own rule sets, by the name a person gave it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Set {
    pub name: String,
}
