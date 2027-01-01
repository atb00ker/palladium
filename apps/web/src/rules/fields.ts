import type { PathKind } from "@web/api";

export type Option = { value: string; label: string; hint?: string };

/** The values of a form, by field name. Text fields keep what was typed. */
export type Values = Record<string, string | boolean>;

type Shared = {
  name: string;
  label: string;
  hint?: string;
  /** Leaves the field out of the rule when it is empty. */
  isOptional?: boolean;
  /** Shows the field only for some values of the others. */
  when?: (values: Values) => boolean;
};

export type Field =
  | (Shared & { type: "path"; picks: PathKind })
  | (Shared & { type: "text"; placeholder?: string; suggests?: "abstractions" | "profiles" })
  | (Shared & { type: "select"; options: Option[] })
  /** One of the rule sets on this machine. */
  | (Shared & { type: "set" })
  | (Shared & { type: "number" })
  | (Shared & { type: "check" });

const FILE_ACCESS: Option[] = [
  { value: "read", label: "Allow Read" },
  { value: "readonly", label: "Read Only" },
  { value: "write", label: "Allow Read and Write" },
  { value: "block", label: "Block Access" },
];

const ACCESS: Field = {
  type: "select",
  name: "access",
  label: "Permission",
  options: [
    { value: "allow", label: "Allow" },
    { value: "block", label: "Block" },
  ],
};

export function capabilityLabel(name: string) {
  return CAPABILITIES.find((capability) => capability.value === name)?.label ?? name;
}

const PEER: Field = {
  type: "text",
  name: "peer",
  label: "Other Profile",
  placeholder: "unconfined",
  suggests: "profiles",
  hint: "The AppArmor profile of the other program, or unconfined.",
};

function path(name: string, label: string, picks: PathKind): Field {
  return { type: "path", name, label, picks };
}

function pathRule(picks: PathKind): Field[] {
  return [
    path("path", "Path", picks),
    { type: "select", name: "access", label: "Permission", options: FILE_ACCESS },
    {
      type: "check",
      name: "owner",
      label: "Only Files Owned by the User Running the Application",
      isOptional: true,
    },
    {
      type: "check",
      name: "protect_location",
      label: "Protect the Folder Location",
      hint: "Restricts changes to parent folder entries and blocks mounts from the protected paths. This can affect applications that organize or mount folders.",
      isOptional: true,
      when: (values) =>
        values.owner !== true && (values.access === "block" || values.access === "readonly"),
    },
  ];
}

const SIGNALS: Option[] = [
  { value: "term", label: "Terminate (term)" },
  { value: "kill", label: "Kill (kill)" },
  { value: "int", label: "Interrupt (int)" },
  { value: "hup", label: "Hang Up or Reload (hup)" },
  { value: "quit", label: "Quit (quit)" },
  { value: "abrt", label: "Abort (abrt)" },
  { value: "stop", label: "Pause (stop)" },
  { value: "stp", label: "Pause from the Terminal (stp)" },
  { value: "cont", label: "Continue (cont)" },
  { value: "chld", label: "Child Ended (chld)" },
  { value: "alrm", label: "Alarm (alrm)" },
  { value: "usr1", label: "User Defined 1 (usr1)" },
  { value: "usr2", label: "User Defined 2 (usr2)" },
  { value: "winch", label: "Window Resized (winch)" },
];

const CAPABILITIES: Option[] = [
  { value: "audit_control", label: "Configure Kernel Auditing" },
  { value: "audit_read", label: "Read the Audit Log" },
  { value: "audit_write", label: "Write to the Audit Log" },
  { value: "block_suspend", label: "Prevent Suspend" },
  { value: "bpf", label: "Load BPF Programs" },
  { value: "checkpoint_restore", label: "Checkpoint and Restore Processes" },
  { value: "chown", label: "Change File Owners" },
  { value: "dac_override", label: "Bypass File Permissions" },
  { value: "dac_read_search", label: "Bypass Read Permissions" },
  { value: "fowner", label: "Act as Any File's Owner" },
  { value: "fsetid", label: "Keep Set-ID Bits" },
  { value: "ipc_lock", label: "Lock Memory" },
  { value: "ipc_owner", label: "Bypass Shared Memory Permissions" },
  { value: "kill", label: "Signal Any Process" },
  { value: "lease", label: "Set File Leases" },
  { value: "linux_immutable", label: "Change Immutable Files" },
  { value: "mac_admin", label: "Administer AppArmor" },
  { value: "mac_override", label: "Override Mandatory Access Control" },
  { value: "mknod", label: "Create Device Files" },
  { value: "net_admin", label: "Administer the Network" },
  { value: "net_bind_service", label: "Listen on Ports Below 1024" },
  { value: "net_broadcast", label: "Broadcast on the Network" },
  { value: "net_raw", label: "Use Raw Sockets" },
  { value: "perfmon", label: "Monitor Performance" },
  { value: "setfcap", label: "Set File Capabilities" },
  { value: "setgid", label: "Change Group" },
  { value: "setpcap", label: "Change Process Capabilities" },
  { value: "setuid", label: "Change User" },
  { value: "sys_admin", label: "Administer the System" },
  { value: "sys_boot", label: "Restart the System" },
  { value: "sys_chroot", label: "Change the Root Folder" },
  { value: "sys_module", label: "Load Kernel Modules" },
  { value: "sys_nice", label: "Raise Process Priority" },
  { value: "sys_pacct", label: "Configure Process Accounting" },
  { value: "sys_ptrace", label: "Inspect Any Process" },
  { value: "sys_rawio", label: "Access Hardware Directly" },
  { value: "sys_resource", label: "Exceed Resource Limits" },
  { value: "sys_time", label: "Set the Clock" },
  { value: "sys_tty_config", label: "Configure Terminals" },
  { value: "syslog", label: "Read the Kernel Log" },
  { value: "wake_alarm", label: "Wake the System" },
].map(({ value, label }) => ({ value, label: `${label} (${value})` }));

const LIMITS: Option[] = [
  { value: "nofile", label: "Open Files" },
  { value: "nproc", label: "Processes per User" },
  { value: "as", label: "Address Space (bytes)" },
  { value: "data", label: "Data Memory (bytes)" },
  { value: "stack", label: "Stack (bytes)" },
  { value: "rss", label: "Resident Memory (bytes)" },
  { value: "memlock", label: "Locked Memory (bytes)" },
  { value: "cpu", label: "Processor Time (seconds)" },
  { value: "fsize", label: "File Size (bytes)" },
  { value: "core", label: "Crash Dump Size (bytes)" },
  { value: "locks", label: "File Locks" },
  { value: "msgqueue", label: "Message Queues (bytes)" },
  { value: "rtprio", label: "Real-Time Priority" },
  { value: "sigpending", label: "Pending Signals" },
];

const isCall = (values: Values) => values.action === "call";
const isReceive = (values: Values) => values.action === "receive";
const isOwn = (values: Values) => values.action === "own";
const canBlockObject = (values: Values) => isCall(values) && values.access === "block";
const blocksObject = (values: Values) => canBlockObject(values) && values.by_object === true;

/** The fields of each kind of rule, in the order a person fills them in. */
export const FIELDS: Record<string, Field[]> = {
  file: pathRule("file"),
  folder: pathRule("folder"),
  children: pathRule("folder"),
  directory: pathRule("folder"),
  execute: [
    path("path", "Program", "file"),
    {
      type: "select",
      name: "transition",
      label: "How It Runs",
      options: [
        { value: "inherit", label: "With the Same Rules as This Application" },
        { value: "profile", label: "With Its Own Rules" },
        { value: "unconfined", label: "Without Any Limits" },
        { value: "block", label: "Blocked" },
      ],
    },
    {
      type: "text",
      name: "profile",
      label: "Profile to Enter",
      suggests: "profiles",
      hint: "Leave empty to use the profile attached to the program.",
      isOptional: true,
      when: (values) => values.transition === "profile",
    },
  ],
  network: [
    {
      type: "select",
      name: "family",
      label: "Address Family",
      isOptional: true,
      options: [
        { value: "", label: "IPv4 and IPv6" },
        { value: "inet", label: "IPv4 Only" },
        { value: "inet6", label: "IPv6 Only" },
      ],
    },
    {
      type: "select",
      name: "transport",
      label: "Socket Type",
      isOptional: true,
      options: [
        { value: "", label: "Every Type" },
        { value: "stream", label: "Stream, Such as TCP" },
        { value: "dgram", label: "Datagram, Such as UDP" },
        { value: "raw", label: "Raw" },
      ],
    },
    ACCESS,
  ],
  unix: [
    {
      type: "select",
      name: "action",
      label: "Direction",
      options: [
        { value: "connect", label: "Connect To" },
        { value: "listen", label: "Listen On" },
      ],
    },
    {
      type: "text",
      name: "name",
      label: "Socket Name",
      hint: "An abstract socket name without the leading @.",
    },
  ],
  dbus: [
    {
      type: "select",
      name: "bus",
      label: "Bus",
      options: [
        { value: "session", label: "Session Bus" },
        { value: "system", label: "System Bus" },
      ],
    },
    {
      type: "select",
      name: "action",
      label: "Action",
      options: [
        { value: "call", label: "Call a Service" },
        { value: "receive", label: "Receive Messages" },
        { value: "own", label: "Offer a Service" },
      ],
    },
    ACCESS,
    {
      type: "check",
      name: "by_object",
      label: "Block by Object and Interface",
      hint: "This covers every service with the same object and interface on this bus, regardless of destination name.",
      isOptional: true,
      when: canBlockObject,
    },
    {
      type: "text",
      name: "name",
      label: "Service Name",
      placeholder: "org.example.Service",
      hint: "This matches calls addressed to the chosen service name.",
      when: (values) => (isCall(values) && !blocksObject(values)) || isOwn(values),
    },
    {
      type: "text",
      name: "interface",
      label: "Interface",
      placeholder: "org.example.Interface",
      when: (values) => isReceive(values) || blocksObject(values),
    },
    {
      type: "text",
      name: "interface",
      label: "Interface",
      hint: "Leave empty to cover every interface.",
      isOptional: true,
      when: (values) => isCall(values) && !blocksObject(values),
    },
    {
      type: "text",
      name: "path",
      label: "Object Path",
      placeholder: "/org/example/Object",
      when: blocksObject,
    },
    {
      type: "text",
      name: "path",
      label: "Object Path",
      hint: "Leave empty to cover every object.",
      isOptional: true,
      when: (values) => !isOwn(values) && !blocksObject(values),
    },
    {
      type: "text",
      name: "member",
      label: "Method or Signal",
      hint: "Leave empty to cover every member.",
      isOptional: true,
      when: (values) => !isOwn(values),
    },
  ],
  signal: [
    {
      type: "select",
      name: "action",
      label: "Direction",
      options: [
        { value: "send", label: "Send" },
        { value: "receive", label: "Receive" },
      ],
    },
    {
      type: "select",
      name: "signal",
      label: "Signal",
      isOptional: true,
      options: [{ value: "", label: "Every Signal" }, ...SIGNALS],
    },
    PEER,
    ACCESS,
  ],
  ptrace: [
    {
      type: "select",
      name: "action",
      label: "Action",
      options: [
        { value: "read", label: "Inspect the Other Program" },
        { value: "trace", label: "Control the Other Program" },
        { value: "readby", label: "Be Inspected by the Other Program" },
        { value: "tracedby", label: "Be Controlled by the Other Program" },
      ],
    },
    PEER,
    ACCESS,
  ],
  capability: [
    { type: "select", name: "name", label: "Capability", options: CAPABILITIES },
    ACCESS,
  ],
  mount: [
    { type: "text", name: "filesystem", label: "Filesystem Type", placeholder: "tmpfs" },
    {
      type: "text",
      name: "source",
      label: "Source",
      placeholder: "/dev/sdb1",
      hint: "A device path, or the name a virtual filesystem is mounted with.",
    },
    path("target", "Mount Point", "folder"),
    ACCESS,
  ],
  bind: [
    path("source", "Folder to Show", "folder"),
    path("target", "Where It Appears", "folder"),
    ACCESS,
  ],
  unmount: [path("target", "Mount Point", "folder"), ACCESS],
  userns: [ACCESS],
  io_uring: [
    {
      type: "select",
      name: "action",
      label: "Option",
      options: [
        { value: "sqpoll", label: "Kernel Polling Threads" },
        { value: "override_creds", label: "Switching Credentials" },
      ],
    },
    ACCESS,
  ],
  limit: [
    { type: "select", name: "resource", label: "Resource", options: LIMITS },
    { type: "number", name: "value", label: "Highest Value" },
  ],
  set: [{ type: "set", name: "name", label: "Rule Set" }],
  abstraction: [
    {
      type: "text",
      name: "name",
      label: "Shared Rule File",
      placeholder: "fonts",
      suggests: "abstractions",
      hint: "A file below /etc/apparmor.d/abstractions.",
    },
  ],
};
